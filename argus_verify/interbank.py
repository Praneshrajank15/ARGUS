"""Cross-Institution Section 314(b) Safe-Harbor & 31 CFR § 1010.410(f) / IVMS101 Travel Rule Prover (`argus_verify/interbank.py`).

Extends `argus-verify` across the institutional perimeter with zero extra core dependencies and
post-quantum security (`Q >= 2`):

  1. **Post-Quantum-Safe Bilateral Section 314(b) Collaborative Risk Protocol (`31 CFR § 1010.540`):**
     - Uses 256-bit bilateral `HMAC-SHA256` (`Q=2`, Grover-resistant — rejecting `Q=0` `X25519`
       harvest-now-decrypt-later PII exposure) to compute blinded subject intersection tokens
       (`compute_blinded_314b_subject_token`), paired with Ed25519 or `FIPS 204` Hybrid
       `Ed25519 + ML-DSA-65` (`Q=3`) signatures.
     - Enforces active FinCEN annual Section 314(b) registration notice windows fail-closed
       (`Section314bParticipantCert`), statutory purpose limitation, strict `31 U.S.C. § 5318(g)(2)`
       anti-tipping-off text/field scanning, and mandatory `audience="SECTION_314B_PARTNER"`
       validation on attached `SelectiveDisclosureProof`s.

  2. **Deterministic `31 CFR § 1010.410(f)` & `GENIUS Act` / `FATF Rec. 16` `IVMS101` Travel Rule Prover:**
     - Audits fiat wires and 6-decimal stablecoin transmittals (`USDC`, `PYUSD`, `CVC_ONCHAIN`)
       crossing `>= $3,000.00` (`US_FINCEN_31_CFR_1010_410F_3000`) or `>= 1,000.00` (`FATF_REC16_1000`)
       for true originator legal name (blocking pseudonyms, `"UNKNOWN"`, raw `0x...` wallet hex),
       originator account/wallet, originator physical address (honoring the statutory legacy Fedwire
       format exception ONLY for `rail == "FEDWIRE_LEGACY"`), transmittor/recipient FI/VASP identity,
       `GENIUS Act` (`Pub. L. 119-27`) stablecoin freeze/sanctions readiness, and exact `CanonicalLedger`
       coverage & monetary parity.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .canonical import (
    canonical_digest,
    canonical_json,
    decimal_string,
    parse_positive_money,
    parse_utc_timestamp,
    uuid7_from_digest,
)
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .ledger import CanonicalLedger
from .selective_disclosure import (
    SelectiveDisclosureProof,
    TippingOffViolationError,
    verify_selective_disclosure,
)

SECTION_314B_PROTOCOL_VERSION = "argus-314b-exchange-v1"
SECTION_314B_PSI_DOMAIN = b"argus.interbank.314b.psi.v1"
SECTION_314B_CERT_DOMAIN = b"argus.interbank.314b.cert.v1"
SECTION_314B_INQUIRY_DOMAIN = b"argus.interbank.314b.inquiry.v1"
SECTION_314B_RESPONSE_DOMAIN = b"argus.interbank.314b.response.v1"
SECTION_314B_SIG_DOMAIN = b"argus.interbank.314b.sig.v1"

TRAVEL_RULE_VERSION = "argus-travel-rule-ivms101-v1"
TRAVEL_RULE_CERT_DOMAIN = b"argus.travel_rule.ivms101.v1"
TRAVEL_RULE_SIG_DOMAIN = b"argus.travel_rule.ivms101.sig.v1"

SubjectIdentifierKind = Literal["TIN_EIN", "ACCOUNT_NUMBER", "WALLET_ADDRESS", "LEGAL_NAME_DOB", "LEI"]
Section314bPurpose = Literal["AML_TERRORIST_FINANCING_OR_SPECIFIED_FRAUD"]
TravelRuleProfile = Literal["US_FINCEN_31_CFR_1010_410F_3000", "FATF_REC16_1000"]
TravelRuleRail = Literal[
    "FEDWIRE_LEGACY",
    "ISO20022_PACS008",
    "ACH",
    "SWIFT",
    "STABLECOIN_USDC",
    "STABLECOIN_PYUSD",
    "CVC_ONCHAIN",
]

_ISO_CCY_RE = re.compile(r"^[A-Z]{3,5}$")
_HEX_WALLET_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]{16,}$")
_DIGITS_ONLY_RE = re.compile(r"^[0-9\s\-_./#]+$")

_FORBIDDEN_PSEUDONYMS: frozenset[str] = frozenset({
    "",
    "UNKNOWN",
    "N/A",
    "NA",
    "NONE",
    "NULL",
    "CASH",
    "ANON",
    "ANONYMOUS",
    "WALLET",
    "UNHOSTED",
    "CUSTOMER",
    "USER",
    "SELF",
    "TBD",
    "REDACTED",
    "PSEUDONYM",
    "JOHN DOE",
    "JANE DOE",
})

_SAR_TIPPING_OFF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bSAR_ESCALATION_DRAFT\b", re.IGNORECASE),
    re.compile(r"\bBSA_PRIVILEGED_SAR_DRAFT\b", re.IGNORECASE),
    re.compile(r"\b(?:we|bank|institution)\s+(?:have\s+|has\s+)?filed\s+a\s+SAR\b", re.IGNORECASE),
    re.compile(r"\b(?:intending|plan(?:ning)?|going)\s+to\s+file\s+a\s+SAR\b", re.IGNORECASE),
    re.compile(r"\bSAR\s+(?:filing|submission|bsa\s+id|document\s+control\s+number)\b", re.IGNORECASE),
    re.compile(r"\bAUTO_DISPOSITION_NO_SAR\b", re.IGNORECASE),
)

_DEFAULT_STABLECOIN_PARITY_FX: Mapping[str, str] = {
    "USD": "1",
    "USDC": "1",
    "PYUSD": "1",
    "USDP": "1",
    "USDT": "1",
}


class InterbankProtocolError(ValueError):
    """Raised fail-closed on invalid Section 314(b) or Travel Rule inputs."""


def _assert_no_sar_tipping_off_text(text: str, *, field_label: str) -> None:
    for pat in _SAR_TIPPING_OFF_PATTERNS:
        if pat.search(text):
            raise TippingOffViolationError(
                f"31 U.S.C. § 5318(g)(2) tipping-off violation blocked in Section 314(b) field "
                f"'{field_label}': text reveals SAR existence or SAR disposition intent"
            )


def compute_blinded_314b_subject_token(
    bilateral_channel_key: bytes,
    *,
    identifier_kind: SubjectIdentifierKind,
    identifier_value: str,
) -> str:
    """Compute a post-quantum-safe (`Q=2` HMAC-SHA256) bilateral Section 314(b) subject intersection token."""
    if not isinstance(bilateral_channel_key, (bytes, bytearray)) or len(bilateral_channel_key) < 32:
        raise InterbankProtocolError(
            "bilateral_channel_key must be at least 32 bytes (256-bit minimum entropy for Q=2 HMAC-SHA256)"
        )
    raw = identifier_value.strip()
    if not raw:
        raise InterbankProtocolError("identifier_value must be non-empty")
    if identifier_kind == "WALLET_ADDRESS" and raw.lower().startswith("0x"):
        norm = raw.lower()
    else:
        norm = re.sub(r"\s+", " ", raw).upper()
    msg = SECTION_314B_PSI_DOMAIN + b"\x00" + canonical_json({"kind": identifier_kind, "value": norm})
    return hmac.new(bytes(bilateral_channel_key), msg, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class Section314bParticipantCert:
    """FinCEN Section 314(b) participating financial institution registration & public-key anchor."""

    institution_id: str
    institution_name: str
    fincen_314b_notice_id: str
    valid_from_utc: str
    expires_at_utc: str
    public_key_pem: str
    cert_digest: str

    @classmethod
    def create(
        cls,
        *,
        institution_id: str,
        institution_name: str,
        fincen_314b_notice_id: str,
        valid_from_utc: str,
        expires_at_utc: str,
        public_key_pem: bytes | str,
    ) -> Section314bParticipantCert:
        vf_dt = parse_utc_timestamp(valid_from_utc)
        ex_dt = parse_utc_timestamp(expires_at_utc)
        if ex_dt <= vf_dt:
            raise InterbankProtocolError("Section 314(b) expires_at_utc must be strictly after valid_from_utc")
        pem_str = (
            public_key_pem.decode("utf-8") if isinstance(public_key_pem, (bytes, bytearray)) else str(public_key_pem)
        ).strip()
        if "PRIVATE KEY" in pem_str or "BEGIN PUBLIC KEY" not in pem_str:
            raise InterbankProtocolError("Section314bParticipantCert requires strictly a PUBLIC KEY PEM")
        body = {
            "institution_id": institution_id.strip(),
            "institution_name": institution_name.strip(),
            "fincen_314b_notice_id": fincen_314b_notice_id.strip(),
            "valid_from_utc": vf_dt.isoformat().replace("+00:00", "Z"),
            "expires_at_utc": ex_dt.isoformat().replace("+00:00", "Z"),
            "public_key_pem": pem_str,
        }
        if not body["institution_id"] or not body["institution_name"] or not body["fincen_314b_notice_id"]:
            raise InterbankProtocolError("institution_id, institution_name, and fincen_314b_notice_id are required")
        digest = canonical_digest(body, domain=SECTION_314B_CERT_DOMAIN)
        return cls(cert_digest=digest, **body)

    def body_dict(self) -> dict[str, str]:
        return {
            "institution_id": self.institution_id,
            "institution_name": self.institution_name,
            "fincen_314b_notice_id": self.fincen_314b_notice_id,
            "valid_from_utc": self.valid_from_utc,
            "expires_at_utc": self.expires_at_utc,
            "public_key_pem": self.public_key_pem,
        }

    def to_dict(self) -> dict[str, str]:
        out = self.body_dict()
        out["cert_digest"] = self.cert_digest
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Section314bParticipantCert:
        obj = cls(
            institution_id=str(data["institution_id"]),
            institution_name=str(data["institution_name"]),
            fincen_314b_notice_id=str(data["fincen_314b_notice_id"]),
            valid_from_utc=str(data["valid_from_utc"]),
            expires_at_utc=str(data["expires_at_utc"]),
            public_key_pem=str(data["public_key_pem"]),
            cert_digest=str(data["cert_digest"]),
        )
        recomputed = canonical_digest(obj.body_dict(), domain=SECTION_314B_CERT_DOMAIN)
        if obj.cert_digest != recomputed:
            raise InterbankProtocolError("Section314bParticipantCert digest mismatch")
        if "PRIVATE KEY" in obj.public_key_pem:
            raise InterbankProtocolError("Private key forbidden in Section314bParticipantCert")
        return obj

    def is_active_at(self, at_utc: str | datetime) -> bool:
        dt = parse_utc_timestamp(at_utc) if isinstance(at_utc, str) else at_utc.astimezone(UTC)
        vf = parse_utc_timestamp(self.valid_from_utc)
        ex = parse_utc_timestamp(self.expires_at_utc)
        return vf <= dt < ex


@dataclass(frozen=True)
class Section314bInquiry:
    """Signed Section 314(b) blinded collaborative risk inquiry (zero plaintext PII, zero SAR tipping-off)."""

    protocol_version: str
    inquiry_id: str
    issued_at_utc: str
    requester_institution_id: str
    requester_notice_id: str
    responder_institution_id: str
    purpose: Section314bPurpose
    blinded_subject_tokens: tuple[str, ...]
    typology_indicators: tuple[str, ...]
    risk_summary: str
    inquiry_digest: str
    signature: dict[str, str]

    def body_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "issued_at_utc": self.issued_at_utc,
            "requester_institution_id": self.requester_institution_id,
            "requester_notice_id": self.requester_notice_id,
            "responder_institution_id": self.responder_institution_id,
            "purpose": self.purpose,
            "blinded_subject_tokens": list(self.blinded_subject_tokens),
            "typology_indicators": list(self.typology_indicators),
            "risk_summary": self.risk_summary,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["inquiry_id"] = self.inquiry_id
        out["inquiry_digest"] = self.inquiry_digest
        out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Section314bInquiry:
        raw_sig = data.get("signature")
        if not isinstance(raw_sig, Mapping):
            raise InterbankProtocolError("Section314bInquiry missing signature object")
        return cls(
            protocol_version=str(data["protocol_version"]),
            inquiry_id=str(data["inquiry_id"]),
            issued_at_utc=str(data["issued_at_utc"]),
            requester_institution_id=str(data["requester_institution_id"]),
            requester_notice_id=str(data["requester_notice_id"]),
            responder_institution_id=str(data["responder_institution_id"]),
            purpose="AML_TERRORIST_FINANCING_OR_SPECIFIED_FRAUD",
            blinded_subject_tokens=tuple(str(t) for t in (data.get("blinded_subject_tokens") or ())),
            typology_indicators=tuple(str(t) for t in (data.get("typology_indicators") or ())),
            risk_summary=str(data.get("risk_summary") or ""),
            inquiry_digest=str(data["inquiry_digest"]),
            signature={str(k): str(v) for k, v in raw_sig.items()},
        )


@dataclass(frozen=True)
class Section314bResponse:
    """Signed Section 314(b) safe-harbor response bound to inquiry_digest & SECTION_314B_PARTNER proof."""

    protocol_version: str
    response_id: str
    issued_at_utc: str
    inquiry_id: str
    inquiry_digest: str
    responder_institution_id: str
    responder_notice_id: str
    matched_subject_tokens: tuple[str, ...]
    corroborated_typologies: tuple[str, ...]
    corroborated_volume_by_currency: dict[str, str]
    response_summary: str
    selective_disclosure_proof: dict[str, Any] | None
    response_digest: str
    signature: dict[str, str]

    def body_dict(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "issued_at_utc": self.issued_at_utc,
            "inquiry_id": self.inquiry_id,
            "inquiry_digest": self.inquiry_digest,
            "responder_institution_id": self.responder_institution_id,
            "responder_notice_id": self.responder_notice_id,
            "matched_subject_tokens": list(self.matched_subject_tokens),
            "corroborated_typologies": list(self.corroborated_typologies),
            "corroborated_volume_by_currency": {
                k: str(v) for k, v in sorted(self.corroborated_volume_by_currency.items())
            },
            "response_summary": self.response_summary,
            "selective_disclosure_proof": self.selective_disclosure_proof,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["response_id"] = self.response_id
        out["response_digest"] = self.response_digest
        out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Section314bResponse:
        raw_sig = data.get("signature")
        if not isinstance(raw_sig, Mapping):
            raise InterbankProtocolError("Section314bResponse missing signature object")
        raw_vols = data.get("corroborated_volume_by_currency") or {}
        raw_sd = data.get("selective_disclosure_proof")
        return cls(
            protocol_version=str(data["protocol_version"]),
            response_id=str(data["response_id"]),
            issued_at_utc=str(data["issued_at_utc"]),
            inquiry_id=str(data["inquiry_id"]),
            inquiry_digest=str(data["inquiry_digest"]),
            responder_institution_id=str(data["responder_institution_id"]),
            responder_notice_id=str(data["responder_notice_id"]),
            matched_subject_tokens=tuple(str(t) for t in (data.get("matched_subject_tokens") or ())),
            corroborated_typologies=tuple(str(t) for t in (data.get("corroborated_typologies") or ())),
            corroborated_volume_by_currency={str(k): str(v) for k, v in dict(raw_vols).items()},
            response_summary=str(data.get("response_summary") or ""),
            selective_disclosure_proof=dict(raw_sd) if isinstance(raw_sd, Mapping) else None,
            response_digest=str(data["response_digest"]),
            signature={str(k): str(v) for k, v in raw_sig.items()},
        )


def create_314b_inquiry(
    *,
    requester_cert: Section314bParticipantCert,
    requester_signer: AnySigner,
    responder_institution_id: str,
    blinded_subject_tokens: Sequence[str],
    typology_indicators: Sequence[str],
    risk_summary: str,
    issued_at_utc: str | None = None,
) -> Section314bInquiry:
    """Create and sign a zero-PII, zero-SAR-tipping-off Section 314(b) bilateral inquiry."""
    ts = parse_utc_timestamp(issued_at_utc).isoformat().replace("+00:00", "Z") if issued_at_utc else datetime.now(UTC).isoformat().replace("+00:00", "Z")
    if not requester_cert.is_active_at(ts):
        raise InterbankProtocolError(
            f"Requester '{requester_cert.institution_id}' FinCEN Section 314(b) registration "
            f"({requester_cert.fincen_314b_notice_id}) is expired or inactive at {ts}"
        )
    if not blinded_subject_tokens:
        raise InterbankProtocolError("Section 314(b) inquiry requires at least one blinded subject token")
    for tok in blinded_subject_tokens:
        if len(tok) != 64 or any(c not in "0123456789abcdef" for c in tok):
            raise InterbankProtocolError(f"Blinded subject token must be 64 lowercase hex chars, got {tok!r}")
    _assert_no_sar_tipping_off_text(risk_summary, field_label="risk_summary")
    for ind in typology_indicators:
        _assert_no_sar_tipping_off_text(ind, field_label="typology_indicators")

    body: dict[str, Any] = {
        "protocol_version": SECTION_314B_PROTOCOL_VERSION,
        "issued_at_utc": ts,
        "requester_institution_id": requester_cert.institution_id,
        "requester_notice_id": requester_cert.fincen_314b_notice_id,
        "responder_institution_id": responder_institution_id.strip(),
        "purpose": "AML_TERRORIST_FINANCING_OR_SPECIFIED_FRAUD",
        "blinded_subject_tokens": sorted(set(blinded_subject_tokens)),
        "typology_indicators": sorted({t.strip().upper() for t in typology_indicators if t.strip()}),
        "risk_summary": risk_summary.strip(),
    }
    digest = canonical_digest(body, domain=SECTION_314B_INQUIRY_DOMAIN)
    inq_id = uuid7_from_digest(ts, digest)
    sig = serialize_signature_envelope(requester_signer, SECTION_314B_SIG_DOMAIN, digest)
    return Section314bInquiry(
        protocol_version=SECTION_314B_PROTOCOL_VERSION,
        inquiry_id=inq_id,
        issued_at_utc=ts,
        requester_institution_id=requester_cert.institution_id,
        requester_notice_id=requester_cert.fincen_314b_notice_id,
        responder_institution_id=responder_institution_id.strip(),
        purpose="AML_TERRORIST_FINANCING_OR_SPECIFIED_FRAUD",
        blinded_subject_tokens=tuple(body["blinded_subject_tokens"]),
        typology_indicators=tuple(body["typology_indicators"]),
        risk_summary=body["risk_summary"],
        inquiry_digest=digest,
        signature=sig,
    )


def create_314b_response(
    *,
    inquiry: Section314bInquiry,
    responder_cert: Section314bParticipantCert,
    responder_signer: AnySigner,
    matched_subject_tokens: Sequence[str],
    corroborated_typologies: Sequence[str],
    corroborated_volume_by_currency: Mapping[str, str],
    response_summary: str,
    selective_disclosure_proof: SelectiveDisclosureProof | None = None,
    issued_at_utc: str | None = None,
) -> Section314bResponse:
    """Create and sign a Section 314(b) response enforcing SECTION_314B_PARTNER audience & zero SAR tipping-off."""
    ts = parse_utc_timestamp(issued_at_utc).isoformat().replace("+00:00", "Z") if issued_at_utc else datetime.now(UTC).isoformat().replace("+00:00", "Z")
    if not responder_cert.is_active_at(ts):
        raise InterbankProtocolError(
            f"Responder '{responder_cert.institution_id}' FinCEN Section 314(b) registration "
            f"({responder_cert.fincen_314b_notice_id}) is expired or inactive at {ts}"
        )
    if responder_cert.institution_id != inquiry.responder_institution_id:
        raise InterbankProtocolError(
            f"Responder institution_id '{responder_cert.institution_id}' does not match inquiry target "
            f"'{inquiry.responder_institution_id}'"
        )
    if not set(matched_subject_tokens).issubset(set(inquiry.blinded_subject_tokens)):
        raise InterbankProtocolError("matched_subject_tokens must be a subset of inquiry blinded_subject_tokens")
    _assert_no_sar_tipping_off_text(response_summary, field_label="response_summary")
    for typ in corroborated_typologies:
        _assert_no_sar_tipping_off_text(typ, field_label="corroborated_typologies")

    norm_vols: dict[str, str] = {}
    for ccy, amt in sorted(corroborated_volume_by_currency.items()):
        c_up = ccy.strip().upper()
        if not _ISO_CCY_RE.fullmatch(c_up):
            raise InterbankProtocolError(f"Invalid currency in corroborated_volume_by_currency: {ccy!r}")
        norm_vols[c_up] = decimal_string(parse_positive_money(str(amt)))

    sd_dict: dict[str, Any] | None = None
    if selective_disclosure_proof is not None:
        ok_sd, sd_errs = verify_selective_disclosure(
            selective_disclosure_proof,
            expected_audience="SECTION_314B_PARTNER",
        )
        if not ok_sd:
            raise TippingOffViolationError(
                f"Attached SelectiveDisclosureProof rejected under SECTION_314B_PARTNER policy: {'; '.join(sd_errs)}"
            )
        sd_dict = selective_disclosure_proof.to_dict()

    body: dict[str, Any] = {
        "protocol_version": SECTION_314B_PROTOCOL_VERSION,
        "issued_at_utc": ts,
        "inquiry_id": inquiry.inquiry_id,
        "inquiry_digest": inquiry.inquiry_digest,
        "responder_institution_id": responder_cert.institution_id,
        "responder_notice_id": responder_cert.fincen_314b_notice_id,
        "matched_subject_tokens": sorted(set(matched_subject_tokens)),
        "corroborated_typologies": sorted({t.strip().upper() for t in corroborated_typologies if t.strip()}),
        "corroborated_volume_by_currency": norm_vols,
        "response_summary": response_summary.strip(),
        "selective_disclosure_proof": sd_dict,
    }
    digest = canonical_digest(body, domain=SECTION_314B_RESPONSE_DOMAIN)
    resp_id = uuid7_from_digest(ts, digest)
    sig = serialize_signature_envelope(responder_signer, SECTION_314B_SIG_DOMAIN, digest)
    return Section314bResponse(
        protocol_version=SECTION_314B_PROTOCOL_VERSION,
        response_id=resp_id,
        issued_at_utc=ts,
        inquiry_id=inquiry.inquiry_id,
        inquiry_digest=inquiry.inquiry_digest,
        responder_institution_id=responder_cert.institution_id,
        responder_notice_id=responder_cert.fincen_314b_notice_id,
        matched_subject_tokens=tuple(body["matched_subject_tokens"]),
        corroborated_typologies=tuple(body["corroborated_typologies"]),
        corroborated_volume_by_currency=norm_vols,
        response_summary=body["response_summary"],
        selective_disclosure_proof=sd_dict,
        response_digest=digest,
        signature=sig,
    )


def verify_314b_exchange(
    inquiry: Section314bInquiry | Mapping[str, Any],
    response: Section314bResponse | Mapping[str, Any] | None,
    *,
    requester_cert: Section314bParticipantCert | Mapping[str, Any],
    responder_cert: Section314bParticipantCert | Mapping[str, Any],
    log_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify a signed bilateral Section 314(b) exchange (registration, signatures, 0 tipping-off)."""
    errors: list[str] = []
    try:
        inq = inquiry if isinstance(inquiry, Section314bInquiry) else Section314bInquiry.from_dict(inquiry)
        req_c = (
            requester_cert
            if isinstance(requester_cert, Section314bParticipantCert)
            else Section314bParticipantCert.from_dict(requester_cert)
        )
        res_c = (
            responder_cert
            if isinstance(responder_cert, Section314bParticipantCert)
            else Section314bParticipantCert.from_dict(responder_cert)
        )
    except Exception as exc:
        return False, [f"Malformed Section 314(b) exchange object: {exc}"]

    if inq.protocol_version != SECTION_314B_PROTOCOL_VERSION:
        errors.append(f"Unsupported inquiry protocol_version {inq.protocol_version!r}")
    if not req_c.is_active_at(inq.issued_at_utc):
        errors.append(
            f"Requester Section 314(b) registration {req_c.fincen_314b_notice_id} expired/inactive at {inq.issued_at_utc}"
        )
    if inq.requester_institution_id != req_c.institution_id or inq.requester_notice_id != req_c.fincen_314b_notice_id:
        errors.append("Inquiry requester identity/notice_id diverges from requester_cert")

    recomputed_inq = canonical_digest(inq.body_dict(), domain=SECTION_314B_INQUIRY_DOMAIN)
    if recomputed_inq != inq.inquiry_digest:
        errors.append("Section 314(b) inquiry_digest mismatch (tampered inquiry)")
    ok_isig, err_isig = verify_any_signature_envelope(
        req_c.public_key_pem.encode("utf-8"),
        SECTION_314B_SIG_DOMAIN,
        recomputed_inq,
        inq.signature,
    )
    if not ok_isig or inq.signature.get("signed_digest") != recomputed_inq:
        errors.append(f"Section 314(b) inquiry signature invalid: {err_isig or 'signed_digest mismatch'}")
    try:
        _assert_no_sar_tipping_off_text(inq.risk_summary, field_label="inquiry.risk_summary")
    except TippingOffViolationError as exc:
        errors.append(str(exc))

    if response is not None:
        try:
            resp = (
                response
                if isinstance(response, Section314bResponse)
                else Section314bResponse.from_dict(response)
            )
        except Exception as exc:
            errors.append(f"Malformed Section 314(b) response: {exc}")
            return False, errors

        if resp.protocol_version != SECTION_314B_PROTOCOL_VERSION:
            errors.append(f"Unsupported response protocol_version {resp.protocol_version!r}")
        if not res_c.is_active_at(resp.issued_at_utc):
            errors.append(
                f"Responder Section 314(b) registration {res_c.fincen_314b_notice_id} expired/inactive at {resp.issued_at_utc}"
            )
        if resp.inquiry_digest != recomputed_inq or resp.inquiry_id != inq.inquiry_id:
            errors.append("Section 314(b) response is not cryptographically bound to inquiry_digest")
        if not set(resp.matched_subject_tokens).issubset(set(inq.blinded_subject_tokens)):
            errors.append("Response matched_subject_tokens contains tokens absent from inquiry")

        recomputed_resp = canonical_digest(resp.body_dict(), domain=SECTION_314B_RESPONSE_DOMAIN)
        if recomputed_resp != resp.response_digest:
            errors.append("Section 314(b) response_digest mismatch (tampered response)")
        ok_rsig, err_rsig = verify_any_signature_envelope(
            res_c.public_key_pem.encode("utf-8"),
            SECTION_314B_SIG_DOMAIN,
            recomputed_resp,
            resp.signature,
        )
        if not ok_rsig or resp.signature.get("signed_digest") != recomputed_resp:
            errors.append(f"Section 314(b) response signature invalid: {err_rsig or 'signed_digest mismatch'}")
        try:
            _assert_no_sar_tipping_off_text(resp.response_summary, field_label="response.response_summary")
        except TippingOffViolationError as exc:
            errors.append(str(exc))

        if resp.selective_disclosure_proof is not None:
            try:
                sd_obj = SelectiveDisclosureProof.from_dict(resp.selective_disclosure_proof)
                ok_sd, sd_errs = verify_selective_disclosure(
                    sd_obj,
                    log_public_key_pem=log_public_key_pem,
                    expected_audience="SECTION_314B_PARTNER",
                )
                if not ok_sd:
                    for se in sd_errs:
                        errors.append(f"Section 314(b) selective disclosure invalid: {se}")
            except Exception as exc:
                errors.append(f"Malformed attached selective disclosure proof: {exc}")

    return len(errors) == 0, errors


# ── 31 CFR § 1010.410(f) & GENIUS Act / FATF Rec. 16 IVMS101 Travel Rule Prover ──


class IVMS101TransmittalRecord(BaseModel):
    """Exact-decimal IVMS101 / 31 CFR § 1010.410(f) transmittal order metadata record."""

    model_config = ConfigDict(extra="forbid")

    tx_id: str = Field(min_length=1, max_length=128)
    rail: TravelRuleRail = "ISO20022_PACS008"
    amount: str = Field(min_length=1, max_length=64)
    currency: str = Field(default="USD", min_length=3, max_length=5)
    execution_date_utc: str = Field(min_length=1, max_length=64)

    originator_name: str = ""
    originator_account_or_wallet: str = ""
    originator_address: str = ""
    originator_fi_id: str = ""

    beneficiary_name: str = ""
    beneficiary_account_or_wallet: str = ""
    beneficiary_address: str = ""
    beneficiary_fi_id: str = ""

    is_unhosted_wallet: bool = False
    issuer_freeze_capable: bool | None = None
    sanctions_screened: bool = True

    @field_validator("amount", mode="before")
    @classmethod
    def _reject_float_amount(cls, v: Any) -> str:
        if isinstance(v, (float, bool)):
            raise ValueError("Binary float/bool amount rejected fail-closed in IVMS101TransmittalRecord")
        return decimal_string(parse_positive_money(str(v)))

    @field_validator("currency")
    @classmethod
    def _validate_currency(cls, v: str) -> str:
        up = v.strip().upper()
        if not _ISO_CCY_RE.fullmatch(up):
            raise ValueError(f"Invalid ISO/token currency: {v!r}")
        return up

    @field_validator("execution_date_utc")
    @classmethod
    def _validate_exec_date(cls, v: str) -> str:
        return parse_utc_timestamp(v).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class TravelRuleViolation:
    """Deterministic statutory Travel Rule or GENIUS Act transmittal defect."""

    code: str
    tx_id: str
    citation: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "tx_id": self.tx_id,
            "citation": self.citation,
            "message": self.message,
        }


@dataclass(frozen=True)
class TravelRuleComplianceCertificate:
    """Cryptographically signable 31 CFR § 1010.410(f) / IVMS101 Travel Rule audit certificate."""

    certificate_version: str
    regulatory_profile: TravelRuleProfile
    threshold_usd: str
    audited_at_utc: str
    total_records_audited: int
    in_scope_transmittal_count: int
    compliant_in_scope_count: int
    status: Literal["VERIFIED", "FAILED"]
    ledger_digest: str | None
    violations: tuple[TravelRuleViolation, ...]
    certificate_digest: str
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "certificate_version": self.certificate_version,
            "regulatory_profile": self.regulatory_profile,
            "threshold_usd": self.threshold_usd,
            "audited_at_utc": self.audited_at_utc,
            "total_records_audited": self.total_records_audited,
            "in_scope_transmittal_count": self.in_scope_transmittal_count,
            "compliant_in_scope_count": self.compliant_in_scope_count,
            "status": self.status,
            "ledger_digest": self.ledger_digest,
            "violations": [v.to_dict() for v in self.violations],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["certificate_digest"] = self.certificate_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out


def _is_pseudonymous_or_empty_name(name: str) -> bool:
    norm = re.sub(r"\s+", " ", name.strip()).upper()
    if norm in _FORBIDDEN_PSEUDONYMS or len(norm) < 2:
        return True
    if _HEX_WALLET_RE.fullmatch(norm) or _DIGITS_ONLY_RE.fullmatch(norm):
        return True
    return False


def _to_usd_amount(
    amount: Decimal,
    currency: str,
    fx_rates_to_usd: Mapping[str, str] | None,
) -> Decimal | None:
    if currency in _DEFAULT_STABLECOIN_PARITY_FX:
        return amount * Decimal(_DEFAULT_STABLECOIN_PARITY_FX[currency])
    if fx_rates_to_usd and currency in fx_rates_to_usd:
        return amount * Decimal(str(fx_rates_to_usd[currency]))
    return None


def audit_travel_rule_ivms101(
    records: Sequence[IVMS101TransmittalRecord | Mapping[str, Any]],
    *,
    ledger: CanonicalLedger | None = None,
    regulatory_profile: TravelRuleProfile = "US_FINCEN_31_CFR_1010_410F_3000",
    fx_rates_to_usd: Mapping[str, str] | None = None,
    signer: AnySigner | None = None,
    audited_at_utc: str | None = None,
) -> TravelRuleComplianceCertificate:
    """Audit transmittal orders against 31 CFR § 1010.410(f) / FATF Rec. 16 IVMS101 & GENIUS Act rules."""
    ts = parse_utc_timestamp(audited_at_utc).isoformat().replace("+00:00", "Z") if audited_at_utc else datetime.now(UTC).isoformat().replace("+00:00", "Z")
    threshold = Decimal("3000.00") if regulatory_profile == "US_FINCEN_31_CFR_1010_410F_3000" else Decimal("1000.00")
    citation = (
        "31 CFR § 1010.410(f) / Pub. L. 119-27"
        if regulatory_profile == "US_FINCEN_31_CFR_1010_410F_3000"
        else "FATF Recommendation 16 / IVMS101"
    )

    parsed: list[IVMS101TransmittalRecord] = [
        r if isinstance(r, IVMS101TransmittalRecord) else IVMS101TransmittalRecord.model_validate(dict(r))
        for r in records
    ]
    violations: list[TravelRuleViolation] = []
    seen_tx_ids: set[str] = set()
    in_scope = 0
    compliant_in_scope = 0

    for rec in parsed:
        if rec.tx_id in seen_tx_ids:
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_DUPLICATE_TX_ID",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message=f"Duplicate IVMS101 transmittal record for tx_id '{rec.tx_id}'",
                )
            )
            continue
        seen_tx_ids.add(rec.tx_id)

        amt_dec = Decimal(rec.amount)
        usd_eq = _to_usd_amount(amt_dec, rec.currency, fx_rates_to_usd)
        if usd_eq is None:
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_MISSING_FX_RATE",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message=f"Cannot compute USD Travel Rule threshold for unmapped currency '{rec.currency}'",
                )
            )
            continue

        # Ledger parity check when CanonicalLedger is supplied
        if ledger is not None:
            l_tx = ledger.transactions.get(rec.tx_id)
            if l_tx is None:
                violations.append(
                    TravelRuleViolation(
                        code="TRAVEL_RULE_LEDGER_TX_MISSING",
                        tx_id=rec.tx_id,
                        citation=citation,
                        message=f"IVMS101 record references tx_id '{rec.tx_id}' absent from CanonicalLedger",
                    )
                )
            elif l_tx.currency != rec.currency or Decimal(l_tx.amount) != amt_dec:
                violations.append(
                    TravelRuleViolation(
                        code="TRAVEL_RULE_LEDGER_AMOUNT_MISMATCH",
                        tx_id=rec.tx_id,
                        citation=citation,
                        message=(
                            f"IVMS101 amount/currency ({rec.currency} {rec.amount}) diverges from "
                            f"CanonicalLedger ({l_tx.currency} {l_tx.amount})"
                        ),
                    )
                )

        if usd_eq < threshold:
            continue

        in_scope += 1
        rec_viols_start = len(violations)

        if _is_pseudonymous_or_empty_name(rec.originator_name):
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_PSEUDONYM_OR_MISSING_ORIGINATOR_NAME",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message=(
                        f"Transmittal >= ${decimal_string(threshold)} requires originator true legal name "
                        f"(pseudonym/blank/wallet-hex {rec.originator_name!r} prohibited)"
                    ),
                )
            )
        if not rec.originator_account_or_wallet.strip():
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_MISSING_ORIGINATOR_ACCOUNT",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message="Originator account number or wallet address is mandatory",
                )
            )
        address_required = not (
            regulatory_profile == "US_FINCEN_31_CFR_1010_410F_3000" and rec.rail == "FEDWIRE_LEGACY"
        )
        if address_required and len(rec.originator_address.strip()) < 5:
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_MISSING_ORIGINATOR_ADDRESS",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message=f"Originator physical address is mandatory on rail '{rec.rail}'",
                )
            )
        if not rec.originator_fi_id.strip():
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_MISSING_ORIGINATOR_FI",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message="Originator/transmittor financial institution or VASP identifier is mandatory",
                )
            )
        if not rec.is_unhosted_wallet and not rec.beneficiary_fi_id.strip():
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_MISSING_BENEFICIARY_FI",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message="Recipient financial institution or VASP identifier is mandatory for hosted transmittals",
                )
            )
        if rec.is_unhosted_wallet and _is_pseudonymous_or_empty_name(rec.beneficiary_name):
            violations.append(
                TravelRuleViolation(
                    code="TRAVEL_RULE_UNHOSTED_WALLET_REQUIRES_BENEFICIARY_KYC",
                    tx_id=rec.tx_id,
                    citation=citation,
                    message="Unhosted/self-custodied wallet transmittal >= threshold requires verified beneficiary true name",
                )
            )
        if rec.rail in ("STABLECOIN_USDC", "STABLECOIN_PYUSD"):
            if rec.issuer_freeze_capable is not True or not rec.sanctions_screened:
                violations.append(
                    TravelRuleViolation(
                        code="GENIUS_ACT_FREEZE_OR_SANCTIONS_CONTROL_FAILED",
                        tx_id=rec.tx_id,
                        citation="GENIUS Act Pub. L. 119-27 § 4(a) / OFAC",
                        message="Payment stablecoin transmittal requires explicit issuer_freeze_capable=True and active OFAC screening",
                    )
                )

        if len(violations) == rec_viols_start:
            compliant_in_scope += 1

    # Fail-closed coverage check: every eligible ledger transfer >= threshold must have an IVMS101 record
    if ledger is not None:
        for tx_id, tx in sorted(ledger.transactions.items()):
            elig, _ = ledger.eligibility(tx_id)
            if not elig or tx.event_type != "TRANSFER":
                continue
            l_usd = _to_usd_amount(Decimal(tx.amount), tx.currency, fx_rates_to_usd)
            if l_usd is not None and l_usd >= threshold and tx_id not in seen_tx_ids:
                violations.append(
                    TravelRuleViolation(
                        code="TRAVEL_RULE_UNCOVERED_LEDGER_TRANSFER",
                        tx_id=tx_id,
                        citation=citation,
                        message=(
                            f"Eligible ledger transfer '{tx_id}' ({tx.currency} {tx.amount} >= ${decimal_string(threshold)}) "
                            "is missing a Travel Rule IVMS101 transmittal record"
                        ),
                    )
                )

    status: Literal["VERIFIED", "FAILED"] = "VERIFIED" if not violations else "FAILED"
    led_digest = ledger.ledger_digest() if ledger is not None else None
    body: dict[str, Any] = {
        "certificate_version": TRAVEL_RULE_VERSION,
        "regulatory_profile": regulatory_profile,
        "threshold_usd": decimal_string(threshold),
        "audited_at_utc": ts,
        "total_records_audited": len(parsed),
        "in_scope_transmittal_count": in_scope,
        "compliant_in_scope_count": compliant_in_scope,
        "status": status,
        "ledger_digest": led_digest,
        "violations": [v.to_dict() for v in violations],
    }
    cert_digest = canonical_digest(body, domain=TRAVEL_RULE_CERT_DOMAIN)
    sig_env: dict[str, str] | None = (
        serialize_signature_envelope(signer, TRAVEL_RULE_SIG_DOMAIN, cert_digest)
        if signer is not None
        else None
    )
    return TravelRuleComplianceCertificate(
        certificate_version=TRAVEL_RULE_VERSION,
        regulatory_profile=regulatory_profile,
        threshold_usd=decimal_string(threshold),
        audited_at_utc=ts,
        total_records_audited=len(parsed),
        in_scope_transmittal_count=in_scope,
        compliant_in_scope_count=compliant_in_scope,
        status=status,
        ledger_digest=led_digest,
        violations=tuple(violations),
        certificate_digest=cert_digest,
        signature=sig_env,
    )


def verify_travel_rule_certificate(
    cert: TravelRuleComplianceCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Verify RFC-8785 digest integrity, status consistency, and optional signature of a Travel Rule certificate."""
    errors: list[str] = []
    if isinstance(cert, TravelRuleComplianceCertificate):
        body = cert.body_dict()
        claimed = cert.certificate_digest
        sig = cert.signature
    elif isinstance(cert, Mapping):
        body = {k: v for k, v in cert.items() if k not in ("certificate_digest", "signature")}
        claimed = str(cert.get("certificate_digest") or "")
        raw_sig = cert.get("signature")
        sig = dict(raw_sig) if isinstance(raw_sig, Mapping) else None
    else:
        return False, ["TravelRuleComplianceCertificate must be an object or mapping"]

    if body.get("certificate_version") != TRAVEL_RULE_VERSION:
        errors.append(f"Unsupported TravelRule certificate_version {body.get('certificate_version')!r}")
    recomputed = canonical_digest(body, domain=TRAVEL_RULE_CERT_DOMAIN)
    if recomputed != claimed:
        errors.append("TravelRuleComplianceCertificate digest mismatch")
    viols = body.get("violations")
    if isinstance(viols, list):
        expected_status = "VERIFIED" if len(viols) == 0 else "FAILED"
        if body.get("status") != expected_status:
            errors.append(f"TravelRule status {body.get('status')!r} contradicts violation count ({len(viols)})")
    if sig is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed TravelRuleComplianceCertificate")
        else:
            ok_s, err_s = verify_any_signature_envelope(
                public_key_pem,
                TRAVEL_RULE_SIG_DOMAIN,
                recomputed,
                sig,
            )
            if not ok_s or sig.get("signed_digest") != recomputed:
                errors.append(f"TravelRuleComplianceCertificate signature invalid: {err_s or 'signed_digest mismatch'}")
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied, but TravelRuleComplianceCertificate is unsigned")
    return len(errors) == 0, errors
