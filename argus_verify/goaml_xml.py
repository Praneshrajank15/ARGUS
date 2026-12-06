"""UNODC goAML 5.0 / EU AMLR (Regulation (EU) 2024/1624 Art. 69) STR XML Compiler & Validator.

Pure Python stdlib `xml.etree.ElementTree` implementation (zero extra dependencies, zero LLM calls):
  - Compiles verified `ProposedInvestigation` + pinned `CanonicalLedger` into canonical UNODC
    `goAML` 5.0 `<report>` XML for European / FATF FIUs (EU AMLA, FIU Germany, Tracfin, FIU-NL,
    FINTRAC, and 70+ goAML jurisdictions).
  - Preserves exact `Decimal` transaction amounts without IEEE-754 float drift, lossless IBANs,
    and lossless 42-character EVM (`0x...`) / Bech32 digital-asset wallet addresses.
  - Enforces strict fail-closed XXE/DTD rejection (`<!DOCTYPE` / `<!ENTITY`) and non-placeholder
    `rentity_id` / reporting-entity submission readiness (`GOAML_SUBMISSION_READY`).
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal

from .canonical import canonical_digest, decimal_string, exact_sum, parse_utc_timestamp, sha256_hex
from .fincen_xml import is_digital_wallet_address
from .ledger import CanonicalLedger
from .proposer import ProposedInvestigation

GOAML_STR_DIGEST_DOMAIN: bytes = b"argus.goaml.str.v1"
GOAML_SCHEMA_VERSION: str = "5.0"
EU_AMLR_CITATION: str = "Regulation (EU) 2024/1624 (AMLR Art. 69) / UNODC goAML 5.0 STR"

GoAMLFilingReadiness = Literal["GOAML_SUBMISSION_READY", "DRAFT_PLACEHOLDER_RENTITY"]

_TRUNCATED_EVM_RE = re.compile(r"^0[xX][0-9a-fA-F]{38}$")
_RENTITY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_COUNTRY_ISO2_RE = re.compile(r"^[A-Z]{2}$")
_CCY_ISO3_RE = re.compile(r"^[A-Z]{3,5}$")
_PLACEHOLDER_RENTITY_IDS: frozenset[str] = frozenset({
    "0",
    "000",
    "0000",
    "00000",
    "000000",
    "000000000",
    "DRAFT",
    "UNFILED",
    "TEST",
})
_PLACEHOLDER_NAME_MARKERS: tuple[str, ...] = ("ARGUS DRAFT", "(UNFILED)", "PLACEHOLDER")

AMLA_OBLIGED_SECTORS: frozenset[str] = frozenset({
    "CREDIT_INSTITUTION",
    "PAYMENT_INSTITUTION",
    "CASP_MICA",
    "E_MONEY_INSTITUTION",
    "OTHER_OBLIGED_ENTITY",
})

TYPOLOGY_TO_GOAML_INDICATORS: dict[str, str] = {
    "STRUCTURING": "STR_STRUCTURING",
    "SMURFING": "STR_STRUCTURING",
    "FAN-IN": "STR_STRUCTURING",
    "FAN_IN": "STR_STRUCTURING",
    "LAYERING": "STR_LAYERING",
    "FAN-OUT": "STR_LAYERING",
    "FAN_OUT": "STR_LAYERING",
    "CYCLE": "STR_LAYERING",
    "SCATTER-GATHER": "STR_LAYERING",
    "GATHER-SCATTER": "STR_LAYERING",
    "GATHER_SCATTER": "STR_LAYERING",
    "WIRE_FRAUD": "STR_WIRE_FRAUD",
    "TERRORIST_FINANCING": "STR_TERRORIST_FINANCING",
    "CRYPTO_MIXING": "STR_CRYPTO_ANONYMITY",
    "STABLECOIN_LAYERING": "STR_CRYPTO_LAYERING",
    "OTHER_SUSPICIOUS": "STR_OTHER_SUSPICIOUS",
}


def _reject_goaml_float(raw: str) -> Any:
    raise ValueError(
        f"Binary IEEE-754 float {raw!r} rejected in GoAMLReportingEntityConfig: encode numeric strings explicitly"
    )


def _is_placeholder_rentity_id(raw_id: str | None) -> bool:
    clean = (raw_id or "").strip()
    if not clean or not _RENTITY_ID_RE.fullmatch(clean):
        return True
    upper = clean.upper()
    if upper in _PLACEHOLDER_RENTITY_IDS:
        return True
    if clean.isdigit() and len(set(clean)) == 1 and clean[0] == "0":
        return True
    return False


def _has_placeholder_entity_name(raw_name: str | None) -> bool:
    upper = (raw_name or "").strip().upper()
    if not upper:
        return True
    return any(marker in upper for marker in _PLACEHOLDER_NAME_MARKERS)


@dataclass(frozen=True)
class GoAMLReportingEntityConfig:
    """Obliged-entity configuration required for UNODC goAML 5.0 / EU AMLR Art. 69 STR XML."""

    rentity_id: str = "000000"
    rentity_branch: str = "HEAD_OFFICE"
    submission_code: str = "E"
    report_code: str = "STR"
    currency_code_local: str = "EUR"
    reporting_entity_name: str = "ARGUS DRAFT REPORTING ENTITY (UNFILED)"
    reporting_person_first_name: str = "MLRO"
    reporting_person_last_name: str = "Compliance"
    amla_sector: str = "CREDIT_INSTITUTION"
    fiu_country_code: str = "DE"
    submission_date_utc: str | None = None

    def __post_init__(self) -> None:
        if not self.rentity_id.strip():
            raise ValueError("GoAMLReportingEntityConfig.rentity_id must be non-empty")
        if self.submission_code.strip().upper() not in ("E", "M"):
            raise ValueError(f"Unsupported goAML submission_code: {self.submission_code!r} (expected 'E' or 'M')")
        if self.report_code.strip().upper() not in ("STR", "SAR", "CTR", "IFT"):
            raise ValueError(f"Unsupported goAML report_code: {self.report_code!r}")
        if not _CCY_ISO3_RE.fullmatch(self.currency_code_local.strip().upper()):
            raise ValueError(f"Invalid currency_code_local: {self.currency_code_local!r}")
        if self.amla_sector.strip().upper() not in AMLA_OBLIGED_SECTORS:
            raise ValueError(
                f"Unsupported amla_sector {self.amla_sector!r}; expected one of {sorted(AMLA_OBLIGED_SECTORS)}"
            )
        if not _COUNTRY_ISO2_RE.fullmatch(self.fiu_country_code.strip().upper()):
            raise ValueError(f"Invalid fiu_country_code (expected ISO-3166-1 alpha-2): {self.fiu_country_code!r}")
        if self.submission_date_utc is not None:
            parse_utc_timestamp(self.submission_date_utc)

    def efiling_readiness_issues(self) -> tuple[str, ...]:
        """Return concrete goAML FIU submission blockers (placeholder rentity_id or unfiled draft entity names)."""
        issues: list[str] = []
        if _is_placeholder_rentity_id(self.rentity_id):
            issues.append(
                f"goAML rentity_id ({self.rentity_id!r}) is a placeholder or malformed reporting-entity identifier"
            )
        if _has_placeholder_entity_name(self.reporting_entity_name):
            issues.append(
                f"goAML reporting_entity_name ({self.reporting_entity_name!r}) carries an unfiled draft placeholder"
            )
        return tuple(issues)

    def is_submission_ready(self) -> bool:
        return len(self.efiling_readiness_issues()) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rentity_id": self.rentity_id,
            "rentity_branch": self.rentity_branch,
            "submission_code": self.submission_code,
            "report_code": self.report_code,
            "currency_code_local": self.currency_code_local,
            "reporting_entity_name": self.reporting_entity_name,
            "reporting_person_first_name": self.reporting_person_first_name,
            "reporting_person_last_name": self.reporting_person_last_name,
            "amla_sector": self.amla_sector,
            "fiu_country_code": self.fiu_country_code,
            "submission_date_utc": self.submission_date_utc,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> GoAMLReportingEntityConfig:
        if not isinstance(raw, Mapping):
            raise ValueError("GoAMLReportingEntityConfig must be a JSON object")
        return cls(
            rentity_id=str(raw.get("rentity_id", "000000")).strip(),
            rentity_branch=str(raw.get("rentity_branch", "HEAD_OFFICE")).strip() or "HEAD_OFFICE",
            submission_code=str(raw.get("submission_code", "E")).strip().upper(),
            report_code=str(raw.get("report_code", "STR")).strip().upper(),
            currency_code_local=str(raw.get("currency_code_local", "EUR")).strip().upper(),
            reporting_entity_name=str(
                raw.get("reporting_entity_name", "ARGUS DRAFT REPORTING ENTITY (UNFILED)")
            ).strip(),
            reporting_person_first_name=str(raw.get("reporting_person_first_name", "MLRO")).strip() or "MLRO",
            reporting_person_last_name=str(raw.get("reporting_person_last_name", "Compliance")).strip() or "Compliance",
            amla_sector=str(raw.get("amla_sector", "CREDIT_INSTITUTION")).strip().upper(),
            fiu_country_code=str(raw.get("fiu_country_code", "DE")).strip().upper(),
            submission_date_utc=(
                str(raw["submission_date_utc"]).strip() if raw.get("submission_date_utc") else None
            ),
        )


def load_goaml_reporting_entity_config(
    source: Path | str | Mapping[str, Any] | GoAMLReportingEntityConfig,
) -> GoAMLReportingEntityConfig:
    """Load and validate a GoAMLReportingEntityConfig from file path, mapping, or instance."""
    if isinstance(source, GoAMLReportingEntityConfig):
        return source
    if isinstance(source, Mapping):
        return GoAMLReportingEntityConfig.from_dict(source)
    raw_bytes = Path(source).read_bytes()
    if b"\x00" in raw_bytes:
        raise ValueError("NUL byte rejected in goAML config JSON")
    parsed = json.loads(
        raw_bytes.decode("utf-8"),
        parse_float=_reject_goaml_float,
        parse_constant=_reject_goaml_float,
    )
    if not isinstance(parsed, Mapping):
        raise ValueError("goAML reporting entity config JSON must decode to an object")
    return GoAMLReportingEntityConfig.from_dict(parsed)


@dataclass(frozen=True)
class GoAMLCompilationResult:
    """Deterministic UNODC goAML 5.0 / EU AMLR Art. 69 STR XML compilation output."""

    xml_bytes: bytes
    xml_sha256: str
    report_digest: str
    entity_reference: str
    currency_code_local: str
    total_suspicious_amount: str
    transaction_count: int
    filing_readiness: GoAMLFilingReadiness
    placeholder_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": GOAML_SCHEMA_VERSION,
            "regulatory_citation": EU_AMLR_CITATION,
            "xml_sha256": self.xml_sha256,
            "report_digest": self.report_digest,
            "entity_reference": self.entity_reference,
            "currency_code_local": self.currency_code_local,
            "total_suspicious_amount": self.total_suspicious_amount,
            "transaction_count": self.transaction_count,
            "filing_readiness": self.filing_readiness,
            "placeholder_warnings": list(self.placeholder_warnings),
            "xml_bytes_len": len(self.xml_bytes),
        }


@dataclass(frozen=True)
class GoAMLValidationResult:
    """Fail-closed validation result for a UNODC goAML 5.0 / EU AMLR STR XML payload."""

    valid: bool
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    filing_readiness: GoAMLFilingReadiness
    placeholder_warnings: tuple[str, ...]
    rentity_id: str | None = None
    report_code: str | None = None
    entity_reference: str | None = None
    currency_code_local: str | None = None
    total_suspicious_amount: str | None = None
    transaction_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "filing_readiness": self.filing_readiness,
            "placeholder_warnings": list(self.placeholder_warnings),
            "rentity_id": self.rentity_id,
            "report_code": self.report_code,
            "entity_reference": self.entity_reference,
            "currency_code_local": self.currency_code_local,
            "total_suspicious_amount": self.total_suspicious_amount,
            "transaction_count": self.transaction_count,
        }


def _add_el(parent: ET.Element, tag: str, text: str | None = None) -> ET.Element:
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = text
    return el


def _append_account_or_wallet(
    side_el: ET.Element,
    account_id: str | None,
    ledger: CanonicalLedger,
    *,
    is_from: bool,
) -> None:
    prefix = "from" if is_from else "to"
    clean_id = (account_id or "").strip()
    if clean_id and is_digital_wallet_address(clean_id):
        # Lossless digital-asset wallet element (never truncate 42-char 0x EVM or Bech32 addresses!)
        wallet_el = _add_el(side_el, f"{prefix}_wallet")
        _add_el(wallet_el, "wallet_address", clean_id)
        acct_rec = ledger.accounts.get(clean_id)
        if acct_rec is not None and acct_rec.institution_name:
            _add_el(wallet_el, "vasp_name", acct_rec.institution_name)
    else:
        acct_el = _add_el(side_el, f"{prefix}_account")
        acct_rec = ledger.accounts.get(clean_id) if clean_id else None
        inst_name = (
            acct_rec.institution_name
            if (acct_rec is not None and acct_rec.institution_name)
            else "EXTERNAL_COUNTERPARTY"
        )
        _add_el(acct_el, "institution_name", inst_name)
        _add_el(acct_el, "account", clean_id or "CASH_INSTRUMENT")
        if acct_rec is not None and acct_rec.currency:
            _add_el(acct_el, "currency_code", acct_rec.currency)


def compile_goaml_str_xml(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    *,
    config: GoAMLReportingEntityConfig | Mapping[str, Any] | None = None,
    narrative_text: str | None = None,
) -> GoAMLCompilationResult:
    """Compile a verified investigation + pinned CanonicalLedger into UNODC goAML 5.0 / EU AMLR Art. 69 STR XML."""
    cfg = (
        config
        if isinstance(config, GoAMLReportingEntityConfig)
        else (GoAMLReportingEntityConfig.from_dict(config) if config is not None else GoAMLReportingEntityConfig())
    )
    cited_ids = sorted(set(proposal.cited_event_ids))
    eligible_txs = [
        ledger.transactions[eid]
        for eid in cited_ids
        if eid in ledger.transactions and ledger.eligibility(eid)[0]
    ]
    if not eligible_txs:
        raise ValueError("Cannot compile goAML 5.0 STR XML without at least one cited eligible ledger transaction")

    # Select local currency: config currency if matching ledger txs exist, else dominant cited currency
    tx_currencies = sorted({tx.currency for tx in eligible_txs})
    local_ccy = cfg.currency_code_local if cfg.currency_code_local in tx_currencies else tx_currencies[0]

    sub_dt = (
        parse_utc_timestamp(cfg.submission_date_utc)
        if cfg.submission_date_utc is not None
        else max(parse_utc_timestamp(tx.event_at) for tx in eligible_txs)
    )
    sub_iso = sub_dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    reason_text = narrative_text.strip() if narrative_text else (
        f"WHO: {proposal.sections.who}\n"
        f"WHAT: {proposal.sections.what}\n"
        f"WHERE: {proposal.sections.where}\n"
        f"WHEN: {proposal.sections.when}\n"
        f"WHY: {proposal.sections.why}\n"
        f"HOW: {proposal.sections.how}"
    )

    root = ET.Element("report", attrib={"schema_version": GOAML_SCHEMA_VERSION})
    _add_el(root, "rentity_id", cfg.rentity_id)
    _add_el(root, "rentity_branch", cfg.rentity_branch)
    _add_el(root, "submission_code", cfg.submission_code)
    _add_el(root, "report_code", cfg.report_code)
    _add_el(root, "entity_reference", proposal.case_id)
    _add_el(root, "submission_date", sub_iso)
    _add_el(root, "currency_code_local", local_ccy)

    amla_el = _add_el(root, "amla_metadata")
    _add_el(amla_el, "reporting_entity_name", cfg.reporting_entity_name)
    _add_el(amla_el, "sector", cfg.amla_sector)
    _add_el(amla_el, "fiu_country_code", cfg.fiu_country_code)
    _add_el(amla_el, "statutory_basis", EU_AMLR_CITATION)
    _add_el(amla_el, "pinned_ledger_digest", ledger.ledger_digest())

    rp_el = _add_el(root, "reporting_person")
    _add_el(rp_el, "first_name", cfg.reporting_person_first_name)
    _add_el(rp_el, "last_name", cfg.reporting_person_last_name)

    _add_el(root, "reason", reason_text)
    _add_el(root, "action", f"ARGUS_VERIFIED_STR_REVIEW_PACKAGE:{proposal.disposition}")

    # Transactions in deterministic chronological/ID order
    total_amounts: list[Decimal] = []
    for tx in sorted(eligible_txs, key=lambda t: (t.event_at, t.id)):
        net_amt = ledger.net_amount(tx.id)
        amt_str = decimal_string(net_amt)
        total_amounts.append(net_amt)
        tx_el = _add_el(root, "transaction")
        _add_el(tx_el, "transactionnumber", tx.id)
        _add_el(
            tx_el,
            "date_transaction",
            parse_utc_timestamp(tx.event_at).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        _add_el(tx_el, "transmode_code", (tx.payment_format or tx.event_type).upper())
        _add_el(tx_el, "amount_local", amt_str)
        _add_el(tx_el, "currency_code", tx.currency)

        from_side = _add_el(tx_el, "t_from_my_client")
        _add_el(from_side, "from_funds_code", tx.event_type.upper())
        _append_account_or_wallet(from_side, tx.source_account_id, ledger, is_from=True)

        to_side = _add_el(tx_el, "t_to_my_client")
        _add_el(to_side, "to_funds_code", tx.event_type.upper())
        _append_account_or_wallet(to_side, tx.target_account_id, ledger, is_from=False)

    # Deduplicated UNODC goAML report_indicators
    indicator_codes: list[str] = []
    seen_ind: set[str] = set()
    for typ in proposal.typologies:
        code = TYPOLOGY_TO_GOAML_INDICATORS.get(typ.strip().upper(), "STR_OTHER_SUSPICIOUS")
        if code not in seen_ind:
            seen_ind.add(code)
            indicator_codes.append(code)
    if not indicator_codes:
        indicator_codes.append("STR_OTHER_SUSPICIOUS")
    ind_wrap = _add_el(root, "report_indicators")
    for ind_code in sorted(indicator_codes):
        _add_el(ind_wrap, "indicator", ind_code)

    ET.indent(root, space="  ")
    xml_bytes = b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8") + b"\n"
    xml_sha = sha256_hex(xml_bytes)
    total_str = decimal_string(exact_sum(total_amounts))
    issues = cfg.efiling_readiness_issues()
    readiness: GoAMLFilingReadiness = (
        "GOAML_SUBMISSION_READY" if not issues else "DRAFT_PLACEHOLDER_RENTITY"
    )
    report_digest = canonical_digest(
        {
            "schema_version": GOAML_SCHEMA_VERSION,
            "entity_reference": proposal.case_id,
            "rentity_id": cfg.rentity_id,
            "currency_code_local": local_ccy,
            "total_suspicious_amount": total_str,
            "transaction_count": len(eligible_txs),
            "xml_sha256": xml_sha,
        },
        domain=GOAML_STR_DIGEST_DOMAIN,
    )
    return GoAMLCompilationResult(
        xml_bytes=xml_bytes,
        xml_sha256=xml_sha,
        report_digest=report_digest,
        entity_reference=proposal.case_id,
        currency_code_local=local_ccy,
        total_suspicious_amount=total_str,
        transaction_count=len(eligible_txs),
        filing_readiness=readiness,
        placeholder_warnings=issues,
    )


def validate_goaml_str_xml(
    xml_bytes: bytes | str,
    *,
    expected_exact_total: str | Decimal | None = None,
    expected_currency: str | None = None,
) -> GoAMLValidationResult:
    """Strictly validate a UNODC goAML 5.0 / EU AMLR STR XML payload fail-closed (forbids XXE/DTD)."""
    raw = xml_bytes.encode("utf-8") if isinstance(xml_bytes, str) else xml_bytes
    errors: list[str] = []
    warnings: list[str] = []
    placeholder_warnings: list[str] = []

    if not raw or not raw.strip():
        return GoAMLValidationResult(
            valid=False,
            errors=("Empty goAML STR XML payload",),
            warnings=(),
            filing_readiness="DRAFT_PLACEHOLDER_RENTITY",
            placeholder_warnings=("Empty payload",),
        )
    if b"\x00" in raw:
        return GoAMLValidationResult(
            valid=False,
            errors=("NUL byte rejected in goAML STR XML payload",),
            warnings=(),
            filing_readiness="DRAFT_PLACEHOLDER_RENTITY",
            placeholder_warnings=(),
        )

    # Hard XXE / DTD defense (M281 target)
    upper_raw = raw.upper()
    if b"<!DOCTYPE" in upper_raw or b"<!ENTITY" in upper_raw:
        return GoAMLValidationResult(
            valid=False,
            errors=("XXE/DTD declaration (<!DOCTYPE or <!ENTITY) strictly forbidden in goAML STR XML",),
            warnings=(),
            filing_readiness="DRAFT_PLACEHOLDER_RENTITY",
            placeholder_warnings=(),
        )

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        return GoAMLValidationResult(
            valid=False,
            errors=(f"Malformed XML in goAML STR payload: {exc}",),
            warnings=(),
            filing_readiness="DRAFT_PLACEHOLDER_RENTITY",
            placeholder_warnings=(),
        )

    local_root_tag = root.tag.split("}", 1)[-1]
    if local_root_tag != "report":
        errors.append(f"Expected root element <report>, got <{local_root_tag}>")

    def _req_text(tag: str) -> str | None:
        el = root.find(tag)
        if el is None or not (el.text and el.text.strip()):
            errors.append(f"Missing required goAML element <{tag}>")
            return None
        return el.text.strip()

    rentity_id = _req_text("rentity_id")
    sub_code = _req_text("submission_code")
    rep_code = _req_text("report_code")
    ent_ref = _req_text("entity_reference")
    sub_date = _req_text("submission_date")
    ccy_local = _req_text("currency_code_local")
    _req_text("reason")

    if sub_code is not None and sub_code.upper() not in ("E", "M"):
        errors.append(f"Invalid <submission_code>: {sub_code!r}")
    if rep_code is not None and rep_code.upper() not in ("STR", "SAR", "CTR", "IFT"):
        errors.append(f"Invalid <report_code>: {rep_code!r}")
    if sub_date is not None:
        try:
            parse_utc_timestamp(sub_date)
        except Exception as exc:
            errors.append(f"Invalid <submission_date> ISO-8601 timestamp ({sub_date!r}): {exc}")
    if ccy_local is not None and not _CCY_ISO3_RE.fullmatch(ccy_local):
        errors.append(f"Invalid <currency_code_local>: {ccy_local!r}")
    if expected_currency is not None and ccy_local is not None and ccy_local != expected_currency.upper():
        errors.append(
            f"goAML <currency_code_local> ({ccy_local}) does not match expected currency ({expected_currency.upper()})"
        )

    if _is_placeholder_rentity_id(rentity_id):
        placeholder_warnings.append(
            f"goAML <rentity_id> ({rentity_id!r}) is a draft placeholder or malformed identifier"
        )
    amla_name_el = root.find("amla_metadata/reporting_entity_name")
    if amla_name_el is not None and _has_placeholder_entity_name(amla_name_el.text):
        placeholder_warnings.append(
            f"goAML reporting_entity_name ({amla_name_el.text!r}) carries an unfiled draft placeholder"
        )

    tx_nodes = root.findall("transaction")
    if not tx_nodes:
        errors.append("goAML <report> must contain at least one <transaction> element")

    amounts: list[Decimal] = []
    for idx, tx_el in enumerate(tx_nodes):
        tx_num = (tx_el.findtext("transactionnumber") or "").strip()
        if not tx_num:
            errors.append(f"transaction[{idx}] missing <transactionnumber>")
        dt_txt = (tx_el.findtext("date_transaction") or "").strip()
        if not dt_txt:
            errors.append(f"transaction[{idx}] missing <date_transaction>")
        else:
            try:
                parse_utc_timestamp(dt_txt)
            except Exception as exc:
                errors.append(f"transaction[{idx}] invalid <date_transaction> ({dt_txt!r}): {exc}")
        amt_txt = (tx_el.findtext("amount_local") or "").strip()
        try:
            amt_dec = Decimal(amt_txt)
            if not amt_dec.is_finite() or amt_dec <= 0:
                errors.append(f"transaction[{idx}] <amount_local> must be positive finite decimal, got {amt_txt!r}")
            else:
                amounts.append(amt_dec)
        except (InvalidOperation, ValueError):
            errors.append(f"transaction[{idx}] invalid decimal <amount_local>: {amt_txt!r}")

        # Lossless digital-asset wallet guard (catch truncated 40-char 0x EVM wallets)
        for addr_el in tx_el.iter():
            tag_local = addr_el.tag.split("}", 1)[-1]
            if tag_local in ("wallet_address", "account") and addr_el.text:
                val = addr_el.text.strip()
                if _TRUNCATED_EVM_RE.fullmatch(val):
                    errors.append(
                        f"transaction[{idx}] <{tag_local}> contains truncated 40-character EVM address {val!r} "
                        "(expected full lossless 42-character 0x... address)"
                    )

    ind_nodes = root.findall("report_indicators/indicator")
    if not ind_nodes:
        errors.append("goAML <report> requires at least one <report_indicators>/<indicator> element")

    total_str: str | None = decimal_string(exact_sum(amounts)) if amounts else None
    if expected_exact_total is not None and total_str is not None:
        exp_dec = Decimal(str(expected_exact_total))
        if Decimal(total_str) != exp_dec:
            errors.append(
                f"goAML aggregate <amount_local> total ({total_str}) != expected exact total ({decimal_string(exp_dec)})"
            )

    readiness: GoAMLFilingReadiness = (
        "GOAML_SUBMISSION_READY" if not placeholder_warnings else "DRAFT_PLACEHOLDER_RENTITY"
    )
    return GoAMLValidationResult(
        valid=len(errors) == 0,
        errors=tuple(errors),
        warnings=tuple(warnings),
        filing_readiness=readiness,
        placeholder_warnings=tuple(placeholder_warnings),
        rentity_id=rentity_id,
        report_code=rep_code,
        entity_reference=ent_ref,
        currency_code_local=ccy_local,
        total_suspicious_amount=total_str,
        transaction_count=len(tx_nodes),
    )
