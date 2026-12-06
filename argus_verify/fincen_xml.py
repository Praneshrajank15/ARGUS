"""FinCEN SAR XML Schema 2.0 (EFilingBatchXML / SARX) Compiler and Strict Validator.

Implements FinCEN BSA E-Filing XML Schema 2.0 conventions:
  - Namespace: fc2="www.fincen.gov/base"
  - Mandatory Party types: 35 (Transmitter), 37 (Transmitter Contact),
    30 (Filing Institution), 34 (Financial Institution Where Activity Occurred),
    33 (Subject)
  - FinCEN single-legal-name rule per Party
  - FinCEN deduplicated SuspiciousActivityClassification (TypeID / SubtypeID)
  - FinCEN narrative chunking: <= 4,000 chars per ActivityNarrativeInformation block,
    maximum 5 blocks (20,000 chars total)
  - Exact FinCEN whole-dollar ceiling rounding on TotalSuspiciousAmountText, with
    transparent rounding-delta metadata preserved for reconciliation against exact
    Decimal ledger totals.
"""
from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import ROUND_CEILING, Decimal
from pathlib import Path
from typing import Any, Literal

from .canonical import decimal_string, exact_sum, parse_utc_timestamp
from .completeness import convert_amount_to_usd_exact
from .ledger import CanonicalLedger
from .proposer import ProposedInvestigation

FINCEN_NS = "www.fincen.gov/base"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
FINCEN_SCHEMA_LOCATION = "www.fincen.gov/base EFL_FinCEN_SARXBatchSchema.xsd"

MAX_NARRATIVE_BLOCK_CHARS = 4000
MAX_NARRATIVE_BLOCKS = 5
MAX_NARRATIVE_TOTAL_CHARS = MAX_NARRATIVE_BLOCK_CHARS * MAX_NARRATIVE_BLOCKS
MAX_FINCEN_ACCOUNT_NUMBER_CHARS = 40
MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS = 517

_EVM_WALLET_RE = re.compile(r"^0[xX][0-9a-fA-F]{40}$")
_TRUNCATED_EVM_WALLET_RE = re.compile(r"^0[xX][0-9a-fA-F]{38}$")
_BECH32_WALLET_RE = re.compile(r"^(?:bc1|tb1)[a-zA-Z0-9]{25,87}$")
_CVC_PREFIX_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]{40}|(?:bc1|tb1)[a-zA-Z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})$")
_PRIOR_DOC_NUM_RE = re.compile(r"^[0-9]{14}$")
_CUMULATIVE_WHOLE_USD_RE = re.compile(r"^[1-9][0-9]{0,14}$")
_TIN_9_DIGIT_RE = re.compile(r"^[0-9]{9}$")
UNKNOWN_PRIOR_DOCUMENT_NUMBER = "00000000000000"
FinCENFilingReadiness = Literal["EFILING_SUBMISSION_READY", "DRAFT_PLACEHOLDER_TIN"]
_PLACEHOLDER_NAME_MARKERS: tuple[str, ...] = ("ARGUS DRAFT", "(UNFILED)")


def _is_placeholder_tin(raw_tin: str | None) -> bool:
    clean = (raw_tin or "").strip().replace("-", "")
    if not _TIN_9_DIGIT_RE.fullmatch(clean):
        return True
    return len(set(clean)) == 1


def _has_placeholder_name_marker(raw_name: str | None) -> bool:
    upper = (raw_name or "").strip().upper()
    if not upper:
        return True
    return any(marker in upper for marker in _PLACEHOLDER_NAME_MARKERS)


def _reject_config_float(raw: str) -> Any:
    raise ValueError(
        f"Binary IEEE-754 float {raw!r} rejected in FilingInstitutionConfig: encode amounts as exact strings"
    )


def is_digital_wallet_address(identifier: str) -> bool:
    """Return True when an account identifier is an on-chain CVC/stablecoin wallet address."""
    clean = identifier.strip()
    return bool(_EVM_WALLET_RE.fullmatch(clean) or _BECH32_WALLET_RE.fullmatch(clean) or _CVC_PREFIX_RE.fullmatch(clean))


def validate_fincen_ip_address(raw_ip: str) -> str:
    """Validate IPv4 (first octet 1..255 per FinCEN XML 2.0) or IPv6 address strictly via stdlib `ipaddress`."""
    clean = raw_ip.strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\t", " ")):
        raise ValueError(f"Invalid FinCEN ActivityIPAddress value: {raw_ip!r}")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4/IPv6 address for FinCEN ActivityIPAddress: {raw_ip!r}") from exc
    if isinstance(addr, ipaddress.IPv4Address) and int(addr.packed[0]) == 0:
        raise ValueError(
            f"FinCEN SAR XML 2.0 requires IPv4 first octet in 1..255, got {clean!r}"
        )
    return str(addr)


@dataclass(frozen=True)
class FinCENIPAddressIndicator:
    """Structured FinCEN SAR XML 2.0 `<fc2:ActivityIPAddress>` indicator."""

    ip_address: str
    timestamp_utc: str | None = None


@dataclass(frozen=True)
class FinCENCyberEventIndicator:
    """Structured FinCEN SAR XML 2.0 `<fc2:CyberEventIndicators>` indicator."""

    event_type_code: str  # e.g., "1" (Command & Control), "5" (Suspicious IP/Wallet), "999" (Other)
    event_value_text: str
    event_timestamp_utc: str | None = None
    other_type_text: str | None = None

# Official FinCEN SAR XML 2.0 SuspiciousActivityTypeID / SubtypeID mappings
TYPOLOGY_TO_FINCEN_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "STRUCTURING": ("1", "111"),       # Structuring -> Alters or cancels transaction / multiple below CTR
    "FAN-IN": ("1", "111"),
    "FAN_IN": ("1", "111"),
    "SMURFING": ("1", "111"),
    "LAYERING": ("11", "1105"),        # Money Laundering -> Suspicious use of multiple accounts / layering
    "FAN-OUT": ("11", "1105"),
    "FAN_OUT": ("11", "1105"),
    "CYCLE": ("11", "1105"),
    "SCATTER-GATHER": ("11", "1105"),
    "GATHER-SCATTER": ("11", "1105"),
    "GATHER_SCATTER": ("11", "1105"),
    "STACK": ("11", "1105"),
    "BIPARTITE": ("11", "1105"),
    "RANDOM": ("11", "1105"),
    "WIRE_FRAUD": ("4", "403"),        # Fraud -> Wire
    "TERRORIST_FINANCING": ("2", "201"),
    "OTHER_SUSPICIOUS": ("12", "1299"),
}


@dataclass(frozen=True)
class FilingInstitutionConfig:
    """Institutional metadata required by FinCEN SAR XML 2.0 Party blocks (35/37/30/34)."""

    transmitter_name: str = "ARGUS DRAFT TRANSMITTER (UNFILED)"
    transmitter_tin: str = "000000000"
    transmitter_contact_name: str = "BSA Compliance Officer"
    filing_institution_name: str = "ARGUS DRAFT INSTITUTION (UNFILED)"
    filing_institution_tin: str = "000000000"
    activity_institution_name: str = "ARGUS DRAFT BRANCH (UNFILED)"
    activity_institution_rssd: str | None = None
    filing_date_yyyymmdd: str | None = None
    is_continuing_activity: bool = False
    is_corrects_amends: bool = False
    is_joint_report: bool = False
    prior_document_number: str | None = None
    prior_cumulative_usd: str | Decimal | None = None
    activity_ip_addresses: tuple[FinCENIPAddressIndicator, ...] = ()
    cyber_event_indicators: tuple[FinCENCyberEventIndicator, ...] = ()

    def efiling_readiness_issues(self) -> tuple[str, ...]:
        """Return concrete FinCEN BSA E-Filing submission-readiness blockers (placeholder TINs or unfiled draft names)."""
        issues: list[str] = []
        if _is_placeholder_tin(self.transmitter_tin):
            issues.append(
                f"Party 35 transmitter_tin ({self.transmitter_tin!r}) is a placeholder or non-9-digit TIN"
            )
        if _is_placeholder_tin(self.filing_institution_tin):
            issues.append(
                f"Party 30 filing_institution_tin ({self.filing_institution_tin!r}) is a placeholder or non-9-digit TIN"
            )
        if _has_placeholder_name_marker(self.transmitter_name):
            issues.append(
                f"Party 35 transmitter_name ({self.transmitter_name!r}) carries an unfiled draft placeholder"
            )
        if _has_placeholder_name_marker(self.filing_institution_name):
            issues.append(
                f"Party 30 filing_institution_name ({self.filing_institution_name!r}) carries an unfiled draft placeholder"
            )
        if _has_placeholder_name_marker(self.activity_institution_name):
            issues.append(
                f"Party 34 activity_institution_name ({self.activity_institution_name!r}) carries an unfiled draft placeholder"
            )
        return tuple(issues)

    def is_efiling_submission_ready(self) -> bool:
        """Return True iff all mandatory Party 30/34/35 institutional identifiers are non-placeholder."""
        return len(self.efiling_readiness_issues()) == 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FilingInstitutionConfig:
        """Strictly parse a `FilingInstitutionConfig` mapping, forbidding unknown keys and binary floats."""
        if not isinstance(data, Mapping):
            raise ValueError("FilingInstitutionConfig must be a JSON object")
        allowed_keys = {
            "transmitter_name",
            "transmitter_tin",
            "transmitter_contact_name",
            "filing_institution_name",
            "filing_institution_tin",
            "activity_institution_name",
            "activity_institution_rssd",
            "filing_date_yyyymmdd",
            "is_continuing_activity",
            "is_corrects_amends",
            "is_joint_report",
            "prior_document_number",
            "prior_cumulative_usd",
            "activity_ip_addresses",
            "cyber_event_indicators",
        }
        unknown = sorted(set(data.keys()) - allowed_keys)
        if unknown:
            raise ValueError(f"Unknown FilingInstitutionConfig field(s) rejected: {unknown}")

        for k, v in data.items():
            if isinstance(v, float):
                raise ValueError(f"Binary float rejected for FilingInstitutionConfig.{k}; use an exact string")

        ip_items: list[FinCENIPAddressIndicator] = []
        raw_ips = data.get("activity_ip_addresses")
        if raw_ips is not None:
            if not isinstance(raw_ips, (list, tuple)):
                raise ValueError("activity_ip_addresses must be a list")
            for item in raw_ips:
                if isinstance(item, str):
                    ip_items.append(FinCENIPAddressIndicator(ip_address=validate_fincen_ip_address(item)))
                elif isinstance(item, Mapping):
                    ip_items.append(
                        FinCENIPAddressIndicator(
                            ip_address=validate_fincen_ip_address(str(item["ip_address"])),
                            timestamp_utc=str(item["timestamp_utc"]) if item.get("timestamp_utc") else None,
                        )
                    )
                else:
                    raise ValueError(
                        "activity_ip_addresses entries must be IP strings or {ip_address, timestamp_utc?} objects"
                    )

        cyber_items: list[FinCENCyberEventIndicator] = []
        raw_cyber = data.get("cyber_event_indicators")
        if raw_cyber is not None:
            if not isinstance(raw_cyber, (list, tuple)):
                raise ValueError("cyber_event_indicators must be a list")
            for item in raw_cyber:
                if not isinstance(item, Mapping):
                    raise ValueError("cyber_event_indicators entries must be JSON objects")
                cyber_items.append(
                    FinCENCyberEventIndicator(
                        event_type_code=str(item["event_type_code"]),
                        event_value_text=str(item["event_value_text"]),
                        event_timestamp_utc=(
                            str(item["event_timestamp_utc"]) if item.get("event_timestamp_utc") else None
                        ),
                        other_type_text=str(item["other_type_text"]) if item.get("other_type_text") else None,
                    )
                )

        defaults = cls()
        return cls(
            transmitter_name=str(data.get("transmitter_name", defaults.transmitter_name)),
            transmitter_tin=str(data.get("transmitter_tin", defaults.transmitter_tin)).replace("-", ""),
            transmitter_contact_name=str(
                data.get("transmitter_contact_name", defaults.transmitter_contact_name)
            ),
            filing_institution_name=str(
                data.get("filing_institution_name", defaults.filing_institution_name)
            ),
            filing_institution_tin=str(
                data.get("filing_institution_tin", defaults.filing_institution_tin)
            ).replace("-", ""),
            activity_institution_name=str(
                data.get("activity_institution_name", defaults.activity_institution_name)
            ),
            activity_institution_rssd=(
                str(data["activity_institution_rssd"]) if data.get("activity_institution_rssd") else None
            ),
            filing_date_yyyymmdd=(
                str(data["filing_date_yyyymmdd"]) if data.get("filing_date_yyyymmdd") else None
            ),
            is_continuing_activity=bool(data.get("is_continuing_activity", False)),
            is_corrects_amends=bool(data.get("is_corrects_amends", False)),
            is_joint_report=bool(data.get("is_joint_report", False)),
            prior_document_number=(
                str(data["prior_document_number"]) if data.get("prior_document_number") else None
            ),
            prior_cumulative_usd=(
                str(data["prior_cumulative_usd"]) if data.get("prior_cumulative_usd") is not None else None
            ),
            activity_ip_addresses=tuple(ip_items),
            cyber_event_indicators=tuple(cyber_items),
        )


def load_filing_institution_config(
    source: FilingInstitutionConfig | Mapping[str, Any] | Path | str,
) -> FilingInstitutionConfig:
    """Load and validate a `FilingInstitutionConfig` from an instance, mapping, or JSON file path."""
    if isinstance(source, FilingInstitutionConfig):
        return source
    if isinstance(source, Mapping):
        return FilingInstitutionConfig.from_dict(source)
    p = Path(source)
    raw = json.loads(p.read_text(encoding="utf-8"), parse_float=_reject_config_float)
    if not isinstance(raw, dict):
        raise ValueError(f"FilingInstitutionConfig file {p.name} must contain a JSON object")
    return FilingInstitutionConfig.from_dict(raw)


@dataclass(frozen=True)
class FinCENCompilationResult:
    xml_bytes: bytes
    exact_usd_total: str
    fincen_whole_dollar_usd: str
    rounding_delta_usd: str
    narrative_block_count: int
    classifications: list[dict[str, str]]
    fx_conversions: dict[str, dict[str, str]] = field(default_factory=dict)
    unconverted_currencies: list[str] = field(default_factory=list)
    digital_wallet_addresses: list[str] = field(default_factory=list)
    ip_indicator_count: int = 0
    cyber_indicator_count: int = 0
    prior_document_number: str | None = None
    cumulative_whole_dollar_usd: str | None = None
    filing_readiness: FinCENFilingReadiness = "DRAFT_PLACEHOLDER_TIN"
    placeholder_warnings: tuple[str, ...] = ()

    def reconciliation_metadata(self) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "exact_usd_total": self.exact_usd_total,
            "fincen_whole_dollar_usd": self.fincen_whole_dollar_usd,
            "rounding_delta_usd": self.rounding_delta_usd,
            "rounding_rule": "FINCEN_WHOLE_DOLLAR_CEILING",
            "narrative_block_count": self.narrative_block_count,
            "classifications": self.classifications,
            "filing_readiness": self.filing_readiness,
        }
        if self.placeholder_warnings:
            meta["placeholder_warnings"] = list(self.placeholder_warnings)
        if self.fx_conversions:
            meta["fx_conversions"] = {k: dict(v) for k, v in sorted(self.fx_conversions.items())}
        if self.unconverted_currencies:
            meta["unconverted_currencies"] = list(self.unconverted_currencies)
        if self.digital_wallet_addresses:
            meta["digital_wallet_addresses"] = list(self.digital_wallet_addresses)
        if self.ip_indicator_count:
            meta["ip_indicator_count"] = self.ip_indicator_count
        if self.cyber_indicator_count:
            meta["cyber_indicator_count"] = self.cyber_indicator_count
        if self.prior_document_number is not None:
            meta["prior_document_number"] = self.prior_document_number
        if self.cumulative_whole_dollar_usd is not None:
            meta["cumulative_whole_dollar_usd"] = self.cumulative_whole_dollar_usd
        return meta


def compute_fincen_usd_total(
    computed_totals_by_currency: Mapping[str, str],
    *,
    fx_rates_to_usd: Mapping[str, str | Decimal] | None = None,
) -> tuple[Decimal, dict[str, dict[str, str]], list[str]]:
    """Compute exact USD suspicious total for FinCEN SAR XML 2.0 from verified per-currency totals.

    When `fx_rates_to_usd` is `None`, only native `"USD"` totals are counted (never inventing FX rates).
    When `fx_rates_to_usd` is supplied (e.g., pinned by `BankPolicyPack.fx_rates_to_usd`), converts
    known foreign/convertible-virtual currencies (such as `USDC`, `PYUSD`, `EUR`, `GBP`, `BTC`) to
    exact USD per FinCEN BSA E-Filing foreign-currency rules, recording conversion provenance.
    """
    parts: list[Decimal] = []
    fx_conversions: dict[str, dict[str, str]] = {}
    unconverted: list[str] = []

    norm_rates: dict[str, str] | None = None
    if fx_rates_to_usd is not None:
        norm_rates = {}
        for k, v in fx_rates_to_usd.items():
            ck = str(k).strip().upper()
            raw_v = decimal_string(v) if isinstance(v, Decimal) else str(v).strip()
            try:
                rv_dec = Decimal(raw_v)
            except Exception as exc:
                raise ValueError(f"Invalid FX rate for currency '{ck}': {raw_v!r}") from exc
            if not rv_dec.is_finite() or rv_dec <= 0:
                raise ValueError(f"FX rate for currency '{ck}' must be strictly positive, got {raw_v!r}")
            canon_v = decimal_string(rv_dec)
            if ck in norm_rates and norm_rates[ck] != canon_v:
                raise ValueError(
                    f"Conflicting duplicate FX rates for currency '{ck}': {norm_rates[ck]} vs {canon_v}"
                )
            norm_rates[ck] = canon_v

    # Aggregate case-variant currency keys (e.g. "EUR" + "eur") before conversion
    agg_totals: dict[str, list[Decimal]] = {}
    for raw_cur in sorted(computed_totals_by_currency):
        cur = str(raw_cur).strip().upper()
        amt = Decimal(str(computed_totals_by_currency[raw_cur]))
        if amt <= 0:
            continue
        agg_totals.setdefault(cur, []).append(amt)

    for cur in sorted(agg_totals):
        amt = exact_sum(agg_totals[cur])
        if cur == "USD":
            parts.append(amt)
            continue
        if norm_rates is None:
            unconverted.append(cur)
            continue
        usd_eq = convert_amount_to_usd_exact(amt, cur, norm_rates)
        if usd_eq is None:
            unconverted.append(cur)
            continue
        parts.append(usd_eq)
        fx_conversions[cur] = {
            "source_amount": decimal_string(amt),
            "rate_to_usd": norm_rates[cur],
            "usd_equivalent": decimal_string(usd_eq),
        }

    return exact_sum(parts), fx_conversions, sorted(set(unconverted))


@dataclass(frozen=True)
class FinCENXMLValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    party_type_codes: list[str] = field(default_factory=list)
    total_suspicious_amount: str | None = None
    narrative_blocks: int = 0
    narrative_total_chars: int = 0
    filing_readiness: FinCENFilingReadiness = "DRAFT_PLACEHOLDER_TIN"
    placeholder_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": self.errors,
            "party_type_codes": self.party_type_codes,
            "total_suspicious_amount": self.total_suspicious_amount,
            "narrative_blocks": self.narrative_blocks,
            "narrative_total_chars": self.narrative_total_chars,
            "filing_readiness": self.filing_readiness,
            "placeholder_warnings": list(self.placeholder_warnings),
        }


def fincen_whole_dollar_ceiling(exact_amount: Decimal) -> Decimal:
    """Apply FinCEN BSA E-Filing rule: round fractional dollar amounts UP to next whole dollar."""
    if exact_amount <= 0:
        return Decimal("0")
    return exact_amount.to_integral_value(rounding=ROUND_CEILING)


def chunk_narrative_for_fincen(narrative: str) -> list[str]:
    """Split narrative into <=5 blocks of <=4,000 characters each per FinCEN SAR XML 2.0 spec."""
    text = narrative.strip()
    if not text:
        raise ValueError("FinCEN SAR narrative cannot be empty")
    if len(text) > MAX_NARRATIVE_TOTAL_CHARS:
        raise ValueError(
            f"Narrative length ({len(text)}) exceeds FinCEN SAR XML 2.0 limit ({MAX_NARRATIVE_TOTAL_CHARS} chars)"
        )
    return [text[i : i + MAX_NARRATIVE_BLOCK_CHARS] for i in range(0, len(text), MAX_NARRATIVE_BLOCK_CHARS)]


def _q(tag: str) -> str:
    return f"{{{FINCEN_NS}}}{tag}"


def compile_fincen_sar_xml(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    narrative_text: str,
    computed_totals_by_currency: dict[str, str],
    *,
    institution: FilingInstitutionConfig | None = None,
    fx_rates_to_usd: Mapping[str, str | Decimal] | None = None,
) -> FinCENCompilationResult:
    """Compile a verified investigation into a FinCEN SAR XML Schema 2.0 EFilingBatchXML draft."""
    inst = institution or FilingInstitutionConfig()
    ET.register_namespace("fc2", FINCEN_NS)
    ET.register_namespace("xsi", XSI_NS)

    exact_usd, fx_conversions, unconverted_currencies = compute_fincen_usd_total(
        computed_totals_by_currency,
        fx_rates_to_usd=fx_rates_to_usd,
    )
    rounded_usd = fincen_whole_dollar_ceiling(exact_usd)
    rounding_delta = rounded_usd - exact_usd

    eligible_txs = [
        ledger.transactions[eid]
        for eid in sorted(set(proposal.cited_event_ids))
        if ledger.eligibility(eid)[0]
    ]
    dts = sorted(parse_utc_timestamp(tx.event_at) for tx in eligible_txs)
    today_yyyymmdd = inst.filing_date_yyyymmdd or datetime.now(UTC).strftime("%Y%m%d")
    from_yyyymmdd = dts[0].strftime("%Y%m%d") if dts else today_yyyymmdd
    to_yyyymmdd = dts[-1].strftime("%Y%m%d") if dts else today_yyyymmdd

    # Deduplicated FinCEN classifications
    seen_pairs: set[tuple[str, str]] = set()
    classifications: list[tuple[str, str]] = []
    for typ in proposal.typologies or ["OTHER_SUSPICIOUS"]:
        pair = TYPOLOGY_TO_FINCEN_CLASSIFICATION.get(typ.upper(), ("12", "1299"))
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            classifications.append(pair)
    if not classifications:
        classifications.append(("12", "1299"))

    narrative_chunks = chunk_narrative_for_fincen(narrative_text)

    # Resolve deduplicated Subject entities BEFORE emitting batch root so @PartyCount is exact
    candidate_subject_ids = sorted(
        set(proposal.cited_entity_ids)
        | ({proposal.subject_id} if proposal.subject_id in ledger.entities else set())
    )
    subject_entities = [ledger.entities[eid] for eid in candidate_subject_ids if eid in ledger.entities]
    exact_party_count = 4 + (len(subject_entities) if subject_entities else 1)

    root = ET.Element(
        _q("EFilingBatchXML"),
        {
            f"{{{XSI_NS}}}schemaLocation": FINCEN_SCHEMA_LOCATION,
            "SeqNum": "1",
            "ActivityCount": "1",
            "TotalAmount": decimal_string(rounded_usd),
            "PartyCount": str(exact_party_count),
            "ActivityAttachmentCount": "0",
            "AttachmentCount": "0",
        },
    )
    form_code = ET.SubElement(root, _q("FormTypeCode"))
    form_code.text = "SARX"

    needs_prior_doc = inst.is_continuing_activity or inst.is_corrects_amends
    resolved_prior_doc: str | None = None
    if needs_prior_doc:
        if inst.prior_document_number is None:
            resolved_prior_doc = UNKNOWN_PRIOR_DOCUMENT_NUMBER
        else:
            cand_prior = inst.prior_document_number.strip()
            if not _PRIOR_DOC_NUM_RE.fullmatch(cand_prior):
                raise ValueError(
                    f"FinCEN SAR XML 2.0 EFilingPriorDocumentNumber must be 14 numeric digits, got {inst.prior_document_number!r}"
                )
            resolved_prior_doc = cand_prior
    elif inst.prior_document_number is not None:
        raise ValueError(
            "prior_document_number is only permitted on Continuing Activity or Corrected/Amended SAR filings"
        )

    cumulative_whole_usd: Decimal | None = None
    if inst.is_continuing_activity:
        if inst.prior_cumulative_usd is not None:
            raw_prior_cum = (
                decimal_string(inst.prior_cumulative_usd)
                if isinstance(inst.prior_cumulative_usd, Decimal)
                else str(inst.prior_cumulative_usd).strip()
            )
            try:
                prior_cum_dec = Decimal(raw_prior_cum)
            except Exception as exc:
                raise ValueError(f"Invalid prior_cumulative_usd value: {inst.prior_cumulative_usd!r}") from exc
            if not prior_cum_dec.is_finite() or prior_cum_dec < 0:
                raise ValueError(
                    f"prior_cumulative_usd must be a non-negative finite decimal, got {inst.prior_cumulative_usd!r}"
                )
            cumulative_whole_usd = fincen_whole_dollar_ceiling(prior_cum_dec) + rounded_usd
        elif rounded_usd > 0:
            cumulative_whole_usd = rounded_usd
        if cumulative_whole_usd is not None and cumulative_whole_usd > 0:
            cum_str_check = decimal_string(cumulative_whole_usd)
            if not _CUMULATIVE_WHOLE_USD_RE.fullmatch(cum_str_check):
                raise ValueError(
                    f"CumulativeTotalViolationAmountText ({cum_str_check!r}) exceeds FinCEN 15-digit whole-dollar limit"
                )
    elif inst.prior_cumulative_usd is not None:
        raise ValueError("prior_cumulative_usd is only valid when is_continuing_activity=True")

    activity = ET.SubElement(root, _q("Activity"), {"SeqNum": "2"})
    if resolved_prior_doc is not None:
        prior_el = ET.SubElement(activity, _q("EFilingPriorDocumentNumber"))
        prior_el.text = resolved_prior_doc
    filing_date = ET.SubElement(activity, _q("FilingDateText"))
    filing_date.text = today_yyyymmdd

    # Strict FinCEN SAR XML 2.0 <ActivityAssociation> XSD alphabetical sequence (active "Y" indicators only)
    assoc = ET.SubElement(activity, _q("ActivityAssociation"), {"SeqNum": "3"})
    if inst.is_continuing_activity:
        cont_ind = ET.SubElement(assoc, _q("ContinuingActivityReportIndicator"))
        cont_ind.text = "Y"
    if inst.is_corrects_amends:
        corr_ind = ET.SubElement(assoc, _q("CorrectsAmendsPriorReportIndicator"))
        corr_ind.text = "Y"
    if not inst.is_continuing_activity and not inst.is_corrects_amends:
        init_ind = ET.SubElement(assoc, _q("InitialReportIndicator"))
        init_ind.text = "Y"
    if inst.is_joint_report:
        joint_ind = ET.SubElement(assoc, _q("JointReportIndicator"))
        joint_ind.text = "Y"

    seq = 4

    emitted_wallets: list[str] = []

    def _add_party(party_type: str, legal_name: str, *, entity_ind: bool = True, tin: str | None = None, accounts: list[str] | None = None) -> None:
        nonlocal seq
        party = ET.SubElement(activity, _q("Party"), {"SeqNum": str(seq)})
        seq += 1
        ptc = ET.SubElement(party, _q("ActivityPartyTypeCode"))
        ptc.text = party_type
        if entity_ind:
            ind = ET.SubElement(party, _q("IndividualEntityIndicator"))
            ind.text = "Y"
        pname = ET.SubElement(party, _q("PartyName"), {"SeqNum": str(seq)})
        seq += 1
        pntc = ET.SubElement(pname, _q("PartyNameTypeCode"))
        pntc.text = "L"  # Legal Name (strictly 1 per Party per FinCEN XML 2.0)
        raw_name = ET.SubElement(pname, _q("RawPartyFullName"))
        raw_name.text = legal_name[:150]
        if tin:
            pid = ET.SubElement(party, _q("PartyIdentification"), {"SeqNum": str(seq)})
            seq += 1
            pid_type = ET.SubElement(pid, _q("PartyIdentificationTypeCode"))
            pid_type.text = "4"  # TIN
            pid_num = ET.SubElement(pid, _q("PartyIdentificationNumberText"))
            pid_num.text = tin
        if accounts:
            wallet_ids: list[str] = []
            bank_acct_ids: list[str] = []
            for aid in accounts:
                clean_aid = aid.strip()
                if is_digital_wallet_address(clean_aid):
                    if len(clean_aid) > MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS:
                        raise ValueError(
                            f"Digital wallet address exceeds FinCEN ElectronicAddress limit ({MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS} chars)"
                        )
                    wallet_ids.append(clean_aid)
                else:
                    if len(clean_aid) > MAX_FINCEN_ACCOUNT_NUMBER_CHARS:
                        raise ValueError(
                            f"Account identifier {clean_aid!r} ({len(clean_aid)} chars) exceeds FinCEN SAR XML 2.0 "
                            f"40-char AccountNumberText limit; silent truncation is forbidden"
                        )
                    bank_acct_ids.append(clean_aid)
            # Emit lossless ElectronicAddress (type 'U') for 42-char EVM / CVC wallets before Account elements
            for wid in wallet_ids:
                eaddr = ET.SubElement(party, _q("ElectronicAddress"), {"SeqNum": str(seq)})
                seq += 1
                etype = ET.SubElement(eaddr, _q("ElectronicAddressTypeCode"))
                etype.text = "U"
                etext = ET.SubElement(eaddr, _q("ElectronicAddressText"))
                etext.text = wid
                if wid not in emitted_wallets:
                    emitted_wallets.append(wid)
            for aid in bank_acct_ids:
                acct_el = ET.SubElement(party, _q("Account"), {"SeqNum": str(seq)})
                seq += 1
                acct_num = ET.SubElement(acct_el, _q("AccountNumberText"))
                acct_num.text = aid
                if party_type == "33":
                    paa = ET.SubElement(acct_el, _q("PartyAccountAssociation"), {"SeqNum": str(seq)})
                    seq += 1
                    paa_code = ET.SubElement(paa, _q("PartyAccountAssociationTypeCode"))
                    paa_code.text = "7"  # Part I Item 27 Subject-to-Account association

    # Mandatory FinCEN Party blocks: 35 Transmitter, 37 Contact, 30 Filing Inst, 34 Activity Inst
    _add_party("35", inst.transmitter_name, entity_ind=True, tin=inst.transmitter_tin)
    _add_party("37", inst.transmitter_contact_name, entity_ind=False)
    _add_party("30", inst.filing_institution_name, entity_ind=True, tin=inst.filing_institution_tin)
    _add_party("34", inst.activity_institution_name, entity_ind=True)

    # Subject Party blocks (ActivityPartyTypeCode = 33), filtered to relationships active in [dts[0], dts[-1]]
    if subject_entities:
        for ent in subject_entities:
            active_rels = (
                ledger.active_relationships_in_window(dts[0], dts[-1], entity_id=ent.id, inclusive_end=True)
                if dts
                else [rel for rel in ledger.relationships if rel.entity_id == ent.id]
            )
            owned_accounts = sorted({
                rel.account_id for rel in active_rels
                if not proposal.cited_account_ids or rel.account_id in proposal.cited_account_ids
            })
            _add_party(
                "33",
                ent.name,
                entity_ind=(ent.entity_type != "PERSON"),
                accounts=owned_accounts or None,
            )
    else:
        _add_party(
            "33",
            f"Subject Account {proposal.subject_id}",
            entity_ind=True,
            accounts=[proposal.subject_id] if proposal.subject_id in ledger.accounts else None,
        )

    # SuspiciousActivity sibling container in strict FinCEN SAR XML 2.0 XSD child sequence:
    # AmountUnknownIndicator -> CumulativeTotalViolationAmountText -> SuspiciousActivityFromDateText -> SuspiciousActivityToDateText -> TotalSuspiciousAmountText -> SuspiciousActivityClassification
    susp = ET.SubElement(activity, _q("SuspiciousActivity"), {"SeqNum": str(seq)})
    seq += 1
    if rounded_usd <= 0:
        no_amt = ET.SubElement(susp, _q("AmountUnknownIndicator"))
        no_amt.text = "Y"
    if inst.is_continuing_activity and cumulative_whole_usd is not None and cumulative_whole_usd > 0:
        cum_el = ET.SubElement(susp, _q("CumulativeTotalViolationAmountText"))
        cum_el.text = decimal_string(cumulative_whole_usd)
    from_el = ET.SubElement(susp, _q("SuspiciousActivityFromDateText"))
    from_el.text = from_yyyymmdd
    to_el = ET.SubElement(susp, _q("SuspiciousActivityToDateText"))
    to_el.text = to_yyyymmdd
    if rounded_usd > 0:
        amt_el = ET.SubElement(susp, _q("TotalSuspiciousAmountText"))
        amt_el.text = decimal_string(rounded_usd)

    class_meta: list[dict[str, str]] = []
    for type_id, subtype_id in classifications:
        cls_el = ET.SubElement(susp, _q("SuspiciousActivityClassification"), {"SeqNum": str(seq)})
        seq += 1
        t_el = ET.SubElement(cls_el, _q("SuspiciousActivityTypeID"))
        t_el.text = type_id
        st_el = ET.SubElement(cls_el, _q("SuspiciousActivitySubtypeID"))
        st_el.text = subtype_id
        class_meta.append({"type_id": type_id, "subtype_id": subtype_id})

    # Optional structured ActivityIPAddress & CyberEventIndicators (strict FinCEN SAR XML 2.0 XSD sequence)
    for ip_ind in inst.activity_ip_addresses:
        canon_ip = validate_fincen_ip_address(ip_ind.ip_address)
        ip_el = ET.SubElement(activity, _q("ActivityIPAddress"), {"SeqNum": str(seq)})
        seq += 1
        ip_txt = ET.SubElement(ip_el, _q("IPAddressText"))
        ip_txt.text = canon_ip
        if ip_ind.timestamp_utc:
            ip_dt = parse_utc_timestamp(ip_ind.timestamp_utc)
            d_el = ET.SubElement(ip_el, _q("ActivityIPAddressDateText"))
            d_el.text = ip_dt.strftime("%Y%m%d")
            t_el = ET.SubElement(ip_el, _q("ActivityIPAddressTimeStampText"))
            t_el.text = ip_dt.strftime("%H:%M:%S")

    for cyb_ind in inst.cyber_event_indicators:
        code_clean = cyb_ind.event_type_code.strip()
        val_clean = cyb_ind.event_value_text.strip()
        if not code_clean or not val_clean:
            raise ValueError("FinCENCyberEventIndicator requires non-empty event_type_code and event_value_text")
        cyb_el = ET.SubElement(activity, _q("CyberEventIndicators"), {"SeqNum": str(seq)})
        seq += 1
        c_code = ET.SubElement(cyb_el, _q("CyberEventIndicatorsTypeCode"))
        c_code.text = code_clean
        c_val = ET.SubElement(cyb_el, _q("EventValueText"))
        c_val.text = val_clean[:4000]
        if cyb_ind.event_timestamp_utc:
            cdt = parse_utc_timestamp(cyb_ind.event_timestamp_utc)
            cd_el = ET.SubElement(cyb_el, _q("CyberEventDateText"))
            cd_el.text = cdt.strftime("%Y%m%d")
            ct_el = ET.SubElement(cyb_el, _q("CyberEventTimeStampText"))
            ct_el.text = cdt.strftime("%H:%M:%S")
        if cyb_ind.other_type_text:
            co_el = ET.SubElement(cyb_el, _q("CyberEventTypeOtherText"))
            co_el.text = cyb_ind.other_type_text.strip()[:50]

    # ActivityNarrativeInformation sibling blocks (strictly <= 4000 chars each, <= 5 blocks)
    for block_idx, chunk in enumerate(narrative_chunks, 1):
        narr_el = ET.SubElement(activity, _q("ActivityNarrativeInformation"), {"SeqNum": str(seq)})
        seq += 1
        nseq = ET.SubElement(narr_el, _q("ActivityNarrativeSequenceNumber"))
        nseq.text = str(block_idx)
        ntext = ET.SubElement(narr_el, _q("ActivityNarrativeText"))
        ntext.text = chunk

    ET.indent(root, space="  ")
    xml_bytes = b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8") + b"\n"

    readiness_issues = inst.efiling_readiness_issues()
    filing_readiness: FinCENFilingReadiness = (
        "EFILING_SUBMISSION_READY" if not readiness_issues else "DRAFT_PLACEHOLDER_TIN"
    )
    return FinCENCompilationResult(
        xml_bytes=xml_bytes,
        exact_usd_total=decimal_string(exact_usd),
        fincen_whole_dollar_usd=decimal_string(rounded_usd),
        rounding_delta_usd=decimal_string(rounding_delta),
        narrative_block_count=len(narrative_chunks),
        classifications=class_meta,
        fx_conversions=fx_conversions,
        unconverted_currencies=unconverted_currencies,
        digital_wallet_addresses=emitted_wallets,
        ip_indicator_count=len(inst.activity_ip_addresses),
        cyber_indicator_count=len(inst.cyber_event_indicators),
        prior_document_number=resolved_prior_doc,
        cumulative_whole_dollar_usd=(
            decimal_string(cumulative_whole_usd)
            if cumulative_whole_usd is not None and cumulative_whole_usd > 0
            else None
        ),
        filing_readiness=filing_readiness,
        placeholder_warnings=readiness_issues,
    )


_ACTIVITY_CHILD_RANKS: dict[str, int] = {
    _q("EFilingPriorDocumentNumber"): 0,
    _q("FilingDateText"): 1,
    _q("ActivityAssociation"): 2,
    _q("Party"): 3,
    _q("SuspiciousActivity"): 4,
    _q("ActivityIPAddress"): 5,
    _q("CyberEventIndicators"): 6,
    _q("ActivityNarrativeInformation"): 7,
}
_ASSOC_CHILD_RANKS: dict[str, int] = {
    _q("ContinuingActivityReportIndicator"): 0,
    _q("CorrectsAmendsPriorReportIndicator"): 1,
    _q("InitialReportIndicator"): 2,
    _q("JointReportIndicator"): 3,
}
_REPEATABLE_ACTIVITY_TAGS: frozenset[str] = frozenset({
    _q("Party"),
    _q("ActivityIPAddress"),
    _q("CyberEventIndicators"),
    _q("ActivityNarrativeInformation"),
})
_PARTY_CHILD_RANKS: dict[str, int] = {
    _q("ActivityPartyTypeCode"): 0,
    _q("IndividualEntityIndicator"): 1,
    _q("PartyName"): 2,
    _q("PartyIdentification"): 3,
    _q("ElectronicAddress"): 4,
    _q("Account"): 5,
}
_REPEATABLE_PARTY_TAGS: frozenset[str] = frozenset({
    _q("PartyName"),
    _q("PartyIdentification"),
    _q("ElectronicAddress"),
    _q("Account"),
})
_SUSP_CHILD_RANKS: dict[str, int] = {
    _q("AmountUnknownIndicator"): 0,
    _q("NoAmountInvolvedIndicator"): 0,
    _q("CumulativeTotalViolationAmountText"): 1,
    _q("SuspiciousActivityFromDateText"): 2,
    _q("SuspiciousActivityToDateText"): 3,
    _q("TotalSuspiciousAmountText"): 4,
    _q("SuspiciousActivityClassification"): 5,
}


def validate_fincen_sar_xml(
    xml_bytes: bytes,
    *,
    expected_exact_usd_total: Decimal | None = None,
    expected_cumulative_usd_total: Decimal | None = None,
) -> FinCENXMLValidationResult:
    """Strictly validate FinCEN SAR XML Schema 2.0 structure, XSD sequence, cardinality, and business rules."""
    errors: list[str] = []
    if b"<!DOCTYPE" in xml_bytes or b"<!ENTITY" in xml_bytes:
        return FinCENXMLValidationResult(valid=False, errors=["DTD/ENTITY declarations are forbidden (XXE defense)"])

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        return FinCENXMLValidationResult(valid=False, errors=[f"Malformed XML: {exc}"])

    if root.tag != _q("EFilingBatchXML"):
        errors.append(f"Root element must be fc2:EFilingBatchXML, got {root.tag}")

    form_code = root.find(_q("FormTypeCode"))
    if form_code is None or (form_code.text or "").strip() != "SARX":
        errors.append("Missing or invalid FormTypeCode (expected 'SARX')")

    activities = root.findall(_q("Activity"))
    if not activities:
        errors.append("EFilingBatchXML must contain at least one fc2:Activity")
        return FinCENXMLValidationResult(valid=False, errors=errors)

    act_count_attr = (root.attrib.get("ActivityCount") or "").strip()
    if not act_count_attr.isdigit() or int(act_count_attr) != len(activities):
        errors.append(
            f"EFilingBatchXML @ActivityCount ({act_count_attr!r}) does not match Activity element count ({len(activities)})"
        )

    # Document-wide @SeqNum positive numeric & uniqueness validation per FinCEN XML 2.0 User Guide
    seen_seq_nums: set[int] = set()
    for elem in root.iter():
        if "SeqNum" in elem.attrib:
            raw_seq = elem.attrib["SeqNum"].strip()
            if not raw_seq.isdigit() or len(raw_seq) > 19 or int(raw_seq) <= 0:
                errors.append(f"Element {elem.tag} has invalid @SeqNum ({raw_seq!r}); expected positive integer <= 19 digits")
            else:
                seq_int = int(raw_seq)
                if seq_int in seen_seq_nums:
                    errors.append(
                        f"Duplicate @SeqNum={seq_int} on element {elem.tag} (FinCEN XML 2.0 requires batch-unique SeqNum)"
                    )
                seen_seq_nums.add(seq_int)

    party_codes: list[str] = []
    total_party_elements = 0
    batch_amount_sum = Decimal("0")
    total_amount_text: str | None = None
    total_blocks = 0
    total_chars = 0

    for a_idx, act in enumerate(activities, 1):
        act_chars = 0
        # Enforce top-level <fc2:Activity> XSD child element sequence
        prev_act_rank = -1
        for child in act:
            rank = _ACTIVITY_CHILD_RANKS.get(child.tag)
            if rank is None:
                errors.append(f"Activity {a_idx}: unsupported child element {child.tag}")
                continue
            if rank < prev_act_rank or (rank == prev_act_rank and child.tag not in _REPEATABLE_ACTIVITY_TAGS):
                errors.append(
                    f"Activity {a_idx}: child element {child.tag} violates FinCEN SAR XML 2.0 <Activity> XSD sequence"
                )
            prev_act_rank = max(prev_act_rank, rank)

        fdate = act.findtext(_q("FilingDateText"), default="").strip()
        if len(fdate) != 8 or not fdate.isdigit():
            errors.append(f"Activity {a_idx}: FilingDateText must be YYYYMMDD, got {fdate!r}")

        # Validate <ActivityAssociation> XSD alphabetical order & <EFilingPriorDocumentNumber> rules
        assoc_el = act.find(_q("ActivityAssociation"))
        is_continuing = False
        is_corrects_amends = False
        is_initial = False
        if assoc_el is None:
            errors.append(f"Activity {a_idx}: missing mandatory ActivityAssociation element")
        else:
            prev_assoc_rank = -1
            for achild in assoc_el:
                arank = _ASSOC_CHILD_RANKS.get(achild.tag)
                if arank is None:
                    errors.append(f"Activity {a_idx}: unsupported ActivityAssociation child element {achild.tag}")
                    continue
                if arank <= prev_assoc_rank:
                    errors.append(
                        f"Activity {a_idx}: element {achild.tag} violates FinCEN SAR XML 2.0 <ActivityAssociation> XSD sequence"
                    )
                prev_assoc_rank = max(prev_assoc_rank, arank)
                ind_val = (achild.text or "").strip()
                if ind_val != "Y":
                    errors.append(
                        f"Activity {a_idx}: ActivityAssociation indicator {achild.tag} must be 'Y' (omit inactive indicators), got {ind_val!r}"
                    )
            is_continuing = (assoc_el.findtext(_q("ContinuingActivityReportIndicator"), default="").strip() == "Y")
            is_corrects_amends = (assoc_el.findtext(_q("CorrectsAmendsPriorReportIndicator"), default="").strip() == "Y")
            is_initial = (assoc_el.findtext(_q("InitialReportIndicator"), default="").strip() == "Y")
            if not (is_initial or is_continuing or is_corrects_amends):
                errors.append(
                    f"Activity {a_idx}: ActivityAssociation requires at least one of Initial/Continuing/CorrectsAmends='Y'"
                )
            if is_initial and (is_continuing or is_corrects_amends):
                errors.append(
                    f"Activity {a_idx}: InitialReportIndicator='Y' is mutually exclusive with Continuing/CorrectsAmends indicators"
                )

        prior_doc_el = act.find(_q("EFilingPriorDocumentNumber"))
        prior_doc_txt = (prior_doc_el.text or "").strip() if prior_doc_el is not None else None
        if prior_doc_txt is not None:
            if not _PRIOR_DOC_NUM_RE.fullmatch(prior_doc_txt):
                errors.append(
                    f"Activity {a_idx}: EFilingPriorDocumentNumber must be 14 numeric digits, got {prior_doc_txt!r}"
                )
            if is_initial and not (is_continuing or is_corrects_amends):
                errors.append(
                    f"Activity {a_idx}: EFilingPriorDocumentNumber is forbidden on pure Initial SAR filings"
                )
        elif is_continuing or is_corrects_amends:
            errors.append(
                f"Activity {a_idx}: Continuing or Corrected/Amended SAR requires EFilingPriorDocumentNumber (14-digit BSA ID)"
            )

        act_party_codes: set[str] = set()
        act_parties = act.findall(_q("Party"))
        total_party_elements += len(act_parties)
        for p_idx, party in enumerate(act_parties, 1):
            prev_party_rank = -1
            for pchild in party:
                prank = _PARTY_CHILD_RANKS.get(pchild.tag)
                if prank is None:
                    errors.append(f"Activity {a_idx} Party {p_idx}: unsupported Party child element {pchild.tag}")
                    continue
                if prank < prev_party_rank or (prank == prev_party_rank and pchild.tag not in _REPEATABLE_PARTY_TAGS):
                    errors.append(
                        f"Activity {a_idx} Party {p_idx}: element {pchild.tag} violates FinCEN SAR XML 2.0 <Party> XSD sequence"
                    )
                prev_party_rank = max(prev_party_rank, prank)

            code = party.findtext(_q("ActivityPartyTypeCode"), default="").strip()
            if not code:
                errors.append(f"Activity {a_idx} Party {p_idx}: missing ActivityPartyTypeCode")
            else:
                act_party_codes.add(code)
                party_codes.append(code)
            # FinCEN XML 2.0 strict rule: at most ONE legal name (PartyNameTypeCode = 'L') per Party
            legal_names = [
                pn for pn in party.findall(_q("PartyName"))
                if pn.findtext(_q("PartyNameTypeCode"), default="").strip() == "L"
            ]
            if len(legal_names) != 1:
                errors.append(
                    f"Activity {a_idx} Party {p_idx} (type {code}): must have exactly 1 legal PartyName ('L'), found {len(legal_names)}"
                )
            for ea_idx, ea_node in enumerate(party.findall(_q("ElectronicAddress")), 1):
                ea_type = ea_node.findtext(_q("ElectronicAddressTypeCode"), default="").strip()
                ea_txt = ea_node.findtext(_q("ElectronicAddressText"), default="").strip()
                if ea_type not in ("E", "U") or not ea_txt or len(ea_txt) > MAX_FINCEN_ELECTRONIC_ADDRESS_CHARS:
                    errors.append(
                        f"Activity {a_idx} Party {p_idx} ElectronicAddress {ea_idx}: invalid type ({ea_type!r}) or text length"
                    )
            for acct_idx, acct_node in enumerate(party.findall(_q("Account")), 1):
                acct_num_txt = acct_node.findtext(_q("AccountNumberText"), default="").strip()
                if not acct_num_txt:
                    errors.append(f"Activity {a_idx} Party {p_idx} Account {acct_idx}: missing AccountNumberText")
                elif len(acct_num_txt) > MAX_FINCEN_ACCOUNT_NUMBER_CHARS:
                    errors.append(
                        f"Activity {a_idx} Party {p_idx} Account {acct_idx}: AccountNumberText length ({len(acct_num_txt)}) exceeds 40-char limit"
                    )
                elif _TRUNCATED_EVM_WALLET_RE.fullmatch(acct_num_txt):
                    errors.append(
                        f"Activity {a_idx} Party {p_idx} Account {acct_idx}: TRUNCATED_EVM_WALLET_ADDRESS ({acct_num_txt!r}); "
                        "42-char EVM/CVC wallets must be emitted losslessly in <ElectronicAddress>"
                    )
                if code == "33":
                    paa_node = acct_node.find(_q("PartyAccountAssociation"))
                    paa_type = paa_node.findtext(_q("PartyAccountAssociationTypeCode"), default="").strip() if paa_node is not None else ""
                    if paa_type != "7":
                        errors.append(
                            f"Activity {a_idx} Subject Party {p_idx} Account {acct_idx}: missing PartyAccountAssociationTypeCode '7'"
                        )

        for req_code in ("35", "37", "30", "34", "33"):
            if req_code not in act_party_codes:
                errors.append(f"Activity {a_idx}: missing mandatory ActivityPartyTypeCode '{req_code}'")

        susp = act.find(_q("SuspiciousActivity"))
        if susp is None:
            errors.append(f"Activity {a_idx}: missing SuspiciousActivity element")
        else:
            # Enforce strict FinCEN SAR XML 2.0 <fc2:SuspiciousActivity> XSD sequence
            prev_susp_rank = -1
            for schild in susp:
                srank = _SUSP_CHILD_RANKS.get(schild.tag)
                if srank is None:
                    errors.append(f"Activity {a_idx}: unsupported SuspiciousActivity child element {schild.tag}")
                    continue
                is_repeatable_cls = schild.tag == _q("SuspiciousActivityClassification")
                if srank < prev_susp_rank or (srank == prev_susp_rank and not is_repeatable_cls):
                    errors.append(
                        f"Activity {a_idx}: element {schild.tag} violates FinCEN SAR XML 2.0 <SuspiciousActivity> XSD sequence "
                        "(expected AmountUnknownIndicator/FromDateText -> ToDateText -> TotalSuspiciousAmountText -> SuspiciousActivityClassification)"
                    )
                prev_susp_rank = max(prev_susp_rank, srank)

            from_d = susp.findtext(_q("SuspiciousActivityFromDateText"), default="").strip()
            to_d = susp.findtext(_q("SuspiciousActivityToDateText"), default="").strip()
            if len(from_d) != 8 or not from_d.isdigit() or len(to_d) != 8 or not to_d.isdigit():
                errors.append(f"Activity {a_idx}: SuspiciousActivity dates must be YYYYMMDD")
            elif from_d > to_d:
                errors.append(f"Activity {a_idx}: SuspiciousActivityFromDateText ({from_d}) > ToDateText ({to_d})")

            amt_unknown = susp.findtext(_q("AmountUnknownIndicator"))
            no_amt_inv = susp.findtext(_q("NoAmountInvolvedIndicator"))
            cum_txt_raw = susp.findtext(_q("CumulativeTotalViolationAmountText"))
            cum_txt = cum_txt_raw.strip() if cum_txt_raw is not None else None
            amt_txt = susp.findtext(_q("TotalSuspiciousAmountText"))
            if is_continuing:
                if cum_txt is None and amt_txt is not None:
                    errors.append(
                        f"Activity {a_idx}: ContinuingActivityReportIndicator='Y' requires CumulativeTotalViolationAmountText"
                    )
                elif cum_txt is not None:
                    if not _CUMULATIVE_WHOLE_USD_RE.fullmatch(cum_txt):
                        errors.append(
                            f"Activity {a_idx}: CumulativeTotalViolationAmountText must be 1-15 whole-dollar digits with no leading zeros, got {cum_txt!r}"
                        )
                    else:
                        cum_dec = Decimal(cum_txt)
                        if amt_txt is not None and amt_txt.strip().isdigit():
                            if cum_dec < Decimal(amt_txt.strip()):
                                errors.append(
                                    f"Activity {a_idx}: CumulativeTotalViolationAmountText ({cum_txt}) cannot be less than TotalSuspiciousAmountText ({amt_txt.strip()})"
                                )
                        if expected_cumulative_usd_total is not None:
                            exp_cum_whole = decimal_string(fincen_whole_dollar_ceiling(expected_cumulative_usd_total))
                            if cum_txt != exp_cum_whole:
                                errors.append(
                                    f"Activity {a_idx}: CumulativeTotalViolationAmountText ({cum_txt}) does not match expected cumulative USD total ({exp_cum_whole})"
                                )
            elif cum_txt is not None:
                errors.append(
                    f"Activity {a_idx}: CumulativeTotalViolationAmountText is forbidden when ContinuingActivityReportIndicator is not 'Y'"
                )
            if amt_txt is not None and (amt_unknown is not None or no_amt_inv is not None):
                errors.append(
                    f"Activity {a_idx}: TotalSuspiciousAmountText is mutually exclusive with AmountUnknownIndicator/NoAmountInvolvedIndicator"
                )
            elif amt_txt is None and amt_unknown is None and no_amt_inv is None:
                errors.append(
                    f"Activity {a_idx}: SuspiciousActivity requires TotalSuspiciousAmountText or AmountUnknownIndicator"
                )

            if amt_txt is not None:
                total_amount_text = amt_txt.strip()
                if not total_amount_text.isdigit():
                    errors.append(
                        f"Activity {a_idx}: TotalSuspiciousAmountText must be whole dollars only (no decimals), got {total_amount_text!r}"
                    )
                else:
                    batch_amount_sum += Decimal(total_amount_text)
                    if expected_exact_usd_total is not None:
                        expected_whole = decimal_string(fincen_whole_dollar_ceiling(expected_exact_usd_total))
                        if total_amount_text != expected_whole:
                            errors.append(
                                f"Activity {a_idx}: TotalSuspiciousAmountText ({total_amount_text}) does not match "
                                f"FinCEN ceiling of exact USD total ({expected_whole})"
                            )
            elif expected_exact_usd_total is not None and fincen_whole_dollar_ceiling(expected_exact_usd_total) > 0:
                errors.append(
                    f"Activity {a_idx}: missing TotalSuspiciousAmountText for positive expected USD total ({expected_exact_usd_total})"
                )

            seen_subtypes: set[tuple[str, str]] = set()
            cls_nodes = susp.findall(_q("SuspiciousActivityClassification"))
            if not cls_nodes:
                errors.append(f"Activity {a_idx}: at least one SuspiciousActivityClassification is required")
            for cls_el in cls_nodes:
                tid = cls_el.findtext(_q("SuspiciousActivityTypeID"), default="").strip()
                stid = cls_el.findtext(_q("SuspiciousActivitySubtypeID"), default="").strip()
                if not tid or not stid:
                    errors.append(f"Activity {a_idx}: SuspiciousActivityClassification missing TypeID or SubtypeID")
                elif (tid, stid) in seen_subtypes:
                    errors.append(f"Activity {a_idx}: duplicate SuspiciousActivityClassification ({tid}, {stid})")
                else:
                    seen_subtypes.add((tid, stid))

        for ip_idx, ip_node in enumerate(act.findall(_q("ActivityIPAddress")), 1):
            ip_val = ip_node.findtext(_q("IPAddressText"), default="").strip()
            try:
                validate_fincen_ip_address(ip_val)
            except ValueError as exc:
                errors.append(f"Activity {a_idx} ActivityIPAddress {ip_idx}: {exc}")

        for cyb_idx, cyb_node in enumerate(act.findall(_q("CyberEventIndicators")), 1):
            c_code = cyb_node.findtext(_q("CyberEventIndicatorsTypeCode"), default="").strip()
            c_val = cyb_node.findtext(_q("EventValueText"), default="").strip()
            if not c_code or not c_val:
                errors.append(
                    f"Activity {a_idx} CyberEventIndicators {cyb_idx}: missing CyberEventIndicatorsTypeCode or EventValueText"
                )

        narr_nodes = act.findall(_q("ActivityNarrativeInformation"))
        if not narr_nodes:
            errors.append(f"Activity {a_idx}: missing ActivityNarrativeInformation")
        elif len(narr_nodes) > MAX_NARRATIVE_BLOCKS:
            errors.append(f"Activity {a_idx}: {len(narr_nodes)} narrative blocks exceeds FinCEN max ({MAX_NARRATIVE_BLOCKS})")
        for idx, nnode in enumerate(narr_nodes, 1):
            seq_num = nnode.findtext(_q("ActivityNarrativeSequenceNumber"), default="").strip()
            ntext = nnode.findtext(_q("ActivityNarrativeText"), default="")
            if seq_num != str(idx):
                errors.append(f"Activity {a_idx}: narrative block sequence mismatch (expected {idx}, got {seq_num!r})")
            if not ntext.strip():
                errors.append(f"Activity {a_idx}: narrative block {idx} is empty")
            if len(ntext) > MAX_NARRATIVE_BLOCK_CHARS:
                errors.append(f"Activity {a_idx}: narrative block {idx} length {len(ntext)} > {MAX_NARRATIVE_BLOCK_CHARS}")
            total_blocks += 1
            act_chars += len(ntext)
            total_chars += len(ntext)

        if act_chars > MAX_NARRATIVE_TOTAL_CHARS:
            errors.append(f"Activity {a_idx}: total narrative length {act_chars} > {MAX_NARRATIVE_TOTAL_CHARS}")

    party_count_attr = (root.attrib.get("PartyCount") or "").strip()
    if not party_count_attr.isdigit() or int(party_count_attr) != total_party_elements:
        errors.append(
            f"EFilingBatchXML @PartyCount ({party_count_attr!r}) does not match actual Party element count ({total_party_elements})"
        )

    batch_total_attr = (root.attrib.get("TotalAmount") or "").strip()
    if not batch_total_attr.isdigit() or Decimal(batch_total_attr) != batch_amount_sum:
        errors.append(
            f"EFilingBatchXML @TotalAmount ({batch_total_attr!r}) does not match sum of Activity suspicious amounts ({decimal_string(batch_amount_sum)})"
        )

    placeholder_warnings: list[str] = []
    for act in activities:
        for party in act.findall(_q("Party")):
            pcode = party.findtext(_q("ActivityPartyTypeCode"), default="").strip()
            if pcode in ("35", "30", "34"):
                for pn in party.findall(_q("PartyName")):
                    if pn.findtext(_q("PartyNameTypeCode"), default="").strip() == "L":
                        rname = pn.findtext(_q("RawPartyFullName"), default="").strip()
                        if _has_placeholder_name_marker(rname):
                            placeholder_warnings.append(
                                f"Party {pcode} RawPartyFullName ({rname!r}) contains an unfiled draft placeholder"
                            )
            if pcode in ("35", "30"):
                tins = [
                    pid.findtext(_q("PartyIdentificationNumberText"), default="").strip()
                    for pid in party.findall(_q("PartyIdentification"))
                    if pid.findtext(_q("PartyIdentificationTypeCode"), default="").strip() in ("2", "4")
                ]
                if not tins:
                    placeholder_warnings.append(f"Party {pcode} is missing a 9-digit TIN PartyIdentification")
                else:
                    for tin_val in tins:
                        if _is_placeholder_tin(tin_val):
                            placeholder_warnings.append(
                                f"Party {pcode} TIN ({tin_val!r}) is a placeholder or non-9-digit TIN"
                            )

    readiness_val: FinCENFilingReadiness = (
        "EFILING_SUBMISSION_READY" if (not errors and not placeholder_warnings) else "DRAFT_PLACEHOLDER_TIN"
    )
    return FinCENXMLValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        party_type_codes=party_codes,
        total_suspicious_amount=total_amount_text,
        narrative_blocks=total_blocks,
        narrative_total_chars=total_chars,
        filing_readiness=readiness_val,
        placeholder_warnings=placeholder_warnings,
    )
