"""Deterministic External TMS / Vendor Schema Intake Compiler (`argus_verify/adapters/tms_intake.py`).

Converts flat denormalized CSV, JSONL, or JSON alert & transaction exports from real AML case
management and payment platforms (`Unit21`, `Sardine`, `Hummingbird`, `NICE Actimize / Verafin`,
`GENIUS Act` PPSI stablecoin rails, or custom declarative JSON/YAML `TMSMappingSpec`) into a
bi-temporal `CanonicalLedger` + optional `list[HistoricalCohortCase]` at $0.00 LLM tokens and
0 extra core PyPI dependencies.

Cryptographic & Accounting Invariants (Fail-Closed):
  1. Zero IEEE-754 binary floats in JSON/JSONL inputs (`parse_float` rejection) and strict
     plain-decimal monetary parsing (`parse_positive_money`, zero silent rounding or truncation).
  2. Strict row & amount conservation: every non-empty source row maps deterministically to a
     canonical `TransactionRecord` (or raises `TMSIntakeError` naming exact row/column); zero
     silent row drops or heuristic guessing.
  3. Cryptographic provenance certificate (`IntakeMappingCertificate`, domain
     `b"argus.intake.mapping.v1"`) pinning `spec_digest`, `source_sha256`, `input_row_count`,
     `emitted_transaction_count`, and exact `total_volume_by_currency` into
     `CanonicalLedger.reconciliation["intake_mapping"]` and `CanonicalLedger.ledger_digest()`.
  4. Dynamic non-hardcoded `valid_from` derived from earliest observed `event_at`, strict UTC
     timestamp normalization, and bounded DoS guards (`50 MiB`, `250k` rows, `4,096`-char cells).
"""
from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..canonical import (
    canonical_digest,
    decimal_string,
    exact_sum,
    parse_positive_money,
    parse_utc_timestamp,
    sha256_hex,
)
from ..crypto import (
    AnySigner,
    serialize_signature_envelope,
    validate_signature_envelope_structure,
    verify_any_signature_envelope,
)
from ..ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    LedgerError,
    RecordProvenance,
    RelationshipRecord,
    SourceFileMeta,
    TransactionRecord,
)

if TYPE_CHECKING:
    from ..replay import HistoricalCohortCase, LegacyDisposition

INTAKE_MAPPING_VERSION = "argus-intake-mapping-v1"
INTAKE_MAPPING_DIGEST_DOMAIN = b"argus.intake.mapping.v1"
INTAKE_MAPPING_SIG_DOMAIN = b"argus.intake.mapping.sig.v1"

MAX_TMS_BYTES: int = 50 * 1024 * 1024
MAX_TMS_ROWS: int = 250_000
MAX_TMS_CELL_CHARS: int = 4_096
MAX_SPEC_BYTES: int = 256 * 1024
MAX_SPEC_LINES: int = 500

TMSFormat = Literal["CSV", "JSONL", "JSON"]
TimestampMode = Literal["ISO8601_UTC", "EPOCH_SECONDS", "EPOCH_MILLISECONDS"]

_ISO_CCY_RE = re.compile(r"^[A-Z]{3,5}$")
_ISO_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_UNQUOTED_YAML_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d+|\d+(?:\.\d+)?[eE][+-]?\d+)$")
_NAIVE_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?$"
)
_SIGNED_DECIMAL_RE = re.compile(r"^([+-]?)([0-9]+(?:\.[0-9]{1,10})?)$")

_EVENT_TYPE_ALIASES: Mapping[str, Literal["TRANSFER", "CASH_DEPOSIT", "CASH_WITHDRAWAL", "FX_CONVERSION", "REVERSAL", "UNSUPPORTED"]] = {
    "TRANSFER": "TRANSFER",
    "WIRE": "TRANSFER",
    "ACH": "TRANSFER",
    "PAYMENT": "TRANSFER",
    "PAYOUT": "TRANSFER",
    "P2P": "TRANSFER",
    "SEPA": "TRANSFER",
    "FEDWIRE": "TRANSFER",
    "SWIFT": "TRANSFER",
    "STABLECOIN_TRANSFER": "TRANSFER",
    "TOKEN_TRANSFER": "TRANSFER",
    "ERC20_TRANSFER": "TRANSFER",
    "ONCHAIN_TRANSFER": "TRANSFER",
    "CASH_DEPOSIT": "CASH_DEPOSIT",
    "DEPOSIT": "CASH_DEPOSIT",
    "CASH_IN": "CASH_DEPOSIT",
    "CASH_WITHDRAWAL": "CASH_WITHDRAWAL",
    "WITHDRAWAL": "CASH_WITHDRAWAL",
    "CASH_OUT": "CASH_WITHDRAWAL",
    "FX_CONVERSION": "FX_CONVERSION",
    "FX": "FX_CONVERSION",
    "CURRENCY_EXCHANGE": "FX_CONVERSION",
    "SWAP": "FX_CONVERSION",
    "REVERSAL": "REVERSAL",
    "RETURN": "REVERSAL",
    "CHARGEBACK": "REVERSAL",
    "REFUND": "REVERSAL",
    "PACS004": "REVERSAL",
    "FEE": "UNSUPPORTED",
    "WIRE_FEE": "UNSUPPORTED",
    "UNSUPPORTED": "UNSUPPORTED",
}

_STATUS_ALIASES: Mapping[str, Literal["POSTED", "PENDING", "CANCELLED"]] = {
    "POSTED": "POSTED",
    "SETTLED": "POSTED",
    "COMPLETED": "POSTED",
    "COMPLETE": "POSTED",
    "BOOKED": "POSTED",
    "BOOK": "POSTED",
    "CONFIRMED": "POSTED",
    "FINALIZED": "POSTED",
    "SUCCESS": "POSTED",
    "CLEARED": "POSTED",
    "PENDING": "PENDING",
    "PROCESSING": "PENDING",
    "INITIATED": "PENDING",
    "REVERSED": "CANCELLED",
    "RETURNED": "CANCELLED",
    "CANCELLED": "CANCELLED",
    "CANCELED": "CANCELLED",
    "VOID": "CANCELLED",
    "FAILED": "CANCELLED",
    "REJECTED": "CANCELLED",
    "REVERTED": "CANCELLED",
}

_ENTITY_TYPE_ALIASES: Mapping[str, Literal["PERSON", "BUSINESS", "UNKNOWN"]] = {
    "PERSON": "PERSON",
    "INDIVIDUAL": "PERSON",
    "CONSUMER": "PERSON",
    "NATURAL_PERSON": "PERSON",
    "RETAIL": "PERSON",
    "BUSINESS": "BUSINESS",
    "CORPORATE": "BUSINESS",
    "COMPANY": "BUSINESS",
    "ORGANIZATION": "BUSINESS",
    "ORG": "BUSINESS",
    "ENTITY": "BUSINESS",
    "MERCHANT": "BUSINESS",
    "LLC": "BUSINESS",
    "UNKNOWN": "UNKNOWN",
}

_INBOUND_DIRECTIONS: frozenset[str] = frozenset({"CREDIT", "CR", "INBOUND", "IN", "RECEIVE", "RECEIVED"})
_OUTBOUND_DIRECTIONS: frozenset[str] = frozenset({"DEBIT", "DR", "OUTBOUND", "OUT", "SEND", "SENT"})
_CRYPTO_CURRENCIES: frozenset[str] = frozenset({"USDC", "PYUSD", "USDT", "BTC", "ETH", "USDP"})


class TMSIntakeError(LedgerError):
    """Raised fail-closed on invalid TMS mapping specs, schema mismatches, floats, or conservation breaks."""


class TMSMappingSpec(BaseModel):
    """Declarative zero-code schema mapping from an external vendor/TMS export to CanonicalLedger."""

    model_config = ConfigDict(extra="forbid")

    spec_id: str = Field(min_length=1, max_length=64)
    vendor: str = Field(min_length=1, max_length=64)
    tx_id_col: str = Field(min_length=1, max_length=128)
    amount_col: str = Field(min_length=1, max_length=128)
    event_at_col: str = Field(min_length=1, max_length=128)
    source_account_col: str = Field(min_length=1, max_length=128)
    target_account_col: str = Field(min_length=1, max_length=128)

    currency_col: str | None = None
    default_currency: str = "USD"
    posted_at_col: str | None = None
    direction_col: str | None = None
    event_type_col: str | None = None
    default_event_type: Literal["TRANSFER", "CASH_DEPOSIT", "CASH_WITHDRAWAL", "FX_CONVERSION", "REVERSAL", "UNSUPPORTED"] = "TRANSFER"
    status_col: str | None = None
    default_status: Literal["POSTED", "PENDING", "CANCELLED"] = "POSTED"
    payment_format_col: str | None = None
    default_payment_format: str | None = None
    related_event_id_col: str | None = None
    fx_counter_amount_col: str | None = None
    fx_counter_currency_col: str | None = None
    external_ref_col: str | None = None

    source_entity_col: str | None = None
    source_entity_name_col: str | None = None
    source_entity_type_col: str | None = None
    source_country_col: str | None = None
    target_entity_col: str | None = None
    target_entity_name_col: str | None = None
    target_entity_type_col: str | None = None
    target_country_col: str | None = None

    case_id_col: str | None = None
    subject_id_col: str | None = None
    legacy_disposition_col: str | None = None
    legacy_analyst_id_col: str | None = None
    legacy_notes_col: str | None = None

    valid_from_col: str | None = None
    valid_to_col: str | None = None
    posting_group_id_col: str | None = None
    posting_leg_col: str | None = None

    allow_signed_amounts: bool = False
    timestamp_mode: TimestampMode = "ISO8601_UTC"
    assume_naive_utc: bool = True

    @field_validator("default_currency")
    @classmethod
    def _validate_default_currency(cls, v: str) -> str:
        ccy = v.strip().upper()
        if not _ISO_CCY_RE.fullmatch(ccy):
            raise ValueError(f"default_currency must be 3-5 uppercase ASCII letters, got {v!r}")
        return ccy

    def required_columns(self) -> tuple[str, ...]:
        """Return mandatory source columns required for unambiguous mapping."""
        return (
            self.tx_id_col,
            self.amount_col,
            self.event_at_col,
            self.source_account_col,
            self.target_account_col,
        )

    def spec_digest(self) -> str:
        """Deterministic RFC-8785 digest of this mapping specification."""
        return canonical_digest(self.model_dump(mode="json"), domain=INTAKE_MAPPING_DIGEST_DOMAIN)


TMS_PRESETS: Mapping[str, TMSMappingSpec] = {
    "unit21": TMSMappingSpec(
        spec_id="preset-unit21-v1",
        vendor="Unit21",
        tx_id_col="txn_id",
        amount_col="txn_amount",
        currency_col="currency_code",
        event_at_col="txn_timestamp",
        posted_at_col="posted_timestamp",
        source_account_col="sender_account_id",
        target_account_col="receiver_account_id",
        source_entity_col="sender_entity_id",
        source_entity_name_col="sender_name",
        source_entity_type_col="sender_entity_type",
        source_country_col="sender_country",
        target_entity_col="receiver_entity_id",
        target_entity_name_col="receiver_name",
        target_entity_type_col="receiver_entity_type",
        target_country_col="receiver_country",
        event_type_col="txn_type",
        status_col="txn_status",
        payment_format_col="payment_rail",
        related_event_id_col="parent_txn_id",
        fx_counter_amount_col="fx_counter_amount",
        fx_counter_currency_col="fx_counter_currency",
        external_ref_col="external_ref",
        case_id_col="alert_id",
        subject_id_col="subject_entity_id",
        legacy_disposition_col="disposition",
        legacy_analyst_id_col="analyst_id",
        legacy_notes_col="analyst_notes",
    ),
    "sardine": TMSMappingSpec(
        spec_id="preset-sardine-v1",
        vendor="Sardine",
        tx_id_col="transaction_id",
        amount_col="amount",
        currency_col="currency",
        event_at_col="created_at",
        posted_at_col="settled_at",
        source_account_col="account_id",
        target_account_col="counterparty_account_id",
        direction_col="direction",
        source_entity_col="customer_id",
        source_entity_name_col="customer_name",
        source_entity_type_col="customer_type",
        source_country_col="customer_country",
        target_entity_col="counterparty_id",
        target_entity_name_col="counterparty_name",
        target_entity_type_col="counterparty_type",
        target_country_col="counterparty_country",
        event_type_col="event_type",
        status_col="status",
        payment_format_col="payment_method",
        related_event_id_col="reversal_of_id",
        external_ref_col="rail_reference",
        case_id_col="case_id",
        subject_id_col="customer_id",
        legacy_disposition_col="ai_disposition",
        legacy_analyst_id_col="reviewer_id",
        legacy_notes_col="triage_notes",
    ),
    "hummingbird": TMSMappingSpec(
        spec_id="preset-hummingbird-v1",
        vendor="Hummingbird",
        tx_id_col="event_id",
        amount_col="amount_str",
        currency_col="currency",
        event_at_col="occurred_at",
        posted_at_col="booked_at",
        source_account_col="originator_account",
        target_account_col="beneficiary_account",
        source_entity_col="originator_id",
        source_entity_name_col="originator_name",
        source_entity_type_col="originator_type",
        source_country_col="originator_country",
        target_entity_col="beneficiary_id",
        target_entity_name_col="beneficiary_name",
        target_entity_type_col="beneficiary_type",
        target_country_col="beneficiary_country",
        event_type_col="event_category",
        status_col="state",
        payment_format_col="channel",
        related_event_id_col="reversed_event_id",
        external_ref_col="wire_reference",
        case_id_col="investigation_id",
        subject_id_col="primary_subject_id",
        legacy_disposition_col="sar_decision",
        legacy_analyst_id_col="investigator",
        legacy_notes_col="case_summary",
    ),
    "actimize": TMSMappingSpec(
        spec_id="preset-actimize-v1",
        vendor="NICE Actimize / Verafin",
        tx_id_col="TXN_REF_ID",
        amount_col="TXN_AMT",
        currency_col="TXN_CCY_CD",
        event_at_col="TXN_EXEC_TS",
        posted_at_col="TXN_POST_TS",
        source_account_col="ORIG_ACCT_NUM",
        target_account_col="BENE_ACCT_NUM",
        source_entity_col="ORIG_PARTY_ID",
        source_entity_name_col="ORIG_PARTY_NAME",
        source_entity_type_col="ORIG_PARTY_TYPE",
        source_country_col="ORIG_COUNTRY_CD",
        target_entity_col="BENE_PARTY_ID",
        target_entity_name_col="BENE_PARTY_NAME",
        target_entity_type_col="BENE_PARTY_TYPE",
        target_country_col="BENE_COUNTRY_CD",
        event_type_col="TXN_TYPE_CD",
        status_col="TXN_STATUS_CD",
        payment_format_col="PAYMENT_CHANNEL",
        related_event_id_col="ORIG_TXN_REF_ID",
        external_ref_col="IMAD_OR_UETR",
        case_id_col="ALERT_KEY",
        subject_id_col="SUBJECT_PARTY_ID",
        legacy_disposition_col="ALERT_DISPOSITION",
        legacy_analyst_id_col="ANALYST_USER_ID",
        legacy_notes_col="ALERT_NOTES",
    ),
    "ppsi_stablecoin": TMSMappingSpec(
        spec_id="preset-ppsi-stablecoin-v1",
        vendor="GENIUS Act PPSI Stablecoin Rail",
        tx_id_col="tx_hash",
        amount_col="token_amount",
        currency_col="token_symbol",
        default_currency="USDC",
        event_at_col="block_timestamp",
        posted_at_col="finalized_timestamp",
        source_account_col="from_wallet",
        target_account_col="to_wallet",
        source_entity_col="from_entity_id",
        source_entity_name_col="from_entity_name",
        source_entity_type_col="from_entity_type",
        source_country_col="from_jurisdiction",
        target_entity_col="to_entity_id",
        target_entity_name_col="to_entity_name",
        target_entity_type_col="to_entity_type",
        target_country_col="to_jurisdiction",
        event_type_col="tx_kind",
        status_col="finality_status",
        payment_format_col="rail_protocol",
        default_payment_format="USDC",
        related_event_id_col="related_tx_hash",
        external_ref_col="block_hash",
        case_id_col="case_id",
        subject_id_col="subject_id",
        legacy_disposition_col="triage_disposition",
        legacy_analyst_id_col="reviewer_id",
        legacy_notes_col="triage_notes",
    ),
    "chainalysis": TMSMappingSpec(
        spec_id="preset-chainalysis-kyt-v1",
        vendor="Chainalysis KYT",
        tx_id_col="transfer_reference",
        amount_col="asset_amount",
        currency_col="asset_symbol",
        default_currency="USDC",
        event_at_col="block_time_utc",
        posted_at_col="confirmed_time_utc",
        source_account_col="sending_address",
        target_account_col="receiving_address",
        source_entity_col="sending_cluster_id",
        source_entity_name_col="sending_cluster_name",
        source_entity_type_col="sending_cluster_category",
        source_country_col="sending_jurisdiction",
        target_entity_col="receiving_cluster_id",
        target_entity_name_col="receiving_cluster_name",
        target_entity_type_col="receiving_cluster_category",
        target_country_col="receiving_jurisdiction",
        event_type_col="transfer_type",
        status_col="confirmation_status",
        payment_format_col="network_rail",
        default_payment_format="USDC",
        related_event_id_col="parent_transfer_reference",
        external_ref_col="tx_hash_hex",
        case_id_col="kyt_alert_id",
        subject_id_col="external_user_id",
        legacy_disposition_col="kyt_alert_status",
        legacy_analyst_id_col="assigned_analyst",
        legacy_notes_col="kyt_notes",
    ),
    "stripe_treasury": TMSMappingSpec(
        spec_id="preset-stripe-treasury-v1",
        vendor="Stripe Treasury BaaS",
        tx_id_col="treasury_entry_id",
        amount_col="gross_amount_decimal",
        currency_col="iso_currency",
        default_currency="USD",
        event_at_col="transacted_at_utc",
        posted_at_col="settled_at_utc",
        source_account_col="financial_account_from",
        target_account_col="financial_account_to",
        source_entity_col="connected_account_from",
        source_entity_name_col="originator_legal_name",
        source_entity_type_col="originator_entity_kind",
        source_country_col="originator_country_iso",
        target_entity_col="connected_account_to",
        target_entity_name_col="beneficiary_legal_name",
        target_entity_type_col="beneficiary_entity_kind",
        target_country_col="beneficiary_country_iso",
        event_type_col="flow_type",
        status_col="flow_status",
        payment_format_col="rail_network",
        default_payment_format="ACH",
        related_event_id_col="reversed_entry_id",
        external_ref_col="network_trace_id",
        case_id_col="compliance_case_id",
        subject_id_col="platform_subject_id",
        legacy_disposition_col="review_outcome",
        legacy_analyst_id_col="reviewer_email",
        legacy_notes_col="review_summary",
    ),
}

TMS_PRESET_NAMES: tuple[str, ...] = tuple(sorted(TMS_PRESETS))


@dataclass(frozen=True)
class IntakeMappingCertificate:
    """Cryptographically pinned provenance & conservation proof for external TMS ingestion."""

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


@dataclass(frozen=True)
class TMSIntakeResult:
    """Output of deterministic external TMS / vendor export ingestion."""

    ledger: CanonicalLedger
    certificate: IntakeMappingCertificate
    spec: TMSMappingSpec
    cohort_cases: list[HistoricalCohortCase]

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "ledger_digest": self.ledger.ledger_digest(),
            "namespace": self.ledger.namespace,
            "certificate": self.certificate.to_dict(),
            "cohort_case_count": len(self.cohort_cases),
        }


def _strict_no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise TMSIntakeError(f"Duplicate JSON key rejected fail-closed: {k!r}")
        out[k] = v
    return out


def _reject_json_float(raw: str) -> Any:
    raise TMSIntakeError(
        f"Binary IEEE-754 JSON float {raw!r} rejected fail-closed: encode exact decimal amounts as strings"
    )


def _loads_strict_json(raw_text: str) -> Any:
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_strict_no_dup_pairs,
            parse_float=_reject_json_float,
            parse_constant=_reject_json_float,
        )
    except TMSIntakeError:
        raise
    except json.JSONDecodeError as exc:
        raise TMSIntakeError(f"Malformed JSON in TMS payload: {exc}") from None


def _parse_bounded_spec_yaml(text: str) -> dict[str, Any]:
    """Parse strictly bounded flat key:value YAML for TMSMappingSpec (zero anchors/floats/tabs)."""
    lines = text.splitlines()
    if len(lines) > MAX_SPEC_LINES:
        raise TMSIntakeError(f"TMS mapping YAML exceeds MAX_SPEC_LINES ({MAX_SPEC_LINES})")
    bool_fields = {"allow_signed_amounts", "assume_naive_utc"}
    doc: dict[str, Any] = {}
    for lineno, raw_line in enumerate(lines, 1):
        if "\t" in raw_line:
            raise TMSIntakeError(f"YAML line {lineno}: tab indentation is forbidden")
        # Strip comments outside quotes
        in_s = False
        in_d = False
        cut = len(raw_line)
        for idx, ch in enumerate(raw_line):
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif ch == "#" and not in_s and not in_d and (idx == 0 or raw_line[idx - 1].isspace()):
                cut = idx
                break
        cleaned = raw_line[:cut].strip()
        if not cleaned:
            continue
        if cleaned.startswith(("&", "*", "!", "%", "---", "...")):
            raise TMSIntakeError(f"YAML line {lineno}: forbidden YAML directive/anchor/tag")
        if ":" not in cleaned:
            raise TMSIntakeError(f"YAML line {lineno}: expected 'key: value', got {cleaned!r}")
        key, rest = cleaned.split(":", 1)
        key = key.strip()
        val = rest.strip()
        if key in doc:
            raise TMSIntakeError(f"YAML line {lineno}: duplicate key {key!r}")
        if val in ("", "null", "~", "None"):
            doc[key] = None
            continue
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            unquoted = val[1:-1]
        else:
            if val.startswith(("&", "*", "!")):
                raise TMSIntakeError(f"YAML line {lineno}: YAML anchors/aliases/tags are forbidden")
            if _UNQUOTED_YAML_FLOAT_RE.fullmatch(val):
                raise TMSIntakeError(f"YAML line {lineno}: unquoted float {val!r} is forbidden")
            unquoted = val
        if key in bool_fields:
            low = unquoted.lower()
            if low in ("true", "yes", "1"):
                doc[key] = True
            elif low in ("false", "no", "0"):
                doc[key] = False
            else:
                raise TMSIntakeError(f"YAML line {lineno}: invalid boolean for {key!r}: {val!r}")
        else:
            doc[key] = unquoted
    return doc


def load_tms_mapping_spec(spec_or_preset: TMSMappingSpec | Mapping[str, Any] | Path | str) -> TMSMappingSpec:
    """Resolve a built-in vendor preset name, inline Mapping, or JSON/YAML file path to TMSMappingSpec."""
    if isinstance(spec_or_preset, TMSMappingSpec):
        return spec_or_preset
    if isinstance(spec_or_preset, Mapping):
        raw_json = json.dumps(dict(spec_or_preset))
        # Reject floats inside inline mappings too
        parsed = _loads_strict_json(raw_json)
        try:
            return TMSMappingSpec.model_validate(parsed)
        except Exception as exc:
            raise TMSIntakeError(f"Invalid TMSMappingSpec mapping: {exc}") from None

    if isinstance(spec_or_preset, str):
        key = spec_or_preset.strip().lower()
        if key in TMS_PRESETS:
            return TMS_PRESETS[key]
        path = Path(spec_or_preset)
    else:
        path = spec_or_preset

    if not path.is_file():
        raise TMSIntakeError(
            f"Unknown TMS preset or missing mapping spec file: {spec_or_preset!r} "
            f"(built-in presets: {list(TMS_PRESET_NAMES)}, or 'auto')"
        )
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_SPEC_BYTES or b"\x00" in raw_bytes:
        raise TMSIntakeError(f"TMS mapping spec exceeds size cap or contains NUL bytes: {path}")
    text = raw_bytes.decode("utf-8-sig")
    if path.suffix.lower() in (".yaml", ".yml"):
        parsed = _parse_bounded_spec_yaml(text)
    else:
        parsed = _loads_strict_json(text)
        if not isinstance(parsed, dict):
            raise TMSIntakeError("TMS mapping spec JSON root must be an object")
    try:
        return TMSMappingSpec.model_validate(parsed)
    except Exception as exc:
        raise TMSIntakeError(f"Invalid TMSMappingSpec in {path}: {exc}") from None


def detect_tms_preset(headers: Sequence[str]) -> tuple[str, TMSMappingSpec]:
    """Deterministically detect a single unambiguous built-in vendor preset from column headers."""
    header_set = {h.strip() for h in headers if h and h.strip()}
    matches: list[tuple[str, TMSMappingSpec]] = []
    for name in TMS_PRESET_NAMES:
        spec = TMS_PRESETS[name]
        if set(spec.required_columns()).issubset(header_set):
            matches.append((name, spec))
    if len(matches) == 1:
        return matches[0]
    if not matches:
        ranked_missing: list[tuple[int, str, list[str]]] = []
        for name in TMS_PRESET_NAMES:
            spec = TMS_PRESETS[name]
            missing = [c for c in spec.required_columns() if c not in header_set]
            ranked_missing.append((len(missing), name, missing))
        ranked_missing.sort(key=lambda t: (t[0], t[1]))
        hints = "; ".join(f"{nm} needs {miss}" for _, nm, miss in ranked_missing[:3])
        raise TMSIntakeError(
            f"Could not match headers {sorted(header_set)[:12]} to any built-in TMS preset "
            f"({list(TMS_PRESET_NAMES)}). Closest presets: {hints}. "
            "Run `argus --schema presets` for full column specs or provide an explicit --intake-map JSON/YAML spec"
        )
    raise TMSIntakeError(
        f"Ambiguous TMS headers matched multiple presets {[m[0] for m in matches]}; "
        f"specify an explicit preset name instead of 'auto'"
    )


def _normalize_timestamp(raw_val: str, *, mode: TimestampMode, assume_naive_utc: bool, row_num: int, col: str) -> str:
    s = raw_val.strip()
    if not s:
        raise TMSIntakeError(f"Row {row_num} column {col!r}: empty timestamp")
    if mode in ("EPOCH_SECONDS", "EPOCH_MILLISECONDS"):
        if not re.fullmatch(r"[0-9]{1,16}", s):
            raise TMSIntakeError(
                f"Row {row_num} column {col!r}: expected integer {mode} timestamp, got {raw_val!r}"
            )
        ival = int(s)
        try:
            epoch_zero = datetime(1970, 1, 1, tzinfo=UTC)
            dt = (
                epoch_zero + timedelta(milliseconds=ival)
                if mode == "EPOCH_MILLISECONDS"
                else epoch_zero + timedelta(seconds=ival)
            )
        except (OverflowError, OSError, ValueError) as exc:
            raise TMSIntakeError(f"Row {row_num} column {col!r}: invalid epoch timestamp {raw_val!r}: {exc}") from None
        return dt.isoformat().replace("+00:00", "Z")

    # ISO8601_UTC
    try:
        dt = parse_utc_timestamp(s)
        return dt.isoformat().replace("+00:00", "Z")
    except Exception:
        pass
    if assume_naive_utc:
        m = _NAIVE_TS_RE.fullmatch(s)
        if m is not None:
            iso_candidate = f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}"
            if m.group(7):
                iso_candidate += f".{m.group(7)}"
            iso_candidate += "Z"
            try:
                dt = parse_utc_timestamp(iso_candidate)
                return dt.isoformat().replace("+00:00", "Z")
            except Exception:
                pass
    raise TMSIntakeError(
        f"Row {row_num} column {col!r}: unparseable UTC timestamp {raw_val!r} "
        f"(expected ISO-8601 UTC or explicit timezone offset)"
    )


def _parse_amount_cell(raw_val: Any, *, allow_signed: bool, row_num: int, col: str) -> tuple[Decimal, bool]:
    """Parse exact monetary amount string/int. Returns `(positive_decimal, was_negative)`."""
    if isinstance(raw_val, (float, bool)):
        raise TMSIntakeError(
            f"Row {row_num} column {col!r}: binary float/bool amount {raw_val!r} rejected fail-closed"
        )
    s = str(raw_val).strip()
    if not s:
        raise TMSIntakeError(f"Row {row_num} column {col!r}: empty monetary amount")
    m = _SIGNED_DECIMAL_RE.fullmatch(s)
    if m is None:
        raise TMSIntakeError(
            f"Row {row_num} column {col!r}: invalid plain decimal amount {raw_val!r} "
            f"(no currency symbols, commas, or scientific notation permitted)"
        )
    sign, mag_str = m.group(1), m.group(2)
    is_neg = sign == "-"
    if is_neg and not allow_signed:
        raise TMSIntakeError(
            f"Row {row_num} column {col!r}: negative amount {raw_val!r} rejected "
            f"(set allow_signed_amounts=True or use direction_col)"
        )
    try:
        dec = parse_positive_money(mag_str)
    except Exception as exc:
        raise TMSIntakeError(f"Row {row_num} column {col!r}: {exc}") from None
    return dec, is_neg


def _read_raw_records(
    raw_bytes: bytes,
    *,
    source_format: TMSFormat | Literal["AUTO"],
    source_filename: str,
) -> tuple[TMSFormat, list[str], list[dict[str, Any]]]:
    if not raw_bytes or not raw_bytes.strip():
        raise TMSIntakeError("TMS export payload cannot be empty")
    if len(raw_bytes) > MAX_TMS_BYTES:
        raise TMSIntakeError(f"TMS export exceeds MAX_TMS_BYTES ({MAX_TMS_BYTES} bytes)")
    if b"\x00" in raw_bytes:
        raise TMSIntakeError("TMS export contains forbidden NUL bytes")
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise TMSIntakeError(f"TMS export is not valid UTF-8: {exc}") from None

    fmt: TMSFormat
    if source_format == "AUTO":
        lower_fn = source_filename.lower()
        stripped = text.lstrip()
        if lower_fn.endswith(".jsonl") or lower_fn.endswith(".ndjson"):
            fmt = "JSONL"
        elif lower_fn.endswith(".json") or stripped.startswith("["):
            fmt = "JSON"
        elif stripped.startswith("{"):
            # Single JSON object vs JSONL
            non_empty_lines = [ln for ln in text.splitlines() if ln.strip()]
            if len(non_empty_lines) > 1 and all(ln.lstrip().startswith("{") for ln in non_empty_lines[:3]):
                fmt = "JSONL"
            else:
                fmt = "JSON"
        else:
            fmt = "CSV"
    else:
        fmt = source_format

    records: list[dict[str, Any]] = []
    headers: list[str] = []

    if fmt == "CSV":
        try:
            reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
            raw_headers = reader.fieldnames or []
            if not raw_headers or any(not h or not h.strip() for h in raw_headers):
                raise TMSIntakeError("CSV export has empty or blank column header")
            if len(raw_headers) != len(set(raw_headers)):
                raise TMSIntakeError(f"CSV export contains duplicate headers: {raw_headers}")
            headers = list(raw_headers)
            for row_idx, row in enumerate(reader, 1):
                if row_idx > MAX_TMS_ROWS:
                    raise TMSIntakeError(f"CSV export exceeds MAX_TMS_ROWS ({MAX_TMS_ROWS})")
                if None in row or any(v is None for v in row.values()):
                    raise TMSIntakeError(f"Malformed CSV row {row_idx}: column count mismatch")
                if not any(v.strip() for v in row.values()):
                    continue
                for col_k, col_v in row.items():
                    if len(col_v) > MAX_TMS_CELL_CHARS:
                        raise TMSIntakeError(
                            f"CSV row {row_idx} column {col_k!r} exceeds MAX_TMS_CELL_CHARS ({MAX_TMS_CELL_CHARS})"
                        )
                records.append(dict(row))
        except csv.Error as exc:
            raise TMSIntakeError(f"Malformed CSV export: {exc}") from None
    elif fmt == "JSONL":
        seen_headers: list[str] = []
        seen_set: set[str] = set()
        for line_idx, raw_line in enumerate(text.splitlines(), 1):
            ln = raw_line.strip()
            if not ln:
                continue
            if len(records) >= MAX_TMS_ROWS:
                raise TMSIntakeError(f"JSONL export exceeds MAX_TMS_ROWS ({MAX_TMS_ROWS})")
            obj = _loads_strict_json(ln)
            if not isinstance(obj, dict):
                raise TMSIntakeError(f"JSONL line {line_idx}: expected JSON object")
            for k, v in obj.items():
                if k not in seen_set:
                    seen_set.add(k)
                    seen_headers.append(k)
                if isinstance(v, str) and len(v) > MAX_TMS_CELL_CHARS:
                    raise TMSIntakeError(f"JSONL line {line_idx} key {k!r} exceeds MAX_TMS_CELL_CHARS")
            records.append(obj)
        headers = seen_headers
    else:
        parsed = _loads_strict_json(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("records"), list):
            items = parsed["records"]
        elif isinstance(parsed, dict) and isinstance(parsed.get("transactions"), list):
            items = parsed["transactions"]
        elif isinstance(parsed, list):
            items = parsed
        else:
            raise TMSIntakeError("JSON TMS export must be a JSON array of records or an object with 'records'/'transactions'")
        if len(items) > MAX_TMS_ROWS:
            raise TMSIntakeError(f"JSON export exceeds MAX_TMS_ROWS ({MAX_TMS_ROWS})")
        seen_headers = []
        seen_set = set()
        for idx, item in enumerate(items, 1):
            if not isinstance(item, dict):
                raise TMSIntakeError(f"JSON record #{idx} must be a JSON object")
            for k, v in item.items():
                if k not in seen_set:
                    seen_set.add(k)
                    seen_headers.append(k)
                if isinstance(v, str) and len(v) > MAX_TMS_CELL_CHARS:
                    raise TMSIntakeError(f"JSON record #{idx} key {k!r} exceeds MAX_TMS_CELL_CHARS")
            records.append(item)
        headers = seen_headers

    if not records:
        raise TMSIntakeError("TMS export contains 0 transaction records")
    return fmt, headers, records


def _cell_str(row: Mapping[str, Any], col: str | None) -> str:
    if col is None:
        return ""
    val = row.get(col)
    if val is None:
        return ""
    if isinstance(val, (dict, list)):
        raise TMSIntakeError(f"Column {col!r} must be a scalar value, got {type(val).__name__}")
    return str(val).strip()


def _infer_account_type(currency: str, payment_format: str | None) -> Literal["CHECKING", "SAVINGS", "CASH", "WIRE", "CRYPTO", "STABLECOIN", "FBO", "OTHER", "UNKNOWN"]:
    ccy = currency.upper()
    pf = (payment_format or "").strip().lower()
    if ccy in ("USDC", "PYUSD", "USDT", "USDP") or pf in ("usdc", "pyusd", "x402", "mpp", "acp"):
        return "STABLECOIN"
    if ccy in ("BTC", "ETH") or pf in ("bitcoin", "crypto"):
        return "CRYPTO"
    return "CHECKING"


def verify_intake_mapping_certificate(
    cert: IntakeMappingCertificate | Mapping[str, Any],
    ledger: CanonicalLedger,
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


def ingest_external_tms_export(
    source: Path | bytes | str,
    *,
    spec_or_preset: TMSMappingSpec | Mapping[str, Any] | Path | str = "auto",
    namespace: str | None = None,
    source_format: TMSFormat | Literal["AUTO"] = "AUTO",
    source_filename: str | None = None,
    signer: AnySigner | None = None,
) -> TMSIntakeResult:
    """Ingest a flat vendor/TMS CSV/JSONL/JSON export into a provenance-pinned CanonicalLedger.

    Also extracts `list[HistoricalCohortCase]` whenever the mapping spec defines `case_id_col`
    and `legacy_disposition_col` and the export populates them, enabling immediate `<10`-minute
    shadow-audit & Below-the-Line replay on live vendor extracts.
    """
    from ..replay import HistoricalCohortCase, normalize_legacy_disposition

    if isinstance(source, Path):
        if not source.is_file():
            raise TMSIntakeError(f"TMS export file does not exist: {source}")
        raw_bytes = source.read_bytes()
        filename = source_filename or source.name
    elif isinstance(source, bytes):
        raw_bytes = source
        filename = source_filename or "tms_export.csv"
    else:
        maybe_path = Path(source)
        if "\n" not in source and "\r" not in source and len(source) <= 512 and maybe_path.is_file():
            raw_bytes = maybe_path.read_bytes()
            filename = source_filename or maybe_path.name
        else:
            raw_bytes = source.encode("utf-8")
            filename = source_filename or "tms_export.csv"

    source_sha = sha256_hex(raw_bytes)
    fmt, headers, records = _read_raw_records(
        raw_bytes, source_format=source_format, source_filename=filename
    )

    if isinstance(spec_or_preset, str) and spec_or_preset.strip().lower() == "auto":
        preset_label, spec = detect_tms_preset(headers)
    else:
        spec = load_tms_mapping_spec(spec_or_preset)
        preset_label = spec.spec_id

    header_set = set(headers)
    missing_cols = [c for c in spec.required_columns() if c not in header_set]
    if missing_cols:
        raise TMSIntakeError(
            f"TMS export missing required column(s) {missing_cols} for mapping spec '{preset_label}' "
            f"(available headers: {sorted(header_set)[:16]})"
        )

    sf_id = f"sf-tms-{source_sha[:12]}"
    source_file_meta = SourceFileMeta(
        source_file_id=sf_id,
        kind="transactions",
        filename=Path(filename).name,
        sha256=source_sha,
        size=len(raw_bytes),
        extract_id=preset_label,
    )

    entities: dict[str, EntityRecord] = {}
    accounts: dict[str, AccountRecord] = {}
    owner_pairs: dict[tuple[str, str], datetime] = {}
    owner_valid_to: dict[tuple[str, str], str] = {}
    tx_records: list[TransactionRecord] = []
    seen_tx_ids: set[str] = set()
    provenance: dict[tuple[str, str], RecordProvenance] = {}
    vol_by_ccy: dict[str, list[Decimal]] = {}

    # Track optional cohort alert groupings `(case_id -> {...})`
    cohort_buckets: dict[str, dict[str, Any]] = {}

    for ordinal, row in enumerate(records, 1):
        tx_id = _cell_str(row, spec.tx_id_col)
        if not tx_id:
            raise TMSIntakeError(f"Row {ordinal}: empty transaction ID in column {spec.tx_id_col!r}")
        if tx_id in seen_tx_ids:
            raise TMSIntakeError(f"Row {ordinal}: duplicate transaction ID {tx_id!r} rejected fail-closed")
        seen_tx_ids.add(tx_id)

        raw_amt = row.get(spec.amount_col)
        amt_dec, was_negative = _parse_amount_cell(
            raw_amt, allow_signed=spec.allow_signed_amounts, row_num=ordinal, col=spec.amount_col
        )
        amt_str = decimal_string(amt_dec)

        ccy_raw = _cell_str(row, spec.currency_col) if spec.currency_col else ""
        ccy = (ccy_raw or spec.default_currency).upper()
        if not _ISO_CCY_RE.fullmatch(ccy):
            raise TMSIntakeError(f"Row {ordinal}: invalid currency {ccy!r}")

        event_at_str = _normalize_timestamp(
            _cell_str(row, spec.event_at_col),
            mode=spec.timestamp_mode,
            assume_naive_utc=spec.assume_naive_utc,
            row_num=ordinal,
            col=spec.event_at_col,
        )
        event_dt = parse_utc_timestamp(event_at_str)

        posted_raw = _cell_str(row, spec.posted_at_col) if spec.posted_at_col else ""
        posted_at_str = (
            _normalize_timestamp(
                posted_raw,
                mode=spec.timestamp_mode,
                assume_naive_utc=spec.assume_naive_utc,
                row_num=ordinal,
                col=spec.posted_at_col or spec.event_at_col,
            )
            if posted_raw
            else event_at_str
        )

        src_acct = _cell_str(row, spec.source_account_col)
        dst_acct = _cell_str(row, spec.target_account_col)
        if not src_acct or not dst_acct:
            raise TMSIntakeError(
                f"Row {ordinal}: both source ({spec.source_account_col!r}) and target "
                f"({spec.target_account_col!r}) accounts must be non-empty"
            )

        src_ent_id = _cell_str(row, spec.source_entity_col) or f"ENT-{src_acct}"
        src_ent_name = _cell_str(row, spec.source_entity_name_col) or src_ent_id
        src_ent_type_raw = (_cell_str(row, spec.source_entity_type_col) or "BUSINESS").upper().replace(" ", "_")
        src_ent_type = _ENTITY_TYPE_ALIASES.get(src_ent_type_raw, "UNKNOWN")
        src_country_raw = _cell_str(row, spec.source_country_col).upper()
        src_country = src_country_raw if _ISO_COUNTRY_RE.fullmatch(src_country_raw) else None

        dst_ent_id = _cell_str(row, spec.target_entity_col) or f"ENT-{dst_acct}"
        dst_ent_name = _cell_str(row, spec.target_entity_name_col) or dst_ent_id
        dst_ent_type_raw = (_cell_str(row, spec.target_entity_type_col) or "BUSINESS").upper().replace(" ", "_")
        dst_ent_type = _ENTITY_TYPE_ALIASES.get(dst_ent_type_raw, "UNKNOWN")
        dst_country_raw = _cell_str(row, spec.target_country_col).upper()
        dst_country = dst_country_raw if _ISO_COUNTRY_RE.fullmatch(dst_country_raw) else None

        # Normalize direction if vendor reports account_id + counterparty_account_id + direction
        invert_flow = False
        if spec.direction_col is not None:
            dir_raw = _cell_str(row, spec.direction_col).upper()
            if dir_raw in _INBOUND_DIRECTIONS:
                invert_flow = True
            elif dir_raw and dir_raw not in _OUTBOUND_DIRECTIONS:
                raise TMSIntakeError(
                    f"Row {ordinal} column {spec.direction_col!r}: unsupported direction {dir_raw!r}"
                )
        elif was_negative:
            invert_flow = True

        if invert_flow:
            src_acct, dst_acct = dst_acct, src_acct
            src_ent_id, dst_ent_id = dst_ent_id, src_ent_id
            src_ent_name, dst_ent_name = dst_ent_name, src_ent_name
            src_ent_type, dst_ent_type = dst_ent_type, src_ent_type
            src_country, dst_country = dst_country, src_country

        ev_type_raw = _cell_str(row, spec.event_type_col).upper().replace("-", "_").replace(" ", "_")
        if ev_type_raw:
            ev_type = _EVENT_TYPE_ALIASES.get(ev_type_raw)
            if ev_type is None:
                raise TMSIntakeError(
                    f"Row {ordinal} column {spec.event_type_col!r}: unsupported event type {ev_type_raw!r}"
                )
        else:
            ev_type = spec.default_event_type

        status_raw = _cell_str(row, spec.status_col).upper().replace("-", "_").replace(" ", "_")
        if status_raw:
            status_val = _STATUS_ALIASES.get(status_raw)
            if status_val is None:
                raise TMSIntakeError(
                    f"Row {ordinal} column {spec.status_col!r}: unsupported status {status_raw!r}"
                )
        else:
            status_val = spec.default_status

        pay_fmt = _cell_str(row, spec.payment_format_col) or spec.default_payment_format
        related_id = _cell_str(row, spec.related_event_id_col) or None

        fx_amt_str: str | None = None
        fx_ccy: str | None = None
        if spec.fx_counter_amount_col and _cell_str(row, spec.fx_counter_amount_col):
            fx_dec, _ = _parse_amount_cell(
                row.get(spec.fx_counter_amount_col),
                allow_signed=False,
                row_num=ordinal,
                col=spec.fx_counter_amount_col,
            )
            fx_amt_str = decimal_string(fx_dec)
        if spec.fx_counter_currency_col and _cell_str(row, spec.fx_counter_currency_col):
            fx_ccy = _cell_str(row, spec.fx_counter_currency_col).upper()
            if not _ISO_CCY_RE.fullmatch(fx_ccy):
                raise TMSIntakeError(f"Row {ordinal}: invalid fx_counter_currency {fx_ccy!r}")

        # Upsert entities & accounts deterministically
        for eid, ename, etype, ecry in (
            (src_ent_id, src_ent_name, src_ent_type, src_country),
            (dst_ent_id, dst_ent_name, dst_ent_type, dst_country),
        ):
            if eid not in entities:
                entities[eid] = EntityRecord(
                    id=eid, entity_type=etype, name=ename, country=ecry
                )
            elif entities[eid].country is None and ecry is not None:
                entities[eid] = entities[eid].model_copy(update={"country": ecry})

        acct_type = _infer_account_type(ccy, pay_fmt)
        for aid, a_ccy in ((src_acct, ccy), (dst_acct, fx_ccy or ccy)):
            if aid not in accounts:
                accounts[aid] = AccountRecord(id=aid, account_type=acct_type, currency=a_ccy)

        explicit_vf_dt: datetime | None = None
        if spec.valid_from_col and _cell_str(row, spec.valid_from_col):
            explicit_vf_dt = parse_utc_timestamp(
                _normalize_timestamp(
                    _cell_str(row, spec.valid_from_col),
                    mode=spec.timestamp_mode,
                    assume_naive_utc=spec.assume_naive_utc,
                    row_num=ordinal,
                    col=spec.valid_from_col,
                )
            )
        explicit_vt_str: str | None = None
        if spec.valid_to_col and _cell_str(row, spec.valid_to_col):
            explicit_vt_str = _normalize_timestamp(
                _cell_str(row, spec.valid_to_col),
                mode=spec.timestamp_mode,
                assume_naive_utc=spec.assume_naive_utc,
                row_num=ordinal,
                col=spec.valid_to_col,
            )

        pair_dt = explicit_vf_dt if explicit_vf_dt is not None else event_dt
        for eid, aid in ((src_ent_id, src_acct), (dst_ent_id, dst_acct)):
            prev_dt = owner_pairs.get((eid, aid))
            if prev_dt is None or pair_dt < prev_dt:
                owner_pairs[(eid, aid)] = pair_dt
            if explicit_vt_str is not None and (eid, aid) not in owner_valid_to:
                owner_valid_to[(eid, aid)] = explicit_vt_str

        posting_grp = _cell_str(row, spec.posting_group_id_col) or None
        posting_leg_raw = _cell_str(row, spec.posting_leg_col).upper()
        posting_leg_lit: Literal["DEBIT", "CREDIT"] | None = None
        if posting_leg_raw:
            if posting_leg_raw not in ("DEBIT", "CREDIT"):
                raise TMSIntakeError(
                    f"Row {ordinal} column {spec.posting_leg_col!r}: posting_leg must be DEBIT or CREDIT, got {posting_leg_raw!r}"
                )
            posting_leg_lit = "DEBIT" if posting_leg_raw == "DEBIT" else "CREDIT"

        tx_obj = TransactionRecord(
            id=tx_id,
            event_type=ev_type,
            status=status_val,
            source_account_id=src_acct,
            target_account_id=dst_acct,
            amount=amt_str,
            currency=ccy,
            event_at=event_at_str,
            posted_at=posted_at_str,
            related_event_id=related_id,
            payment_format=pay_fmt,
            fx_counter_amount=fx_amt_str,
            fx_counter_currency=fx_ccy,
            posting_group_id=posting_grp,
            posting_leg=posting_leg_lit,
        )
        tx_records.append(tx_obj)
        vol_by_ccy.setdefault(ccy, []).append(amt_dec)
        provenance[("transactions", tx_id)] = RecordProvenance(
            source_file_id=sf_id,
            row_number=ordinal,
            record_digest=canonical_digest(tx_obj.model_dump(exclude={"supersedes_hash"})),
        )

        # Optional cohort alert extraction
        cid = _cell_str(row, spec.case_id_col) if spec.case_id_col else ""
        disp_raw = _cell_str(row, spec.legacy_disposition_col) if spec.legacy_disposition_col else ""
        if cid and disp_raw:
            norm_disp: LegacyDisposition = normalize_legacy_disposition(disp_raw)
            subj = _cell_str(row, spec.subject_id_col) if spec.subject_id_col else ""
            if not subj:
                subj = dst_ent_id if invert_flow else src_ent_id
            analyst = _cell_str(row, spec.legacy_analyst_id_col) or None
            notes = _cell_str(row, spec.legacy_notes_col)
            bucket = cohort_buckets.get(cid)
            if bucket is None:
                cohort_buckets[cid] = {
                    "case_id": cid,
                    "subject_id": subj,
                    "legacy_disposition": norm_disp,
                    "cited_event_ids": [tx_id],
                    "legacy_analyst_id": analyst,
                    "legacy_notes": notes,
                }
            else:
                if bucket["legacy_disposition"] != norm_disp:
                    raise TMSIntakeError(
                        f"Row {ordinal}: conflicting legacy_disposition for case_id {cid!r}: "
                        f"{bucket['legacy_disposition']} vs {norm_disp}"
                    )
                if bucket["subject_id"] != subj:
                    raise TMSIntakeError(
                        f"Row {ordinal}: conflicting subject_id for case_id {cid!r}: "
                        f"{bucket['subject_id']} vs {subj}"
                    )
                bucket["cited_event_ids"].append(tx_id)

    relationships: list[RelationshipRecord] = []
    for rel_idx, (eid, aid) in enumerate(sorted(owner_pairs), 1):
        pair_valid_from = owner_pairs[(eid, aid)].isoformat().replace("+00:00", "Z")
        relationships.append(
            RelationshipRecord(
                id=f"REL-TMS-{rel_idx:06d}",
                entity_id=eid,
                account_id=aid,
                role="OWNER",
                valid_from=pair_valid_from,
                valid_to=owner_valid_to.get((eid, aid)),
            )
        )

    cohort_cases: list[HistoricalCohortCase] = [
        HistoricalCohortCase(
            case_id=b["case_id"],
            subject_id=b["subject_id"],
            legacy_disposition=b["legacy_disposition"],
            cited_event_ids=tuple(b["cited_event_ids"]),
            legacy_analyst_id=b["legacy_analyst_id"],
            legacy_notes=b["legacy_notes"],
        )
        for _, b in sorted(cohort_buckets.items())
    ]

    ns = namespace or f"tms_{spec.spec_id.replace('-', '_')}"
    ledger = CanonicalLedger.build(
        namespace=ns,
        entities=list(entities.values()),
        accounts=list(accounts.values()),
        relationships=relationships,
        transactions=tx_records,
        source_files=[source_file_meta],
        provenance=provenance,
    )
    collapsed_legs = len(tx_records) - len(ledger.transactions)
    post_collapse_vols: dict[str, list[Decimal]] = {}
    for tx in ledger.transactions.values():
        post_collapse_vols.setdefault(tx.currency, []).append(Decimal(tx.amount))
    total_vol_str = {ccy: decimal_string(exact_sum(vals)) for ccy, vals in sorted(post_collapse_vols.items())}

    cert_body: dict[str, Any] = {
        "certificate_version": INTAKE_MAPPING_VERSION,
        "preset_or_spec_id": preset_label,
        "vendor": spec.vendor,
        "spec_digest": spec.spec_digest(),
        "source_format": fmt,
        "source_filename": Path(filename).name,
        "source_sha256": source_sha,
        "input_row_count": len(records),
        "emitted_transaction_count": len(tx_records),
        "extracted_entity_count": len(entities),
        "extracted_account_count": len(accounts),
        "extracted_relationship_count": len(relationships),
        "extracted_cohort_case_count": len(cohort_cases),
        "total_volume_by_currency": total_vol_str,
        "status": "VERIFIED",
    }
    if collapsed_legs > 0:
        cert_body["collapsed_posting_leg_count"] = collapsed_legs
    cert_digest = canonical_digest(cert_body, domain=INTAKE_MAPPING_DIGEST_DOMAIN)
    cert_sig: dict[str, str] | None = (
        serialize_signature_envelope(signer, INTAKE_MAPPING_SIG_DOMAIN, cert_digest)
        if signer is not None
        else None
    )
    cert = IntakeMappingCertificate(
        certificate_version=INTAKE_MAPPING_VERSION,
        preset_or_spec_id=preset_label,
        vendor=spec.vendor,
        spec_digest=spec.spec_digest(),
        source_format=fmt,
        source_filename=Path(filename).name,
        source_sha256=source_sha,
        input_row_count=len(records),
        emitted_transaction_count=len(tx_records),
        extracted_entity_count=len(entities),
        extracted_account_count=len(accounts),
        extracted_relationship_count=len(relationships),
        extracted_cohort_case_count=len(cohort_cases),
        total_volume_by_currency=total_vol_str,
        status="VERIFIED",
        certificate_digest=cert_digest,
        collapsed_posting_leg_count=collapsed_legs,
        signature=cert_sig,
    )
    ledger.bind_intake_mapping(
        cert,
        public_key_pem=signer.public_key_pem() if signer is not None else None,
    )
    return TMSIntakeResult(
        ledger=ledger,
        certificate=cert,
        spec=spec,
        cohort_cases=cohort_cases,
    )
