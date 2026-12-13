"""Canonical financial ledger models, double-posting collapse, temporal ownership, and reconciliation.

Preserves exact Decimal monetary precision, explicit reversal/pending exclusions,
and non-retroactive temporal relationship resolution.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import ROUND_HALF_EVEN, Decimal, localcontext
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import (
    CanonicalError,
    canonical_digest,
    compute_result_set_digest,
    decimal_string,
    exact_sum,
    parse_non_negative_money,
    parse_positive_money,
    parse_utc_timestamp,
)
from .proof_envelopes import (
    IntakeMappingCertificate,
    SettlementAnchorCertificate,
    SQLCompletenessCertificate,
    verify_intake_mapping_certificate,
    verify_settlement_anchor_signature,
    verify_sql_certificate_signature,
)
from .proof_envelopes import (
    LedgerError as LedgerError,
)

LEDGER_SCHEMA_VERSION = "argus-ledger-v1"
LEDGER_DIGEST_DOMAIN = b"argus.ledger.snapshot.v1"

_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3,5}$")


class LedgerIntegrityError(LedgerError):
    """Raised when reversals, cross-currency legs, or referential constraints violate conservation."""


class _BaseRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(min_length=1, max_length=128)
    supersedes_hash: str | None = None

    @field_validator("id")
    @classmethod
    def _clean_id(cls, value: str) -> str:
        if value != value.strip() or any(ord(ch) < 32 for ch in value):
            raise ValueError("Identifier cannot contain leading/trailing whitespace or control characters")
        return value

    @field_validator("supersedes_hash", mode="before")
    @classmethod
    def _clean_supersedes(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
            raise ValueError("supersedes_hash must be a 64-character lowercase SHA-256 hex digest")
        return value


class EntityRecord(_BaseRecord):
    entity_type: Literal["PERSON", "BUSINESS", "OTHER", "UNKNOWN"]
    name: str = Field(min_length=1, max_length=512)
    country: str | None = Field(default=None, max_length=64)

    @field_validator("country", mode="before")
    @classmethod
    def _clean_country(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        return str(value).strip()


class AccountRecord(_BaseRecord):
    account_type: Literal[
        "CHECKING", "SAVINGS", "CASH", "WIRE", "CRYPTO", "STABLECOIN", "FBO", "OTHER", "UNKNOWN"
    ] = "CHECKING"
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    bank_id: str | None = Field(default=None, max_length=64)
    institution_name: str | None = Field(default=None, max_length=255)


class RelationshipRecord(_BaseRecord):
    entity_id: str = Field(min_length=1, max_length=128)
    account_id: str = Field(min_length=1, max_length=128)
    role: Literal["OWNER", "SIGNATORY", "BENEFICIARY", "CONTROLLING_PERSON"] = "OWNER"
    valid_from: str
    valid_to: str | None = None

    @field_validator("valid_from")
    @classmethod
    def _norm_start(cls, value: str) -> str:
        return parse_utc_timestamp(value).isoformat()

    @field_validator("valid_to", mode="before")
    @classmethod
    def _norm_end(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        return parse_utc_timestamp(str(value)).isoformat()

    @model_validator(mode="after")
    def _check_interval(self) -> RelationshipRecord:
        start = parse_utc_timestamp(self.valid_from)
        if self.valid_to is not None and parse_utc_timestamp(self.valid_to) <= start:
            raise ValueError("Relationship valid_to must strictly follow valid_from")
        return self


class TransactionRecord(_BaseRecord):
    event_type: Literal[
        "TRANSFER",
        "CASH_DEPOSIT",
        "CASH_WITHDRAWAL",
        "REVERSAL",
        "FX_CONVERSION",
        "UNSUPPORTED",
    ]
    source_account_id: str | None = Field(default=None, max_length=128)
    target_account_id: str | None = Field(default=None, max_length=128)
    amount: str
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    event_at: str
    posted_at: str
    related_event_id: str | None = Field(default=None, max_length=128)
    status: Literal["POSTED", "PENDING", "CANCELLED"] = "POSTED"
    posting_group_id: str | None = Field(default=None, max_length=128)
    posting_leg: Literal["DEBIT", "CREDIT", "PAIRED"] | None = None
    payment_format: str | None = Field(default=None, max_length=64)
    fx_counter_amount: str | None = None
    fx_counter_currency: str | None = None
    fx_rate: str | None = None

    @field_validator("amount")
    @classmethod
    def _norm_amount(cls, value: str) -> str:
        return decimal_string(parse_positive_money(value))

    @field_validator("event_at", "posted_at")
    @classmethod
    def _norm_ts(cls, value: str) -> str:
        return parse_utc_timestamp(value).isoformat()

    @field_validator("source_account_id", "target_account_id", "related_event_id", "posting_group_id", mode="before")
    @classmethod
    def _nullable_id(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        return cls._clean_id(str(value))

    @field_validator("status", mode="before")
    @classmethod
    def _default_status(cls, value: Any) -> str:
        return "POSTED" if value in (None, "") else str(value)

    @field_validator("posting_leg", mode="before")
    @classmethod
    def _nullable_leg(cls, value: Any) -> str | None:
        return None if value in (None, "") else str(value)

    @field_validator("fx_counter_amount", mode="before")
    @classmethod
    def _nullable_fx_amt(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        return decimal_string(parse_positive_money(str(value)))

    @field_validator("fx_counter_currency", mode="before")
    @classmethod
    def _nullable_fx_cur(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip().upper()
        if not _ISO_CURRENCY_RE.fullmatch(s):
            raise ValueError("fx_counter_currency must be a 3-5 letter uppercase ISO currency code")
        return s

    @field_validator("fx_rate", mode="before")
    @classmethod
    def _nullable_fx_rate(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        return decimal_string(parse_positive_money(str(value)))

    @model_validator(mode="after")
    def _validate_endpoints(self) -> TransactionRecord:
        if self.event_type == "CASH_DEPOSIT":
            valid = bool(self.target_account_id and not self.source_account_id)
        elif self.event_type == "CASH_WITHDRAWAL":
            valid = bool(self.source_account_id and not self.target_account_id)
        elif self.event_type in ("FX_CONVERSION", "UNSUPPORTED", "REVERSAL"):
            valid = bool(self.source_account_id or self.target_account_id)
        else:
            valid = bool(self.source_account_id and self.target_account_id)
        if not valid:
            raise ValueError(f"Transaction {self.id}: endpoints invalid for event_type={self.event_type}")
        if self.event_type == "REVERSAL" and not self.related_event_id:
            raise ValueError(f"Transaction {self.id}: REVERSAL requires related_event_id")
        if self.event_type != "REVERSAL" and self.related_event_id:
            raise ValueError(f"Transaction {self.id}: only REVERSAL may set related_event_id")
        if self.event_type not in ("FX_CONVERSION", "REVERSAL") and (
            self.fx_counter_amount is not None
            or self.fx_counter_currency is not None
            or self.fx_rate is not None
        ):
            raise ValueError(
                f"Transaction {self.id}: FX counter fields are only valid for FX_CONVERSION or REVERSAL"
            )
        if self.fx_counter_amount is not None and self.fx_counter_currency is None:
            raise ValueError(
                f"Transaction {self.id}: fx_counter_amount requires fx_counter_currency"
            )
        if self.fx_counter_currency is not None and self.fx_counter_currency == self.currency:
            raise ValueError(
                f"Transaction {self.id}: fx_counter_currency ({self.fx_counter_currency}) must differ from currency ({self.currency})"
            )
        if bool(self.posting_group_id) != bool(self.posting_leg):
            raise ValueError(f"Transaction {self.id}: posting_group_id and posting_leg must be paired")
        return self


@dataclass(frozen=True)
class SourceFileMeta:
    """Cryptographic fingerprint of an ingested raw source file."""

    source_file_id: str
    kind: str
    filename: str
    sha256: str
    size: int
    extract_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_file_id": self.source_file_id,
            "kind": self.kind,
            "filename": self.filename,
            "sha256": self.sha256,
            "size": self.size,
            "extract_id": self.extract_id,
        }


@dataclass(frozen=True)
class RecordProvenance:
    """Per-record source-file & row-ordinal provenance pointer."""

    source_file_id: str
    row_number: int
    record_digest: str


def is_conserved_fx(tx: TransactionRecord) -> bool:
    """Return True when an FX_CONVERSION record conserves both source and destination currency legs."""
    return (
        tx.event_type == "FX_CONVERSION"
        and bool(tx.source_account_id)
        and bool(tx.target_account_id)
        and tx.fx_counter_amount is not None
        and tx.fx_counter_currency is not None
        and tx.fx_counter_currency != tx.currency
    )


def base_analysis_eligibility(tx: TransactionRecord) -> tuple[bool, str | None]:
    """Determine single-record analysis eligibility (before cross-event reversal linkage)."""
    if tx.status == "PENDING":
        return False, "PENDING_EVENT"
    if tx.status == "CANCELLED":
        return False, "CANCELLED_EVENT"
    if tx.event_type == "FX_CONVERSION":
        if not is_conserved_fx(tx):
            return False, "FX_EVENT_UNSUPPORTED"
        return True, None
    if tx.event_type == "UNSUPPORTED":
        return False, "UNSUPPORTED_EVENT_TYPE"
    if tx.event_type == "REVERSAL":
        return False, "REVERSAL_EVENT"
    return True, None


def collapse_double_postings(
    transactions: list[TransactionRecord],
) -> tuple[list[TransactionRecord], dict[str, list[str]]]:
    """Collapse paired DEBIT+CREDIT legs sharing posting_group_id into single economic events.

    Supports both same-currency paired legs and cross-currency conserved FX_CONVERSION
    DEBIT+CREDIT leg pairs. Returns (normalized_transactions, collapsed_leg_ids_by_group).
    """
    grouped: dict[str, list[TransactionRecord]] = {}
    standalone: list[TransactionRecord] = []
    for tx in transactions:
        if tx.posting_group_id and tx.posting_leg in ("DEBIT", "CREDIT"):
            grouped.setdefault(tx.posting_group_id, []).append(tx)
        else:
            standalone.append(tx)

    compare_fields = (
        "event_type",
        "source_account_id",
        "target_account_id",
        "amount",
        "currency",
        "event_at",
        "posted_at",
        "status",
        "related_event_id",
        "fx_counter_amount",
        "fx_counter_currency",
        "fx_rate",
    )
    collapsed: list[TransactionRecord] = list(standalone)
    leg_map: dict[str, list[str]] = {}
    for group_id, legs in sorted(grouped.items()):
        if len(legs) != 2:
            raise LedgerError(f"Double-posting group '{group_id}' must contain exactly 2 legs (got {len(legs)})")
        if {leg.posting_leg for leg in legs} != {"DEBIT", "CREDIT"}:
            raise LedgerError(f"Double-posting group '{group_id}' must contain one DEBIT and one CREDIT leg")
        debit_leg = legs[0] if legs[0].posting_leg == "DEBIT" else legs[1]
        credit_leg = legs[1] if legs[0].posting_leg == "DEBIT" else legs[0]

        if (
            debit_leg.event_type == "FX_CONVERSION"
            and credit_leg.event_type == "FX_CONVERSION"
            and debit_leg.currency != credit_leg.currency
        ):
            for fname in ("event_at", "posted_at", "status", "related_event_id"):
                if getattr(debit_leg, fname) != getattr(credit_leg, fname):
                    raise LedgerError(f"Conflicting {fname} between FX DEBIT and CREDIT legs in group '{group_id}'")
            if (
                debit_leg.source_account_id
                and credit_leg.source_account_id
                and debit_leg.source_account_id != credit_leg.source_account_id
            ):
                raise LedgerError(f"Conflicting source_account_id between FX legs in group '{group_id}'")
            if (
                debit_leg.target_account_id
                and credit_leg.target_account_id
                and debit_leg.target_account_id != credit_leg.target_account_id
            ):
                raise LedgerError(f"Conflicting target_account_id between FX legs in group '{group_id}'")
            src_acct = debit_leg.source_account_id or credit_leg.source_account_id
            dst_acct = credit_leg.target_account_id or debit_leg.target_account_id
            if not src_acct or not dst_acct:
                raise LedgerIntegrityError(
                    f"Cross-currency FX double-posting group '{group_id}' requires source_account_id on DEBIT and target_account_id on CREDIT"
                )
            paired_payload = {
                **debit_leg.model_dump(exclude={"supersedes_hash"}),
                "id": group_id,
                "source_account_id": src_acct,
                "target_account_id": dst_acct,
                "amount": debit_leg.amount,
                "currency": debit_leg.currency,
                "fx_counter_amount": credit_leg.amount,
                "fx_counter_currency": credit_leg.currency,
                "fx_rate": debit_leg.fx_rate or credit_leg.fx_rate,
                "payment_format": debit_leg.payment_format or credit_leg.payment_format,
                "posting_group_id": group_id,
                "posting_leg": "PAIRED",
            }
        else:
            first, second = legs[0], legs[1]
            for fname in compare_fields:
                if getattr(first, fname) != getattr(second, fname):
                    raise LedgerError(f"Conflicting {fname} between DEBIT and CREDIT legs in group '{group_id}'")
            paired_payload = {
                **first.model_dump(exclude={"supersedes_hash"}),
                "id": group_id,
                "posting_group_id": group_id,
                "posting_leg": "PAIRED",
            }
        collapsed.append(TransactionRecord.model_validate(paired_payload))
        leg_map[group_id] = sorted(leg.id for leg in legs)
    return collapsed, leg_map


def _compute_reversal_state(
    tx_map: Mapping[str, TransactionRecord],
    *,
    validate_references: bool = True,
) -> tuple[set[str], dict[str, Decimal], dict[str, Decimal]]:
    """Validate reversal conservation invariants and separate full vs. partial reversals.

    Returns (fully_reversed_event_ids, partial_reversed_totals_by_target_id, partial_counter_totals_by_target_id).
    """
    posted_revs_by_target: dict[str, list[Decimal]] = {}
    posted_counter_revs_by_target: dict[str, list[Decimal]] = {}
    for tid in sorted(tx_map):
        t = tx_map[tid]
        if t.event_type != "REVERSAL":
            continue
        target = tx_map.get(t.related_event_id or "")
        if target is None:
            if validate_references:
                raise LedgerIntegrityError(
                    f"Reversal '{t.id}' references invalid original event '{t.related_event_id}'"
                )
            continue
        if target.id == t.id or target.event_type in ("REVERSAL", "UNSUPPORTED"):
            raise LedgerIntegrityError(
                f"Reversal '{t.id}' references invalid original event '{t.related_event_id}'"
            )
        if t.status == "POSTED" and target.status != "POSTED":
            raise LedgerIntegrityError(
                f"Posted reversal '{t.id}' cannot reverse non-posted event '{target.id}' (status={target.status})"
            )
        if t.currency != target.currency:
            raise LedgerIntegrityError(
                f"Reversal '{t.id}' currency '{t.currency}' mismatches original event '{target.id}' currency '{target.currency}'"
            )
        if (t.source_account_id, t.target_account_id) != (target.target_account_id, target.source_account_id):
            raise LedgerIntegrityError(
                f"Reversal '{t.id}' endpoints {(t.source_account_id, t.target_account_id)} "
                f"do not invert original event '{target.id}' endpoints {(target.source_account_id, target.target_account_id)}"
            )
        if parse_utc_timestamp(t.event_at) < parse_utc_timestamp(target.event_at):
            raise LedgerIntegrityError(
                f"Reversal '{t.id}' timestamp ({t.event_at}) precedes original event '{target.id}' ({target.event_at})"
            )
        if parse_utc_timestamp(t.posted_at) < parse_utc_timestamp(target.posted_at):
            raise LedgerIntegrityError(
                f"Reversal '{t.id}' posted_at ({t.posted_at}) precedes original event '{target.id}' posted_at ({target.posted_at})"
            )
        rev_amt = Decimal(t.amount)
        orig_amt = Decimal(target.amount)
        if rev_amt > orig_amt:
            raise LedgerIntegrityError(
                f"Reversal '{t.id}' amount ({t.amount}) exceeds original event '{target.id}' amount ({target.amount})"
            )
        if t.fx_counter_amount is not None or t.fx_counter_currency is not None or t.fx_rate is not None:
            if (
                target.event_type != "FX_CONVERSION"
                or target.fx_counter_amount is None
                or target.fx_counter_currency is None
            ):
                raise LedgerIntegrityError(
                    f"Reversal '{t.id}' specifies FX counter-leg for non-conserved-FX event '{target.id}'"
                )
            if t.fx_counter_amount is None and t.fx_counter_currency is None:
                pass
            else:
                if t.fx_counter_currency != target.fx_counter_currency or t.fx_counter_amount is None:
                    raise LedgerIntegrityError(
                        f"Reversal '{t.id}' FX counter-currency '{t.fx_counter_currency}' mismatches '{target.fx_counter_currency}'"
                    )
                rev_c_amt = Decimal(t.fx_counter_amount)
                orig_c_amt = Decimal(target.fx_counter_amount)
                if rev_c_amt > orig_c_amt:
                    raise LedgerIntegrityError(
                        f"Reversal '{t.id}' fx_counter_amount ({t.fx_counter_amount}) exceeds original ({target.fx_counter_amount})"
                    )
                with localcontext() as ctx:
                    ctx.prec = 64
                    expected_c_amt = (orig_c_amt * rev_amt) / orig_amt
                max_c_drift = max(expected_c_amt * Decimal("0.25"), Decimal("0.000001"))
                if abs(rev_c_amt - expected_c_amt) > max_c_drift:
                    raise LedgerIntegrityError(
                        f"Reversal '{t.id}' fx_counter_amount ({t.fx_counter_amount}) is disproportionate to "
                        f"primary leg ({t.amount}/{target.amount}; expected ~{decimal_string(expected_c_amt.quantize(Decimal('0.000001')))})"
                    )
                if t.status == "POSTED":
                    posted_counter_revs_by_target.setdefault(target.id, []).append(rev_c_amt)
        if t.status == "POSTED":
            posted_revs_by_target.setdefault(target.id, []).append(rev_amt)

    fully_reversed: set[str] = set()
    partial_totals: dict[str, Decimal] = {}
    partial_counter_totals: dict[str, Decimal] = {}
    for target_id, rev_amts in sorted(posted_revs_by_target.items()):
        target_tx = tx_map[target_id]
        orig_amt = Decimal(target_tx.amount)
        total_rev = exact_sum(rev_amts)
        if total_rev > orig_amt:
            raise LedgerIntegrityError(
                f"Cumulative posted reversals ({decimal_string(total_rev)}) exceed original event '{target_id}' amount ({target_tx.amount})"
            )
        counter_revs = posted_counter_revs_by_target.get(target_id)
        if counter_revs:
            if len(counter_revs) != len(rev_amts):
                raise LedgerIntegrityError(
                    f"Mixed explicit and omitted fx_counter_amount reversals on FX event '{target_id}' "
                    f"({len(counter_revs)} of {len(rev_amts)} posted reversals specified fx_counter_amount)"
                )
            orig_c_amt = Decimal(target_tx.fx_counter_amount or "0")
            total_c_rev = exact_sum(counter_revs)
            if total_c_rev > orig_c_amt:
                raise LedgerIntegrityError(
                    f"Cumulative posted FX counter-reversals ({decimal_string(total_c_rev)}) exceed original '{target_id}' ({target_tx.fx_counter_amount})"
                )
            if total_rev == orig_amt and total_c_rev != orig_c_amt:
                raise LedgerIntegrityError(
                    f"Full reversal of FX event '{target_id}' must also fully reverse fx_counter_amount ({decimal_string(total_c_rev)} != {target_tx.fx_counter_amount})"
                )
            if total_rev < orig_amt and total_c_rev >= orig_c_amt:
                raise LedgerIntegrityError(
                    f"Partial reversal of FX event '{target_id}' ({decimal_string(total_rev)}/{target_tx.amount}) "
                    f"cannot exhaust entire fx_counter_amount ({decimal_string(total_c_rev)}/{target_tx.fx_counter_amount})"
                )
            if total_rev < orig_amt and total_c_rev > 0:
                with localcontext() as ctx:
                    ctx.prec = 64
                    expected_tot_c = (orig_c_amt * total_rev) / orig_amt
                    rem_p = orig_amt - total_rev
                    rem_c = orig_c_amt - total_c_rev
                    expected_rem_c = (orig_c_amt * rem_p) / orig_amt
                max_tot_drift = max(expected_tot_c * Decimal("0.25"), Decimal("0.000001"))
                max_rem_drift = max(expected_rem_c * Decimal("0.25"), Decimal("0.000001"))
                if abs(total_c_rev - expected_tot_c) > max_tot_drift:
                    raise LedgerIntegrityError(
                        f"Cumulative FX counter-reversals on '{target_id}' ({decimal_string(total_c_rev)}) "
                        f"are disproportionate to primary reversals ({decimal_string(total_rev)}/{target_tx.amount})"
                    )
                if abs(rem_c - expected_rem_c) > max_rem_drift:
                    raise LedgerIntegrityError(
                        f"Residual net FX counter-amount on '{target_id}' ({decimal_string(rem_c)}) "
                        f"is disproportionate to residual primary amount ({decimal_string(rem_p)}/{target_tx.amount})"
                    )
                partial_counter_totals[target_id] = total_c_rev
        if total_rev == orig_amt:
            fully_reversed.add(target_id)
        elif total_rev > 0:
            partial_totals[target_id] = total_rev
    return fully_reversed, partial_totals, partial_counter_totals


def evaluate_reconciliation(
    raw_transactions: list[TransactionRecord],
    normalized_transactions: list[TransactionRecord],
    namespace: str,
    controls: dict[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate agreement against declared independent upstream controls.

    Never promotes missing/incompatible controls to RECONCILED.
    """
    raw_by_cur: dict[str, list[Decimal]] = {}
    for tx in raw_transactions:
        raw_by_cur.setdefault(tx.currency, []).append(Decimal(tx.amount))

    norm_by_cur: dict[str, list[Decimal]] = {}
    eligible_count = 0
    excluded_count = 0
    norm_map = {tx.id: tx for tx in normalized_transactions}
    reversed_ids, _, _ = _compute_reversal_state(norm_map, validate_references=False)
    for tx in normalized_transactions:
        norm_by_cur.setdefault(tx.currency, []).append(Decimal(tx.amount))
        elig, _ = base_analysis_eligibility(tx)
        if elig and tx.id not in reversed_ids:
            eligible_count += 1
        else:
            excluded_count += 1

    observed = {
        "raw_row_count": len(raw_transactions),
        "normalized_event_count": len(normalized_transactions),
        "analysis_eligible_count": eligible_count,
        "excluded_count": excluded_count,
        "gross_totals": {c: decimal_string(exact_sum(vals)) for c, vals in sorted(raw_by_cur.items())},
        "normalized_gross_totals": {c: decimal_string(exact_sum(vals)) for c, vals in sorted(norm_by_cur.items())},
    }
    result: dict[str, Any] = {
        "status": "UNVERIFIED",
        "reason": "no_independent_controls_supplied",
        "observed": observed,
        "controls": controls,
        "scope": "agreement_with_declared_controls_only",
    }
    if not controls:
        return result
    if not isinstance(controls, dict):
        raise LedgerError("Reconciliation controls must be a JSON object")

    declaration = controls.get("declaration")
    upstream = controls.get("upstream")
    if not isinstance(declaration, dict) or not isinstance(upstream, dict):
        result["reason"] = "incomplete_control_structure"
        return result

    required_decl = {
        "namespace",
        "kind",
        "interval_start",
        "interval_end",
        "timezone",
        "accounting_basis",
        "account_ids",
        "population",
        "filters",
    }
    if not required_decl.issubset(declaration) or upstream.get("scope") != declaration:
        result["reason"] = "incompatible_control_scope"
        return result
    if (
        declaration["namespace"] != namespace
        or declaration["kind"] != "transactions"
        or declaration["accounting_basis"] != "EVENT"
        or declaration["filters"] != {}
        or declaration["population"] != "ALL"
        or declaration["account_ids"] != []
    ):
        result["reason"] = "unsupported_or_mismatched_control_declaration"
        return result
    if (
        upstream.get("origin") != "INDEPENDENT_UPSTREAM"
        or not upstream.get("system")
        or not upstream.get("extract_id")
        or not re.fullmatch(r"[a-f0-9]{64}", str(upstream.get("sha256", "")))
    ):
        result["reason"] = "non_independent_or_incomplete_upstream_provenance"
        return result

    start = parse_utc_timestamp(declaration["interval_start"])
    end = parse_utc_timestamp(declaration["interval_end"])
    if start >= end:
        raise LedgerError("Control interval_start must precede interval_end")
    if any(not (start <= parse_utc_timestamp(tx.event_at) < end) for tx in raw_transactions):
        result["status"] = "MISMATCH"
        result["reason"] = "event_outside_declared_interval"
        return result

    expected_raw = upstream.get("gross_totals")
    expected_count = upstream.get("row_count")
    if not isinstance(expected_raw, dict) or type(expected_count) is not int or expected_count < 0:
        raise LedgerError("Invalid upstream control totals or row_count")
    expected_totals: dict[str, str] = {}
    for cur, val in expected_raw.items():
        try:
            expected_totals[str(cur)] = decimal_string(parse_non_negative_money(str(val)))
        except CanonicalError as exc:
            raise LedgerError(f"Invalid upstream control total for {cur}: {val!r}") from exc

    matched = expected_count == observed["raw_row_count"] and expected_totals == observed["gross_totals"]
    result["status"] = "RECONCILED" if matched else "MISMATCH"
    result["reason"] = "matched_declared_independent_controls" if matched else "count_or_total_mismatch"
    return result


def verify_sql_certificate_ledger_parity(
    cert_obj: SQLCompletenessCertificate,
    transactions: Sequence[TransactionRecord],
) -> None:
    """Verify exact row-count, currency-total, and ROW_MULTISET_V1 parity between a SQL proof and ledger transactions."""
    has_collapsed_paired = any(tx.posting_leg == "PAIRED" for tx in transactions)
    collapsed_buckets: dict[str, list[Decimal]] = {}
    row_tuples: list[tuple[str, str, str]] = []
    for tx in transactions:
        tx_amt = Decimal(tx.amount)
        collapsed_buckets.setdefault(tx.currency, []).append(tx_amt)
        row_tuples.append((tx.id, tx.currency, decimal_string(tx_amt)))
    collapsed_totals = {
        ccy: decimal_string(exact_sum(vals)) for ccy, vals in sorted(collapsed_buckets.items())
    }

    if has_collapsed_paired:
        uncollapsed_row_count = sum(2 if tx.posting_leg == "PAIRED" else 1 for tx in transactions)
        uncollapsed_buckets: dict[str, list[Decimal]] = {}
        for tx in transactions:
            tx_amt = Decimal(tx.amount)
            uncollapsed_buckets.setdefault(tx.currency, []).append(tx_amt)
            if tx.posting_leg == "PAIRED":
                if tx.fx_counter_currency and tx.fx_counter_amount:
                    uncollapsed_buckets.setdefault(tx.fx_counter_currency, []).append(
                        Decimal(tx.fx_counter_amount)
                    )
                else:
                    uncollapsed_buckets.setdefault(tx.currency, []).append(tx_amt)
        uncollapsed_totals = {
            ccy: decimal_string(exact_sum(vals)) for ccy, vals in sorted(uncollapsed_buckets.items())
        }
        matches_uncollapsed = (
            cert_obj.returned_row_count == uncollapsed_row_count
            and cert_obj.returned_amount_by_currency == uncollapsed_totals
        )
        matches_collapsed = (
            cert_obj.returned_row_count == len(transactions)
            and cert_obj.returned_amount_by_currency == collapsed_totals
        )
        if matches_uncollapsed:
            return
        if matches_collapsed:
            if cert_obj.result_set_mode == "ROW_MULTISET_V1":
                _, ledger_rs_digest = compute_result_set_digest(
                    row_count=len(transactions),
                    totals_by_currency=collapsed_totals,
                    row_tuples=row_tuples,
                )
                if ledger_rs_digest != cert_obj.result_set_digest:
                    raise LedgerIntegrityError(
                        "SQL-to-Ledger parity violation (bait-and-switch blocked): "
                        "collapsed PAIRED ROW_MULTISET_V1 digest diverges from SQLCompletenessCertificate"
                    )
            return
        raise LedgerIntegrityError(
            f"SQL-to-Ledger parity violation (bait-and-switch blocked): "
            f"certificate returned {cert_obj.returned_row_count} row(s) with totals "
            f"{cert_obj.returned_amount_by_currency}, incompatible with {len(transactions)} collapsed "
            f"PAIRED transaction(s) (expected raw {uncollapsed_row_count} rows / {uncollapsed_totals} "
            f"or pre-collapsed {len(transactions)} rows / {collapsed_totals})"
        )

    if len(transactions) != cert_obj.returned_row_count:
        raise LedgerIntegrityError(
            f"SQL-to-Ledger parity violation (bait-and-switch blocked): "
            f"certificate returned {cert_obj.returned_row_count} row(s), "
            f"but CanonicalLedger received {len(transactions)} transaction(s)"
        )
    if collapsed_totals != cert_obj.returned_amount_by_currency:
        raise LedgerIntegrityError(
            f"SQL-to-Ledger parity violation (bait-and-switch blocked): "
            f"certificate totals {cert_obj.returned_amount_by_currency} do not match "
            f"ingested transaction totals {collapsed_totals}"
        )
    if cert_obj.result_set_mode == "ROW_MULTISET_V1":
        _, ledger_rs_digest = compute_result_set_digest(
            row_count=len(transactions),
            totals_by_currency=collapsed_totals,
            row_tuples=row_tuples,
        )
        if ledger_rs_digest != cert_obj.result_set_digest:
            raise LedgerIntegrityError(
                f"SQL-to-Ledger parity violation (bait-and-switch blocked): "
                f"ingested transaction multiset digest ({ledger_rs_digest}) does not match "
                f"signed SQL result_set_digest ({cert_obj.result_set_digest})"
            )


@dataclass
class CanonicalLedger:
    """Immutable pinned snapshot of validated entities, accounts, relationships, and transactions."""

    namespace: str
    entities: dict[str, EntityRecord] = field(default_factory=dict)
    accounts: dict[str, AccountRecord] = field(default_factory=dict)
    relationships: list[RelationshipRecord] = field(default_factory=list)
    transactions: dict[str, TransactionRecord] = field(default_factory=dict)
    raw_leg_aliases: dict[str, str] = field(default_factory=dict)  # raw leg id -> collapsed posting_group_id
    reconciliation: dict[str, Any] = field(default_factory=dict)
    source_files: list[SourceFileMeta] = field(default_factory=list)
    provenance: dict[tuple[str, str], RecordProvenance] = field(default_factory=dict)
    schema_version: str = LEDGER_SCHEMA_VERSION

    def __post_init__(self) -> None:
        (
            self._reversed_event_ids,
            self._partial_reversed_amounts,
            self._partial_reversed_counter_amounts,
        ) = _compute_reversal_state(self.transactions, validate_references=False)
        self._rels_by_account: dict[str, list[RelationshipRecord]] = {}
        for rel in self.relationships:
            self._rels_by_account.setdefault(rel.account_id, []).append(rel)
        if not self.reconciliation:
            tx_list = list(self.transactions.values())
            self.reconciliation = evaluate_reconciliation(tx_list, tx_list, self.namespace, None)

    @classmethod
    def build(
        cls,
        *,
        namespace: str,
        entities: Sequence[EntityRecord | Mapping[str, Any]],
        accounts: Sequence[AccountRecord | Mapping[str, Any]],
        relationships: Sequence[RelationshipRecord | Mapping[str, Any]],
        transactions: Sequence[TransactionRecord | Mapping[str, Any]],
        controls: dict[str, Any] | None = None,
        source_files: Sequence[SourceFileMeta] | None = None,
        provenance: Mapping[tuple[str, str], RecordProvenance] | None = None,
        validate_references: bool = True,
        sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,
        require_passed_sql_proof: bool = True,
        sql_public_key_pem: bytes | None = None,
        verify_sql_ledger_parity: bool = True,
        settlement_anchor: SettlementAnchorCertificate | Mapping[str, Any] | None = None,
        require_passed_settlement_anchor: bool = True,
        settlement_public_key_pem: bytes | None = None,
        intake_mapping: IntakeMappingCertificate | Mapping[str, Any] | None = None,
        intake_public_key_pem: bytes | None = None,
        _allow_unkeyed_signed_sql_proof: bool = False,
    ) -> CanonicalLedger:
        ent_objs = [e if isinstance(e, EntityRecord) else EntityRecord.model_validate(dict(e)) for e in entities]
        acct_objs = [a if isinstance(a, AccountRecord) else AccountRecord.model_validate(dict(a)) for a in accounts]
        rel_objs = [r if isinstance(r, RelationshipRecord) else RelationshipRecord.model_validate(dict(r)) for r in relationships]
        raw_txs = [t if isinstance(t, TransactionRecord) else TransactionRecord.model_validate(dict(t)) for t in transactions]

        ent_map: dict[str, EntityRecord] = {}
        for e in ent_objs:
            if e.id in ent_map and ent_map[e.id].model_dump(exclude={"supersedes_hash"}) != e.model_dump(exclude={"supersedes_hash"}):
                raise LedgerError(f"Conflicting duplicate entity ID '{e.id}'")
            ent_map[e.id] = e

        acct_map: dict[str, AccountRecord] = {}
        for a in acct_objs:
            if a.id in acct_map and acct_map[a.id].model_dump(exclude={"supersedes_hash"}) != a.model_dump(exclude={"supersedes_hash"}):
                raise LedgerError(f"Conflicting duplicate account ID '{a.id}'")
            acct_map[a.id] = a

        collapsed_txs, leg_map = collapse_double_postings(raw_txs)
        tx_map: dict[str, TransactionRecord] = {}
        for t in collapsed_txs:
            if t.id in tx_map and tx_map[t.id].model_dump(exclude={"supersedes_hash"}) != t.model_dump(exclude={"supersedes_hash"}):
                raise LedgerError(f"Conflicting duplicate transaction ID '{t.id}'")
            tx_map[t.id] = t

        raw_leg_aliases: dict[str, str] = {}
        for group_id, leg_ids in leg_map.items():
            for lid in leg_ids:
                raw_leg_aliases[lid] = group_id

        if validate_references:
            for r in rel_objs:
                if r.entity_id not in ent_map:
                    raise LedgerIntegrityError(f"Relationship '{r.id}' references unknown entity '{r.entity_id}'")
                if r.account_id not in acct_map:
                    raise LedgerIntegrityError(f"Relationship '{r.id}' references unknown account '{r.account_id}'")
            for t in tx_map.values():
                for aid in (t.source_account_id, t.target_account_id):
                    if aid is not None and aid not in acct_map:
                        raise LedgerIntegrityError(f"Transaction '{t.id}' references unknown account '{aid}'")
        _compute_reversal_state(tx_map, validate_references=validate_references)

        reconciliation = evaluate_reconciliation(raw_txs, list(tx_map.values()), namespace, controls)
        if sql_certificate is not None:
            cert_obj = (
                sql_certificate
                if isinstance(sql_certificate, SQLCompletenessCertificate)
                else SQLCompletenessCertificate.from_dict(sql_certificate)
            )
            ok_sql, sql_errs = verify_sql_certificate_signature(
                cert_obj,
                public_key_pem=sql_public_key_pem,
                allow_unkeyed_structural_only=_allow_unkeyed_signed_sql_proof and sql_public_key_pem is None,
            )
            if not ok_sql:
                raise LedgerIntegrityError(
                    f"Invalid or tampered SQLCompletenessCertificate: {'; '.join(sql_errs)}"
                )
            if require_passed_sql_proof and cert_obj.status != "VERIFIED":
                codes = ", ".join(v.code for v in cert_obj.violations) or cert_obj.status
                raise LedgerIntegrityError(
                    f"Refusing to bind non-VERIFIED SQLCompletenessCertificate (status={cert_obj.status}: {codes})"
                )
            if verify_sql_ledger_parity:
                verify_sql_certificate_ledger_parity(cert_obj, raw_txs)
            reconciliation["sql_proof"] = cert_obj.ledger_summary()
        prov = dict(provenance or {})
        # Populate canonical record digests if provenance wasn't externally supplied
        for kind, collection in (
            ("entities", ent_map),
            ("accounts", acct_map),
            ("transactions", tx_map),
        ):
            for rec_id, rec in collection.items():
                if (kind, rec_id) not in prov:
                    payload = rec.model_dump(exclude={"supersedes_hash"})
                    prov[(kind, rec_id)] = RecordProvenance(
                        source_file_id=f"inline-{kind}",
                        row_number=0,
                        record_digest=canonical_digest(payload),
                    )
        for idx, rel in enumerate(rel_objs, 1):
            if ("relationships", rel.id) not in prov:
                payload = rel.model_dump(exclude={"supersedes_hash"})
                prov[("relationships", rel.id)] = RecordProvenance(
                    source_file_id="inline-relationships",
                    row_number=idx,
                    record_digest=canonical_digest(payload),
                )

        built = cls(
            namespace=namespace,
            entities=ent_map,
            accounts=acct_map,
            relationships=sorted(rel_objs, key=lambda r: r.id),
            transactions=tx_map,
            raw_leg_aliases=raw_leg_aliases,
            reconciliation=reconciliation,
            source_files=list(source_files or []),
            provenance=prov,
        )
        if intake_mapping is not None:
            built.bind_intake_mapping(intake_mapping, public_key_pem=intake_public_key_pem)
        if settlement_anchor is not None:
            built.bind_settlement_anchor(
                settlement_anchor,
                public_key_pem=settlement_public_key_pem,
                require_passed=require_passed_settlement_anchor,
            )
        return built

    def bind_intake_mapping(
        self,
        intake_mapping: IntakeMappingCertificate | Mapping[str, Any],
        *,
        public_key_pem: bytes | None = None,
    ) -> None:
        """Verify and bind a cryptographic `IntakeMappingCertificate` (`argus.intake.mapping.v1`) to this ledger."""
        cert_obj = (
            intake_mapping
            if isinstance(intake_mapping, IntakeMappingCertificate)
            else IntakeMappingCertificate.from_dict(intake_mapping)
        )
        ok_im, im_errs = verify_intake_mapping_certificate(cert_obj, self)
        if not ok_im:
            raise LedgerIntegrityError(
                f"Invalid or tampered IntakeMappingCertificate: {'; '.join(im_errs)}"
            )
        if public_key_pem is not None:
            ok_sig, sig_errs = verify_intake_mapping_certificate(
                cert_obj, self, public_key_pem=public_key_pem
            )
            if not ok_sig:
                raise LedgerIntegrityError(
                    f"Invalid or tampered IntakeMappingCertificate signature: {'; '.join(sig_errs)}"
                )
        self.reconciliation["intake_mapping"] = cert_obj.to_dict()

    def with_intake_mapping(
        self,
        intake_mapping: IntakeMappingCertificate | Mapping[str, Any],
        *,
        public_key_pem: bytes | None = None,
    ) -> CanonicalLedger:
        """Return a new CanonicalLedger copy with a verified `IntakeMappingCertificate` bound (non-mutating)."""
        clone = CanonicalLedger(
            namespace=self.namespace,
            entities=dict(self.entities),
            accounts=dict(self.accounts),
            relationships=list(self.relationships),
            transactions=dict(self.transactions),
            raw_leg_aliases=dict(self.raw_leg_aliases),
            reconciliation=dict(self.reconciliation),
            source_files=list(self.source_files),
            provenance=dict(self.provenance),
            schema_version=self.schema_version,
        )
        clone.bind_intake_mapping(intake_mapping, public_key_pem=public_key_pem)
        return clone

    def bind_settlement_anchor(
        self,
        settlement_anchor: SettlementAnchorCertificate | Mapping[str, Any],
        *,
        public_key_pem: bytes | None = None,
        require_passed: bool = True,
    ) -> None:
        """Verify and attach an external multi-rail `SettlementAnchorCertificate` (`pi_SETTLE`) to this ledger."""
        cert_obj = (
            settlement_anchor
            if isinstance(settlement_anchor, SettlementAnchorCertificate)
            else SettlementAnchorCertificate.from_dict(settlement_anchor)
        )
        ok_sa, sa_errs = verify_settlement_anchor_signature(cert_obj, public_key_pem=public_key_pem)
        if not ok_sa:
            raise LedgerIntegrityError(
                f"Invalid or tampered SettlementAnchorCertificate: {'; '.join(sa_errs)}"
            )
        if require_passed and cert_obj.status != "VERIFIED":
            codes = ", ".join(v.code for v in cert_obj.violations) or cert_obj.status
            raise LedgerIntegrityError(
                f"Refusing to bind non-VERIFIED SettlementAnchorCertificate (status={cert_obj.status}: {codes})"
            )
        expected_base = self.base_ledger_digest()
        if cert_obj.ledger_digest != expected_base:
            raise LedgerIntegrityError(
                f"Settlement-to-Ledger parity violation (bait-and-switch blocked): "
                f"anchor binds ledger_digest={cert_obj.ledger_digest}, "
                f"but ledger base_ledger_digest={expected_base}"
            )
        self.reconciliation["settlement_anchor"] = cert_obj.ledger_summary()

    def with_settlement_anchor(
        self,
        settlement_anchor: SettlementAnchorCertificate | Mapping[str, Any],
        *,
        public_key_pem: bytes | None = None,
        require_passed: bool = True,
    ) -> CanonicalLedger:
        """Return a new CanonicalLedger copy with a verified `SettlementAnchorCertificate` bound (non-mutating)."""
        clone = CanonicalLedger(
            namespace=self.namespace,
            entities=dict(self.entities),
            accounts=dict(self.accounts),
            relationships=list(self.relationships),
            transactions=dict(self.transactions),
            raw_leg_aliases=dict(self.raw_leg_aliases),
            reconciliation=dict(self.reconciliation),
            source_files=list(self.source_files),
            provenance=dict(self.provenance),
            schema_version=self.schema_version,
        )
        clone.bind_settlement_anchor(
            settlement_anchor,
            public_key_pem=public_key_pem,
            require_passed=require_passed,
        )
        return clone

    def eligibility(self, tx_id: str) -> tuple[bool, str | None]:
        """Return (is_eligible, exclusion_reason) for a transaction ID."""
        tx = self.transactions.get(tx_id)
        if tx is None:
            if tx_id in self.raw_leg_aliases:
                return False, f"COLLAPSED_DOUBLE_POSTING_LEG:{self.raw_leg_aliases[tx_id]}"
            return False, "UNKNOWN_TRANSACTION"
        elig, reason = base_analysis_eligibility(tx)
        if not elig:
            return False, reason
        if tx_id in self._reversed_event_ids:
            return False, "REVERSED_ORIGINAL_EVENT"
        return True, None

    def net_amount(self, tx_id: str) -> Decimal:
        """Return exact conserved net exposure (`target.amount - sum(partial_reversals)`) for an eligible event, or 0."""
        elig, _ = self.eligibility(tx_id)
        if not elig:
            return Decimal("0")
        tx = self.transactions[tx_id]
        gross = Decimal(tx.amount)
        partial = self._partial_reversed_amounts.get(tx_id, Decimal("0"))
        return gross - partial

    def net_counter_amount(self, tx_id: str) -> Decimal | None:
        """Return conserved FX counter-currency amount for an eligible FX_CONVERSION event, if present."""
        elig, _ = self.eligibility(tx_id)
        if not elig:
            return None
        tx = self.transactions[tx_id]
        if tx.event_type != "FX_CONVERSION" or tx.fx_counter_amount is None:
            return None
        counter_gross = Decimal(tx.fx_counter_amount)
        if tx_id in self._partial_reversed_counter_amounts:
            res = counter_gross - self._partial_reversed_counter_amounts[tx_id]
            return Decimal(decimal_string(res)) if res > 0 else Decimal("0")
        partial = self._partial_reversed_amounts.get(tx_id, Decimal("0"))
        if partial == 0:
            return counter_gross
        gross = Decimal(tx.amount)
        with localcontext() as ctx:
            ctx.prec = 64
            scaled = ((counter_gross * (gross - partial)) / gross).quantize(
                Decimal("0.0000000001"), rounding=ROUND_HALF_EVEN
            )
        return Decimal(decimal_string(scaled))

    def as_of(self, knowledge_cutoff_utc: datetime | str) -> CanonicalLedger:
        """Project a non-clairvoyant bi-temporal ledger snapshot as of `knowledge_cutoff_utc`.

        Retains only transactions settled by `posted_at <= cutoff_dt` and relationships effective by
        `valid_from <= cutoff_dt` (masking future `valid_to > cutoff_dt` terminations to `None` so future
        events or T+1 reversals cannot leak backward into historical dispositions).
        """
        if isinstance(knowledge_cutoff_utc, str):
            cutoff_dt = parse_utc_timestamp(knowledge_cutoff_utc)
        else:
            if knowledge_cutoff_utc.tzinfo is None or knowledge_cutoff_utc.utcoffset() is None:
                raise LedgerError("knowledge_cutoff_utc must carry an explicit timezone offset")
            cutoff_dt = knowledge_cutoff_utc.astimezone(UTC)

        visible_txs = [
            tx for _, tx in sorted(self.transactions.items())
            if parse_utc_timestamp(tx.posted_at) <= cutoff_dt
            and parse_utc_timestamp(tx.event_at) <= cutoff_dt
        ]
        visible_rels: list[RelationshipRecord] = []
        for rel in self.relationships:
            if parse_utc_timestamp(rel.valid_from) > cutoff_dt:
                continue
            if rel.valid_to is not None and parse_utc_timestamp(rel.valid_to) > cutoff_dt:
                visible_rels.append(rel.model_copy(update={"valid_to": None}))
            else:
                visible_rels.append(rel)

        projected_prov: dict[tuple[str, str], RecordProvenance] = {}
        visible_tx_ids = {t.id for t in visible_txs}
        visible_rel_by_id = {r.id: r for r in visible_rels}
        for (kind, rec_id), prov in self.provenance.items():
            if kind == "transactions" and rec_id not in visible_tx_ids:
                continue
            if kind == "relationships":
                rel_obj = visible_rel_by_id.get(rec_id)
                if rel_obj is None:
                    continue
                projected_prov[(kind, rec_id)] = RecordProvenance(
                    source_file_id=prov.source_file_id,
                    row_number=prov.row_number,
                    record_digest=canonical_digest(rel_obj.model_dump(exclude={"supersedes_hash"})),
                )
            else:
                projected_prov[(kind, rec_id)] = prov

        projected = CanonicalLedger.build(
            namespace=self.namespace,
            entities=list(self.entities.values()),
            accounts=list(self.accounts.values()),
            relationships=visible_rels,
            transactions=visible_txs,
            source_files=self.source_files,
            provenance=projected_prov,
            validate_references=False,
        )
        # Preserve reconciliation, sql_proof & settlement_anchor ONLY when cutoff did not drop rows or post-date proofs
        if len(visible_txs) == len(self.transactions):
            if self.reconciliation.get("status") == "RECONCILED":
                projected.reconciliation = dict(self.reconciliation)
                if "sql_proof" in projected.reconciliation and isinstance(self.reconciliation.get("sql_proof"), Mapping):
                    projected.reconciliation["sql_proof"] = dict(self.reconciliation["sql_proof"])
                if "settlement_anchor" in projected.reconciliation and isinstance(
                    self.reconciliation.get("settlement_anchor"), Mapping
                ):
                    projected.reconciliation["settlement_anchor"] = dict(self.reconciliation["settlement_anchor"])
                if "intake_mapping" in projected.reconciliation and isinstance(
                    self.reconciliation.get("intake_mapping"), Mapping
                ):
                    projected.reconciliation["intake_mapping"] = dict(self.reconciliation["intake_mapping"])
            else:
                if isinstance(self.reconciliation.get("sql_proof"), Mapping):
                    projected.reconciliation["sql_proof"] = dict(self.reconciliation["sql_proof"])
                if isinstance(self.reconciliation.get("settlement_anchor"), Mapping):
                    projected.reconciliation["settlement_anchor"] = dict(self.reconciliation["settlement_anchor"])
                if isinstance(self.reconciliation.get("intake_mapping"), Mapping):
                    projected.reconciliation["intake_mapping"] = dict(self.reconciliation["intake_mapping"])
            sp = projected.reconciliation.get("sql_proof")
            if isinstance(sp, Mapping):
                latest_ev = sp.get("latest_event_at_utc")
                if isinstance(latest_ev, str) and parse_utc_timestamp(latest_ev) > cutoff_dt:
                    projected.reconciliation.pop("sql_proof", None)
            sa = projected.reconciliation.get("settlement_anchor")
            if isinstance(sa, Mapping):
                anc_at = sa.get("anchored_at_utc")
                if isinstance(anc_at, str) and parse_utc_timestamp(anc_at) > cutoff_dt:
                    projected.reconciliation.pop("settlement_anchor", None)
        return projected

    def owners_at(self, account_id: str, event_dt: datetime) -> list[str]:
        """Return sorted entity IDs holding an effective relationship on account_id at event_dt."""
        owners: set[str] = set()
        for rel in self._rels_by_account.get(account_id, ()):
            start = parse_utc_timestamp(rel.valid_from)
            end = parse_utc_timestamp(rel.valid_to) if rel.valid_to else None
            if start <= event_dt and (end is None or event_dt < end):
                owners.add(rel.entity_id)
        return sorted(owners)

    def active_relationships_in_window(
        self,
        start_dt: datetime | str,
        end_dt: datetime | str,
        *,
        entity_id: str | None = None,
        account_id: str | None = None,
        inclusive_end: bool = False,
    ) -> list[RelationshipRecord]:
        """Return relationships whose `[valid_from, valid_to)` interval overlaps `[start_dt, end_dt)` (or `[start_dt, end_dt]`).

        Enforces `valid_from < end_dt` (or `<=` when `inclusive_end=True` or `start_dt == end_dt`) and
        `(valid_to is None or valid_to > start_dt)`.
        """
        if isinstance(start_dt, str):
            s_dt = parse_utc_timestamp(start_dt)
        else:
            if start_dt.tzinfo is None or start_dt.utcoffset() is None:
                raise LedgerError("Window start_dt must carry an explicit timezone offset")
            s_dt = start_dt.astimezone(UTC)

        if isinstance(end_dt, str):
            e_dt = parse_utc_timestamp(end_dt)
        else:
            if end_dt.tzinfo is None or end_dt.utcoffset() is None:
                raise LedgerError("Window end_dt must carry an explicit timezone offset")
            e_dt = end_dt.astimezone(UTC)

        if s_dt > e_dt:
            raise LedgerError(f"Window start_dt ({s_dt.isoformat()}) must not follow end_dt ({e_dt.isoformat()})")

        candidates = (
            self._rels_by_account.get(account_id, [])
            if account_id is not None
            else self.relationships
        )
        matched: list[RelationshipRecord] = []
        for rel in candidates:
            if entity_id is not None and rel.entity_id != entity_id:
                continue
            r_start = parse_utc_timestamp(rel.valid_from)
            r_end = parse_utc_timestamp(rel.valid_to) if rel.valid_to else None
            starts_before_end = (r_start <= e_dt) if (s_dt == e_dt or inclusive_end) else (r_start < e_dt)
            ends_after_start = r_end is None or r_end > s_dt
            if starts_before_end and ends_after_start:
                matched.append(rel)
        return sorted(matched, key=lambda r: r.id)

    def record_payload(self, kind: str, record_id: str) -> dict[str, Any]:
        if kind == "entities":
            return self.entities[record_id].model_dump(exclude={"supersedes_hash"})
        if kind == "accounts":
            return self.accounts[record_id].model_dump(exclude={"supersedes_hash"})
        if kind == "transactions":
            return self.transactions[record_id].model_dump(exclude={"supersedes_hash"})
        if kind == "relationships":
            for rel in self.relationships:
                if rel.id == record_id:
                    return rel.model_dump(exclude={"supersedes_hash"})
        raise KeyError(f"Unknown record {kind}/{record_id}")

    def base_ledger_digest(self) -> str:
        """Compute canonical RFC-8785 digest over ledger content + optional sql_proof (pre-settlement-anchor)."""
        canonical_view: dict[str, Any] = {
            "schema_version": self.schema_version,
            "namespace": self.namespace,
            "entities": [self.entities[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.entities)],
            "accounts": [self.accounts[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.accounts)],
            "relationships": [r.model_dump(exclude={"supersedes_hash"}) for r in sorted(self.relationships, key=lambda x: x.id)],
            "transactions": [self.transactions[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.transactions)],
            "reconciliation_status": self.reconciliation.get("status", "UNVERIFIED"),
        }
        sql_proof = self.reconciliation.get("sql_proof")
        if isinstance(sql_proof, Mapping) and sql_proof.get("certificate_digest"):
            canonical_view["sql_proof_digest"] = str(sql_proof["certificate_digest"])
        intake_mapping = self.reconciliation.get("intake_mapping")
        if isinstance(intake_mapping, Mapping) and intake_mapping.get("certificate_digest"):
            canonical_view["intake_mapping_digest"] = str(intake_mapping["certificate_digest"])
        return canonical_digest(canonical_view, domain=LEDGER_DIGEST_DOMAIN)

    def ledger_digest(self) -> str:
        """Compute deterministic RFC-8785 digest over the entire pinned canonical ledger (including pi_SETTLE)."""
        canonical_view: dict[str, Any] = {
            "schema_version": self.schema_version,
            "namespace": self.namespace,
            "entities": [self.entities[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.entities)],
            "accounts": [self.accounts[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.accounts)],
            "relationships": [r.model_dump(exclude={"supersedes_hash"}) for r in sorted(self.relationships, key=lambda x: x.id)],
            "transactions": [self.transactions[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.transactions)],
            "reconciliation_status": self.reconciliation.get("status", "UNVERIFIED"),
        }
        sql_proof = self.reconciliation.get("sql_proof")
        if isinstance(sql_proof, Mapping) and sql_proof.get("certificate_digest"):
            canonical_view["sql_proof_digest"] = str(sql_proof["certificate_digest"])
        intake_mapping = self.reconciliation.get("intake_mapping")
        if isinstance(intake_mapping, Mapping) and intake_mapping.get("certificate_digest"):
            canonical_view["intake_mapping_digest"] = str(intake_mapping["certificate_digest"])
        settlement_anchor = self.reconciliation.get("settlement_anchor")
        if isinstance(settlement_anchor, Mapping) and settlement_anchor.get("anchor_digest"):
            canonical_view["settlement_anchor_digest"] = str(settlement_anchor["anchor_digest"])
        return canonical_digest(canonical_view, domain=LEDGER_DIGEST_DOMAIN)

    def to_dict(self) -> dict[str, Any]:
        """Serialize ledger to a plain JSON-safe dictionary."""
        return {
            "schema_version": self.schema_version,
            "namespace": self.namespace,
            "entities": [self.entities[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.entities)],
            "accounts": [self.accounts[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.accounts)],
            "relationships": [r.model_dump(exclude={"supersedes_hash"}) for r in sorted(self.relationships, key=lambda x: x.id)],
            "transactions": [self.transactions[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.transactions)],
            "reconciliation": self.reconciliation,
            "source_files": [sf.to_dict() for sf in self.source_files],
        }

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        sql_public_key_pem: bytes | None = None,
        settlement_public_key_pem: bytes | None = None,
        intake_public_key_pem: bytes | None = None,
    ) -> CanonicalLedger:
        recon_in = data.get("reconciliation") if isinstance(data.get("reconciliation"), dict) else None
        controls = recon_in.get("controls") if recon_in is not None else data.get("controls")
        sfs = [SourceFileMeta(**sf) for sf in (data.get("source_files") or [])]

        sql_cert_in: Mapping[str, Any] | None = None
        if recon_in is not None and recon_in.get("sql_proof") is not None:
            raw_sp = recon_in["sql_proof"]
            if not isinstance(raw_sp, Mapping):
                raise LedgerIntegrityError("reconciliation.sql_proof must be a JSON object")
            if isinstance(raw_sp.get("certificate"), Mapping):
                cert_dict = raw_sp["certificate"]
                if raw_sp.get("certificate_digest") is not None and raw_sp.get("certificate_digest") != cert_dict.get("certificate_digest"):
                    raise LedgerIntegrityError(
                        "reconciliation.sql_proof summary certificate_digest diverges from embedded certificate"
                    )
                if raw_sp.get("status") is not None and raw_sp.get("status") != cert_dict.get("status"):
                    raise LedgerIntegrityError(
                        "reconciliation.sql_proof summary status diverges from embedded certificate"
                    )
                sql_cert_in = cert_dict
            elif "certificate_version" in raw_sp and "certificate_digest" in raw_sp and "result_set_digest" in raw_sp:
                sql_cert_in = raw_sp
            else:
                raise LedgerIntegrityError(
                    "reconciliation.sql_proof must supply a complete SQLCompletenessCertificate "
                    "(either cert.to_dict() or cert.ledger_summary())"
                )

        settlement_in: Mapping[str, Any] | None = None
        if recon_in is not None and recon_in.get("settlement_anchor") is not None:
            raw_sa = recon_in["settlement_anchor"]
            if not isinstance(raw_sa, Mapping):
                raise LedgerIntegrityError("reconciliation.settlement_anchor must be a JSON object")
            settlement_in = raw_sa

        intake_in: Mapping[str, Any] | None = None
        if recon_in is not None and recon_in.get("intake_mapping") is not None:
            raw_im = recon_in["intake_mapping"]
            if not isinstance(raw_im, Mapping):
                raise LedgerIntegrityError("reconciliation.intake_mapping must be a JSON object")
            intake_in = raw_im

        return cls.build(
            namespace=data["namespace"],
            entities=data.get("entities") or [],
            accounts=data.get("accounts") or [],
            relationships=data.get("relationships") or [],
            transactions=data.get("transactions") or [],
            controls=controls,
            source_files=sfs,
            sql_certificate=sql_cert_in,
            sql_public_key_pem=sql_public_key_pem,
            require_passed_sql_proof=True,
            verify_sql_ledger_parity=True,
            settlement_anchor=settlement_in,
            settlement_public_key_pem=settlement_public_key_pem,
            require_passed_settlement_anchor=True,
            intake_mapping=intake_in,
            intake_public_key_pem=intake_public_key_pem,
            _allow_unkeyed_signed_sql_proof=(sql_public_key_pem is None),
        )
