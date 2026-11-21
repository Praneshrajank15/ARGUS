"""Canonical financial ledger models, double-posting collapse, temporal ownership, and reconciliation.

Preserves exact Decimal monetary precision, explicit reversal/pending exclusions,
and non-retroactive temporal relationship resolution.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import (
    CanonicalError,
    canonical_digest,
    decimal_string,
    exact_sum,
    parse_non_negative_money,
    parse_positive_money,
    parse_utc_timestamp,
)

LEDGER_SCHEMA_VERSION = "argus-ledger-v1"
LEDGER_DIGEST_DOMAIN = b"argus.ledger.snapshot.v1"

_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3,5}$")


class LedgerError(ValueError):
    """Raised when ledger records violate accounting or referential invariants."""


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
    account_type: Literal["CHECKING", "SAVINGS", "CASH", "WIRE", "CRYPTO", "OTHER", "UNKNOWN"] = "CHECKING"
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
        elif self.event_type in ("FX_CONVERSION", "UNSUPPORTED"):
            valid = bool(self.source_account_id or self.target_account_id)
        else:
            valid = bool(self.source_account_id and self.target_account_id)
        if not valid:
            raise ValueError(f"Transaction {self.id}: endpoints invalid for event_type={self.event_type}")
        if self.event_type == "REVERSAL" and not self.related_event_id:
            raise ValueError(f"Transaction {self.id}: REVERSAL requires related_event_id")
        if self.event_type != "REVERSAL" and self.related_event_id:
            raise ValueError(f"Transaction {self.id}: only REVERSAL may set related_event_id")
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


def base_analysis_eligibility(tx: TransactionRecord) -> tuple[bool, str | None]:
    """Determine single-record analysis eligibility (before cross-event reversal linkage)."""
    if tx.status == "PENDING":
        return False, "PENDING_EVENT"
    if tx.status == "CANCELLED":
        return False, "CANCELLED_EVENT"
    if tx.event_type == "FX_CONVERSION":
        return False, "FX_EVENT_UNSUPPORTED"
    if tx.event_type == "UNSUPPORTED":
        return False, "UNSUPPORTED_EVENT_TYPE"
    if tx.event_type == "REVERSAL":
        return False, "REVERSAL_EVENT"
    return True, None


def collapse_double_postings(
    transactions: list[TransactionRecord],
) -> tuple[list[TransactionRecord], dict[str, list[str]]]:
    """Collapse paired DEBIT+CREDIT legs sharing posting_group_id into single economic events.

    Returns (normalized_transactions, collapsed_leg_ids_by_group).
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
    reversed_ids = {
        tx.related_event_id
        for tx in normalized_transactions
        if tx.event_type == "REVERSAL" and tx.status == "POSTED" and tx.related_event_id
    }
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
        self._reversed_event_ids: set[str] = {
            tx.related_event_id
            for tx in self.transactions.values()
            if tx.event_type == "REVERSAL" and tx.status == "POSTED" and tx.related_event_id
        }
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
        entities: list[EntityRecord | dict[str, Any]],
        accounts: list[AccountRecord | dict[str, Any]],
        relationships: list[RelationshipRecord | dict[str, Any]],
        transactions: list[TransactionRecord | dict[str, Any]],
        controls: dict[str, Any] | None = None,
        source_files: list[SourceFileMeta] | None = None,
        provenance: dict[tuple[str, str], RecordProvenance] | None = None,
        validate_references: bool = True,
    ) -> CanonicalLedger:
        ent_objs = [e if isinstance(e, EntityRecord) else EntityRecord.model_validate(e) for e in entities]
        acct_objs = [a if isinstance(a, AccountRecord) else AccountRecord.model_validate(a) for a in accounts]
        rel_objs = [r if isinstance(r, RelationshipRecord) else RelationshipRecord.model_validate(r) for r in relationships]
        raw_txs = [t if isinstance(t, TransactionRecord) else TransactionRecord.model_validate(t) for t in transactions]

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
                    raise LedgerError(f"Relationship '{r.id}' references unknown entity '{r.entity_id}'")
                if r.account_id not in acct_map:
                    raise LedgerError(f"Relationship '{r.id}' references unknown account '{r.account_id}'")
            for t in tx_map.values():
                for aid in (t.source_account_id, t.target_account_id):
                    if aid is not None and aid not in acct_map:
                        raise LedgerError(f"Transaction '{t.id}' references unknown account '{aid}'")
                if t.event_type == "REVERSAL":
                    target = tx_map.get(t.related_event_id or "")
                    if target is None or target.id == t.id or target.event_type == "REVERSAL":
                        raise LedgerError(f"Reversal '{t.id}' references invalid original event '{t.related_event_id}'")
                    if target.currency != t.currency or parse_utc_timestamp(target.event_at) > parse_utc_timestamp(t.event_at):
                        raise LedgerError(f"Reversal '{t.id}' currency or chronology mismatch with '{target.id}'")

        reconciliation = evaluate_reconciliation(raw_txs, list(tx_map.values()), namespace, controls)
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

        return cls(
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

    def owners_at(self, account_id: str, event_dt: datetime) -> list[str]:
        """Return sorted entity IDs holding an effective relationship on account_id at event_dt."""
        owners: set[str] = set()
        for rel in self._rels_by_account.get(account_id, ()):
            start = parse_utc_timestamp(rel.valid_from)
            end = parse_utc_timestamp(rel.valid_to) if rel.valid_to else None
            if start <= event_dt and (end is None or event_dt < end):
                owners.add(rel.entity_id)
        return sorted(owners)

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

    def ledger_digest(self) -> str:
        """Compute deterministic RFC-8785 digest over the entire pinned canonical ledger."""
        canonical_view = {
            "schema_version": self.schema_version,
            "namespace": self.namespace,
            "entities": [self.entities[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.entities)],
            "accounts": [self.accounts[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.accounts)],
            "relationships": [r.model_dump(exclude={"supersedes_hash"}) for r in sorted(self.relationships, key=lambda x: x.id)],
            "transactions": [self.transactions[k].model_dump(exclude={"supersedes_hash"}) for k in sorted(self.transactions)],
            "reconciliation_status": self.reconciliation.get("status", "UNVERIFIED"),
        }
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
    def from_dict(cls, data: dict[str, Any]) -> CanonicalLedger:
        controls = (data.get("reconciliation") or {}).get("controls") if isinstance(data.get("reconciliation"), dict) else data.get("controls")
        sfs = [SourceFileMeta(**sf) for sf in (data.get("source_files") or [])]
        return cls.build(
            namespace=data["namespace"],
            entities=data.get("entities") or [],
            accounts=data.get("accounts") or [],
            relationships=data.get("relationships") or [],
            transactions=data.get("transactions") or [],
            controls=controls,
            source_files=sfs,
        )
