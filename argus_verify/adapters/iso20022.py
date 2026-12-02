"""ISO 20022 Financial Messaging Adapters (`pacs.008` & `camt.053`).

Supports the 2025-2026 Fedwire Funds Service (migrated July 2025) and SWIFT CBPR+
(migrated November 2025) XML message schemas with zero external XML dependencies:
  - `parse_iso20022_pacs008`: parses FI-to-FI Customer Credit Transfer (`pacs.008.001.*`)
    directly into a pinned `CanonicalLedger` with exact `Decimal` amounts, UETR/TxId
    tracking, BIC/institution metadata, and `<PstlAdr><Ctry>` geography provenance.
  - `parse_iso20022_camt053`: parses Bank-to-Customer Statement (`camt.053.001.*`)
    into a `Camt053Statement` and verifies exact internal balance conservation
    (`OPBD + sum(BOOK CRDT) - sum(BOOK DBIT) == CLBD`).

Both parsers enforce strict XXE protection (rejecting `<!DOCTYPE` / `<!ENTITY`).
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal

from ..canonical import (
    canonical_digest,
    decimal_string,
    exact_sum,
    parse_non_negative_money,
    parse_positive_money,
    parse_utc_timestamp,
    sha256_hex,
)
from ..ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RecordProvenance,
    RelationshipRecord,
    SourceFileMeta,
    TransactionRecord,
)

_XXE_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_ISO_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ISO20022Error(ValueError):
    """Raised when an ISO 20022 XML message is malformed, unsafe, or missing required fields."""


def _parse_safe_xml(xml_bytes: bytes) -> ET.Element:
    """Parse XML bytes while failing closed on any DTD / XXE declaration."""
    if not xml_bytes or not xml_bytes.strip():
        raise ISO20022Error("ISO 20022 XML payload is empty")
    if _XXE_RE.search(xml_bytes):
        raise ISO20022Error("XML security violation: DOCTYPE/ENTITY declarations are forbidden (XXE protection)")
    try:
        return ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ISO20022Error(f"Malformed ISO 20022 XML: {exc}") from exc


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find(elem: ET.Element | None, *path: str) -> ET.Element | None:
    cur = elem
    for name in path:
        if cur is None:
            return None
        nxt = None
        for child in cur:
            if _local(child.tag) == name:
                nxt = child
                break
        cur = nxt
    return cur


def _findall(elem: ET.Element | None, name: str) -> list[ET.Element]:
    if elem is None:
        return []
    return [child for child in elem if _local(child.tag) == name]


def _text(elem: ET.Element | None, *path: str) -> str | None:
    node = _find(elem, *path) if path else elem
    if node is None or node.text is None:
        return None
    val = node.text.strip()
    return val if val else None


def _normalize_iso_dt(raw: str | None) -> str:
    if not raw:
        raise ISO20022Error("Missing required ISO 20022 timestamp or settlement date")
    if _ISO_DATE_ONLY_RE.fullmatch(raw):
        return parse_utc_timestamp(f"{raw}T00:00:00Z").isoformat()
    return parse_utc_timestamp(raw).isoformat()


def _extract_account_id(acct_elem: ET.Element | None, fallback: str) -> str:
    iban = _text(acct_elem, "Id", "IBAN")
    if iban:
        return iban
    othr = _text(acct_elem, "Id", "Othr", "Id")
    if othr:
        return othr
    return fallback


def _extract_agent_meta(agt_elem: ET.Element | None) -> tuple[str | None, str | None]:
    fin = _find(agt_elem, "FinInstnId")
    if fin is None:
        return None, None
    bic = _text(fin, "BICFI") or _text(fin, "BIC") or _text(fin, "ClrSysMmbId", "MmbId")
    inst_name = _text(fin, "Nm")
    return bic, inst_name


def _extract_party_id(party_elem: ET.Element | None, fallback: str) -> str:
    for path in (
        ("Id", "OrgId", "AnyBIC"),
        ("Id", "OrgId", "LEI"),
        ("Id", "OrgId", "Othr", "Id"),
        ("Id", "PrvtId", "Othr", "Id"),
    ):
        val = _text(party_elem, *path)
        if val:
            return val
    return fallback


def parse_iso20022_pacs008(
    xml_bytes: bytes,
    *,
    namespace: str = "iso20022_pacs008",
    filename: str = "pacs008.xml",
) -> CanonicalLedger:
    """Parse an ISO 20022 `pacs.008.001.*` XML message into a pinned `CanonicalLedger`."""
    root = _parse_safe_xml(xml_bytes)
    body = root if _local(root.tag) == "FIToFICstmrCdtTrf" else _find(root, "FIToFICstmrCdtTrf")
    if body is None:
        raise ISO20022Error("Expected ISO 20022 <FIToFICstmrCdtTrf> root element for pacs.008")

    grp_hdr = _find(body, "GrpHdr")
    msg_id = _text(grp_hdr, "MsgId") or "PACS008-MSG"
    hdr_cre_dt = _text(grp_hdr, "CreDtTm")
    hdr_sttlm_dt = _text(grp_hdr, "IntrBkSttlmDt")

    tx_nodes = _findall(body, "CdtTrfTxInf")
    if not tx_nodes:
        raise ISO20022Error("pacs.008 message contains zero <CdtTrfTxInf> credit transfer entries")

    xml_hash = sha256_hex(xml_bytes)
    sf_id = f"iso20022-pacs008-{xml_hash[:12]}"
    source_meta = SourceFileMeta(
        source_file_id=sf_id,
        kind="iso20022_pacs008",
        filename=filename,
        sha256=xml_hash,
        size=len(xml_bytes),
        extract_id=msg_id,
    )

    entities: dict[str, EntityRecord] = {}
    accounts: dict[str, AccountRecord] = {}
    rel_first_seen: dict[tuple[str, str], int] = {}
    observed_dts: list[datetime] = []
    if hdr_cre_dt:
        observed_dts.append(parse_utc_timestamp(_normalize_iso_dt(hdr_cre_dt)))
    if hdr_sttlm_dt:
        observed_dts.append(parse_utc_timestamp(_normalize_iso_dt(hdr_sttlm_dt)))
    transactions: list[TransactionRecord] = []
    provenance: dict[tuple[str, str], RecordProvenance] = {}
    fedwire_imads: dict[str, str] = {}

    def _upsert_entity(ent_id: str, name: str, country: str | None, is_org: bool, row_num: int) -> None:
        existing = entities.get(ent_id)
        ent_type: Literal["BUSINESS", "UNKNOWN"] = "BUSINESS" if is_org else "UNKNOWN"
        merged_country = country or (existing.country if existing else None)
        merged_name = name if name != "Unknown Party" or not existing else existing.name
        rec = EntityRecord(id=ent_id, entity_type=ent_type, name=merged_name, country=merged_country)
        entities[ent_id] = rec
        provenance[("entities", ent_id)] = RecordProvenance(
            source_file_id=sf_id,
            row_number=row_num,
            record_digest=canonical_digest(rec.model_dump(exclude={"supersedes_hash"})),
        )

    def _upsert_account(
        acct_id: str,
        currency: str,
        bank_id: str | None,
        inst_name: str | None,
        row_num: int,
    ) -> None:
        existing = accounts.get(acct_id)
        rec = AccountRecord(
            id=acct_id,
            account_type="WIRE",
            currency=existing.currency if existing else currency,
            bank_id=bank_id or (existing.bank_id if existing else None),
            institution_name=inst_name or (existing.institution_name if existing else None),
        )
        accounts[acct_id] = rec
        provenance[("accounts", acct_id)] = RecordProvenance(
            source_file_id=sf_id,
            row_number=row_num,
            record_digest=canonical_digest(rec.model_dump(exclude={"supersedes_hash"})),
        )

    def _record_relationship(ent_id: str, acct_id: str, row_num: int) -> None:
        key = (ent_id, acct_id)
        if key not in rel_first_seen:
            rel_first_seen[key] = row_num

    for idx, node in enumerate(tx_nodes, 1):
        pmt_id = _find(node, "PmtId")
        tx_id = (
            _text(pmt_id, "UETR")
            or _text(pmt_id, "TxId")
            or _text(pmt_id, "EndToEndId")
            or _text(pmt_id, "InstrId")
            or f"{msg_id}-TX-{idx:04d}"
        )
        clr_sys_ref = _text(pmt_id, "ClrSysRef")
        if clr_sys_ref:
            fedwire_imads[tx_id] = clr_sys_ref

        amt_node = _find(node, "IntrBkSttlmAmt")
        if amt_node is None or not amt_node.text:
            raise ISO20022Error(f"pacs.008 entry #{idx} ({tx_id}) missing <IntrBkSttlmAmt>")
        currency = (amt_node.attrib.get("Ccy") or "").strip().upper()
        if not currency:
            raise ISO20022Error(f"pacs.008 entry #{idx} ({tx_id}) missing Ccy attribute on <IntrBkSttlmAmt>")
        amount_str = decimal_string(parse_positive_money(amt_node.text.strip()))

        tx_sttlm_dt = _text(node, "IntrBkSttlmDt") or hdr_sttlm_dt
        tx_cdt_dt = _text(node, "SttlmTmIndctn", "CdtDtTm") or _text(node, "SttlmTmIndctn", "DbtDtTm")
        event_at = _normalize_iso_dt(tx_cdt_dt or hdr_cre_dt or tx_sttlm_dt)
        posted_at = _normalize_iso_dt(tx_sttlm_dt or tx_cdt_dt or hdr_cre_dt)
        observed_dts.append(parse_utc_timestamp(event_at))
        observed_dts.append(parse_utc_timestamp(posted_at))

        dbtr = _find(node, "Dbtr")
        dbtr_acct = _find(node, "DbtrAcct")
        dbtr_agt = _find(node, "DbtrAgt")
        src_acct_id = _extract_account_id(dbtr_acct, f"ACCT-DBTR-{idx:04d}")
        src_ent_id = _extract_party_id(dbtr, f"ENT-{src_acct_id}")
        src_name = _text(dbtr, "Nm") or "Unknown Party"
        src_ctry = _text(dbtr, "PstlAdr", "Ctry")
        src_is_org = _find(dbtr, "Id", "OrgId") is not None
        src_bic, src_inst = _extract_agent_meta(dbtr_agt)

        cdtr = _find(node, "Cdtr")
        cdtr_acct = _find(node, "CdtrAcct")
        cdtr_agt = _find(node, "CdtrAgt")
        dst_acct_id = _extract_account_id(cdtr_acct, f"ACCT-CDTR-{idx:04d}")
        dst_ent_id = _extract_party_id(cdtr, f"ENT-{dst_acct_id}")
        dst_name = _text(cdtr, "Nm") or "Unknown Party"
        dst_ctry = _text(cdtr, "PstlAdr", "Ctry")
        dst_is_org = _find(cdtr, "Id", "OrgId") is not None
        dst_bic, dst_inst = _extract_agent_meta(cdtr_agt)

        _upsert_entity(src_ent_id, src_name, src_ctry, src_is_org, idx)
        _upsert_entity(dst_ent_id, dst_name, dst_ctry, dst_is_org, idx)
        _upsert_account(src_acct_id, currency, src_bic, src_inst, idx)
        _upsert_account(dst_acct_id, currency, dst_bic, dst_inst, idx)
        _record_relationship(src_ent_id, src_acct_id, idx)
        _record_relationship(dst_ent_id, dst_acct_id, idx)

        tx = TransactionRecord(
            id=tx_id,
            event_type="TRANSFER",
            source_account_id=src_acct_id,
            target_account_id=dst_acct_id,
            amount=amount_str,
            currency=currency,
            event_at=event_at,
            posted_at=posted_at,
            status="POSTED",
            payment_format="ISO20022_PACS008",
        )
        transactions.append(tx)
        provenance[("transactions", tx.id)] = RecordProvenance(
            source_file_id=sf_id,
            row_number=idx,
            record_digest=canonical_digest(tx.model_dump(exclude={"supersedes_hash"})),
        )

    earliest_valid_from = min(observed_dts).isoformat()
    relationships: list[RelationshipRecord] = []
    for rel_idx, ((ent_id, acct_id), row_num) in enumerate(rel_first_seen.items(), 1):
        rel_id = f"REL-{rel_idx:05d}"
        rel_rec = RelationshipRecord(
            id=rel_id,
            entity_id=ent_id,
            account_id=acct_id,
            role="OWNER",
            valid_from=earliest_valid_from,
        )
        relationships.append(rel_rec)
        provenance[("relationships", rel_id)] = RecordProvenance(
            source_file_id=sf_id,
            row_number=row_num,
            record_digest=canonical_digest(rel_rec.model_dump(exclude={"supersedes_hash"})),
        )

    ledger = CanonicalLedger.build(
        namespace=namespace,
        entities=list(entities.values()),
        accounts=list(accounts.values()),
        relationships=relationships,
        transactions=transactions,
        source_files=[source_meta],
        provenance=provenance,
    )
    if fedwire_imads:
        ledger.reconciliation["fedwire_imads"] = dict(sorted(fedwire_imads.items()))
    return ledger


@dataclass(frozen=True)
class Pacs004Return:
    """Single ISO 20022 `pacs.004` (`<PmtRtr>/<TxInf>`) settled payment return."""

    return_index: int
    return_id: str
    original_reference_id: str
    original_uetr: str | None
    original_tx_id: str | None
    original_end_to_end_id: str | None
    returned_amount: str
    currency: str
    settlement_datetime_utc: str
    clearing_system_ref: str | None = None
    return_reason_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "return_index": self.return_index,
            "return_id": self.return_id,
            "original_reference_id": self.original_reference_id,
            "original_uetr": self.original_uetr,
            "original_tx_id": self.original_tx_id,
            "original_end_to_end_id": self.original_end_to_end_id,
            "returned_amount": self.returned_amount,
            "currency": self.currency,
            "settlement_datetime_utc": self.settlement_datetime_utc,
            "clearing_system_ref": self.clearing_system_ref,
            "return_reason_code": self.return_reason_code,
        }


@dataclass(frozen=True)
class Pacs004Batch:
    """Parsed ISO 20022 `pacs.004.001.*` PaymentReturn batch with SHA-256 fingerprint."""

    message_id: str
    creation_datetime_utc: str
    returns: list[Pacs004Return]
    message_sha256: str
    filename: str = "pacs004.xml"

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "creation_datetime_utc": self.creation_datetime_utc,
            "returns": [r.to_dict() for r in self.returns],
            "message_sha256": self.message_sha256,
            "filename": self.filename,
        }


def parse_iso20022_pacs004(
    xml_bytes: bytes,
    *,
    filename: str = "pacs004.xml",
) -> Pacs004Batch:
    """Parse an ISO 20022 `pacs.004.001.*` (`<PmtRtr>`) Payment Return XML message (XXE-safe)."""
    root = _parse_safe_xml(xml_bytes)
    body = root if _local(root.tag) == "PmtRtr" else _find(root, "PmtRtr")
    if body is None:
        raise ISO20022Error("Expected ISO 20022 <PmtRtr> root element for pacs.004")

    grp_hdr = _find(body, "GrpHdr")
    msg_id = _text(grp_hdr, "MsgId") or "PACS004-MSG"
    hdr_cre_dt = _text(grp_hdr, "CreDtTm")
    hdr_sttlm_dt = _text(grp_hdr, "IntrBkSttlmDt")

    tx_nodes = _findall(body, "TxInf")
    if not tx_nodes:
        raise ISO20022Error("pacs.004 message contains zero <TxInf> payment return entries")

    returns: list[Pacs004Return] = []
    for idx, node in enumerate(tx_nodes, 1):
        rtr_id = _text(node, "RtrId") or f"{msg_id}-RTR-{idx:04d}"
        org_uetr = _text(node, "OrgnlUETR")
        org_tx_id = _text(node, "OrgnlTxId")
        org_e2e = _text(node, "OrgnlEndToEndId")
        org_ref = org_uetr or org_tx_id or org_e2e
        if not org_ref:
            raise ISO20022Error(
                f"pacs.004 return #{idx} ({rtr_id}) missing <OrgnlUETR>, <OrgnlTxId>, or <OrgnlEndToEndId>"
            )

        amt_node = _find(node, "RtrdIntrBkSttlmAmt")
        if amt_node is None or not amt_node.text:
            raise ISO20022Error(f"pacs.004 return #{idx} ({rtr_id}) missing <RtrdIntrBkSttlmAmt>")
        ccy = (amt_node.attrib.get("Ccy") or "").strip().upper()
        if not ccy:
            raise ISO20022Error(
                f"pacs.004 return #{idx} ({rtr_id}) missing Ccy attribute on <RtrdIntrBkSttlmAmt>"
            )
        amt_str = decimal_string(parse_positive_money(amt_node.text.strip()))

        sttlm_raw = (
            _text(node, "SttlmTmIndctn", "CdtDtTm")
            or _text(node, "SttlmTmIndctn", "DbtDtTm")
            or _text(node, "IntrBkSttlmDt")
            or hdr_sttlm_dt
            or hdr_cre_dt
        )
        sttlm_utc = _normalize_iso_dt(sttlm_raw)
        clr_ref = _text(node, "ClrSysRef") or _text(node, "OrgnlClrSysRef")
        rsn_cd = _text(node, "RtrRsnInf", "Rsn", "Cd") or _text(node, "RtrRsnInf", "Rsn", "Prtry")

        returns.append(
            Pacs004Return(
                return_index=idx,
                return_id=rtr_id,
                original_reference_id=org_ref,
                original_uetr=org_uetr,
                original_tx_id=org_tx_id,
                original_end_to_end_id=org_e2e,
                returned_amount=amt_str,
                currency=ccy,
                settlement_datetime_utc=sttlm_utc,
                clearing_system_ref=clr_ref,
                return_reason_code=rsn_cd,
            )
        )

    cre_dt = _normalize_iso_dt(hdr_cre_dt or returns[0].settlement_datetime_utc)
    return Pacs004Batch(
        message_id=msg_id,
        creation_datetime_utc=cre_dt,
        returns=returns,
        message_sha256=sha256_hex(xml_bytes),
        filename=filename,
    )


@dataclass(frozen=True)
class Camt053Entry:
    """Single booked or pending cash movement from an ISO 20022 `camt.053` bank statement."""

    entry_index: int
    reference_id: str | None
    amount: str
    currency: str
    credit_debit: str  # CRDT | DBIT
    status: str  # BOOK | PDNG | INFO
    booking_date: str | None
    value_date: str | None
    counterparty_name: str | None = None
    clearing_system_ref: str | None = None
    uetr: str | None = None
    end_to_end_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "entry_index": self.entry_index,
            "reference_id": self.reference_id,
            "amount": self.amount,
            "currency": self.currency,
            "credit_debit": self.credit_debit,
            "status": self.status,
            "booking_date": self.booking_date,
            "value_date": self.value_date,
            "counterparty_name": self.counterparty_name,
        }
        if self.clearing_system_ref is not None:
            out["clearing_system_ref"] = self.clearing_system_ref
        if self.uetr is not None:
            out["uetr"] = self.uetr
        if self.end_to_end_id is not None:
            out["end_to_end_id"] = self.end_to_end_id
        return out


@dataclass(frozen=True)
class Camt053Statement:
    """Parsed ISO 20022 `camt.053` Bank-to-Customer Statement with exact balance conservation check."""

    statement_id: str
    creation_datetime_utc: str
    account_id: str
    currency: str
    servicer_bic: str | None
    opening_balance: str
    closing_balance: str
    expected_closing_balance: str
    internal_balance_delta: str
    internally_balanced: bool
    booked_credits_total: str
    booked_debits_total: str
    entries: list[Camt053Entry]
    statement_sha256: str
    filename: str = "camt053.xml"

    def to_dict(self) -> dict[str, Any]:
        return {
            "statement_id": self.statement_id,
            "creation_datetime_utc": self.creation_datetime_utc,
            "account_id": self.account_id,
            "currency": self.currency,
            "servicer_bic": self.servicer_bic,
            "opening_balance": self.opening_balance,
            "closing_balance": self.closing_balance,
            "expected_closing_balance": self.expected_closing_balance,
            "internal_balance_delta": self.internal_balance_delta,
            "internally_balanced": self.internally_balanced,
            "booked_credits_total": self.booked_credits_total,
            "booked_debits_total": self.booked_debits_total,
            "entries": [e.to_dict() for e in self.entries],
            "statement_sha256": self.statement_sha256,
            "filename": self.filename,
        }


def _signed_balance(bal_elem: ET.Element) -> tuple[Decimal, str]:
    amt_node = _find(bal_elem, "Amt")
    if amt_node is None or not amt_node.text:
        raise ISO20022Error("camt.053 <Bal> missing <Amt>")
    ccy = (amt_node.attrib.get("Ccy") or "").strip().upper()
    if not ccy:
        raise ISO20022Error("camt.053 <Bal>/<Amt> missing Ccy attribute")
    mag = parse_non_negative_money(amt_node.text.strip())
    cd_ind = (_text(bal_elem, "CdtDbtInd") or "CRDT").upper()
    if cd_ind not in ("CRDT", "DBIT"):
        raise ISO20022Error(f"Unsupported camt.053 <CdtDbtInd>: {cd_ind!r}")
    return (mag if cd_ind == "CRDT" else -mag), ccy


def parse_iso20022_camt053(
    xml_bytes: bytes,
    *,
    filename: str = "camt053.xml",
) -> Camt053Statement:
    """Parse an ISO 20022 `camt.053.001.*` bank statement and verify exact balance conservation."""
    root = _parse_safe_xml(xml_bytes)
    body = root if _local(root.tag) == "BkToCstmrStmt" else _find(root, "BkToCstmrStmt")
    if body is None:
        raise ISO20022Error("Expected ISO 20022 <BkToCstmrStmt> root element for camt.053")

    grp_hdr = _find(body, "GrpHdr")
    stmt = _find(body, "Stmt")
    if stmt is None:
        raise ISO20022Error("camt.053 message missing <Stmt> element")

    stmt_id = _text(stmt, "Id") or _text(grp_hdr, "MsgId") or "CAMT053-STMT"
    cre_dt = _normalize_iso_dt(_text(stmt, "CreDtTm") or _text(grp_hdr, "CreDtTm"))

    acct = _find(stmt, "Acct")
    account_id = _extract_account_id(acct, "")
    if not account_id:
        raise ISO20022Error("camt.053 <Stmt>/<Acct> missing account <IBAN> or <Othr>/<Id>")
    acct_ccy = (_text(acct, "Ccy") or "").upper()
    servicer_bic = _text(acct, "Svcr", "FinInstnId", "BICFI") or _text(acct, "Svcr", "FinInstnId", "BIC")

    opening_bal: Decimal | None = None
    closing_bal: Decimal | None = None
    bal_ccy: str | None = None
    for bal in _findall(stmt, "Bal"):
        code = (_text(bal, "Tp", "CdOrPrtry", "Cd") or "").upper()
        if code == "OPBD":
            opening_bal, ccy = _signed_balance(bal)
            bal_ccy = bal_ccy or ccy
        elif code == "CLBD":
            closing_bal, ccy = _signed_balance(bal)
            bal_ccy = bal_ccy or ccy

    if opening_bal is None or closing_bal is None:
        raise ISO20022Error("camt.053 <Stmt> must contain both OPBD (opening) and CLBD (closing) booked balances")

    currency = acct_ccy or bal_ccy or "USD"

    entries: list[Camt053Entry] = []
    booked_credits: list[Decimal] = []
    booked_debits: list[Decimal] = []

    for idx, ntry in enumerate(_findall(stmt, "Ntry"), 1):
        amt_node = _find(ntry, "Amt")
        if amt_node is None or not amt_node.text:
            raise ISO20022Error(f"camt.053 <Ntry> #{idx} missing <Amt>")
        ccy = (amt_node.attrib.get("Ccy") or currency).strip().upper()
        amt_dec = parse_positive_money(amt_node.text.strip())

        cd_ind = (_text(ntry, "CdtDbtInd") or "").upper()
        if cd_ind not in ("CRDT", "DBIT"):
            raise ISO20022Error(f"camt.053 <Ntry> #{idx} invalid <CdtDbtInd>: {cd_ind!r}")

        status = (_text(ntry, "Sts", "Cd") or _text(ntry, "Sts") or "BOOK").upper()
        bk_dt = _text(ntry, "BookgDt", "Dt") or _text(ntry, "BookgDt", "DtTm")
        val_dt = _text(ntry, "ValDt", "Dt") or _text(ntry, "ValDt", "DtTm")

        tx_dtls = _find(ntry, "NtryDtls", "TxDtls")
        refs = _find(tx_dtls, "Refs")
        uetr = _text(refs, "UETR")
        e2e_id = _text(refs, "EndToEndId")
        clr_sys_ref = _text(refs, "ClrSysRef") or _text(refs, "AcctSvcrRef") or _text(ntry, "AcctSvcrRef")
        ref_id = (
            uetr
            or _text(refs, "TxId")
            or e2e_id
            or clr_sys_ref
            or _text(ntry, "NtryRef")
        )
        rltd = _find(tx_dtls, "RltdPties")
        cpty_name = _text(rltd, "Dbtr", "Nm") if cd_ind == "CRDT" else _text(rltd, "Cdtr", "Nm")

        entries.append(
            Camt053Entry(
                entry_index=idx,
                reference_id=ref_id,
                amount=decimal_string(amt_dec),
                currency=ccy,
                credit_debit=cd_ind,
                status=status,
                booking_date=bk_dt,
                value_date=val_dt,
                counterparty_name=cpty_name,
                clearing_system_ref=clr_sys_ref,
                uetr=uetr,
                end_to_end_id=e2e_id,
            )
        )
        if status == "BOOK" and ccy == currency:
            if cd_ind == "CRDT":
                booked_credits.append(amt_dec)
            else:
                booked_debits.append(amt_dec)

    cr_total = exact_sum(booked_credits)
    db_total = exact_sum(booked_debits)
    expected_closing = opening_bal + cr_total - db_total
    delta = closing_bal - expected_closing

    return Camt053Statement(
        statement_id=stmt_id,
        creation_datetime_utc=cre_dt,
        account_id=account_id,
        currency=currency,
        servicer_bic=servicer_bic,
        opening_balance=decimal_string(opening_bal),
        closing_balance=decimal_string(closing_bal),
        expected_closing_balance=decimal_string(expected_closing),
        internal_balance_delta=decimal_string(delta),
        internally_balanced=(delta == Decimal("0")),
        booked_credits_total=decimal_string(cr_total),
        booked_debits_total=decimal_string(db_total),
        entries=entries,
        statement_sha256=sha256_hex(xml_bytes),
        filename=filename,
    )
