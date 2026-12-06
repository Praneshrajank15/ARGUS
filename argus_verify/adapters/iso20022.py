"""ISO 20022 Financial Messaging Adapters (`pacs.008`, `pacs.004`, `pacs.002`, `camt.053`, `camt.056`, `camt.029`).

Supports the 2025-2026 Fedwire Funds Service (migrated July 2025), SWIFT CBPR+
(migrated November 2025), and 24/7/365 FedNow / TCH RTP instant rails with zero external XML deps:
  - `parse_iso20022_pacs008`: FI-to-FI Customer Credit Transfer (`pacs.008.001.*`) -> `CanonicalLedger`.
  - `parse_iso20022_camt053`: Bank-to-Customer Statement (`camt.053.001.*`) with `OPBD+CRDT-DBIT==CLBD`.
  - `parse_iso20022_pacs004`: Settled Payment Return (`pacs.004.001.*`).
  - `parse_iso20022_camt056`: FI-to-FI Payment Cancellation / Fraud Recall Request (`camt.056.001.*`).
  - `parse_iso20022_camt029`: Resolution of Investigation (`camt.029.001.*`: `RJCR`/`CNCL`/`PDCR`).
  - `parse_iso20022_pacs002`: FI-to-FI Payment Status Report (`pacs.002.001.*`: `ACSC`/`RJCT`/`PDNG`).

All parsers enforce strict XXE protection (rejecting `<!DOCTYPE` / `<!ENTITY`).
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


# ── Instant-Rail ISO 20022 Recall & Finality Lifecycle (camt.056 / camt.029 / pacs.002) ──


@dataclass(frozen=True)
class Camt056RecallRequest:
    """Single ISO 20022 `camt.056` (`FIToFIPmtCxlReq`) administrative recall / fraud cancellation request."""

    request_index: int
    cancellation_id: str
    original_reference_id: str
    original_uetr: str | None
    original_tx_id: str | None
    original_end_to_end_id: str | None
    original_amount: str | None
    currency: str | None
    reason_code: str | None
    additional_info: str | None
    requested_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_index": self.request_index,
            "cancellation_id": self.cancellation_id,
            "original_reference_id": self.original_reference_id,
            "original_uetr": self.original_uetr,
            "original_tx_id": self.original_tx_id,
            "original_end_to_end_id": self.original_end_to_end_id,
            "original_amount": self.original_amount,
            "currency": self.currency,
            "reason_code": self.reason_code,
            "additional_info": self.additional_info,
            "requested_at_utc": self.requested_at_utc,
        }


@dataclass(frozen=True)
class Camt056RecallBatch:
    """Parsed ISO 20022 `camt.056.001.*` FI-to-FI Payment Cancellation Request batch (moves ZERO funds itself)."""

    assignment_id: str
    creation_datetime_utc: str
    requests: list[Camt056RecallRequest]
    message_sha256: str
    filename: str = "camt056.xml"

    def to_dict(self) -> dict[str, Any]:
        return {
            "assignment_id": self.assignment_id,
            "creation_datetime_utc": self.creation_datetime_utc,
            "requests": [r.to_dict() for r in self.requests],
            "message_sha256": self.message_sha256,
            "filename": self.filename,
        }


def parse_iso20022_camt056(
    xml_bytes: bytes,
    *,
    filename: str = "camt056.xml",
) -> Camt056RecallBatch:
    """Parse an ISO 20022 `camt.056.001.*` (`<FIToFIPmtCxlReq>`) recall/cancellation request (XXE-safe)."""
    root = _parse_safe_xml(xml_bytes)
    body = root if _local(root.tag) == "FIToFIPmtCxlReq" else _find(root, "FIToFIPmtCxlReq")
    if body is None:
        raise ISO20022Error("Expected ISO 20022 <FIToFIPmtCxlReq> root element for camt.056")

    assgn = _find(body, "Assgnmt")
    assgn_id = _text(assgn, "Id") or "CAMT056-ASSGN"
    assgn_cre_dt = _text(assgn, "CreDtTm")

    tx_nodes: list[ET.Element] = []
    for undrlyg in _findall(body, "Undrlyg"):
        tx_nodes.extend(_findall(undrlyg, "TxInf"))
    if not tx_nodes:
        raise ISO20022Error("camt.056 message contains zero <Undrlyg>/<TxInf> recall entries")

    requests: list[Camt056RecallRequest] = []
    for idx, node in enumerate(tx_nodes, 1):
        cxl_id = _text(node, "CxlId") or _text(node, "Case", "Id") or f"{assgn_id}-CXL-{idx:04d}"
        org_uetr = _text(node, "OrgnlUETR")
        org_tx_id = _text(node, "OrgnlTxId")
        org_e2e = _text(node, "OrgnlEndToEndId")
        org_ref = org_uetr or org_tx_id or org_e2e
        if not org_ref:
            raise ISO20022Error(
                f"camt.056 recall #{idx} ({cxl_id}) missing <OrgnlUETR>, <OrgnlTxId>, or <OrgnlEndToEndId>"
            )

        amt_str: str | None = None
        ccy_str: str | None = None
        amt_node = _find(node, "OrgnlIntrBkSttlmAmt")
        if amt_node is not None and amt_node.text and amt_node.text.strip():
            amt_str = decimal_string(parse_positive_money(amt_node.text.strip()))
            ccy_str = (amt_node.attrib.get("Ccy") or "").strip().upper() or None

        rsn_cd = _text(node, "CxlRsnInf", "Rsn", "Cd") or _text(node, "CxlRsnInf", "Rsn", "Prtry")
        if rsn_cd is not None:
            rsn_cd = rsn_cd.strip().upper()
        addtl_inf = _text(node, "CxlRsnInf", "AddtlInf")
        req_dt_raw = assgn_cre_dt or _text(node, "OrgnlIntrBkSttlmDt")
        req_utc = _normalize_iso_dt(req_dt_raw)

        requests.append(
            Camt056RecallRequest(
                request_index=idx,
                cancellation_id=cxl_id,
                original_reference_id=org_ref,
                original_uetr=org_uetr,
                original_tx_id=org_tx_id,
                original_end_to_end_id=org_e2e,
                original_amount=amt_str,
                currency=ccy_str,
                reason_code=rsn_cd,
                additional_info=addtl_inf,
                requested_at_utc=req_utc,
            )
        )

    cre_dt = _normalize_iso_dt(assgn_cre_dt or requests[0].requested_at_utc)
    return Camt056RecallBatch(
        assignment_id=assgn_id,
        creation_datetime_utc=cre_dt,
        requests=requests,
        message_sha256=sha256_hex(xml_bytes),
        filename=filename,
    )


@dataclass(frozen=True)
class Camt029Resolution:
    """Single ISO 20022 `camt.029` (`RsltnOfInvstgtn`) resolution for an instant-rail recall investigation."""

    resolution_index: int
    resolution_id: str
    original_reference_id: str
    original_uetr: str | None
    original_tx_id: str | None
    original_end_to_end_id: str | None
    investigation_status: str  # e.g. RJCR (Rejected), CNCL (Accepted), PDCR (Pending)
    status_reason_code: str | None
    resolved_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "resolution_index": self.resolution_index,
            "resolution_id": self.resolution_id,
            "original_reference_id": self.original_reference_id,
            "original_uetr": self.original_uetr,
            "original_tx_id": self.original_tx_id,
            "original_end_to_end_id": self.original_end_to_end_id,
            "investigation_status": self.investigation_status,
            "status_reason_code": self.status_reason_code,
            "resolved_at_utc": self.resolved_at_utc,
        }


@dataclass(frozen=True)
class Camt029ResolutionBatch:
    """Parsed ISO 20022 `camt.029.001.*` Resolution of Investigation batch."""

    assignment_id: str
    creation_datetime_utc: str
    resolutions: list[Camt029Resolution]
    message_sha256: str
    filename: str = "camt029.xml"

    def to_dict(self) -> dict[str, Any]:
        return {
            "assignment_id": self.assignment_id,
            "creation_datetime_utc": self.creation_datetime_utc,
            "resolutions": [r.to_dict() for r in self.resolutions],
            "message_sha256": self.message_sha256,
            "filename": self.filename,
        }


def parse_iso20022_camt029(
    xml_bytes: bytes,
    *,
    filename: str = "camt029.xml",
) -> Camt029ResolutionBatch:
    """Parse an ISO 20022 `camt.029.001.*` (`<RsltnOfInvstgtn>`) recall resolution message (XXE-safe)."""
    root = _parse_safe_xml(xml_bytes)
    body = root if _local(root.tag) == "RsltnOfInvstgtn" else _find(root, "RsltnOfInvstgtn")
    if body is None:
        raise ISO20022Error("Expected ISO 20022 <RsltnOfInvstgtn> root element for camt.029")

    assgn = _find(body, "Assgnmt")
    assgn_id = _text(assgn, "Id") or "CAMT029-ASSGN"
    assgn_cre_dt = _text(assgn, "CreDtTm")
    top_sts = (_text(body, "Sts", "Conf") or "").upper() or None

    tx_nodes: list[ET.Element] = []
    for cxl_dtls in _findall(body, "CxlDtls"):
        tx_nodes.extend(_findall(cxl_dtls, "TxInfAndSts"))
    if not tx_nodes:
        raise ISO20022Error("camt.029 message contains zero <CxlDtls>/<TxInfAndSts> resolution entries")

    resolutions: list[Camt029Resolution] = []
    for idx, node in enumerate(tx_nodes, 1):
        res_id = _text(node, "CxlStsId") or f"{assgn_id}-RES-{idx:04d}"
        org_uetr = _text(node, "OrgnlUETR")
        org_tx_id = _text(node, "OrgnlTxId")
        org_e2e = _text(node, "OrgnlEndToEndId")
        org_ref = org_uetr or org_tx_id or org_e2e
        if not org_ref:
            raise ISO20022Error(
                f"camt.029 resolution #{idx} ({res_id}) missing <OrgnlUETR>, <OrgnlTxId>, or <OrgnlEndToEndId>"
            )
        inv_sts = (_text(node, "TxCxlSts") or top_sts or "").upper()
        if not inv_sts:
            raise ISO20022Error(
                f"camt.029 resolution #{idx} ({res_id}) missing <TxCxlSts> and top-level <Sts>/<Conf>"
            )
        rsn_cd = _text(node, "CxlStsRsnInf", "Rsn", "Cd") or _text(node, "CxlStsRsnInf", "Rsn", "Prtry")
        if rsn_cd is not None:
            rsn_cd = rsn_cd.strip().upper()
        res_utc = _normalize_iso_dt(assgn_cre_dt or _text(node, "OrgnlIntrBkSttlmDt"))

        resolutions.append(
            Camt029Resolution(
                resolution_index=idx,
                resolution_id=res_id,
                original_reference_id=org_ref,
                original_uetr=org_uetr,
                original_tx_id=org_tx_id,
                original_end_to_end_id=org_e2e,
                investigation_status=inv_sts,
                status_reason_code=rsn_cd,
                resolved_at_utc=res_utc,
            )
        )

    cre_dt = _normalize_iso_dt(assgn_cre_dt or resolutions[0].resolved_at_utc)
    return Camt029ResolutionBatch(
        assignment_id=assgn_id,
        creation_datetime_utc=cre_dt,
        resolutions=resolutions,
        message_sha256=sha256_hex(xml_bytes),
        filename=filename,
    )


@dataclass(frozen=True)
class Pacs002StatusEntry:
    """Single ISO 20022 `pacs.002` (`FIToFIPmtStsRpt`) settlement status notification."""

    status_index: int
    status_id: str
    original_reference_id: str
    original_uetr: str | None
    original_tx_id: str | None
    original_end_to_end_id: str | None
    transaction_status: str  # ACSC / ACCC / ACCP / RJCT / PDNG
    status_reason_code: str | None
    reported_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_index": self.status_index,
            "status_id": self.status_id,
            "original_reference_id": self.original_reference_id,
            "original_uetr": self.original_uetr,
            "original_tx_id": self.original_tx_id,
            "original_end_to_end_id": self.original_end_to_end_id,
            "transaction_status": self.transaction_status,
            "status_reason_code": self.status_reason_code,
            "reported_at_utc": self.reported_at_utc,
        }


@dataclass(frozen=True)
class Pacs002StatusBatch:
    """Parsed ISO 20022 `pacs.002.001.*` FI-to-FI Payment Status Report batch."""

    message_id: str
    creation_datetime_utc: str
    entries: list[Pacs002StatusEntry]
    message_sha256: str
    filename: str = "pacs002.xml"

    def to_dict(self) -> dict[str, Any]:
        return {
            "message_id": self.message_id,
            "creation_datetime_utc": self.creation_datetime_utc,
            "entries": [e.to_dict() for e in self.entries],
            "message_sha256": self.message_sha256,
            "filename": self.filename,
        }


def parse_iso20022_pacs002(
    xml_bytes: bytes,
    *,
    filename: str = "pacs002.xml",
) -> Pacs002StatusBatch:
    """Parse an ISO 20022 `pacs.002.001.*` (`<FIToFIPmtStsRpt>`) payment status report (XXE-safe)."""
    root = _parse_safe_xml(xml_bytes)
    body = root if _local(root.tag) == "FIToFIPmtStsRpt" else _find(root, "FIToFIPmtStsRpt")
    if body is None:
        raise ISO20022Error("Expected ISO 20022 <FIToFIPmtStsRpt> root element for pacs.002")

    grp_hdr = _find(body, "GrpHdr")
    msg_id = _text(grp_hdr, "MsgId") or "PACS002-MSG"
    hdr_cre_dt = _text(grp_hdr, "CreDtTm")

    tx_nodes = _findall(body, "TxInfAndSts")
    if not tx_nodes:
        raise ISO20022Error("pacs.002 message contains zero <TxInfAndSts> payment status entries")

    entries: list[Pacs002StatusEntry] = []
    for idx, node in enumerate(tx_nodes, 1):
        sts_id = _text(node, "StsId") or f"{msg_id}-STS-{idx:04d}"
        org_uetr = _text(node, "OrgnlUETR")
        org_tx_id = _text(node, "OrgnlTxId")
        org_e2e = _text(node, "OrgnlEndToEndId")
        org_ref = org_uetr or org_tx_id or org_e2e
        if not org_ref:
            raise ISO20022Error(
                f"pacs.002 entry #{idx} ({sts_id}) missing <OrgnlUETR>, <OrgnlTxId>, or <OrgnlEndToEndId>"
            )
        tx_sts = (_text(node, "TxSts") or "").upper()
        if not tx_sts:
            raise ISO20022Error(f"pacs.002 entry #{idx} ({sts_id}) missing required <TxSts>")
        rsn_cd = _text(node, "StsRsnInf", "Rsn", "Cd") or _text(node, "StsRsnInf", "Rsn", "Prtry")
        if rsn_cd is not None:
            rsn_cd = rsn_cd.strip().upper()
        rep_utc = _normalize_iso_dt(_text(node, "AccptncDtTm") or hdr_cre_dt)

        entries.append(
            Pacs002StatusEntry(
                status_index=idx,
                status_id=sts_id,
                original_reference_id=org_ref,
                original_uetr=org_uetr,
                original_tx_id=org_tx_id,
                original_end_to_end_id=org_e2e,
                transaction_status=tx_sts,
                status_reason_code=rsn_cd,
                reported_at_utc=rep_utc,
            )
        )

    cre_dt = _normalize_iso_dt(hdr_cre_dt or entries[0].reported_at_utc)
    return Pacs002StatusBatch(
        message_id=msg_id,
        creation_datetime_utc=cre_dt,
        entries=entries,
        message_sha256=sha256_hex(xml_bytes),
        filename=filename,
    )
