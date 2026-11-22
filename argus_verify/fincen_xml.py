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

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import ROUND_CEILING, Decimal
from typing import Any

from .canonical import decimal_string, parse_utc_timestamp
from .ledger import CanonicalLedger
from .proposer import ProposedInvestigation

FINCEN_NS = "www.fincen.gov/base"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
FINCEN_SCHEMA_LOCATION = (
    "www.fincen.gov/base https://www.fincen.gov/sites/default/files/schema/base/EFL_FinCEN%20SARXBatchSchema.xsd"
)

MAX_NARRATIVE_BLOCK_CHARS = 4000
MAX_NARRATIVE_BLOCKS = 5
MAX_NARRATIVE_TOTAL_CHARS = MAX_NARRATIVE_BLOCK_CHARS * MAX_NARRATIVE_BLOCKS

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


@dataclass(frozen=True)
class FinCENCompilationResult:
    xml_bytes: bytes
    exact_usd_total: str
    fincen_whole_dollar_usd: str
    rounding_delta_usd: str
    narrative_block_count: int
    classifications: list[dict[str, str]]

    def reconciliation_metadata(self) -> dict[str, Any]:
        return {
            "exact_usd_total": self.exact_usd_total,
            "fincen_whole_dollar_usd": self.fincen_whole_dollar_usd,
            "rounding_delta_usd": self.rounding_delta_usd,
            "rounding_rule": "FINCEN_WHOLE_DOLLAR_CEILING",
            "narrative_block_count": self.narrative_block_count,
            "classifications": self.classifications,
        }


@dataclass(frozen=True)
class FinCENXMLValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    party_type_codes: list[str] = field(default_factory=list)
    total_suspicious_amount: str | None = None
    narrative_blocks: int = 0
    narrative_total_chars: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "errors": self.errors,
            "party_type_codes": self.party_type_codes,
            "total_suspicious_amount": self.total_suspicious_amount,
            "narrative_blocks": self.narrative_blocks,
            "narrative_total_chars": self.narrative_total_chars,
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
) -> FinCENCompilationResult:
    """Compile a verified investigation into a FinCEN SAR XML Schema 2.0 EFilingBatchXML draft."""
    inst = institution or FilingInstitutionConfig()
    ET.register_namespace("fc2", FINCEN_NS)
    ET.register_namespace("xsi", XSI_NS)

    exact_usd = Decimal(computed_totals_by_currency.get("USD", "0"))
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

    root = ET.Element(
        _q("EFilingBatchXML"),
        {
            f"{{{XSI_NS}}}schemaLocation": FINCEN_SCHEMA_LOCATION,
            "SeqNum": "1",
            "ActivityCount": "1",
            "TotalAmount": decimal_string(rounded_usd),
            "PartyCount": str(4 + max(1, len(proposal.cited_entity_ids) or 1)),
            "ActivityAttachmentCount": "0",
            "AttachmentCount": "0",
        },
    )
    form_code = ET.SubElement(root, _q("FormTypeCode"))
    form_code.text = "SARX"

    activity = ET.SubElement(root, _q("Activity"), {"SeqNum": "1"})
    filing_date = ET.SubElement(activity, _q("FilingDateText"))
    filing_date.text = today_yyyymmdd

    assoc = ET.SubElement(activity, _q("ActivityAssociation"), {"SeqNum": "2"})
    init_ind = ET.SubElement(assoc, _q("InitialReportIndicator"))
    init_ind.text = "N" if inst.is_continuing_activity else "Y"
    cont_ind = ET.SubElement(assoc, _q("ContinuingActivityReportIndicator"))
    cont_ind.text = "Y" if inst.is_continuing_activity else "N"

    seq = 3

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
            for aid in accounts:
                acct_el = ET.SubElement(party, _q("Account"), {"SeqNum": str(seq)})
                seq += 1
                acct_num = ET.SubElement(acct_el, _q("AccountNumberText"))
                acct_num.text = aid[:40]

    # Mandatory FinCEN Party blocks: 35 Transmitter, 37 Contact, 30 Filing Inst, 34 Activity Inst
    _add_party("35", inst.transmitter_name, entity_ind=True, tin=inst.transmitter_tin)
    _add_party("37", inst.transmitter_contact_name, entity_ind=False)
    _add_party("30", inst.filing_institution_name, entity_ind=True, tin=inst.filing_institution_tin)
    _add_party("34", inst.activity_institution_name, entity_ind=True)

    # Subject Party blocks (ActivityPartyTypeCode = 33)
    subject_entity_ids = sorted(set(proposal.cited_entity_ids) | ({proposal.subject_id} if proposal.subject_id in ledger.entities else set()))
    if subject_entity_ids:
        for ent_id in subject_entity_ids:
            ent = ledger.entities.get(ent_id)
            if ent is None:
                continue
            owned_accounts = sorted({
                rel.account_id for rel in ledger.relationships
                if rel.entity_id == ent_id and (not proposal.cited_account_ids or rel.account_id in proposal.cited_account_ids)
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

    # SuspiciousActivity sibling container
    susp = ET.SubElement(activity, _q("SuspiciousActivity"), {"SeqNum": str(seq)})
    seq += 1
    if rounded_usd > 0:
        amt_el = ET.SubElement(susp, _q("TotalSuspiciousAmountText"))
        amt_el.text = decimal_string(rounded_usd)
    else:
        no_amt = ET.SubElement(susp, _q("AmountUnknownIndicator"))
        no_amt.text = "Y"
    from_el = ET.SubElement(susp, _q("SuspiciousActivityFromDateText"))
    from_el.text = from_yyyymmdd
    to_el = ET.SubElement(susp, _q("SuspiciousActivityToDateText"))
    to_el.text = to_yyyymmdd

    class_meta: list[dict[str, str]] = []
    for type_id, subtype_id in classifications:
        cls_el = ET.SubElement(susp, _q("SuspiciousActivityClassification"), {"SeqNum": str(seq)})
        seq += 1
        t_el = ET.SubElement(cls_el, _q("SuspiciousActivityTypeID"))
        t_el.text = type_id
        st_el = ET.SubElement(cls_el, _q("SuspiciousActivitySubtypeID"))
        st_el.text = subtype_id
        class_meta.append({"type_id": type_id, "subtype_id": subtype_id})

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

    return FinCENCompilationResult(
        xml_bytes=xml_bytes,
        exact_usd_total=decimal_string(exact_usd),
        fincen_whole_dollar_usd=decimal_string(rounded_usd),
        rounding_delta_usd=decimal_string(rounding_delta),
        narrative_block_count=len(narrative_chunks),
        classifications=class_meta,
    )


def validate_fincen_sar_xml(
    xml_bytes: bytes,
    *,
    expected_exact_usd_total: Decimal | None = None,
) -> FinCENXMLValidationResult:
    """Strictly validate FinCEN SAR XML Schema 2.0 structure, cardinality, and business rules."""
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

    party_codes: list[str] = []
    total_amount_text: str | None = None
    total_blocks = 0
    total_chars = 0

    for a_idx, act in enumerate(activities, 1):
        fdate = act.findtext(_q("FilingDateText"), default="").strip()
        if len(fdate) != 8 or not fdate.isdigit():
            errors.append(f"Activity {a_idx}: FilingDateText must be YYYYMMDD, got {fdate!r}")

        act_party_codes: set[str] = set()
        for p_idx, party in enumerate(act.findall(_q("Party")), 1):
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

        for req_code in ("35", "37", "30", "34", "33"):
            if req_code not in act_party_codes:
                errors.append(f"Activity {a_idx}: missing mandatory ActivityPartyTypeCode '{req_code}'")

        susp = act.find(_q("SuspiciousActivity"))
        if susp is None:
            errors.append(f"Activity {a_idx}: missing SuspiciousActivity element")
        else:
            from_d = susp.findtext(_q("SuspiciousActivityFromDateText"), default="").strip()
            to_d = susp.findtext(_q("SuspiciousActivityToDateText"), default="").strip()
            if len(from_d) != 8 or not from_d.isdigit() or len(to_d) != 8 or not to_d.isdigit():
                errors.append(f"Activity {a_idx}: SuspiciousActivity dates must be YYYYMMDD")
            elif from_d > to_d:
                errors.append(f"Activity {a_idx}: SuspiciousActivityFromDateText ({from_d}) > ToDateText ({to_d})")

            amt_txt = susp.findtext(_q("TotalSuspiciousAmountText"))
            if amt_txt is not None:
                total_amount_text = amt_txt.strip()
                if not total_amount_text.isdigit():
                    errors.append(
                        f"Activity {a_idx}: TotalSuspiciousAmountText must be whole dollars only (no decimals), got {total_amount_text!r}"
                    )
                elif expected_exact_usd_total is not None:
                    expected_whole = decimal_string(fincen_whole_dollar_ceiling(expected_exact_usd_total))
                    if total_amount_text != expected_whole:
                        errors.append(
                            f"Activity {a_idx}: TotalSuspiciousAmountText ({total_amount_text}) does not match "
                            f"FinCEN ceiling of exact USD total ({expected_whole})"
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
            total_chars += len(ntext)

        if total_chars > MAX_NARRATIVE_TOTAL_CHARS:
            errors.append(f"Activity {a_idx}: total narrative length {total_chars} > {MAX_NARRATIVE_TOTAL_CHARS}")

    return FinCENXMLValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        party_type_codes=party_codes,
        total_suspicious_amount=total_amount_text,
        narrative_blocks=total_blocks,
        narrative_total_chars=total_chars,
    )
