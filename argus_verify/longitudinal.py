"""Longitudinal Case-Chain Continuity, Continuing-SAR Conservation & DST-Aware CTR Prover (`argus_verify/longitudinal.py`).

Closes the stateless single-alert amnesia gap identified against AWS Dogwood / temporal action
verification and FinCEN's October 9, 2025 Joint SAR FAQs (`31 CFR § 1020.320`, `31 CFR § 1010.311`,
`31 CFR § 1010.313`), at `$0.00` runtime LLM tokens and `0` extra dependencies (pure stdlib
`zoneinfo` + `tzdata` + `cryptography` + `pydantic` + `rfc8785`):

  1. **Continuing-Activity SAR Continuity (`prove_longitudinal_case_continuity`):**
     - Links a current investigation to a verified sequence of prior sealed bundles / `PriorCaseAnchor`s.
     - Enforces zero transaction double-counting across Continuing SARs (`CONTINUING_SAR_EVENT_DOUBLE_COUNTED`).
     - Proves exact cumulative whole-USD conservation (`CumulativeTotalViolationAmountText == sum(prior_sar_whole_usd) + current_whole_usd`)
       and validates optional FinCEN SAR XML 2.0 against `<EFilingPriorDocumentNumber>` & `<CumulativeTotalViolationAmountText>`.
  2. **Cross-Episode Slow-Drip Evasion Refutation (`LONGITUDINAL_SPLIT_EVASION_DETECTED`):**
     - Merges prior cleared `AUTO_DISPOSITION_NO_SAR` alert windows with the current window to refute
       adversarial alert-splitting (e.g., `2 x $9,400` in Alert 1 + `2 x $9,400` in Alert 2 within 48h).
  3. **Statutory `31 CFR § 1010.311` / `§ 1010.313` DST-Aware CTR Cash Aggregation (`audit_ctr_cash_aggregation`):**
     - Aggregates UBO-cluster `CASH_DEPOSIT` (cash-in) and `CASH_WITHDRAWAL` (cash-out) separately
       (never netting cash-in against cash-out) by institution local business day (`ZoneInfo(business_day_tz)`,
       default `America/New_York`), catching `18:00Z + 02:30Z` same-EDT-day cash splits exceeding `$10,000.00`.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .canonical import (
    canonical_digest,
    decimal_string,
    exact_sum,
    loads_strict_json,
    parse_utc_timestamp,
    uuid7_from_digest,
)
from .completeness import (
    DEFAULT_FX_RATES_TO_USD,
    CounterfactualPolicy,
    convert_amount_to_usd_exact,
    verify_disposition_claims_and_counterfactuals,
)
from .crypto import (
    AnySigner,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .fincen_xml import (
    compute_fincen_usd_total,
    fincen_whole_dollar_ceiling,
    validate_fincen_sar_xml,
)
from .ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    TransactionRecord,
)
from .policy import (
    BankPolicyPack,
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
    is_ubo_account_at,
)
from .proposer import ProposedInvestigation

LONGITUDINAL_VERSION = "argus-longitudinal-chain-v1"
LONGITUDINAL_CHAIN_DOMAIN = b"argus.longitudinal.chain.v1"
LONGITUDINAL_CHAIN_SIG_DOMAIN = b"argus.longitudinal.chain.sig.v1"

CTR_AGGREGATION_VERSION = "argus-ctr-aggregation-v1"
CTR_AGGREGATION_DOMAIN = b"argus.ctr.aggregation.v1"
CTR_AGGREGATION_SIG_DOMAIN = b"argus.ctr.aggregation.sig.v1"

STATUTORY_CTR_THRESHOLD_USD = Decimal("10000.00")

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BSA_14_RE = re.compile(r"^[0-9]{14}$")
_WHOLE_USD_RE = re.compile(r"^[0-9]{1,15}$")

LongitudinalDisposition = Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR", "ESCALATE_HUMAN_REVIEW"]
LongitudinalStatus = Literal["VERIFIED", "FAILED"]
CTRDirection = Literal["CASH_IN", "CASH_OUT"]
CTRStatus = Literal["VERIFIED", "CTR_REQUIRED_UNDECLARED"]

_SAR_DISPOSITIONS: frozenset[str] = frozenset({"SAR_ESCALATION_DRAFT", "ESCALATE_HUMAN_REVIEW"})


def _normalize_longitudinal_disposition(raw: str) -> LongitudinalDisposition:
    s = raw.strip().upper()
    if s in ("SAR_ESCALATION_DRAFT", "ESCALATE_HUMAN_SAR", "FILE_SAR"):
        return "SAR_ESCALATION_DRAFT"
    if s == "AUTO_DISPOSITION_NO_SAR":
        return "AUTO_DISPOSITION_NO_SAR"
    if s == "ESCALATE_HUMAN_REVIEW":
        return "ESCALATE_HUMAN_REVIEW"
    raise LongitudinalError(f"Unsupported longitudinal disposition: {raw!r}")


class LongitudinalError(ValueError):
    """Raised on malformed longitudinal anchors, invalid IANA timezones, or verification errors."""


@dataclass(frozen=True)
class LongitudinalViolation:
    """Deterministic longitudinal continuity or CTR aggregation violation."""

    code: str
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "field": self.field,
            "message": self.message,
        }
        if self.expected is not None:
            out["expected"] = self.expected
        if self.observed is not None:
            out["observed"] = self.observed
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LongitudinalViolation:
        return cls(
            code=str(data["code"]),
            field=str(data["field"]),
            message=str(data["message"]),
            expected=str(data["expected"]) if data.get("expected") is not None else None,
            observed=str(data["observed"]) if data.get("observed") is not None else None,
        )


@dataclass(frozen=True)
class PriorCaseAnchor:
    """Cryptographically pinned summary of a prior sealed investigation episode for the same subject."""

    case_id: str
    subject_id: str
    disposition: LongitudinalDisposition
    payload_digest: str
    ledger_digest: str
    window_start_utc: str
    window_end_utc: str
    cited_event_ids: tuple[str, ...]
    whole_dollar_usd: str = "0"
    bsa_document_number: str | None = None
    prior_transactions: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.case_id.strip():
            raise LongitudinalError("PriorCaseAnchor requires non-empty case_id")
        if not self.subject_id.strip():
            raise LongitudinalError("PriorCaseAnchor requires non-empty subject_id")
        if self.disposition not in ("SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR", "ESCALATE_HUMAN_REVIEW"):
            raise LongitudinalError(f"Unsupported PriorCaseAnchor disposition: {self.disposition!r}")
        if not _HEX64_RE.fullmatch(self.payload_digest):
            raise LongitudinalError("PriorCaseAnchor payload_digest must be 64 hex chars")
        if not _HEX64_RE.fullmatch(self.ledger_digest):
            raise LongitudinalError("PriorCaseAnchor ledger_digest must be 64 hex chars")
        ws = parse_utc_timestamp(self.window_start_utc)
        we = parse_utc_timestamp(self.window_end_utc)
        if ws > we:
            raise LongitudinalError(
                f"PriorCaseAnchor '{self.case_id}' window_start_utc ({self.window_start_utc}) > window_end_utc ({self.window_end_utc})"
            )
        if not _WHOLE_USD_RE.fullmatch(self.whole_dollar_usd):
            raise LongitudinalError(
                f"PriorCaseAnchor '{self.case_id}' whole_dollar_usd must be non-negative whole integer string, got {self.whole_dollar_usd!r}"
            )
        if self.bsa_document_number is not None and not _BSA_14_RE.fullmatch(self.bsa_document_number):
            raise LongitudinalError(
                f"PriorCaseAnchor '{self.case_id}' bsa_document_number must be 14 numeric digits, got {self.bsa_document_number!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "disposition": self.disposition,
            "payload_digest": self.payload_digest.lower(),
            "ledger_digest": self.ledger_digest.lower(),
            "window_start_utc": self.window_start_utc,
            "window_end_utc": self.window_end_utc,
            "cited_event_ids": list(self.cited_event_ids),
            "whole_dollar_usd": self.whole_dollar_usd,
        }
        if self.bsa_document_number is not None:
            out["bsa_document_number"] = self.bsa_document_number
        if self.prior_transactions:
            out["prior_transactions"] = [dict(t) for t in self.prior_transactions]
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PriorCaseAnchor:
        raw_cited = data.get("cited_event_ids") or ()
        if not isinstance(raw_cited, Sequence) or isinstance(raw_cited, (str, bytes)):
            raise LongitudinalError("PriorCaseAnchor cited_event_ids must be a sequence")
        raw_txs = data.get("prior_transactions") or ()
        if not isinstance(raw_txs, Sequence) or isinstance(raw_txs, (str, bytes)):
            raise LongitudinalError("PriorCaseAnchor prior_transactions must be a sequence")
        disp_lit = _normalize_longitudinal_disposition(str(data["disposition"]))
        return cls(
            case_id=str(data["case_id"]).strip(),
            subject_id=str(data["subject_id"]).strip(),
            disposition=disp_lit,
            payload_digest=str(data["payload_digest"]).strip().lower(),
            ledger_digest=str(data["ledger_digest"]).strip().lower(),
            window_start_utc=str(data["window_start_utc"]).strip(),
            window_end_utc=str(data["window_end_utc"]).strip(),
            cited_event_ids=tuple(sorted({str(x).strip() for x in raw_cited if str(x).strip()})),
            whole_dollar_usd=str(data.get("whole_dollar_usd", "0")).strip(),
            bsa_document_number=(
                str(data["bsa_document_number"]).strip()
                if data.get("bsa_document_number") is not None
                else None
            ),
            prior_transactions=tuple(dict(t) for t in raw_txs if isinstance(t, Mapping)),
        )


def extract_prior_case_anchor_from_bundle_zip(
    zip_path: Path | str,
    *,
    bsa_document_number: str | None = None,
    compiler_public_key_pem: bytes | None = None,
    prior_ledger: CanonicalLedger | None = None,
) -> PriorCaseAnchor:
    """Verify a sealed `.zip` bundle offline and extract a cryptographically bound `PriorCaseAnchor`."""
    from .bundle import read_hardened_bundle_zip, verify_bundle_zip

    p = Path(zip_path)
    zip_bytes = p.read_bytes()
    report = verify_bundle_zip(zip_bytes, compiler_public_key_pem=compiler_public_key_pem)
    if not report.verified:
        raise LongitudinalError(
            f"Cannot anchor unverified prior bundle {p}: {'; '.join(report.errors)}"
        )

    members = read_hardened_bundle_zip(zip_bytes)
    manifest = loads_strict_json(members["manifest.json"])

    case_raw = manifest.get("case")
    if not isinstance(case_raw, Mapping):
        raise LongitudinalError(f"Bundle {p} manifest missing 'case' block")

    case_id = str(case_raw.get("case_id") or "").strip()
    subject_id = str(case_raw.get("subject_id") or "").strip()
    disp_lit = _normalize_longitudinal_disposition(str(report.disposition))

    cited_ids = tuple(
        sorted({str(x).strip() for x in (manifest.get("cited_event_ids") or ()) if str(x).strip()})
    )
    ver_raw = manifest.get("verification")
    comp_rep = ver_raw.get("completeness") if isinstance(ver_raw, Mapping) else None
    ws = (
        str(comp_rep.get("window_start_utc") or "").strip()
        if isinstance(comp_rep, Mapping)
        else ""
    ) or str(case_raw.get("declared_window_start_utc") or manifest.get("compiled_at_utc") or "")
    we = (
        str(comp_rep.get("window_end_utc") or "").strip()
        if isinstance(comp_rep, Mapping)
        else ""
    ) or str(case_raw.get("declared_window_end_utc") or manifest.get("compiled_at_utc") or "")

    fincen_meta = manifest.get("fincen_reconciliation")
    whole_usd = "0"
    if disp_lit in _SAR_DISPOSITIONS and isinstance(fincen_meta, Mapping):
        raw_whole = str(fincen_meta.get("fincen_whole_dollar_usd") or "0").strip()
        if _WHOLE_USD_RE.fullmatch(raw_whole):
            whole_usd = raw_whole

    prior_txs: tuple[dict[str, Any], ...] = ()
    if prior_ledger is not None:
        if prior_ledger.ledger_digest() != report.ledger_digest:
            raise LongitudinalError(
                f"Supplied prior_ledger digest ({prior_ledger.ledger_digest()}) does not match bundle ledger_digest ({report.ledger_digest})"
            )
        prior_txs = tuple(
            prior_ledger.transactions[tid].model_dump(mode="json")
            for tid in sorted(prior_ledger.transactions)
        )
    else:
        led_raw = manifest.get("ledger")
        snap_raw = led_raw.get("snapshot") if isinstance(led_raw, Mapping) else None
        raw_snap_txs = snap_raw.get("transactions") if isinstance(snap_raw, Mapping) else None
        if isinstance(raw_snap_txs, list):
            prior_txs = tuple(dict(t) for t in raw_snap_txs if isinstance(t, Mapping))

    return PriorCaseAnchor(
        case_id=case_id,
        subject_id=subject_id,
        disposition=disp_lit,
        payload_digest=report.payload_digest,
        ledger_digest=report.ledger_digest,
        window_start_utc=ws,
        window_end_utc=we,
        cited_event_ids=cited_ids,
        whole_dollar_usd=whole_usd,
        bsa_document_number=bsa_document_number,
        prior_transactions=prior_txs,
    )


@dataclass(frozen=True)
class LongitudinalContinuityCertificate:
    """Signed proof of cross-episode continuing-SAR conservation and anti-alert-splitting continuity."""

    certificate_version: str
    certificate_id: str
    evaluated_at_utc: str
    case_id: str
    subject_id: str
    current_disposition: LongitudinalDisposition
    current_ledger_digest: str
    is_continuing_activity: bool
    prior_case_count: int
    prior_sar_count: int
    prior_no_sar_count: int
    prior_chain_digests: tuple[str, ...]
    latest_prior_bsa_document_number: str | None
    prior_sar_whole_dollar_sum: str
    current_whole_dollar_usd: str
    expected_cumulative_whole_dollar_usd: str
    double_counted_event_ids: tuple[str, ...]
    cross_episode_triggered_rules: tuple[str, ...]
    status: LongitudinalStatus
    violations: tuple[LongitudinalViolation, ...]
    certificate_digest: str
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "certificate_version": self.certificate_version,
            "evaluated_at_utc": self.evaluated_at_utc,
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "current_disposition": self.current_disposition,
            "current_ledger_digest": self.current_ledger_digest,
            "is_continuing_activity": self.is_continuing_activity,
            "prior_case_count": self.prior_case_count,
            "prior_sar_count": self.prior_sar_count,
            "prior_no_sar_count": self.prior_no_sar_count,
            "prior_chain_digests": list(self.prior_chain_digests),
            "latest_prior_bsa_document_number": self.latest_prior_bsa_document_number,
            "prior_sar_whole_dollar_sum": self.prior_sar_whole_dollar_sum,
            "current_whole_dollar_usd": self.current_whole_dollar_usd,
            "expected_cumulative_whole_dollar_usd": self.expected_cumulative_whole_dollar_usd,
            "double_counted_event_ids": list(self.double_counted_event_ids),
            "cross_episode_triggered_rules": list(self.cross_episode_triggered_rules),
            "status": self.status,
            "violations": [v.to_dict() for v in self.violations],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["certificate_id"] = self.certificate_id
        out["certificate_digest"] = self.certificate_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LongitudinalContinuityCertificate:
        raw_viols = data.get("violations") or ()
        raw_sig = data.get("signature")
        disp_lit = _normalize_longitudinal_disposition(str(data["current_disposition"]))
        stat_raw = str(data["status"]).strip()
        if stat_raw not in ("VERIFIED", "FAILED"):
            raise LongitudinalError(f"Invalid LongitudinalContinuityCertificate status: {stat_raw!r}")
        stat_lit: LongitudinalStatus = "VERIFIED" if stat_raw == "VERIFIED" else "FAILED"
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            evaluated_at_utc=str(data["evaluated_at_utc"]),
            case_id=str(data["case_id"]),
            subject_id=str(data["subject_id"]),
            current_disposition=disp_lit,
            current_ledger_digest=str(data["current_ledger_digest"]),
            is_continuing_activity=bool(data["is_continuing_activity"]),
            prior_case_count=int(data["prior_case_count"]),
            prior_sar_count=int(data["prior_sar_count"]),
            prior_no_sar_count=int(data["prior_no_sar_count"]),
            prior_chain_digests=tuple(str(x) for x in (data.get("prior_chain_digests") or ())),
            latest_prior_bsa_document_number=(
                str(data["latest_prior_bsa_document_number"])
                if data.get("latest_prior_bsa_document_number") is not None
                else None
            ),
            prior_sar_whole_dollar_sum=str(data["prior_sar_whole_dollar_sum"]),
            current_whole_dollar_usd=str(data["current_whole_dollar_usd"]),
            expected_cumulative_whole_dollar_usd=str(data["expected_cumulative_whole_dollar_usd"]),
            double_counted_event_ids=tuple(str(x) for x in (data.get("double_counted_event_ids") or ())),
            cross_episode_triggered_rules=tuple(str(x) for x in (data.get("cross_episode_triggered_rules") or ())),
            status=stat_lit,
            violations=tuple(LongitudinalViolation.from_dict(v) for v in raw_viols),
            certificate_digest=str(data["certificate_digest"]),
            signature=dict(raw_sig) if isinstance(raw_sig, Mapping) else None,
        )


def _merge_longitudinal_ledger(
    current_ledger: CanonicalLedger,
    prior_anchors: Sequence[PriorCaseAnchor],
    prior_ledgers: Sequence[CanonicalLedger],
) -> tuple[CanonicalLedger, list[LongitudinalViolation]]:
    """Merge prior cleared transactions/ledgers with current ledger fail-closed on conflicting records."""
    violations: list[LongitudinalViolation] = []
    entities: dict[str, dict[str, Any]] = {
        eid: rec.model_dump(mode="json") for eid, rec in current_ledger.entities.items()
    }
    accounts: dict[str, dict[str, Any]] = {
        aid: rec.model_dump(mode="json") for aid, rec in current_ledger.accounts.items()
    }
    rel_map: dict[str, dict[str, Any]] = {
        rel.id: rel.model_dump(mode="json") for rel in current_ledger.relationships
    }
    tx_map: dict[str, dict[str, Any]] = {
        tid: rec.model_dump(mode="json") for tid, rec in current_ledger.transactions.items()
    }
    tx_digests: dict[str, str] = {
        tid: canonical_digest(data) for tid, data in tx_map.items()
    }

    for pled in prior_ledgers:
        for eid, erec in pled.entities.items():
            entities.setdefault(eid, erec.model_dump(mode="json"))
        for aid, arec in pled.accounts.items():
            accounts.setdefault(aid, arec.model_dump(mode="json"))
        for rrec in pled.relationships:
            rel_map.setdefault(rrec.id, rrec.model_dump(mode="json"))
        for tid, trec in pled.transactions.items():
            dumped = trec.model_dump(mode="json")
            dig = canonical_digest(dumped)
            if tid in tx_digests:
                if tx_digests[tid] != dig:
                    violations.append(
                        LongitudinalViolation(
                            code="PRIOR_CASE_LEDGER_CONFLICT",
                            field=f"transactions.{tid}",
                            message=f"Conflicting transaction '{tid}' across prior and current ledgers",
                        )
                    )
            else:
                tx_map[tid] = dumped
                tx_digests[tid] = dig

    for anchor in prior_anchors:
        for raw_tx in anchor.prior_transactions:
            try:
                trec = TransactionRecord.model_validate(dict(raw_tx))
            except Exception as exc:
                violations.append(
                    LongitudinalViolation(
                        code="PRIOR_CASE_MALFORMED_TRANSACTION",
                        field=f"prior_cases.{anchor.case_id}",
                        message=f"Malformed prior_transactions entry in anchor '{anchor.case_id}': {exc}",
                    )
                )
                continue
            dumped = trec.model_dump(mode="json")
            dig = canonical_digest(dumped)
            if trec.id in tx_digests:
                if tx_digests[trec.id] != dig:
                    violations.append(
                        LongitudinalViolation(
                            code="PRIOR_CASE_LEDGER_CONFLICT",
                            field=f"transactions.{trec.id}",
                            message=f"Conflicting transaction '{trec.id}' between anchor '{anchor.case_id}' and current ledger",
                        )
                    )
            else:
                tx_map[trec.id] = dumped
                tx_digests[trec.id] = dig
                for acct_id in (trec.source_account_id, trec.target_account_id):
                    if acct_id and acct_id not in accounts:
                        accounts[acct_id] = AccountRecord(
                            id=acct_id,
                            account_type="CHECKING",
                            currency=trec.currency,
                        ).model_dump(mode="json")

    merged = CanonicalLedger.build(
        namespace=f"{current_ledger.namespace}_longitudinal",
        entities=[EntityRecord.model_validate(v).model_dump(mode="json") for _, v in sorted(entities.items())],
        accounts=[AccountRecord.model_validate(v).model_dump(mode="json") for _, v in sorted(accounts.items())],
        relationships=[RelationshipRecord.model_validate(v).model_dump(mode="json") for _, v in sorted(rel_map.items())],
        transactions=[TransactionRecord.model_validate(v).model_dump(mode="json") for _, v in sorted(tx_map.items())],
    )
    return merged, violations


def _compute_proposal_totals_by_currency(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
) -> dict[str, str]:
    buckets: dict[str, list[Decimal]] = {}
    for eid in sorted(set(proposal.cited_event_ids)):
        if eid not in ledger.transactions:
            continue
        elig, _ = ledger.eligibility(eid)
        if not elig:
            continue
        tx = ledger.transactions[eid]
        net = ledger.net_amount(eid)
        if net > 0:
            buckets.setdefault(tx.currency, []).append(net)
    return {cur: decimal_string(exact_sum(vals)) for cur, vals in sorted(buckets.items())}


def prove_longitudinal_case_continuity(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    prior_cases: Sequence[PriorCaseAnchor | Mapping[str, Any]],
    *,
    is_continuing_activity: bool | None = None,
    prior_ledgers: Sequence[CanonicalLedger] = (),
    bank_policy_pack: BankPolicyPack | None = None,
    counterfactual_policy: CounterfactualPolicy | None = None,
    fincen_xml_bytes: bytes | None = None,
    fx_rates_to_usd: Mapping[str, str | Decimal] | None = None,
    signer: AnySigner | None = None,
    evaluated_at_utc: str | None = None,
) -> LongitudinalContinuityCertificate:
    """Prove continuing-SAR non-overlap, cumulative USD conservation, and cross-episode anti-splitting."""
    ts = evaluated_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    parse_utc_timestamp(ts)

    anchors: list[PriorCaseAnchor] = [
        p if isinstance(p, PriorCaseAnchor) else PriorCaseAnchor.from_dict(p)
        for p in prior_cases
    ]
    violations: list[LongitudinalViolation] = []

    seen_case_ids: set[str] = {proposal.case_id}
    prev_end_dt: datetime | None = None
    prior_sar_anchors: list[PriorCaseAnchor] = []
    prior_no_sar_anchors: list[PriorCaseAnchor] = []
    latest_bsa_doc: str | None = None

    for idx, anc in enumerate(anchors):
        if anc.subject_id != proposal.subject_id:
            violations.append(
                LongitudinalViolation(
                    code="PRIOR_CASE_SUBJECT_MISMATCH",
                    field=f"prior_cases[{idx}].subject_id",
                    message=f"Prior case '{anc.case_id}' belongs to subject '{anc.subject_id}', expected '{proposal.subject_id}'",
                    expected=proposal.subject_id,
                    observed=anc.subject_id,
                )
            )
        if anc.case_id in seen_case_ids:
            violations.append(
                LongitudinalViolation(
                    code="PRIOR_CASE_DUPLICATE_ID",
                    field=f"prior_cases[{idx}].case_id",
                    message=f"Duplicate case_id '{anc.case_id}' in longitudinal chain",
                )
            )
        seen_case_ids.add(anc.case_id)

        cur_end_dt = parse_utc_timestamp(anc.window_end_utc)
        if prev_end_dt is not None and cur_end_dt < prev_end_dt:
            violations.append(
                LongitudinalViolation(
                    code="PRIOR_CASE_WINDOW_REGRESSION",
                    field=f"prior_cases[{idx}].window_end_utc",
                    message=f"Prior case '{anc.case_id}' window_end_utc ({anc.window_end_utc}) regresses before prior anchor",
                )
            )
        prev_end_dt = cur_end_dt

        if anc.disposition in _SAR_DISPOSITIONS:
            prior_sar_anchors.append(anc)
            if anc.bsa_document_number is not None:
                latest_bsa_doc = anc.bsa_document_number
        else:
            prior_no_sar_anchors.append(anc)

    is_current_sar = proposal.disposition in _SAR_DISPOSITIONS
    eff_continuing = (
        is_continuing_activity
        if is_continuing_activity is not None
        else (is_current_sar and len(prior_sar_anchors) > 0)
    )
    if eff_continuing and len(prior_sar_anchors) == 0:
        violations.append(
            LongitudinalViolation(
                code="CONTINUING_SAR_MISSING_PRIOR_SAR",
                field="prior_cases",
                message="is_continuing_activity=True requires at least one prior SAR_ESCALATION_DRAFT anchor",
            )
        )

    eff_rates: Mapping[str, str | Decimal] | None = (
        fx_rates_to_usd
        if fx_rates_to_usd is not None
        else (bank_policy_pack.fx_rates_to_usd if bank_policy_pack is not None else DEFAULT_FX_RATES_TO_USD)
    )
    totals_by_ccy = _compute_proposal_totals_by_currency(proposal, ledger)
    current_exact_usd, _, _ = compute_fincen_usd_total(totals_by_ccy, fx_rates_to_usd=eff_rates)
    current_whole_usd = fincen_whole_dollar_ceiling(current_exact_usd)
    prior_sar_whole_sum = exact_sum(Decimal(a.whole_dollar_usd) for a in prior_sar_anchors)
    expected_cum_whole = (
        prior_sar_whole_sum + current_whole_usd
        if is_current_sar
        else prior_sar_whole_sum
    )

    # 1. Continuing-SAR Zero Event Double-Counting Gate (M255 target)
    prior_sar_events: set[str] = set()
    for anc in prior_sar_anchors:
        prior_sar_events.update(anc.cited_event_ids)
    current_cited_set = set(proposal.cited_event_ids)
    double_counted = tuple(sorted(current_cited_set & prior_sar_events))
    if is_current_sar and double_counted:
        violations.append(
            LongitudinalViolation(
                code="CONTINUING_SAR_EVENT_DOUBLE_COUNTED",
                field="proposal.cited_event_ids",
                message=(
                    f"Continuing SAR re-cites {len(double_counted)} transaction(s) already reported in prior SAR(s): "
                    f"{list(double_counted[:8])}"
                ),
                expected="disjoint event_ids from prior SARs",
                observed=",".join(double_counted[:8]),
            )
        )

    # 2. Optional FinCEN SAR XML 2.0 cumulative conservation cross-check
    if fincen_xml_bytes is not None and is_current_sar:
        xml_res = validate_fincen_sar_xml(
            fincen_xml_bytes,
            expected_exact_usd_total=current_exact_usd,
            expected_cumulative_usd_total=(expected_cum_whole if eff_continuing else None),
        )
        if not xml_res.valid:
            violations.append(
                LongitudinalViolation(
                    code="CONTINUING_SAR_CUMULATIVE_AMOUNT_MISMATCH",
                    field="fincen_sar.xml",
                    message=f"FinCEN SAR XML 2.0 longitudinal validation failed: {'; '.join(xml_res.errors)}",
                    expected=decimal_string(expected_cum_whole) if eff_continuing else decimal_string(current_whole_usd),
                    observed=xml_res.total_suspicious_amount,
                )
            )

    # 3. Cross-Episode Slow-Drip Alert-Splitting Refutation (M256 target)
    cross_triggered: set[str] = set()
    has_prior_tx_history = bool(prior_ledgers) or any(bool(a.prior_transactions) for a in anchors)
    if proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and has_prior_tx_history:
        merged_ledger, merge_viols = _merge_longitudinal_ledger(ledger, anchors, prior_ledgers)
        violations.extend(merge_viols)
        if not merge_viols:
            probe_prop = proposal.model_copy(
                update={
                    "disposition": "AUTO_DISPOSITION_NO_SAR",
                    "classification": "PRE_SAR_INVESTIGATION",
                    "declared_window_start_utc": None,
                    "declared_window_end_utc": None,
                }
            )
            if bank_policy_pack is not None:
                snaps = extract_subject_policy_metrics(probe_prop, merged_ledger, bank_policy_pack)
                pol_eval = evaluate_policy_pack_exact(bank_policy_pack, snaps)
                if pol_eval.escalation_required:
                    cross_triggered.update(pol_eval.effective_triggered_ids)
            cf_pol = counterfactual_policy or CounterfactualPolicy()
            cf_viols = verify_disposition_claims_and_counterfactuals(probe_prop, merged_ledger, cf_pol)
            for cfv in cf_viols:
                if cfv.code in {
                    "COUNTERFACTUAL_FALSE_DISMISSAL",
                    "COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED",
                }:
                    cross_triggered.add(cfv.code)

            if cross_triggered:
                violations.append(
                    LongitudinalViolation(
                        code="LONGITUDINAL_SPLIT_EVASION_DETECTED",
                        field="disposition",
                        message=(
                            f"Cross-episode longitudinal merge across {len(anchors)} prior episode(s) refuted "
                            f"AUTO_DISPOSITION_NO_SAR: triggered {sorted(cross_triggered)}"
                        ),
                        expected="SAR_ESCALATION_DRAFT",
                        observed="AUTO_DISPOSITION_NO_SAR",
                    )
                )

    status: LongitudinalStatus = "VERIFIED" if not violations else "FAILED"
    chain_digests = tuple(a.payload_digest.lower() for a in anchors)
    provisional = LongitudinalContinuityCertificate(
        certificate_version=LONGITUDINAL_VERSION,
        certificate_id="",
        evaluated_at_utc=ts,
        case_id=proposal.case_id,
        subject_id=proposal.subject_id,
        current_disposition=proposal.disposition,
        current_ledger_digest=ledger.ledger_digest(),
        is_continuing_activity=eff_continuing,
        prior_case_count=len(anchors),
        prior_sar_count=len(prior_sar_anchors),
        prior_no_sar_count=len(prior_no_sar_anchors),
        prior_chain_digests=chain_digests,
        latest_prior_bsa_document_number=latest_bsa_doc,
        prior_sar_whole_dollar_sum=decimal_string(prior_sar_whole_sum),
        current_whole_dollar_usd=decimal_string(current_whole_usd),
        expected_cumulative_whole_dollar_usd=decimal_string(expected_cum_whole),
        double_counted_event_ids=double_counted,
        cross_episode_triggered_rules=tuple(sorted(cross_triggered)),
        status=status,
        violations=tuple(violations),
        certificate_digest="",
    )
    cert_digest = canonical_digest(provisional.body_dict(), domain=LONGITUDINAL_CHAIN_DOMAIN)
    cert_id = uuid7_from_digest(ts, cert_digest)
    sig_env: dict[str, str] | None = None
    if signer is not None:
        sig_env = serialize_signature_envelope(signer, LONGITUDINAL_CHAIN_SIG_DOMAIN, cert_digest)
    return LongitudinalContinuityCertificate(
        certificate_version=provisional.certificate_version,
        certificate_id=cert_id,
        evaluated_at_utc=provisional.evaluated_at_utc,
        case_id=provisional.case_id,
        subject_id=provisional.subject_id,
        current_disposition=provisional.current_disposition,
        current_ledger_digest=provisional.current_ledger_digest,
        is_continuing_activity=provisional.is_continuing_activity,
        prior_case_count=provisional.prior_case_count,
        prior_sar_count=provisional.prior_sar_count,
        prior_no_sar_count=provisional.prior_no_sar_count,
        prior_chain_digests=provisional.prior_chain_digests,
        latest_prior_bsa_document_number=provisional.latest_prior_bsa_document_number,
        prior_sar_whole_dollar_sum=provisional.prior_sar_whole_dollar_sum,
        current_whole_dollar_usd=provisional.current_whole_dollar_usd,
        expected_cumulative_whole_dollar_usd=provisional.expected_cumulative_whole_dollar_usd,
        double_counted_event_ids=provisional.double_counted_event_ids,
        cross_episode_triggered_rules=provisional.cross_episode_triggered_rules,
        status=provisional.status,
        violations=provisional.violations,
        certificate_digest=cert_digest,
        signature=sig_env,
    )


def verify_longitudinal_continuity_certificate(
    cert: LongitudinalContinuityCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Verify RFC-8785 digest integrity, status consistency, and optional signature of a longitudinal certificate."""
    errors: list[str] = []
    try:
        obj = (
            cert
            if isinstance(cert, LongitudinalContinuityCertificate)
            else LongitudinalContinuityCertificate.from_dict(cert)
        )
    except Exception as exc:
        return False, [f"Malformed LongitudinalContinuityCertificate: {exc}"]

    if obj.certificate_version != LONGITUDINAL_VERSION:
        errors.append(
            f"Unsupported certificate_version {obj.certificate_version!r} (expected {LONGITUDINAL_VERSION!r})"
        )
    recomputed = canonical_digest(obj.body_dict(), domain=LONGITUDINAL_CHAIN_DOMAIN)
    if recomputed != obj.certificate_digest:
        errors.append(
            f"LongitudinalContinuityCertificate digest mismatch: claimed {obj.certificate_digest!r}, computed {recomputed!r}"
        )
    if obj.violations and obj.status == "VERIFIED":
        errors.append("LongitudinalContinuityCertificate status tamper: status='VERIFIED' with non-empty violations")
    if obj.double_counted_event_ids and obj.current_disposition in _SAR_DISPOSITIONS and obj.status == "VERIFIED":
        errors.append("LongitudinalContinuityCertificate tamper: VERIFIED despite double_counted_event_ids")

    if obj.signature is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed LongitudinalContinuityCertificate")
        else:
            ok_sig, err_sig = verify_any_signature_envelope(
                public_key_pem,
                LONGITUDINAL_CHAIN_SIG_DOMAIN,
                recomputed,
                obj.signature,
            )
            if not ok_sig or obj.signature.get("signed_digest") != recomputed:
                errors.append(
                    f"LongitudinalContinuityCertificate signature invalid: {err_sig or 'signed_digest mismatch'}"
                )
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied, but LongitudinalContinuityCertificate is unsigned")

    return len(errors) == 0, errors


# ── Statutory 31 CFR § 1010.311 & § 1010.313 DST-Aware CTR Cash Aggregation ──


@dataclass(frozen=True)
class CTRBusinessDaySummary:
    """Single institution-business-day Currency Transaction Report aggregation bucket (cash-in OR cash-out)."""

    business_date: str  # YYYY-MM-DD in institution timezone
    timezone: str
    direction: CTRDirection
    total_usd: str
    transaction_count: int
    distinct_accounts: tuple[str, ...]
    event_ids: tuple[str, ...]
    ctr_required: bool
    declared_filed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "business_date": self.business_date,
            "timezone": self.timezone,
            "direction": self.direction,
            "total_usd": self.total_usd,
            "transaction_count": self.transaction_count,
            "distinct_accounts": list(self.distinct_accounts),
            "event_ids": list(self.event_ids),
            "ctr_required": self.ctr_required,
            "declared_filed": self.declared_filed,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CTRBusinessDaySummary:
        dir_raw = str(data["direction"]).strip()
        if dir_raw not in ("CASH_IN", "CASH_OUT"):
            raise LongitudinalError(f"Invalid CTR direction: {dir_raw!r}")
        dir_lit: CTRDirection = "CASH_IN" if dir_raw == "CASH_IN" else "CASH_OUT"
        return cls(
            business_date=str(data["business_date"]),
            timezone=str(data["timezone"]),
            direction=dir_lit,
            total_usd=str(data["total_usd"]),
            transaction_count=int(data["transaction_count"]),
            distinct_accounts=tuple(str(x) for x in (data.get("distinct_accounts") or ())),
            event_ids=tuple(str(x) for x in (data.get("event_ids") or ())),
            ctr_required=bool(data["ctr_required"]),
            declared_filed=bool(data["declared_filed"]),
        )


@dataclass(frozen=True)
class CTRAggregationCertificate:
    """Signed proof of 31 CFR § 1010.311 / § 1010.313 same-business-day UBO cash-in & cash-out CTR obligations."""

    certificate_version: str
    certificate_id: str
    evaluated_at_utc: str
    subject_id: str
    ledger_digest: str
    business_day_tz: str
    ctr_threshold_usd: str
    required_ctr_days: tuple[str, ...]
    undeclared_ctr_days: tuple[str, ...]
    day_summaries: tuple[CTRBusinessDaySummary, ...]
    status: CTRStatus
    violations: tuple[LongitudinalViolation, ...]
    certificate_digest: str
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "certificate_version": self.certificate_version,
            "evaluated_at_utc": self.evaluated_at_utc,
            "subject_id": self.subject_id,
            "ledger_digest": self.ledger_digest,
            "business_day_tz": self.business_day_tz,
            "ctr_threshold_usd": self.ctr_threshold_usd,
            "required_ctr_days": list(self.required_ctr_days),
            "undeclared_ctr_days": list(self.undeclared_ctr_days),
            "day_summaries": [s.to_dict() for s in self.day_summaries],
            "status": self.status,
            "violations": [v.to_dict() for v in self.violations],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["certificate_id"] = self.certificate_id
        out["certificate_digest"] = self.certificate_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CTRAggregationCertificate:
        stat_raw = str(data["status"]).strip()
        if stat_raw not in ("VERIFIED", "CTR_REQUIRED_UNDECLARED"):
            raise LongitudinalError(f"Invalid CTRAggregationCertificate status: {stat_raw!r}")
        stat_lit: CTRStatus = "VERIFIED" if stat_raw == "VERIFIED" else "CTR_REQUIRED_UNDECLARED"
        raw_sig = data.get("signature")
        return cls(
            certificate_version=str(data["certificate_version"]),
            certificate_id=str(data["certificate_id"]),
            evaluated_at_utc=str(data["evaluated_at_utc"]),
            subject_id=str(data["subject_id"]),
            ledger_digest=str(data["ledger_digest"]),
            business_day_tz=str(data["business_day_tz"]),
            ctr_threshold_usd=str(data["ctr_threshold_usd"]),
            required_ctr_days=tuple(str(x) for x in (data.get("required_ctr_days") or ())),
            undeclared_ctr_days=tuple(str(x) for x in (data.get("undeclared_ctr_days") or ())),
            day_summaries=tuple(
                CTRBusinessDaySummary.from_dict(s) for s in (data.get("day_summaries") or ())
            ),
            status=stat_lit,
            violations=tuple(LongitudinalViolation.from_dict(v) for v in (data.get("violations") or ())),
            certificate_digest=str(data["certificate_digest"]),
            signature=dict(raw_sig) if isinstance(raw_sig, Mapping) else None,
        )


def audit_ctr_cash_aggregation(
    ledger: CanonicalLedger,
    subject_id: str,
    *,
    business_day_tz: str = "America/New_York",
    ctr_threshold_usd: Decimal | str = STATUTORY_CTR_THRESHOLD_USD,
    fx_rates_to_usd: Mapping[str, str] | None = None,
    declared_ctr_days: Sequence[str] = (),
    signer: AnySigner | None = None,
    evaluated_at_utc: str | None = None,
) -> CTRAggregationCertificate:
    """Audit statutory `31 CFR § 1010.311` / `§ 1010.313` same-business-day UBO cash aggregation (zero netting)."""
    clean_subj = subject_id.strip()
    if not clean_subj:
        raise LongitudinalError("audit_ctr_cash_aggregation requires non-empty subject_id")
    tz_name = business_day_tz.strip()
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise LongitudinalError(f"Invalid IANA business_day_tz {business_day_tz!r}: {exc}") from None

    threshold_dec = (
        ctr_threshold_usd if isinstance(ctr_threshold_usd, Decimal) else Decimal(str(ctr_threshold_usd).strip())
    )
    if not threshold_dec.is_finite() or threshold_dec <= 0:
        raise LongitudinalError(f"ctr_threshold_usd must be positive, got {ctr_threshold_usd!r}")

    ts = evaluated_at_utc or datetime.now(UTC).isoformat().replace("+00:00", "Z")
    parse_utc_timestamp(ts)
    rates = fx_rates_to_usd if fx_rates_to_usd is not None else DEFAULT_FX_RATES_TO_USD
    declared_set = {d.strip().upper() for d in declared_ctr_days if d.strip()}

    # Separate buckets for (local_business_date, CASH_IN) vs (local_business_date, CASH_OUT) — NEVER net cash-in against cash-out!
    buckets: dict[tuple[str, CTRDirection], list[tuple[str, str, Decimal]]] = {}
    violations: list[LongitudinalViolation] = []

    for tx_id in sorted(ledger.transactions):
        elig, _ = ledger.eligibility(tx_id)
        if not elig:
            continue
        tx = ledger.transactions[tx_id]
        if tx.event_type not in ("CASH_DEPOSIT", "CASH_WITHDRAWAL"):
            continue
        net_amt = ledger.net_amount(tx_id)
        if net_amt <= 0:
            continue
        ev_dt = parse_utc_timestamp(tx.event_at)
        direction: CTRDirection = "CASH_IN" if tx.event_type == "CASH_DEPOSIT" else "CASH_OUT"

        touched_acct: str | None = None
        if direction == "CASH_IN":
            if is_ubo_account_at(clean_subj, tx.target_account_id, ev_dt, ledger):
                touched_acct = tx.target_account_id
            elif is_ubo_account_at(clean_subj, tx.source_account_id, ev_dt, ledger):
                touched_acct = tx.source_account_id
        else:
            if is_ubo_account_at(clean_subj, tx.source_account_id, ev_dt, ledger):
                touched_acct = tx.source_account_id
            elif is_ubo_account_at(clean_subj, tx.target_account_id, ev_dt, ledger):
                touched_acct = tx.target_account_id

        if touched_acct is None:
            continue

        usd_eq = convert_amount_to_usd_exact(net_amt, tx.currency, rates)
        if usd_eq is None:
            violations.append(
                LongitudinalViolation(
                    code="CTR_UNMAPPED_CURRENCY",
                    field=f"transactions.{tx_id}.currency",
                    message=(
                        f"Cannot convert {direction} cash transaction '{tx_id}' in unmapped currency "
                        f"'{tx.currency}' to USD for 31 CFR 1010.311 CTR aggregation"
                    ),
                    expected="Mapped currency in fx_rates_to_usd",
                    observed=tx.currency,
                )
            )
            continue
        local_date_iso = ev_dt.astimezone(tz).date().isoformat()
        buckets.setdefault((local_date_iso, direction), []).append((tx_id, touched_acct, usd_eq))

    summaries: list[CTRBusinessDaySummary] = []
    required_keys: list[str] = []
    undeclared_keys: list[str] = []

    for (day_iso, direction), items in sorted(buckets.items()):
        day_total = exact_sum(amt for _, _, amt in items)
        # 31 CFR § 1010.311 mandates CTR strictly ABOVE $10,000.00 (never >=) and strictly separate cash-in vs cash-out (M257 target)
        ctr_req = day_total > threshold_dec
        day_key = f"{day_iso}:{direction}"
        is_declared = (day_iso.upper() in declared_set) or (day_key.upper() in declared_set)
        summaries.append(
            CTRBusinessDaySummary(
                business_date=day_iso,
                timezone=tz_name,
                direction=direction,
                total_usd=decimal_string(day_total),
                transaction_count=len(items),
                distinct_accounts=tuple(sorted({acct for _, acct, _ in items})),
                event_ids=tuple(sorted(tid for tid, _, _ in items)),
                ctr_required=ctr_req,
                declared_filed=is_declared,
            )
        )
        if ctr_req:
            required_keys.append(day_key)
            if not is_declared:
                undeclared_keys.append(day_key)
                violations.append(
                    LongitudinalViolation(
                        code="UNDECLARED_STATUTORY_CTR_OBLIGATION",
                        field=f"ctr.{day_key}",
                        message=(
                            f"31 CFR 1010.311/1010.313 statutory CTR required on {day_iso} ({tz_name}) "
                            f"for {direction}: USD {decimal_string(day_total)} > USD {decimal_string(threshold_dec)} "
                            f"across {len(items)} transaction(s)"
                        ),
                        expected=f"<= {decimal_string(threshold_dec)} or declared CTR filing",
                        observed=decimal_string(day_total),
                    )
                )

    status: CTRStatus = "VERIFIED" if not undeclared_keys else "CTR_REQUIRED_UNDECLARED"
    provisional = CTRAggregationCertificate(
        certificate_version=CTR_AGGREGATION_VERSION,
        certificate_id="",
        evaluated_at_utc=ts,
        subject_id=clean_subj,
        ledger_digest=ledger.ledger_digest(),
        business_day_tz=tz_name,
        ctr_threshold_usd=decimal_string(threshold_dec),
        required_ctr_days=tuple(required_keys),
        undeclared_ctr_days=tuple(undeclared_keys),
        day_summaries=tuple(summaries),
        status=status,
        violations=tuple(violations),
        certificate_digest="",
    )
    cert_digest = canonical_digest(provisional.body_dict(), domain=CTR_AGGREGATION_DOMAIN)
    cert_id = uuid7_from_digest(ts, cert_digest)
    sig_env: dict[str, str] | None = None
    if signer is not None:
        sig_env = serialize_signature_envelope(signer, CTR_AGGREGATION_SIG_DOMAIN, cert_digest)
    return CTRAggregationCertificate(
        certificate_version=provisional.certificate_version,
        certificate_id=cert_id,
        evaluated_at_utc=provisional.evaluated_at_utc,
        subject_id=provisional.subject_id,
        ledger_digest=provisional.ledger_digest,
        business_day_tz=provisional.business_day_tz,
        ctr_threshold_usd=provisional.ctr_threshold_usd,
        required_ctr_days=provisional.required_ctr_days,
        undeclared_ctr_days=provisional.undeclared_ctr_days,
        day_summaries=provisional.day_summaries,
        status=provisional.status,
        violations=provisional.violations,
        certificate_digest=cert_digest,
        signature=sig_env,
    )


def verify_ctr_aggregation_certificate(
    cert: CTRAggregationCertificate | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Verify RFC-8785 digest integrity, status consistency, and optional signature of a CTR certificate."""
    errors: list[str] = []
    try:
        obj = cert if isinstance(cert, CTRAggregationCertificate) else CTRAggregationCertificate.from_dict(cert)
    except Exception as exc:
        return False, [f"Malformed CTRAggregationCertificate: {exc}"]

    if obj.certificate_version != CTR_AGGREGATION_VERSION:
        errors.append(
            f"Unsupported certificate_version {obj.certificate_version!r} (expected {CTR_AGGREGATION_VERSION!r})"
        )
    recomputed = canonical_digest(obj.body_dict(), domain=CTR_AGGREGATION_DOMAIN)
    if recomputed != obj.certificate_digest:
        errors.append(
            f"CTRAggregationCertificate digest mismatch: claimed {obj.certificate_digest!r}, computed {recomputed!r}"
        )
    if obj.undeclared_ctr_days and obj.status == "VERIFIED":
        errors.append("CTRAggregationCertificate status tamper: status='VERIFIED' with undeclared_ctr_days")

    if obj.signature is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed CTRAggregationCertificate")
        else:
            ok_sig, err_sig = verify_any_signature_envelope(
                public_key_pem,
                CTR_AGGREGATION_SIG_DOMAIN,
                recomputed,
                obj.signature,
            )
            if not ok_sig or obj.signature.get("signed_digest") != recomputed:
                errors.append(
                    f"CTRAggregationCertificate signature invalid: {err_sig or 'signed_digest mismatch'}"
                )
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied, but CTRAggregationCertificate is unsigned")

    return len(errors) == 0, errors
