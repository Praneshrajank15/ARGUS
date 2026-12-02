"""<2-Hour Read-Only Historical Cohort Shadow Auditor & MLRO Override Regression Exporter (SH16).

Diffs legacy bank CSV/JSON SAR disposition cohorts (`FILE_SAR` / `NO_SAR` / `ESCALATE`)
against deterministic `argus-verify` verification (`CanonicalLedger`, optional `BankPolicyPack`
Z3 SMT, and optional `SQLCompletenessCertificate`) without mutating upstream systems or calling
LLMs, categorizing every case into five MECE audit buckets and converting human MLRO overrides
into permanent, Ed25519-signable JSON regression fixtures.
"""
from __future__ import annotations

import csv
import io
import json
import sys
import time
import types
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from .canary import Z_95, wilson_score_interval
from .canonical import (
    canonical_digest,
    decimal_string,
    parse_utc_timestamp,
    uuid7_from_digest,
)
from .claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from .completeness import resolve_subject_accounts
from .crypto import Signer, verify_ed25519_signature
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
from .proposer import NarrativeSections, ProposedInvestigation
from .smt_policy import SMTConfig
from .sql_proof import SQLCompletenessCertificate, verify_sql_certificate_signature
from .verifier import VerificationPolicy, VerificationResult, verify_investigation

REPLAY_REPORT_VERSION = "argus-replay-cohort-v1"
REPLAY_REPORT_DIGEST_DOMAIN = b"argus.replay.report.v1"
OVERRIDE_FIXTURE_VERSION = "argus-mlro-override-fixture-v1"
OVERRIDE_FIXTURE_DIGEST_DOMAIN = b"argus.replay.override.v1"
OVERRIDE_FIXTURE_SIG_DOMAIN = b"argus.replay.override.sig.v1"

ReplayCategory = Literal[
    "CONFIRMED_MATCH",
    "FALSE_DISMISSAL_CAUGHT",
    "DEFENSIVE_SAR_CAUGHT",
    "GROUNDING_DEFECT_CAUGHT",
    "MLRO_TYPED_HOLE_REQUIRED",
]
LegacyDisposition = Literal["FILE_SAR", "NO_SAR", "ESCALATE"]

ALL_REPLAY_CATEGORIES: tuple[ReplayCategory, ...] = (
    "CONFIRMED_MATCH",
    "FALSE_DISMISSAL_CAUGHT",
    "DEFENSIVE_SAR_CAUGHT",
    "GROUNDING_DEFECT_CAUGHT",
    "MLRO_TYPED_HOLE_REQUIRED",
)

_DISPOSITION_ALIASES: dict[str, LegacyDisposition] = {
    "FILE_SAR": "FILE_SAR",
    "SAR": "FILE_SAR",
    "SAR_ESCALATION_DRAFT": "FILE_SAR",
    "ESCALATED_SAR": "FILE_SAR",
    "FILED": "FILE_SAR",
    "NO_SAR": "NO_SAR",
    "DISMISS": "NO_SAR",
    "FALSE_POSITIVE": "NO_SAR",
    "AUTO_DISPOSITION_NO_SAR": "NO_SAR",
    "CLOSED_NO_SAR": "NO_SAR",
    "ESCALATE": "ESCALATE",
    "ESCALATE_HUMAN_REVIEW": "ESCALATE",
    "REVIEW": "ESCALATE",
    "PENDING_MLRO": "ESCALATE",
}

_TO_PROPOSAL_DISPOSITION: dict[
    LegacyDisposition,
    Literal["SAR_ESCALATION_DRAFT", "AUTO_DISPOSITION_NO_SAR", "ESCALATE_HUMAN_REVIEW"],
] = {
    "FILE_SAR": "SAR_ESCALATION_DRAFT",
    "NO_SAR": "AUTO_DISPOSITION_NO_SAR",
    "ESCALATE": "ESCALATE_HUMAN_REVIEW",
}

_FALSE_DISMISSAL_CODES: frozenset[str] = frozenset({
    "SMT_POLICY_VIOLATION",
    "COUNTERFACTUAL_FALSE_DISMISSAL",
    "COUNTERFACTUAL_VOLUME_CAP_BREACH",
    "COUNTERFACTUAL_UNREVERSED_ACTIVITY",
    "THRESHOLD_BREACH_REFUTED",
    "REVERSAL_CLEARANCE_INVALID",
})
_MLRO_HOLE_CODES: frozenset[str] = frozenset({
    "UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL",
    "SMT_SOLVER_UNKNOWN_ESCALATE",
    "COUNTERFACTUAL_SEARCH_BUDGET_EXCEEDED",
})


class ReplayError(ValueError):
    """Raised on malformed historical cohort records or override fixtures."""


def _parse_replay_category(raw: str) -> ReplayCategory:
    if raw == "CONFIRMED_MATCH":
        return "CONFIRMED_MATCH"
    if raw == "FALSE_DISMISSAL_CAUGHT":
        return "FALSE_DISMISSAL_CAUGHT"
    if raw == "DEFENSIVE_SAR_CAUGHT":
        return "DEFENSIVE_SAR_CAUGHT"
    if raw == "GROUNDING_DEFECT_CAUGHT":
        return "GROUNDING_DEFECT_CAUGHT"
    if raw == "MLRO_TYPED_HOLE_REQUIRED":
        return "MLRO_TYPED_HOLE_REQUIRED"
    raise ReplayError(f"Unknown replay_category in fixture: {raw!r}")


def normalize_legacy_disposition(raw: str) -> LegacyDisposition:
    """Normalize legacy TMS disposition labels to FILE_SAR, NO_SAR, or ESCALATE."""
    key = raw.strip().upper().replace("-", "_").replace(" ", "_")
    if key not in _DISPOSITION_ALIASES:
        raise ReplayError(f"Unsupported legacy disposition '{raw}' (expected FILE_SAR, NO_SAR, or ESCALATE)")
    return _DISPOSITION_ALIASES[key]


@dataclass(frozen=True)
class HistoricalCohortCase:
    """One historical bank disposition record to shadow-audit against argus-verify."""

    case_id: str
    subject_id: str
    legacy_disposition: LegacyDisposition
    ledger: CanonicalLedger | Mapping[str, Any] | None = None
    proposal: ProposedInvestigation | Mapping[str, Any] | None = None
    sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None
    window_start_utc: str | None = None
    window_end_utc: str | None = None
    cited_event_ids: tuple[str, ...] = ()
    typed_holes: tuple[TypedHole, ...] = ()
    legacy_analyst_id: str | None = None
    legacy_notes: str = ""


@dataclass(frozen=True)
class CaseReplayOutcome:
    """Deterministic per-case shadow-audit diff between legacy disposition and argus-verify."""

    case_id: str
    subject_id: str
    legacy_disposition: LegacyDisposition
    argus_passed: bool
    category: ReplayCategory
    violation_codes: tuple[str, ...]
    smt_triggered_rule_ids: tuple[str, ...]
    smt_unsat_core: tuple[str, ...]
    smt_witness_event_ids: tuple[str, ...]
    sql_proof_status: str | None
    ledger_digest: str
    proposal_dict: dict[str, Any]
    legacy_analyst_id: str | None = None
    unresolved_typed_hole_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "legacy_disposition": self.legacy_disposition,
            "argus_passed": self.argus_passed,
            "category": self.category,
            "violation_codes": list(self.violation_codes),
            "smt_triggered_rule_ids": list(self.smt_triggered_rule_ids),
            "smt_unsat_core": list(self.smt_unsat_core),
            "smt_witness_event_ids": list(self.smt_witness_event_ids),
            "sql_proof_status": self.sql_proof_status,
            "ledger_digest": self.ledger_digest,
            "legacy_analyst_id": self.legacy_analyst_id,
            "unresolved_typed_hole_ids": list(self.unresolved_typed_hole_ids),
        }


@dataclass(frozen=True)
class CohortReplayReport:
    """Aggregate read-only historical shadow-audit report sealed with RFC-8785 digest."""

    report_version: str
    cohort_id: str
    replayed_at_utc: str
    total_cases: int
    confirmed_match_count: int
    divergence_count: int
    counts_by_category: dict[ReplayCategory, int]
    false_dismissal_rate: str
    defensive_sar_rate: str
    policy_digest: str | None
    case_outcomes: list[CaseReplayOutcome]
    report_digest: str
    elapsed_ms: float = 0.0
    grounding_defect_rate: str = "0"
    false_dismissal_wilson_95: tuple[str, str] = ("0.0000", "0.0000")
    defensive_sar_wilson_95: tuple[str, str] = ("0.0000", "0.0000")
    grounding_defect_wilson_95: tuple[str, str] = ("0.0000", "0.0000")
    ingestion_contract_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_version": self.report_version,
            "cohort_id": self.cohort_id,
            "replayed_at_utc": self.replayed_at_utc,
            "total_cases": self.total_cases,
            "confirmed_match_count": self.confirmed_match_count,
            "divergence_count": self.divergence_count,
            "counts_by_category": dict(self.counts_by_category),
            "false_dismissal_rate": self.false_dismissal_rate,
            "defensive_sar_rate": self.defensive_sar_rate,
            "grounding_defect_rate": self.grounding_defect_rate,
            "false_dismissal_wilson_95": list(self.false_dismissal_wilson_95),
            "defensive_sar_wilson_95": list(self.defensive_sar_wilson_95),
            "grounding_defect_wilson_95": list(self.grounding_defect_wilson_95),
            "ingestion_contract_counts": dict(self.ingestion_contract_counts),
            "policy_digest": self.policy_digest,
            "report_digest": self.report_digest,
            "case_outcomes": [o.to_dict() for o in self.case_outcomes],
        }


@dataclass(frozen=True)
class MLROOverrideFixture:
    """Self-contained deterministic JSON regression fixture derived from a human MLRO override."""

    fixture_version: str
    fixture_id: str
    created_at_utc: str
    case_id: str
    subject_id: str
    mlro_id: str
    legacy_disposition: LegacyDisposition
    replay_category: ReplayCategory
    override_disposition: LegacyDisposition
    rationale: str
    statutory_basis: str
    argus_violation_codes: list[str]
    smt_triggered_rule_ids: list[str]
    smt_unsat_core: list[str]
    ledger_digest: str
    policy_digest: str | None
    ledger: dict[str, Any]
    proposal: dict[str, Any]
    fixture_digest: str
    mlro_signature: dict[str, str] | None = None
    tags: list[str] = field(default_factory=list)

    def body_dict(self) -> dict[str, Any]:
        return {
            "fixture_version": self.fixture_version,
            "fixture_id": self.fixture_id,
            "created_at_utc": self.created_at_utc,
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "mlro_id": self.mlro_id,
            "legacy_disposition": self.legacy_disposition,
            "replay_category": self.replay_category,
            "override_disposition": self.override_disposition,
            "rationale": self.rationale,
            "statutory_basis": self.statutory_basis,
            "argus_violation_codes": list(self.argus_violation_codes),
            "smt_triggered_rule_ids": list(self.smt_triggered_rule_ids),
            "smt_unsat_core": list(self.smt_unsat_core),
            "ledger_digest": self.ledger_digest,
            "policy_digest": self.policy_digest,
            "ledger": self.ledger,
            "proposal": self.proposal,
            "tags": list(self.tags),
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["fixture_digest"] = self.fixture_digest
        if self.mlro_signature is not None:
            out["mlro_signature"] = dict(self.mlro_signature)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MLROOverrideFixture:
        cat = _parse_replay_category(str(data["replay_category"]))
        return cls(
            fixture_version=str(data["fixture_version"]),
            fixture_id=str(data["fixture_id"]),
            created_at_utc=str(data["created_at_utc"]),
            case_id=str(data["case_id"]),
            subject_id=str(data["subject_id"]),
            mlro_id=str(data["mlro_id"]),
            legacy_disposition=normalize_legacy_disposition(str(data["legacy_disposition"])),
            replay_category=cat,
            override_disposition=normalize_legacy_disposition(str(data["override_disposition"])),
            rationale=str(data["rationale"]),
            statutory_basis=str(data["statutory_basis"]),
            argus_violation_codes=[str(x) for x in data.get("argus_violation_codes") or []],
            smt_triggered_rule_ids=[str(x) for x in data.get("smt_triggered_rule_ids") or []],
            smt_unsat_core=[str(x) for x in data.get("smt_unsat_core") or []],
            ledger_digest=str(data["ledger_digest"]),
            policy_digest=str(data["policy_digest"]) if data.get("policy_digest") else None,
            ledger=dict(data["ledger"]),
            proposal=dict(data["proposal"]),
            fixture_digest=str(data["fixture_digest"]),
            mlro_signature=dict(data["mlro_signature"]) if isinstance(data.get("mlro_signature"), Mapping) else None,
            tags=[str(t) for t in data.get("tags") or []],
        )


def _format_rate(numerator: int, denominator: int) -> str:
    if denominator <= 0:
        return "0"
    ratio = (Decimal(numerator) / Decimal(denominator)).quantize(Decimal("0.0001"))
    return decimal_string(ratio)


def load_historical_cohort_csv(csv_source: Path | bytes | str) -> list[HistoricalCohortCase]:
    """Load read-only historical bank disposition records from a CSV path, bytes, or text."""
    raw_text = (
        csv_source.read_text(encoding="utf-8-sig")
        if isinstance(csv_source, Path)
        else (csv_source.decode("utf-8-sig") if isinstance(csv_source, bytes) else csv_source)
    )
    reader = csv.DictReader(io.StringIO(raw_text, newline=""))
    headers = set(reader.fieldnames or [])
    required = {"case_id", "subject_id", "legacy_disposition"}
    if not required.issubset(headers):
        missing = sorted(required - headers)
        raise ReplayError(f"Historical cohort CSV missing required column(s): {missing}")

    cases: list[HistoricalCohortCase] = []
    for row in reader:
        cid = (row.get("case_id") or "").strip()
        sid = (row.get("subject_id") or "").strip()
        disp_raw = (row.get("legacy_disposition") or "").strip()
        if not cid or not sid or not disp_raw:
            raise ReplayError("Historical cohort CSV row missing case_id, subject_id, or legacy_disposition")
        cited_raw = (row.get("cited_event_ids") or "").strip()
        cited = tuple(x.strip() for x in cited_raw.split(";") if x.strip()) if cited_raw else ()
        cases.append(
            HistoricalCohortCase(
                case_id=cid,
                subject_id=sid,
                legacy_disposition=normalize_legacy_disposition(disp_raw),
                window_start_utc=(row.get("window_start_utc") or "").strip() or None,
                window_end_utc=(row.get("window_end_utc") or "").strip() or None,
                cited_event_ids=cited,
                legacy_analyst_id=(row.get("legacy_analyst_id") or "").strip() or None,
                legacy_notes=(row.get("legacy_notes") or "").strip(),
            )
        )
    return cases


def _synthesize_proposal_from_ledger(
    case: HistoricalCohortCase,
    case_ledger: CanonicalLedger,
) -> ProposedInvestigation:
    """Synthesize a deterministic ledger-grounded ProposedInvestigation for raw CSV disposition replay."""
    subj_accts = set(
        resolve_subject_accounts(
            case.subject_id,
            case_ledger,
            window_start=case.window_start_utc,
            window_end=case.window_end_utc,
        )
    )
    if not subj_accts and case.subject_id in case_ledger.accounts:
        subj_accts = {case.subject_id}

    w_start = parse_utc_timestamp(case.window_start_utc) if case.window_start_utc else None
    w_end = parse_utc_timestamp(case.window_end_utc) if case.window_end_utc else None

    invalid_or_ineligible_cited: list[str] = []
    if case.cited_event_ids:
        raw_cited = list(dict.fromkeys(case.cited_event_ids))
        selected_ids = [
            eid for eid in raw_cited
            if eid in case_ledger.transactions and case_ledger.eligibility(eid)[0]
        ]
        invalid_or_ineligible_cited = [eid for eid in raw_cited if eid not in selected_ids]
    else:
        selected_ids = []
        for eid, tx in sorted(case_ledger.transactions.items()):
            if not case_ledger.eligibility(eid)[0]:
                continue
            if tx.source_account_id not in subj_accts and tx.target_account_id not in subj_accts:
                continue
            ev_dt = parse_utc_timestamp(tx.event_at)
            if w_start is not None and ev_dt < w_start:
                continue
            if w_end is not None and ev_dt > w_end:
                continue
            selected_ids.append(eid)

    prop_disp = _TO_PROPOSAL_DISPOSITION[case.legacy_disposition]
    classification: Literal["PRE_SAR_INVESTIGATION", "BSA_PRIVILEGED_SAR_DRAFT"] = (
        "BSA_PRIVILEGED_SAR_DRAFT" if case.legacy_disposition == "FILE_SAR" else "PRE_SAR_INVESTIGATION"
    )
    contributors = [case.legacy_analyst_id] if case.legacy_analyst_id else ["legacy-cohort-replay"]

    if not selected_ids:
        return ProposedInvestigation(
            case_id=case.case_id,
            subject_id=case.subject_id,
            disposition=prop_disp,
            classification=classification,
            typologies=["HISTORICAL_REPLAY"],
            proposer_model="argus-historical-replay-v1",
            declared_window_start_utc=case.window_start_utc,
            declared_window_end_utc=case.window_end_utc,
            cited_event_ids=list(invalid_or_ineligible_cited),
            cited_entity_ids=[case.subject_id] if case.subject_id in case_ledger.entities else [],
            cited_account_ids=sorted(subj_accts),
            typed_holes=list(case.typed_holes),
            factual_claims=[],
            sections=NarrativeSections(
                who=f"Historical subject {case.subject_id} reviewed under read-only cohort replay.",
                what="No eligible ledger transactions observed in declared replay window.",
                where="Not provided in source records.",
                when=f"{case.window_start_utc or 'Unspecified'} to {case.window_end_utc or 'Unspecified'}.",
                why=f"Replaying legacy disposition {case.legacy_disposition} deterministically.",
                how="Read-only historical cohort shadow replay over canonical ledger snapshot.",
            ),
            contributors=contributors,
        )

    by_cur: dict[str, list[str]] = {}
    leg_bindings: list[EventLegBinding] = []
    for idx, eid in enumerate(selected_ids, 1):
        tx = case_ledger.transactions[eid]
        by_cur.setdefault(tx.currency, []).append(eid)
        leg_bindings.append(EventLegBinding(binding_id=f"LEG-{idx:03d}", event_id=eid, section="WHAT"))

    agg_bindings: list[AggregateMetricBinding] = []
    for idx, (cur, eids) in enumerate(sorted(by_cur.items()), 1):
        agg_bindings.append(
            AggregateMetricBinding(
                binding_id=f"AGG-{idx:02d}",
                metric="SUM_BY_CURRENCY",
                section="WHAT",
                currency=cur,
                event_ids=tuple(eids),
            )
        )

    own_bindings: list[TemporalOwnershipBinding] = []
    first_tx = case_ledger.transactions[selected_ids[0]]
    first_dt = parse_utc_timestamp(first_tx.event_at)
    for aid in sorted(subj_accts):
        if case.subject_id in case_ledger.owners_at(aid, first_dt):
            own_bindings.append(
                TemporalOwnershipBinding(
                    binding_id=f"OWN-{aid}",
                    account_id=aid,
                    entity_id=case.subject_id,
                    event_id=selected_ids[0],
                    section="WHO",
                )
            )

    ir = ClaimIR(
        case_id=case.case_id,
        subject_id=case.subject_id,
        event_legs=tuple(leg_bindings),
        aggregates=tuple(agg_bindings),
        ownerships=tuple(own_bindings),
        typed_holes=tuple(case.typed_holes),
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        case_ledger,
        disposition=prop_disp,
        classification=classification,
        typologies=["STRUCTURING"] if case.legacy_disposition == "FILE_SAR" else ["HISTORICAL_REPLAY"],
        proposer_model="argus-historical-replay-v1",
        contributors=contributors,
        declared_window_start_utc=case.window_start_utc,
        declared_window_end_utc=case.window_end_utc,
    )
    if invalid_or_ineligible_cited:
        prop = prop.model_copy(
            update={
                "cited_event_ids": [*prop.cited_event_ids, *invalid_or_ineligible_cited],
                "claim_ir": None,
                "claim_ir_proof": None,
                "span_proofs": [],
            }
        )
    return prop


def _classify_replay_outcome(
    legacy_disposition: LegacyDisposition,
    proposal: ProposedInvestigation,
    ver: VerificationResult,
    sql_proof_status: str | None,
) -> ReplayCategory:
    codes = {v.code for v in ver.violations}
    unresolved_holes = [h for h in proposal.typed_holes if not h.is_resolved]
    if unresolved_holes or bool(codes & _MLRO_HOLE_CODES):
        return "MLRO_TYPED_HOLE_REQUIRED"
    sql_failed = sql_proof_status is not None and sql_proof_status != "VERIFIED"
    if legacy_disposition == "NO_SAR" and (bool(codes & _FALSE_DISMISSAL_CODES) or sql_failed):
        return "FALSE_DISMISSAL_CAUGHT"
    if legacy_disposition == "FILE_SAR" and "UNGROUNDED_DEFENSIVE_SAR" in codes:
        return "DEFENSIVE_SAR_CAUGHT"
    if not ver.passed or sql_failed:
        return "GROUNDING_DEFECT_CAUGHT"
    return "CONFIRMED_MATCH"


def replay_historical_cohort(
    cases: Sequence[HistoricalCohortCase],
    *,
    default_ledger: CanonicalLedger | None = None,
    policy_pack: BankPolicyPack | None = None,
    smt_config: SMTConfig | None = None,
    sql_public_key_pem: bytes | None = None,
    replayed_at_utc: str | None = None,
) -> CohortReplayReport:
    """Shadow-audit a historical disposition cohort in strictly read-only mode ($0 LLM tokens)."""
    t0 = time.perf_counter()
    ts = replayed_at_utc or datetime.now(UTC).isoformat()
    ver_policy = (
        VerificationPolicy(bank_policy_pack=policy_pack, smt_config=smt_config)
        if policy_pack is not None
        else VerificationPolicy()
    )

    counts: dict[ReplayCategory, int] = {cat: 0 for cat in ALL_REPLAY_CATEGORIES}
    outcomes: list[CaseReplayOutcome] = []
    legacy_no_sar_total = 0
    legacy_file_sar_total = 0
    contract_counts: dict[str, int] = {
        "STRUCTURAL_CLAIM_IR_V1": 0,
        "LEGACY_UNTRUSTED_PROSE_V1": 0,
    }

    for item in cases:
        if item.ledger is not None:
            case_ledger = (
                item.ledger
                if isinstance(item.ledger, CanonicalLedger)
                else CanonicalLedger.from_dict(dict(item.ledger))
            )
        elif default_ledger is not None:
            case_ledger = default_ledger
        else:
            raise ReplayError(f"Case '{item.case_id}' has no ledger and no default_ledger was provided")

        if item.proposal is not None:
            proposal = (
                item.proposal
                if isinstance(item.proposal, ProposedInvestigation)
                else ProposedInvestigation.model_validate(dict(item.proposal))
            )
        else:
            proposal = _synthesize_proposal_from_ledger(item, case_ledger)

        sql_status: str | None = None
        if item.sql_certificate is not None:
            cert_obj = (
                item.sql_certificate
                if isinstance(item.sql_certificate, SQLCompletenessCertificate)
                else SQLCompletenessCertificate.from_dict(item.sql_certificate)
            )
            ok_cert, _ = verify_sql_certificate_signature(cert_obj, public_key_pem=sql_public_key_pem)
            sql_status = cert_obj.status if ok_cert else "INVALID_SIGNATURE"
        elif isinstance(case_ledger.reconciliation.get("sql_proof"), Mapping):
            raw_sp = case_ledger.reconciliation["sql_proof"]
            if raw_sp.get("status"):
                sql_status = str(raw_sp["status"])

        ver = verify_investigation(proposal, case_ledger, policy=ver_policy)
        contract_counts[ver.ingestion_contract] = contract_counts.get(ver.ingestion_contract, 0) + 1
        cat = _classify_replay_outcome(item.legacy_disposition, proposal, ver, sql_status)
        counts[cat] += 1
        if item.legacy_disposition == "NO_SAR":
            legacy_no_sar_total += 1
        elif item.legacy_disposition == "FILE_SAR":
            legacy_file_sar_total += 1

        unresolved_ids = tuple(h.hole_id for h in proposal.typed_holes if not h.is_resolved)
        outcomes.append(
            CaseReplayOutcome(
                case_id=item.case_id,
                subject_id=item.subject_id,
                legacy_disposition=item.legacy_disposition,
                argus_passed=ver.passed,
                category=cat,
                violation_codes=tuple(sorted({v.code for v in ver.violations})),
                smt_triggered_rule_ids=tuple(ver.smt_triggered_rule_ids),
                smt_unsat_core=tuple(ver.smt_unsat_core),
                smt_witness_event_ids=tuple(ver.smt_witness_event_ids),
                sql_proof_status=sql_status,
                ledger_digest=case_ledger.ledger_digest(),
                proposal_dict=proposal.model_dump(mode="json"),
                legacy_analyst_id=item.legacy_analyst_id,
                unresolved_typed_hole_ids=unresolved_ids,
            )
        )

    total = len(outcomes)
    confirmed = counts["CONFIRMED_MATCH"]
    divergences = total - confirmed
    fd_rate = _format_rate(counts["FALSE_DISMISSAL_CAUGHT"], legacy_no_sar_total)
    ds_rate = _format_rate(counts["DEFENSIVE_SAR_CAUGHT"], legacy_file_sar_total)
    gd_rate = _format_rate(counts["GROUNDING_DEFECT_CAUGHT"], total)
    fd_w95 = wilson_score_interval(counts["FALSE_DISMISSAL_CAUGHT"], legacy_no_sar_total, z=Z_95) if legacy_no_sar_total > 0 else ("0.0000", "0.0000")
    ds_w95 = wilson_score_interval(counts["DEFENSIVE_SAR_CAUGHT"], legacy_file_sar_total, z=Z_95) if legacy_file_sar_total > 0 else ("0.0000", "0.0000")
    gd_w95 = wilson_score_interval(counts["GROUNDING_DEFECT_CAUGHT"], total, z=Z_95) if total > 0 else ("0.0000", "0.0000")
    policy_digest = policy_pack.policy_digest() if policy_pack is not None else None

    canonical_body = {
        "report_version": REPLAY_REPORT_VERSION,
        "replayed_at_utc": ts,
        "total_cases": total,
        "confirmed_match_count": confirmed,
        "divergence_count": divergences,
        "counts_by_category": dict(counts),
        "false_dismissal_rate": fd_rate,
        "defensive_sar_rate": ds_rate,
        "grounding_defect_rate": gd_rate,
        "false_dismissal_wilson_95": list(fd_w95),
        "defensive_sar_wilson_95": list(ds_w95),
        "grounding_defect_wilson_95": list(gd_w95),
        "ingestion_contract_counts": dict(contract_counts),
        "policy_digest": policy_digest,
        "case_outcomes": [o.to_dict() for o in outcomes],
    }
    report_digest = canonical_digest(canonical_body, domain=REPLAY_REPORT_DIGEST_DOMAIN)
    cohort_id = uuid7_from_digest(ts, report_digest)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return CohortReplayReport(
        report_version=REPLAY_REPORT_VERSION,
        cohort_id=cohort_id,
        replayed_at_utc=ts,
        total_cases=total,
        confirmed_match_count=confirmed,
        divergence_count=divergences,
        counts_by_category=counts,
        false_dismissal_rate=fd_rate,
        defensive_sar_rate=ds_rate,
        policy_digest=policy_digest,
        case_outcomes=outcomes,
        report_digest=report_digest,
        elapsed_ms=elapsed_ms,
        grounding_defect_rate=gd_rate,
        false_dismissal_wilson_95=fd_w95,
        defensive_sar_wilson_95=ds_w95,
        grounding_defect_wilson_95=gd_w95,
        ingestion_contract_counts=contract_counts,
    )


def export_mlro_override_fixture(
    outcome: CaseReplayOutcome,
    ledger: CanonicalLedger,
    *,
    mlro_id: str,
    override_disposition: LegacyDisposition,
    rationale: str,
    statutory_basis: str = "31 CFR 1020.320(a)(2)",
    policy_pack: BankPolicyPack | None = None,
    mlro_signer: Signer | None = None,
    created_at_utc: str | None = None,
    tags: Sequence[str] = (),
    output_path: Path | None = None,
) -> MLROOverrideFixture:
    """Convert any human MLRO override or cohort divergence into a permanent JSON regression fixture."""
    if not mlro_id.strip():
        raise ReplayError("mlro_id is required to export an MLRO override fixture")
    if len(rationale.strip()) < 16:
        raise ReplayError("MLRO override rationale must be at least 16 characters")
    if outcome.legacy_analyst_id and mlro_id.strip() == outcome.legacy_analyst_id.strip():
        raise ReplayError("Independent MLRO override denied: mlro_id cannot equal legacy_analyst_id")
    if ledger.ledger_digest() != outcome.ledger_digest:
        raise ReplayError("Supplied ledger does not match CaseReplayOutcome.ledger_digest")

    ts = created_at_utc or datetime.now(UTC).isoformat()
    norm_override = normalize_legacy_disposition(override_disposition)
    pol_digest = policy_pack.policy_digest() if policy_pack is not None else None
    norm_tags = sorted({t.strip() for t in tags if t.strip()})
    base_seed = canonical_digest(
        {
            "case_id": outcome.case_id,
            "ledger_digest": outcome.ledger_digest,
            "mlro_id": mlro_id.strip(),
            "override_disposition": norm_override,
            "created_at_utc": ts,
        },
        domain=OVERRIDE_FIXTURE_DIGEST_DOMAIN,
    )
    fixture_id = uuid7_from_digest(ts, base_seed)
    provisional = MLROOverrideFixture(
        fixture_version=OVERRIDE_FIXTURE_VERSION,
        fixture_id=fixture_id,
        created_at_utc=ts,
        case_id=outcome.case_id,
        subject_id=outcome.subject_id,
        mlro_id=mlro_id.strip(),
        legacy_disposition=outcome.legacy_disposition,
        replay_category=outcome.category,
        override_disposition=norm_override,
        rationale=rationale.strip(),
        statutory_basis=statutory_basis.strip(),
        argus_violation_codes=list(outcome.violation_codes),
        smt_triggered_rule_ids=list(outcome.smt_triggered_rule_ids),
        smt_unsat_core=list(outcome.smt_unsat_core),
        ledger_digest=outcome.ledger_digest,
        policy_digest=pol_digest,
        ledger=ledger.to_dict(),
        proposal=dict(outcome.proposal_dict),
        fixture_digest="",
        tags=norm_tags,
    )
    fixture_digest = canonical_digest(provisional.body_dict(), domain=OVERRIDE_FIXTURE_DIGEST_DOMAIN)
    sig_meta: dict[str, str] | None = None
    if mlro_signer is not None:
        sig_meta = {
            "algorithm": mlro_signer.algorithm,
            "key_id": mlro_signer.key_id,
            "domain": OVERRIDE_FIXTURE_SIG_DOMAIN.decode("ascii"),
            "signed_digest": fixture_digest,
            "signature_b64": mlro_signer.sign_digest(OVERRIDE_FIXTURE_SIG_DOMAIN, fixture_digest),
        }

    fixture = MLROOverrideFixture(
        fixture_version=provisional.fixture_version,
        fixture_id=provisional.fixture_id,
        created_at_utc=provisional.created_at_utc,
        case_id=provisional.case_id,
        subject_id=provisional.subject_id,
        mlro_id=provisional.mlro_id,
        legacy_disposition=provisional.legacy_disposition,
        replay_category=provisional.replay_category,
        override_disposition=provisional.override_disposition,
        rationale=provisional.rationale,
        statutory_basis=provisional.statutory_basis,
        argus_violation_codes=provisional.argus_violation_codes,
        smt_triggered_rule_ids=provisional.smt_triggered_rule_ids,
        smt_unsat_core=provisional.smt_unsat_core,
        ledger_digest=provisional.ledger_digest,
        policy_digest=provisional.policy_digest,
        ledger=provisional.ledger,
        proposal=provisional.proposal,
        fixture_digest=fixture_digest,
        mlro_signature=sig_meta,
        tags=provisional.tags,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload_text = json.dumps(fixture.to_dict(), indent=2, sort_keys=True) + "\n"
        output_path.write_bytes(payload_text.encode("utf-8"))
    return fixture


def verify_mlro_override_fixture(
    fixture: MLROOverrideFixture | Mapping[str, Any],
    *,
    mlro_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Verify integrity, ledger binding, and optional Ed25519 signature of a saved MLROOverrideFixture."""
    errors: list[str] = []
    try:
        fx = fixture if isinstance(fixture, MLROOverrideFixture) else MLROOverrideFixture.from_dict(fixture)
    except Exception as exc:
        return False, [f"Malformed MLROOverrideFixture: {exc}"]

    recomputed = canonical_digest(fx.body_dict(), domain=OVERRIDE_FIXTURE_DIGEST_DOMAIN)
    if recomputed != fx.fixture_digest:
        errors.append("MLROOverrideFixture fixture_digest does not match canonical fixture body")

    try:
        rebuilt_ledger = CanonicalLedger.from_dict(fx.ledger)
        if rebuilt_ledger.ledger_digest() != fx.ledger_digest:
            errors.append("MLROOverrideFixture embedded ledger digest does not match pinned ledger_digest")
    except Exception as exc:
        errors.append(f"MLROOverrideFixture embedded ledger invalid: {exc}")

    try:
        prop = ProposedInvestigation.model_validate(fx.proposal)
        if fx.mlro_id in set(prop.contributors):
            errors.append("MLROOverrideFixture reviewer independence violated: mlro_id is in proposal contributors")
    except Exception as exc:
        errors.append(f"MLROOverrideFixture embedded proposal invalid: {exc}")

    if fx.mlro_signature is not None:
        if mlro_public_key_pem is None:
            errors.append("mlro_public_key_pem required to verify signed MLROOverrideFixture")
        else:
            ok_sig, err_sig = verify_ed25519_signature(
                mlro_public_key_pem,
                OVERRIDE_FIXTURE_SIG_DOMAIN,
                recomputed,
                str(fx.mlro_signature.get("signature_b64", "")),
                expected_key_id=fx.mlro_signature.get("key_id"),
            )
            if not ok_sig or fx.mlro_signature.get("signed_digest") != recomputed:
                errors.append(f"MLROOverrideFixture Ed25519 signature invalid: {err_sig or 'signed_digest mismatch'}")
    elif mlro_public_key_pem is not None:
        errors.append("mlro_public_key_pem supplied, but MLROOverrideFixture is unsigned")

    return len(errors) == 0, errors


@dataclass(frozen=True)
class OverrideRegressionItem:
    """Result of re-executing one saved MLROOverrideFixture against the live verification kernel."""

    fixture_id: str
    case_id: str
    passed: bool
    expected_category: ReplayCategory
    observed_category: ReplayCategory | None
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fixture_id": self.fixture_id,
            "case_id": self.case_id,
            "passed": self.passed,
            "expected_category": self.expected_category,
            "observed_category": self.observed_category,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class OverrideRegressionReport:
    """Aggregate CI regression report across saved institutional MLROOverrideFixture files."""

    passed: bool
    total_fixtures: int
    passed_count: int
    failed_count: int
    items: list[OverrideRegressionItem]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "total_fixtures": self.total_fixtures,
            "passed_count": self.passed_count,
            "failed_count": self.failed_count,
            "items": [i.to_dict() for i in self.items],
        }


def replay_override_fixtures(
    fixtures: Sequence[MLROOverrideFixture | Mapping[str, Any] | Path],
    *,
    policy_pack: BankPolicyPack | None = None,
    smt_config: SMTConfig | None = None,
    mlro_public_key_pem: bytes | None = None,
    require_signed: bool = False,
) -> OverrideRegressionReport:
    """Execute saved MLROOverrideFixture files as a permanent regression suite against argus-verify."""
    items: list[OverrideRegressionItem] = []
    for raw_fx in fixtures:
        try:
            if isinstance(raw_fx, Path):
                loaded: MLROOverrideFixture | Mapping[str, Any] = json.loads(raw_fx.read_text(encoding="utf-8"))
            else:
                loaded = raw_fx
            fx = loaded if isinstance(loaded, MLROOverrideFixture) else MLROOverrideFixture.from_dict(loaded)
        except Exception as exc:
            items.append(
                OverrideRegressionItem(
                    fixture_id="UNKNOWN",
                    case_id="UNKNOWN",
                    passed=False,
                    expected_category="GROUNDING_DEFECT_CAUGHT",
                    observed_category=None,
                    errors=(f"Malformed MLROOverrideFixture: {exc}",),
                )
            )
            continue

        errs: list[str] = []
        if require_signed and fx.mlro_signature is None:
            errs.append("MLROOverrideFixture is unsigned while require_signed=True")
        ok_sig, sig_errs = verify_mlro_override_fixture(fx, mlro_public_key_pem=mlro_public_key_pem)
        if not ok_sig:
            errs.extend(sig_errs)

        obs_cat: ReplayCategory | None = None
        if not errs:
            rep = replay_historical_cohort(
                [
                    HistoricalCohortCase(
                        case_id=fx.case_id,
                        subject_id=fx.subject_id,
                        legacy_disposition=fx.legacy_disposition,
                        ledger=fx.ledger,
                        proposal=fx.proposal,
                    )
                ],
                policy_pack=policy_pack,
                smt_config=smt_config,
            )
            outcome = rep.case_outcomes[0]
            obs_cat = outcome.category
            if outcome.category != fx.replay_category:
                errs.append(
                    f"Regression detected: observed category {outcome.category!r} != expected {fx.replay_category!r}"
                )
            missing_codes = sorted(set(fx.argus_violation_codes) - set(outcome.violation_codes))
            if missing_codes:
                errs.append(f"Regression detected: expected violation code(s) {missing_codes} did not fire")

        items.append(
            OverrideRegressionItem(
                fixture_id=fx.fixture_id,
                case_id=fx.case_id,
                passed=len(errs) == 0,
                expected_category=fx.replay_category,
                observed_category=obs_cat,
                errors=tuple(errs),
            )
        )

    passed_count = sum(1 for i in items if i.passed)
    failed_count = len(items) - passed_count
    return OverrideRegressionReport(
        passed=failed_count == 0,
        total_fixtures=len(items),
        passed_count=passed_count,
        failed_count=failed_count,
        items=items,
    )


class _CallableReplayModule(types.ModuleType):
    """Keep `argus_verify.replay(...)` callable even after `import argus_verify.replay` binds this submodule."""

    def __call__(
        self,
        cases: Sequence[HistoricalCohortCase] | Path | str | bytes,
        *,
        ledger: CanonicalLedger | Mapping[str, Any] | Path | str | None = None,
        policy: BankPolicyPack | Path | str | None = None,
        smt_config: SMTConfig | None = None,
        replayed_at_utc: str | None = None,
        namespace: str = "sdk_replay",
    ) -> CohortReplayReport:
        from . import _replay_sdk

        return _replay_sdk(
            cases,
            ledger=ledger,
            policy=policy,
            smt_config=smt_config,
            replayed_at_utc=replayed_at_utc,
            namespace=namespace,
        )


if __name__ in sys.modules:
    sys.modules[__name__].__class__ = _CallableReplayModule
