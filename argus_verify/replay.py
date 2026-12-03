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

from .canary import Z_95, Z_99, wilson_score_interval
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
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
from .proposer import NarrativeSections, ProposedInvestigation
from .smt_policy import SMTConfig, check_policy_regression_smt, is_smt_available
from .sql_proof import SQLCompletenessCertificate, verify_sql_certificate_signature
from .verifier import VerificationPolicy, VerificationResult, verify_investigation

REPLAY_REPORT_VERSION = "argus-replay-cohort-v1"
REPLAY_REPORT_DIGEST_DOMAIN = b"argus.replay.report.v1"
OVERRIDE_FIXTURE_VERSION = "argus-mlro-override-fixture-v1"
OVERRIDE_FIXTURE_DIGEST_DOMAIN = b"argus.replay.override.v1"
OVERRIDE_FIXTURE_SIG_DOMAIN = b"argus.replay.override.sig.v1"

BTL_REPORT_VERSION = "argus-btl-governance-v1"
BTL_REPORT_DIGEST_DOMAIN = b"argus.replay.btl.v1"
BTL_REPORT_SIG_DOMAIN = b"argus.replay.btl.sig.v1"

EffectivePolicyAction = Literal["ESCALATE_OR_SAR", "AUTO_CLEAR_NO_SAR", "HUMAN_TYPED_HOLE"]
TransitionKind = Literal[
    "UNCHANGED",
    "NEWLY_AUTO_CLEARED_BTL",
    "NEWLY_ESCALATED_ATL",
    "HUMAN_HOLE_SHIFT",
]
BTLRiskFlag = Literal[
    "CLEAN",
    "HISTORICAL_SAR_SUPPRESSED_CRITICAL",
    "FALSE_DISMISSAL_NEWLY_CAUGHT",
    "DEFENSIVE_SAR_REDUCED",
]
ALL_EFFECTIVE_ACTIONS: tuple[EffectivePolicyAction, ...] = (
    "ESCALATE_OR_SAR",
    "AUTO_CLEAR_NO_SAR",
    "HUMAN_TYPED_HOLE",
)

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
    mlro_signer: AnySigner | None = None,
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
        sig_meta = serialize_signature_envelope(mlro_signer, OVERRIDE_FIXTURE_SIG_DOMAIN, fixture_digest)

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
            ok_sig, err_sig = verify_any_signature_envelope(
                mlro_public_key_pem,
                OVERRIDE_FIXTURE_SIG_DOMAIN,
                recomputed,
                fx.mlro_signature,
            )
            if not ok_sig or fx.mlro_signature.get("signed_digest") != recomputed:
                errors.append(f"MLROOverrideFixture signature invalid: {err_sig or 'signed_digest mismatch'}")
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


# ── Below-the-Line (BTL) Counterfactual Policy Governance Engine (SR 26-2 / OCC MRM) ──


@dataclass(frozen=True)
class PolicyTransitionCase:
    """Per-case counterfactual shift between Baseline Policy (P_base) and Candidate Policy (P_cand)."""

    case_id: str
    subject_id: str
    legacy_disposition: LegacyDisposition
    baseline_action: EffectivePolicyAction
    candidate_action: EffectivePolicyAction
    transition_kind: TransitionKind
    risk_flag: BTLRiskFlag
    baseline_triggered_rules: tuple[str, ...]
    candidate_triggered_rules: tuple[str, ...]
    added_rules: tuple[str, ...]
    dropped_rules: tuple[str, ...]
    ledger_digest: str
    legacy_analyst_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "legacy_disposition": self.legacy_disposition,
            "baseline_action": self.baseline_action,
            "candidate_action": self.candidate_action,
            "transition_kind": self.transition_kind,
            "risk_flag": self.risk_flag,
            "baseline_triggered_rules": list(self.baseline_triggered_rules),
            "candidate_triggered_rules": list(self.candidate_triggered_rules),
            "added_rules": list(self.added_rules),
            "dropped_rules": list(self.dropped_rules),
            "ledger_digest": self.ledger_digest,
            "legacy_analyst_id": self.legacy_analyst_id,
        }


@dataclass(frozen=True)
class BelowTheLineGovernanceReport:
    """Cryptographically signable Below-the-Line (BTL) Policy Tuning & Shadow-Cohort MRM Report."""

    report_version: str
    report_id: str
    generated_at_utc: str
    baseline_policy_id: str
    baseline_policy_version: str
    baseline_policy_digest: str
    candidate_policy_id: str
    candidate_policy_version: str
    candidate_policy_digest: str
    policy_engine: str
    smt_regression_status: str
    smt_loosening_findings: tuple[str, ...]
    total_cases: int
    alert_volume_baseline: int
    alert_volume_candidate: int
    workload_delta_pct: str
    newly_auto_cleared_btl_count: int
    newly_escalated_atl_count: int
    unchanged_count: int
    historical_sar_total: int
    historical_sar_suppressed_count: int
    newly_caught_false_dismissals_count: int
    defensive_sar_reduced_count: int
    btl_gate_passed: bool
    sar_suppression_wilson_95: tuple[str, str]
    sar_suppression_wilson_99: tuple[str, str]
    btl_auto_clear_wilson_95: tuple[str, str]
    transition_matrix: dict[str, dict[str, int]]
    case_transitions: list[PolicyTransitionCase]
    report_digest: str
    signature: dict[str, str] | None = None
    elapsed_ms: float = 0.0

    def body_dict(self) -> dict[str, Any]:
        return {
            "report_version": self.report_version,
            "generated_at_utc": self.generated_at_utc,
            "baseline_policy_id": self.baseline_policy_id,
            "baseline_policy_version": self.baseline_policy_version,
            "baseline_policy_digest": self.baseline_policy_digest,
            "candidate_policy_id": self.candidate_policy_id,
            "candidate_policy_version": self.candidate_policy_version,
            "candidate_policy_digest": self.candidate_policy_digest,
            "policy_engine": self.policy_engine,
            "smt_regression_status": self.smt_regression_status,
            "smt_loosening_findings": list(self.smt_loosening_findings),
            "total_cases": self.total_cases,
            "alert_volume_baseline": self.alert_volume_baseline,
            "alert_volume_candidate": self.alert_volume_candidate,
            "workload_delta_pct": self.workload_delta_pct,
            "newly_auto_cleared_btl_count": self.newly_auto_cleared_btl_count,
            "newly_escalated_atl_count": self.newly_escalated_atl_count,
            "unchanged_count": self.unchanged_count,
            "historical_sar_total": self.historical_sar_total,
            "historical_sar_suppressed_count": self.historical_sar_suppressed_count,
            "newly_caught_false_dismissals_count": self.newly_caught_false_dismissals_count,
            "defensive_sar_reduced_count": self.defensive_sar_reduced_count,
            "btl_gate_passed": self.btl_gate_passed,
            "sar_suppression_wilson_95": list(self.sar_suppression_wilson_95),
            "sar_suppression_wilson_99": list(self.sar_suppression_wilson_99),
            "btl_auto_clear_wilson_95": list(self.btl_auto_clear_wilson_95),
            "transition_matrix": {
                row_k: {col_k: int(col_v) for col_k, col_v in sorted(row_v.items())}
                for row_k, row_v in sorted(self.transition_matrix.items())
            },
            "case_transitions": [t.to_dict() for t in self.case_transitions],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["report_id"] = self.report_id
        out["report_digest"] = self.report_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out


def _evaluate_effective_policy_action(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    *,
    smt_config: SMTConfig | None,
) -> tuple[EffectivePolicyAction, tuple[str, ...]]:
    """Determine exact policy decision (ESCALATE_OR_SAR / AUTO_CLEAR_NO_SAR / HUMAN_TYPED_HOLE)."""
    if any(not h.is_resolved for h in proposal.typed_holes):
        return "HUMAN_TYPED_HOLE", ()

    probe_prop = proposal.model_copy(
        update={
            "disposition": "AUTO_DISPOSITION_NO_SAR",
            "classification": "PRE_SAR_INVESTIGATION",
            "claim_ir": None,
            "claim_ir_proof": None,
            "span_proofs": [],
        }
    )
    ver_pol = VerificationPolicy(bank_policy_pack=pack, smt_config=smt_config)
    ver = verify_investigation(probe_prop, ledger, policy=ver_pol)
    codes = {v.code for v in ver.violations}
    if codes & _MLRO_HOLE_CODES:
        return "HUMAN_TYPED_HOLE", tuple(sorted(set(ver.smt_triggered_rule_ids)))
    if codes & _FALSE_DISMISSAL_CODES:
        return "ESCALATE_OR_SAR", tuple(sorted(set(ver.smt_triggered_rule_ids)))
    return "AUTO_CLEAR_NO_SAR", tuple(sorted(set(ver.smt_triggered_rule_ids)))


def compare_cohort_policies_btl(
    cases: Sequence[HistoricalCohortCase],
    *,
    baseline_policy_pack: BankPolicyPack,
    candidate_policy_pack: BankPolicyPack,
    default_ledger: CanonicalLedger | None = None,
    smt_config: SMTConfig | None = None,
    signer: AnySigner | None = None,
    generated_at_utc: str | None = None,
) -> BelowTheLineGovernanceReport:
    """Compare Baseline vs. Candidate BankPolicyPack over a cohort (Below-the-Line MRM Governance)."""
    t0 = time.perf_counter()
    if not cases:
        raise ReplayError("Below-the-Line policy comparison requires at least 1 cohort case")

    ts = generated_at_utc or datetime.now(UTC).isoformat()
    smt_enabled = is_smt_available()
    policy_engine = "Z3_QF_LIA" if smt_enabled else "CORE_4DEP_EXACT_LATTICE"

    smt_reg_status = "CORE_4DEP_EXACT_ONLY"
    smt_loosening: list[str] = []
    if smt_enabled:
        reg_diff = check_policy_regression_smt(
            baseline_policy_pack, candidate_policy_pack, config=smt_config
        )
        smt_reg_status = reg_diff.status
        if reg_diff.regression_detected:
            ce_txt = (
                json.dumps(reg_diff.relaxation_counterexample, sort_keys=True)
                if reg_diff.relaxation_counterexample is not None
                else "relaxation witness detected"
            )
            smt_loosening.append(f"Z3_RELAXATION_COUNTEREXAMPLE: {ce_txt}")
        if reg_diff.unknown_reason:
            smt_loosening.append(f"Z3_UNKNOWN_FAIL_CLOSED: {reg_diff.unknown_reason}")

    matrix: dict[str, dict[str, int]] = {
        b: {c: 0 for c in ALL_EFFECTIVE_ACTIONS} for b in ALL_EFFECTIVE_ACTIONS
    }
    transitions: list[PolicyTransitionCase] = []
    alert_base = 0
    alert_cand = 0
    btl_cleared = 0
    atl_escalated = 0
    unchanged = 0
    hist_sar_total = 0
    hist_sar_suppressed = 0
    newly_caught_fd = 0
    def_sar_reduced = 0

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
            prop = (
                item.proposal
                if isinstance(item.proposal, ProposedInvestigation)
                else ProposedInvestigation.model_validate(dict(item.proposal))
            )
        else:
            prop = _synthesize_proposal_from_ledger(item, case_ledger)

        b_act, b_rules = _evaluate_effective_policy_action(
            prop, case_ledger, baseline_policy_pack, smt_config=smt_config
        )
        c_act, c_rules = _evaluate_effective_policy_action(
            prop, case_ledger, candidate_policy_pack, smt_config=smt_config
        )
        matrix[b_act][c_act] += 1

        if b_act != "AUTO_CLEAR_NO_SAR":
            alert_base += 1
        if c_act != "AUTO_CLEAR_NO_SAR":
            alert_cand += 1

        t_kind: TransitionKind
        if b_act == c_act:
            t_kind = "UNCHANGED"
            unchanged += 1
        elif b_act == "ESCALATE_OR_SAR" and c_act == "AUTO_CLEAR_NO_SAR":
            t_kind = "NEWLY_AUTO_CLEARED_BTL"
            btl_cleared += 1
        elif b_act == "AUTO_CLEAR_NO_SAR" and c_act == "ESCALATE_OR_SAR":
            t_kind = "NEWLY_ESCALATED_ATL"
            atl_escalated += 1
        else:
            t_kind = "HUMAN_HOLE_SHIFT"

        r_flag: BTLRiskFlag = "CLEAN"
        if item.legacy_disposition == "FILE_SAR":
            hist_sar_total += 1
            if c_act == "AUTO_CLEAR_NO_SAR":
                r_flag = "HISTORICAL_SAR_SUPPRESSED_CRITICAL"
                hist_sar_suppressed += 1
        elif item.legacy_disposition == "NO_SAR":
            if t_kind == "NEWLY_ESCALATED_ATL":
                r_flag = "FALSE_DISMISSAL_NEWLY_CAUGHT"
                newly_caught_fd += 1
            elif t_kind == "NEWLY_AUTO_CLEARED_BTL":
                r_flag = "DEFENSIVE_SAR_REDUCED"
                def_sar_reduced += 1

        b_set = set(b_rules)
        c_set = set(c_rules)
        transitions.append(
            PolicyTransitionCase(
                case_id=item.case_id,
                subject_id=item.subject_id,
                legacy_disposition=item.legacy_disposition,
                baseline_action=b_act,
                candidate_action=c_act,
                transition_kind=t_kind,
                risk_flag=r_flag,
                baseline_triggered_rules=b_rules,
                candidate_triggered_rules=c_rules,
                added_rules=tuple(sorted(c_set - b_set)),
                dropped_rules=tuple(sorted(b_set - c_set)),
                ledger_digest=case_ledger.ledger_digest(),
                legacy_analyst_id=item.legacy_analyst_id,
            )
        )

    total = len(transitions)
    if alert_base > 0:
        delta_pct_dec = (
            (Decimal(alert_cand - alert_base) * Decimal("100")) / Decimal(alert_base)
        ).quantize(Decimal("0.01"))
        workload_delta_pct = f"{'+' if delta_pct_dec > 0 else ''}{decimal_string(delta_pct_dec)}"
    else:
        workload_delta_pct = "0" if alert_cand == 0 else "+100"

    sar_w95 = (
        wilson_score_interval(hist_sar_suppressed, hist_sar_total, z=Z_95)
        if hist_sar_total > 0
        else ("0.0000", "0.0000")
    )
    sar_w99 = (
        wilson_score_interval(hist_sar_suppressed, hist_sar_total, z=Z_99)
        if hist_sar_total > 0
        else ("0.0000", "0.0000")
    )
    btl_w95 = wilson_score_interval(btl_cleared, total, z=Z_95) if total > 0 else ("0.0000", "0.0000")

    btl_gate_passed = hist_sar_suppressed == 0
    provisional = BelowTheLineGovernanceReport(
        report_version=BTL_REPORT_VERSION,
        report_id="",
        generated_at_utc=ts,
        baseline_policy_id=baseline_policy_pack.policy_id,
        baseline_policy_version=baseline_policy_pack.policy_version,
        baseline_policy_digest=baseline_policy_pack.policy_digest(),
        candidate_policy_id=candidate_policy_pack.policy_id,
        candidate_policy_version=candidate_policy_pack.policy_version,
        candidate_policy_digest=candidate_policy_pack.policy_digest(),
        policy_engine=policy_engine,
        smt_regression_status=smt_reg_status,
        smt_loosening_findings=tuple(smt_loosening),
        total_cases=total,
        alert_volume_baseline=alert_base,
        alert_volume_candidate=alert_cand,
        workload_delta_pct=workload_delta_pct,
        newly_auto_cleared_btl_count=btl_cleared,
        newly_escalated_atl_count=atl_escalated,
        unchanged_count=unchanged,
        historical_sar_total=hist_sar_total,
        historical_sar_suppressed_count=hist_sar_suppressed,
        newly_caught_false_dismissals_count=newly_caught_fd,
        defensive_sar_reduced_count=def_sar_reduced,
        btl_gate_passed=btl_gate_passed,
        sar_suppression_wilson_95=sar_w95,
        sar_suppression_wilson_99=sar_w99,
        btl_auto_clear_wilson_95=btl_w95,
        transition_matrix=matrix,
        case_transitions=transitions,
        report_digest="",
    )
    rep_digest = canonical_digest(provisional.body_dict(), domain=BTL_REPORT_DIGEST_DOMAIN)
    rep_id = uuid7_from_digest(ts, rep_digest)
    sig_env: dict[str, str] | None = None
    if signer is not None:
        sig_env = serialize_signature_envelope(signer, BTL_REPORT_SIG_DOMAIN, rep_digest)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return BelowTheLineGovernanceReport(
        report_version=provisional.report_version,
        report_id=rep_id,
        generated_at_utc=provisional.generated_at_utc,
        baseline_policy_id=provisional.baseline_policy_id,
        baseline_policy_version=provisional.baseline_policy_version,
        baseline_policy_digest=provisional.baseline_policy_digest,
        candidate_policy_id=provisional.candidate_policy_id,
        candidate_policy_version=provisional.candidate_policy_version,
        candidate_policy_digest=provisional.candidate_policy_digest,
        policy_engine=provisional.policy_engine,
        smt_regression_status=provisional.smt_regression_status,
        smt_loosening_findings=provisional.smt_loosening_findings,
        total_cases=provisional.total_cases,
        alert_volume_baseline=provisional.alert_volume_baseline,
        alert_volume_candidate=provisional.alert_volume_candidate,
        workload_delta_pct=provisional.workload_delta_pct,
        newly_auto_cleared_btl_count=provisional.newly_auto_cleared_btl_count,
        newly_escalated_atl_count=provisional.newly_escalated_atl_count,
        unchanged_count=provisional.unchanged_count,
        historical_sar_total=provisional.historical_sar_total,
        historical_sar_suppressed_count=provisional.historical_sar_suppressed_count,
        newly_caught_false_dismissals_count=provisional.newly_caught_false_dismissals_count,
        defensive_sar_reduced_count=provisional.defensive_sar_reduced_count,
        btl_gate_passed=provisional.btl_gate_passed,
        sar_suppression_wilson_95=provisional.sar_suppression_wilson_95,
        sar_suppression_wilson_99=provisional.sar_suppression_wilson_99,
        btl_auto_clear_wilson_95=provisional.btl_auto_clear_wilson_95,
        transition_matrix=provisional.transition_matrix,
        case_transitions=provisional.case_transitions,
        report_digest=rep_digest,
        signature=sig_env,
        elapsed_ms=elapsed_ms,
    )


def verify_btl_governance_report(
    report: BelowTheLineGovernanceReport | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Verify RFC-8785 digest integrity, gate consistency, and optional Ed25519/Hybrid signature of a BTL report."""
    errors: list[str] = []
    if isinstance(report, BelowTheLineGovernanceReport):
        body = report.body_dict()
        claimed_digest = report.report_digest
        sig = report.signature
    elif isinstance(report, Mapping):
        body = {
            k: v
            for k, v in report.items()
            if k not in ("report_id", "report_digest", "signature")
        }
        claimed_digest = str(report.get("report_digest") or "")
        raw_sig = report.get("signature")
        sig = dict(raw_sig) if isinstance(raw_sig, Mapping) else None
    else:
        return False, ["BelowTheLineGovernanceReport must be an object or mapping"]

    if body.get("report_version") != BTL_REPORT_VERSION:
        errors.append(
            f"Unsupported BTL report_version {body.get('report_version')!r} (expected {BTL_REPORT_VERSION!r})"
        )

    recomputed = canonical_digest(body, domain=BTL_REPORT_DIGEST_DOMAIN)
    if recomputed != claimed_digest:
        errors.append(
            f"BTL governance report_digest mismatch: claimed {claimed_digest!r}, computed {recomputed!r}"
        )

    suppressed = body.get("historical_sar_suppressed_count")
    gate_val = body.get("btl_gate_passed")
    if isinstance(suppressed, int) and not isinstance(suppressed, bool):
        expected_gate = suppressed == 0
        if gate_val is not expected_gate:
            errors.append(
                f"BTL gate tamper detected: historical_sar_suppressed_count={suppressed} "
                f"contradicts btl_gate_passed={gate_val!r}"
            )

    if sig is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed BelowTheLineGovernanceReport")
        else:
            ok_sig, err_sig = verify_any_signature_envelope(
                public_key_pem,
                BTL_REPORT_SIG_DOMAIN,
                recomputed,
                sig,
            )
            if not ok_sig or sig.get("signed_digest") != recomputed:
                errors.append(
                    f"BelowTheLineGovernanceReport signature invalid: {err_sig or 'signed_digest mismatch'}"
                )
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied, but BelowTheLineGovernanceReport is unsigned")

    return len(errors) == 0, errors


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
        intake_map: Any = None,
    ) -> CohortReplayReport:
        from . import _replay_sdk

        return _replay_sdk(
            cases,
            ledger=ledger,
            policy=policy,
            smt_config=smt_config,
            replayed_at_utc=replayed_at_utc,
            namespace=namespace,
            intake_map=intake_map,
        )


if __name__ in sys.modules:
    sys.modules[__name__].__class__ = _CallableReplayModule
