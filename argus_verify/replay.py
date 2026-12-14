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

from .canonical import (
    Z_95,
    Z_99,
    canonical_digest,
    decimal_string,
    loads_strict_json,
    parse_utc_timestamp,
    safe_existing_dir,
    safe_existing_file,
    uuid7_from_digest,
    wilson_score_interval,
)
from .cohort_types import (
    HistoricalCohortCase as HistoricalCohortCase,
)
from .cohort_types import (
    LegacyDisposition as LegacyDisposition,
)
from .cohort_types import (
    ReplayError as ReplayError,
)
from .cohort_types import (
    normalize_legacy_disposition as normalize_legacy_disposition,
)
from .completeness import check_material_completeness, resolve_subject_accounts
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope
from .ir_compiler import compile_claim_ir_to_proposal
from .ir_types import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
)
from .ledger import CanonicalLedger
from .policy import (
    ALL_POLICY_ATTRIBUTES,
    ALL_POLICY_METRICS,
    INTEGER_METRICS,
    BankPolicyPack,
    MetricComparison,
    PolicyExpr,
    SubjectMetricSnapshot,
    evaluate_policy_pack_exact,
    extract_subject_policy_metrics,
)
from .proof_envelopes import SQLCompletenessCertificate, verify_sql_certificate_signature
from .proposer import NarrativeSections, ProposedInvestigation
from .smt_policy import SMTConfig, check_policy_regression_smt, is_smt_available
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
    "TYPED_HOLE_SUPPRESSED_CRITICAL",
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

ALL_REPLAY_CATEGORIES: tuple[ReplayCategory, ...] = (
    "CONFIRMED_MATCH",
    "FALSE_DISMISSAL_CAUGHT",
    "DEFENSIVE_SAR_CAUGHT",
    "GROUNDING_DEFECT_CAUGHT",
    "MLRO_TYPED_HOLE_REQUIRED",
)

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
    if isinstance(csv_source, Path):
        raw_text = csv_source.read_text(encoding="utf-8-sig")
    elif isinstance(csv_source, bytes):
        raw_text = csv_source.decode("utf-8-sig")
    else:
        resolved_csv = safe_existing_file(csv_source)
        raw_text = resolved_csv.read_text(encoding="utf-8-sig") if resolved_csv is not None else csv_source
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
    allow_exact_policy_fallback: bool = False,
) -> CohortReplayReport:
    """Shadow-audit a historical disposition cohort in strictly read-only mode ($0 LLM tokens)."""
    t0 = time.perf_counter()
    ts = replayed_at_utc or datetime.now(UTC).isoformat()
    ver_policy = (
        VerificationPolicy(
            bank_policy_pack=policy_pack,
            smt_config=smt_config,
            allow_exact_policy_fallback=allow_exact_policy_fallback,
        )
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
                loaded: MLROOverrideFixture | Mapping[str, Any] = loads_strict_json(raw_fx.read_bytes())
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
class SyntheticBTLStressCase:
    """Concrete dollar/transaction witness synthesized directly from a Z3 symbolic relaxation model."""

    witness_id: str
    source: Literal["Z3_RELAXATION_COUNTEREXAMPLE", "STATUTORY_FLOOR_REGRESSION"]
    currency: str
    tx_count: int
    total_amount: str
    sample_tx_amounts: tuple[str, ...]
    baseline_action: EffectivePolicyAction
    candidate_action: EffectivePolicyAction
    baseline_triggered_rules: tuple[str, ...]
    candidate_triggered_rules: tuple[str, ...]
    verified_on_exact_oracle: bool
    examiner_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "witness_id": self.witness_id,
            "source": self.source,
            "currency": self.currency,
            "tx_count": self.tx_count,
            "total_amount": self.total_amount,
            "sample_tx_amounts": list(self.sample_tx_amounts),
            "baseline_action": self.baseline_action,
            "candidate_action": self.candidate_action,
            "baseline_triggered_rules": list(self.baseline_triggered_rules),
            "candidate_triggered_rules": list(self.candidate_triggered_rules),
            "verified_on_exact_oracle": self.verified_on_exact_oracle,
            "examiner_summary": self.examiner_summary,
        }


@dataclass(frozen=True)
class NearMissBTLCase:
    """Auto-cleared cohort case sitting in the [80%, 100%) SR 26-2 Below-the-Line threshold margin band."""

    case_id: str
    subject_id: str
    rule_id: str
    currency: str
    observed_volume: str
    threshold_amount: str
    utilization_pct: str
    distance_below_threshold: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "rule_id": self.rule_id,
            "currency": self.currency,
            "observed_volume": self.observed_volume,
            "threshold_amount": self.threshold_amount,
            "utilization_pct": self.utilization_pct,
            "distance_below_threshold": self.distance_below_threshold,
        }


def _collect_volume_thresholds(expr: PolicyExpr, out: list[tuple[str, Decimal]]) -> None:
    if isinstance(expr, MetricComparison):
        if expr.metric in ("total_volume", "eft_rail_volume", "electronic_rail_volume") and expr.op in (">=", ">"):
            val = Decimal(expr.value)
            if val > 0:
                out.append((expr.metric, val))
        return
    if hasattr(expr, "children"):
        for sub in expr.children:
            _collect_volume_thresholds(sub, out)
    elif hasattr(expr, "child"):
        _collect_volume_thresholds(expr.child, out)
    elif hasattr(expr, "antecedent") and hasattr(expr, "consequent"):
        _collect_volume_thresholds(expr.antecedent, out)
        _collect_volume_thresholds(expr.consequent, out)


def _split_exact_amounts(total: Decimal, count: int) -> tuple[str, ...]:
    n = max(1, min(int(count), 16))
    if total <= 0:
        return ("0",)
    base = (total / Decimal(n)).quantize(Decimal("0.01"))
    if base <= 0:
        return (decimal_string(total),)
    legs = [base for _ in range(n - 1)]
    rem = total - sum(legs, Decimal("0"))
    if rem <= 0:
        return (decimal_string(total),)
    legs.append(rem)
    return tuple(decimal_string(x) for x in legs)


def synthesize_btl_counterexample_witness(
    relaxation_ce: Mapping[str, Any],
    baseline_policy_pack: BankPolicyPack,
    candidate_policy_pack: BankPolicyPack,
    *,
    source: Literal["Z3_RELAXATION_COUNTEREXAMPLE", "STATUTORY_FLOOR_REGRESSION"] = "Z3_RELAXATION_COUNTEREXAMPLE",
    witness_id: str = "BTL-WITNESS-001",
) -> SyntheticBTLStressCase | None:
    """Lower a Z3 symbolic policy relaxation model into a concrete verified dollar/transaction stress case."""
    if not isinstance(relaxation_ce, Mapping) or not relaxation_ce:
        return None
    raw_metrics_val = relaxation_ce.get("metrics")
    raw_metrics: Mapping[str, Any] = (
        raw_metrics_val if isinstance(raw_metrics_val, Mapping) else relaxation_ce
    )
    raw_attrs_val = relaxation_ce.get("attributes")
    raw_attrs: Mapping[str, Any] = raw_attrs_val if isinstance(raw_attrs_val, Mapping) else {}
    currency = str(relaxation_ce.get("currency") or "USD")
    if currency == "USD_EQUIV":
        currency = "USD"

    metrics: dict[str, Decimal | int] = {}
    for mname in ALL_POLICY_METRICS:
        raw_v = raw_metrics.get(mname)
        if mname in INTEGER_METRICS:
            try:
                metrics[mname] = max(0, int(Decimal(str(raw_v)))) if raw_v is not None else 0
            except Exception:
                metrics[mname] = 0
        else:
            try:
                metrics[mname] = max(Decimal("0"), Decimal(str(raw_v))) if raw_v is not None else Decimal("0")
            except Exception:
                metrics[mname] = Decimal("0")

    # Support UBOSubsetRule symbolic witnesses too
    if relaxation_ce.get("diff_kind") == "ubo_subset_rules":
        sub_cnt = max(1, int(relaxation_ce.get("subset_count", 1)))
        sub_tot = Decimal(str(relaxation_ce.get("subset_total", "0")))
        metrics["tx_count"] = sub_cnt
        metrics["total_volume"] = sub_tot

    attrs: dict[str, bool] = {aname: bool(raw_attrs.get(aname, False)) for aname in ALL_POLICY_ATTRIBUTES}
    total_dec = Decimal(metrics["total_volume"]) if isinstance(metrics["total_volume"], Decimal) else Decimal(str(metrics["total_volume"]))
    if total_dec <= 0:
        for alt_m in ("eft_rail_volume", "rapid_pass_through_outflow", "max_tx_amount", "total_outflow", "total_inflow"):
            alt_v = Decimal(str(metrics.get(alt_m, "0")))
            if alt_v > total_dec:
                total_dec = alt_v
        if total_dec <= 0:
            total_dec = Decimal("10000.00")
        metrics["total_volume"] = total_dec

    tx_cnt = max(1, int(metrics.get("tx_count", 1)), int(metrics.get("rolling_48h_structuring_count", 0)))
    metrics["tx_count"] = tx_cnt
    sample_legs = _split_exact_amounts(total_dec, tx_cnt)

    snap = SubjectMetricSnapshot(
        subject_id="SYNTH-BTL-SUBJECT",
        currency=currency,
        subject_accounts=["SYNTH-ACCT-01"],
        ubo_accounts=["SYNTH-ACCT-01"],
        metrics=metrics,
        attributes=attrs,
    )
    base_eval = evaluate_policy_pack_exact(baseline_policy_pack, {currency: snap})
    cand_eval = evaluate_policy_pack_exact(candidate_policy_pack, {currency: snap})
    b_act: EffectivePolicyAction = "ESCALATE_OR_SAR" if base_eval.escalation_required else "AUTO_CLEAR_NO_SAR"
    c_act: EffectivePolicyAction = "ESCALATE_OR_SAR" if cand_eval.escalation_required else "AUTO_CLEAR_NO_SAR"
    verified_exact = bool(base_eval.escalation_required and not cand_eval.escalation_required)
    base_rules = tuple(sorted(base_eval.effective_triggered_ids))
    cand_rules = tuple(sorted(cand_eval.effective_triggered_ids))
    legs_preview = ", ".join(f"{currency} {x}" for x in sample_legs[:4])
    if len(sample_legs) > 4:
        legs_preview += f" (+{len(sample_legs) - 4} more)"
    summary = (
        f"Z3 synthesized concrete stress profile: {tx_cnt} {currency} transaction(s) totaling "
        f"{currency} {decimal_string(total_dec)} ({legs_preview}) triggers baseline rule(s) "
        f"{list(base_rules) or ['BASELINE']} -> {b_act}, but evaluates to {c_act} under candidate "
        f"policy '{candidate_policy_pack.policy_id}'."
    )
    return SyntheticBTLStressCase(
        witness_id=witness_id,
        source=source,
        currency=currency,
        tx_count=tx_cnt,
        total_amount=decimal_string(total_dec),
        sample_tx_amounts=sample_legs,
        baseline_action=b_act,
        candidate_action=c_act,
        baseline_triggered_rules=base_rules,
        candidate_triggered_rules=cand_rules,
        verified_on_exact_oracle=verified_exact,
        examiner_summary=summary,
    )


def _check_statutory_floor_regression(
    baseline_pack: BankPolicyPack,
    candidate_pack: BankPolicyPack,
    *,
    smt_enabled: bool,
    smt_config: SMTConfig | None,
) -> tuple[bool, dict[str, Any] | None]:
    """Prove whether candidate weakens or removes any STATUTORY_FLOOR rule from baseline."""
    base_floors = [r for r in baseline_pack.rules if r.enabled and r.effect == "STATUTORY_FLOOR"]
    base_ubo_floors = [u for u in baseline_pack.ubo_subset_rules if u.enabled and u.effect == "STATUTORY_FLOOR"]
    if not base_floors and not base_ubo_floors:
        return False, None

    cand_floors = [r for r in candidate_pack.rules if r.enabled and r.effect == "STATUTORY_FLOOR"]
    cand_ubo_floors = [u for u in candidate_pack.ubo_subset_rules if u.enabled and u.effect == "STATUTORY_FLOOR"]
    if not cand_floors and not cand_ubo_floors:
        # Synthesize a concrete counterexample via baseline floor check when Z3 is available
        ce_fallback: dict[str, Any] | None = None
        if smt_enabled:
            try:
                base_sub = baseline_pack.model_copy(
                    update={"rules": base_floors, "ubo_subset_rules": base_ubo_floors}
                )
                cand_empty = candidate_pack.model_copy(
                    update={
                        "rules": [
                            baseline_pack.rules[0].model_copy(
                                update={"rule_id": "UNREACHABLE_SENTINEL", "enabled": False}
                            )
                        ]
                        if baseline_pack.rules
                        else [],
                        "ubo_subset_rules": [],
                    }
                )
                reg = check_policy_regression_smt(base_sub, cand_empty, config=smt_config)
                ce_fallback = reg.relaxation_counterexample
            except Exception:
                ce_fallback = None
        return True, ce_fallback

    if smt_enabled:
        base_sub = baseline_pack.model_copy(update={"rules": base_floors, "ubo_subset_rules": base_ubo_floors})
        cand_sub = candidate_pack.model_copy(update={"rules": cand_floors, "ubo_subset_rules": cand_ubo_floors})
        reg = check_policy_regression_smt(base_sub, cand_sub, config=smt_config)
        if reg.regression_detected or reg.status == "UNKNOWN_FAIL_CLOSED":
            return True, reg.relaxation_counterexample
        return False, None

    # 4-dep pure-Python conservative structural preservation check when Z3 is unavailable
    cand_sigs = {
        (r.currency, r.condition.model_dump_json()) for r in cand_floors
    }
    cand_ubo_sigs = {
        u.model_dump_json(exclude={"rule_id", "description", "citation"}) for u in cand_ubo_floors
    }
    for bf in base_floors:
        if (bf.currency, bf.condition.model_dump_json()) not in cand_sigs:
            return True, None
    for bu in base_ubo_floors:
        if bu.model_dump_json(exclude={"rule_id", "description", "citation"}) not in cand_ubo_sigs:
            return True, None
    return False, None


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
    typed_hole_auto_cleared_count: int = 0
    statutory_floor_regression_detected: bool = False
    synthetic_stress_cases: tuple[SyntheticBTLStressCase, ...] = ()
    near_miss_btl_cases: tuple[NearMissBTLCase, ...] = ()

    def body_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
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
            "typed_hole_auto_cleared_count": self.typed_hole_auto_cleared_count,
            "statutory_floor_regression_detected": self.statutory_floor_regression_detected,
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
            "synthetic_stress_cases": [s.to_dict() for s in self.synthetic_stress_cases],
            "near_miss_btl_cases": [n.to_dict() for n in self.near_miss_btl_cases],
        }
        return out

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
    use_smt: bool | None = None,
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
    run_smt = is_smt_available() if use_smt is None else use_smt
    if run_smt:
        ver_pol = VerificationPolicy(bank_policy_pack=pack, smt_config=smt_config)
        ver = verify_investigation(probe_prop, ledger, policy=ver_pol)
        codes = {v.code for v in ver.violations}
        if codes & _MLRO_HOLE_CODES:
            return "HUMAN_TYPED_HOLE", tuple(sorted(set(ver.smt_triggered_rule_ids)))
        if codes & _FALSE_DISMISSAL_CODES:
            return "ESCALATE_OR_SAR", tuple(sorted(set(ver.smt_triggered_rule_ids)))
        return "AUTO_CLEAR_NO_SAR", tuple(sorted(set(ver.smt_triggered_rule_ids)))

    # Pure 4-dep exact 3-tier deontic lattice fallback (Cedar-DRT isomorphic to Z3 QF_LIA)
    base_pol = VerificationPolicy()
    comp_rep, comp_viols = check_material_completeness(probe_prop, ledger, base_pol.completeness)
    comp_codes = {v.code for v in comp_viols}
    if comp_codes & _MLRO_HOLE_CODES:
        return "HUMAN_TYPED_HOLE", ()
    snapshots = extract_subject_policy_metrics(
        probe_prop,
        ledger,
        pack,
        completeness_report=comp_rep,
    )
    exact_eval = evaluate_policy_pack_exact(pack, snapshots)
    triggered = tuple(sorted(set(exact_eval.effective_triggered_ids)))
    if exact_eval.escalation_required or bool(comp_codes & _FALSE_DISMISSAL_CODES):
        return "ESCALATE_OR_SAR", triggered
    return "AUTO_CLEAR_NO_SAR", triggered


def compare_cohort_policies_btl(
    cases: Sequence[HistoricalCohortCase],
    *,
    baseline_policy_pack: BankPolicyPack,
    candidate_policy_pack: BankPolicyPack,
    default_ledger: CanonicalLedger | None = None,
    smt_config: SMTConfig | None = None,
    signer: AnySigner | None = None,
    generated_at_utc: str | None = None,
    forbid_any_smt_loosening: bool = False,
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
    synthetic_witnesses: list[SyntheticBTLStressCase] = []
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
            if reg_diff.relaxation_counterexample is not None:
                synth = synthesize_btl_counterexample_witness(
                    reg_diff.relaxation_counterexample,
                    baseline_policy_pack,
                    candidate_policy_pack,
                    source="Z3_RELAXATION_COUNTEREXAMPLE",
                    witness_id="BTL-WITNESS-Z3-001",
                )
                if synth is not None:
                    synthetic_witnesses.append(synth)
        if reg_diff.unknown_reason:
            smt_loosening.append(f"Z3_UNKNOWN_FAIL_CLOSED: {reg_diff.unknown_reason}")

    statutory_floor_regressed, floor_ce = _check_statutory_floor_regression(
        baseline_policy_pack,
        candidate_policy_pack,
        smt_enabled=smt_enabled,
        smt_config=smt_config,
    )
    if statutory_floor_regressed:
        smt_loosening.append(
            "STATUTORY_FLOOR_REGRESSION_CRITICAL: candidate policy weakens or removes a baseline STATUTORY_FLOOR rule"
        )
        if floor_ce is not None:
            floor_synth = synthesize_btl_counterexample_witness(
                floor_ce,
                baseline_policy_pack,
                candidate_policy_pack,
                source="STATUTORY_FLOOR_REGRESSION",
                witness_id="BTL-WITNESS-FLOOR-001",
            )
            if floor_synth is not None:
                synthetic_witnesses.append(floor_synth)

    # Pre-extract candidate volume thresholds for SR 26-2 [80%, 100%) near-miss BTL margin telemetry
    cand_thresholds: list[tuple[str, str | None, str, Decimal]] = []
    for r in candidate_policy_pack.rules:
        if not r.enabled or r.effect not in ("MANDATORY_ESCALATE", "STATUTORY_FLOOR"):
            continue
        found_t: list[tuple[str, Decimal]] = []
        _collect_volume_thresholds(r.condition, found_t)
        for mname, tval in found_t:
            cand_thresholds.append((r.rule_id, r.currency, mname, tval))

    matrix: dict[str, dict[str, int]] = {
        b: {c: 0 for c in ALL_EFFECTIVE_ACTIONS} for b in ALL_EFFECTIVE_ACTIONS
    }
    transitions: list[PolicyTransitionCase] = []
    near_miss_cases: list[NearMissBTLCase] = []
    alert_base = 0
    alert_cand = 0
    btl_cleared = 0
    atl_escalated = 0
    unchanged = 0
    hist_sar_total = 0
    hist_sar_suppressed = 0
    typed_hole_suppressed = 0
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
        if b_act == "HUMAN_TYPED_HOLE" and c_act == "AUTO_CLEAR_NO_SAR":
            r_flag = "TYPED_HOLE_SUPPRESSED_CRITICAL"
            typed_hole_suppressed += 1
        if item.legacy_disposition == "FILE_SAR":
            hist_sar_total += 1
            if c_act == "AUTO_CLEAR_NO_SAR":
                r_flag = "HISTORICAL_SAR_SUPPRESSED_CRITICAL"
                hist_sar_suppressed += 1
        elif item.legacy_disposition == "NO_SAR" and r_flag == "CLEAN":
            if t_kind == "NEWLY_ESCALATED_ATL":
                r_flag = "FALSE_DISMISSAL_NEWLY_CAUGHT"
                newly_caught_fd += 1
            elif t_kind == "NEWLY_AUTO_CLEARED_BTL":
                r_flag = "DEFENSIVE_SAR_REDUCED"
                def_sar_reduced += 1

        # SR 26-2 [80%, 100%) Near-Miss Below-the-Line threshold sensitivity capture
        if c_act == "AUTO_CLEAR_NO_SAR" and cand_thresholds:
            snaps = extract_subject_policy_metrics(prop, case_ledger, candidate_policy_pack)
            for rid, r_ccy, mname, thresh in cand_thresholds:
                for snap_ccy, snap in sorted(snaps.items()):
                    if r_ccy is not None and snap_ccy != r_ccy:
                        continue
                    if r_ccy is None and snap_ccy == "USD_EQUIV" and "USD" in snaps:
                        continue
                    obs_raw = snap.metrics.get(mname)
                    if obs_raw is None:
                        continue
                    obs_dec = Decimal(str(obs_raw))
                    low_bound = thresh * Decimal("0.80")
                    if low_bound <= obs_dec < thresh:
                        util = ((obs_dec * Decimal("100")) / thresh).quantize(Decimal("0.01"))
                        dist = thresh - obs_dec
                        near_miss_cases.append(
                            NearMissBTLCase(
                                case_id=item.case_id,
                                subject_id=item.subject_id,
                                rule_id=rid,
                                currency=snap_ccy,
                                observed_volume=decimal_string(obs_dec),
                                threshold_amount=decimal_string(thresh),
                                utilization_pct=decimal_string(util),
                                distance_below_threshold=decimal_string(dist),
                            )
                        )
                        break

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
    if typed_hole_suppressed > 0:
        btl_gate_passed = False
    if statutory_floor_regressed:
        btl_gate_passed = False
    if smt_reg_status == "UNKNOWN_FAIL_CLOSED":
        btl_gate_passed = False
    if forbid_any_smt_loosening and smt_reg_status == "REGRESSION_DETECTED":
        btl_gate_passed = False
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
        typed_hole_auto_cleared_count=typed_hole_suppressed,
        statutory_floor_regression_detected=statutory_floor_regressed,
        synthetic_stress_cases=tuple(synthetic_witnesses),
        near_miss_btl_cases=tuple(near_miss_cases),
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
        typed_hole_auto_cleared_count=provisional.typed_hole_auto_cleared_count,
        statutory_floor_regression_detected=provisional.statutory_floor_regression_detected,
        synthetic_stress_cases=provisional.synthetic_stress_cases,
        near_miss_btl_cases=provisional.near_miss_btl_cases,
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
    hole_suppressed = body.get("typed_hole_auto_cleared_count", 0)
    floor_regressed = bool(body.get("statutory_floor_regression_detected", False))
    gate_val = body.get("btl_gate_passed")
    if isinstance(suppressed, int) and not isinstance(suppressed, bool):
        must_fail = (
            suppressed > 0
            or (isinstance(hole_suppressed, int) and not isinstance(hole_suppressed, bool) and hole_suppressed > 0)
            or floor_regressed
            or body.get("smt_regression_status") == "UNKNOWN_FAIL_CLOSED"
        )
        if must_fail and gate_val is True:
            errors.append(
                f"BTL gate tamper detected: historical_sar_suppressed_count={suppressed}, "
                f"typed_hole_auto_cleared_count={hole_suppressed}, "
                f"statutory_floor_regression_detected={floor_regressed} contradicts btl_gate_passed={gate_val!r}"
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


def _coerce_replay_ledger(
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str,
    *,
    namespace: str = "sdk_replay",
    intake_map: Any = None,
) -> CanonicalLedger:
    if isinstance(ledger, ProposedInvestigation):
        raise TypeError(
            "Expected CanonicalLedger as ledger argument; got ProposedInvestigation instead"
        )
    if isinstance(ledger, CanonicalLedger):
        return ledger
    if intake_map is not None:
        from .adapters.tms_intake import ingest_external_tms_export

        if isinstance(ledger, (str, Path)):
            return ingest_external_tms_export(
                ledger,
                spec_or_preset=intake_map,
                namespace=namespace,
            ).ledger
        raw_json = json.dumps(dict(ledger)).encode("utf-8")
        return ingest_external_tms_export(
            raw_json,
            spec_or_preset=intake_map,
            namespace=namespace,
            source_format="JSON",
        ).ledger
    if isinstance(ledger, (str, Path)):
        existing_dir = safe_existing_dir(ledger)
        if existing_dir is not None:
            from .adapters.csv_intake import load_canonical_csv_dir

            return load_canonical_csv_dir(existing_dir, namespace)
        existing_file = safe_existing_file(ledger)
        if existing_file is not None:
            return CanonicalLedger.from_dict(loads_strict_json(existing_file.read_bytes()))
        if isinstance(ledger, str) and ledger.lstrip().startswith("{"):
            return CanonicalLedger.from_dict(loads_strict_json(ledger))
        raise FileNotFoundError(f"Ledger file or directory not found: {ledger}")
    return CanonicalLedger.from_dict(dict(ledger))


def _load_or_compile_replay_policy(source: Path | str) -> BankPolicyPack:
    from .policy_compiler import compile_policy_from_json, compile_sop_policy

    p = Path(source)
    if p.suffix.lower() in (".yaml", ".yml", ".csv"):
        return compile_sop_policy(p, require_smt_audit=False).pack
    raw = p.read_text(encoding="utf-8")
    try:
        return BankPolicyPack.model_validate_json(raw)
    except Exception:
        return compile_policy_from_json(raw.encode("utf-8"), require_smt_audit=False).pack


def replay_cohort_auto(
    cases: Sequence[HistoricalCohortCase] | Path | str | bytes,
    *,
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str | None = None,
    policy: BankPolicyPack | Path | str | None = None,
    smt_config: SMTConfig | None = None,
    replayed_at_utc: str | None = None,
    namespace: str = "sdk_replay",
    intake_map: Any = None,
) -> CohortReplayReport:
    """Shadow-audit a historical bank disposition cohort read-only (downward S3 helper)."""
    default_led: CanonicalLedger | None = None
    if intake_map is not None and isinstance(cases, (Path, str, bytes)):
        from .adapters.tms_intake import ingest_external_tms_export

        ingested = ingest_external_tms_export(cases, spec_or_preset=intake_map, namespace=namespace)
        cohort_cases = ingested.cohort_cases
        default_led = (
            _coerce_replay_ledger(ledger, namespace=namespace, intake_map=intake_map)
            if ledger is not None
            else ingested.ledger
        )
    else:
        cohort_cases = (
            load_historical_cohort_csv(cases)
            if isinstance(cases, (Path, str, bytes))
            else list(cases)
        )
        default_led = (
            _coerce_replay_ledger(ledger, namespace=namespace, intake_map=intake_map)
            if ledger is not None
            else None
        )
    pack: BankPolicyPack | None = None
    if isinstance(policy, BankPolicyPack):
        pack = policy
    elif isinstance(policy, (str, Path)):
        pack = _load_or_compile_replay_policy(policy)
    return replay_historical_cohort(
        cohort_cases,
        default_ledger=default_led,
        policy_pack=pack,
        smt_config=smt_config,
        replayed_at_utc=replayed_at_utc,
        allow_exact_policy_fallback=True,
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
        intake_map: Any = None,
    ) -> CohortReplayReport:
        return replay_cohort_auto(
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
