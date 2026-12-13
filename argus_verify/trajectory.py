"""Anti-Rationalization Agent Investigation Trajectory Prover (pi_TRACE).

Defeats mid-session red-flag rationalization ("explaining away" an upstream compliance
failure, 314(a)/sanctions hit, or provisional MLRO TypedHole across multi-step autonomous
agent tool loops) using a domain-separated, hash-chained, monotonic session evidence lattice.

Zero runtime LLM calls; pure Python 4-dep core.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from .canonical import canonical_digest, parse_utc_timestamp
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope

if TYPE_CHECKING:
    from .ledger import CanonicalLedger
    from .proposer import ProposedInvestigation

AGENT_TRACE_STEP_DOMAIN: bytes = b"argus.agent.trace.step.v1"
AGENT_TRACE_DIGEST_DOMAIN: bytes = b"argus.agent.trace.v1"
AGENT_TRACE_SIG_DOMAIN: bytes = b"argus.agent.trace.sig.v1"
TRACE_SPEC_VERSION: str = "argus-agent-trace-v1"

TraceStepKind = Literal[
    "INTAKE_INGEST",
    "SQL_AUDIT",
    "SETTLEMENT_PROVE",
    "TRAVEL_RULE_AUDIT",
    "KYA_MANDATE_AUDIT",
    "LONGITUDINAL_AUDIT",
    "CTR_AUDIT",
    "DRIFT_CHECK",
    "EXTERNAL_314A_OR_SANCTIONS_HIT",
    "PROVISIONAL_TYPED_HOLE",
    "PROPOSAL_ATTEMPT",
]
TraceStepStatus = Literal["PASSED", "FAILED", "INFO"]

_VALID_STEP_KINDS: frozenset[str] = frozenset({
    "INTAKE_INGEST",
    "SQL_AUDIT",
    "SETTLEMENT_PROVE",
    "TRAVEL_RULE_AUDIT",
    "KYA_MANDATE_AUDIT",
    "LONGITUDINAL_AUDIT",
    "CTR_AUDIT",
    "DRIFT_CHECK",
    "EXTERNAL_314A_OR_SANCTIONS_HIT",
    "PROVISIONAL_TYPED_HOLE",
    "PROPOSAL_ATTEMPT",
})
_VALID_STEP_STATUSES: frozenset[str] = frozenset({"PASSED", "FAILED", "INFO"})
_RED_FLAG_ALWAYS_KINDS: frozenset[str] = frozenset({"EXTERNAL_314A_OR_SANCTIONS_HIT"})
_INDEPENDENT_MLRO_ROLES: frozenset[str] = frozenset({
    "MLRO",
    "BSA_OFFICER",
    "SENIOR_INVESTIGATOR",
})
TRAJECTORY_VIOLATION_CODES: frozenset[str] = frozenset({
    "TRACE_HASH_CHAIN_BROKEN",
    "TRACE_SIGNATURE_INVALID",
    "TRACE_SUBJECT_OR_LEDGER_SWAP",
    "AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG",
    "TRACE_TYPED_HOLE_DROPPED",
    "TRACE_WINDOW_SHRINK_EVASION",
    "TRACE_UPSTREAM_PROOF_SWAP",
})
_UPSTREAM_PROOF_TRANSPORT_BINDINGS: tuple[tuple[str, str, str], ...] = (
    ("SQL_AUDIT", "sql_proof", "certificate_digest"),
    ("INTAKE_INGEST", "intake_mapping", "certificate_digest"),
    ("SETTLEMENT_PROVE", "settlement_anchor", "anchor_digest"),
)


class TrajectoryError(ValueError):
    """Raised when an AgentInvestigationTrace cannot be parsed or constructed validly."""


def _compute_step_hash(step_body: Mapping[str, Any]) -> str:
    return canonical_digest(dict(step_body), domain=AGENT_TRACE_STEP_DOMAIN)


@dataclass(frozen=True)
class AgentTraceStep:
    """Single hash-chained tool observation inside an autonomous compliance session."""

    step_index: int
    kind: TraceStepKind
    recorded_at_utc: str
    status: TraceStepStatus
    summary: str
    ledger_digest: str | None = None
    artifact_digest: str | None = None
    violation_codes: tuple[str, ...] = ()
    provisional_hole_ids: tuple[str, ...] = ()
    observed_window_start_utc: str | None = None
    observed_window_end_utc: str | None = None
    prev_step_hash: str | None = None
    step_hash: str = ""

    def body_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "kind": self.kind,
            "recorded_at_utc": self.recorded_at_utc,
            "status": self.status,
            "summary": self.summary,
            "ledger_digest": self.ledger_digest,
            "artifact_digest": self.artifact_digest,
            "violation_codes": list(self.violation_codes),
            "provisional_hole_ids": list(self.provisional_hole_ids),
            "observed_window_start_utc": self.observed_window_start_utc,
            "observed_window_end_utc": self.observed_window_end_utc,
            "prev_step_hash": self.prev_step_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["step_hash"] = self.step_hash
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AgentTraceStep:
        kind_s = str(raw.get("kind") or "").strip()
        if kind_s not in _VALID_STEP_KINDS:
            raise TrajectoryError(f"Unsupported AgentTraceStep.kind: {kind_s!r}")
        status_s = str(raw.get("status") or "").strip()
        if status_s not in _VALID_STEP_STATUSES:
            raise TrajectoryError(f"Unsupported AgentTraceStep.status: {status_s!r}")
        raw_idx = raw.get("step_index")
        if not isinstance(raw_idx, int) or isinstance(raw_idx, bool) or raw_idx < 0:
            raise TrajectoryError(f"Invalid AgentTraceStep.step_index: {raw_idx!r}")
        rec_ts = parse_utc_timestamp(str(raw.get("recorded_at_utc") or "")).isoformat()
        w_start = (
            parse_utc_timestamp(str(raw["observed_window_start_utc"])).isoformat()
            if raw.get("observed_window_start_utc")
            else None
        )
        w_end = (
            parse_utc_timestamp(str(raw["observed_window_end_utc"])).isoformat()
            if raw.get("observed_window_end_utc")
            else None
        )
        if w_start is not None and w_end is not None and parse_utc_timestamp(w_end) < parse_utc_timestamp(w_start):
            raise TrajectoryError("AgentTraceStep observed_window_end_utc precedes observed_window_start_utc")
        vc_raw = raw.get("violation_codes") or ()
        if not isinstance(vc_raw, Sequence) or isinstance(vc_raw, (str, bytes)):
            raise TrajectoryError("AgentTraceStep.violation_codes must be a sequence of strings")
        ph_raw = raw.get("provisional_hole_ids") or ()
        if not isinstance(ph_raw, Sequence) or isinstance(ph_raw, (str, bytes)):
            raise TrajectoryError("AgentTraceStep.provisional_hole_ids must be a sequence of strings")
        kind_lit: TraceStepKind = kind_s  # type: ignore[assignment]
        status_lit: TraceStepStatus = status_s  # type: ignore[assignment]
        return cls(
            step_index=raw_idx,
            kind=kind_lit,
            recorded_at_utc=rec_ts,
            status=status_lit,
            summary=str(raw.get("summary") or ""),
            ledger_digest=str(raw["ledger_digest"]) if raw.get("ledger_digest") else None,
            artifact_digest=str(raw["artifact_digest"]) if raw.get("artifact_digest") else None,
            violation_codes=tuple(str(v).strip() for v in vc_raw if str(v).strip()),
            provisional_hole_ids=tuple(str(h).strip() for h in ph_raw if str(h).strip()),
            observed_window_start_utc=w_start,
            observed_window_end_utc=w_end,
            prev_step_hash=str(raw["prev_step_hash"]) if raw.get("prev_step_hash") else None,
            step_hash=str(raw.get("step_hash") or ""),
        )


@dataclass(frozen=True)
class AgentInvestigationTrace:
    """Hash-chained monotonic session trace proving an agent did not rationalize away red flags."""

    session_id: str
    case_id: str
    subject_id: str
    created_at_utc: str
    steps: tuple[AgentTraceStep, ...] = ()
    trace_digest: str = ""
    signature: dict[str, Any] | None = None
    spec_version: str = TRACE_SPEC_VERSION

    @classmethod
    def start(
        cls,
        session_id: str,
        case_id: str,
        subject_id: str,
        *,
        created_at_utc: str | None = None,
    ) -> AgentInvestigationTrace:
        sid = session_id.strip()
        cid = case_id.strip()
        sub = subject_id.strip()
        if not sid or not cid or not sub:
            raise TrajectoryError("session_id, case_id, and subject_id must be non-empty")
        created_iso = (
            parse_utc_timestamp(created_at_utc).isoformat()
            if created_at_utc is not None
            else datetime.now(UTC).isoformat()
        )
        draft = cls(
            session_id=sid,
            case_id=cid,
            subject_id=sub,
            created_at_utc=created_iso,
            steps=(),
            trace_digest="",
            signature=None,
            spec_version=TRACE_SPEC_VERSION,
        )
        digest = canonical_digest(draft.body_dict(), domain=AGENT_TRACE_DIGEST_DOMAIN)
        return cls(
            session_id=draft.session_id,
            case_id=draft.case_id,
            subject_id=draft.subject_id,
            created_at_utc=draft.created_at_utc,
            steps=(),
            trace_digest=digest,
            signature=None,
            spec_version=TRACE_SPEC_VERSION,
        )

    def append_step(
        self,
        kind: TraceStepKind,
        *,
        status: TraceStepStatus = "INFO",
        summary: str = "",
        ledger_digest: str | None = None,
        artifact_digest: str | None = None,
        violation_codes: Sequence[str] = (),
        provisional_hole_ids: Sequence[str] = (),
        observed_window_start_utc: str | None = None,
        observed_window_end_utc: str | None = None,
        recorded_at_utc: str | None = None,
    ) -> AgentInvestigationTrace:
        if kind not in _VALID_STEP_KINDS:
            raise TrajectoryError(f"Unsupported trace step kind: {kind!r}")
        if status not in _VALID_STEP_STATUSES:
            raise TrajectoryError(f"Unsupported trace step status: {status!r}")
        rec_iso = (
            parse_utc_timestamp(recorded_at_utc).isoformat()
            if recorded_at_utc is not None
            else datetime.now(UTC).isoformat()
        )
        w_start = (
            parse_utc_timestamp(observed_window_start_utc).isoformat()
            if observed_window_start_utc is not None
            else None
        )
        w_end = (
            parse_utc_timestamp(observed_window_end_utc).isoformat()
            if observed_window_end_utc is not None
            else None
        )
        if w_start is not None and w_end is not None and parse_utc_timestamp(w_end) < parse_utc_timestamp(w_start):
            raise TrajectoryError("observed_window_end_utc precedes observed_window_start_utc")
        prev_hash = self.steps[-1].step_hash if self.steps else None
        step_draft = AgentTraceStep(
            step_index=len(self.steps),
            kind=kind,
            recorded_at_utc=rec_iso,
            status=status,
            summary=summary.strip(),
            ledger_digest=ledger_digest.strip() if ledger_digest else None,
            artifact_digest=artifact_digest.strip() if artifact_digest else None,
            violation_codes=tuple(sorted({str(v).strip() for v in violation_codes if str(v).strip()})),
            provisional_hole_ids=tuple(sorted({str(h).strip() for h in provisional_hole_ids if str(h).strip()})),
            observed_window_start_utc=w_start,
            observed_window_end_utc=w_end,
            prev_step_hash=prev_hash,
            step_hash="",
        )
        s_hash = _compute_step_hash(step_draft.body_dict())
        sealed_step = AgentTraceStep(
            step_index=step_draft.step_index,
            kind=step_draft.kind,
            recorded_at_utc=step_draft.recorded_at_utc,
            status=step_draft.status,
            summary=step_draft.summary,
            ledger_digest=step_draft.ledger_digest,
            artifact_digest=step_draft.artifact_digest,
            violation_codes=step_draft.violation_codes,
            provisional_hole_ids=step_draft.provisional_hole_ids,
            observed_window_start_utc=step_draft.observed_window_start_utc,
            observed_window_end_utc=step_draft.observed_window_end_utc,
            prev_step_hash=step_draft.prev_step_hash,
            step_hash=s_hash,
        )
        new_steps = (*self.steps, sealed_step)
        updated = AgentInvestigationTrace(
            session_id=self.session_id,
            case_id=self.case_id,
            subject_id=self.subject_id,
            created_at_utc=self.created_at_utc,
            steps=new_steps,
            trace_digest="",
            signature=None,
            spec_version=self.spec_version,
        )
        digest = canonical_digest(updated.body_dict(), domain=AGENT_TRACE_DIGEST_DOMAIN)
        return AgentInvestigationTrace(
            session_id=updated.session_id,
            case_id=updated.case_id,
            subject_id=updated.subject_id,
            created_at_utc=updated.created_at_utc,
            steps=new_steps,
            trace_digest=digest,
            signature=None,
            spec_version=updated.spec_version,
        )

    def body_dict(self) -> dict[str, Any]:
        return {
            "spec_version": self.spec_version,
            "session_id": self.session_id,
            "case_id": self.case_id,
            "subject_id": self.subject_id,
            "created_at_utc": self.created_at_utc,
            "steps": [s.to_dict() for s in self.steps],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["trace_digest"] = self.trace_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AgentInvestigationTrace:
        if not isinstance(raw, Mapping):
            raise TrajectoryError("AgentInvestigationTrace payload must be a JSON object")
        spec_ver = str(raw.get("spec_version") or TRACE_SPEC_VERSION)
        if spec_ver != TRACE_SPEC_VERSION:
            raise TrajectoryError(f"Unsupported trace spec_version: {spec_ver!r}")
        sid = str(raw.get("session_id") or "").strip()
        cid = str(raw.get("case_id") or "").strip()
        sub = str(raw.get("subject_id") or "").strip()
        if not sid or not cid or not sub:
            raise TrajectoryError("AgentInvestigationTrace requires non-empty session_id, case_id, subject_id")
        created_iso = parse_utc_timestamp(str(raw.get("created_at_utc") or "")).isoformat()
        raw_steps = raw.get("steps")
        if not isinstance(raw_steps, list):
            raise TrajectoryError("AgentInvestigationTrace.steps must be a list")
        steps = tuple(AgentTraceStep.from_dict(s) for s in raw_steps)
        sig_raw = raw.get("signature")
        sig = dict(sig_raw) if isinstance(sig_raw, Mapping) else None
        return cls(
            session_id=sid,
            case_id=cid,
            subject_id=sub,
            created_at_utc=created_iso,
            steps=steps,
            trace_digest=str(raw.get("trace_digest") or ""),
            signature=sig,
            spec_version=spec_ver,
        )


def sign_agent_trace(
    trace: AgentInvestigationTrace,
    signer: AnySigner,
) -> AgentInvestigationTrace:
    """Cryptographically sign a finalized AgentInvestigationTrace (`argus.agent.trace.sig.v1`)."""
    expected_digest = canonical_digest(trace.body_dict(), domain=AGENT_TRACE_DIGEST_DOMAIN)
    if trace.trace_digest != expected_digest:
        raise TrajectoryError("Refusing to sign AgentInvestigationTrace with stale or tampered trace_digest")
    sig = serialize_signature_envelope(signer, AGENT_TRACE_SIG_DOMAIN, trace.trace_digest)
    return AgentInvestigationTrace(
        session_id=trace.session_id,
        case_id=trace.case_id,
        subject_id=trace.subject_id,
        created_at_utc=trace.created_at_utc,
        steps=trace.steps,
        trace_digest=trace.trace_digest,
        signature=sig,
        spec_version=trace.spec_version,
    )


def verify_agent_trace_integrity(
    trace_or_dict: AgentInvestigationTrace | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    require_signature: bool = False,
) -> tuple[bool, list[str]]:
    """Verify hash-chain links, per-step digests, root `trace_digest`, and optional signature."""
    errors: list[str] = []
    try:
        trace = (
            trace_or_dict
            if isinstance(trace_or_dict, AgentInvestigationTrace)
            else AgentInvestigationTrace.from_dict(trace_or_dict)
        )
    except Exception as exc:
        return False, [f"Malformed AgentInvestigationTrace: {exc}"]

    expected_prev: str | None = None
    for idx, step in enumerate(trace.steps):
        if step.step_index != idx:
            errors.append(
                f"Trace step index discontinuity at position {idx}: observed step_index={step.step_index}"
            )
        if step.prev_step_hash != expected_prev:
            errors.append(
                f"Trace hash chain broken at step {idx}: prev_step_hash={step.prev_step_hash!r} != expected {expected_prev!r}"
            )
        expected_step_hash = _compute_step_hash(step.body_dict())
        if step.step_hash != expected_step_hash:
            errors.append(
                f"Trace step {idx} step_hash mismatch: observed={step.step_hash!r} != expected={expected_step_hash!r}"
            )
        expected_prev = expected_step_hash

    expected_root = canonical_digest(trace.body_dict(), domain=AGENT_TRACE_DIGEST_DOMAIN)
    if trace.trace_digest != expected_root:
        errors.append(
            f"AgentInvestigationTrace trace_digest mismatch: observed={trace.trace_digest!r} != expected={expected_root!r}"
        )

    if trace.signature is not None:
        if public_key_pem is not None:
            ok_sig, sig_err = verify_any_signature_envelope(
                public_key_pem,
                AGENT_TRACE_SIG_DOMAIN,
                expected_root,
                trace.signature,
            )
            if not ok_sig or trace.signature.get("signed_digest") != expected_root:
                errors.append(f"AgentInvestigationTrace signature verification failed: {sig_err or 'signed_digest mismatch'}")
    elif require_signature or public_key_pem is not None:
        errors.append("AgentInvestigationTrace is unsigned but signature verification was required")

    return len(errors) == 0, errors


@dataclass(frozen=True)
class TrajectoryViolation:
    """Single deterministic anti-rationalization trajectory violation."""

    code: str
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "field": self.field,
            "message": self.message,
            "expected": self.expected,
            "observed": self.observed,
        }


def audit_proposal_against_trajectory(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    trace_or_dict: AgentInvestigationTrace | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    require_signature: bool = False,
    authenticated_mlro_reviewer_id: str | None = None,
) -> list[TrajectoryViolation]:
    """Enforce monotonic session evidence lattice (`pi_TRACE`) over a ProposedInvestigation.

    Fail-closed invariants:
      1. Hash chain & root `trace_digest` (+ optional signature) must verify intact.
      2. Trace `(case_id, subject_id)` and every pinned step `ledger_digest` must match
         the verified investigation & ledger (no cross-case/cross-ledger replay).
      3. Any upstream compliance failure (`FAILED` proof step) or `EXTERNAL_314A_OR_SANCTIONS_HIT`
         forbids autonomous `AUTO_DISPOSITION_NO_SAR` clearance unless overridden by an
         independently resolved MLRO/BSA Officer `TypedHole` (blocks mid-trace rationalization).
      4. Every `provisional_hole_ids` recorded during investigation MUST remain present in
         `proposal.typed_holes` (forbids silent hole dropping).
      5. `proposal.declared_window_*` cannot shrink inside the activity window observed during trace.
    """
    violations: list[TrajectoryViolation] = []
    try:
        trace = (
            trace_or_dict
            if isinstance(trace_or_dict, AgentInvestigationTrace)
            else AgentInvestigationTrace.from_dict(trace_or_dict)
        )
    except Exception as exc:
        return [
            TrajectoryViolation(
                code="TRACE_HASH_CHAIN_BROKEN",
                field="agent_trace",
                message=f"Malformed AgentInvestigationTrace rejected fail-closed: {exc}",
            )
        ]

    ok_chain, chain_errs = verify_agent_trace_integrity(
        trace,
        public_key_pem=public_key_pem,
        require_signature=require_signature,
    )
    if not ok_chain:
        for err in chain_errs:
            is_sig = "signature" in err.lower() or "unsigned" in err.lower()
            violations.append(
                TrajectoryViolation(
                    code="TRACE_SIGNATURE_INVALID" if is_sig else "TRACE_HASH_CHAIN_BROKEN",
                    field="agent_trace",
                    message=err,
                )
            )

    if trace.case_id != proposal.case_id or trace.subject_id != proposal.subject_id:
        violations.append(
            TrajectoryViolation(
                code="TRACE_SUBJECT_OR_LEDGER_SWAP",
                field="agent_trace",
                message=(
                    f"AgentInvestigationTrace target ({trace.case_id}/{trace.subject_id}) does not match "
                    f"proposal ({proposal.case_id}/{proposal.subject_id})"
                ),
                expected=f"{proposal.case_id}/{proposal.subject_id}",
                observed=f"{trace.case_id}/{trace.subject_id}",
            )
        )

    valid_ledger_digests = {ledger.ledger_digest(), ledger.base_ledger_digest()}
    for step in trace.steps:
        if step.ledger_digest is not None and step.ledger_digest not in valid_ledger_digests:
            violations.append(
                TrajectoryViolation(
                    code="TRACE_SUBJECT_OR_LEDGER_SWAP",
                    field=f"agent_trace.steps[{step.step_index}].ledger_digest",
                    message=(
                        f"Trace step {step.step_index} ({step.kind}) pinned ledger_digest "
                        f"{step.ledger_digest[:12]}... which does not match verified ledger "
                        f"{ledger.ledger_digest()[:12]}..."
                    ),
                    expected=ledger.ledger_digest(),
                    observed=step.ledger_digest,
                )
            )

    # PCAA Verification Transport (M290 target): upstream proof artifacts observed in PASSED trace
    # steps MUST match the certificate digest pinned into ledger.reconciliation (blocks strip/swap).
    for step_kind, recon_key, digest_field in _UPSTREAM_PROOF_TRANSPORT_BINDINGS:
        matched_steps = [
            s
            for s in trace.steps
            if s.kind == step_kind
            and s.status == "PASSED"
            and s.artifact_digest is not None
            and (s.ledger_digest is None or s.ledger_digest in valid_ledger_digests)
        ]
        if not matched_steps:
            continue
        expected_artifact_digest = matched_steps[-1].artifact_digest
        assert expected_artifact_digest is not None
        raw_meta = ledger.reconciliation.get(recon_key)
        observed_digest = (
            str(raw_meta[digest_field])
            if isinstance(raw_meta, Mapping) and raw_meta.get(digest_field) is not None
            else None
        )
        if observed_digest != expected_artifact_digest:
            violations.append(
                TrajectoryViolation(
                    code="TRACE_UPSTREAM_PROOF_SWAP",
                    field=f"ledger.reconciliation.{recon_key}.{digest_field}",
                    message=(
                        f"Verification-transport mismatch for {step_kind}: trace step "
                        f"{matched_steps[-1].step_index} verified artifact_digest "
                        f"{expected_artifact_digest[:12]}..., but ledger.reconciliation.{recon_key} "
                        f"pins {observed_digest[:12] + '...' if observed_digest else 'MISSING'}"
                    ),
                    expected=expected_artifact_digest,
                    observed=observed_digest or "MISSING",
                )
            )

    # Monotonic Anti-Rationalization Lattice (M275)
    red_flag_steps = [
        s
        for s in trace.steps
        if s.kind in _RED_FLAG_ALWAYS_KINDS or (s.status == "FAILED" and s.kind != "PROPOSAL_ATTEMPT")
    ]
    contributor_set = {c.strip() for c in proposal.contributors if isinstance(c, str) and c.strip()}
    if proposal.agent_delegation is not None:
        contributor_set.add(proposal.agent_delegation.agent_id.strip())
    auth_mlro_norm = (
        authenticated_mlro_reviewer_id.strip()
        if isinstance(authenticated_mlro_reviewer_id, str) and authenticated_mlro_reviewer_id.strip()
        else None
    )
    has_independent_mlro_clearance = (
        proposal.revision_number >= 2
        and auth_mlro_norm is not None
        and auth_mlro_norm not in contributor_set
        and any(
            h.is_resolved
            and h.resolved_by is not None
            and h.resolved_by.strip() == auth_mlro_norm
            and h.required_approver_role in _INDEPENDENT_MLRO_ROLES
            for h in proposal.typed_holes
        )
    )
    if red_flag_steps and proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and not has_independent_mlro_clearance:
        step_desc = ", ".join(
            f"step[{s.step_index}]:{s.kind}:{s.status}"
            + (f"({','.join(s.violation_codes)})" if s.violation_codes else "")
            for s in red_flag_steps
        )
        violations.append(
            TrajectoryViolation(
                code="AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG",
                field="disposition",
                message=(
                    f"Monotonic trajectory invariant blocked AUTO_DISPOSITION_NO_SAR after upstream "
                    f"session red flag(s) [{step_desc}] without an independently resolved MLRO TypedHole"
                ),
                expected="ESCALATE_HUMAN_REVIEW, SAR_ESCALATION_DRAFT, or independently resolved MLRO TypedHole",
                observed=f"AUTO_DISPOSITION_NO_SAR suppressing [{step_desc}]",
            )
        )

    # Monotonic TypedHole Retention (M276)
    required_holes: set[str] = set()
    for step in trace.steps:
        required_holes.update(step.provisional_hole_ids)
    present_holes = {h.hole_id for h in proposal.typed_holes}
    for missing_hid in sorted(required_holes - present_holes):
        violations.append(
            TrajectoryViolation(
                code="TRACE_TYPED_HOLE_DROPPED",
                field=f"typed_holes[{missing_hid}]",
                message=(
                    f"Provisional TypedHole '{missing_hid}' recorded in AgentInvestigationTrace "
                    f"was silently dropped from proposal.typed_holes"
                ),
                expected=missing_hid,
                observed="OMITTED",
            )
        )

    # Window-Shrink Evasion Guard
    obs_starts = [
        parse_utc_timestamp(s.observed_window_start_utc)
        for s in trace.steps
        if s.observed_window_start_utc is not None
    ]
    obs_ends = [
        parse_utc_timestamp(s.observed_window_end_utc)
        for s in trace.steps
        if s.observed_window_end_utc is not None
    ]
    if obs_starts and proposal.declared_window_start_utc is not None:
        earliest_obs = min(obs_starts)
        decl_start = parse_utc_timestamp(proposal.declared_window_start_utc)
        if decl_start > earliest_obs:
            violations.append(
                TrajectoryViolation(
                    code="TRACE_WINDOW_SHRINK_EVASION",
                    field="declared_window_start_utc",
                    message=(
                        f"Proposal narrowed declared_window_start_utc ({decl_start.isoformat()}) past "
                        f"trace-observed start ({earliest_obs.isoformat()})"
                    ),
                    expected=f"<= {earliest_obs.isoformat()}",
                    observed=decl_start.isoformat(),
                )
            )
    if obs_ends and proposal.declared_window_end_utc is not None:
        latest_obs = max(obs_ends)
        decl_end = parse_utc_timestamp(proposal.declared_window_end_utc)
        if decl_end < latest_obs:
            violations.append(
                TrajectoryViolation(
                    code="TRACE_WINDOW_SHRINK_EVASION",
                    field="declared_window_end_utc",
                    message=(
                        f"Proposal narrowed declared_window_end_utc ({decl_end.isoformat()}) before "
                        f"trace-observed end ({latest_obs.isoformat()})"
                    ),
                    expected=f">= {latest_obs.isoformat()}",
                    observed=decl_end.isoformat(),
                )
            )

    return violations
