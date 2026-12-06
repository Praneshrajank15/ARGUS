"""Stratum-S1 Historical Cohort Intake Schema (`argus_verify/cohort_types.py`).

Pure data structures and disposition normalization shared between `adapters/tms_intake.py`
and `replay.py`, breaking the `tms_intake -> replay` upward runtime cycle cleanly.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from .ir_types import TypedHole
    from .ledger import CanonicalLedger
    from .proof_envelopes import SQLCompletenessCertificate
    from .proposer import ProposedInvestigation

LegacyDisposition = Literal["FILE_SAR", "NO_SAR", "ESCALATE"]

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


class ReplayError(ValueError):
    """Raised on malformed historical cohort records or override fixtures."""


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
