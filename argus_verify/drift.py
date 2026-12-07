"""Deterministic Epistemic Drift, Stablecoin De-Peg & Horizon Forecast Sensor (`argus_verify/drift.py`).

Enables `argus-verify` to detect when the external financial, adversarial, or regulatory world has
moved underneath a static `BankPolicyPack` at `$0.00` runtime LLM tokens and `0` extra dependencies:
  1. **Implied FX De-Peg & Stale Rate Sensor (`FX_IMPLIED_DEPEG_OR_STALE_RATE`):** Compares exact
     implied settlement FX ratios on conserved `FX_CONVERSION` ledger pairs against pinned
     `BankPolicyPack.fx_rates_to_usd` (strict `2%` de-peg bound for USD payment stablecoins
     `USDC`/`PYUSD`/`USDP`/`USDT`; configurable `5%` bound for fiat/crypto tickers).
  2. **Adversarial Near-Miss / Smurfing Clustering (`NEAR_MISS_SMURFING_CONCENTRATION_SPIKE`):**
     Bins conserved `USD_EQUIV` ledger volumes into 5 exact-`Decimal` bands relative to the policy
     threshold (`<50%`, `[50%, 80%)`, `[80%, 95%)`, `[95%, 100%)`, `>=100%`) and fires when
     `[80%, 100%)` sub-threshold concentration spikes above bound (gated on `min_sample_size >= 10`
     to eliminate small-sample noise).
  3. **Population Stability Index (`POPULATION_DISTRIBUTION_DRIFT_PSI`) & Jensen-Shannon Divergence:**
     Measures distributional shift between baseline and current cohorts using exact binned shares.
  4. **MLRO Override Friction Monitor (`MLRO_OVERRIDE_DISAGREEMENT_SPIKE`):** Quantifies human MLRO
     disagreement rate with closed-form 95% Wilson Score Confidence Intervals (`FinCEN 91 FR 18704`).
  5. **Machine-Checked Forecast Horizon Registry (`audit_forecast_registry`):** Audits `FORECASTS.md`
     so every architectural/regulatory bet carries an epistemic label, concrete failure condition,
     and explicit `review_by_utc` date, firing `FORECAST_REVIEW_DUE` when a review deadline passes.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, localcontext
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from .federation import FederatedDirectoryProof, WitnessQuorumPolicy

from .canonical import (
    canonical_digest,
    decimal_string,
    parse_utc_timestamp,
    safe_existing_file,
    wilson_score_interval,
)
from .completeness import DEFAULT_FX_RATES_TO_USD, convert_amount_to_usd_exact
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope
from .ledger import CanonicalLedger
from .policy import BankPolicyPack

DRIFT_REPORT_VERSION = "argus-drift-telemetry-v1"
DRIFT_REPORT_DOMAIN = b"argus.telemetry.drift.v1"
DRIFT_REPORT_SIG_DOMAIN = b"argus.telemetry.drift.sig.v1"

FEDERATED_DRIFT_CONSENSUS_VERSION = "argus-federated-drift-consensus-v1"
FEDERATED_DRIFT_CONSENSUS_DOMAIN = b"argus.federation.drift_consensus.v1"
FEDERATED_DRIFT_CONSENSUS_SIG_DOMAIN = b"argus.federation.drift_consensus.sig.v1"

FederatedConsensusRegime = Literal[
    "ALIGNED_STABLE",
    "LOCAL_POLICY_MISCALIBRATION",
    "SYSTEMIC_SMURFING_WAVE",
    "SYSTEMIC_STABLECOIN_DEPEG",
]

USD_STABLECOIN_TICKERS: frozenset[str] = frozenset({"USDC", "PYUSD", "USDP", "USDT"})
VALID_EPISTEMIC_LABELS: frozenset[str] = frozenset({
    "ALREADY_TRUE",
    "TREND_WITH_EVIDENCE",
    "REASONED_BET",
    "PREFERENCE",
    "HYPE_REJECTED",
})
VALID_FORECAST_STATUSES: frozenset[str] = frozenset({
    "ACTIVE",
    "CONFIRMED",
    "FALSIFIED",
    "RETIRED",
})

_FORECAST_ID_RE = re.compile(r"^FC-[A-Z0-9_-]{2,32}$")
_FORECAST_JSON_BLOCK_RE = re.compile(
    r"<!--\s*ARGUS-FORECASTS-JSON-START\s*-->\s*```json\s*(.*?)\s*```\s*<!--\s*ARGUS-FORECASTS-JSON-END\s*-->",
    re.DOTALL,
)

BUCKET_NAMES: tuple[str, ...] = (
    "under_50pct",
    "band_50_to_80pct",
    "near_miss_80_to_95pct",
    "near_miss_95_to_100pct",
    "at_or_above_100pct",
)


def _fmt_4dp(value: float | Decimal) -> str:
    dec = value if isinstance(value, Decimal) else Decimal(str(value))
    return str(dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


@dataclass(frozen=True)
class DriftSignal:
    """Single deterministic early-warning drift or forecast-horizon signal."""

    code: str
    severity: Literal["WARN", "ALERT"]
    metric_name: str
    observed: str
    threshold: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "metric_name": self.metric_name,
            "observed": self.observed,
            "threshold": self.threshold,
            "message": self.message,
        }


@dataclass(frozen=True)
class ForecastEntry:
    """One dated, falsifiable architectural or regulatory forecast stored in `FORECASTS.md`."""

    forecast_id: str
    epistemic_label: str
    statement: str
    evidence: str
    failure_condition: str
    review_by_utc: str
    justified_change: str
    status: str

    def to_dict(self) -> dict[str, str]:
        return {
            "forecast_id": self.forecast_id,
            "epistemic_label": self.epistemic_label,
            "statement": self.statement,
            "evidence": self.evidence,
            "failure_condition": self.failure_condition,
            "review_by_utc": self.review_by_utc,
            "justified_change": self.justified_change,
            "status": self.status,
        }


@dataclass(frozen=True)
class ForecastRegistryAudit:
    """Audit result over `FORECASTS.md` validating schema discipline and checking review dates."""

    valid: bool
    as_of_utc: str
    total_forecasts: int
    active_count: int
    due_forecast_ids: tuple[str, ...]
    errors: tuple[str, ...]
    entries: tuple[ForecastEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "as_of_utc": self.as_of_utc,
            "total_forecasts": self.total_forecasts,
            "active_count": self.active_count,
            "due_forecast_ids": list(self.due_forecast_ids),
            "errors": list(self.errors),
            "entries": [e.to_dict() for e in self.entries],
        }


def audit_forecast_registry(
    forecasts_source: Path | str,
    *,
    as_of_utc: str | None = None,
) -> ForecastRegistryAudit:
    """Parse and validate `FORECASTS.md` (path or raw markdown text) and detect overdue active forecasts."""
    as_of_dt = parse_utc_timestamp(as_of_utc) if as_of_utc else datetime.now(UTC)
    as_of_iso = as_of_dt.isoformat().replace("+00:00", "Z")
    errors: list[str] = []

    if isinstance(forecasts_source, Path):
        resolved_fc = safe_existing_file(forecasts_source)
        if resolved_fc is None:
            return ForecastRegistryAudit(
                valid=False,
                as_of_utc=as_of_iso,
                total_forecasts=0,
                active_count=0,
                due_forecast_ids=(),
                errors=(f"FORECASTS.md not found: {forecasts_source}",),
                entries=(),
            )
        raw_text = resolved_fc.read_text(encoding="utf-8")
    else:
        resolved_fc = safe_existing_file(forecasts_source)
        raw_text = resolved_fc.read_text(encoding="utf-8") if resolved_fc is not None else forecasts_source

    match = _FORECAST_JSON_BLOCK_RE.search(raw_text)
    if match is None:
        return ForecastRegistryAudit(
            valid=False,
            as_of_utc=as_of_iso,
            total_forecasts=0,
            active_count=0,
            due_forecast_ids=(),
            errors=("FORECASTS.md missing machine-readable <!-- ARGUS-FORECASTS-JSON-START --> block",),
            entries=(),
        )

    try:
        parsed = json.loads(match.group(1))
    except Exception as exc:
        return ForecastRegistryAudit(
            valid=False,
            as_of_utc=as_of_iso,
            total_forecasts=0,
            active_count=0,
            due_forecast_ids=(),
            errors=(f"Malformed JSON in FORECASTS.md registry block: {exc}",),
            entries=(),
        )

    if not isinstance(parsed, list) or not parsed:
        return ForecastRegistryAudit(
            valid=False,
            as_of_utc=as_of_iso,
            total_forecasts=0,
            active_count=0,
            due_forecast_ids=(),
            errors=("FORECASTS.md registry JSON must be a non-empty list of forecast entries",),
            entries=(),
        )

    seen_ids: set[str] = set()
    entries: list[ForecastEntry] = []
    due_ids: list[str] = []
    active_count = 0
    for idx, item in enumerate(parsed):
        if not isinstance(item, Mapping):
            errors.append(f"Forecast entry[{idx}] must be a JSON object")
            continue
        fid = str(item.get("forecast_id") or "").strip()
        label = str(item.get("epistemic_label") or "").strip()
        stmt = str(item.get("statement") or "").strip()
        evid = str(item.get("evidence") or "").strip()
        fail_cond = str(item.get("failure_condition") or "").strip()
        rev_raw = str(item.get("review_by_utc") or "").strip()
        just = str(item.get("justified_change") or "").strip()
        status = str(item.get("status") or "").strip()

        if not _FORECAST_ID_RE.fullmatch(fid):
            errors.append(f"Forecast entry[{idx}] has invalid forecast_id {fid!r}")
        elif fid in seen_ids:
            errors.append(f"Duplicate forecast_id in FORECASTS.md: {fid!r}")
        seen_ids.add(fid)

        if label not in VALID_EPISTEMIC_LABELS:
            errors.append(f"Forecast {fid!r} has invalid epistemic_label {label!r}")
        if status not in VALID_FORECAST_STATUSES:
            errors.append(f"Forecast {fid!r} has invalid status {status!r}")
        for fname, fval in (
            ("statement", stmt),
            ("evidence", evid),
            ("failure_condition", fail_cond),
            ("justified_change", just),
        ):
            if len(fval) < 10:
                errors.append(f"Forecast {fid!r} field '{fname}' must be substantive (>=10 chars)")

        try:
            rev_dt = parse_utc_timestamp(rev_raw)
            rev_iso = rev_dt.isoformat().replace("+00:00", "Z")
        except Exception:
            errors.append(f"Forecast {fid!r} has invalid ISO-8601 review_by_utc: {rev_raw!r}")
            rev_dt = None
            rev_iso = rev_raw

        if status == "ACTIVE":
            active_count += 1
            if rev_dt is not None and as_of_dt >= rev_dt:
                due_ids.append(fid)

        entries.append(
            ForecastEntry(
                forecast_id=fid,
                epistemic_label=label,
                statement=stmt,
                evidence=evid,
                failure_condition=fail_cond,
                review_by_utc=rev_iso,
                justified_change=just,
                status=status,
            )
        )

    return ForecastRegistryAudit(
        valid=len(errors) == 0,
        as_of_utc=as_of_iso,
        total_forecasts=len(entries),
        active_count=active_count,
        due_forecast_ids=tuple(sorted(due_ids)),
        errors=tuple(errors),
        entries=tuple(entries),
    )


def _bin_ledger_amounts_exact(
    ledger: CanonicalLedger,
    *,
    threshold_usd: Decimal,
    fx_rates_to_usd: Mapping[str, str],
) -> tuple[dict[str, int], int]:
    counts: dict[str, int] = {name: 0 for name in BUCKET_NAMES}
    total = 0
    b50 = threshold_usd * Decimal("0.50")
    b80 = threshold_usd * Decimal("0.80")
    b95 = threshold_usd * Decimal("0.95")

    for tx_id, tx in sorted(ledger.transactions.items()):
        elig, _ = ledger.eligibility(tx_id)
        if not elig or tx.event_type == "REVERSAL":
            continue
        net_amt = ledger.net_amount(tx_id)
        if net_amt <= 0:
            continue
        usd_eq = convert_amount_to_usd_exact(net_amt, tx.currency, fx_rates_to_usd)
        if usd_eq is None:
            continue
        total += 1
        if usd_eq < b50:
            counts["under_50pct"] += 1
        elif usd_eq < b80:
            counts["band_50_to_80pct"] += 1
        elif usd_eq < b95:
            counts["near_miss_80_to_95pct"] += 1
        elif usd_eq < threshold_usd:
            counts["near_miss_95_to_100pct"] += 1
        else:
            counts["at_or_above_100pct"] += 1
    return counts, total


def compute_psi_and_jsd(
    baseline_counts: Mapping[str, int],
    current_counts: Mapping[str, int],
) -> tuple[str, str]:
    """Compute smoothed Population Stability Index (PSI) and base-2 Jensen-Shannon Divergence (JSD)."""
    base_tot = sum(int(baseline_counts.get(k, 0)) for k in BUCKET_NAMES)
    curr_tot = sum(int(current_counts.get(k, 0)) for k in BUCKET_NAMES)
    if base_tot <= 0 or curr_tot <= 0:
        return "0.0000", "0.0000"
    eps = 1e-6
    p_raw = [max(eps, float(current_counts.get(k, 0)) / float(curr_tot)) for k in BUCKET_NAMES]
    q_raw = [max(eps, float(baseline_counts.get(k, 0)) / float(base_tot)) for k in BUCKET_NAMES]
    p_sum, q_sum = sum(p_raw), sum(q_raw)
    p = [x / p_sum for x in p_raw]
    q = [x / q_sum for x in q_raw]
    psi = sum((pi - qi) * math.log(pi / qi) for pi, qi in zip(p, q, strict=True))
    m = [0.5 * (pi + qi) for pi, qi in zip(p, q, strict=True)]
    jsd = 0.5 * sum(pi * math.log2(pi / mi) for pi, mi in zip(p, m, strict=True)) + 0.5 * sum(
        qi * math.log2(qi / mi) for qi, mi in zip(q, m, strict=True)
    )
    return _fmt_4dp(max(0.0, psi)), _fmt_4dp(min(1.0, max(0.0, jsd)))


@dataclass(frozen=True)
class OperationalDriftReport:
    """Cryptographically verifiable operational drift, de-peg & forecast horizon telemetry report."""

    report_version: str
    evaluated_at_utc: str
    status: Literal["NOMINAL", "DRIFT_DETECTED"]
    ledger_digest: str
    policy_digest: str | None
    threshold_usd: str
    eligible_transfer_count: int
    bucket_counts: dict[str, int]
    near_miss_share: str
    psi_score: str | None
    jsd_score: str | None
    max_fx_divergence_ratio: str
    override_rate: str | None
    override_wilson_95: tuple[str, str] | None
    forecast_due_ids: tuple[str, ...]
    signals: tuple[DriftSignal, ...]
    report_digest: str
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "report_version": self.report_version,
            "evaluated_at_utc": self.evaluated_at_utc,
            "status": self.status,
            "ledger_digest": self.ledger_digest,
            "policy_digest": self.policy_digest,
            "threshold_usd": self.threshold_usd,
            "eligible_transfer_count": self.eligible_transfer_count,
            "bucket_counts": dict(self.bucket_counts),
            "near_miss_share": self.near_miss_share,
            "psi_score": self.psi_score,
            "jsd_score": self.jsd_score,
            "max_fx_divergence_ratio": self.max_fx_divergence_ratio,
            "override_rate": self.override_rate,
            "override_wilson_95": list(self.override_wilson_95) if self.override_wilson_95 is not None else None,
            "forecast_due_ids": list(self.forecast_due_ids),
            "signals": [s.to_dict() for s in self.signals],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["report_digest"] = self.report_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out


def evaluate_operational_drift(
    ledger: CanonicalLedger,
    *,
    policy_pack: BankPolicyPack | None = None,
    baseline_ledger: CanonicalLedger | None = None,
    threshold_usd: str | Decimal = Decimal("10000"),
    min_sample_size: int = 10,
    max_near_miss_share: Decimal = Decimal("0.35"),
    psi_alert_threshold: Decimal = Decimal("0.25"),
    max_fx_divergence_ratio: Decimal = Decimal("0.05"),
    max_stablecoin_depeg_ratio: Decimal = Decimal("0.02"),
    mlro_override_count: int | None = None,
    total_reviewed_cases: int | None = None,
    max_override_rate: Decimal = Decimal("0.15"),
    forecasts_source: Path | str | None = None,
    evaluated_at_utc: str | None = None,
    signer: AnySigner | None = None,
) -> OperationalDriftReport:
    """Evaluate FX de-peg, adversarial near-miss clustering, PSI drift, MLRO override friction & forecast horizon."""
    ts_dt = parse_utc_timestamp(evaluated_at_utc) if evaluated_at_utc else datetime.now(UTC)
    ts_iso = ts_dt.isoformat().replace("+00:00", "Z")
    thresh = threshold_usd if isinstance(threshold_usd, Decimal) else Decimal(str(threshold_usd))
    if not thresh.is_finite() or thresh <= 0:
        raise ValueError(f"threshold_usd must be positive, got {threshold_usd!r}")

    fx_rates: Mapping[str, str] = (
        policy_pack.fx_rates_to_usd if policy_pack is not None else DEFAULT_FX_RATES_TO_USD
    )
    signals: list[DriftSignal] = []

    # 1. Implied FX De-Peg & Policy Rate Staleness Detection on Conserved FX_CONVERSION Legs
    worst_fx_div = Decimal("0")
    for tx_id, tx in sorted(ledger.transactions.items()):
        elig, _ = ledger.eligibility(tx_id)
        if not elig or tx.event_type != "FX_CONVERSION":
            continue
        if not tx.fx_counter_currency or not tx.fx_counter_amount:
            continue
        c1 = tx.currency.strip().upper()
        c2 = tx.fx_counter_currency.strip().upper()
        a1 = ledger.net_amount(tx_id)
        a2 = ledger.net_counter_amount(tx_id)
        if a1 <= 0 or a2 is None or a2 <= 0 or c1 == c2:
            continue
        if c1 not in fx_rates or c2 not in fx_rates:
            continue
        r1 = Decimal(str(fx_rates[c1]))
        r2 = Decimal(str(fx_rates[c2]))
        if r1 <= 0 or r2 <= 0:
            continue
        with localcontext() as ctx:
            ctx.prec = 48
            # Conserved economic ratio: expected (a2 / a1) == (r1 / r2)
            expected_ratio = r1 / r2
            observed_ratio = a2 / a1
            rel_div = abs(observed_ratio - expected_ratio) / expected_ratio
        if rel_div > worst_fx_div:
            worst_fx_div = rel_div
        is_stable_pair = (c1 in USD_STABLECOIN_TICKERS and c2 == "USD") or (
            c2 in USD_STABLECOIN_TICKERS and c1 == "USD"
        )
        bound = max_stablecoin_depeg_ratio if is_stable_pair else max_fx_divergence_ratio
        if rel_div > bound:
            signals.append(
                DriftSignal(
                    code="FX_IMPLIED_DEPEG_OR_STALE_RATE",
                    severity="ALERT",
                    metric_name=f"fx_divergence:{c1}->{c2}:{tx_id}",
                    observed=_fmt_4dp(rel_div),
                    threshold=_fmt_4dp(bound),
                    message=(
                        f"Conserved FX_CONVERSION '{tx_id}' ({c1}->{c2}) implies rate divergence "
                        f"{_fmt_4dp(rel_div)} exceeding {'stablecoin de-peg' if is_stable_pair else 'FX staleness'} "
                        f"limit {_fmt_4dp(bound)}"
                    ),
                )
            )

    # 2. Exact-Decimal Threshold-Relative Binning & Adversarial Near-Miss Clustering
    curr_counts, curr_total = _bin_ledger_amounts_exact(ledger, threshold_usd=thresh, fx_rates_to_usd=fx_rates)
    near_miss_cnt = curr_counts["near_miss_80_to_95pct"] + curr_counts["near_miss_95_to_100pct"]
    near_miss_share_dec = (
        Decimal(near_miss_cnt) / Decimal(curr_total) if curr_total > 0 else Decimal("0")
    )
    near_miss_share_str = _fmt_4dp(near_miss_share_dec)
    if curr_total >= min_sample_size and near_miss_share_dec >= max_near_miss_share:
        signals.append(
            DriftSignal(
                code="NEAR_MISS_SMURFING_CONCENTRATION_SPIKE",
                severity="ALERT",
                metric_name="near_miss_80_to_100pct_share",
                observed=near_miss_share_str,
                threshold=_fmt_4dp(max_near_miss_share),
                message=(
                    f"{near_miss_cnt}/{curr_total} ({near_miss_share_str}) transfers clustered in [80%, 100%) "
                    f"below ${decimal_string(thresh)} threshold (potential threshold-gaming adaptation)"
                ),
            )
        )

    # 3. Baseline vs. Current Population Stability Index (PSI) & Jensen-Shannon Divergence
    psi_str: str | None = None
    jsd_str: str | None = None
    if baseline_ledger is not None:
        base_counts, base_total = _bin_ledger_amounts_exact(
            baseline_ledger, threshold_usd=thresh, fx_rates_to_usd=fx_rates
        )
        if base_total >= min_sample_size and curr_total >= min_sample_size:
            psi_str, jsd_str = compute_psi_and_jsd(base_counts, curr_counts)
            if Decimal(psi_str) >= psi_alert_threshold:
                signals.append(
                    DriftSignal(
                        code="POPULATION_DISTRIBUTION_DRIFT_PSI",
                        severity="ALERT",
                        metric_name="psi_threshold_buckets",
                        observed=psi_str,
                        threshold=_fmt_4dp(psi_alert_threshold),
                        message=(
                            f"Population Stability Index PSI={psi_str} (JSD={jsd_str}) across threshold buckets "
                            f"exceeds MRM alert limit {_fmt_4dp(psi_alert_threshold)}"
                        ),
                    )
                )

    # 4. MLRO Override Friction Signal (FinCEN 91 FR 18704)
    override_rate_str: str | None = None
    override_ci: tuple[str, str] | None = None
    if mlro_override_count is not None and total_reviewed_cases is not None and total_reviewed_cases > 0:
        if mlro_override_count < 0 or mlro_override_count > total_reviewed_cases:
            raise ValueError(
                f"Invalid mlro_override_count={mlro_override_count} for total_reviewed_cases={total_reviewed_cases}"
            )
        ov_dec = Decimal(mlro_override_count) / Decimal(total_reviewed_cases)
        override_rate_str = _fmt_4dp(ov_dec)
        override_ci = wilson_score_interval(mlro_override_count, total_reviewed_cases)
        if total_reviewed_cases >= min_sample_size and ov_dec >= max_override_rate:
            signals.append(
                DriftSignal(
                    code="MLRO_OVERRIDE_DISAGREEMENT_SPIKE",
                    severity="WARN",
                    metric_name="mlro_override_rate",
                    observed=override_rate_str,
                    threshold=_fmt_4dp(max_override_rate),
                    message=(
                        f"MLRO override rate {mlro_override_count}/{total_reviewed_cases} ({override_rate_str}, "
                        f"95% Wilson CI [{override_ci[0]}, {override_ci[1]}]) exceeds {_fmt_4dp(max_override_rate)}"
                    ),
                )
            )

    # 5. Machine-Checked FORECASTS.md Horizon Audit
    due_ids: tuple[str, ...] = ()
    if forecasts_source is not None:
        f_audit = audit_forecast_registry(forecasts_source, as_of_utc=ts_iso)
        due_ids = f_audit.due_forecast_ids
        if not f_audit.valid:
            signals.append(
                DriftSignal(
                    code="FORECAST_REGISTRY_INVALID",
                    severity="ALERT",
                    metric_name="forecasts_registry_schema",
                    observed=str(len(f_audit.errors)),
                    threshold="0",
                    message=f"FORECASTS.md failed schema validation: {'; '.join(f_audit.errors[:3])}",
                )
            )
        if due_ids:
            signals.append(
                DriftSignal(
                    code="FORECAST_REVIEW_DUE",
                    severity="WARN",
                    metric_name="overdue_active_forecasts",
                    observed=",".join(due_ids),
                    threshold="0",
                    message=f"{len(due_ids)} active forecast(s) reached review_by_utc as of {ts_iso}: {', '.join(due_ids)}",
                )
            )

    status: Literal["NOMINAL", "DRIFT_DETECTED"] = "NOMINAL" if not signals else "DRIFT_DETECTED"
    led_digest = ledger.ledger_digest()
    pol_digest = policy_pack.policy_digest() if policy_pack is not None else None
    body: dict[str, Any] = {
        "report_version": DRIFT_REPORT_VERSION,
        "evaluated_at_utc": ts_iso,
        "status": status,
        "ledger_digest": led_digest,
        "policy_digest": pol_digest,
        "threshold_usd": decimal_string(thresh),
        "eligible_transfer_count": curr_total,
        "bucket_counts": dict(curr_counts),
        "near_miss_share": near_miss_share_str,
        "psi_score": psi_str,
        "jsd_score": jsd_str,
        "max_fx_divergence_ratio": _fmt_4dp(worst_fx_div),
        "override_rate": override_rate_str,
        "override_wilson_95": list(override_ci) if override_ci is not None else None,
        "forecast_due_ids": list(due_ids),
        "signals": [s.to_dict() for s in signals],
    }
    report_digest = canonical_digest(body, domain=DRIFT_REPORT_DOMAIN)
    sig_env: dict[str, str] | None = (
        serialize_signature_envelope(signer, DRIFT_REPORT_SIG_DOMAIN, report_digest)
        if signer is not None
        else None
    )
    return OperationalDriftReport(
        report_version=DRIFT_REPORT_VERSION,
        evaluated_at_utc=ts_iso,
        status=status,
        ledger_digest=led_digest,
        policy_digest=pol_digest,
        threshold_usd=decimal_string(thresh),
        eligible_transfer_count=curr_total,
        bucket_counts=dict(curr_counts),
        near_miss_share=near_miss_share_str,
        psi_score=psi_str,
        jsd_score=jsd_str,
        max_fx_divergence_ratio=_fmt_4dp(worst_fx_div),
        override_rate=override_rate_str,
        override_wilson_95=override_ci,
        forecast_due_ids=due_ids,
        signals=tuple(signals),
        report_digest=report_digest,
        signature=sig_env,
    )


def verify_operational_drift_report(
    report: OperationalDriftReport | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify RFC-8785 digest, status parity, and optional signature of an OperationalDriftReport."""
    errors: list[str] = []
    if isinstance(report, OperationalDriftReport):
        body = report.body_dict()
        claimed = report.report_digest
        sig = report.signature
    elif isinstance(report, Mapping):
        body = {k: v for k, v in report.items() if k not in ("report_digest", "signature")}
        claimed = str(report.get("report_digest") or "")
        raw_sig = report.get("signature")
        sig = dict(raw_sig) if isinstance(raw_sig, Mapping) else None
    else:
        return False, ["OperationalDriftReport must be an object or mapping"]
    if body.get("report_version") != DRIFT_REPORT_VERSION:
        errors.append(f"Unsupported OperationalDriftReport version {body.get('report_version')!r}")
    recomputed = canonical_digest(body, domain=DRIFT_REPORT_DOMAIN)
    if recomputed != claimed:
        errors.append("OperationalDriftReport digest mismatch")
    sigs = body.get("signals")
    if isinstance(sigs, list):
        expected_status = "NOMINAL" if len(sigs) == 0 else "DRIFT_DETECTED"
        if body.get("status") != expected_status:
            errors.append(f"OperationalDriftReport status {body.get('status')!r} contradicts signal count ({len(sigs)})")
    if sig is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed OperationalDriftReport")
        else:
            ok_s, err_s = verify_any_signature_envelope(
                public_key_pem,
                DRIFT_REPORT_SIG_DOMAIN,
                recomputed,
                sig,
            )
            if not ok_s or sig.get("signed_digest") != recomputed:
                errors.append(f"OperationalDriftReport signature invalid: {err_s or 'signed_digest mismatch'}")
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied, but OperationalDriftReport is unsigned")
    return len(errors) == 0, errors


def validate_forecasts_markdown_text(raw_text: str) -> list[str]:
    """Fast static schema validator for `FORECASTS.md` (invoked by pre-commit guardrail)."""
    audit = audit_forecast_registry(raw_text, as_of_utc="2026-01-01T00:00:00Z")
    return list(audit.errors)


def load_default_forecasts_path(repo_root: Path | None = None) -> Path:
    root = repo_root if repo_root is not None else Path(__file__).resolve().parent.parent
    return root / "FORECASTS.md"


# ── Post-TMNL Offline Federated Drift & Typology Consensus ───────────────────


@dataclass(frozen=True)
class FederatedDriftConsensusReport:
    """Offline consensus report comparing local drift against quorum-verified zero-PII peer telemetry."""

    report_version: str
    evaluated_at_utc: str
    local_institution_id: str
    local_report_digest: str
    peer_institution_count: int
    verified_peer_institution_ids: tuple[str, ...]
    min_k_anonymity_enforced: int
    local_near_miss_share: str
    peer_median_near_miss_share: str
    local_max_fx_divergence: str
    peer_median_fx_divergence: str
    local_vs_peer_jsd: str
    peer_median_bucket_shares: dict[str, str]
    regime: FederatedConsensusRegime
    signals: tuple[DriftSignal, ...]
    report_digest: str
    signature: dict[str, str] | None = None

    def body_dict(self) -> dict[str, Any]:
        return {
            "report_version": self.report_version,
            "evaluated_at_utc": self.evaluated_at_utc,
            "local_institution_id": self.local_institution_id,
            "local_report_digest": self.local_report_digest,
            "peer_institution_count": self.peer_institution_count,
            "verified_peer_institution_ids": list(self.verified_peer_institution_ids),
            "min_k_anonymity_enforced": self.min_k_anonymity_enforced,
            "local_near_miss_share": self.local_near_miss_share,
            "peer_median_near_miss_share": self.peer_median_near_miss_share,
            "local_max_fx_divergence": self.local_max_fx_divergence,
            "peer_median_fx_divergence": self.peer_median_fx_divergence,
            "local_vs_peer_jsd": self.local_vs_peer_jsd,
            "peer_median_bucket_shares": {k: self.peer_median_bucket_shares[k] for k in BUCKET_NAMES},
            "regime": self.regime,
            "signals": [s.to_dict() for s in self.signals],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["report_digest"] = self.report_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        return out


def _decimal_median(values: Sequence[Decimal]) -> Decimal:
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / Decimal("2")


def _compute_share_jsd(p_shares: Mapping[str, Decimal], q_shares: Mapping[str, Decimal]) -> Decimal:
    eps = 1e-6
    p_raw = [max(eps, float(p_shares[k])) for k in BUCKET_NAMES]
    q_raw = [max(eps, float(q_shares[k])) for k in BUCKET_NAMES]
    p_sum = sum(p_raw)
    q_sum = sum(q_raw)
    p = [x / p_sum for x in p_raw]
    q = [x / q_sum for x in q_raw]
    jsd = 0.0
    for pi, qi in zip(p, q, strict=True):
        m = 0.5 * (pi + qi)
        jsd += 0.5 * (pi * math.log2(pi / m) + qi * math.log2(qi / m))
    return Decimal(_fmt_4dp(max(0.0, jsd)))


def evaluate_federated_drift_consensus(
    local_report: OperationalDriftReport,
    peer_directory_proofs: Sequence[FederatedDirectoryProof | Mapping[str, Any]],
    *,
    local_institution_id: str,
    expected_quorum_policy: WitnessQuorumPolicy,
    expected_log_public_key_pem: bytes,
    min_peer_institutions: int = 3,
    min_k_anonymity: int = 25,
    near_miss_wave_threshold: Decimal = Decimal("0.35"),
    stablecoin_depeg_threshold: Decimal = Decimal("0.02"),
    jsd_miscalibration_threshold: Decimal = Decimal("0.10"),
    min_tree_size: int = 0,
    signer: AnySigner | None = None,
    evaluated_at_utc: str | None = None,
) -> FederatedDriftConsensusReport:
    """Compare local operational drift against >=min_peer_institutions quorum-verified zero-PII peer snapshots."""
    from .federation import (
        FederatedDirectoryProof,
        FederationError,
        FederationPrivacyError,
        ZeroPiiDriftTelemetryPayload,
        extract_public_key_spki_hashes,
        verify_federated_directory_proof,
        verify_zero_pii_drift_telemetry_payload,
    )

    local_inst = local_institution_id.strip()
    if not local_inst:
        raise ValueError("evaluate_federated_drift_consensus requires non-empty local_institution_id")
    if min_peer_institutions < 1:
        raise ValueError("min_peer_institutions must be >= 1")

    ts_dt = parse_utc_timestamp(evaluated_at_utc) if evaluated_at_utc else datetime.now(UTC)
    ts_iso = ts_dt.isoformat().replace("+00:00", "Z")

    verified_peers: list[ZeroPiiDriftTelemetryPayload] = []
    seen_inst_ids: set[str] = {local_inst}
    seen_spki_hashes: set[str] = set()

    for idx, raw_proof in enumerate(peer_directory_proofs):
        proof_obj = (
            raw_proof
            if isinstance(raw_proof, FederatedDirectoryProof)
            else FederatedDirectoryProof.from_dict(raw_proof)
        )
        # Mandatory witness-quorum & head-leaf verification on every peer directory proof (M262 target)
        ok_dp, dp_errs = verify_federated_directory_proof(
            proof_obj,
            expected_quorum_policy=expected_quorum_policy,
            expected_log_public_key_pem=expected_log_public_key_pem,
            min_tree_size=min_tree_size,
        )
        if not ok_dp:
            raise FederationError(
                f"Peer directory proof[{idx}] failed offline witness-quorum verification: {'; '.join(dp_errs)}"
            )
        if proof_obj.entry_leaf.get("entry_type") != "PUBLISH_ZERO_PII_DRIFT_TELEMETRY":
            raise FederationError(
                f"Peer directory proof[{idx}] entry_type must be PUBLISH_ZERO_PII_DRIFT_TELEMETRY, "
                f"got {proof_obj.entry_leaf.get('entry_type')!r}"
            )
        payload_raw = proof_obj.entry_leaf.get("payload")
        if not isinstance(payload_raw, Mapping):
            raise FederationError(f"Peer directory proof[{idx}] missing payload")

        ok_tel, tel_errs = verify_zero_pii_drift_telemetry_payload(
            payload_raw,
            min_k_anonymity=min_k_anonymity,
        )
        if not ok_tel:
            raise FederationPrivacyError(
                f"Peer directory proof[{idx}] failed zero-PII/k-anonymity check: {'; '.join(tel_errs)}"
            )
        peer_tel = ZeroPiiDriftTelemetryPayload.from_dict(payload_raw)
        if peer_tel.institution_id in seen_inst_ids:
            raise FederationError(
                f"Duplicate or self-referenced peer institution_id rejected (anti-Sybil): {peer_tel.institution_id!r}"
            )
        peer_spkis = extract_public_key_spki_hashes(peer_tel.publisher_public_key_pem.encode("utf-8"))
        if peer_spkis & seen_spki_hashes:
            raise FederationError(
                f"Sybil peer key reuse rejected across federated drift consensus: {peer_tel.institution_id!r}"
            )
        seen_inst_ids.add(peer_tel.institution_id)
        seen_spki_hashes.update(peer_spkis)
        verified_peers.append(peer_tel)

    if len(verified_peers) < min_peer_institutions:
        raise FederationError(
            f"Insufficient distinct quorum-verified peers ({len(verified_peers)} < {min_peer_institutions})"
        )

    # Local normalized shares
    local_tot = max(1, sum(int(local_report.bucket_counts.get(k, 0)) for k in BUCKET_NAMES))
    local_shares: dict[str, Decimal] = {
        k: Decimal(int(local_report.bucket_counts.get(k, 0))) / Decimal(local_tot)
        for k in BUCKET_NAMES
    }
    local_nm = Decimal(local_report.near_miss_share)
    local_fx = Decimal(local_report.max_fx_divergence_ratio)

    # Peer median shares (normalized to sum=1.0000) & medians
    raw_peer_med: dict[str, Decimal] = {
        k: _decimal_median([Decimal(p.bucket_shares[k]) for p in verified_peers])
        for k in BUCKET_NAMES
    }
    med_sum = sum(raw_peer_med.values(), Decimal("0"))
    if med_sum <= 0:
        peer_med_shares = {k: Decimal("0.2000") for k in BUCKET_NAMES}
    else:
        peer_med_shares = {
            k: Decimal(_fmt_4dp(raw_peer_med[k] / med_sum))
            for k in BUCKET_NAMES
        }

    peer_nm_med = _decimal_median(
        [
            Decimal(p.bucket_shares["near_miss_80_to_95pct"])
            + Decimal(p.bucket_shares["near_miss_95_to_100pct"])
            for p in verified_peers
        ]
    )
    peer_fx_med = _decimal_median([Decimal(p.max_fx_divergence_ratio) for p in verified_peers])
    jsd_val = _compute_share_jsd(local_shares, peer_med_shares)

    signals: list[DriftSignal] = []
    regime: FederatedConsensusRegime = "ALIGNED_STABLE"

    if peer_fx_med >= stablecoin_depeg_threshold and local_fx >= stablecoin_depeg_threshold:
        regime = "SYSTEMIC_STABLECOIN_DEPEG"
        signals.append(
            DriftSignal(
                code="SYSTEMIC_STABLECOIN_DEPEG_CORROBORATED",
                severity="ALERT",
                metric_name="peer_median_fx_divergence",
                observed=_fmt_4dp(peer_fx_med),
                threshold=_fmt_4dp(stablecoin_depeg_threshold),
                message=(
                    f"Systemic FX/stablecoin de-peg corroborated across {len(verified_peers)} peers "
                    f"(local={_fmt_4dp(local_fx)}, peer_median={_fmt_4dp(peer_fx_med)})"
                ),
            )
        )
    elif peer_nm_med >= near_miss_wave_threshold and local_nm >= near_miss_wave_threshold:
        regime = "SYSTEMIC_SMURFING_WAVE"
        signals.append(
            DriftSignal(
                code="SYSTEMIC_MULTI_BANK_SMURFING_WAVE",
                severity="ALERT",
                metric_name="peer_median_near_miss_share",
                observed=_fmt_4dp(peer_nm_med),
                threshold=_fmt_4dp(near_miss_wave_threshold),
                message=(
                    f"Systemic multi-bank [80%, 100%) sub-threshold smurfing wave corroborated across "
                    f"{len(verified_peers)} peers (local={_fmt_4dp(local_nm)}, peer_median={_fmt_4dp(peer_nm_med)})"
                ),
            )
        )
    elif (local_nm >= near_miss_wave_threshold and peer_nm_med < near_miss_wave_threshold) or (
        jsd_val >= jsd_miscalibration_threshold
    ):
        regime = "LOCAL_POLICY_MISCALIBRATION"
        signals.append(
            DriftSignal(
                code="LOCAL_VS_PEER_POLICY_DIVERGENCE",
                severity="WARN",
                metric_name="local_vs_peer_jsd",
                observed=_fmt_4dp(jsd_val),
                threshold=_fmt_4dp(jsd_miscalibration_threshold),
                message=(
                    f"Local policy distribution diverges from {len(verified_peers)} calm peers "
                    f"(local_near_miss={_fmt_4dp(local_nm)}, peer_median={_fmt_4dp(peer_nm_med)}, JSD={_fmt_4dp(jsd_val)})"
                ),
            )
        )

    peer_ids = tuple(sorted(p.institution_id for p in verified_peers))
    peer_shares_str = {k: _fmt_4dp(peer_med_shares[k]) for k in BUCKET_NAMES}
    provisional = FederatedDriftConsensusReport(
        report_version=FEDERATED_DRIFT_CONSENSUS_VERSION,
        evaluated_at_utc=ts_iso,
        local_institution_id=local_inst,
        local_report_digest=local_report.report_digest,
        peer_institution_count=len(verified_peers),
        verified_peer_institution_ids=peer_ids,
        min_k_anonymity_enforced=min_k_anonymity,
        local_near_miss_share=_fmt_4dp(local_nm),
        peer_median_near_miss_share=_fmt_4dp(peer_nm_med),
        local_max_fx_divergence=_fmt_4dp(local_fx),
        peer_median_fx_divergence=_fmt_4dp(peer_fx_med),
        local_vs_peer_jsd=_fmt_4dp(jsd_val),
        peer_median_bucket_shares=peer_shares_str,
        regime=regime,
        signals=tuple(signals),
        report_digest="",
    )
    rep_digest = canonical_digest(provisional.body_dict(), domain=FEDERATED_DRIFT_CONSENSUS_DOMAIN)
    sig_env: dict[str, str] | None = (
        serialize_signature_envelope(signer, FEDERATED_DRIFT_CONSENSUS_SIG_DOMAIN, rep_digest)
        if signer is not None
        else None
    )
    return FederatedDriftConsensusReport(
        report_version=provisional.report_version,
        evaluated_at_utc=provisional.evaluated_at_utc,
        local_institution_id=provisional.local_institution_id,
        local_report_digest=provisional.local_report_digest,
        peer_institution_count=provisional.peer_institution_count,
        verified_peer_institution_ids=provisional.verified_peer_institution_ids,
        min_k_anonymity_enforced=provisional.min_k_anonymity_enforced,
        local_near_miss_share=provisional.local_near_miss_share,
        peer_median_near_miss_share=provisional.peer_median_near_miss_share,
        local_max_fx_divergence=provisional.local_max_fx_divergence,
        peer_median_fx_divergence=provisional.peer_median_fx_divergence,
        local_vs_peer_jsd=provisional.local_vs_peer_jsd,
        peer_median_bucket_shares=provisional.peer_median_bucket_shares,
        regime=provisional.regime,
        signals=provisional.signals,
        report_digest=rep_digest,
        signature=sig_env,
    )


def verify_federated_drift_consensus_report(
    report: FederatedDriftConsensusReport | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify RFC-8785 digest and optional signature of a FederatedDriftConsensusReport."""
    errors: list[str] = []
    if isinstance(report, FederatedDriftConsensusReport):
        body = report.body_dict()
        claimed = report.report_digest
        sig = report.signature
    elif isinstance(report, Mapping):
        body = {k: v for k, v in report.items() if k not in ("report_digest", "signature")}
        claimed = str(report.get("report_digest") or "")
        raw_sig = report.get("signature")
        sig = dict(raw_sig) if isinstance(raw_sig, Mapping) else None
    else:
        return False, ["FederatedDriftConsensusReport must be an object or mapping"]

    if body.get("report_version") != FEDERATED_DRIFT_CONSENSUS_VERSION:
        errors.append(
            f"Unsupported FederatedDriftConsensusReport version {body.get('report_version')!r}"
        )
    recomputed = canonical_digest(body, domain=FEDERATED_DRIFT_CONSENSUS_DOMAIN)
    if recomputed != claimed:
        errors.append("FederatedDriftConsensusReport digest mismatch")
    if sig is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed FederatedDriftConsensusReport")
        else:
            ok_s, err_s = verify_any_signature_envelope(
                public_key_pem,
                FEDERATED_DRIFT_CONSENSUS_SIG_DOMAIN,
                recomputed,
                sig,
            )
            if not ok_s or sig.get("signed_digest") != recomputed:
                errors.append(
                    f"FederatedDriftConsensusReport signature invalid: {err_s or 'signed_digest mismatch'}"
                )
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied, but FederatedDriftConsensusReport is unsigned")
    return len(errors) == 0, errors
