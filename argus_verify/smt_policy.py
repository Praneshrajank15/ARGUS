"""Optional Z3 Formal SMT Bank Policy Verification Engine (`argus-verify[smt]`).

Lazy-imports `z3` strictly on demand so core `argus-verify` runs with zero SMT dependency.
Compiles `BankPolicyPack` declarative ASTs into exact-integer quantifier-free linear integer
arithmetic (`QF_LIA`) with ZERO binary floating-point values (`z3.FP` is never used).

Hard Formal & Security Invariants:
  1. 3-Tier Deontic Lattice: `STATUTORY_FLOOR` > `AUTO_EXEMPT` > `MANDATORY_ESCALATE` in both
     runtime evaluation and semantic regression diffing:
       escalate_required <=> (OR STATUTORY_FLOOR) OR ((OR MANDATORY_ESCALATE) AND NOT (OR AUTO_EXEMPT)).
  2. Bidirectional 3-Disposition Gate:
       - `AUTO_DISPOSITION_NO_SAR` rejected (`SMT_POLICY_VIOLATION`) if escalation required or UBO witness found.
       - `SAR_ESCALATION_DRAFT` rejected (`UNGROUNDED_DEFENSIVE_SAR`) if zero effective escalation rules/witnesses
         trigger AND proposal carries no qualitative MLRO `TypedHole` (31 CFR 1020.320(a)(2) / 91 FR 18704).
       - `ESCALATE_HUMAN_REVIEW` permitted for human triage.
  3. Complete Semantic Policy Regression Diff: covers 3-tier rules, per-rule currencies, all extraction
     parameters, FX reference rates, entity/country exemption registries, and `UBOSubsetRule`s.
  4. Thread safety & Fail-Closed Guarantee: fresh isolated `z3.Context()`, deterministic `random_seed`,
     CPU-independent `rlimit`, wall-clock `timeout_ms`, and fail-closed `SMT_SOLVER_UNKNOWN_ESCALATE`.
  5. Exact Minimal UNSAT Cores (MUS): combines `core.minimize=True` with a background-axiom-aware
     bounded 1-pass deletion proof guaranteeing irreducibility.
"""
from __future__ import annotations

import importlib.util
import math
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from fractions import Fraction
from typing import Any

from .canonical import CanonicalError, decimal_string, exact_sum, parse_non_negative_money, parse_utc_timestamp
from .completeness import CompletenessReport, convert_amount_to_usd_exact
from .ledger import CanonicalLedger, TransactionRecord
from .policy import (
    ALL_POLICY_ATTRIBUTES,
    ALL_POLICY_METRICS,
    DECIMAL_METRICS,
    DECIMAL_SCALE,
    INTEGER_METRICS,
    AllOfExpr,
    AnyOfExpr,
    BankPolicyPack,
    EntityAttributePredicate,
    ImpliesExpr,
    MetricComparison,
    NotExpr,
    PolicyExpr,
    PolicyRule,
    RatioComparison,
    SubjectMetricSnapshot,
    UBOSubsetRule,
    _rules_for_currency_scope_exact,
    evaluate_policy_expr_exact,
    extract_subject_policy_metrics,
    resolve_ubo_cluster_accounts,
)
from .proposer import NoThresholdBreachClaim, ProposedInvestigation


class SMTUnavailableError(ImportError):
    """Raised when formal SMT verification is requested without `argus-verify[smt]` installed."""


def is_smt_available() -> bool:
    """Return True if optional `z3-solver` is importable in the current environment."""
    try:
        return importlib.util.find_spec("z3") is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


def _import_z3() -> Any:
    """Lazily import `z3` or raise actionable `SMTUnavailableError`."""
    try:
        import z3
    except ImportError as exc:
        raise SMTUnavailableError(
            "Optional Z3 SMT verification engine is not installed. "
            "Install it with: pip install 'argus-verify[smt]'"
        ) from exc
    return z3


@dataclass(frozen=True)
class SMTConfig:
    """Deterministic resource bounds and solver options for Z3 formal verification."""

    random_seed: int = 42
    rlimit: int = 2_000_000
    timeout_ms: int = 2_000
    minimize_core: bool = True
    exact_mus_check: bool = True
    max_subset_candidates: int = 64
    max_dfs_expansions: int = 10_000

    def __post_init__(self) -> None:
        if self.rlimit < 1:
            raise ValueError("SMTConfig.rlimit must be >= 1")
        if self.timeout_ms < 1:
            raise ValueError("SMTConfig.timeout_ms must be >= 1")
        if self.max_subset_candidates < 1 or self.max_subset_candidates > 256:
            raise ValueError("SMTConfig.max_subset_candidates must be in [1, 256]")


@dataclass(frozen=True)
class StaticPolicyFinding:
    """Single static verification finding (contradiction, statutory bypass, dead rule, or unknown)."""

    kind: str  # "CONTRADICTION" | "STATUTORY_FLOOR_BYPASS" | "DEAD_RULE" | "SMT_UNKNOWN"
    rule_ids: list[str]
    message: str
    counterexample: dict[str, Any] | None = None
    unsat_core: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": self.kind,
            "rule_ids": list(self.rule_ids),
            "message": self.message,
        }
        if self.counterexample is not None:
            out["counterexample"] = self.counterexample
        if self.unsat_core is not None:
            out["unsat_core"] = list(self.unsat_core)
        return out


@dataclass(frozen=True)
class StaticPolicyAuditReport:
    """Formal Z3 static audit of a `BankPolicyPack`."""

    passed: bool
    status: str  # "PASSED" | "FAILED" | "UNKNOWN_FAIL_CLOSED"
    policy_id: str
    policy_version: str
    policy_digest: str
    z3_version: str
    rules_checked: int
    floor_preserved_proof: bool
    contradictions: list[StaticPolicyFinding]
    statutory_floor_bypasses: list[StaticPolicyFinding]
    dead_rules: list[StaticPolicyFinding]
    unknown_checks: list[StaticPolicyFinding]
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "status": self.status,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "z3_version": self.z3_version,
            "rules_checked": self.rules_checked,
            "floor_preserved_proof": self.floor_preserved_proof,
            "contradictions": [f.to_dict() for f in self.contradictions],
            "statutory_floor_bypasses": [f.to_dict() for f in self.statutory_floor_bypasses],
            "dead_rules": [f.to_dict() for f in self.dead_rules],
            "unknown_checks": [f.to_dict() for f in self.unknown_checks],
            "duration_ms": round(self.duration_ms, 3),
        }


@dataclass(frozen=True)
class PolicyRegressionReport:
    """Formal equivalence and coverage-regression diff between two `BankPolicyPack` versions."""

    baseline_policy_id: str
    candidate_policy_id: str
    baseline_policy_digest: str
    candidate_policy_digest: str
    z3_version: str
    status: str  # "EQUIVALENT" | "STRICTER_ONLY" | "REGRESSION_DETECTED" | "UNKNOWN_FAIL_CLOSED"
    regression_detected: bool
    semantically_equivalent: bool
    relaxation_counterexample: dict[str, Any] | None
    tightening_witness: dict[str, Any] | None
    unknown_reason: str | None
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_policy_id": self.baseline_policy_id,
            "candidate_policy_id": self.candidate_policy_id,
            "baseline_policy_digest": self.baseline_policy_digest,
            "candidate_policy_digest": self.candidate_policy_digest,
            "z3_version": self.z3_version,
            "status": self.status,
            "regression_detected": self.regression_detected,
            "semantically_equivalent": self.semantically_equivalent,
            "relaxation_counterexample": self.relaxation_counterexample,
            "tightening_witness": self.tightening_witness,
            "unknown_reason": self.unknown_reason,
            "duration_ms": round(self.duration_ms, 3),
        }


@dataclass(frozen=True)
class SMTViolationSpec:
    """Structured violation emitted by Z3 formal policy verification."""

    code: str  # "SMT_POLICY_VIOLATION" | "UNGROUNDED_DEFENSIVE_SAR" | "SMT_SOLVER_UNKNOWN_ESCALATE"
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None
    unsat_core: list[str] = dc_field(default_factory=list)
    witness_event_ids: list[str] = dc_field(default_factory=list)
    rule_ids: list[str] = dc_field(default_factory=list)


@dataclass(frozen=True)
class SMTPolicyEvalResult:
    """Runtime Z3 formal policy verification outcome for a single proposal + ledger."""

    passed: bool
    status: str  # "SAT" | "UNSAT" | "WITNESS_VIOLATION" | "UNGROUNDED_DEFENSIVE_SAR" | "UNKNOWN_ESCALATE"
    policy_id: str
    policy_digest: str
    z3_version: str
    triggered_rule_ids: list[str]
    smt_unsat_core: list[str]
    smt_witness_event_ids: list[str]
    violations: list[SMTViolationSpec]
    duration_ms: float
    exempted_rule_ids: list[str] = dc_field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "status": self.status,
            "policy_id": self.policy_id,
            "policy_digest": self.policy_digest,
            "z3_version": self.z3_version,
            "triggered_rule_ids": list(self.triggered_rule_ids),
            "exempted_rule_ids": list(self.exempted_rule_ids),
            "smt_unsat_core": list(self.smt_unsat_core),
            "smt_witness_event_ids": list(self.smt_witness_event_ids),
            "violation_count": len(self.violations),
            "duration_ms": round(self.duration_ms, 3),
        }


# ─────────────────────────────────────────────────────────────────────────────
# Exact Fixed-Point Integer Encoding & Unified QF_LIA Compiler
# ─────────────────────────────────────────────────────────────────────────────


def _decimal_to_scaled_int(value: Decimal) -> int:
    """Convert a non-negative finite Decimal (<=10 fractional digits) to exact scaled int."""
    if not isinstance(value, Decimal) or not value.is_finite() or value < 0:
        raise CanonicalError(f"SMT encoding requires non-negative finite Decimal, got {value!r}")
    scaled = value * Decimal(DECIMAL_SCALE)
    if scaled != scaled.to_integral_value():
        raise CanonicalError(f"Decimal value {value!r} exceeds 10 fractional digits precision")
    return int(scaled)


def _scaled_int_to_decimal_str(raw: int) -> str:
    return decimal_string(Decimal(raw) / Decimal(DECIMAL_SCALE))


def _metric_value_to_int(metric: str, value: Decimal | int | str) -> int:
    if metric in INTEGER_METRICS:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        dec = parse_non_negative_money(str(value))
        if dec != dec.to_integral_value():
            raise CanonicalError(f"Integer metric '{metric}' cannot hold fractional value {value!r}")
        return int(dec)
    dec = value if isinstance(value, Decimal) else parse_non_negative_money(str(value))
    return _decimal_to_scaled_int(dec)


def _new_solver(z3: Any, ctx: Any, cfg: SMTConfig) -> Any:
    solver = z3.Solver(ctx=ctx)
    solver.set("random_seed", cfg.random_seed)
    solver.set("rlimit", cfg.rlimit)
    solver.set("timeout", cfg.timeout_ms)
    solver.set("unsat_core", True)
    if cfg.minimize_core:
        solver.set("core.minimize", True)
    return solver


@dataclass
class _SymbolicEnv:
    z3: Any
    ctx: Any
    metrics: dict[str, Any]
    attributes: dict[str, Any]

    @classmethod
    def create(cls, z3: Any, ctx: Any, *, prefix: str = "") -> _SymbolicEnv:
        mvars = {name: z3.Int(f"{prefix}m_{name}", ctx=ctx) for name in sorted(ALL_POLICY_METRICS)}
        avars = {name: z3.Bool(f"{prefix}a_{name}", ctx=ctx) for name in sorted(ALL_POLICY_ATTRIBUTES)}
        return cls(z3=z3, ctx=ctx, metrics=mvars, attributes=avars)


def _apply_cmp(lhs: Any, op: str, rhs: Any) -> Any:
    if op == ">":
        return lhs > rhs
    if op == ">=":
        return lhs >= rhs
    if op == "<":
        return lhs < rhs
    if op == "<=":
        return lhs <= rhs
    if op == "==":
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    raise ValueError(f"Unsupported comparison operator: {op!r}")


def _compile_expr(expr: PolicyExpr, env: _SymbolicEnv) -> Any:
    """Single unified compiler from PolicyExpr AST -> exact QF_LIA Z3 Boolean formula."""
    z3 = env.z3
    ctx = env.ctx

    if isinstance(expr, MetricComparison):
        var = env.metrics[expr.metric]
        const_int = _metric_value_to_int(expr.metric, expr.value)
        return _apply_cmp(var, expr.op, z3.IntVal(const_int, ctx=ctx))

    if isinstance(expr, RatioComparison):
        n_var = env.metrics[expr.numerator]
        d_var = env.metrics[expr.denominator]
        s_n = DECIMAL_SCALE if expr.numerator in DECIMAL_METRICS else 1
        s_d = DECIMAL_SCALE if expr.denominator in DECIMAL_METRICS else 1
        frac = Fraction(Decimal(expr.threshold))
        p_val, q_val = frac.numerator, frac.denominator
        lhs_coeff = q_val * s_d
        rhs_coeff = p_val * s_n
        g = math.gcd(lhs_coeff, rhs_coeff)
        if g > 1:
            lhs_coeff //= g
            rhs_coeff //= g
        min_den_int = _metric_value_to_int(expr.denominator, expr.min_denominator)
        return z3.And(
            d_var > z3.IntVal(0, ctx=ctx),
            d_var >= z3.IntVal(min_den_int, ctx=ctx),
            _apply_cmp(z3.IntVal(lhs_coeff, ctx=ctx) * n_var, expr.op, z3.IntVal(rhs_coeff, ctx=ctx) * d_var),
        )

    if isinstance(expr, EntityAttributePredicate):
        avar = env.attributes[expr.attribute]
        return avar if expr.expected else z3.Not(avar)

    if isinstance(expr, AllOfExpr):
        compiled = [_compile_expr(child, env) for child in expr.children]
        return compiled[0] if len(compiled) == 1 else z3.And(*compiled)

    if isinstance(expr, AnyOfExpr):
        compiled = [_compile_expr(child, env) for child in expr.children]
        return compiled[0] if len(compiled) == 1 else z3.Or(*compiled)

    if isinstance(expr, NotExpr):
        return z3.Not(_compile_expr(expr.child, env))

    if isinstance(expr, ImpliesExpr):
        return z3.Implies(_compile_expr(expr.antecedent, env), _compile_expr(expr.consequent, env))

    raise TypeError(f"Unsupported PolicyExpr node: {type(expr).__name__}")


def _domain_axioms(env: _SymbolicEnv, pack: BankPolicyPack) -> list[tuple[str, Any]]:
    """Exact linear accounting axioms holding for every valid CanonicalLedger subject snapshot."""
    z3 = env.z3
    ctx = env.ctx
    m = env.metrics
    a = env.attributes
    zero = z3.IntVal(0, ctx=ctx)
    one = z3.IntVal(1, ctx=ctx)
    s_min_int = z3.IntVal(_decimal_to_scaled_int(Decimal(pack.structuring_min_amount)), ctx=ctx)
    s_max_int = z3.IntVal(_decimal_to_scaled_int(Decimal(pack.structuring_max_amount)), ctx=ctx)

    axioms: list[tuple[str, Any]] = []
    for name in sorted(ALL_POLICY_METRICS):
        axioms.append((f"axiom:nonneg:{name}", m[name] >= zero))

    axioms.extend([
        ("axiom:inflow_le_volume", m["total_inflow"] <= m["total_volume"]),
        ("axiom:outflow_le_volume", m["total_outflow"] <= m["total_volume"]),
        ("axiom:volume_le_in_plus_out", m["total_volume"] <= m["total_inflow"] + m["total_outflow"]),
        ("axiom:max_tx_le_volume", m["max_tx_amount"] <= m["total_volume"]),
        ("axiom:single_tx_max_eq_volume", z3.Implies(m["tx_count"] == one, m["max_tx_amount"] == m["total_volume"])),
        ("axiom:tx_count_zero_iff_vol_zero", (m["tx_count"] == zero) == (m["total_volume"] == zero)),
        ("axiom:in_count_zero_iff_in_zero", (m["inflow_count"] == zero) == (m["total_inflow"] == zero)),
        ("axiom:out_count_zero_iff_out_zero", (m["outflow_count"] == zero) == (m["total_outflow"] == zero)),
        ("axiom:in_count_le_tx_count", m["inflow_count"] <= m["tx_count"]),
        ("axiom:out_count_le_tx_count", m["outflow_count"] <= m["tx_count"]),
        ("axiom:tx_count_le_in_plus_out", m["tx_count"] <= m["inflow_count"] + m["outflow_count"]),
        ("axiom:counterparties_le_tx_count", m["unique_counterparties"] <= m["tx_count"]),
        ("axiom:struct_vol_le_volume", m["rolling_48h_structuring_volume"] <= m["total_volume"]),
        ("axiom:struct_cnt_le_tx_count", m["rolling_48h_structuring_count"] <= m["tx_count"]),
        (
            "axiom:struct_vol_ge_cnt_times_min",
            m["rolling_48h_structuring_volume"] >= m["rolling_48h_structuring_count"] * s_min_int,
        ),
        (
            "axiom:struct_vol_le_cnt_times_max",
            m["rolling_48h_structuring_volume"] <= m["rolling_48h_structuring_count"] * s_max_int,
        ),
        ("axiom:ubo_vol_ge_volume", m["ubo_aggregated_volume"] >= m["total_volume"]),
        ("axiom:cash_le_volume", m["cash_volume"] <= m["total_volume"]),
        ("axiom:eft_vol_le_volume", m["eft_rail_volume"] <= m["total_volume"]),
        ("axiom:eft_cnt_le_tx_count", m["eft_rail_count"] <= m["tx_count"]),
        ("axiom:eft_cnt_zero_iff_vol_zero", (m["eft_rail_count"] == zero) == (m["eft_rail_volume"] == zero)),
        ("axiom:tx_ge_one_implies_cur_ge_one", z3.Implies(m["tx_count"] >= one, m["distinct_currencies"] >= one)),
        ("axiom:tx_zero_implies_cur_zero", z3.Implies(m["tx_count"] == zero, m["distinct_currencies"] == zero)),
        ("axiom:rapid_out_le_outflow", m["rapid_pass_through_outflow"] <= m["total_outflow"]),
        ("axiom:rapid_out_le_inflow", m["rapid_pass_through_outflow"] <= m["total_inflow"]),
        ("axiom:zero_inflow_zero_rapid", z3.Implies(m["total_inflow"] == zero, m["rapid_pass_through_outflow"] == zero)),
        ("axiom:zero_outflow_zero_rapid", z3.Implies(m["total_outflow"] == zero, m["rapid_pass_through_outflow"] == zero)),
        ("axiom:layering_vol_le_volume", m["layering_chain_volume"] <= m["total_volume"]),
        (
            "axiom:layering_hops_zero_iff_vol_zero",
            (m["layering_max_hops"] == zero) == (m["layering_chain_volume"] == zero),
        ),
        ("axiom:sg_vol_le_volume", m["scatter_gather_volume"] <= m["total_volume"]),
        (
            "axiom:sg_branches_zero_iff_vol_zero",
            (m["scatter_gather_branches"] == zero) == (m["scatter_gather_volume"] == zero),
        ),
        ("axiom:omitted_le_volume", m["omitted_volume"] <= m["total_volume"]),
        ("axiom:single_tx_zero_window", z3.Implies(m["tx_count"] <= one, m["window_hours"] == zero)),
        (
            "axiom:entity_type_exclusive",
            z3.Not(z3.And(a["is_business_entity"], a["is_person_entity"])),
        ),
    ])
    return axioms


def _decode_model(model: Any, env: _SymbolicEnv) -> dict[str, Any]:
    """Decode a Z3 model into exact plain Decimal strings, integers, and booleans (zero floats)."""
    metrics_out: dict[str, Any] = {}
    for name in sorted(ALL_POLICY_METRICS):
        val = model.eval(env.metrics[name], model_completion=True)
        iv = val.as_long()
        if iv != 0 or name in ("total_volume", "total_inflow", "total_outflow", "tx_count"):
            metrics_out[name] = _scaled_int_to_decimal_str(iv) if name in DECIMAL_METRICS else iv
    attrs_out: dict[str, bool] = {}
    for name in sorted(ALL_POLICY_ATTRIBUTES):
        bval = model.eval(env.attributes[name], model_completion=True)
        if str(bval) == "True":
            attrs_out[name] = True
    return {"metrics": metrics_out, "attributes": attrs_out}


def _minimize_unsat_core_exact(
    z3: Any,
    tracked_formulas: dict[str, Any],
    initial_core: list[str],
    cfg: SMTConfig,
    ctx: Any,
    *,
    background_axioms: list[Any] | None = None,
) -> list[str]:
    """Bounded 1-pass deletion check proving returned UNSAT core is an irreducible MUS."""
    core = sorted(set(initial_core))
    if not cfg.exact_mus_check or len(core) <= 1 or len(core) > 32:
        return core

    reduced = list(core)
    for label in list(core):
        candidate = [c for c in reduced if c != label]
        if not candidate:
            continue
        probe = _new_solver(z3, ctx, cfg)
        for bg in background_axioms or ():
            probe.add(bg)
        for c in candidate:
            if c in tracked_formulas:
                probe.add(tracked_formulas[c])
        if probe.check() == z3.unsat:
            reduced = candidate
    return sorted(reduced)


# ─────────────────────────────────────────────────────────────────────────────
# Static Policy Pack Verification & Complete Semantic Regression Diff
# ─────────────────────────────────────────────────────────────────────────────


def _currencies_overlap(c1: str | None, c2: str | None) -> bool:
    return c1 is None or c2 is None or c1 == c2


def _rules_for_currency_scope(pack: BankPolicyPack, cur: str) -> list[PolicyRule]:
    """Return enabled PolicyRules applicable to snapshot `cur` under FX-aware currency scoping."""
    return _rules_for_currency_scope_exact(pack, cur)


def _compile_pack_escalation_formula(
    pack: BankPolicyPack,
    env: _SymbolicEnv,
    *,
    currency_scope: str | None = None,
) -> Any:
    """Compile exact 3-tier deontic lattice: `(OR STATUTORY_FLOOR) OR ((OR MANDATORY_ESCALATE) AND NOT (OR AUTO_EXEMPT))`."""
    z3 = env.z3
    ctx = env.ctx
    if currency_scope is None:
        rules = [r for r in pack.rules if r.enabled]
    else:
        rules = _rules_for_currency_scope(pack, currency_scope)

    floor_terms = [_compile_expr(r.condition, env) for r in rules if r.effect == "STATUTORY_FLOOR"]
    mand_terms = [_compile_expr(r.condition, env) for r in rules if r.effect == "MANDATORY_ESCALATE"]
    exempt_terms = [_compile_expr(r.condition, env) for r in rules if r.effect == "AUTO_EXEMPT"]

    floor_f = (
        z3.BoolVal(False, ctx=ctx)
        if not floor_terms
        else (floor_terms[0] if len(floor_terms) == 1 else z3.Or(*floor_terms))
    )
    mand_f = (
        z3.BoolVal(False, ctx=ctx)
        if not mand_terms
        else (mand_terms[0] if len(mand_terms) == 1 else z3.Or(*mand_terms))
    )
    exempt_f = (
        z3.BoolVal(False, ctx=ctx)
        if not exempt_terms
        else (exempt_terms[0] if len(exempt_terms) == 1 else z3.Or(*exempt_terms))
    )

    if not floor_terms and not mand_terms:
        return z3.BoolVal(False, ctx=ctx)
    if not exempt_terms:
        if not floor_terms:
            return mand_f
        if not mand_terms:
            return floor_f
        return z3.Or(floor_f, mand_f)
    if not mand_terms:
        return floor_f
    if not floor_terms:
        return z3.And(mand_f, z3.Not(exempt_f))
    return z3.Or(floor_f, z3.And(mand_f, z3.Not(exempt_f)))


def verify_policy_pack_smt(
    pack: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
    allow_exempt_override: bool = False,
) -> StaticPolicyAuditReport:
    """Formally verify a `BankPolicyPack` for contradictions, dead rules, and statutory floor bypasses."""
    t0 = time.perf_counter()
    z3 = _import_z3()
    cfg = config or SMTConfig()
    z3_ver = z3.get_version_string()

    enabled_rules = [r for r in pack.rules if r.enabled]
    contradictions: list[StaticPolicyFinding] = []
    statutory_bypasses: list[StaticPolicyFinding] = []
    dead_rules: list[StaticPolicyFinding] = []
    unknown_checks: list[StaticPolicyFinding] = []

    # 1. Dead / unreachable rule check for every enabled rule
    for rule in enabled_rules:
        ctx = z3.Context()
        env = _SymbolicEnv.create(z3, ctx)
        solver = _new_solver(z3, ctx, cfg)
        tracked: dict[str, Any] = {}
        for label, ax in _domain_axioms(env, pack):
            solver.assert_and_track(ax, label)
            tracked[label] = ax

        if isinstance(rule.condition, AllOfExpr):
            for idx, child in enumerate(rule.condition.children):
                lbl = f"rule:{rule.rule_id}:conjunct_{idx}"
                cf = _compile_expr(child, env)
                solver.assert_and_track(cf, lbl)
                tracked[lbl] = cf
        else:
            lbl = f"rule:{rule.rule_id}"
            cf = _compile_expr(rule.condition, env)
            solver.assert_and_track(cf, lbl)
            tracked[lbl] = cf

        res = solver.check()
        if res == z3.unsat:
            raw_core = [str(c) for c in solver.unsat_core()]
            mus = _minimize_unsat_core_exact(z3, tracked, raw_core, cfg, ctx)
            dead_rules.append(
                StaticPolicyFinding(
                    kind="DEAD_RULE",
                    rule_ids=[rule.rule_id],
                    message=f"Rule '{rule.rule_id}' ({rule.effect}) is mathematically unreachable (UNSAT under accounting axioms)",
                    unsat_core=mus,
                )
            )
        elif res == z3.unknown:
            unknown_checks.append(
                StaticPolicyFinding(
                    kind="SMT_UNKNOWN",
                    rule_ids=[rule.rule_id],
                    message=f"Z3 returned unknown checking reachability of rule '{rule.rule_id}': {solver.reason_unknown()}",
                )
            )

    # 1b. Dead / unreachable UBOSubsetRule check in pure QF_LIA (PROBE_5 fix)
    enabled_ubo_rules = [u for u in pack.ubo_subset_rules if u.enabled]
    for urule in enabled_ubo_rules:
        ctx_u = z3.Context()
        su = _new_solver(z3, ctx_u, cfg)
        tracked_u: dict[str, Any] = {}
        v_cnt = z3.Int("ubo_count", ctx=ctx_u)
        v_accts = z3.Int("ubo_distinct_accounts", ctx=ctx_u)
        v_tot = z3.Int("ubo_total", ctx=ctx_u)
        min_tx_scaled = _decimal_to_scaled_int(Decimal(urule.min_tx_amount))
        min_tot_scaled = _decimal_to_scaled_int(Decimal(urule.min_subset_total))

        ubo_clauses: list[tuple[str, Any]] = [
            ("axiom:ubo:cnt_ge_1", v_cnt >= z3.IntVal(1, ctx=ctx_u)),
            ("axiom:ubo:accts_ge_1", v_accts >= z3.IntVal(1, ctx=ctx_u)),
            ("axiom:ubo:accts_le_cnt", v_accts <= v_cnt),
            (f"ubo:{urule.rule_id}:min_subset_count", v_cnt >= z3.IntVal(urule.min_subset_count, ctx=ctx_u)),
            (f"ubo:{urule.rule_id}:min_distinct_accounts", v_accts >= z3.IntVal(urule.min_distinct_accounts, ctx=ctx_u)),
            (f"ubo:{urule.rule_id}:min_tx_amount", v_tot >= v_cnt * z3.IntVal(min_tx_scaled, ctx=ctx_u)),
            (f"ubo:{urule.rule_id}:min_subset_total", v_tot >= z3.IntVal(min_tot_scaled, ctx=ctx_u)),
        ]
        if urule.max_subset_count is not None:
            ubo_clauses.append(
                (f"ubo:{urule.rule_id}:max_subset_count", v_cnt <= z3.IntVal(urule.max_subset_count, ctx=ctx_u))
            )
        if urule.max_tx_amount is not None:
            max_tx_scaled = _decimal_to_scaled_int(Decimal(urule.max_tx_amount))
            ubo_clauses.append(
                (f"ubo:{urule.rule_id}:max_tx_amount", v_tot <= v_cnt * z3.IntVal(max_tx_scaled, ctx=ctx_u))
            )

        for lbl_u, f_u in ubo_clauses:
            su.assert_and_track(f_u, lbl_u)
            tracked_u[lbl_u] = f_u

        res_u = su.check()
        if res_u == z3.unsat:
            raw_u_core = [str(c) for c in su.unsat_core()]
            mus_u = _minimize_unsat_core_exact(z3, tracked_u, raw_u_core, cfg, ctx_u)
            dead_rules.append(
                StaticPolicyFinding(
                    kind="DEAD_RULE",
                    rule_ids=[urule.rule_id],
                    message=(
                        f"UBOSubsetRule '{urule.rule_id}' ({urule.effect}) is mathematically unreachable "
                        f"(UNSAT bounds in QF_LIA: no subset of transactions can simultaneously satisfy its constraints)"
                    ),
                    unsat_core=mus_u,
                )
            )
        elif res_u == z3.unknown:
            unknown_checks.append(
                StaticPolicyFinding(
                    kind="SMT_UNKNOWN",
                    rule_ids=[urule.rule_id],
                    message=(
                        f"Z3 returned unknown checking reachability of UBOSubsetRule '{urule.rule_id}': "
                        f"{su.reason_unknown()}"
                    ),
                )
            )

    # 2. Contradiction & Statutory Floor Bypass checks: (STATUTORY_FLOOR | MANDATORY_ESCALATE) vs AUTO_EXEMPT
    esc_rules = [r for r in enabled_rules if r.effect in ("MANDATORY_ESCALATE", "STATUTORY_FLOOR")]
    exempt_rules = [r for r in enabled_rules if r.effect == "AUTO_EXEMPT"]

    floor_checked_unknown = False
    for er in esc_rules:
        for xr in exempt_rules:
            if not _currencies_overlap(er.currency, xr.currency):
                continue
            if er.effect == "MANDATORY_ESCALATE" and allow_exempt_override:
                continue
            ctx = z3.Context()
            env = _SymbolicEnv.create(z3, ctx)
            solver = _new_solver(z3, ctx, cfg)
            for _, ax in _domain_axioms(env, pack):
                solver.add(ax)
            solver.add(_compile_expr(er.condition, env))
            solver.add(_compile_expr(xr.condition, env))
            res = solver.check()
            if res == z3.sat:
                ce = _decode_model(solver.model(), env)
                if er.effect == "STATUTORY_FLOOR":
                    statutory_bypasses.append(
                        StaticPolicyFinding(
                            kind="STATUTORY_FLOOR_BYPASS",
                            rule_ids=[er.rule_id, xr.rule_id],
                            message=(
                                f"Statutory floor '{er.rule_id}' overlaps with auto-exemption '{xr.rule_id}': "
                                f"Z3 synthesized an exact subject profile satisfying both simultaneously"
                            ),
                            counterexample=ce,
                        )
                    )
                else:
                    contradictions.append(
                        StaticPolicyFinding(
                            kind="CONTRADICTION",
                            rule_ids=[er.rule_id, xr.rule_id],
                            message=(
                                f"Escalation rule '{er.rule_id}' contradicts auto-exemption '{xr.rule_id}': "
                                f"Z3 synthesized an exact subject profile satisfying both simultaneously"
                            ),
                            counterexample=ce,
                        )
                    )
            elif res == z3.unknown:
                if er.effect == "STATUTORY_FLOOR":
                    floor_checked_unknown = True
                unknown_checks.append(
                    StaticPolicyFinding(
                        kind="SMT_UNKNOWN",
                        rule_ids=[er.rule_id, xr.rule_id],
                        message=(
                            f"Z3 returned unknown checking overlap between '{er.rule_id}' and '{xr.rule_id}': "
                            f"{solver.reason_unknown()}"
                        ),
                    )
                )

    # 3. Formal 3-tier lattice soundness proof: STATUTORY_FLOOR ALWAYS implies effective escalation
    floor_rules = [r for r in enabled_rules if r.effect == "STATUTORY_FLOOR"]
    if floor_rules and not floor_checked_unknown:
        ctx_f = z3.Context()
        env_f = _SymbolicEnv.create(z3, ctx_f)
        sf = _new_solver(z3, ctx_f, cfg)
        for _, ax in _domain_axioms(env_f, pack):
            sf.add(ax)
        floor_disj = (
            _compile_expr(floor_rules[0].condition, env_f)
            if len(floor_rules) == 1
            else z3.Or(*[_compile_expr(fr.condition, env_f) for fr in floor_rules])
        )
        eff_esc = _compile_pack_escalation_formula(pack, env_f)
        sf.add(z3.And(floor_disj, z3.Not(eff_esc)))
        rf = sf.check()
        if rf == z3.unknown:
            floor_checked_unknown = True
            unknown_checks.append(
                StaticPolicyFinding(
                    kind="SMT_UNKNOWN",
                    rule_ids=[r.rule_id for r in floor_rules],
                    message=f"Z3 returned unknown proving 3-tier statutory floor dominance: {sf.reason_unknown()}",
                )
            )
        elif rf == z3.sat:
            statutory_bypasses.append(
                StaticPolicyFinding(
                    kind="STATUTORY_FLOOR_BYPASS",
                    rule_ids=[r.rule_id for r in floor_rules],
                    message="3-tier deontic lattice violated: STATUTORY_FLOOR failed to imply escalation",
                    counterexample=_decode_model(sf.model(), env_f),
                )
            )

    floor_preserved = (len(statutory_bypasses) == 0) and not floor_checked_unknown
    if unknown_checks:
        status = "UNKNOWN_FAIL_CLOSED"
        passed = False
    elif contradictions or statutory_bypasses or dead_rules:
        status = "FAILED"
        passed = False
    else:
        status = "PASSED"
        passed = True

    return StaticPolicyAuditReport(
        passed=passed,
        status=status,
        policy_id=pack.policy_id,
        policy_version=pack.policy_version,
        policy_digest=pack.policy_digest(),
        z3_version=z3_ver,
        rules_checked=len(enabled_rules) + len(enabled_ubo_rules),
        floor_preserved_proof=floor_preserved,
        contradictions=contradictions,
        statutory_floor_bypasses=statutory_bypasses,
        dead_rules=dead_rules,
        unknown_checks=unknown_checks,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )


def _check_ubo_rules_diff_smt(
    z3: Any,
    baseline: BankPolicyPack,
    candidate: BankPolicyPack,
    cfg: SMTConfig,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Formally diff enabled `UBOSubsetRule` sets in linear QF_LIA over symbolic subset witnesses."""
    base_rules = [u for u in baseline.ubo_subset_rules if u.enabled]
    cand_rules = [u for u in candidate.ubo_subset_rules if u.enabled]
    if not base_rules and not cand_rules:
        return None, None, None

    all_curs = sorted(
        {"USD"}
        | {u.currency for u in base_rules if u.currency is not None}
        | {u.currency for u in cand_rules if u.currency is not None}
    )
    directions = ("INFLOW", "OUTFLOW")

    def _compile_ubo_set(
        rules: list[UBOSubsetRule],
        cur: str,
        direction: str,
        ctx: Any,
        v_cnt: Any,
        v_tot: Any,
        v_span: Any,
        v_accts: Any,
        v_tmin: Any,
        v_tmax: Any,
    ) -> Any:
        terms: list[Any] = []
        for u in rules:
            if u.currency is not None and u.currency != cur:
                continue
            if u.direction != "BOTH" and u.direction != direction:
                continue
            c_list: list[Any] = [
                v_cnt >= z3.IntVal(u.min_subset_count, ctx=ctx),
                v_tot >= z3.IntVal(_decimal_to_scaled_int(Decimal(u.min_subset_total)), ctx=ctx),
                v_span <= z3.IntVal(u.window_seconds, ctx=ctx),
                v_accts >= z3.IntVal(u.min_distinct_accounts, ctx=ctx),
                v_tmin >= z3.IntVal(_decimal_to_scaled_int(Decimal(u.min_tx_amount)), ctx=ctx),
            ]
            if u.max_subset_count is not None:
                c_list.append(v_cnt <= z3.IntVal(u.max_subset_count, ctx=ctx))
            if u.max_tx_amount is not None:
                c_list.append(v_tmax <= z3.IntVal(_decimal_to_scaled_int(Decimal(u.max_tx_amount)), ctx=ctx))
            terms.append(z3.And(*c_list))
        if not terms:
            return z3.BoolVal(False, ctx=ctx)
        return terms[0] if len(terms) == 1 else z3.Or(*terms)

    relax_ce: dict[str, Any] | None = None
    tight_wit: dict[str, Any] | None = None

    for cur in all_curs:
        for direction in directions:
            for check_kind in ("RELAX", "TIGHTEN"):
                if check_kind == "RELAX" and relax_ce is not None:
                    continue
                if check_kind == "TIGHTEN" and tight_wit is not None:
                    continue
                ctx = z3.Context()
                s = _new_solver(z3, ctx, cfg)
                v_cnt = z3.Int("ubo_count", ctx=ctx)
                v_tot = z3.Int("ubo_total", ctx=ctx)
                v_span = z3.Int("ubo_span_sec", ctx=ctx)
                v_accts = z3.Int("ubo_distinct_accounts", ctx=ctx)
                v_tmin = z3.Int("ubo_min_tx_amt", ctx=ctx)
                v_tmax = z3.Int("ubo_max_tx_amt", ctx=ctx)
                s.add(
                    v_cnt >= 1,
                    v_cnt <= 64,
                    v_accts >= 1,
                    v_accts <= v_cnt,
                    v_span >= 0,
                    v_tmin >= 1,
                    v_tmax >= v_tmin,
                    v_tot >= v_tmax,
                )
                f_base = _compile_ubo_set(base_rules, cur, direction, ctx, v_cnt, v_tot, v_span, v_accts, v_tmin, v_tmax)
                f_cand = _compile_ubo_set(cand_rules, cur, direction, ctx, v_cnt, v_tot, v_span, v_accts, v_tmin, v_tmax)
                s.add(z3.And(f_base, z3.Not(f_cand)) if check_kind == "RELAX" else z3.And(f_cand, z3.Not(f_base)))
                res = s.check()
                if res == z3.unknown:
                    return relax_ce, tight_wit, f"ubo_subset_diff:{s.reason_unknown()}"
                if res == z3.sat:
                    mdl = s.model()
                    wit = {
                        "diff_kind": "ubo_subset_rules",
                        "currency": cur,
                        "direction": direction,
                        "subset_count": mdl.eval(v_cnt, model_completion=True).as_long(),
                        "subset_total": _scaled_int_to_decimal_str(mdl.eval(v_tot, model_completion=True).as_long()),
                        "window_seconds": mdl.eval(v_span, model_completion=True).as_long(),
                        "distinct_accounts": mdl.eval(v_accts, model_completion=True).as_long(),
                        "min_tx_amount": _scaled_int_to_decimal_str(mdl.eval(v_tmin, model_completion=True).as_long()),
                        "max_tx_amount": _scaled_int_to_decimal_str(mdl.eval(v_tmax, model_completion=True).as_long()),
                    }
                    if check_kind == "RELAX":
                        relax_ce = wit
                    else:
                        tight_wit = wit
    return relax_ce, tight_wit, None


def _check_pack_parameters_and_registries_diff_smt(
    z3: Any,
    baseline: BankPolicyPack,
    candidate: BankPolicyPack,
    cfg: SMTConfig,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    """Detect genuine semantic relaxations or tightenings in extraction params, FX rates, and registries.

    Uses Z3 monotonic dominance probes across every active currency scope and trusts Z3 UNSAT
    proofs (zero false-positive syntactic fallbacks when an unused parameter or registry changes).
    """
    relax_ce: dict[str, Any] | None = None
    tight_wit: dict[str, Any] | None = None

    currency_scopes = sorted(
        {"USD_EQUIV", "USD"}
        | {r.currency for r in baseline.rules if r.enabled and r.currency is not None}
        | {r.currency for r in candidate.rules if r.enabled and r.currency is not None}
    )

    def _probe_asymmetric_profile(
        *,
        monotonic_metrics: tuple[str, ...] = (),
        attr_flip: tuple[str, bool, bool] | None = None,
        check_relax: bool,
        meta: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        free_metrics = set(monotonic_metrics)
        for scope in currency_scopes:
            ctx = z3.Context()
            env_b = _SymbolicEnv.create(z3, ctx, prefix="b_")
            env_c = _SymbolicEnv.create(z3, ctx, prefix="c_")
            s = _new_solver(z3, ctx, cfg)
            for _, ax in _domain_axioms(env_b, baseline):
                s.add(ax)
            for _, ax in _domain_axioms(env_c, candidate):
                s.add(ax)

            for mname in sorted(ALL_POLICY_METRICS):
                if mname in free_metrics:
                    if check_relax:
                        s.add(env_c.metrics[mname] <= env_b.metrics[mname])
                    else:
                        s.add(env_b.metrics[mname] <= env_c.metrics[mname])
                else:
                    s.add(env_b.metrics[mname] == env_c.metrics[mname])

            if free_metrics:
                strict_terms = [
                    (env_c.metrics[m] < env_b.metrics[m]) if check_relax else (env_b.metrics[m] < env_c.metrics[m])
                    for m in sorted(free_metrics)
                ]
                s.add(strict_terms[0] if len(strict_terms) == 1 else z3.Or(*strict_terms))

            for aname in sorted(ALL_POLICY_ATTRIBUTES):
                if attr_flip is not None and aname == attr_flip[0]:
                    s.add(env_b.attributes[aname] == z3.BoolVal(attr_flip[1], ctx=ctx))
                    s.add(env_c.attributes[aname] == z3.BoolVal(attr_flip[2], ctx=ctx))
                else:
                    s.add(env_b.attributes[aname] == env_c.attributes[aname])

            f_b = _compile_pack_escalation_formula(baseline, env_b, currency_scope=scope)
            f_c = _compile_pack_escalation_formula(candidate, env_c, currency_scope=scope)

            # Include symbolic MANDATORY_ESCALATE UBOSubsetRule interaction with AUTO_EXEMPT:
            # at runtime, AUTO_EXEMPT suppresses MANDATORY_ESCALATE UBOSubsetRules (never STATUTORY_FLOOR).
            has_mand_ubo_b = any(
                u.enabled
                and u.effect == "MANDATORY_ESCALATE"
                and (u.currency is None or u.currency == scope or (scope == "USD_EQUIV" and u.currency == "USD"))
                for u in baseline.ubo_subset_rules
            )
            has_mand_ubo_c = any(
                u.enabled
                and u.effect == "MANDATORY_ESCALATE"
                and (u.currency is None or u.currency == scope or (scope == "USD_EQUIV" and u.currency == "USD"))
                for u in candidate.ubo_subset_rules
            )
            if has_mand_ubo_b and has_mand_ubo_c:
                ubo_hit = z3.Bool("ubo_mand_witness_hit", ctx=ctx)
                ex_b_terms = [
                    _compile_expr(r.condition, env_b)
                    for r in _rules_for_currency_scope(baseline, scope)
                    if r.effect == "AUTO_EXEMPT"
                ]
                ex_c_terms = [
                    _compile_expr(r.condition, env_c)
                    for r in _rules_for_currency_scope(candidate, scope)
                    if r.effect == "AUTO_EXEMPT"
                ]
                if ex_b_terms:
                    ex_b = ex_b_terms[0] if len(ex_b_terms) == 1 else z3.Or(*ex_b_terms)
                    f_b = z3.Or(f_b, z3.And(ubo_hit, z3.Not(ex_b)))
                else:
                    f_b = z3.Or(f_b, ubo_hit)
                if ex_c_terms:
                    ex_c = ex_c_terms[0] if len(ex_c_terms) == 1 else z3.Or(*ex_c_terms)
                    f_c = z3.Or(f_c, z3.And(ubo_hit, z3.Not(ex_c)))
                else:
                    f_c = z3.Or(f_c, ubo_hit)

            s.add(z3.And(f_b, z3.Not(f_c)) if check_relax else z3.And(f_c, z3.Not(f_b)))
            res = s.check()
            if res == z3.unknown:
                return None, f"param_or_registry_diff({scope}):{s.reason_unknown()}"
            if res == z3.sat:
                mdl = s.model()
                return {**meta, "currency_scope": scope, "profile": _decode_model(mdl, env_b if check_relax else env_c)}, None
        return None, None

    # 1. Extraction parameters (parameter_name, base_val, cand_val, higher_is_stricter, affected_metrics)
    param_specs: list[tuple[str, Decimal, Decimal, bool, tuple[str, ...]]] = [
        ("structuring_min_amount", Decimal(baseline.structuring_min_amount), Decimal(candidate.structuring_min_amount), False, ("rolling_48h_structuring_count", "rolling_48h_structuring_volume")),
        ("structuring_max_amount", Decimal(baseline.structuring_max_amount), Decimal(candidate.structuring_max_amount), True, ("rolling_48h_structuring_count", "rolling_48h_structuring_volume")),
        ("structuring_window_seconds", Decimal(baseline.structuring_window_seconds), Decimal(candidate.structuring_window_seconds), True, ("rolling_48h_structuring_count", "rolling_48h_structuring_volume")),
        ("rapid_pass_through_window_seconds", Decimal(baseline.rapid_pass_through_window_seconds), Decimal(candidate.rapid_pass_through_window_seconds), True, ("rapid_pass_through_outflow",)),
        ("layering_min_amount", Decimal(baseline.layering_min_amount), Decimal(candidate.layering_min_amount), False, ("layering_max_hops", "layering_chain_volume", "scatter_gather_branches", "scatter_gather_volume")),
        ("layering_min_hops", Decimal(baseline.layering_min_hops), Decimal(candidate.layering_min_hops), False, ("layering_max_hops", "layering_chain_volume")),
        ("layering_max_hop_delay_seconds", Decimal(baseline.layering_max_hop_delay_seconds), Decimal(candidate.layering_max_hop_delay_seconds), True, ("layering_max_hops", "layering_chain_volume", "scatter_gather_branches", "scatter_gather_volume")),
        ("layering_decay_max", Decimal(baseline.layering_decay_max), Decimal(candidate.layering_decay_max), True, ("layering_max_hops", "layering_chain_volume", "scatter_gather_branches", "scatter_gather_volume")),
    ]
    for pname, bval, cval, higher_is_stricter, metrics_hit in param_specs:
        if bval == cval:
            continue
        is_relax = (cval < bval) if higher_is_stricter else (cval > bval)
        meta: dict[str, Any] = {
            "diff_kind": "extraction_parameter",
            "parameter": pname,
            "baseline_value": decimal_string(bval),
            "candidate_value": decimal_string(cval),
        }
        if is_relax and relax_ce is None:
            wit, err = _probe_asymmetric_profile(monotonic_metrics=metrics_hit, check_relax=True, meta=meta)
            if err:
                return relax_ce, tight_wit, err
            if wit is not None:
                relax_ce = wit
        elif (not is_relax) and tight_wit is None:
            wit, err = _probe_asymmetric_profile(monotonic_metrics=metrics_hit, check_relax=False, meta=meta)
            if err:
                return relax_ce, tight_wit, err
            if wit is not None:
                tight_wit = wit

    # 2. Safe-harbor & country risk registries (semantic-only: UNSAT => unused registry => no diff)
    registry_specs: list[tuple[str, set[str], set[str], str, bool]] = [
        ("verified_payroll_entities", set(baseline.verified_payroll_entities), set(candidate.verified_payroll_entities), "verified_payroll", True),
        ("verified_merchant_entities", set(baseline.verified_merchant_entities), set(candidate.verified_merchant_entities), "verified_merchant", True),
        ("low_risk_corridor_entities", set(baseline.low_risk_corridor_entities), set(candidate.low_risk_corridor_entities), "low_risk_corridor", True),
        ("exempt_entity_ids", set(baseline.exempt_entity_ids), set(candidate.exempt_entity_ids), "exempt_entity", True),
        ("low_risk_countries", set(baseline.low_risk_countries), set(candidate.low_risk_countries), "low_risk_corridor", True),
        ("high_risk_countries", set(baseline.high_risk_countries), set(candidate.high_risk_countries), "high_risk_jurisdiction", False),
    ]
    for rname, bset, cset, attr_name, adding_relaxes in registry_specs:
        added = sorted(cset - bset)
        removed = sorted(bset - cset)
        if added:
            meta = {"diff_kind": "registry_change", "registry": rname, "added": added}
            if adding_relaxes and relax_ce is None:
                wit, err = _probe_asymmetric_profile(attr_flip=(attr_name, False, True), check_relax=True, meta=meta)
                if err:
                    return relax_ce, tight_wit, err
                if wit is not None:
                    relax_ce = wit
            elif (not adding_relaxes) and tight_wit is None:
                wit, err = _probe_asymmetric_profile(attr_flip=(attr_name, False, True), check_relax=False, meta=meta)
                if err:
                    return relax_ce, tight_wit, err
                if wit is not None:
                    tight_wit = wit
        if removed:
            meta = {"diff_kind": "registry_change", "registry": rname, "removed": removed}
            if (not adding_relaxes) and relax_ce is None:
                wit, err = _probe_asymmetric_profile(attr_flip=(attr_name, True, False), check_relax=True, meta=meta)
                if err:
                    return relax_ce, tight_wit, err
                if wit is not None:
                    relax_ce = wit
            elif adding_relaxes and tight_wit is None:
                wit, err = _probe_asymmetric_profile(attr_flip=(attr_name, True, False), check_relax=False, meta=meta)
                if err:
                    return relax_ce, tight_wit, err
                if wit is not None:
                    tight_wit = wit

    # 3. Pinned FX reference rates (only semantically relevant when USD/unpinned rules or UBO rules exist)
    uses_usd_fx = any(
        r.enabled and (r.currency is None or r.currency == "USD")
        for r in (*baseline.rules, *candidate.rules)
    ) or any(
        u.enabled and (u.currency is None or u.currency == "USD")
        for u in (*baseline.ubo_subset_rules, *candidate.ubo_subset_rules)
    )
    if uses_usd_fx:
        all_fx_curs = sorted(set(baseline.fx_rates_to_usd) | set(candidate.fx_rates_to_usd))
        for cur in all_fx_curs:
            b_rate_s = baseline.fx_rates_to_usd.get(cur)
            c_rate_s = candidate.fx_rates_to_usd.get(cur)
            if b_rate_s == c_rate_s:
                continue
            if b_rate_s is not None and (c_rate_s is None or Decimal(c_rate_s) < Decimal(b_rate_s)):
                if relax_ce is None:
                    relax_ce = {
                        "diff_kind": "fx_rates_to_usd",
                        "currency": cur,
                        "baseline_rate": b_rate_s,
                        "candidate_rate": c_rate_s,
                    }
            else:
                if tight_wit is None:
                    tight_wit = {
                        "diff_kind": "fx_rates_to_usd",
                        "currency": cur,
                        "baseline_rate": b_rate_s,
                        "candidate_rate": c_rate_s,
                    }

    return relax_ce, tight_wit, None


def check_policy_regression_smt(
    baseline: BankPolicyPack,
    candidate: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
) -> PolicyRegressionReport:
    """Formally prove whether `candidate` weakens coverage relative to `baseline` across ALL pack semantics."""
    t0 = time.perf_counter()
    z3 = _import_z3()
    cfg = config or SMTConfig()
    z3_ver = z3.get_version_string()

    relaxation_ce: dict[str, Any] | None = None
    tightening_witness: dict[str, Any] | None = None
    unknown_reason: str | None = None

    # Check 1: 3-tier deontic rule lattice diff across every currency scope
    currency_scopes = sorted(
        {"USD_EQUIV", "USD"}
        | {r.currency for r in baseline.rules if r.enabled and r.currency is not None}
        | {r.currency for r in candidate.rules if r.enabled and r.currency is not None}
    )
    for scope in currency_scopes:
        if relaxation_ce is None:
            ctx1 = z3.Context()
            env1 = _SymbolicEnv.create(z3, ctx1)
            s1 = _new_solver(z3, ctx1, cfg)
            for _, ax in _domain_axioms(env1, baseline):
                s1.add(ax)
            base_esc_1 = _compile_pack_escalation_formula(baseline, env1, currency_scope=scope)
            cand_esc_1 = _compile_pack_escalation_formula(candidate, env1, currency_scope=scope)
            s1.add(z3.And(base_esc_1, z3.Not(cand_esc_1)))
            res1 = s1.check()
            if res1 == z3.sat:
                relaxation_ce = {"currency_scope": scope, **_decode_model(s1.model(), env1)}
            elif res1 == z3.unknown and unknown_reason is None:
                unknown_reason = f"relaxation_check({scope}):{s1.reason_unknown()}"

        if tightening_witness is None:
            ctx2 = z3.Context()
            env2 = _SymbolicEnv.create(z3, ctx2)
            s2 = _new_solver(z3, ctx2, cfg)
            for _, ax in _domain_axioms(env2, candidate):
                s2.add(ax)
            base_esc_2 = _compile_pack_escalation_formula(baseline, env2, currency_scope=scope)
            cand_esc_2 = _compile_pack_escalation_formula(candidate, env2, currency_scope=scope)
            s2.add(z3.And(cand_esc_2, z3.Not(base_esc_2)))
            res2 = s2.check()
            if res2 == z3.sat:
                tightening_witness = {"currency_scope": scope, **_decode_model(s2.model(), env2)}
            elif res2 == z3.unknown and unknown_reason is None:
                unknown_reason = f"tightening_check({scope}):{s2.reason_unknown()}"

    # Check 2: UBO subset rules diff in QF_LIA
    if unknown_reason is None and (relaxation_ce is None or tightening_witness is None):
        ubo_relax, ubo_tight, ubo_unk = _check_ubo_rules_diff_smt(z3, baseline, candidate, cfg)
        if ubo_unk is not None:
            unknown_reason = ubo_unk
        if relaxation_ce is None and ubo_relax is not None:
            relaxation_ce = ubo_relax
        if tightening_witness is None and ubo_tight is not None:
            tightening_witness = ubo_tight

    # Check 3: Extraction parameters, exemption/country registries, and FX reference rates
    if unknown_reason is None and (relaxation_ce is None or tightening_witness is None):
        p_relax, p_tight, p_unk = _check_pack_parameters_and_registries_diff_smt(z3, baseline, candidate, cfg)
        if p_unk is not None:
            unknown_reason = p_unk
        if relaxation_ce is None and p_relax is not None:
            relaxation_ce = p_relax
        if tightening_witness is None and p_tight is not None:
            tightening_witness = p_tight

    if unknown_reason is not None:
        status = "UNKNOWN_FAIL_CLOSED"
        regression_detected = True
        equivalent = False
    elif relaxation_ce is not None:
        status = "REGRESSION_DETECTED"
        regression_detected = True
        equivalent = False
    elif tightening_witness is not None:
        status = "STRICTER_ONLY"
        regression_detected = False
        equivalent = False
    else:
        status = "EQUIVALENT"
        regression_detected = False
        equivalent = True

    return PolicyRegressionReport(
        baseline_policy_id=baseline.policy_id,
        candidate_policy_id=candidate.policy_id,
        baseline_policy_digest=baseline.policy_digest(),
        candidate_policy_digest=candidate.policy_digest(),
        z3_version=z3_ver,
        status=status,
        regression_detected=regression_detected,
        semantically_equivalent=equivalent,
        relaxation_counterexample=relaxation_ce,
        tightening_witness=tightening_witness,
        unknown_reason=unknown_reason,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Bounded 0-1 Integer Linear Subset Witness Synthesis (UBO Split Structuring)
# ─────────────────────────────────────────────────────────────────────────────


def _solve_ubo_subset_rule(
    z3: Any,
    rule: UBOSubsetRule,
    ubo_accts: set[str],
    ledger: CanonicalLedger,
    cfg: SMTConfig,
    *,
    fx_rates_to_usd: dict[str, str] | None = None,
) -> tuple[str, list[str], str | None]:
    """Solve 0-1 QF_LIA subset witness search for external-boundary UBO flows.

    Excludes intra-UBO self-transfers (`src in ubo_accts and dst in ubo_accts`) so an internal
    sweep between two accounts owned by the same UBO can neither double-count volume nor fake
    `min_distinct_accounts >= 2`. Uses exact conserved `ledger.net_amount` and supports
    USD-equivalent aggregation when `rule.currency in (None, 'USD')`.
    """
    lo = Decimal(rule.min_tx_amount)
    hi = Decimal(rule.max_tx_amount) if rule.max_tx_amount is not None else None
    min_total_dec = Decimal(rule.min_subset_total)
    min_total_scaled = _decimal_to_scaled_int(min_total_dec)

    # Map bucket_key -> list[(tx, effective_amount, touched_ubo_account_id)]
    by_bucket: dict[str, list[tuple[TransactionRecord, Decimal, str]]] = {}
    for tx_id in sorted(ledger.transactions):
        if not ledger.eligibility(tx_id)[0]:
            continue
        tx = ledger.transactions[tx_id]
        src_in = tx.source_account_id in ubo_accts
        dst_in = tx.target_account_id in ubo_accts
        # Exclude internal intra-UBO transfers (neither external inflow nor external outflow)
        if src_in and dst_in:
            continue
        if not (src_in or dst_in):
            continue
        if rule.direction == "INFLOW" and not dst_in:
            continue
        if rule.direction == "OUTFLOW" and not src_in:
            continue

        touched_acct = tx.target_account_id if dst_in else tx.source_account_id
        assert touched_acct is not None

        if (
            tx.event_type == "FX_CONVERSION"
            and tx.fx_counter_currency
            and tx.fx_counter_amount
            and dst_in
        ):
            eff_cur = tx.fx_counter_currency
            eff_amt = ledger.net_counter_amount(tx_id) or Decimal("0")
        else:
            eff_cur = tx.currency
            eff_amt = ledger.net_amount(tx_id)

        if rule.currency is not None and rule.currency != "USD":
            if eff_cur == rule.currency and eff_amt >= lo and (hi is None or eff_amt <= hi):
                by_bucket.setdefault(eff_cur, []).append((tx, eff_amt, touched_acct))
        else:
            # Native bucket for USD or high-unit currencies (fx >= 1.0)
            rate_s = (fx_rates_to_usd or {}).get(eff_cur)
            if eff_cur == "USD" or (rate_s is not None and Decimal(rate_s) >= Decimal("1")):
                if eff_amt >= lo and (hi is None or eff_amt <= hi):
                    by_bucket.setdefault(eff_cur, []).append((tx, eff_amt, touched_acct))
            # Cross-currency USD_EQUIV bucket
            usd_amt = convert_amount_to_usd_exact(eff_amt, eff_cur, fx_rates_to_usd)
            if usd_amt is not None and usd_amt >= lo and (hi is None or usd_amt <= hi):
                by_bucket.setdefault("USD_EQUIV", []).append((tx, usd_amt, touched_acct))

    for cur in sorted(by_bucket):
        all_cands = by_bucket[cur]
        if len(all_cands) < rule.min_subset_count:
            continue
        # Exact O(N) necessary-condition prune (100% sound by monotonicity of non-negative sums/sets)
        if exact_sum(item[1] for item in all_cands) < min_total_dec:
            continue
        if rule.min_distinct_accounts > 1 and len({item[2] for item in all_cands}) < rule.min_distinct_accounts:
            continue

        truncated = len(all_cands) > cfg.max_subset_candidates
        if truncated:
            cands = sorted(all_cands, key=lambda item: (-item[1], item[0].event_at, item[0].id))[
                : cfg.max_subset_candidates
            ]
        else:
            cands = all_cands

        ctx = z3.Context()
        solver = _new_solver(z3, ctx, cfg)
        zero = z3.IntVal(0, ctx=ctx)
        one = z3.IntVal(1, ctx=ctx)

        xs = [z3.Int(f"x_{i}", ctx=ctx) for i in range(len(cands))]
        t_start = z3.Int("t_start", ctx=ctx)
        epoch = datetime(1970, 1, 1, tzinfo=UTC)
        win_us = z3.IntVal(rule.window_seconds * 1_000_000, ctx=ctx)

        acct_to_indices: dict[str, list[int]] = {}
        weighted_terms: list[Any] = []
        cand_dts: list[datetime] = []
        for idx, (tx, amt, touched_acct) in enumerate(cands):
            xi = xs[idx]
            solver.add(xi >= zero, xi <= one)
            ev_dt = parse_utc_timestamp(tx.event_at)
            cand_dts.append(ev_dt)
            epoch_us = (ev_dt - epoch) // timedelta(microseconds=1)
            t_i = z3.IntVal(epoch_us, ctx=ctx)
            solver.add(z3.Implies(xi == one, z3.And(t_start <= t_i, t_i <= t_start + win_us)))
            amt_scaled = _decimal_to_scaled_int(amt)
            weighted_terms.append(xi * z3.IntVal(amt_scaled, ctx=ctx))
            acct_to_indices.setdefault(touched_acct, []).append(idx)

        count_sum = xs[0] if len(xs) == 1 else z3.Sum(*xs)
        solver.add(count_sum >= z3.IntVal(rule.min_subset_count, ctx=ctx))
        if rule.max_subset_count is not None:
            solver.add(count_sum <= z3.IntVal(rule.max_subset_count, ctx=ctx))
        total_expr = weighted_terms[0] if len(weighted_terms) == 1 else z3.Sum(*weighted_terms)
        solver.add(total_expr >= z3.IntVal(min_total_scaled, ctx=ctx))

        if rule.min_distinct_accounts > 1:
            if len(acct_to_indices) < rule.min_distinct_accounts:
                if truncated:
                    return (
                        "UNKNOWN_FAIL_CLOSED",
                        [],
                        (
                            f"UBOSubsetRule '{rule.rule_id}' candidate count ({len(all_cands)}) exceeded "
                            f"max_subset_candidates ({cfg.max_subset_candidates}) and truncated subset lacked "
                            f"distinct account coverage; failing closed"
                        ),
                    )
                continue
            u_vars: list[Any] = []
            for aid in sorted(acct_to_indices):
                ua = z3.Int(f"u_{aid}", ctx=ctx)
                solver.add(ua >= zero, ua <= one)
                a_xs = [xs[i] for i in acct_to_indices[aid]]
                a_sum = a_xs[0] if len(a_xs) == 1 else z3.Sum(*a_xs)
                solver.add(ua <= a_sum)
                u_vars.append(ua)
            u_sum = u_vars[0] if len(u_vars) == 1 else z3.Sum(*u_vars)
            solver.add(u_sum >= z3.IntVal(rule.min_distinct_accounts, ctx=ctx))

        res = solver.check()
        if res == z3.sat:
            model = solver.model()
            witness_indices = [i for i in range(len(cands)) if model.eval(xs[i], model_completion=True).as_long() == 1]
            witness_items = [cands[i] for i in witness_indices]
            exact_tot = exact_sum(item[1] for item in witness_items)
            witness_dts = [cand_dts[i] for i in witness_indices]
            span_ok = (
                not witness_dts
                or (max(witness_dts) - min(witness_dts)) <= timedelta(seconds=rule.window_seconds)
            )
            distinct_ubo_accts = {item[2] for item in witness_items}
            if (
                len(witness_items) < rule.min_subset_count
                or (rule.max_subset_count is not None and len(witness_items) > rule.max_subset_count)
                or exact_tot < min_total_dec
                or not span_ok
                or len(distinct_ubo_accts) < rule.min_distinct_accounts
            ):
                return (
                    "UNKNOWN_FAIL_CLOSED",
                    [],
                    f"Witness post-check failed for UBOSubsetRule '{rule.rule_id}'",
                )
            witness_ids = sorted(item[0].id for item in witness_items)
            return (
                "WITNESS_FOUND",
                witness_ids,
                f"{cur} {decimal_string(exact_tot)} across {len(witness_ids)} external UBO events",
            )
        if res == z3.unknown:
            return (
                "UNKNOWN_FAIL_CLOSED",
                [],
                f"Z3 returned unknown on UBOSubsetRule '{rule.rule_id}' ({cur}): {solver.reason_unknown()}",
            )
        if res == z3.unsat and truncated:
            return (
                "UNKNOWN_FAIL_CLOSED",
                [],
                (
                    f"UBOSubsetRule '{rule.rule_id}' candidate count ({len(all_cands)}) exceeded "
                    f"max_subset_candidates ({cfg.max_subset_candidates}) without witness; failing closed"
                ),
            )

    return "NO_WITNESS", [], None


# ─────────────────────────────────────────────────────────────────────────────
# Thread-Local Compiled Z3 Snapshot Templates & Runtime Formal Verification
# ─────────────────────────────────────────────────────────────────────────────

_MAX_TLS_TEMPLATES = 16
_MAX_TEMPLATE_USES = 256
_TLS_MIN_CACHE_RLIMIT = 100_000
_TLS_TEMPLATE_STATE = threading.local()
_SORTED_POLICY_METRICS: tuple[str, ...] = tuple(sorted(ALL_POLICY_METRICS))
_SORTED_POLICY_ATTRIBUTES: tuple[str, ...] = tuple(sorted(ALL_POLICY_ATTRIBUTES))


@dataclass
class _CompiledSnapshotTemplate:
    """Thread-local precompiled Z3 QF_LIA solver for one `(policy_digest, currency, config)` key."""

    ctx: Any
    env: _SymbolicEnv
    solver: Any
    allow_no_sar: Any
    applicable_rules: list[PolicyRule]
    neg_attributes: dict[str, Any]
    zero_val: Any
    uses: int = 0


def _add_runtime_deontic_rules(
    z3: Any,
    solver: Any,
    env: _SymbolicEnv,
    applicable_rules: list[PolicyRule],
    allow_no_sar: Any,
    *,
    tracked: dict[str, Any] | None = None,
) -> None:
    """Assert 3-tier deontic lattice (`STATUTORY_FLOOR > AUTO_EXEMPT > MANDATORY_ESCALATE`)."""
    exempt_rules = [r for r in applicable_rules if r.effect == "AUTO_EXEMPT"]
    exempt_terms = [_compile_expr(xr.condition, env) for xr in exempt_rules]
    exempt_disj = (
        None
        if not exempt_terms
        else (exempt_terms[0] if len(exempt_terms) == 1 else z3.Or(*exempt_terms))
    )

    for rule in applicable_rules:
        if rule.effect == "STATUTORY_FLOOR":
            lbl_rule = f"statutory:{rule.rule_id}"
            # STATUTORY_FLOOR strictly overrides AUTO_EXEMPT
            r_formula = z3.Implies(_compile_expr(rule.condition, env), z3.Not(allow_no_sar))
            if tracked is not None:
                solver.assert_and_track(r_formula, lbl_rule)
                tracked[lbl_rule] = r_formula
            else:
                solver.add(r_formula)
        elif rule.effect == "MANDATORY_ESCALATE":
            lbl_rule = f"policy:{rule.rule_id}"
            cond_f = _compile_expr(rule.condition, env)
            eff_cond = z3.And(cond_f, z3.Not(exempt_disj)) if exempt_disj is not None else cond_f
            r_formula = z3.Implies(eff_cond, z3.Not(allow_no_sar))
            if tracked is not None:
                solver.assert_and_track(r_formula, lbl_rule)
                tracked[lbl_rule] = r_formula
            else:
                solver.add(r_formula)


def _get_tls_template_cache() -> OrderedDict[tuple[str, str, int, int, int], _CompiledSnapshotTemplate]:
    cache: OrderedDict[tuple[str, str, int, int, int], _CompiledSnapshotTemplate] | None = getattr(
        _TLS_TEMPLATE_STATE, "templates", None
    )
    if cache is None:
        cache = OrderedDict()
        _TLS_TEMPLATE_STATE.templates = cache
    return cache


def _get_or_compile_snapshot_template(
    z3: Any,
    pack: BankPolicyPack,
    policy_digest: str,
    cur: str,
    applicable_rules: list[PolicyRule],
    cfg: SMTConfig,
) -> tuple[tuple[str, str, int, int, int], _CompiledSnapshotTemplate]:
    """Fetch or build a thread-local precompiled Z3 snapshot solver (isolated per OS thread)."""
    key = (policy_digest, cur, cfg.random_seed, cfg.rlimit, cfg.timeout_ms)
    cache = _get_tls_template_cache()
    tpl = cache.get(key)
    if tpl is not None and tpl.uses < _MAX_TEMPLATE_USES:
        cache.move_to_end(key)
        return key, tpl
    if tpl is not None:
        cache.pop(key, None)

    ctx = z3.Context()
    env = _SymbolicEnv.create(z3, ctx)
    solver = z3.Solver(ctx=ctx)
    solver.set("random_seed", cfg.random_seed)
    solver.set("rlimit", cfg.rlimit)
    solver.set("timeout", cfg.timeout_ms)
    allow_no_sar = z3.Bool("allow_no_sar", ctx=ctx)
    _add_runtime_deontic_rules(z3, solver, env, applicable_rules, allow_no_sar, tracked=None)
    for _, ax in _domain_axioms(env, pack):
        solver.add(ax)

    tpl = _CompiledSnapshotTemplate(
        ctx=ctx,
        env=env,
        solver=solver,
        allow_no_sar=allow_no_sar,
        applicable_rules=list(applicable_rules),
        neg_attributes={name: z3.Not(env.attributes[name]) for name in _SORTED_POLICY_ATTRIBUTES},
        zero_val=z3.IntVal(0, ctx=ctx),
        uses=0,
    )
    cache[key] = tpl
    while len(cache) > _MAX_TLS_TEMPLATES:
        cache.popitem(last=False)
    return key, tpl


def _evaluate_rule_triggers_exact(
    applicable_rules: list[PolicyRule],
    snap: SubjectMetricSnapshot,
) -> tuple[list[str], list[str]]:
    """Compute exact 3-tier `(effective_triggered, exempt_ids)` via proven-isomorphic pure-Python evaluator."""
    triggered_floor: list[str] = []
    triggered_mand: list[str] = []
    triggered_exempt: list[str] = []
    for rule in applicable_rules:
        if evaluate_policy_expr_exact(rule.condition, snap):
            if rule.effect == "STATUTORY_FLOOR":
                triggered_floor.append(rule.rule_id)
            elif rule.effect == "AUTO_EXEMPT":
                triggered_exempt.append(rule.rule_id)
            else:
                triggered_mand.append(rule.rule_id)
    effective_triggered = sorted(
        set(triggered_floor) | (set() if triggered_exempt else set(triggered_mand))
    )
    exempt_ids = sorted(set(triggered_exempt))
    return effective_triggered, exempt_ids


def _evaluate_snapshot_smt_tracked_mus(
    z3: Any,
    cur: str,
    snap: SubjectMetricSnapshot,
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    cfg: SMTConfig,
    applicable_rules: list[PolicyRule],
    applicable_breach_claims: list[NoThresholdBreachClaim],
) -> tuple[str, list[str], list[str], list[str], list[SMTViolationSpec]]:
    """Full fresh-context tracked Z3 evaluation producing irreducible Minimal UNSAT Cores (MUS)."""
    ctx = z3.Context()
    env = _SymbolicEnv.create(z3, ctx)
    solver = _new_solver(z3, ctx, cfg)
    tracked: dict[str, Any] = {}

    # 1. Pin exact ledger metrics & attributes as tracked assertions
    for name in sorted(ALL_POLICY_METRICS):
        val = snap.metrics[name]
        val_int = _metric_value_to_int(name, val)
        val_str = decimal_string(val) if isinstance(val, Decimal) else str(val)
        lbl = f"fact:{cur}:{name}={val_str}"
        f = env.metrics[name] == z3.IntVal(val_int, ctx=ctx)
        solver.assert_and_track(f, lbl)
        tracked[lbl] = f

    for name in sorted(ALL_POLICY_ATTRIBUTES):
        bval = snap.attributes[name]
        lbl = f"fact:{cur}:{name}={str(bval).lower()}"
        f = env.attributes[name] if bval else z3.Not(env.attributes[name])
        solver.assert_and_track(f, lbl)
        tracked[lbl] = f

    # 2. Pin any exact NoThresholdBreachClaim matching this native currency (using conserved net_amount)
    for claim in applicable_breach_claims:
        start_dt = parse_utc_timestamp(claim.window_start_utc)
        end_dt = parse_utc_timestamp(claim.window_end_utc)
        acct_set = set(claim.account_ids)
        win_amts: list[Decimal] = []
        for tx_id in sorted(ledger.transactions):
            if not ledger.eligibility(tx_id)[0]:
                continue
            tx = ledger.transactions[tx_id]
            if tx.source_account_id not in acct_set and tx.target_account_id not in acct_set:
                continue
            ev_dt = parse_utc_timestamp(tx.event_at)
            if not (start_dt <= ev_dt <= end_dt):
                continue
            if tx.currency == cur:
                win_amts.append(ledger.net_amount(tx_id))
            elif (
                tx.event_type == "FX_CONVERSION"
                and tx.fx_counter_currency == cur
                and tx.target_account_id in acct_set
            ):
                c_amt = ledger.net_counter_amount(tx_id)
                if c_amt is not None:
                    win_amts.append(c_amt)
        actual_vol = exact_sum(win_amts)
        claimed_cap = parse_non_negative_money(claim.max_claimed_volume)
        cvar = z3.Int(f"claim_vol_{claim.claim_id}", ctx=ctx)
        f_obs = cvar == z3.IntVal(_decimal_to_scaled_int(actual_vol), ctx=ctx)
        f_cap = cvar <= z3.IntVal(_decimal_to_scaled_int(claimed_cap), ctx=ctx)
        lbl_obs = f"fact:{cur}:claim_window_vol[{claim.claim_id}]={decimal_string(actual_vol)}"
        lbl_cap = f"claim:{claim.claim_id}:max_volume<={decimal_string(claimed_cap)}"
        solver.assert_and_track(f_obs, lbl_obs)
        solver.assert_and_track(f_cap, lbl_cap)
        tracked[lbl_obs] = f_obs
        tracked[lbl_cap] = f_cap

    # 3. Assert 3-tier deontic lattice constraints: STATUTORY_FLOOR > AUTO_EXEMPT > MANDATORY_ESCALATE
    allow_no_sar = z3.Bool("allow_no_sar", ctx=ctx)
    if proposal.disposition == "AUTO_DISPOSITION_NO_SAR":
        lbl_disp = "proposal:disposition=AUTO_DISPOSITION_NO_SAR"
        solver.assert_and_track(allow_no_sar, lbl_disp)
        tracked[lbl_disp] = allow_no_sar

    _add_runtime_deontic_rules(z3, solver, env, applicable_rules, allow_no_sar, tracked=tracked)

    bg_axioms = [ax for _, ax in _domain_axioms(env, pack)]
    for ax in bg_axioms:
        solver.add(ax)

    res = solver.check()
    if res == z3.unknown:
        reason = solver.reason_unknown()
        return (
            "UNKNOWN_ESCALATE",
            [],
            [],
            [],
            [
                SMTViolationSpec(
                    code="SMT_SOLVER_UNKNOWN_ESCALATE",
                    field="disposition",
                    message=(
                        f"Fail-closed: Z3 SMT solver returned unknown on policy pack '{pack.policy_id}' "
                        f"({cur}, reason={reason!r}); human BSA escalation required"
                    ),
                    expected="ESCALATE_HUMAN_REVIEW",
                    observed=f"z3.unknown ({reason})",
                )
            ],
        )

    effective_triggered, exempt_ids = _evaluate_rule_triggers_exact(applicable_rules, snap)

    if res == z3.unsat:
        raw_core = [str(c) for c in solver.unsat_core()]
        mus = _minimize_unsat_core_exact(
            z3, tracked, raw_core, cfg, ctx, background_axioms=bg_axioms
        )
        core_rule_ids = [
            lbl.split(":", 1)[1]
            for lbl in mus
            if lbl.startswith(("policy:", "statutory:"))
        ]
        core_claim_ids = [
            lbl.split(":", 2)[1]
            for lbl in mus
            if lbl.startswith("claim:")
        ]
        field_name = (
            f"factual_claims[{core_claim_ids[0]}]"
            if core_claim_ids and not core_rule_ids
            else "disposition"
        )
        expected_str = (
            "ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT"
            if proposal.disposition == "AUTO_DISPOSITION_NO_SAR"
            else "Consistent claim volume <= actual ledger volume"
        )
        viol = SMTViolationSpec(
            code="SMT_POLICY_VIOLATION",
            field=field_name,
            message=(
                f"Z3 formal policy check UNSAT on pack '{pack.policy_id}' ({cur}): "
                f"minimal UNSAT core = {mus}"
            ),
            expected=expected_str,
            observed=f"{proposal.disposition} violates rules {core_rule_ids or effective_triggered}",
            unsat_core=mus,
            rule_ids=sorted(set(core_rule_ids or effective_triggered)),
        )
        return "UNSAT", effective_triggered, exempt_ids, mus, [viol]

    return "SAT", effective_triggered, exempt_ids, [], []


def _evaluate_snapshot_smt(
    z3: Any,
    cur: str,
    snap: SubjectMetricSnapshot,
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    cfg: SMTConfig,
    *,
    policy_digest: str | None = None,
) -> tuple[str, list[str], list[str], list[str], list[SMTViolationSpec]]:
    """Run Z3 verification on one currency (or USD_EQUIV) snapshot with thread-local compiled fast-path.

    Returns `(status, effective_triggered_rules, triggered_exempt_rules, mus_labels, violations)`.
    Fast-path SAT checks reuse a bounded thread-local compiled `z3.Context()` via `push()/check()/pop()`,
    while UNSAT results, `NoThresholdBreachClaim`s, and tight-rlimit probes execute on a fresh tracked
    `z3.Context()` with irreducible MUS minimization.
    """
    applicable_rules: list[PolicyRule] = _rules_for_currency_scope(pack, cur)
    applicable_breach_claims: list[NoThresholdBreachClaim] = (
        [c for c in proposal.factual_claims if isinstance(c, NoThresholdBreachClaim) and c.currency == cur]
        if cur != "USD_EQUIV"
        else []
    )

    if applicable_breach_claims or cfg.rlimit < _TLS_MIN_CACHE_RLIMIT:
        return _evaluate_snapshot_smt_tracked_mus(
            z3, cur, snap, proposal, ledger, pack, cfg, applicable_rules, applicable_breach_claims
        )

    p_digest = policy_digest or pack.policy_digest()
    cache_key, tpl = _get_or_compile_snapshot_template(z3, pack, p_digest, cur, applicable_rules, cfg)
    solver = tpl.solver
    ctx = tpl.ctx
    env = tpl.env

    solver.set("rlimit", cfg.rlimit)
    solver.set("timeout", cfg.timeout_ms)
    solver.push()
    try:
        zero_val = tpl.zero_val
        metrics_map = snap.metrics
        env_metrics = env.metrics
        env_attrs = env.attributes
        neg_attrs = tpl.neg_attributes
        snap_attrs = snap.attributes
        pins: list[Any] = []
        for name in _SORTED_POLICY_METRICS:
            iv = _metric_value_to_int(name, metrics_map[name])
            pins.append(env_metrics[name] == (zero_val if iv == 0 else z3.IntVal(iv, ctx=ctx)))
        for name in _SORTED_POLICY_ATTRIBUTES:
            pins.append(env_attrs[name] if snap_attrs[name] else neg_attrs[name])
        if proposal.disposition == "AUTO_DISPOSITION_NO_SAR":
            pins.append(tpl.allow_no_sar)
        solver.add(*pins)
        res = solver.check()
        reason = solver.reason_unknown() if res == z3.unknown else ""
    finally:
        solver.pop()
    tpl.uses += 1

    if res == z3.unknown:
        _get_tls_template_cache().pop(cache_key, None)
        return (
            "UNKNOWN_ESCALATE",
            [],
            [],
            [],
            [
                SMTViolationSpec(
                    code="SMT_SOLVER_UNKNOWN_ESCALATE",
                    field="disposition",
                    message=(
                        f"Fail-closed: Z3 SMT solver returned unknown on policy pack '{pack.policy_id}' "
                        f"({cur}, reason={reason!r}); human BSA escalation required"
                    ),
                    expected="ESCALATE_HUMAN_REVIEW",
                    observed=f"z3.unknown ({reason})",
                )
            ],
        )

    if res == z3.unsat:
        return _evaluate_snapshot_smt_tracked_mus(
            z3, cur, snap, proposal, ledger, pack, cfg, applicable_rules, applicable_breach_claims
        )

    effective_triggered, exempt_ids = _evaluate_rule_triggers_exact(applicable_rules, snap)
    return "SAT", effective_triggered, exempt_ids, [], []


def verify_proposal_with_policy_smt(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
    completeness_report: CompletenessReport | None = None,
    policy_digest: str | None = None,
) -> SMTPolicyEvalResult:
    """Formally verify any 3-disposition proposal bidirectionally against a `BankPolicyPack` via Z3."""
    t0 = time.perf_counter()
    z3 = _import_z3()
    cfg = config or SMTConfig()
    z3_ver = z3.get_version_string()
    p_digest = policy_digest if policy_digest is not None else pack.policy_digest()

    try:
        snapshots = extract_subject_policy_metrics(
            proposal,
            ledger,
            pack,
            max_dfs_expansions=cfg.max_dfs_expansions,
            completeness_report=completeness_report,
        )
    except Exception as exc:
        return SMTPolicyEvalResult(
            passed=False,
            status="UNKNOWN_ESCALATE",
            policy_id=pack.policy_id,
            policy_digest=p_digest,
            z3_version=z3_ver,
            triggered_rule_ids=[],
            smt_unsat_core=[],
            smt_witness_event_ids=[],
            violations=[
                SMTViolationSpec(
                    code="SMT_SOLVER_UNKNOWN_ESCALATE",
                    field="disposition",
                    message=f"Fail-closed: SMT metric extraction failed ({type(exc).__name__}: {exc})",
                    expected="ESCALATE_HUMAN_REVIEW",
                    observed=type(exc).__name__,
                )
            ],
            duration_ms=(time.perf_counter() - t0) * 1000.0,
        )

    all_triggered: set[str] = set()
    all_exempted: set[str] = set()
    all_mus: list[str] = []
    all_witness_ids: set[str] = set()
    all_violations: list[SMTViolationSpec] = []
    saw_unknown = False
    saw_unsat = False
    saw_witness = False
    saw_ungrounded_sar = False

    for cur in sorted(snapshots):
        snap = snapshots[cur]
        st, trig, ex_ids, mus, viols = _evaluate_snapshot_smt(
            z3, cur, snap, proposal, ledger, pack, cfg, policy_digest=p_digest
        )
        all_triggered.update(trig)
        all_exempted.update(ex_ids)
        for item in mus:
            if item not in all_mus:
                all_mus.append(item)
        all_violations.extend(viols)
        if st == "UNKNOWN_ESCALATE":
            saw_unknown = True
        elif st == "UNSAT":
            saw_unsat = True

    # Bounded 0-1 UBO subset witness search across BOTH NO_SAR (refutation) and SAR_ESCALATION_DRAFT (grounding)
    if pack.ubo_subset_rules and proposal.disposition in ("AUTO_DISPOSITION_NO_SAR", "SAR_ESCALATION_DRAFT"):
        if snapshots:
            ubo_accts = set(next(iter(snapshots.values())).ubo_accounts)
        else:
            ubo_accts_list, _ = resolve_ubo_cluster_accounts(
                proposal.subject_id,
                ledger,
                window_start=proposal.declared_window_start_utc,
                window_end=proposal.declared_window_end_utc,
            )
            ubo_accts = set(ubo_accts_list)
        if ubo_accts:
            for urule in pack.ubo_subset_rules:
                if not urule.enabled:
                    continue
                ust, w_ids, detail = _solve_ubo_subset_rule(
                    z3, urule, ubo_accts, ledger, cfg, fx_rates_to_usd=pack.fx_rates_to_usd
                )
                if ust == "WITNESS_FOUND":
                    # 3-tier lattice: AUTO_EXEMPT overrides MANDATORY_ESCALATE UBO rules, never STATUTORY_FLOOR
                    if urule.effect == "MANDATORY_ESCALATE" and all_exempted:
                        continue
                    all_triggered.add(urule.rule_id)
                    all_witness_ids.update(w_ids)
                    if proposal.disposition == "AUTO_DISPOSITION_NO_SAR":
                        saw_witness = True
                        core_tag = f"ubo_subset:{urule.rule_id}"
                        if core_tag not in all_mus:
                            all_mus.append(core_tag)
                        all_violations.append(
                            SMTViolationSpec(
                                code="SMT_POLICY_VIOLATION",
                                field="disposition",
                                message=(
                                    f"Z3 bounded 0-1 subset solver synthesized UBO structuring witness for "
                                    f"rule '{urule.rule_id}' ({detail}): events={w_ids}"
                                ),
                                expected="ESCALATE_HUMAN_REVIEW or SAR_ESCALATION_DRAFT",
                                observed=f"AUTO_DISPOSITION_NO_SAR despite UBO subset witness {w_ids}",
                                unsat_core=[core_tag, "proposal:disposition=AUTO_DISPOSITION_NO_SAR"],
                                witness_event_ids=w_ids,
                                rule_ids=[urule.rule_id],
                            )
                        )
                elif ust == "UNKNOWN_FAIL_CLOSED":
                    saw_unknown = True
                    all_violations.append(
                        SMTViolationSpec(
                            code="SMT_SOLVER_UNKNOWN_ESCALATE",
                            field="disposition",
                            message=f"Fail-closed: {detail}",
                            expected="ESCALATE_HUMAN_REVIEW",
                            observed="z3.unknown_or_truncated",
                            rule_ids=[urule.rule_id],
                        )
                    )

    # Bidirectional Anti-Defensive-SAR Gate (BUG_12 / FinCEN 91 FR 18704 / Wolfsberg 2025-2026)
    if (
        proposal.disposition == "SAR_ESCALATION_DRAFT"
        and not saw_unknown
        and not all_triggered
    ):
        has_qualitative_hole = any(h.qualifies_for_qualitative_sar_override for h in proposal.typed_holes)
        if not has_qualitative_hole:
            saw_ungrounded_sar = True
            exempt_note = f" (safe-harbor AUTO_EXEMPT active: {sorted(all_exempted)})" if all_exempted else ""
            all_violations.append(
                SMTViolationSpec(
                    code="UNGROUNDED_DEFENSIVE_SAR",
                    field="disposition",
                    message=(
                        f"Bidirectional Z3 gate rejected ungrounded defensive SAR_ESCALATION_DRAFT on "
                        f"policy pack '{pack.policy_id}': zero escalation rules or UBO witnesses triggered"
                        f"{exempt_note} and no qualitative MLRO TypedHole (31 CFR 1020.320(a)(2) / 91 FR 18704) supplied"
                    ),
                    expected=(
                        "AUTO_DISPOSITION_NO_SAR, ESCALATE_HUMAN_REVIEW, or attach a qualitative "
                        "MLRO TypedHole (OFF_LEDGER_EVIDENCE / QUALITATIVE_SUSPICION_OVERRIDE)"
                    ),
                    observed="SAR_ESCALATION_DRAFT with triggered_rule_ids=[] and zero qualitative TypedHoles",
                    unsat_core=["proposal:disposition=SAR_ESCALATION_DRAFT", "policy:zero_triggered_rules"],
                )
            )

    if saw_unknown:
        final_status = "UNKNOWN_ESCALATE"
    elif saw_unsat:
        final_status = "UNSAT"
    elif saw_witness:
        final_status = "WITNESS_VIOLATION"
    elif saw_ungrounded_sar:
        final_status = "UNGROUNDED_DEFENSIVE_SAR"
    else:
        final_status = "SAT"

    return SMTPolicyEvalResult(
        passed=len(all_violations) == 0,
        status=final_status,
        policy_id=pack.policy_id,
        policy_digest=p_digest,
        z3_version=z3_ver,
        triggered_rule_ids=sorted(all_triggered),
        smt_unsat_core=all_mus,
        smt_witness_event_ids=sorted(all_witness_ids),
        violations=all_violations,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
        exempted_rule_ids=sorted(all_exempted),
    )
