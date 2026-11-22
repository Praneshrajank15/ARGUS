"""Optional Z3 Formal SMT Bank Policy Verification Engine (`argus-verify[smt]`).

Lazy-imports `z3` strictly on demand so core `argus-verify` runs with zero SMT dependency.
Compiles `BankPolicyPack` declarative ASTs into exact-integer quantifier-free linear integer
arithmetic (`QF_LIA`) with ZERO binary floating-point values (`z3.FP` is never used).

Hard Formal & Security Invariants:
  1. Unified compiler: ONE `_compile_expr` function drives both static policy verification
     (`verify_policy_pack_smt`, `check_policy_regression_smt`) and runtime proposal proofs
     (`verify_proposal_with_policy_smt`), preventing analyzer/evaluator semantic drift.
  2. Thread safety: every call allocates a fresh isolated `z3.Context()` (safe under concurrent
     FastAPI threadpools).
  3. Determinism & DoS defense: every `z3.Solver` sets `random_seed`, CPU-independent `rlimit`,
     and wall-clock `timeout`.
  4. Fail-closed on `z3.unknown`: NEVER clears `AUTO_DISPOSITION_NO_SAR` or passes verification
     on solver timeout, `rlimit` exhaustion, or bounded subset truncation — always emits
     `SMT_SOLVER_UNKNOWN_ESCALATE`.
  5. Exact minimal UNSAT cores (MUS): combines Z3 `core.minimize=True` with a bounded 1-pass
     deletion verification (`len(core) <= 32`) to guarantee irreducible diagnostics for repair.
"""
from __future__ import annotations

import importlib.util
import math
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from fractions import Fraction
from typing import Any

from .canonical import CanonicalError, decimal_string, exact_sum, parse_non_negative_money, parse_utc_timestamp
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
    extract_subject_policy_metrics,
    resolve_ubo_cluster_accounts,
)
from .proposer import NoThresholdBreachClaim, ProposedInvestigation


class SMTUnavailableError(ImportError):
    """Raised when formal SMT verification is requested without `argus-verify[smt]` installed."""


def is_smt_available() -> bool:
    """Return True if optional `z3-solver` is importable in the current environment."""
    return importlib.util.find_spec("z3") is not None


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

    code: str  # "SMT_POLICY_VIOLATION" | "SMT_SOLVER_UNKNOWN_ESCALATE"
    field: str
    message: str
    expected: str | None = None
    observed: str | None = None
    unsat_core: list[str] = field(default_factory=list)
    witness_event_ids: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SMTPolicyEvalResult:
    """Runtime Z3 formal policy verification outcome for a single proposal + ledger."""

    passed: bool
    status: str  # "SAT" | "UNSAT" | "WITNESS_VIOLATION" | "UNKNOWN_ESCALATE"
    policy_id: str
    policy_digest: str
    z3_version: str
    triggered_rule_ids: list[str]
    smt_unsat_core: list[str]
    smt_witness_event_ids: list[str]
    violations: list[SMTViolationSpec]
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "status": self.status,
            "policy_id": self.policy_id,
            "policy_digest": self.policy_digest,
            "z3_version": self.z3_version,
            "triggered_rule_ids": list(self.triggered_rule_ids),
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
    def create(cls, z3: Any, ctx: Any) -> _SymbolicEnv:
        mvars = {name: z3.Int(f"m_{name}", ctx=ctx) for name in sorted(ALL_POLICY_METRICS)}
        avars = {name: z3.Bool(f"a_{name}", ctx=ctx) for name in sorted(ALL_POLICY_ATTRIBUTES)}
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
        # Strict positive denominator guard prevents 0/0 false positives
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
        for c in candidate:
            if c in tracked_formulas:
                probe.add(tracked_formulas[c])
        if probe.check() == z3.unsat:
            reduced = candidate
    return sorted(reduced)


# ─────────────────────────────────────────────────────────────────────────────
# Static Policy Pack Verification & Regression Diff
# ─────────────────────────────────────────────────────────────────────────────


def _currencies_overlap(c1: str | None, c2: str | None) -> bool:
    return c1 is None or c2 is None or c1 == c2


def verify_policy_pack_smt(
    pack: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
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

    # 2. Contradiction & Statutory Floor Bypass checks: (STATUTORY_FLOOR | MANDATORY_ESCALATE) vs AUTO_EXEMPT
    esc_rules = [r for r in enabled_rules if r.effect in ("MANDATORY_ESCALATE", "STATUTORY_FLOOR")]
    exempt_rules = [r for r in enabled_rules if r.effect == "AUTO_EXEMPT"]

    floor_checked_unknown = False
    for er in esc_rules:
        for xr in exempt_rules:
            if not _currencies_overlap(er.currency, xr.currency):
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
        rules_checked=len(enabled_rules),
        floor_preserved_proof=floor_preserved,
        contradictions=contradictions,
        statutory_floor_bypasses=statutory_bypasses,
        dead_rules=dead_rules,
        unknown_checks=unknown_checks,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )


def _compile_pack_escalation_formula(pack: BankPolicyPack, env: _SymbolicEnv) -> Any:
    """Compile the exact runtime escalation disjunction (all enabled STATUTORY_FLOOR | MANDATORY_ESCALATE)."""
    z3 = env.z3
    ctx = env.ctx
    terms = [
        _compile_expr(r.condition, env)
        for r in pack.rules
        if r.enabled and r.effect in ("STATUTORY_FLOOR", "MANDATORY_ESCALATE")
    ]
    if not terms:
        return z3.BoolVal(False, ctx=ctx)
    return terms[0] if len(terms) == 1 else z3.Or(*terms)


def check_policy_regression_smt(
    baseline: BankPolicyPack,
    candidate: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
) -> PolicyRegressionReport:
    """Formally prove whether `candidate` weakens coverage relative to `baseline` (policy regression diff)."""
    t0 = time.perf_counter()
    z3 = _import_z3()
    cfg = config or SMTConfig()
    z3_ver = z3.get_version_string()

    # Check 1: Relaxation / Regression — baseline escalates AND candidate does NOT escalate
    ctx1 = z3.Context()
    env1 = _SymbolicEnv.create(z3, ctx1)
    s1 = _new_solver(z3, ctx1, cfg)
    for _, ax in _domain_axioms(env1, baseline):
        s1.add(ax)
    base_esc_1 = _compile_pack_escalation_formula(baseline, env1)
    cand_esc_1 = _compile_pack_escalation_formula(candidate, env1)
    s1.add(z3.And(base_esc_1, z3.Not(cand_esc_1)))
    res1 = s1.check()

    relaxation_ce: dict[str, Any] | None = None
    unknown_reason: str | None = None
    if res1 == z3.sat:
        relaxation_ce = _decode_model(s1.model(), env1)
    elif res1 == z3.unknown:
        unknown_reason = f"relaxation_check:{s1.reason_unknown()}"

    # Check 2: Tightening — candidate escalates AND baseline does NOT escalate
    ctx2 = z3.Context()
    env2 = _SymbolicEnv.create(z3, ctx2)
    s2 = _new_solver(z3, ctx2, cfg)
    for _, ax in _domain_axioms(env2, candidate):
        s2.add(ax)
    base_esc_2 = _compile_pack_escalation_formula(baseline, env2)
    cand_esc_2 = _compile_pack_escalation_formula(candidate, env2)
    s2.add(z3.And(cand_esc_2, z3.Not(base_esc_2)))
    res2 = s2.check()

    tightening_witness: dict[str, Any] | None = None
    if res2 == z3.sat:
        tightening_witness = _decode_model(s2.model(), env2)
    elif res2 == z3.unknown and unknown_reason is None:
        unknown_reason = f"tightening_check:{s2.reason_unknown()}"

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
) -> tuple[str, list[str], str | None]:
    """Solve 0-1 QF_LIA subset witness search for a single `UBOSubsetRule`.

    Returns `(status, witness_event_ids, detail)` where status is one of:
      `"WITNESS_FOUND"`, `"NO_WITNESS"`, `"UNKNOWN_FAIL_CLOSED"`.
    """
    lo = Decimal(rule.min_tx_amount)
    hi = Decimal(rule.max_tx_amount) if rule.max_tx_amount is not None else None
    min_total_dec = Decimal(rule.min_subset_total)
    min_total_scaled = _decimal_to_scaled_int(min_total_dec)

    by_currency: dict[str, list[TransactionRecord]] = {}
    for tx_id in sorted(ledger.transactions):
        if not ledger.eligibility(tx_id)[0]:
            continue
        tx = ledger.transactions[tx_id]
        if rule.currency is not None and tx.currency != rule.currency:
            continue
        in_dir = tx.target_account_id in ubo_accts
        out_dir = tx.source_account_id in ubo_accts
        if rule.direction == "INFLOW" and not in_dir:
            continue
        if rule.direction == "OUTFLOW" and not out_dir:
            continue
        if rule.direction == "BOTH" and not (in_dir or out_dir):
            continue
        amt = Decimal(tx.amount)
        if amt < lo or (hi is not None and amt > hi):
            continue
        by_currency.setdefault(tx.currency, []).append(tx)

    for cur in sorted(by_currency):
        all_cands = by_currency[cur]
        if len(all_cands) < rule.min_subset_count:
            continue

        truncated = len(all_cands) > cfg.max_subset_candidates
        if truncated:
            # Deterministic priority order: largest amounts first for witness search
            cands = sorted(all_cands, key=lambda t: (-Decimal(t.amount), t.event_at, t.id))[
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
        for idx, tx in enumerate(cands):
            xi = xs[idx]
            solver.add(xi >= zero, xi <= one)
            ev_dt = parse_utc_timestamp(tx.event_at)
            cand_dts.append(ev_dt)
            epoch_us = (ev_dt - epoch) // timedelta(microseconds=1)
            t_i = z3.IntVal(epoch_us, ctx=ctx)
            solver.add(z3.Implies(xi == one, z3.And(t_start <= t_i, t_i <= t_start + win_us)))
            amt_scaled = _decimal_to_scaled_int(Decimal(tx.amount))
            weighted_terms.append(xi * z3.IntVal(amt_scaled, ctx=ctx))

            touched = set()
            if tx.source_account_id in ubo_accts:
                touched.add(tx.source_account_id)
            if tx.target_account_id in ubo_accts:
                touched.add(tx.target_account_id)
            for aid in touched:
                acct_to_indices.setdefault(aid, []).append(idx)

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
            witness_txs = [cands[i] for i in witness_indices]
            # Defense-in-depth exact Python Decimal + chronology + account diversity re-check
            exact_tot = exact_sum(Decimal(t.amount) for t in witness_txs)
            witness_dts = [cand_dts[i] for i in witness_indices]
            span_ok = (
                not witness_dts
                or (max(witness_dts) - min(witness_dts)) <= timedelta(seconds=rule.window_seconds)
            )
            distinct_ubo_accts = {
                aid
                for t in witness_txs
                for aid in (t.source_account_id, t.target_account_id)
                if aid in ubo_accts
            }
            if (
                len(witness_txs) < rule.min_subset_count
                or (rule.max_subset_count is not None and len(witness_txs) > rule.max_subset_count)
                or exact_tot < min_total_dec
                or not span_ok
                or len(distinct_ubo_accts) < rule.min_distinct_accounts
            ):
                return (
                    "UNKNOWN_FAIL_CLOSED",
                    [],
                    f"Witness post-check failed for UBOSubsetRule '{rule.rule_id}'",
                )
            witness_ids = sorted(t.id for t in witness_txs)
            return (
                "WITNESS_FOUND",
                witness_ids,
                f"{cur} {decimal_string(exact_tot)} across {len(witness_ids)} UBO events",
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
# Runtime Proposal Formal Verification with Minimal UNSAT Core
# ─────────────────────────────────────────────────────────────────────────────


def _evaluate_snapshot_smt(
    z3: Any,
    cur: str,
    snap: SubjectMetricSnapshot,
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    cfg: SMTConfig,
) -> tuple[str, list[str], list[str], list[SMTViolationSpec]]:
    """Run isolated-context Z3 check on one currency snapshot.

    Returns `(status, triggered_rules, mus_labels, violations)`.
    """
    applicable_rules: list[PolicyRule] = [
        r for r in pack.rules if r.enabled and (r.currency is None or r.currency == cur)
    ]
    applicable_breach_claims: list[NoThresholdBreachClaim] = [
        c for c in proposal.factual_claims if isinstance(c, NoThresholdBreachClaim) and c.currency == cur
    ]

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

    # 2. Pin any exact NoThresholdBreachClaim matching this currency
    for claim in applicable_breach_claims:
        start_dt = parse_utc_timestamp(claim.window_start_utc)
        end_dt = parse_utc_timestamp(claim.window_end_utc)
        acct_set = set(claim.account_ids)
        win_amts: list[Decimal] = []
        for tx_id in sorted(ledger.transactions):
            if not ledger.eligibility(tx_id)[0]:
                continue
            tx = ledger.transactions[tx_id]
            if tx.currency != cur:
                continue
            if tx.source_account_id not in acct_set and tx.target_account_id not in acct_set:
                continue
            ev_dt = parse_utc_timestamp(tx.event_at)
            if start_dt <= ev_dt <= end_dt:
                win_amts.append(Decimal(tx.amount))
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

    # 3. Assert policy escalation constraints against proposal disposition
    allow_no_sar = z3.Bool("allow_no_sar", ctx=ctx)
    if proposal.disposition == "AUTO_DISPOSITION_NO_SAR":
        lbl_disp = "proposal:disposition=AUTO_DISPOSITION_NO_SAR"
        solver.assert_and_track(allow_no_sar, lbl_disp)
        tracked[lbl_disp] = allow_no_sar

    for rule in applicable_rules:
        if rule.effect in ("STATUTORY_FLOOR", "MANDATORY_ESCALATE"):
            prefix = "statutory" if rule.effect == "STATUTORY_FLOOR" else "policy"
            lbl_rule = f"{prefix}:{rule.rule_id}"
            r_formula = z3.Implies(_compile_expr(rule.condition, env), z3.Not(allow_no_sar))
            solver.assert_and_track(r_formula, lbl_rule)
            tracked[lbl_rule] = r_formula

    # Also enforce domain axioms as untracked background consistency constraints (exercises QF_LIA)
    for _, ax in _domain_axioms(env, pack):
        solver.add(ax)

    res = solver.check()
    if res == z3.unknown:
        reason = solver.reason_unknown()
        return (
            "UNKNOWN_ESCALATE",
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

    # Identify every enabled rule whose condition holds on this exact snapshot (incremental push/pop)
    triggered: list[str] = []
    if applicable_rules:
        probe = _new_solver(z3, ctx, cfg)
        for name in sorted(ALL_POLICY_METRICS):
            probe.add(env.metrics[name] == z3.IntVal(_metric_value_to_int(name, snap.metrics[name]), ctx=ctx))
        for name in sorted(ALL_POLICY_ATTRIBUTES):
            probe.add(env.attributes[name] if snap.attributes[name] else z3.Not(env.attributes[name]))
        for rule in applicable_rules:
            probe.push()
            probe.add(_compile_expr(rule.condition, env))
            p_res = probe.check()
            probe.pop()
            if p_res == z3.unknown:
                reason = probe.reason_unknown()
                return (
                    "UNKNOWN_ESCALATE",
                    triggered,
                    [],
                    [
                        SMTViolationSpec(
                            code="SMT_SOLVER_UNKNOWN_ESCALATE",
                            field="disposition",
                            message=(
                                f"Fail-closed: Z3 SMT solver returned unknown evaluating rule '{rule.rule_id}' "
                                f"({cur}, reason={reason!r}); human BSA escalation required"
                            ),
                            expected="ESCALATE_HUMAN_REVIEW",
                            observed=f"z3.unknown ({reason})",
                            rule_ids=[rule.rule_id],
                        )
                    ],
                )
            if p_res == z3.sat:
                triggered.append(rule.rule_id)

    if res == z3.unsat:
        raw_core = [str(c) for c in solver.unsat_core()]
        mus = _minimize_unsat_core_exact(z3, tracked, raw_core, cfg, ctx)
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
            observed=f"{proposal.disposition} violates rules {core_rule_ids or triggered}",
            unsat_core=mus,
            rule_ids=sorted(set(core_rule_ids or triggered)),
        )
        return "UNSAT", sorted(set(triggered)), mus, [viol]

    return "SAT", sorted(set(triggered)), [], []


def verify_proposal_with_policy_smt(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    *,
    config: SMTConfig | None = None,
) -> SMTPolicyEvalResult:
    """Formally verify an investigation/No-SAR proposal against a custom `BankPolicyPack` via Z3."""
    t0 = time.perf_counter()
    z3 = _import_z3()
    cfg = config or SMTConfig()
    z3_ver = z3.get_version_string()
    policy_digest = pack.policy_digest()

    try:
        snapshots = extract_subject_policy_metrics(proposal, ledger, pack)
    except Exception as exc:
        return SMTPolicyEvalResult(
            passed=False,
            status="UNKNOWN_ESCALATE",
            policy_id=pack.policy_id,
            policy_digest=policy_digest,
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
    all_mus: list[str] = []
    all_witness_ids: set[str] = set()
    all_violations: list[SMTViolationSpec] = []
    saw_unknown = False
    saw_unsat = False
    saw_witness = False

    for cur in sorted(snapshots):
        snap = snapshots[cur]
        st, trig, mus, viols = _evaluate_snapshot_smt(z3, cur, snap, proposal, ledger, pack, cfg)
        all_triggered.update(trig)
        for item in mus:
            if item not in all_mus:
                all_mus.append(item)
        all_violations.extend(viols)
        if st == "UNKNOWN_ESCALATE":
            saw_unknown = True
        elif st == "UNSAT":
            saw_unsat = True

    # Bounded 0-1 UBO subset witness search on AUTO_DISPOSITION_NO_SAR
    if proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and pack.ubo_subset_rules:
        ubo_accts_list, _ = resolve_ubo_cluster_accounts(proposal.subject_id, ledger)
        ubo_accts = set(ubo_accts_list)
        if ubo_accts:
            for urule in pack.ubo_subset_rules:
                if not urule.enabled:
                    continue
                ust, w_ids, detail = _solve_ubo_subset_rule(z3, urule, ubo_accts, ledger, cfg)
                if ust == "WITNESS_FOUND":
                    saw_witness = True
                    all_triggered.add(urule.rule_id)
                    all_witness_ids.update(w_ids)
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

    if saw_unknown:
        final_status = "UNKNOWN_ESCALATE"
    elif saw_unsat:
        final_status = "UNSAT"
    elif saw_witness:
        final_status = "WITNESS_VIOLATION"
    else:
        final_status = "SAT"

    return SMTPolicyEvalResult(
        passed=len(all_violations) == 0,
        status=final_status,
        policy_id=pack.policy_id,
        policy_digest=policy_digest,
        z3_version=z3_ver,
        triggered_rule_ids=sorted(all_triggered),
        smt_unsat_core=all_mus,
        smt_witness_event_ids=sorted(all_witness_ids),
        violations=all_violations,
        duration_ms=(time.perf_counter() - t0) * 1000.0,
    )
