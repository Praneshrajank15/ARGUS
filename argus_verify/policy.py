"""Pure-Python Declarative Bank Policy AST, Safe Expression Parser & Exact Metric Extractor.

Zero Z3 dependency in this module: core `argus-verify` can construct, validate, canonicalize
(RFC-8785 `policy_digest`), serialize, and extract exact-Decimal subject metrics without
installing `z3-solver`. Formal SMT verification and bounded subset witness synthesis live in
`argus_verify.smt_policy` (`pip install 'argus-verify[smt]'`).

Hard Security & Mathematical Invariants:
  - Zero `eval()`, `exec()`, or `ast.parse()`.
  - All monetary thresholds and FX reference rates are plain non-scientific exact decimal strings.
  - Hard AST bounds (`MAX_POLICY_RULES=64`, `MAX_AST_DEPTH=8`, `MAX_AST_NODES=256`) prevent DoS.
  - Chronological FIFO inflow-bucket capacity matching guarantees
    `0 <= rapid_pass_through_outflow <= in_window_inflow <= min(total_inflow, total_outflow)`.
  - Temporal ownership resolution uses `active_relationships_in_window` / `owners_at(event_dt)`.
  - Multi-currency USD-equivalent snapshot (`USD_EQUIV`) + `fx_rates_to_usd` pinned in `policy_digest`.
"""
from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from fractions import Fraction
from typing import Annotated, Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .canonical import (
    canonical_digest,
    decimal_string,
    exact_sum,
    parse_non_negative_money,
    parse_positive_money,
    parse_utc_timestamp,
)
from .completeness import (
    DEFAULT_FX_RATES_TO_USD,
    CompletenessReport,
    CounterfactualPolicy,
    _find_layering_counterexample_with_status,
    _find_scatter_gather_counterexample,
    _infer_ledger_activity_window,
    check_material_completeness,
    convert_amount_to_usd_exact,
    resolve_subject_accounts,
)
from .ledger import CanonicalLedger, TransactionRecord
from .proposer import ProposedInvestigation

POLICY_SCHEMA_VERSION: Literal["argus-policy-v1"] = "argus-policy-v1"
POLICY_DIGEST_DOMAIN = b"argus.policy.pack.v1"

MAX_POLICY_RULES = 64
MAX_UBO_SUBSET_RULES = 16
MAX_AST_DEPTH = 8
MAX_AST_NODES = 256
MAX_PACK_TOTAL_AST_NODES = 2048
MAX_EXPR_TOKENS = 256

DECIMAL_SCALE_EXPONENT = 10
DECIMAL_SCALE = 10**DECIMAL_SCALE_EXPONENT

ComparisonOp = Literal[">", ">=", "<", "<=", "==", "!="]

# Monetary / fractional metrics (encoded as 10^10-scaled exact z3.Int)
DECIMAL_METRICS: frozenset[str] = frozenset({
    "total_inflow",
    "total_outflow",
    "total_volume",
    "max_tx_amount",
    "rolling_48h_structuring_volume",
    "ubo_aggregated_volume",
    "cash_volume",
    "eft_rail_volume",
    "rapid_pass_through_outflow",
    "layering_chain_volume",
    "scatter_gather_volume",
    "omitted_volume",
    "window_hours",
})

# Non-negative integer count metrics (encoded as unscaled exact z3.Int)
INTEGER_METRICS: frozenset[str] = frozenset({
    "tx_count",
    "inflow_count",
    "outflow_count",
    "eft_rail_count",
    "distinct_currencies",
    "unique_counterparties",
    "rolling_48h_structuring_count",
    "ubo_account_count",
    "layering_max_hops",
    "scatter_gather_branches",
})

ALL_POLICY_METRICS: frozenset[str] = DECIMAL_METRICS | INTEGER_METRICS

PolicyMetricName = Literal[
    "total_inflow",
    "total_outflow",
    "total_volume",
    "max_tx_amount",
    "rolling_48h_structuring_volume",
    "ubo_aggregated_volume",
    "cash_volume",
    "eft_rail_volume",
    "rapid_pass_through_outflow",
    "layering_chain_volume",
    "scatter_gather_volume",
    "omitted_volume",
    "window_hours",
    "tx_count",
    "inflow_count",
    "outflow_count",
    "eft_rail_count",
    "distinct_currencies",
    "unique_counterparties",
    "rolling_48h_structuring_count",
    "ubo_account_count",
    "layering_max_hops",
    "scatter_gather_branches",
]

# Standard FFIEC electronic funds transfer & GENIUS Act (Pub. L. 119-27) digital/agentic payment rails
_EFT_RAIL_FORMATS: frozenset[str] = frozenset({
    "ach",
    "wire",
    "bitcoin",
    "swift",
    "fedwire",
    "sepa",
    "crypto",
    "usdc",
    "pyusd",
    "acp",
    "mpp",
    "x402",
    "upi",
    "rtp",
})

PolicyAttributeName = Literal[
    "verified_payroll",
    "verified_merchant",
    "low_risk_corridor",
    "exempt_entity",
    "high_risk_jurisdiction",
    "has_crypto_activity",
    "has_cross_currency_fx",
    "is_business_entity",
    "is_person_entity",
    "reconciled_ledger",
]

ALL_POLICY_ATTRIBUTES: frozenset[str] = frozenset({
    "verified_payroll",
    "verified_merchant",
    "low_risk_corridor",
    "exempt_entity",
    "high_risk_jurisdiction",
    "has_crypto_activity",
    "has_cross_currency_fx",
    "is_business_entity",
    "is_person_entity",
    "reconciled_ledger",
})

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_ISO_CURRENCY_RE = re.compile(r"^[A-Z]{3,5}$")


class PolicyError(ValueError):
    """Raised when a declarative BankPolicyPack or policy expression is malformed or unsafe."""


class MetricComparison(BaseModel):
    """Exact comparison between a ledger-derived subject metric and a constant threshold."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["METRIC"] = "METRIC"
    metric: PolicyMetricName
    op: ComparisonOp
    value: str = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _validate_value(self) -> MetricComparison:
        dec = parse_non_negative_money(self.value)
        if self.metric in INTEGER_METRICS and dec != dec.to_integral_value():
            raise ValueError(f"Integer metric '{self.metric}' requires an integer threshold, got {self.value!r}")
        self.value = decimal_string(dec)
        return self


class RatioComparison(BaseModel):
    """Linearized ratio predicate `(denominator >= min_denominator) AND (numerator / denominator <op> threshold)`.

    Compiles into exact integer QF_LIA via cross-multiplication with a strict positive denominator
    guard so `0 / 0` can never falsely satisfy the predicate.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["RATIO"] = "RATIO"
    numerator: PolicyMetricName
    denominator: PolicyMetricName
    op: ComparisonOp
    threshold: str = Field(min_length=1, max_length=64)
    min_denominator: str = Field(default="1", min_length=1, max_length=64)

    @model_validator(mode="after")
    def _validate_ratio(self) -> RatioComparison:
        self.threshold = decimal_string(parse_non_negative_money(self.threshold))
        min_den = parse_positive_money(self.min_denominator)
        if self.denominator in INTEGER_METRICS and min_den != min_den.to_integral_value():
            raise ValueError(
                f"Integer denominator '{self.denominator}' requires a positive integer min_denominator, "
                f"got {self.min_denominator!r}"
            )
        self.min_denominator = decimal_string(min_den)
        return self


class EntityAttributePredicate(BaseModel):
    """Boolean predicate over pinned ledger metadata or signed BankPolicyPack registries."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["ATTRIBUTE"] = "ATTRIBUTE"
    attribute: PolicyAttributeName
    expected: bool = True


class AllOfExpr(BaseModel):
    """Logical conjunction (AND) of child policy expressions."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["ALL"] = "ALL"
    children: list[PolicyExpr] = Field(min_length=1, max_length=MAX_AST_NODES)


class AnyOfExpr(BaseModel):
    """Logical disjunction (OR) of child policy expressions."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["ANY"] = "ANY"
    children: list[PolicyExpr] = Field(min_length=1, max_length=MAX_AST_NODES)


class NotExpr(BaseModel):
    """Logical negation (NOT) of a child policy expression."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["NOT"] = "NOT"
    child: PolicyExpr


class ImpliesExpr(BaseModel):
    """Logical implication (`antecedent -> consequent`)."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["IMPLIES"] = "IMPLIES"
    antecedent: PolicyExpr
    consequent: PolicyExpr


PolicyExpr = Annotated[
    MetricComparison
    | RatioComparison
    | EntityAttributePredicate
    | AllOfExpr
    | AnyOfExpr
    | NotExpr
    | ImpliesExpr,
    Field(discriminator="kind"),
]

AllOfExpr.model_rebuild()
AnyOfExpr.model_rebuild()
NotExpr.model_rebuild()
ImpliesExpr.model_rebuild()


def ast_metrics(expr: PolicyExpr) -> tuple[int, int]:
    """Return `(max_depth, node_count)` for a PolicyExpr AST iteratively/boundedly."""
    max_depth = 0
    node_count = 0
    stack: list[tuple[PolicyExpr, int]] = [(expr, 1)]
    while stack:
        node, depth = stack.pop()
        node_count += 1
        if depth > max_depth:
            max_depth = depth
        if node_count > MAX_AST_NODES + 1 or depth > MAX_AST_DEPTH + 1:
            return max_depth, node_count
        if isinstance(node, (AllOfExpr, AnyOfExpr)):
            for child in node.children:
                stack.append((child, depth + 1))
        elif isinstance(node, NotExpr):
            stack.append((node.child, depth + 1))
        elif isinstance(node, ImpliesExpr):
            stack.append((node.antecedent, depth + 1))
            stack.append((node.consequent, depth + 1))
    return max_depth, node_count


class PolicyRule(BaseModel):
    """Single declarative institutional compliance rule inside a BankPolicyPack."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=64)
    effect: Literal["MANDATORY_ESCALATE", "AUTO_EXEMPT", "STATUTORY_FLOOR"]
    description: str = Field(min_length=1, max_length=512)
    condition: PolicyExpr
    citation: str | None = Field(default=None, max_length=128)
    currency: str | None = Field(default=None, max_length=5)
    enabled: bool = True

    @field_validator("rule_id")
    @classmethod
    def _clean_rule_id(cls, value: str) -> str:
        if not _RULE_ID_RE.fullmatch(value):
            raise ValueError(f"Invalid rule_id {value!r}: must match ^[A-Za-z0-9_.-]{{1,64}}$")
        return value

    @field_validator("currency", mode="before")
    @classmethod
    def _clean_currency(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip().upper()
        if not _ISO_CURRENCY_RE.fullmatch(s):
            raise ValueError(f"Invalid ISO currency code: {value!r}")
        return s

    @model_validator(mode="after")
    def _validate_ast_bounds(self) -> PolicyRule:
        depth, nodes = ast_metrics(self.condition)
        if depth > MAX_AST_DEPTH:
            raise ValueError(f"Rule '{self.rule_id}' AST depth {depth} exceeds MAX_AST_DEPTH ({MAX_AST_DEPTH})")
        if nodes > MAX_AST_NODES:
            raise ValueError(f"Rule '{self.rule_id}' AST node count {nodes} exceeds MAX_AST_NODES ({MAX_AST_NODES})")
        return self


class UBOSubsetRule(BaseModel):
    """Bounded 0-1 integer linear subset-witness rule across a UBO's accounts.

    Finds exact subsets of eligible external-boundary transactions across accounts controlled by
    the same UBO/entity whose exact sum meets `min_subset_total` within `window_seconds`.
    """

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=512)
    effect: Literal["MANDATORY_ESCALATE", "STATUTORY_FLOOR"] = "MANDATORY_ESCALATE"
    currency: str | None = Field(default=None, max_length=5)
    direction: Literal["INFLOW", "OUTFLOW", "BOTH"] = "BOTH"
    min_tx_amount: str = Field(default="0.01", min_length=1, max_length=64)
    max_tx_amount: str | None = Field(default=None, max_length=64)
    min_subset_total: str = Field(min_length=1, max_length=64)
    min_subset_count: int = Field(default=2, ge=1, le=64)
    max_subset_count: int | None = Field(default=None, ge=1, le=64)
    min_distinct_accounts: int = Field(default=1, ge=1, le=32)
    window_seconds: int = Field(default=172_800, ge=1, le=31_536_000)
    citation: str | None = Field(default=None, max_length=128)
    enabled: bool = True

    @field_validator("rule_id")
    @classmethod
    def _clean_rule_id(cls, value: str) -> str:
        if not _RULE_ID_RE.fullmatch(value):
            raise ValueError(f"Invalid rule_id {value!r}")
        return value

    @field_validator("currency", mode="before")
    @classmethod
    def _clean_currency(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip().upper()
        if not _ISO_CURRENCY_RE.fullmatch(s):
            raise ValueError(f"Invalid ISO currency code: {value!r}")
        return s

    @model_validator(mode="after")
    def _validate_bounds(self) -> UBOSubsetRule:
        lo = parse_positive_money(self.min_tx_amount)
        self.min_tx_amount = decimal_string(lo)
        if self.max_tx_amount is not None:
            hi = parse_positive_money(self.max_tx_amount)
            if hi < lo:
                raise ValueError(f"UBOSubsetRule '{self.rule_id}': max_tx_amount < min_tx_amount")
            self.max_tx_amount = decimal_string(hi)
        self.min_subset_total = decimal_string(parse_positive_money(self.min_subset_total))
        if self.max_subset_count is not None and self.max_subset_count < self.min_subset_count:
            raise ValueError(f"UBOSubsetRule '{self.rule_id}': max_subset_count < min_subset_count")
        return self


class BankPolicyPack(BaseModel):
    """Cryptographically pinnable, zero-eval institutional AML policy pack."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["argus-policy-v1"] = POLICY_SCHEMA_VERSION
    policy_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=64)
    institution_name: str = Field(default="ARGUS Institutional Policy", min_length=1, max_length=256)
    description: str = Field(default="", max_length=2000)
    default_currency: str | None = Field(default=None, max_length=5)

    # Exact-Decimal feature extraction parameters pinned into policy_digest
    structuring_min_amount: str = Field(default="9000", min_length=1, max_length=64)
    structuring_max_amount: str = Field(default="9999.99", min_length=1, max_length=64)
    structuring_window_seconds: int = Field(default=172_800, ge=60, le=31_536_000)
    rapid_pass_through_window_seconds: int = Field(default=86_400, ge=60, le=31_536_000)
    layering_min_amount: str = Field(default="1000", min_length=1, max_length=64)
    layering_min_hops: int = Field(default=3, ge=2, le=8)
    layering_max_hop_delay_seconds: int = Field(default=43_200, ge=60, le=604_800)
    layering_decay_max: str = Field(default="0.15", min_length=1, max_length=64)

    # Pinned institutional FX reference rates (1 unit of CCY -> USD) committed into policy_digest
    fx_rates_to_usd: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_FX_RATES_TO_USD))

    # Bank-signed safe-harbor & risk registries (never populated from LLM prose)
    exempt_entity_ids: list[str] = Field(default_factory=list)
    verified_payroll_entities: list[str] = Field(default_factory=list)
    verified_merchant_entities: list[str] = Field(default_factory=list)
    low_risk_corridor_entities: list[str] = Field(default_factory=list)
    low_risk_countries: list[str] = Field(default_factory=list)
    high_risk_countries: list[str] = Field(default_factory=list)

    rules: list[PolicyRule] = Field(default_factory=list, max_length=MAX_POLICY_RULES)
    ubo_subset_rules: list[UBOSubsetRule] = Field(default_factory=list, max_length=MAX_UBO_SUBSET_RULES)

    @field_validator("default_currency", mode="before")
    @classmethod
    def _clean_default_currency(cls, value: Any) -> str | None:
        if value in (None, ""):
            return None
        s = str(value).strip().upper()
        if not _ISO_CURRENCY_RE.fullmatch(s):
            raise ValueError(f"Invalid default_currency: {value!r}")
        return s

    @model_validator(mode="after")
    def _validate_pack(self) -> BankPolicyPack:
        s_min = parse_positive_money(self.structuring_min_amount)
        s_max = parse_positive_money(self.structuring_max_amount)
        if s_max < s_min:
            raise ValueError("structuring_max_amount must be >= structuring_min_amount")
        self.structuring_min_amount = decimal_string(s_min)
        self.structuring_max_amount = decimal_string(s_max)
        self.layering_min_amount = decimal_string(parse_non_negative_money(self.layering_min_amount))
        decay = parse_non_negative_money(self.layering_decay_max)
        if decay >= Decimal("1"):
            raise ValueError("layering_decay_max must be < 1")
        self.layering_decay_max = decimal_string(decay)

        # Normalize and validate deterministic FX reference rates
        norm_fx: dict[str, str] = {}
        for raw_cur, raw_rate in sorted(self.fx_rates_to_usd.items()):
            cur = str(raw_cur).strip().upper()
            if not _ISO_CURRENCY_RE.fullmatch(cur):
                raise ValueError(f"Invalid currency code in fx_rates_to_usd: {raw_cur!r}")
            if isinstance(raw_rate, float):
                raise ValueError(f"FX rate for {cur} must be a plain decimal string, never float")
            rate_dec = parse_positive_money(str(raw_rate))
            norm_fx[cur] = decimal_string(rate_dec)
        norm_fx.setdefault("USD", "1")
        if norm_fx["USD"] != "1":
            raise ValueError("fx_rates_to_usd['USD'] must equal '1'")
        self.fx_rates_to_usd = dict(sorted(norm_fx.items()))

        self.exempt_entity_ids = sorted(set(self.exempt_entity_ids))
        self.verified_payroll_entities = sorted(set(self.verified_payroll_entities))
        self.verified_merchant_entities = sorted(set(self.verified_merchant_entities))
        self.low_risk_corridor_entities = sorted(set(self.low_risk_corridor_entities))
        self.low_risk_countries = sorted({c.strip().upper() for c in self.low_risk_countries if c.strip()})
        self.high_risk_countries = sorted({c.strip().upper() for c in self.high_risk_countries if c.strip()})

        seen_ids: set[str] = set()
        total_nodes = 0
        for r in self.rules:
            if r.rule_id in seen_ids:
                raise ValueError(f"Duplicate rule_id '{r.rule_id}' in BankPolicyPack")
            seen_ids.add(r.rule_id)
            _, n = ast_metrics(r.condition)
            total_nodes += n
        for ur in self.ubo_subset_rules:
            if ur.rule_id in seen_ids:
                raise ValueError(f"Duplicate rule_id '{ur.rule_id}' in BankPolicyPack")
            seen_ids.add(ur.rule_id)
        if total_nodes > MAX_PACK_TOTAL_AST_NODES:
            raise ValueError(
                f"Total AST nodes across pack ({total_nodes}) exceeds limit ({MAX_PACK_TOTAL_AST_NODES})"
            )
        return self

    def canonical_dict(self) -> dict[str, Any]:
        """Deterministic plain JSON-safe representation suitable for RFC-8785 hashing."""
        return self.model_dump(mode="json")

    def policy_digest(self) -> str:
        """Compute RFC-8785 domain-separated SHA-256 digest pinning every rule, FX rate, and registry."""
        return canonical_digest(self.canonical_dict(), domain=POLICY_DIGEST_DOMAIN)


# ─────────────────────────────────────────────────────────────────────────────
# Zero-eval Safe Recursive-Descent Policy Expression Parser
# ─────────────────────────────────────────────────────────────────────────────

_TOKEN_SPEC: list[tuple[str, str]] = [
    ("SPACE", r"\s+"),
    ("IMPLIES", r"->"),
    ("OP", r">=|<=|==|!=|>|<"),
    ("AND_SYM", r"&&"),
    ("OR_SYM", r"\|\|"),
    ("NOT_SYM", r"!"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("SLASH", r"/"),
    ("NUMBER", r"[0-9]+(?:\.[0-9]{1,10})?"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*"),
]
_TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pattern})" for name, pattern in _TOKEN_SPEC))


def _tokenize_expr(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if m is None:
            raise PolicyError(f"Unexpected character in policy expression at position {pos}: {text[pos:pos + 16]!r}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind == "SPACE":
            continue
        if kind == "IDENT":
            upper = val.upper()
            if upper in ("AND", "OR", "NOT", "WHERE", "IMPLIES"):
                kind = upper
                val = upper
            elif val.lower() in ("true", "false"):
                kind = "BOOL"
                val = val.lower()
        elif kind == "AND_SYM":
            kind = "AND"
        elif kind == "OR_SYM":
            kind = "OR"
        elif kind == "NOT_SYM":
            kind = "NOT"
        tokens.append((kind, val))
        if len(tokens) > MAX_EXPR_TOKENS:
            raise PolicyError(f"Policy expression exceeds maximum token limit ({MAX_EXPR_TOKENS})")
    if not tokens:
        raise PolicyError("Policy expression cannot be empty")
    return tokens


class _ExprParser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> tuple[str, str] | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consume(self, expected_kind: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise PolicyError(f"Unexpected end of policy expression (expected {expected_kind or 'token'})")
        if expected_kind is not None and tok[0] != expected_kind:
            raise PolicyError(f"Expected {expected_kind}, got {tok[0]} ({tok[1]!r})")
        self._pos += 1
        return tok

    def parse(self) -> PolicyExpr:
        node = self._parse_implies(depth=1)
        if self._peek() is not None:
            raise PolicyError(f"Unexpected trailing token in policy expression: {self._peek()!r}")
        d, n = ast_metrics(node)
        if d > MAX_AST_DEPTH or n > MAX_AST_NODES:
            raise PolicyError(f"Parsed policy expression exceeds AST limits (depth={d}, nodes={n})")
        return node

    def _parse_implies(self, depth: int) -> PolicyExpr:
        if depth > MAX_AST_DEPTH + 2:
            raise PolicyError(f"Policy expression nesting exceeds MAX_AST_DEPTH ({MAX_AST_DEPTH})")
        lhs = self._parse_or(depth)
        tok = self._peek()
        if tok is not None and tok[0] in ("IMPLIES",):
            self._consume()
            rhs = self._parse_implies(depth + 1)
            return ImpliesExpr(antecedent=lhs, consequent=rhs)
        return lhs

    def _parse_or(self, depth: int) -> PolicyExpr:
        children = [self._parse_and(depth)]
        while (tok := self._peek()) is not None and tok[0] == "OR":
            self._consume("OR")
            children.append(self._parse_and(depth + 1))
        return children[0] if len(children) == 1 else AnyOfExpr(children=children)

    def _parse_and(self, depth: int) -> PolicyExpr:
        children = [self._parse_not(depth)]
        while (tok := self._peek()) is not None and tok[0] == "AND":
            self._consume("AND")
            children.append(self._parse_not(depth + 1))
        return children[0] if len(children) == 1 else AllOfExpr(children=children)

    def _parse_not(self, depth: int) -> PolicyExpr:
        if depth > MAX_AST_DEPTH + 2:
            raise PolicyError(f"Policy expression nesting exceeds MAX_AST_DEPTH ({MAX_AST_DEPTH})")
        tok = self._peek()
        if tok is not None and tok[0] == "NOT":
            self._consume("NOT")
            return NotExpr(child=self._parse_not(depth + 1))
        return self._parse_primary(depth)

    def _parse_primary(self, depth: int) -> PolicyExpr:
        tok = self._peek()
        if tok is None:
            raise PolicyError("Unexpected end of policy expression")
        if tok[0] == "LPAREN":
            self._consume("LPAREN")
            inner = self._parse_implies(depth + 1)
            self._consume("RPAREN")
            return inner
        if tok[0] == "IDENT":
            _, ident = self._consume("IDENT")
            nxt = self._peek()
            # Ratio: num / den <op> threshold [WHERE den >= min_den]
            if nxt is not None and nxt[0] == "SLASH":
                self._consume("SLASH")
                _, den = self._consume("IDENT")
                _, op = self._consume("OP")
                _, num_val = self._consume("NUMBER")
                min_den = "1"
                if (w := self._peek()) is not None and w[0] == "WHERE":
                    self._consume("WHERE")
                    _, w_ident = self._consume("IDENT")
                    if w_ident != den:
                        raise PolicyError(f"WHERE guard must reference denominator '{den}', got '{w_ident}'")
                    _, w_op = self._consume("OP")
                    if w_op != ">=":
                        raise PolicyError(f"WHERE denominator guard requires '>=', got {w_op!r}")
                    _, min_den = self._consume("NUMBER")
                if ident not in ALL_POLICY_METRICS or den not in ALL_POLICY_METRICS:
                    raise PolicyError(f"Unknown metric in ratio expression: {ident}/{den}")
                return RatioComparison(
                    numerator=ident,  # type: ignore[arg-type]
                    denominator=den,  # type: ignore[arg-type]
                    op=op,  # type: ignore[arg-type]
                    threshold=num_val,
                    min_denominator=min_den,
                )
            # Metric comparison: metric <op> number
            if ident in ALL_POLICY_METRICS:
                _, op = self._consume("OP")
                _, num_val = self._consume("NUMBER")
                return MetricComparison(
                    metric=ident,  # type: ignore[arg-type]
                    op=op,  # type: ignore[arg-type]
                    value=num_val,
                )
            # Entity attribute: attr [== true|false | != true|false]
            if ident in ALL_POLICY_ATTRIBUTES:
                expected = True
                if nxt is not None and nxt[0] == "OP":
                    _, op = self._consume("OP")
                    if op not in ("==", "!="):
                        raise PolicyError(f"Attribute '{ident}' only supports '==' or '!=', got {op!r}")
                    _, bval = self._consume("BOOL")
                    expected = (bval == "true") if op == "==" else (bval != "true")
                return EntityAttributePredicate(
                    attribute=ident,  # type: ignore[arg-type]
                    expected=expected,
                )
            raise PolicyError(f"Unknown policy identifier: {ident!r}")
        raise PolicyError(f"Unexpected token in policy expression: {tok!r}")


def parse_policy_expr(text: str) -> PolicyExpr:
    """Safely parse a human-readable declarative policy expression into a validated PolicyExpr AST.

    Supports exact comparisons (`total_inflow >= 10000`), linearized ratios
    (`total_outflow / total_inflow >= 0.85 WHERE total_inflow >= 10000`), attributes
    (`verified_payroll`), boolean combinators (`AND`, `OR`, `NOT`, `->`), and parentheses.
    Never calls `eval()` or `exec()`.
    """
    if not isinstance(text, str):
        raise PolicyError("Policy expression must be a string")
    return _ExprParser(_tokenize_expr(text)).parse()


# ─────────────────────────────────────────────────────────────────────────────
# Deterministic Exact-Decimal Ledger Subject Metric Extractor
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class SubjectMetricSnapshot:
    """Exact-Decimal ledger metric vector for a subject in one currency (or `USD_EQUIV`)."""

    subject_id: str
    currency: str
    subject_accounts: list[str]
    ubo_accounts: list[str]
    metrics: dict[str, Decimal | int]
    attributes: dict[str, bool]
    ubo_triggered_rule_ids: tuple[str, ...] = ()
    ubo_witness_event_ids: tuple[str, ...] = ()

    def to_plain_dict(self) -> dict[str, Any]:
        return {
            "subject_id": self.subject_id,
            "currency": self.currency,
            "subject_accounts": list(self.subject_accounts),
            "ubo_accounts": list(self.ubo_accounts),
            "metrics": {
                k: (decimal_string(v) if isinstance(v, Decimal) else int(v))
                for k, v in sorted(self.metrics.items())
            },
            "attributes": dict(sorted(self.attributes.items())),
        }


def _intervals_overlap(
    s1: datetime,
    e1: datetime | None,
    s2: datetime,
    e2: datetime | None,
) -> bool:
    """Return True iff half-open intervals `[s1, e1)` and `[s2, e2)` share at least one instant."""
    return (e2 is None or s1 < e2) and (e1 is None or s2 < e1)


def _build_ubo_membership_checker(
    subject_id: str,
    ledger: CanonicalLedger,
) -> Callable[[str | None, datetime], bool]:
    """Build a fast point-in-time UBO-cluster membership predicate `fn(account_id, event_dt)`."""
    subj_entity_rels: list[tuple[str, datetime, datetime | None]] = []
    is_entity = subject_id in ledger.entities
    is_account = subject_id in ledger.accounts
    if is_entity:
        for rel in ledger.relationships:
            if rel.entity_id == subject_id and rel.account_id in ledger.accounts:
                subj_entity_rels.append(
                    (
                        rel.account_id,
                        parse_utc_timestamp(rel.valid_from),
                        parse_utc_timestamp(rel.valid_to) if rel.valid_to else None,
                    )
                )

    def _is_active(account_id: str | None, event_dt: datetime) -> bool:
        if account_id is None or account_id not in ledger.accounts:
            return False
        if subject_id == account_id:
            return True
        acct_owners = set(ledger.owners_at(account_id, event_dt))
        if not acct_owners:
            return False
        if subject_id in acct_owners:
            return True
        cluster_entities: set[str] = set()
        if is_entity:
            cluster_entities.add(subject_id)
            for aid, r_start, r_end in subj_entity_rels:
                if r_start <= event_dt and (r_end is None or event_dt < r_end):
                    cluster_entities.update(ledger.owners_at(aid, event_dt))
        elif is_account:
            cluster_entities.update(ledger.owners_at(subject_id, event_dt))
        return bool(acct_owners & cluster_entities)

    return _is_active


def is_ubo_account_at(
    subject_id: str,
    account_id: str | None,
    event_dt: datetime,
    ledger: CanonicalLedger,
) -> bool:
    """Return True iff `account_id` belongs to `subject_id`'s active UBO cluster at `event_dt`."""
    return _build_ubo_membership_checker(subject_id, ledger)(account_id, event_dt)


def resolve_ubo_cluster_accounts(
    subject_id: str,
    ledger: CanonicalLedger,
    *,
    window_start: datetime | str | None = None,
    window_end: datetime | str | None = None,
) -> tuple[list[str], set[str]]:
    """Resolve all accounts and simultaneous co-owner entities in the subject's active UBO cluster."""
    w_start: datetime | None = (
        parse_utc_timestamp(window_start) if isinstance(window_start, str) else window_start
    )
    w_end: datetime | None = (
        parse_utc_timestamp(window_end) if isinstance(window_end, str) else window_end
    )
    if w_start is not None and w_end is None:
        w_end = w_start
    elif w_end is not None and w_start is None:
        w_start = w_end
    if w_start is None or w_end is None:
        inferred = _infer_ledger_activity_window(ledger)
        if inferred is not None:
            w_start, w_end = inferred

    subject_accts = set(
        resolve_subject_accounts(subject_id, ledger, window_start=w_start, window_end=w_end)
    )
    active_rels = (
        ledger.active_relationships_in_window(w_start, w_end, inclusive_end=True)
        if (w_start is not None and w_end is not None)
        else list(ledger.relationships)
    )

    owner_entities: set[str] = set()
    if subject_id in ledger.entities:
        owner_entities.add(subject_id)
        subj_intervals_by_acct: dict[str, list[tuple[datetime, datetime | None]]] = {}
        for rel in active_rels:
            if rel.entity_id == subject_id and rel.account_id in subject_accts:
                subj_intervals_by_acct.setdefault(rel.account_id, []).append(
                    (
                        parse_utc_timestamp(rel.valid_from),
                        parse_utc_timestamp(rel.valid_to) if rel.valid_to else None,
                    )
                )
        for rel in active_rels:
            if rel.entity_id not in ledger.entities or rel.account_id not in subj_intervals_by_acct:
                continue
            r_start = parse_utc_timestamp(rel.valid_from)
            r_end = parse_utc_timestamp(rel.valid_to) if rel.valid_to else None
            if any(
                _intervals_overlap(s_start, s_end, r_start, r_end)
                for s_start, s_end in subj_intervals_by_acct[rel.account_id]
            ):
                owner_entities.add(rel.entity_id)
    else:
        for rel in active_rels:
            if rel.account_id in subject_accts and rel.entity_id in ledger.entities:
                owner_entities.add(rel.entity_id)

    ubo_accts = set(subject_accts)
    for rel in active_rels:
        if rel.entity_id in owner_entities and rel.account_id in ledger.accounts:
            ubo_accts.add(rel.account_id)
    return sorted(ubo_accts), owner_entities


def extract_ubo_subset_candidates(
    rule: UBOSubsetRule,
    subject_id: str,
    ledger: CanonicalLedger,
    *,
    fx_rates_to_usd: Mapping[str, str] | None = None,
) -> dict[str, list[tuple[TransactionRecord, Decimal, str]]]:
    """Canonical point-in-time external-boundary candidate extractor shared by Z3 & 4-dep evaluators.

    Evaluates UBO cluster membership strictly at `tx.event_at` (`owners_at`), excluding true
    simultaneous intra-UBO self-transfers while preserving outflows to formerly-owned sold accounts.
    """
    lo = Decimal(rule.min_tx_amount)
    hi = Decimal(rule.max_tx_amount) if rule.max_tx_amount is not None else None
    is_ubo_at = _build_ubo_membership_checker(subject_id, ledger)

    by_bucket: dict[str, list[tuple[TransactionRecord, Decimal, str]]] = {}
    for tx_id in sorted(ledger.transactions):
        if not ledger.eligibility(tx_id)[0]:
            continue
        tx = ledger.transactions[tx_id]
        ev_dt = parse_utc_timestamp(tx.event_at)
        src_in = is_ubo_at(tx.source_account_id, ev_dt)
        dst_in = is_ubo_at(tx.target_account_id, ev_dt)
        # Exclude simultaneous internal intra-UBO transfers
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
            rate_s = (fx_rates_to_usd or {}).get(eff_cur)
            if eff_cur == "USD" or (rate_s is not None and Decimal(rate_s) >= Decimal("1")):
                if eff_amt >= lo and (hi is None or eff_amt <= hi):
                    by_bucket.setdefault(eff_cur, []).append((tx, eff_amt, touched_acct))
            usd_amt = convert_amount_to_usd_exact(eff_amt, eff_cur, fx_rates_to_usd)
            if usd_amt is not None and usd_amt >= lo and (hi is None or usd_amt <= hi):
                by_bucket.setdefault("USD_EQUIV", []).append((tx, usd_amt, touched_acct))
    return by_bucket


def evaluate_ubo_subset_rule_exact_by_currency(
    rule: UBOSubsetRule,
    subject_id: str,
    ledger: CanonicalLedger,
    *,
    fx_rates_to_usd: Mapping[str, str] | None = None,
) -> dict[str, tuple[list[str], str]]:
    """Exact pure-Python O(N^2 log N) matroid/greedy witness solver returning matches per currency bucket.

    Because all eligible amounts are strictly positive and only a lower bound (`min_subset_total`)
    is required, a valid subset in window `W` exists iff the maximum-sum subset of size `max_k`
    covering `>= min_distinct_accounts` achieves sum `>= min_subset_total`.
    """
    by_bucket = extract_ubo_subset_candidates(
        rule,
        subject_id,
        ledger,
        fx_rates_to_usd=fx_rates_to_usd,
    )
    min_total_dec = Decimal(rule.min_subset_total)
    win_delta = timedelta(seconds=rule.window_seconds)
    req_accts = rule.min_distinct_accounts
    matched_by_cur: dict[str, tuple[list[str], str]] = {}

    for cur in sorted(by_bucket):
        all_cands = by_bucket[cur]
        if len(all_cands) < rule.min_subset_count:
            continue
        if exact_sum(item[1] for item in all_cands) < min_total_dec:
            continue
        if req_accts > 1 and len({item[2] for item in all_cands}) < req_accts:
            continue
        if rule.max_subset_count is not None and rule.max_subset_count < max(rule.min_subset_count, req_accts):
            continue

        timed = sorted(
            ((parse_utc_timestamp(tx.event_at), tx, amt, acct) for tx, amt, acct in all_cands),
            key=lambda item: (item[0], item[1].id),
        )
        right = 0
        prev_right = -1
        for left, (t_left, _, _, _) in enumerate(timed):
            while right < len(timed) and (timed[right][0] - t_left) <= win_delta:
                right += 1
            if right == prev_right:
                continue
            prev_right = right
            window = timed[left:right]
            if len(window) < rule.min_subset_count:
                continue
            max_k = (
                min(len(window), rule.max_subset_count)
                if rule.max_subset_count is not None
                else len(window)
            )
            if max_k < rule.min_subset_count or max_k < req_accts:
                continue

            best_per_acct: dict[str, tuple[datetime, TransactionRecord, Decimal, str]] = {}
            for item in window:
                acct = item[3]
                prev_best = best_per_acct.get(acct)
                if prev_best is None or (item[2], item[1].id) > (prev_best[2], prev_best[1].id):
                    best_per_acct[acct] = item
            if len(best_per_acct) < req_accts:
                continue

            top_by_acct = sorted(
                best_per_acct.values(),
                key=lambda item: (item[2], item[1].id),
                reverse=True,
            )
            chosen = list(top_by_acct[:req_accts])
            if max_k > len(chosen):
                chosen_ids = {item[1].id for item in chosen}
                remaining = [item for item in window if item[1].id not in chosen_ids]
                remaining.sort(key=lambda item: (item[2], item[1].id), reverse=True)
                chosen.extend(remaining[: max_k - len(chosen)])

            tot = exact_sum(item[2] for item in chosen)
            if len(chosen) >= rule.min_subset_count and tot >= min_total_dec:
                witness_ids = sorted(item[1].id for item in chosen)
                matched_by_cur[cur] = (
                    witness_ids,
                    f"{cur} {decimal_string(tot)} across {len(witness_ids)} external UBO events",
                )
                break

    return matched_by_cur


def evaluate_ubo_subset_rule_exact(
    rule: UBOSubsetRule,
    subject_id: str,
    ledger: CanonicalLedger,
    *,
    fx_rates_to_usd: Mapping[str, str] | None = None,
) -> tuple[str, list[str], str | None]:
    """Exact pure-Python O(N^2 log N) matroid/greedy witness solver isomorphic to Z3 0-1 QF_LIA."""
    matched = evaluate_ubo_subset_rule_exact_by_currency(
        rule,
        subject_id,
        ledger,
        fx_rates_to_usd=fx_rates_to_usd,
    )
    if matched:
        first_cur = sorted(matched)[0]
        w_ids, detail = matched[first_cur]
        return "WITNESS_FOUND", w_ids, detail
    return "NO_WITNESS", [], None


def _rolling_structuring_stats(
    txs: Iterable[tuple[TransactionRecord, Decimal]],
    min_amt: Decimal,
    max_amt: Decimal,
    window_seconds: int,
) -> tuple[int, Decimal]:
    """Two-pointer exact scan returning `(max_count, max_volume)` in any rolling window."""
    qual = [
        (parse_utc_timestamp(tx.event_at).timestamp(), tx.id, amt)
        for tx, amt in txs
        if min_amt <= amt <= max_amt
    ]
    qual.sort(key=lambda item: (item[0], item[1]))
    best_count = 0
    best_vol = Decimal("0")
    right = 0
    for left, (t_left, _, _) in enumerate(qual):
        while right < len(qual) and (qual[right][0] - t_left) <= window_seconds:
            right += 1
        cnt = right - left
        vol = exact_sum(item[2] for item in qual[left:right])
        if cnt > best_count or (cnt == best_count and vol > best_vol):
            best_count = cnt
            best_vol = vol
    return best_count, best_vol


def _rapid_pass_through_outflow(
    incoming: list[tuple[TransactionRecord, Decimal]],
    outgoing: list[tuple[TransactionRecord, Decimal]],
    window_seconds: int,
) -> Decimal:
    """Chronological FIFO inflow-bucket capacity matcher conserving rapid pass-through flow.

    Each incoming credit `(t_in, a_in)` opens a remaining capacity bucket `r_i = a_in` valid on
    `[t_in, t_in + window_seconds]`. Each outgoing transfer `(t_out, a_out)` consumes chronologically
    from active buckets satisfying `t_in <= t_out <= t_in + window_seconds` up to `a_out`.
    Guarantees universally: `0 <= rapid_pass_through_outflow <= in_window_inflow <= min(total_inflow, total_outflow)`.
    """
    if not incoming or not outgoing:
        return Decimal("0")

    sorted_in = sorted(incoming, key=lambda item: (parse_utc_timestamp(item[0].event_at), item[0].id))
    sorted_out = sorted(outgoing, key=lambda item: (parse_utc_timestamp(item[0].event_at), item[0].id))

    in_times: list[float] = []
    in_remaining: list[Decimal] = []
    for tx, amt in sorted_in:
        if amt > 0:
            in_times.append(parse_utc_timestamp(tx.event_at).timestamp())
            in_remaining.append(amt)

    if not in_times:
        return Decimal("0")

    consumed_parts: list[Decimal] = []
    head = 0
    n_in = len(in_times)
    for tx_out, out_amt in sorted_out:
        if out_amt <= 0:
            continue
        t_out = parse_utc_timestamp(tx_out.event_at).timestamp()
        while head < n_in and ((t_out - in_times[head]) > window_seconds or in_remaining[head] <= 0):
            head += 1
        rem_out = out_amt
        idx = head
        while idx < n_in and in_times[idx] <= t_out and rem_out > 0:
            avail = in_remaining[idx]
            if avail > 0:
                take = avail if avail <= rem_out else rem_out
                in_remaining[idx] = avail - take
                rem_out -= take
                consumed_parts.append(take)
            idx += 1
    return exact_sum(consumed_parts)


def _build_snapshot_from_pairs(
    *,
    subject_id: str,
    cur_label: str,
    subject_accts: list[str],
    subject_acct_set: set[str],
    ubo_accts: list[str],
    stxs: list[tuple[TransactionRecord, Decimal]],
    utxs: list[tuple[TransactionRecord, Decimal]],
    subject_distinct_currencies: int,
    omitted_vol: Decimal,
    layering_hops: int,
    layering_vol: Decimal,
    sg_branches: int,
    sg_vol: Decimal,
    pack: BankPolicyPack,
    base_attributes: dict[str, bool],
    is_subject_acct_at: Callable[[str | None, datetime], bool] | None = None,
    ubo_triggered_rule_ids: tuple[str, ...] = (),
    ubo_witness_event_ids: tuple[str, ...] = (),
) -> SubjectMetricSnapshot:
    s_min = Decimal(pack.structuring_min_amount)
    s_max = Decimal(pack.structuring_max_amount)

    if is_subject_acct_at is not None:
        in_txs = [
            (tx, amt)
            for tx, amt in stxs
            if is_subject_acct_at(tx.target_account_id, parse_utc_timestamp(tx.event_at))
        ]
        out_txs = [
            (tx, amt)
            for tx, amt in stxs
            if is_subject_acct_at(tx.source_account_id, parse_utc_timestamp(tx.event_at))
        ]
    else:
        in_txs = [(tx, amt) for tx, amt in stxs if tx.target_account_id in subject_acct_set]
        out_txs = [(tx, amt) for tx, amt in stxs if tx.source_account_id in subject_acct_set]

    total_in = exact_sum(amt for _, amt in in_txs)
    total_out = exact_sum(amt for _, amt in out_txs)
    total_vol = exact_sum(amt for _, amt in stxs)
    max_amt = max((amt for _, amt in stxs), default=Decimal("0"))
    ubo_vol = exact_sum(amt for _, amt in utxs)
    cash_vol = exact_sum(
        amt
        for tx, amt in stxs
        if tx.event_type in ("CASH_DEPOSIT", "CASH_WITHDRAWAL")
        or (tx.payment_format or "").strip().lower() == "cash"
    )
    eft_txs = [
        (tx, amt)
        for tx, amt in stxs
        if (tx.payment_format or "").strip().lower() in _EFT_RAIL_FORMATS
    ]
    eft_vol = exact_sum(amt for _, amt in eft_txs)

    in_sc, in_sv = _rolling_structuring_stats(in_txs, s_min, s_max, pack.structuring_window_seconds)
    out_sc, out_sv = _rolling_structuring_stats(out_txs, s_min, s_max, pack.structuring_window_seconds)
    if out_sc > in_sc or (out_sc == in_sc and out_sv > in_sv):
        struct_cnt, struct_vol = out_sc, out_sv
    else:
        struct_cnt, struct_vol = in_sc, in_sv

    rapid_out = _rapid_pass_through_outflow(in_txs, out_txs, pack.rapid_pass_through_window_seconds)
    rapid_out = min(rapid_out, total_in, total_out)

    counterparties: set[str] = set()
    for tx, _ in stxs:
        ev_dt = parse_utc_timestamp(tx.event_at)
        src_subj = (
            is_subject_acct_at(tx.source_account_id, ev_dt)
            if is_subject_acct_at is not None
            else (tx.source_account_id in subject_acct_set)
        )
        dst_subj = (
            is_subject_acct_at(tx.target_account_id, ev_dt)
            if is_subject_acct_at is not None
            else (tx.target_account_id in subject_acct_set)
        )
        if tx.source_account_id and not src_subj:
            counterparties.add(tx.source_account_id)
        if tx.target_account_id and not dst_subj:
            counterparties.add(tx.target_account_id)

    if len(stxs) >= 2:
        dts = sorted(parse_utc_timestamp(tx.event_at) for tx, _ in stxs)
        span_sec = Decimal(str((dts[-1] - dts[0]).total_seconds()))
        win_hours = (span_sec / Decimal("3600")).quantize(Decimal("0.0001"))
    else:
        win_hours = Decimal("0")

    clamped_layer_vol = min(layering_vol, total_vol) if layering_hops > 0 else Decimal("0")
    clamped_layer_hops = layering_hops if clamped_layer_vol > 0 else 0
    clamped_sg_vol = min(sg_vol, total_vol) if sg_branches > 0 else Decimal("0")
    clamped_sg_branches = sg_branches if clamped_sg_vol > 0 else 0
    om_vol = min(omitted_vol, total_vol)

    metrics: dict[str, Decimal | int] = {
        "total_inflow": total_in,
        "total_outflow": total_out,
        "total_volume": total_vol,
        "max_tx_amount": max_amt,
        "rolling_48h_structuring_volume": struct_vol,
        "ubo_aggregated_volume": max(ubo_vol, total_vol),
        "cash_volume": cash_vol,
        "eft_rail_volume": eft_vol,
        "rapid_pass_through_outflow": rapid_out,
        "layering_chain_volume": clamped_layer_vol,
        "scatter_gather_volume": clamped_sg_vol,
        "omitted_volume": om_vol,
        "window_hours": win_hours,
        "tx_count": len(stxs),
        "inflow_count": len(in_txs),
        "outflow_count": len(out_txs),
        "eft_rail_count": len(eft_txs),
        "distinct_currencies": subject_distinct_currencies if stxs else 0,
        "unique_counterparties": len(counterparties),
        "rolling_48h_structuring_count": struct_cnt,
        "ubo_account_count": len(ubo_accts),
        "layering_max_hops": clamped_layer_hops,
        "scatter_gather_branches": clamped_sg_branches,
    }
    return SubjectMetricSnapshot(
        subject_id=subject_id,
        currency=cur_label,
        subject_accounts=subject_accts,
        ubo_accounts=ubo_accts,
        metrics=metrics,
        attributes=dict(base_attributes),
        ubo_triggered_rule_ids=ubo_triggered_rule_ids,
        ubo_witness_event_ids=ubo_witness_event_ids,
    )


def extract_subject_policy_metrics(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
    *,
    max_dfs_expansions: int = 10_000,
    completeness_report: CompletenessReport | None = None,
) -> dict[str, SubjectMetricSnapshot]:
    """Deterministically extract exact-Decimal subject metrics per currency + USD_EQUIV from pinned ledger."""
    # Resolve full-history subject & UBO account universes; `_acct_active_for_subject` and
    # `_acct_active_for_ubo` enforce exact per-transaction `owners_at(aid, ev_dt)` temporal ownership
    # so declaring an out-of-relationship or inverted window can never erase statutory floor activity.
    subject_accts = resolve_subject_accounts(proposal.subject_id, ledger)
    subject_acct_set = set(subject_accts)
    ubo_accts, owner_entities = resolve_ubo_cluster_accounts(proposal.subject_id, ledger)

    subj_txs_by_cur: dict[str, list[tuple[TransactionRecord, Decimal]]] = {}
    ubo_txs_by_cur: dict[str, list[tuple[TransactionRecord, Decimal]]] = {}
    subj_usd_equiv: list[tuple[TransactionRecord, Decimal]] = []
    ubo_usd_equiv: list[tuple[TransactionRecord, Decimal]] = []

    has_crypto = any(
        ledger.accounts[a].account_type in ("CRYPTO", "STABLECOIN") for a in ubo_accts if a in ledger.accounts
    )
    has_fx = False
    has_non_usd = False
    counterparty_entities: set[str] = set()

    def _acct_active_for_subject(aid: str | None, at_dt: datetime) -> bool:
        if aid is None or aid not in subject_acct_set:
            return False
        if proposal.subject_id == aid:
            return True
        if proposal.subject_id in ledger.entities:
            return proposal.subject_id in ledger.owners_at(aid, at_dt)
        return True

    _acct_active_for_ubo = _build_ubo_membership_checker(proposal.subject_id, ledger)

    outgoing_by_acct: dict[str, list[TransactionRecord]] = {}
    for tx_id in sorted(ledger.transactions):
        tx = ledger.transactions[tx_id]
        ev_dt = parse_utc_timestamp(tx.event_at)

        src_subj = _acct_active_for_subject(tx.source_account_id, ev_dt)
        dst_subj = _acct_active_for_subject(tx.target_account_id, ev_dt)
        touches_subj = src_subj or dst_subj

        src_ubo = _acct_active_for_ubo(tx.source_account_id, ev_dt)
        dst_ubo = _acct_active_for_ubo(tx.target_account_id, ev_dt)
        touches_ubo = src_ubo or dst_ubo

        if touches_ubo and tx.event_type == "FX_CONVERSION":
            has_fx = True
        if touches_ubo and tx.currency in ("BTC", "USDC", "PYUSD"):
            has_crypto = True
        if not ledger.eligibility(tx_id)[0]:
            continue

        if tx.event_type in ("TRANSFER", "FX_CONVERSION") and tx.source_account_id and tx.target_account_id:
            outgoing_by_acct.setdefault(tx.source_account_id, []).append(tx)

        net_src = ledger.net_amount(tx_id)
        if touches_subj:
            if (
                tx.event_type == "FX_CONVERSION"
                and tx.fx_counter_currency
                and tx.fx_counter_amount
                and dst_subj
                and not src_subj
            ):
                eff_cur = tx.fx_counter_currency
                eff_amt = ledger.net_counter_amount(tx_id) or Decimal("0")
            else:
                eff_cur = tx.currency
                eff_amt = net_src
            subj_txs_by_cur.setdefault(eff_cur, []).append((tx, eff_amt))
            if eff_cur != "USD":
                has_non_usd = True
            usd_val = convert_amount_to_usd_exact(eff_amt, eff_cur, pack.fx_rates_to_usd)
            if usd_val is not None:
                subj_usd_equiv.append((tx, usd_val))

        if touches_ubo:
            if (
                tx.event_type == "FX_CONVERSION"
                and tx.fx_counter_currency
                and tx.fx_counter_amount
                and dst_ubo
                and not src_ubo
            ):
                u_cur = tx.fx_counter_currency
                u_amt = ledger.net_counter_amount(tx_id) or Decimal("0")
            else:
                u_cur = tx.currency
                u_amt = net_src
            ubo_txs_by_cur.setdefault(u_cur, []).append((tx, u_amt))
            if u_cur != "USD":
                has_non_usd = True
            u_usd = convert_amount_to_usd_exact(u_amt, u_cur, pack.fx_rates_to_usd)
            if u_usd is not None:
                ubo_usd_equiv.append((tx, u_usd))

            # Temporal counterparty owner lookup strictly at tx.event_at
            if tx.source_account_id and not src_ubo:
                counterparty_entities.update(ledger.owners_at(tx.source_account_id, ev_dt))
            if tx.target_account_id and not dst_ubo:
                counterparty_entities.update(ledger.owners_at(tx.target_account_id, ev_dt))

    # Bounded reachable multi-hop FX/non-USD detection so Hop-2 USD->EUR layering runs USD_EQUIV
    if not has_non_usd and subject_accts:
        bfs_max_depth = max(pack.layering_min_hops, 4)
        visited_accts: set[str] = set(subject_accts)
        queue: deque[tuple[str, int]] = deque((aid, 0) for aid in subject_accts)
        while queue and not has_non_usd:
            curr_aid, depth = queue.popleft()
            if depth >= bfs_max_depth:
                continue
            for edge in outgoing_by_acct.get(curr_aid, ()):
                if depth == 0 and not _acct_active_for_subject(curr_aid, parse_utc_timestamp(edge.event_at)):
                    continue
                if edge.currency != "USD" or (
                    edge.event_type == "FX_CONVERSION"
                    and edge.fx_counter_currency
                    and edge.fx_counter_currency != "USD"
                ):
                    has_non_usd = True
                    break
                dst_aid = edge.target_account_id
                if dst_aid and dst_aid not in visited_accts:
                    visited_accts.add(dst_aid)
                    queue.append((dst_aid, depth + 1))

    active_currencies = sorted(set(subj_txs_by_cur) | set(ubo_txs_by_cur))
    if not active_currencies:
        active_currencies = [pack.default_currency or "USD"]

    if completeness_report is None:
        comp_report, _ = check_material_completeness(proposal, ledger)
    else:
        comp_report = completeness_report
    omitted_by_cur = {c: Decimal(v) for c, v in comp_report.omitted_volume_by_currency.items()}

    cf_pol = CounterfactualPolicy(
        enabled=True,
        structuring_min_amount=Decimal(pack.structuring_min_amount),
        structuring_max_amount=Decimal(pack.structuring_max_amount),
        structuring_window_seconds=pack.structuring_window_seconds,
        layering_min_hops=pack.layering_min_hops,
        layering_max_depth=max(5, pack.layering_min_hops),
        layering_max_hop_delay_seconds=pack.layering_max_hop_delay_seconds,
        layering_decay_max=Decimal(pack.layering_decay_max),
        layering_min_amount=Decimal(pack.layering_min_amount),
        scatter_gather_min_amount=Decimal(pack.layering_min_amount),
        max_dfs_expansions=max_dfs_expansions,
        fx_rates_to_usd=dict(pack.fx_rates_to_usd),
    )

    all_subject_ids = {proposal.subject_id} | owner_entities | subject_acct_set
    ent_countries: set[str] = set()
    for eid in owner_entities | counterparty_entities:
        ent = ledger.entities.get(eid)
        if ent and ent.country:
            ent_countries.add(ent.country.strip().upper())

    low_risk_countries_set = set(pack.low_risk_countries)
    high_risk_countries_set = set(pack.high_risk_countries)
    subj_entity = ledger.entities.get(proposal.subject_id)

    base_attributes: dict[str, bool] = {
        "verified_payroll": bool(all_subject_ids & set(pack.verified_payroll_entities)),
        "verified_merchant": bool(all_subject_ids & set(pack.verified_merchant_entities)),
        "low_risk_corridor": bool(all_subject_ids & set(pack.low_risk_corridor_entities)) or (
            bool(ent_countries) and bool(low_risk_countries_set) and ent_countries.issubset(low_risk_countries_set)
        ),
        "exempt_entity": bool(all_subject_ids & set(pack.exempt_entity_ids)),
        "high_risk_jurisdiction": bool(ent_countries & high_risk_countries_set),
        "has_crypto_activity": has_crypto,
        "has_cross_currency_fx": has_fx,
        "is_business_entity": bool(subj_entity and subj_entity.entity_type == "BUSINESS"),
        "is_person_entity": bool(subj_entity and subj_entity.entity_type == "PERSON"),
        "reconciled_ledger": ledger.reconciliation.get("status") == "RECONCILED",
    }

    # Exact pure-Python UBOSubsetRule witness evaluation scoped strictly per currency bucket
    emit_usd_equiv = bool(has_non_usd and (subj_usd_equiv or ubo_usd_equiv))
    ubo_triggered_by_cur: dict[str, list[str]] = {}
    ubo_witness_by_cur: dict[str, set[str]] = {}
    for urule in pack.ubo_subset_rules:
        if not urule.enabled:
            continue
        matched_map = evaluate_ubo_subset_rule_exact_by_currency(
            urule,
            proposal.subject_id,
            ledger,
            fx_rates_to_usd=pack.fx_rates_to_usd,
        )
        for m_cur, (w_ids, _detail) in matched_map.items():
            if m_cur == "USD_EQUIV" and not emit_usd_equiv:
                target_cur = "USD" if "USD" in active_currencies else active_currencies[0]
            elif m_cur in active_currencies or (m_cur == "USD_EQUIV" and emit_usd_equiv):
                target_cur = m_cur
            else:
                target_cur = "USD_EQUIV" if emit_usd_equiv else active_currencies[0]
            ubo_triggered_by_cur.setdefault(target_cur, []).append(urule.rule_id)
            ubo_witness_by_cur.setdefault(target_cur, set()).update(w_ids)

    subject_distinct_currencies = len(subj_txs_by_cur)
    snapshots: dict[str, SubjectMetricSnapshot] = {}

    for cur in active_currencies:
        stxs = subj_txs_by_cur.get(cur, [])
        utxs = ubo_txs_by_cur.get(cur, [])

        layer_res = _find_layering_counterexample_with_status(
            subject_accts, ledger, cf_pol, currency_filter=cur, subject_id=proposal.subject_id
        )
        if layer_res.budget_exceeded:
            raise PolicyError(
                f"Layering DFS exceeded expansion budget ({cf_pol.max_dfs_expansions}) for currency {cur}"
            )
        if layer_res.path:
            layering_hops = len(layer_res.path)
            layering_vol = ledger.net_amount(layer_res.path[0].id)
        else:
            layering_hops = 0
            layering_vol = Decimal("0")

        sg_ce = _find_scatter_gather_counterexample(
            subject_accts, ledger, cf_pol, currency_filter=cur, subject_id=proposal.subject_id
        )
        if sg_ce:
            sg_branches = len(sg_ce) // 2
            sg_first_hops = [tx for tx in sg_ce if tx.source_account_id in subject_acct_set]
            sg_vol = exact_sum(ledger.net_amount(tx.id) for tx in sg_first_hops)
        else:
            sg_branches = 0
            sg_vol = Decimal("0")

        snapshots[cur] = _build_snapshot_from_pairs(
            subject_id=proposal.subject_id,
            cur_label=cur,
            subject_accts=subject_accts,
            subject_acct_set=subject_acct_set,
            ubo_accts=ubo_accts,
            stxs=stxs,
            utxs=utxs,
            subject_distinct_currencies=subject_distinct_currencies,
            omitted_vol=omitted_by_cur.get(cur, Decimal("0")),
            layering_hops=layering_hops,
            layering_vol=layering_vol,
            sg_branches=sg_branches,
            sg_vol=sg_vol,
            pack=pack,
            base_attributes=base_attributes,
            is_subject_acct_at=_acct_active_for_subject,
            ubo_triggered_rule_ids=tuple(sorted(set(ubo_triggered_by_cur.get(cur, ())))),
            ubo_witness_event_ids=tuple(sorted(ubo_witness_by_cur.get(cur, set()))),
        )

    # Emit exact USD_EQUIV projection whenever non-USD activity exists directly or on reachable layering hops
    if emit_usd_equiv:
        layer_usd_res = _find_layering_counterexample_with_status(
            subject_accts, ledger, cf_pol, use_usd_equiv=True, subject_id=proposal.subject_id
        )
        if layer_usd_res.budget_exceeded:
            raise PolicyError(
                f"USD-equivalent layering DFS exceeded expansion budget ({cf_pol.max_dfs_expansions})"
            )
        if layer_usd_res.path:
            l_usd_hops = len(layer_usd_res.path)
            l_usd_vol = (
                convert_amount_to_usd_exact(
                    ledger.net_amount(layer_usd_res.path[0].id),
                    layer_usd_res.path[0].currency,
                    pack.fx_rates_to_usd,
                )
                or Decimal("0")
            )
        else:
            l_usd_hops = 0
            l_usd_vol = Decimal("0")

        sg_usd_ce = _find_scatter_gather_counterexample(
            subject_accts, ledger, cf_pol, use_usd_equiv=True, subject_id=proposal.subject_id
        )
        if sg_usd_ce:
            sg_usd_branches = len(sg_usd_ce) // 2
            sg_usd_first = [tx for tx in sg_usd_ce if tx.source_account_id in subject_acct_set]
            sg_usd_vol = exact_sum(
                convert_amount_to_usd_exact(ledger.net_amount(tx.id), tx.currency, pack.fx_rates_to_usd)
                or Decimal("0")
                for tx in sg_usd_first
            )
        else:
            sg_usd_branches = 0
            sg_usd_vol = Decimal("0")

        om_usd_parts: list[Decimal] = []
        for oc, oval in omitted_by_cur.items():
            ov_usd = convert_amount_to_usd_exact(oval, oc, pack.fx_rates_to_usd)
            if ov_usd is not None:
                om_usd_parts.append(ov_usd)

        snapshots["USD_EQUIV"] = _build_snapshot_from_pairs(
            subject_id=proposal.subject_id,
            cur_label="USD_EQUIV",
            subject_accts=subject_accts,
            subject_acct_set=subject_acct_set,
            ubo_accts=ubo_accts,
            stxs=subj_usd_equiv,
            utxs=ubo_usd_equiv,
            subject_distinct_currencies=subject_distinct_currencies,
            omitted_vol=exact_sum(om_usd_parts),
            layering_hops=l_usd_hops,
            layering_vol=l_usd_vol,
            sg_branches=sg_usd_branches,
            sg_vol=sg_usd_vol,
            pack=pack,
            base_attributes=base_attributes,
            is_subject_acct_at=_acct_active_for_subject,
            ubo_triggered_rule_ids=tuple(sorted(set(ubo_triggered_by_cur.get("USD_EQUIV", ())))),
            ubo_witness_event_ids=tuple(sorted(ubo_witness_by_cur.get("USD_EQUIV", set()))),
        )

    return snapshots


# ─────────────────────────────────────────────────────────────────────────────
# Pure-Python Exact Reference Evaluator (Cedar-DRT Oracle & Zero-Z3 Evaluator)
# ─────────────────────────────────────────────────────────────────────────────

_NumT = TypeVar("_NumT", int, Decimal, Fraction)


@dataclass(frozen=True)
class ExactPolicyEvalSummary:
    """Exact pure-Python 3-tier deontic evaluation of a `BankPolicyPack` over snapshots."""

    escalation_required: bool
    triggered_floor_ids: list[str]
    triggered_mandatory_ids: list[str]
    triggered_exempt_ids: list[str]
    effective_triggered_ids: list[str]
    by_currency: dict[str, list[str]]


def _rules_for_currency_scope_exact(pack: BankPolicyPack, cur: str) -> list[PolicyRule]:
    """Return enabled PolicyRules applicable to snapshot `cur` under FX-aware currency scoping."""
    if cur == "USD_EQUIV" or cur == "USD":
        return [r for r in pack.rules if r.enabled and (r.currency is None or r.currency == "USD")]
    rate_str = pack.fx_rates_to_usd.get(cur)
    high_unit = rate_str is not None and Decimal(rate_str) >= Decimal("1")
    if high_unit:
        return [r for r in pack.rules if r.enabled and (r.currency is None or r.currency in (cur, "USD"))]
    return [r for r in pack.rules if r.enabled and r.currency == cur]


def _apply_exact_cmp(lhs: _NumT, op: str, rhs: _NumT) -> bool:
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


def evaluate_policy_expr_exact(expr: PolicyExpr, snap: SubjectMetricSnapshot) -> bool:
    """Evaluate a `PolicyExpr` AST over a `SubjectMetricSnapshot` with exact Rational/Decimal arithmetic.

    Mathematically isomorphic to Z3 QF_LIA `_compile_expr`: uses exact `Fraction` cross-multiplication
    for `RatioComparison` with strict `den > 0` and `den >= min_denominator` guards (zero IEEE-754 floats).
    """
    if isinstance(expr, MetricComparison):
        raw_val = snap.metrics[expr.metric]
        if expr.metric in INTEGER_METRICS:
            lhs_int = raw_val if isinstance(raw_val, int) else int(raw_val)
            rhs_int = int(Decimal(expr.value))
            return _apply_exact_cmp(lhs_int, expr.op, rhs_int)
        lhs_dec = raw_val if isinstance(raw_val, Decimal) else Decimal(raw_val)
        rhs_dec = Decimal(expr.value)
        return _apply_exact_cmp(lhs_dec, expr.op, rhs_dec)

    if isinstance(expr, RatioComparison):
        num = Fraction(snap.metrics[expr.numerator])
        den = Fraction(snap.metrics[expr.denominator])
        min_den = Fraction(Decimal(expr.min_denominator))
        thresh = Fraction(Decimal(expr.threshold))
        if den <= 0 or den < min_den:
            return False
        return _apply_exact_cmp(num, expr.op, thresh * den)

    if isinstance(expr, EntityAttributePredicate):
        return bool(snap.attributes[expr.attribute]) == expr.expected

    if isinstance(expr, AllOfExpr):
        return all(evaluate_policy_expr_exact(child, snap) for child in expr.children)

    if isinstance(expr, AnyOfExpr):
        return any(evaluate_policy_expr_exact(child, snap) for child in expr.children)

    if isinstance(expr, NotExpr):
        return not evaluate_policy_expr_exact(expr.child, snap)

    if isinstance(expr, ImpliesExpr):
        return (not evaluate_policy_expr_exact(expr.antecedent, snap)) or evaluate_policy_expr_exact(
            expr.consequent, snap
        )

    raise TypeError(f"Unsupported PolicyExpr node: {type(expr).__name__}")


def evaluate_policy_pack_exact(
    pack: BankPolicyPack,
    snapshots: Mapping[str, SubjectMetricSnapshot],
) -> ExactPolicyEvalSummary:
    """Pure-Python reference oracle for 3-tier `STATUTORY_FLOOR > AUTO_EXEMPT > MANDATORY_ESCALATE`."""
    all_floor: set[str] = set()
    all_mand: set[str] = set()
    all_exempt: set[str] = set()
    all_effective: set[str] = set()
    by_currency: dict[str, list[str]] = {}

    ubo_by_id = {ur.rule_id: ur for ur in pack.ubo_subset_rules if ur.enabled}
    exempt_by_cur: dict[str, set[str]] = {}

    for cur in sorted(snapshots):
        snap = snapshots[cur]
        applicable = _rules_for_currency_scope_exact(pack, cur)
        cur_floor: list[str] = []
        cur_mand: list[str] = []
        cur_exempt: list[str] = []
        for rule in applicable:
            if evaluate_policy_expr_exact(rule.condition, snap):
                if rule.effect == "STATUTORY_FLOOR":
                    cur_floor.append(rule.rule_id)
                elif rule.effect == "AUTO_EXEMPT":
                    cur_exempt.append(rule.rule_id)
                else:
                    cur_mand.append(rule.rule_id)
        exempt_by_cur[cur] = set(cur_exempt)
        cur_eff = sorted(set(cur_floor) | (set() if cur_exempt else set(cur_mand)))
        by_currency[cur] = cur_eff
        all_floor.update(cur_floor)
        all_mand.update(cur_mand)
        all_exempt.update(cur_exempt)
        all_effective.update(cur_eff)

    ubo_effective: list[str] = []
    for cur in sorted(snapshots):
        snap = snapshots[cur]
        cur_exempt_set = exempt_by_cur.get(cur, set())
        for rid in snap.ubo_triggered_rule_ids:
            ur = ubo_by_id.get(rid)
            if ur is None:
                continue
            if ur.effect == "STATUTORY_FLOOR":
                all_floor.add(rid)
                all_effective.add(rid)
                ubo_effective.append(rid)
            else:
                all_mand.add(rid)
                if not cur_exempt_set:
                    all_effective.add(rid)
                    ubo_effective.append(rid)
    if ubo_effective:
        by_currency["UBO"] = sorted(set(ubo_effective))

    return ExactPolicyEvalSummary(
        escalation_required=bool(all_effective),
        triggered_floor_ids=sorted(all_floor),
        triggered_mandatory_ids=sorted(all_mand),
        triggered_exempt_ids=sorted(all_exempt),
        effective_triggered_ids=sorted(all_effective),
        by_currency=by_currency,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Prebuilt Realistic Institutional Bank Policy Packs
# ─────────────────────────────────────────────────────────────────────────────


def us_bsa_institutional_policy_pack(
    *,
    verified_payroll_entities: list[str] | None = None,
    verified_merchant_entities: list[str] | None = None,
) -> BankPolicyPack:
    """Contradiction-free Tier-1 US BSA / FinCEN institutional policy pack with statutory floor."""
    return BankPolicyPack(
        policy_id="us-bsa-institutional-v1",
        policy_version="2026.04",
        institution_name="ARGUS Tier-1 US BSA Reference Policy",
        description=(
            "Statutory FinCEN/BSA structuring floor + rapid pass-through layering + "
            "high-risk corridor escalation + UBO cross-account subset structuring rule."
        ),
        default_currency="USD",
        structuring_min_amount="9000",
        structuring_max_amount="9999.99",
        structuring_window_seconds=172_800,
        rapid_pass_through_window_seconds=86_400,
        layering_min_amount="5000",
        layering_min_hops=3,
        layering_max_hop_delay_seconds=43_200,
        layering_decay_max="0.15",
        verified_payroll_entities=verified_payroll_entities or [],
        verified_merchant_entities=verified_merchant_entities or [],
        high_risk_countries=["KP", "IR", "MM"],
        low_risk_countries=["US", "CA", "GB", "DE", "CH", "JP"],
        rules=[
            PolicyRule(
                rule_id="BSA-FLOOR-STRUCTURING",
                effect="STATUTORY_FLOOR",
                citation="31 U.S.C. 5324 / 31 CFR 1020.320",
                description="Statutory floor: >=3 sub-CTR transfers totaling >=27,000 within 48h cannot be auto-dismissed.",
                currency="USD",
                condition=parse_policy_expr(
                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 27000"
                ),
            ),
            PolicyRule(
                rule_id="BSA-ESC-RAPID-PASSTHROUGH",
                effect="MANDATORY_ESCALATE",
                citation="FFIEC BSA/AML Manual - Funds Transfers",
                description="Escalate >=85% rapid 24h pass-through over >=25,000 inflow unless verified payroll.",
                currency="USD",
                condition=parse_policy_expr(
                    "rapid_pass_through_outflow / total_inflow >= 0.85 WHERE total_inflow >= 25000 "
                    "AND NOT verified_payroll"
                ),
            ),
            PolicyRule(
                rule_id="BSA-ESC-LAYERING-CHAIN",
                effect="MANDATORY_ESCALATE",
                citation="31 CFR § 1020.320(a)(2)(ii)–(iii); FFIEC BSA/AML Manual — Funds Transfers",
                description="Escalate multi-hop decaying layering chain (>=3 hops, >=5,000) unless verified payroll/merchant.",
                condition=parse_policy_expr(
                    "layering_max_hops >= 3 AND layering_chain_volume >= 5000 "
                    "AND NOT verified_payroll AND NOT verified_merchant"
                ),
            ),
            PolicyRule(
                rule_id="BSA-ESC-SCATTER-GATHER",
                effect="MANDATORY_ESCALATE",
                citation="31 CFR § 1020.320(a)(2)(ii)–(iii); FFIEC BSA/AML Manual — Funds Transfers",
                description="Escalate converging scatter-gather (>=2 branches, >=10,000) unless verified merchant.",
                condition=parse_policy_expr(
                    "scatter_gather_branches >= 2 AND scatter_gather_volume >= 10000 "
                    "AND NOT verified_merchant AND NOT verified_payroll"
                ),
            ),
            PolicyRule(
                rule_id="BSA-EXEMPT-PAYROLL-SAFE-HARBOR",
                effect="AUTO_EXEMPT",
                citation="Internal BSA Policy 7.3",
                description="Verified payroll processor safe harbor when zero structuring, zero high-risk jurisdiction, and <=250,000.",
                currency="USD",
                condition=parse_policy_expr(
                    "verified_payroll AND rolling_48h_structuring_count == 0 "
                    "AND NOT high_risk_jurisdiction AND total_volume <= 250000"
                ),
            ),
        ],
        ubo_subset_rules=[
            UBOSubsetRule(
                rule_id="BSA-UBO-SPLIT-STRUCTURING",
                effect="MANDATORY_ESCALATE",
                citation="31 CFR 1010.230 CDD / UBO Aggregation",
                description="Cross-account UBO split structuring: >=3 transfers in [3000, 9999.99] across >=2 UBO accounts totaling >10000 within 48h.",
                currency="USD",
                direction="BOTH",
                min_tx_amount="3000",
                max_tx_amount="9999.99",
                min_subset_total="10000.01",
                min_subset_count=3,
                min_distinct_accounts=2,
                window_seconds=172_800,
            ),
        ],
    )


def baas_sponsor_bank_policy_pack(
    *,
    verified_payroll_entities: list[str] | None = None,
) -> BankPolicyPack:
    """BaaS / Sponsor Bank policy pack tuned for fintech FBO pass-through & crypto-offramp risk."""
    return BankPolicyPack(
        policy_id="baas-sponsor-bank-v1",
        policy_version="2026.04",
        institution_name="ARGUS BaaS Sponsor Bank Policy",
        description="Sponsor bank rapid-velocity, crypto-nexus, and high-volume FBO escalation policy.",
        default_currency="USD",
        structuring_min_amount="8500",
        structuring_max_amount="9999.99",
        structuring_window_seconds=172_800,
        rapid_pass_through_window_seconds=43_200,
        layering_min_amount="2500",
        verified_payroll_entities=verified_payroll_entities or [],
        high_risk_countries=["KP", "IR", "MM", "SY"],
        rules=[
            PolicyRule(
                rule_id="BAAS-FLOOR-STRUCTURING",
                effect="STATUTORY_FLOOR",
                citation="31 U.S.C. 5324",
                description="Statutory structuring floor (>=3 sub-CTR transfers within 48h).",
                currency="USD",
                condition=parse_policy_expr(
                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 25500"
                ),
            ),
            PolicyRule(
                rule_id="BAAS-ESC-CRYPTO-PASSTHROUGH",
                effect="MANDATORY_ESCALATE",
                citation="OCC Bulletin 2026-13 / BaaS Program",
                description="Escalate crypto-exposed rapid pass-through (>=75% outflow within 12h over >=10,000).",
                condition=parse_policy_expr(
                    "has_crypto_activity AND rapid_pass_through_outflow / total_inflow >= 0.75 WHERE total_inflow >= 10000"
                ),
            ),
            PolicyRule(
                rule_id="BAAS-ESC-HIGH-RISK-CORRIDOR",
                effect="MANDATORY_ESCALATE",
                citation="OFAC / FinCEN Geographic Risk",
                description="Escalate any activity >=5,000 linked to high-risk jurisdictions.",
                condition=parse_policy_expr("high_risk_jurisdiction AND total_volume >= 5000"),
            ),
        ],
    )


def amlworld_tuned_policy_pack(
    *,
    verified_payroll_entities: list[str] | None = None,
    verified_merchant_entities: list[str] | None = None,
) -> BankPolicyPack:
    """Multi-currency Z3 policy pack calibrated for real IBM AMLworld 8-topology vs benign Pareto evaluation."""
    return BankPolicyPack(
        policy_id="amlworld-calibrated-smt-v1",
        policy_version="2026.04",
        institution_name="ARGUS Calibrated Multi-Currency AML Policy",
        description=(
            "Multi-currency calibrated policy balancing all 8 IBM AMLworld laundering topologies "
            "against high-volume benign controls via exact-Decimal volume floors, pass-through ratios, "
            "and layering/scatter-gather rules."
        ),
        default_currency=None,  # Evaluate across all currencies via FX reference scaling
        structuring_min_amount="9000",
        structuring_max_amount="9999.99",
        structuring_window_seconds=172_800,
        rapid_pass_through_window_seconds=86_400,
        layering_min_amount="5000",
        layering_min_hops=3,
        layering_max_hop_delay_seconds=43_200,
        layering_decay_max="0.15",
        verified_payroll_entities=verified_payroll_entities or [],
        verified_merchant_entities=verified_merchant_entities or [],
        rules=[
            PolicyRule(
                rule_id="AMLW-FLOOR-STRUCTURING",
                effect="STATUTORY_FLOOR",
                citation="31 CFR 1020.320",
                description="Sub-threshold structuring cluster (>=3 transfers in [9000, 9999.99] within 48h).",
                condition=parse_policy_expr(
                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 27000"
                ),
            ),
            PolicyRule(
                rule_id="AMLW-ESC-LAYERING-MATERIAL",
                effect="MANDATORY_ESCALATE",
                citation="Multi-Hop Layering Control",
                description="Material decaying multi-hop layering chain (>=3 hops, >=5,000, not verified payroll/merchant).",
                condition=parse_policy_expr(
                    "layering_max_hops >= 3 AND layering_chain_volume >= 5000 "
                    "AND NOT verified_payroll AND NOT verified_merchant"
                ),
            ),
            PolicyRule(
                rule_id="AMLW-ESC-SCATTER-GATHER-MATERIAL",
                effect="MANDATORY_ESCALATE",
                citation="Scatter-Gather Convergence Control",
                description="Material 2-hop scatter-gather convergence (>=2 branches, >=5,000, not verified payroll/merchant).",
                condition=parse_policy_expr(
                    "scatter_gather_branches >= 2 AND scatter_gather_volume >= 5000 "
                    "AND NOT verified_payroll AND NOT verified_merchant"
                ),
            ),
            PolicyRule(
                rule_id="AMLW-ESC-RAPID-PASSTHROUGH",
                effect="MANDATORY_ESCALATE",
                citation="Pass-Through Velocity Control",
                description="High-velocity pass-through (>=80% rapid outflow over >=10,000 inflow with >=3 counterparties).",
                condition=parse_policy_expr(
                    "rapid_pass_through_outflow / total_inflow >= 0.80 WHERE total_inflow >= 10000 "
                    "AND unique_counterparties >= 3 AND NOT verified_payroll AND NOT verified_merchant"
                ),
            ),
            PolicyRule(
                rule_id="AMLW-EXEMPT-VERIFIED-LOW-RISK",
                effect="AUTO_EXEMPT",
                citation="Safe Harbor Policy",
                description="Verified payroll or merchant with zero structuring and <=500,000 volume.",
                condition=parse_policy_expr(
                    "(verified_payroll OR verified_merchant) AND rolling_48h_structuring_count == 0 "
                    "AND total_volume <= 500000"
                ),
            ),
        ],
    )
