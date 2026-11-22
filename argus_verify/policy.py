"""Pure-Python Declarative Bank Policy AST, Safe Expression Parser & Exact Metric Extractor.

Zero Z3 dependency in this module: core `argus-verify` can construct, validate, canonicalize
(RFC-8785 `policy_digest`), serialize, and extract exact-Decimal subject metrics without
installing `z3-solver`. Formal SMT verification and bounded subset witness synthesis live in
`argus_verify.smt_policy` (`pip install 'argus-verify[smt]'`).

Hard Security & Mathematical Invariants:
  - Zero `eval()`, `exec()`, or `ast.parse()`.
  - All monetary thresholds are plain non-scientific exact decimal strings (never IEEE float).
  - Hard AST bounds (`MAX_POLICY_RULES=64`, `MAX_AST_DEPTH=8`, `MAX_AST_NODES=256`) prevent DoS.
  - Safe-harbor / exemption attributes derive strictly from pinned ledger metadata and the
    bank-signed `BankPolicyPack` registries — never from untrusted LLM proposal prose.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal
from typing import Annotated, Any, Literal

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
    CounterfactualPolicy,
    _find_layering_counterexample,
    _find_scatter_gather_counterexample,
    check_material_completeness,
    resolve_subject_accounts,
)
from .ledger import CanonicalLedger, TransactionRecord
from .proposer import ProposedInvestigation

POLICY_SCHEMA_VERSION = "argus-policy-v1"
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

# Standard FFIEC electronic funds transfer / digital clearing rail formats (distinct from retail card/cheque/reinvestment)
_EFT_RAIL_FORMATS: frozenset[str] = frozenset({
    "ach",
    "wire",
    "bitcoin",
    "swift",
    "fedwire",
    "sepa",
    "crypto",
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

    Finds exact subsets of eligible transactions across one or multiple accounts controlled by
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
        """Compute RFC-8785 domain-separated SHA-256 digest pinning every rule and registry."""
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
    """Exact-Decimal ledger metric vector for a subject in one currency."""

    subject_id: str
    currency: str
    subject_accounts: list[str]
    ubo_accounts: list[str]
    metrics: dict[str, Decimal | int]
    attributes: dict[str, bool]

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


def resolve_ubo_cluster_accounts(subject_id: str, ledger: CanonicalLedger) -> tuple[list[str], set[str]]:
    """Resolve all accounts and owner entities in the subject's UBO/ownership cluster."""
    subject_accts = set(resolve_subject_accounts(subject_id, ledger))
    owner_entities: set[str] = set()
    if subject_id in ledger.entities:
        owner_entities.add(subject_id)
    for rel in ledger.relationships:
        if rel.account_id in subject_accts and rel.entity_id in ledger.entities:
            owner_entities.add(rel.entity_id)
    ubo_accts = set(subject_accts)
    for rel in ledger.relationships:
        if rel.entity_id in owner_entities and rel.account_id in ledger.accounts:
            ubo_accts.add(rel.account_id)
    return sorted(ubo_accts), owner_entities


def _rolling_structuring_stats(
    txs: Iterable[TransactionRecord],
    min_amt: Decimal,
    max_amt: Decimal,
    window_seconds: int,
) -> tuple[int, Decimal]:
    """Two-pointer exact scan returning `(max_count, max_volume)` in any rolling window."""
    qual = [
        (parse_utc_timestamp(tx.event_at).timestamp(), tx.id, Decimal(tx.amount))
        for tx in txs
        if min_amt <= Decimal(tx.amount) <= max_amt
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
    incoming: list[TransactionRecord],
    outgoing: list[TransactionRecord],
    window_seconds: int,
) -> Decimal:
    """Exact sum of outgoing transactions occurring within `window_seconds` after any incoming credit."""
    if not incoming or not outgoing:
        return Decimal("0")
    in_times = sorted(parse_utc_timestamp(tx.event_at).timestamp() for tx in incoming)
    matched: list[Decimal] = []
    idx = 0
    for tx in sorted(outgoing, key=lambda t: (parse_utc_timestamp(t.event_at), t.id)):
        t_out = parse_utc_timestamp(tx.event_at).timestamp()
        while idx + 1 < len(in_times) and in_times[idx + 1] <= t_out:
            idx += 1
        if in_times[idx] <= t_out and (t_out - in_times[idx]) <= window_seconds:
            matched.append(Decimal(tx.amount))
    return exact_sum(matched)


def extract_subject_policy_metrics(
    proposal: ProposedInvestigation,
    ledger: CanonicalLedger,
    pack: BankPolicyPack,
) -> dict[str, SubjectMetricSnapshot]:
    """Deterministically extract exact-Decimal subject metrics per active currency from pinned ledger."""
    subject_accts = resolve_subject_accounts(proposal.subject_id, ledger)
    subject_acct_set = set(subject_accts)
    ubo_accts, owner_entities = resolve_ubo_cluster_accounts(proposal.subject_id, ledger)
    ubo_acct_set = set(ubo_accts)

    # All eligible transactions touching subject accounts & UBO cluster accounts
    subj_txs_by_cur: dict[str, list[TransactionRecord]] = {}
    ubo_txs_by_cur: dict[str, list[TransactionRecord]] = {}
    has_crypto = any(
        ledger.accounts[a].account_type == "CRYPTO" for a in ubo_accts if a in ledger.accounts
    )
    has_fx = False

    for tx_id in sorted(ledger.transactions):
        tx = ledger.transactions[tx_id]
        touches_subj = (
            tx.source_account_id in subject_acct_set or tx.target_account_id in subject_acct_set
        )
        touches_ubo = tx.source_account_id in ubo_acct_set or tx.target_account_id in ubo_acct_set
        if touches_ubo and tx.event_type == "FX_CONVERSION":
            has_fx = True
        if touches_ubo and tx.currency == "BTC":
            has_crypto = True
        if not ledger.eligibility(tx_id)[0]:
            continue
        if touches_subj:
            subj_txs_by_cur.setdefault(tx.currency, []).append(tx)
        if touches_ubo:
            ubo_txs_by_cur.setdefault(tx.currency, []).append(tx)

    active_currencies = sorted(set(subj_txs_by_cur) | set(ubo_txs_by_cur))
    if not active_currencies:
        active_currencies = [pack.default_currency or "USD"]

    # Completeness omission check (exact per-currency omitted volume)
    comp_report, _ = check_material_completeness(proposal, ledger)
    omitted_by_cur = {c: Decimal(v) for c, v in comp_report.omitted_volume_by_currency.items()}

    # Layering & scatter-gather detection bounded by pack parameters (including min dollar floor!)
    cf_pol = CounterfactualPolicy(
        enabled=True,
        structuring_min_amount=Decimal(pack.structuring_min_amount),
        structuring_max_amount=Decimal(pack.structuring_max_amount),
        structuring_window_seconds=pack.structuring_window_seconds,
        layering_min_hops=pack.layering_min_hops,
        layering_max_hop_delay_seconds=pack.layering_max_hop_delay_seconds,
        layering_decay_max=Decimal(pack.layering_decay_max),
        layering_min_amount=Decimal(pack.layering_min_amount),
        scatter_gather_min_amount=Decimal(pack.layering_min_amount),
    )

    # Entity attributes derived strictly from pinned ledger + BankPolicyPack registries
    # (NEVER from untrusted proposal.cited_entity_ids)
    all_subject_ids = {proposal.subject_id} | owner_entities | subject_acct_set
    counterparty_accts: set[str] = set()
    for txs in ubo_txs_by_cur.values():
        for tx in txs:
            if tx.source_account_id and tx.source_account_id not in ubo_acct_set:
                counterparty_accts.add(tx.source_account_id)
            if tx.target_account_id and tx.target_account_id not in ubo_acct_set:
                counterparty_accts.add(tx.target_account_id)
    counterparty_entities: set[str] = set()
    for rel in ledger.relationships:
        if rel.account_id in counterparty_accts and rel.entity_id in ledger.entities:
            counterparty_entities.add(rel.entity_id)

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

    s_min = Decimal(pack.structuring_min_amount)
    s_max = Decimal(pack.structuring_max_amount)
    snapshots: dict[str, SubjectMetricSnapshot] = {}

    for cur in active_currencies:
        stxs = subj_txs_by_cur.get(cur, [])
        utxs = ubo_txs_by_cur.get(cur, [])

        in_txs = [tx for tx in stxs if tx.target_account_id in subject_acct_set]
        out_txs = [tx for tx in stxs if tx.source_account_id in subject_acct_set]

        total_in = exact_sum(Decimal(tx.amount) for tx in in_txs)
        total_out = exact_sum(Decimal(tx.amount) for tx in out_txs)
        total_vol = exact_sum(Decimal(tx.amount) for tx in stxs)
        max_amt = max((Decimal(tx.amount) for tx in stxs), default=Decimal("0"))
        ubo_vol = exact_sum(Decimal(tx.amount) for tx in utxs)
        cash_vol = exact_sum(
            Decimal(tx.amount)
            for tx in stxs
            if tx.event_type in ("CASH_DEPOSIT", "CASH_WITHDRAWAL")
            or (tx.payment_format or "").strip().lower() == "cash"
        )
        eft_txs = [
            tx
            for tx in stxs
            if (tx.payment_format or "").strip().lower() in _EFT_RAIL_FORMATS
        ]
        eft_vol = exact_sum(Decimal(tx.amount) for tx in eft_txs)
        subject_distinct_currencies = len(subj_txs_by_cur)

        # Rolling structuring across incoming & outgoing (take worst-case direction)
        in_sc, in_sv = _rolling_structuring_stats(in_txs, s_min, s_max, pack.structuring_window_seconds)
        out_sc, out_sv = _rolling_structuring_stats(out_txs, s_min, s_max, pack.structuring_window_seconds)
        if out_sc > in_sc or (out_sc == in_sc and out_sv > in_sv):
            struct_cnt, struct_vol = out_sc, out_sv
        else:
            struct_cnt, struct_vol = in_sc, in_sv

        rapid_out = _rapid_pass_through_outflow(in_txs, out_txs, pack.rapid_pass_through_window_seconds)

        # Unique external counterparties
        counterparties: set[str] = set()
        for tx in stxs:
            if tx.source_account_id and tx.source_account_id not in subject_acct_set:
                counterparties.add(tx.source_account_id)
            if tx.target_account_id and tx.target_account_id not in subject_acct_set:
                counterparties.add(tx.target_account_id)

        # Window span in hours (quantized cleanly to 4 decimals)
        if len(stxs) >= 2:
            dts = sorted(parse_utc_timestamp(tx.event_at) for tx in stxs)
            span_sec = Decimal(str((dts[-1] - dts[0]).total_seconds()))
            win_hours = (span_sec / Decimal("3600")).quantize(Decimal("0.0001"))
        else:
            win_hours = Decimal("0")

        # Currency-filtered layering and scatter-gather metrics
        layering_ce = _find_layering_counterexample(subject_accts, ledger, cf_pol, currency_filter=cur)
        if layering_ce:
            layering_hops = len(layering_ce)
            layering_vol = min(Decimal(layering_ce[0].amount), total_vol)
        else:
            layering_hops = 0
            layering_vol = Decimal("0")

        sg_ce = _find_scatter_gather_counterexample(subject_accts, ledger, cf_pol, currency_filter=cur)
        if sg_ce:
            sg_branches = len(sg_ce) // 2
            # First-hop sum touching subject accounts (bounded by total_vol to satisfy accounting axiom)
            sg_first_hops = [tx for tx in sg_ce if tx.source_account_id in subject_acct_set]
            sg_vol = min(exact_sum(Decimal(tx.amount) for tx in sg_first_hops), total_vol)
        else:
            sg_branches = 0
            sg_vol = Decimal("0")

        om_vol = min(omitted_by_cur.get(cur, Decimal("0")), total_vol)

        metrics: dict[str, Decimal | int] = {
            "total_inflow": total_in,
            "total_outflow": total_out,
            "total_volume": total_vol,
            "max_tx_amount": max_amt,
            "rolling_48h_structuring_volume": struct_vol,
            "ubo_aggregated_volume": max(ubo_vol, total_vol),
            "cash_volume": cash_vol,
            "eft_rail_volume": eft_vol,
            "rapid_pass_through_outflow": min(rapid_out, total_out),
            "layering_chain_volume": layering_vol,
            "scatter_gather_volume": sg_vol,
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
            "layering_max_hops": layering_hops,
            "scatter_gather_branches": sg_branches,
        }
        snapshots[cur] = SubjectMetricSnapshot(
            subject_id=proposal.subject_id,
            currency=cur,
            subject_accounts=subject_accts,
            ubo_accounts=ubo_accts,
            metrics=metrics,
            attributes=dict(base_attributes),
        )
    return snapshots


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
                citation="FinCEN Advisory FIN-2026-A001",
                description="Escalate multi-hop decaying layering chain (>=3 hops, >=5,000) unless verified payroll/merchant.",
                condition=parse_policy_expr(
                    "layering_max_hops >= 3 AND layering_chain_volume >= 5000 "
                    "AND NOT verified_payroll AND NOT verified_merchant"
                ),
            ),
            PolicyRule(
                rule_id="BSA-ESC-SCATTER-GATHER",
                effect="MANDATORY_ESCALATE",
                citation="FinCEN Advisory FIN-2026-A001",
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
        default_currency=None,  # Evaluate across all 15 IBM AMLworld currencies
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
