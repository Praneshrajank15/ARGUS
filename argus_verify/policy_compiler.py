"""Zero-Token Policy-Compiler: Institutional SOP JSON/CSV/YAML -> Formally Verified BankPolicyPack.

Compiles structured institutional BSA/AML Standard Operating Procedure (SOP) specifications into
cryptographically pinnable `BankPolicyPack` ASTs at $0.00 runtime LLM tokens and ZERO additional
core PyPI dependencies:
  - Formats: JSON, canonical CSV rule tables (condition expressions OR pure spreadsheet threshold
    columns), and a strictly bounded zero-dep institutional SOP YAML subset (zero floats, zero
    anchors/aliases/Billion-Laughs DoS, ISO-2 country-code safe — never turns 'NO' into False!).
  - Atomic Compile-and-Prove Contract: automatically runs `verify_policy_pack_smt` (and optional
    `check_policy_regression_smt` against `baseline_pack`) whenever `[smt]` is available or
    `require_smt_audit=True`, refusing to emit a pack if contradictions, dead rules, statutory
    floor bypasses, solver unknowns, or unapproved coverage regressions exist.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from .canonical import StrictJsonError, loads_strict_json, safe_existing_file, sha256_hex
from .policy import (
    ALL_POLICY_METRICS,
    BankPolicyPack,
    PolicyError,
    PolicyRule,
    UBOSubsetRule,
    parse_policy_expr,
)
from .smt_policy import (
    PolicyRegressionReport,
    SMTConfig,
    StaticPolicyAuditReport,
    check_policy_regression_smt,
    is_smt_available,
    verify_policy_pack_smt,
)

MAX_SOP_BYTES = 1_048_576  # 1 MiB DoS cap
MAX_SOP_LINES = 2_000

SOPFormat = Literal["JSON", "CSV", "YAML"]


class PolicyCompilationError(PolicyError):
    """Raised when an institutional SOP fails schema, bounds, Z3 static audit, or regression checks."""

    def __init__(
        self,
        message: str,
        *,
        smt_audit: StaticPolicyAuditReport | None = None,
        regression_diff: PolicyRegressionReport | None = None,
    ) -> None:
        super().__init__(message)
        self.smt_audit = smt_audit
        self.regression_diff = regression_diff


@dataclass(frozen=True)
class CompiledPolicyArtifact:
    """Deterministic output of the Zero-Token Policy-Compiler."""

    pack: BankPolicyPack
    policy_digest: str
    source_format: SOPFormat
    source_sha256: str
    smt_verified: bool
    smt_audit: StaticPolicyAuditReport | None = None
    regression_diff: PolicyRegressionReport | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.pack.policy_id,
            "policy_version": self.pack.policy_version,
            "policy_digest": self.policy_digest,
            "source_format": self.source_format,
            "source_sha256": self.source_sha256,
            "smt_verified": self.smt_verified,
            "smt_audit": self.smt_audit.to_dict() if self.smt_audit is not None else None,
            "regression_diff": self.regression_diff.to_dict() if self.regression_diff is not None else None,
            "pack": self.pack.canonical_dict(),
        }


def _to_bounded_bytes(raw: str | bytes) -> bytes:
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > MAX_SOP_BYTES:
        raise PolicyCompilationError(
            f"SOP policy input size ({len(data)} bytes) exceeds MAX_SOP_BYTES ({MAX_SOP_BYTES})"
        )
    if not data or not data.strip():
        raise PolicyCompilationError("SOP policy input cannot be empty")
    if b"\x00" in data:
        raise PolicyCompilationError("SOP policy input contains forbidden NUL bytes")
    return data


def _reject_json_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise PolicyCompilationError(
            f"Binary IEEE-754 float rejected at {path}: encode monetary/FX thresholds as plain strings"
        )
    if isinstance(obj, dict):
        for k, v in obj.items():
            _reject_json_floats(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_json_floats(item, f"{path}[{idx}]")


def _parse_bool_scalar(raw: str, field_name: str) -> bool:
    low = raw.strip().lower()
    if low in ("true", "yes", "1"):
        return True
    if low in ("false", "no", "0"):
        return False
    raise PolicyCompilationError(f"Invalid boolean value for '{field_name}': {raw!r}")


def _parse_int_scalar(raw: str, field_name: str) -> int:
    s = raw.strip()
    if not s or (s[0] == "-" and not s[1:].isdigit()) or (s[0] != "-" and not s.isdigit()):
        raise PolicyCompilationError(f"Expected integer for '{field_name}', got {raw!r}")
    return int(s)


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


_UNQUOTED_YAML_FLOAT_RE = re.compile(r"^[+-]?(?:\d+\.\d+|\d+(?:\.\d+)?[eE][+-]?\d+)$")


def _unquote_yaml_scalar(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    if s.startswith(("&", "*", "!")):
        raise PolicyCompilationError(
            f"YAML anchors, aliases, and custom tags are forbidden: {s[:24]!r}"
        )
    if _UNQUOTED_YAML_FLOAT_RE.fullmatch(s):
        raise PolicyCompilationError(
            f"Unquoted YAML float literal {s!r} is forbidden; quote exact decimal strings (e.g. '\"{s}\"')"
        )
    return s


def _parse_yaml_inline_list(val: str) -> list[str]:
    s = val.strip()
    if not (s.startswith("[") and s.endswith("]")):
        raise PolicyCompilationError(f"Expected inline YAML list '[...]', got {val!r}")
    inner = s[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    for part in next(csv.reader([inner], skipinitialspace=True)):
        cleaned = _unquote_yaml_scalar(part)
        if cleaned:
            items.append(cleaned)
    return items


def _parse_bounded_sop_yaml(text: str) -> dict[str, Any]:
    """Parse strictly bounded zero-dep institutional SOP YAML subset (zero floats, zero anchors).

    Supported sections:
      - Top-level scalars: policy_id, policy_version, institution_name, description, default_currency,
        structuring_min_amount, structuring_max_amount, structuring_window_seconds,
        rapid_pass_through_window_seconds, layering_min_amount, layering_min_hops,
        layering_max_hop_delay_seconds, layering_decay_max
      - Top-level flat string lists (`key: [A, B]` or `- item` lines):
        exempt_entity_ids, verified_payroll_entities, verified_merchant_entities,
        low_risk_corridor_entities, low_risk_countries, high_risk_countries
      - Top-level flat dict: `fx_rates_to_usd:` (`EUR: "1.08"`)
      - Top-level record lists: `rules:` and `ubo_subset_rules:` (`- rule_id: ...`)
    """
    lines = text.splitlines()
    if len(lines) > MAX_SOP_LINES:
        raise PolicyCompilationError(f"YAML SOP exceeds MAX_SOP_LINES ({MAX_SOP_LINES})")

    list_sections = {
        "exempt_entity_ids",
        "verified_payroll_entities",
        "verified_merchant_entities",
        "low_risk_corridor_entities",
        "low_risk_countries",
        "high_risk_countries",
    }
    record_list_sections = {"rules", "ubo_subset_rules"}
    dict_sections = {"fx_rates_to_usd"}
    int_top_fields = {
        "structuring_window_seconds",
        "rapid_pass_through_window_seconds",
        "layering_min_hops",
        "layering_max_hop_delay_seconds",
    }
    int_ubo_fields = {"min_subset_count", "max_subset_count", "min_distinct_accounts", "window_seconds"}

    doc: dict[str, Any] = {}
    current_section: str | None = None
    current_record: dict[str, Any] | None = None

    for lineno, raw_line in enumerate(lines, 1):
        if "\t" in raw_line:
            raise PolicyCompilationError(f"YAML line {lineno}: tab indentation is forbidden")
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        stripped = cleaned.lstrip(" ")
        indent = len(cleaned) - len(stripped)

        if stripped.startswith(("&", "*", "!", "%", "---", "...")):
            raise PolicyCompilationError(
                f"YAML line {lineno}: anchors, aliases, tags, and directives are forbidden ({stripped[:16]!r})"
            )

        if indent == 0:
            current_record = None
            if ":" not in stripped:
                raise PolicyCompilationError(f"YAML line {lineno}: expected 'key: value', got {stripped!r}")
            key, rest = stripped.split(":", 1)
            key = key.strip()
            val = rest.strip()
            if key in list_sections:
                current_section = key
                doc[key] = _parse_yaml_inline_list(val) if val else []
            elif key in record_list_sections:
                current_section = key
                if val == "[]":
                    doc[key] = []
                elif val:
                    raise PolicyCompilationError(f"YAML line {lineno}: section '{key}' must be a block list")
                else:
                    doc[key] = []
            elif key in dict_sections:
                current_section = key
                if val == "{}":
                    doc[key] = {}
                elif val:
                    raise PolicyCompilationError(f"YAML line {lineno}: section '{key}' must be a block mapping")
                else:
                    doc[key] = {}
            else:
                current_section = None
                if not val or val in ("null", "~"):
                    doc[key] = None
                elif key in int_top_fields:
                    doc[key] = _parse_int_scalar(_unquote_yaml_scalar(val), key)
                else:
                    doc[key] = _unquote_yaml_scalar(val)
            continue

        if current_section is None:
            raise PolicyCompilationError(f"YAML line {lineno}: unexpected indented line outside section")

        if current_section in list_sections:
            if not stripped.startswith("- "):
                raise PolicyCompilationError(f"YAML line {lineno}: expected '- item' in list '{current_section}'")
            item = _unquote_yaml_scalar(stripped[2:])
            if item:
                doc[current_section].append(item)
            continue

        if current_section in dict_sections:
            if ":" not in stripped:
                raise PolicyCompilationError(f"YAML line {lineno}: expected 'KEY: VALUE' in '{current_section}'")
            dk, dv = stripped.split(":", 1)
            doc[current_section][dk.strip().upper()] = _unquote_yaml_scalar(dv)
            continue

        if current_section in record_list_sections:
            if stripped.startswith("- "):
                current_record = {}
                doc[current_section].append(current_record)
                remainder = stripped[2:].strip()
                if remainder:
                    if ":" not in remainder:
                        raise PolicyCompilationError(f"YAML line {lineno}: expected 'field: value' after '-'")
                    fk, fv = remainder.split(":", 1)
                    fk = fk.strip()
                    fv_s = fv.strip()
                    if fk == "enabled":
                        current_record[fk] = _parse_bool_scalar(_unquote_yaml_scalar(fv_s), fk)
                    elif current_section == "ubo_subset_rules" and fk in int_ubo_fields:
                        current_record[fk] = None if fv_s in ("", "null", "~") else _parse_int_scalar(_unquote_yaml_scalar(fv_s), fk)
                    else:
                        current_record[fk] = None if fv_s in ("", "null", "~") else _unquote_yaml_scalar(fv_s)
            else:
                if current_record is None or ":" not in stripped:
                    raise PolicyCompilationError(f"YAML line {lineno}: malformed record entry in '{current_section}'")
                fk, fv = stripped.split(":", 1)
                fk = fk.strip()
                fv_s = fv.strip()
                if fk == "enabled":
                    current_record[fk] = _parse_bool_scalar(_unquote_yaml_scalar(fv_s), fk)
                elif current_section == "ubo_subset_rules" and fk in int_ubo_fields:
                    current_record[fk] = None if fv_s in ("", "null", "~") else _parse_int_scalar(_unquote_yaml_scalar(fv_s), fk)
                else:
                    current_record[fk] = None if fv_s in ("", "null", "~") else _unquote_yaml_scalar(fv_s)

    return doc


def _normalize_raw_pack_dict(raw_doc: dict[str, Any]) -> BankPolicyPack:
    """Convert raw SOP JSON/YAML dictionary (allowing string rule conditions) into validated BankPolicyPack."""
    doc = dict(raw_doc)
    raw_rules = doc.get("rules")
    if isinstance(raw_rules, list):
        compiled_rules: list[dict[str, Any] | PolicyRule] = []
        for idx, item in enumerate(raw_rules):
            if isinstance(item, PolicyRule):
                compiled_rules.append(item)
                continue
            if not isinstance(item, dict):
                raise PolicyCompilationError(f"Rule entry #{idx + 1} must be an object")
            r_dict = dict(item)
            cond = r_dict.get("condition")
            if isinstance(cond, str):
                r_dict["condition"] = parse_policy_expr(cond).model_dump()
            compiled_rules.append(r_dict)
        doc["rules"] = compiled_rules

    try:
        return BankPolicyPack.model_validate(doc)
    except (ValidationError, PolicyError, ValueError) as exc:
        raise PolicyCompilationError(f"Invalid BankPolicyPack SOP specification: {exc}") from exc


def _build_pack_from_csv(
    csv_text: str,
    *,
    policy_id: str,
    policy_version: str,
    institution_name: str = "ARGUS Compiled SOP Policy",
    description: str = "Compiled deterministically from institutional SOP CSV rule table.",
    default_currency: str | None = "USD",
    pack_overrides: dict[str, Any] | None = None,
) -> BankPolicyPack:
    """Compile a canonical CSV SOP rule table into a validated BankPolicyPack."""
    lines = csv_text.splitlines()
    if len(lines) > MAX_SOP_LINES:
        raise PolicyCompilationError(f"CSV SOP exceeds MAX_SOP_LINES ({MAX_SOP_LINES})")

    reader = csv.DictReader(io.StringIO(csv_text, newline=""), strict=True)
    headers = reader.fieldnames or []
    if not headers or len(headers) != len(set(headers)):
        raise PolicyCompilationError("CSV SOP must have non-empty unique column headers")
    header_set = set(headers)
    if not {"rule_id", "effect", "description"}.issubset(header_set):
        raise PolicyCompilationError(
            "CSV SOP requires mandatory columns: 'rule_id', 'effect', 'description'"
        )
    if "condition" not in header_set and not {"metric", "op", "threshold"}.issubset(header_set):
        raise PolicyCompilationError(
            "CSV SOP requires either a 'condition' column or tabular ('metric', 'op', 'threshold') columns"
        )

    rules: list[PolicyRule] = []
    ubo_rules: list[UBOSubsetRule] = []

    for row_num, row in enumerate(reader, 2):
        if None in row:
            raise PolicyCompilationError(f"CSV SOP row {row_num}: unexpected extra columns")
        rule_id = (row.get("rule_id") or "").strip()
        if not rule_id:
            raise PolicyCompilationError(f"CSV SOP row {row_num}: missing rule_id")
        rule_type = (row.get("rule_type") or "POLICY_RULE").strip().upper()
        effect = (row.get("effect") or "").strip().upper()
        desc = (row.get("description") or "").strip()
        citation = (row.get("citation") or "").strip() or None
        currency = (row.get("currency") or "").strip().upper() or None
        enabled_raw = (row.get("enabled") or "true").strip()
        enabled = _parse_bool_scalar(enabled_raw, f"row {row_num} enabled")

        if rule_type == "UBO_SUBSET_RULE":
            if effect not in ("MANDATORY_ESCALATE", "STATUTORY_FLOOR"):
                raise PolicyCompilationError(
                    f"CSV SOP row {row_num}: UBO_SUBSET_RULE effect must be MANDATORY_ESCALATE or STATUTORY_FLOOR"
                )
            ubo_payload: dict[str, Any] = {
                "rule_id": rule_id,
                "description": desc,
                "effect": effect,
                "currency": currency,
                "direction": (row.get("direction") or "BOTH").strip().upper(),
                "min_tx_amount": (row.get("min_tx_amount") or "0.01").strip(),
                "max_tx_amount": (row.get("max_tx_amount") or "").strip() or None,
                "min_subset_total": (row.get("min_subset_total") or row.get("threshold") or "").strip(),
                "min_subset_count": _parse_int_scalar(row.get("min_subset_count") or "2", "min_subset_count"),
                "max_subset_count": (
                    _parse_int_scalar(row["max_subset_count"], "max_subset_count")
                    if (row.get("max_subset_count") or "").strip()
                    else None
                ),
                "min_distinct_accounts": _parse_int_scalar(
                    row.get("min_distinct_accounts") or "1", "min_distinct_accounts"
                ),
                "window_seconds": _parse_int_scalar(row.get("window_seconds") or "172800", "window_seconds"),
                "citation": citation,
                "enabled": enabled,
            }
            try:
                ubo_rules.append(UBOSubsetRule.model_validate(ubo_payload))
            except (ValidationError, ValueError) as exc:
                raise PolicyCompilationError(f"CSV SOP row {row_num} invalid UBO_SUBSET_RULE: {exc}") from exc
            continue

        if rule_type != "POLICY_RULE":
            raise PolicyCompilationError(
                f"CSV SOP row {row_num}: unsupported rule_type {rule_type!r} (expected POLICY_RULE or UBO_SUBSET_RULE)"
            )

        cond_str = (row.get("condition") or "").strip()
        if not cond_str:
            metric = (row.get("metric") or "").strip()
            op = (row.get("op") or "").strip()
            thresh = (row.get("threshold") or "").strip()
            if metric not in ALL_POLICY_METRICS:
                raise PolicyCompilationError(f"CSV SOP row {row_num}: unknown policy metric {metric!r}")
            denom = (row.get("denominator") or "").strip()
            if denom:
                min_den = (row.get("min_denominator") or "1").strip()
                cond_str = f"{metric} / {denom} {op} {thresh} WHERE {denom} >= {min_den}"
            else:
                cond_str = f"{metric} {op} {thresh}"
            if (row.get("exclude_verified_payroll") or "").strip().lower() in ("true", "yes", "1"):
                cond_str = f"{cond_str} AND NOT verified_payroll"
            if (row.get("exclude_verified_merchant") or "").strip().lower() in ("true", "yes", "1"):
                cond_str = f"{cond_str} AND NOT verified_merchant"

        effect_lit: Literal["STATUTORY_FLOOR", "MANDATORY_ESCALATE", "AUTO_EXEMPT"]
        if effect == "STATUTORY_FLOOR":
            effect_lit = "STATUTORY_FLOOR"
        elif effect == "MANDATORY_ESCALATE":
            effect_lit = "MANDATORY_ESCALATE"
        elif effect == "AUTO_EXEMPT":
            effect_lit = "AUTO_EXEMPT"
        else:
            raise PolicyCompilationError(
                f"CSV SOP row {row_num} invalid effect {effect!r} "
                "(expected STATUTORY_FLOOR, MANDATORY_ESCALATE, or AUTO_EXEMPT)"
            )

        try:
            expr = parse_policy_expr(cond_str)
            rules.append(
                PolicyRule(
                    rule_id=rule_id,
                    effect=effect_lit,
                    description=desc,
                    condition=expr,
                    citation=citation,
                    currency=currency,
                    enabled=enabled,
                )
            )
        except (ValidationError, PolicyError, ValueError) as exc:
            raise PolicyCompilationError(f"CSV SOP row {row_num} invalid PolicyRule: {exc}") from exc

    if not rules and not ubo_rules:
        raise PolicyCompilationError("CSV SOP contains zero policy rules")

    base_doc: dict[str, Any] = {
        "policy_id": policy_id,
        "policy_version": policy_version,
        "institution_name": institution_name,
        "description": description,
        "default_currency": default_currency,
        **(pack_overrides or {}),
        "rules": [r.model_dump() for r in rules],
        "ubo_subset_rules": [u.model_dump() for u in ubo_rules],
    }
    return _normalize_raw_pack_dict(base_doc)


def _finalize_and_prove_pack(
    pack: BankPolicyPack,
    *,
    source_format: SOPFormat,
    source_sha256: str,
    baseline_pack: BankPolicyPack | None,
    require_smt_audit: bool,
    allow_regression: bool,
    allow_exempt_override: bool,
    smt_config: SMTConfig | None,
) -> CompiledPolicyArtifact:
    run_smt = require_smt_audit or is_smt_available()
    audit: StaticPolicyAuditReport | None = None
    reg_diff: PolicyRegressionReport | None = None

    if run_smt:
        audit = verify_policy_pack_smt(
            pack,
            config=smt_config,
            allow_exempt_override=allow_exempt_override,
        )
        if not audit.passed:
            details: list[str] = []
            if audit.statutory_floor_bypasses:
                details.append(f"{len(audit.statutory_floor_bypasses)} statutory floor bypass(es)")
            if audit.contradictions:
                details.append(f"{len(audit.contradictions)} contradiction(s)")
            if audit.dead_rules:
                details.append(f"{len(audit.dead_rules)} dead/unreachable rule(s)")
            if audit.unknown_checks:
                details.append(f"{len(audit.unknown_checks)} fail-closed unknown check(s)")
            raise PolicyCompilationError(
                f"Atomic Z3 policy audit rejected '{pack.policy_id}' ({audit.status}): "
                + ", ".join(details),
                smt_audit=audit,
            )

        if baseline_pack is not None:
            reg_diff = check_policy_regression_smt(baseline_pack, pack, config=smt_config)
            if reg_diff.regression_detected and not allow_regression:
                raise PolicyCompilationError(
                    f"Atomic Z3 regression diff rejected '{pack.policy_id}' against baseline "
                    f"'{baseline_pack.policy_id}' (status={reg_diff.status}, "
                    f"counterexample={reg_diff.relaxation_counterexample})",
                    smt_audit=audit,
                    regression_diff=reg_diff,
                )

    return CompiledPolicyArtifact(
        pack=pack,
        policy_digest=pack.policy_digest(),
        source_format=source_format,
        source_sha256=source_sha256,
        smt_verified=(audit is not None and audit.passed),
        smt_audit=audit,
        regression_diff=reg_diff,
    )


def compile_policy_from_json(
    raw: str | bytes,
    *,
    baseline_pack: BankPolicyPack | None = None,
    require_smt_audit: bool = False,
    allow_regression: bool = False,
    allow_exempt_override: bool = False,
    smt_config: SMTConfig | None = None,
) -> CompiledPolicyArtifact:
    """Compile a structured JSON SOP into a formally verified BankPolicyPack."""
    data = _to_bounded_bytes(raw)
    try:
        parsed = loads_strict_json(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, StrictJsonError) as exc:
        raise PolicyCompilationError(f"Malformed JSON SOP input: {exc}") from exc
    if not isinstance(parsed, dict):
        raise PolicyCompilationError("JSON SOP top-level document must be a JSON object")
    _reject_json_floats(parsed)
    pack = _normalize_raw_pack_dict(parsed)
    return _finalize_and_prove_pack(
        pack,
        source_format="JSON",
        source_sha256=sha256_hex(data),
        baseline_pack=baseline_pack,
        require_smt_audit=require_smt_audit,
        allow_regression=allow_regression,
        allow_exempt_override=allow_exempt_override,
        smt_config=smt_config,
    )


def compile_policy_from_csv(
    raw: str | bytes,
    *,
    policy_id: str,
    policy_version: str = "1.0",
    institution_name: str = "ARGUS Compiled SOP Policy",
    description: str = "Compiled deterministically from institutional SOP CSV rule table.",
    default_currency: str | None = "USD",
    pack_overrides: dict[str, Any] | None = None,
    baseline_pack: BankPolicyPack | None = None,
    require_smt_audit: bool = False,
    allow_regression: bool = False,
    allow_exempt_override: bool = False,
    smt_config: SMTConfig | None = None,
) -> CompiledPolicyArtifact:
    """Compile a canonical CSV SOP rule table into a formally verified BankPolicyPack."""
    data = _to_bounded_bytes(raw)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PolicyCompilationError(f"CSV SOP is not valid UTF-8: {exc}") from exc
    pack = _build_pack_from_csv(
        text,
        policy_id=policy_id,
        policy_version=policy_version,
        institution_name=institution_name,
        description=description,
        default_currency=default_currency,
        pack_overrides=pack_overrides,
    )
    return _finalize_and_prove_pack(
        pack,
        source_format="CSV",
        source_sha256=sha256_hex(data),
        baseline_pack=baseline_pack,
        require_smt_audit=require_smt_audit,
        allow_regression=allow_regression,
        allow_exempt_override=allow_exempt_override,
        smt_config=smt_config,
    )


def compile_policy_from_yaml(
    raw: str | bytes,
    *,
    baseline_pack: BankPolicyPack | None = None,
    require_smt_audit: bool = False,
    allow_regression: bool = False,
    allow_exempt_override: bool = False,
    smt_config: SMTConfig | None = None,
) -> CompiledPolicyArtifact:
    """Compile a bounded zero-dep institutional SOP YAML document into a formally verified BankPolicyPack."""
    data = _to_bounded_bytes(raw)
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PolicyCompilationError(f"YAML SOP is not valid UTF-8: {exc}") from exc
    parsed = _parse_bounded_sop_yaml(text)
    pack = _normalize_raw_pack_dict(parsed)
    return _finalize_and_prove_pack(
        pack,
        source_format="YAML",
        source_sha256=sha256_hex(data),
        baseline_pack=baseline_pack,
        require_smt_audit=require_smt_audit,
        allow_regression=allow_regression,
        allow_exempt_override=allow_exempt_override,
        smt_config=smt_config,
    )


def compile_sop_policy(
    source: str | bytes | Path,
    *,
    fmt: SOPFormat | None = None,
    policy_id: str | None = None,
    policy_version: str = "1.0",
    institution_name: str = "ARGUS Compiled SOP Policy",
    default_currency: str | None = "USD",
    pack_overrides: dict[str, Any] | None = None,
    baseline_pack: BankPolicyPack | None = None,
    require_smt_audit: bool = False,
    allow_regression: bool = False,
    allow_exempt_override: bool = False,
    smt_config: SMTConfig | None = None,
) -> CompiledPolicyArtifact:
    """Unified Zero-Token Policy-Compiler entrypoint auto-detecting JSON, CSV, or YAML SOPs."""
    detected_fmt = fmt
    resolved_path: Path | None = None
    if isinstance(source, Path):
        if not source.exists():
            raise PolicyCompilationError(f"SOP file not found: {source}")
        resolved_path = source
    elif isinstance(source, str):
        resolved_path = safe_existing_file(source)

    if resolved_path is not None:
        if detected_fmt is None:
            suf = resolved_path.suffix.lower()
            if suf == ".json":
                detected_fmt = "JSON"
            elif suf == ".csv":
                detected_fmt = "CSV"
            elif suf in (".yaml", ".yml"):
                detected_fmt = "YAML"
        raw: str | bytes = resolved_path.read_bytes()
    else:
        assert not isinstance(source, Path)
        raw = source

    if detected_fmt is None:
        sample = (raw.decode("utf-8-sig", errors="replace") if isinstance(raw, bytes) else raw).lstrip()
        if sample.startswith("{"):
            detected_fmt = "JSON"
        elif sample.splitlines() and "," in sample.splitlines()[0] and "rule_id" in sample.splitlines()[0]:
            detected_fmt = "CSV"
        else:
            detected_fmt = "YAML"

    if detected_fmt == "JSON":
        return compile_policy_from_json(
            raw,
            baseline_pack=baseline_pack,
            require_smt_audit=require_smt_audit,
            allow_regression=allow_regression,
            allow_exempt_override=allow_exempt_override,
            smt_config=smt_config,
        )
    if detected_fmt == "CSV":
        return compile_policy_from_csv(
            raw,
            policy_id=policy_id or "compiled-csv-sop-v1",
            policy_version=policy_version,
            institution_name=institution_name,
            default_currency=default_currency,
            pack_overrides=pack_overrides,
            baseline_pack=baseline_pack,
            require_smt_audit=require_smt_audit,
            allow_regression=allow_regression,
            allow_exempt_override=allow_exempt_override,
            smt_config=smt_config,
        )
    return compile_policy_from_yaml(
        raw,
        baseline_pack=baseline_pack,
        require_smt_audit=require_smt_audit,
        allow_regression=allow_regression,
        allow_exempt_override=allow_exempt_override,
        smt_config=smt_config,
    )
