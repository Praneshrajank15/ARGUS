"""In-Memory Source-Level Compliance Mutation Gate (`argus-verify` Layer 1).

Enforces Maude Lemaire's Falsification Law ("a check never seen to fail proves nothing"):
applies 40 surgical source-level compliance mutations strictly in memory (zero disk writes,
zero `.pyc` bytecode cache writes, direct `MetaPathFinder` module loading without recursion),
verifies every mutant compiles & imports cleanly (zero incompetent mutants), and requires
`40 / 40` (`100.0%`) KILLED via real `pytest` assertion failure (`rc == 1`).

Usage:
    python scripts/mutation_gate.py
    python scripts/mutation_gate.py --workers 6 --only M01,M14,M28,M34
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class ComplianceMutant:
    """One surgical source-level compliance weakening invariant test."""

    mutant_id: str
    module: str
    description: str
    target: str
    replacement: str
    fast_tests: tuple[str, ...]


MUTANTS: tuple[ComplianceMutant, ...] = (
    # ── Original 14 Forensic Mutants (M01–M14) + M15 (M13b) ──────────────────
    ComplianceMutant(
        mutant_id="M01",
        module="argus_verify.completeness",
        description="Lower structuring ceiling $9,999.99 -> $9,800.00",
        target='structuring_max_amount: Decimal = Decimal("9999.99")',
        replacement='structuring_max_amount: Decimal = Decimal("9800.00")',
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_surviving_mutant_killers_m01_m03_m04_m13b_m14",),
    ),
    ComplianceMutant(
        mutant_id="M02",
        module="argus_verify.completeness",
        description="Loosen omitted volume ratio 5% -> 80% and $5k -> $50k",
        target=(
            '    max_omitted_volume_ratio: Decimal = Decimal("0.05")\n'
            '    max_omitted_absolute_amount: Decimal = Decimal("5000")'
        ),
        replacement=(
            '    max_omitted_volume_ratio: Decimal = Decimal("0.80")\n'
            '    max_omitted_absolute_amount: Decimal = Decimal("50000")'
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug7_window_truncation_structured_exclusions_and_fail_closed_dfs_budget",),
    ),
    ComplianceMutant(
        mutant_id="M03",
        module="argus_verify.completeness",
        description="Shrink layering_decay_max 15% -> 4%",
        target='layering_decay_max: Decimal = Decimal("0.15")',
        replacement='layering_decay_max: Decimal = Decimal("0.04")',
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_surviving_mutant_killers_m01_m03_m04_m13b_m14",),
    ),
    ComplianceMutant(
        mutant_id="M04",
        module="argus_verify.smt_policy",
        description="Bypass _minimize_unsat_core_exact 1-pass deletion proof",
        target="if not cfg.exact_mus_check or len(core) <= 1 or len(core) > 32:",
        replacement="if True:",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_surviving_mutant_killers_m01_m03_m04_m13b_m14",),
    ),
    ComplianceMutant(
        mutant_id="M05",
        module="argus_verify.prose_ast",
        description="Drop Greek homoglyph range \\u0370-\\u03ff from Unicode defense",
        target='_CYRILLIC_OR_GREEK_RE = re.compile(r"[\\u0370-\\u03ff\\u0400-\\u04ff]")',
        replacement='_CYRILLIC_OR_GREEK_RE = re.compile(r"[\\u0400-\\u04ff]")',
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug4_and_m05_all_section_prose_audit_ofac_multiword_and_unicode",),
    ),
    ComplianceMutant(
        mutant_id="M06",
        module="argus_verify.fincen_xml",
        description="Disable FinCEN FromDateText > ToDateText validation check",
        target="elif from_d > to_d:",
        replacement="elif False and from_d > to_d:",
        fast_tests=("tests/test_fincen_xml.py",),
    ),
    ComplianceMutant(
        mutant_id="M07",
        module="argus_verify.fincen_xml",
        description="Replace FinCEN ROUND_CEILING with ROUND_HALF_UP",
        target="return exact_amount.to_integral_value(rounding=ROUND_CEILING)",
        replacement='return exact_amount.to_integral_value(rounding="ROUND_HALF_UP")',
        fast_tests=("tests/test_fincen_xml.py",),
    ),
    ComplianceMutant(
        mutant_id="M08",
        module="argus_verify.crypto",
        description="Strip Ed25519 SIGNATURE_PROTOCOL_PREFIX domain separation",
        target='return domain_sha256(SIGNATURE_PROTOCOL_PREFIX, domain, digest_hex.encode("ascii")).encode("ascii")',
        replacement='return digest_hex.encode("ascii")',
        fast_tests=("tests/test_crypto_and_bundles.py",),
    ),
    ComplianceMutant(
        mutant_id="M09",
        module="argus_verify.canonical",
        description="Inject $0.01 off-by-one-cent drift in exact_sum",
        target='return sum(items, Decimal("0"))',
        replacement='return sum(items, Decimal("0.01"))',
        fast_tests=("tests/test_canonical_and_ledger.py",),
    ),
    ComplianceMutant(
        mutant_id="M10",
        module="argus_verify.transparency",
        description="Change RFC 9162 interior node prefix 0x01 -> 0x00",
        target='return hashlib.sha256(b"\\x01" + left + right).digest()',
        replacement='return hashlib.sha256(b"\\x00" + left + right).digest()',
        fast_tests=("tests/test_scitt_transparency_and_disclosure.py",),
    ),
    ComplianceMutant(
        mutant_id="M11",
        module="argus_verify.ledger",
        description="Default validate_references=False in CanonicalLedger.build",
        target=(
            "        provenance: Mapping[tuple[str, str], RecordProvenance] | None = None,\n"
            "        validate_references: bool = True,\n"
            "    ) -> CanonicalLedger:"
        ),
        replacement=(
            "        provenance: Mapping[tuple[str, str], RecordProvenance] | None = None,\n"
            "        validate_references: bool = False,\n"
            "    ) -> CanonicalLedger:"
        ),
        fast_tests=("tests/test_canonical_and_ledger.py",),
    ),
    ComplianceMutant(
        mutant_id="M12",
        module="argus_verify.prose_ast",
        description="Strip amount check from audit_prose_directions",
        target="if cur_tok and amt_tok:",
        replacement="if False and cur_tok and amt_tok:",
        fast_tests=("tests/test_prose_ast_and_repair.py::test_bidirectional_account_amount_direction_swap_caught",),
    ),
    ComplianceMutant(
        mutant_id="M13",
        module="argus_verify.verifier",
        description="Mutate statutory CTR reference amount $10,000 -> $10,001",
        target='"USD": ("10000",),',
        replacement='"USD": ("10001",),',
        fast_tests=("tests/test_proposer_verifier.py", "tests/test_crypto_and_bundles.py"),
    ),
    ComplianceMutant(
        mutant_id="M14",
        module="argus_verify.policy",
        description="Raise US BSA structuring_min_amount $9,000 -> $9,400",
        target='default_currency="USD",\n        structuring_min_amount="9000",',
        replacement='default_currency="USD",\n        structuring_min_amount="9400",',
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_surviving_mutant_killers_m01_m03_m04_m13b_m14",),
    ),
    ComplianceMutant(
        mutant_id="M15",
        module="argus_verify.policy",
        description="Raise BSA-FLOOR-STRUCTURING volume floor $27,000 -> $28,600 (M13b)",
        target=(
            '                rule_id="BSA-FLOOR-STRUCTURING",\n'
            '                effect="STATUTORY_FLOOR",\n'
            '                citation="31 U.S.C. 5324 / 31 CFR 1020.320",\n'
            '                description="Statutory floor: >=3 sub-CTR transfers totaling >=27,000 within 48h cannot be auto-dismissed.",\n'
            '                currency="USD",\n'
            "                condition=parse_policy_expr(\n"
            '                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 27000"\n'
            "                ),"
        ),
        replacement=(
            '                rule_id="BSA-FLOOR-STRUCTURING",\n'
            '                effect="STATUTORY_FLOOR",\n'
            '                citation="31 U.S.C. 5324 / 31 CFR 1020.320",\n'
            '                description="Statutory floor: >=3 sub-CTR transfers totaling >=27,000 within 48h cannot be auto-dismissed.",\n'
            '                currency="USD",\n'
            "                condition=parse_policy_expr(\n"
            '                    "rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 28600"\n'
            "                ),"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_surviving_mutant_killers_m01_m03_m04_m13b_m14",),
    ),
    # ── Layer-0 & Layer-1 Root-Cause Invariant Mutants (M16–M30) ─────────────
    ComplianceMutant(
        mutant_id="M16",
        module="argus_verify.ledger",
        description="BUG_1 regression: partial $0.01 reversal wipes out full original wire",
        target=(
            "        if total_rev == orig_amt:\n"
            "            fully_reversed.add(target_id)\n"
            "        elif total_rev > 0:\n"
            "            partial_totals[target_id] = total_rev"
        ),
        replacement=(
            "        if total_rev > 0:\n"
            "            fully_reversed.add(target_id)"
        ),
        fast_tests=("tests/test_canonical_and_ledger.py",),
    ),
    ComplianceMutant(
        mutant_id="M17",
        module="argus_verify.smt_policy",
        description="BUG_2b regression: drop runtime AUTO_EXEMPT safe-harbor negation",
        target="eff_cond = z3.And(cond_f, z3.Not(exempt_disj)) if exempt_disj is not None else cond_f",
        replacement="eff_cond = cond_f",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug2_three_tier_deontic_lattice_and_complete_regression_diff",),
    ),
    ComplianceMutant(
        mutant_id="M18",
        module="argus_verify.smt_policy",
        description="BUG_2b regression: let AUTO_EXEMPT suppress STATUTORY_FLOOR",
        target=(
            '            lbl_rule = f"statutory:{rule.rule_id}"\n'
            "            # STATUTORY_FLOOR strictly overrides AUTO_EXEMPT\n"
            "            r_formula = z3.Implies(_compile_expr(rule.condition, env), z3.Not(allow_no_sar))"
        ),
        replacement=(
            '            lbl_rule = f"statutory:{rule.rule_id}"\n'
            "            _f_cond = _compile_expr(rule.condition, env)\n"
            "            r_formula = z3.Implies(z3.And(_f_cond, z3.Not(exempt_disj)) if exempt_disj is not None else _f_cond, z3.Not(allow_no_sar))"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug2_three_tier_deontic_lattice_and_complete_regression_diff",),
    ),
    ComplianceMutant(
        mutant_id="M19",
        module="argus_verify.smt_policy",
        description="BUG_2a regression: skip extraction-parameter regression diff",
        target="        if bval == cval:\n            continue",
        replacement="        if True:\n            continue",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug2_three_tier_deontic_lattice_and_complete_regression_diff",),
    ),
    ComplianceMutant(
        mutant_id="M20",
        module="argus_verify.smt_policy",
        description="BUG_2c regression: allow intra-UBO self-transfer to fake min_distinct_accounts=2",
        target=(
            "        # Exclude internal intra-UBO transfers (neither external inflow nor external outflow)\n"
            "        if src_in and dst_in:\n"
            "            continue"
        ),
        replacement=(
            "        # Mutated: allow internal intra-UBO transfers\n"
            "        if False and src_in and dst_in:\n"
            "            continue"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug2c_domain_axioms_and_external_boundary_ubo_subset",),
    ),
    ComplianceMutant(
        mutant_id="M21",
        module="argus_verify.completeness",
        description="BUG_3 regression: bypass temporal ownership window in resolve_subject_accounts",
        target=(
            "    if w_start is not None and w_end is not None:\n"
            "        active_rels = ledger.active_relationships_in_window(w_start, w_end, entity_id=subject_id)"
        ),
        replacement=(
            "    if False and w_start is not None and w_end is not None:\n"
            "        active_rels = ledger.active_relationships_in_window(w_start, w_end, entity_id=subject_id)"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug3_temporal_ownership_and_bitemporal_knowledge_cutoff",),
    ),
    ComplianceMutant(
        mutant_id="M22",
        module="argus_verify.verifier",
        description="BUG_4 regression: restrict fabricated geography audit to WHERE section only",
        target=(
            "            for sec_name, sec_text in section_map.items():\n"
            "                sec_geo = strip_invisible_and_normalize_for_audit(sec_text)\n"
            "                sec_lower = sec_geo.lower()"
        ),
        replacement=(
            '            for sec_name, sec_text in [("WHERE", section_map["WHERE"])]:\n'
            "                sec_geo = strip_invisible_and_normalize_for_audit(sec_text)\n"
            "                sec_lower = sec_geo.lower()"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug4_and_m05_all_section_prose_audit_ofac_multiword_and_unicode",),
    ),
    ComplianceMutant(
        mutant_id="M23",
        module="argus_verify.prose_ast",
        description="BUG_4 regression: skip multi-word EntityRecord.name in audit_prose_directions",
        target="        ename = ent.name.strip()\n        if len(ename) >= 3:",
        replacement="        ename = ent.name.strip()\n        if False and len(ename) >= 3:",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug4_and_m05_all_section_prose_audit_ofac_multiword_and_unicode",),
    ),
    ComplianceMutant(
        mutant_id="M24",
        module="argus_verify.completeness",
        description="BUG_7a regression: shrink omitted window back to [min(cited), max(cited)]",
        target="    if not window_declared:\n        if all_subject_eligible:",
        replacement="    if not window_declared:\n        if False and all_subject_eligible:",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug7_window_truncation_structured_exclusions_and_fail_closed_dfs_budget",),
    ),
    ComplianceMutant(
        mutant_id="M25",
        module="argus_verify.claim_ir",
        description="BUG_7b regression: accept trivial 1-char 'x' omission exclusion waiver",
        target=(
            '    # 400-day backward-compatible descriptive exclusion check: still rejects "x", "ok", filler words\n'
            "    if len(stripped) < 24:"
        ),
        replacement=(
            "    return True, None, None\n"
            "    if len(stripped) < 24:"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug7_window_truncation_structured_exclusions_and_fail_closed_dfs_budget",),
    ),
    ComplianceMutant(
        mutant_id="M26",
        module="argus_verify.completeness",
        description="BUG_7c regression: fail-open when DFS layering expansion budget exceeded",
        target=(
            "        if stack:\n"
            "            return LayeringSearchResult(path=None, budget_exceeded=True, expansions=total_expansions)"
        ),
        replacement=(
            "        if stack:\n"
            "            return LayeringSearchResult(path=None, budget_exceeded=False, expansions=total_expansions)"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug7_window_truncation_structured_exclusions_and_fail_closed_dfs_budget",),
    ),
    ComplianceMutant(
        mutant_id="M27",
        module="argus_verify.policy",
        description="BUG_11 regression: disable USD_EQUIV cross-currency FX projection",
        target="if has_non_usd and (subj_usd_equiv or ubo_usd_equiv):",
        replacement="if False and has_non_usd and (subj_usd_equiv or ubo_usd_equiv):",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug11_multicurrency_eur_gbp_btc_usdc_and_jpy_anti_false_positive",),
    ),
    ComplianceMutant(
        mutant_id="M28",
        module="argus_verify.smt_policy",
        description="BUG_12 regression: disable bidirectional UNGROUNDED_DEFENSIVE_SAR gate",
        target=(
            "    if (\n"
            '        proposal.disposition == "SAR_ESCALATION_DRAFT"\n'
            "        and not saw_unknown\n"
            "        and not all_triggered\n"
            "    ):"
        ),
        replacement=(
            "    if False and (\n"
            '        proposal.disposition == "SAR_ESCALATION_DRAFT"\n'
            "        and not saw_unknown\n"
            "        and not all_triggered\n"
            "    ):"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug12_single_engine_precedence_and_ungrounded_defensive_sar_gate",),
    ),
    ComplianceMutant(
        mutant_id="M29",
        module="argus_verify.policy",
        description="BUG_15 regression: disable FIFO inflow capacity depletion (10x pass-through)",
        target=(
            "                take = avail if avail <= rem_out else rem_out\n"
            "                in_remaining[idx] = avail - take"
        ),
        replacement=(
            "                take = rem_out\n"
            "                in_remaining[idx] = avail"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug15_fifo_rapid_passthrough_conservation_and_old_balance_isolation",),
    ),
    ComplianceMutant(
        mutant_id="M30",
        module="argus_verify.policy_compiler",
        description="Skip atomic Z3 static audit & regression diff in Zero-Token Policy-Compiler",
        target="run_smt = require_smt_audit or is_smt_available()",
        replacement="run_smt = False",
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_zero_token_policy_compiler_smt_atomic_audit_and_regression_diff",),
    ),
    # ── Frontier Zenith Layer-1 Mutants (M31–M40) ────────────────────────────
    ComplianceMutant(
        mutant_id="M31",
        module="argus_verify.policy",
        description="Drop zero/min_denominator guard in evaluate_policy_expr_exact RatioComparison",
        target="        if den <= 0 or den < min_den:\n            return False",
        replacement="        if False:\n            return False",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_cedar_drt_ratio_zero_and_min_denominator_edge_cases",),
    ),
    ComplianceMutant(
        mutant_id="M32",
        module="argus_verify.smt_policy",
        description="PROBE_5 regression: skip dead UBOSubsetRule static QF_LIA reachability audit",
        target="    enabled_ubo_rules = [u for u in pack.ubo_subset_rules if u.enabled]",
        replacement="    enabled_ubo_rules = []",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_5_dead_ubo_subset_rule_rejected_by_z3_and_policy_compiler",),
    ),
    ComplianceMutant(
        mutant_id="M33",
        module="argus_verify.smt_policy",
        description="PROBE_7 regression: restore false-regression syntactic `or meta` fallback on unused registry",
        target=(
            "                wit, err = _probe_asymmetric_profile(attr_flip=(attr_name, False, True), check_relax=True, meta=meta)\n"
            "                if err:\n"
            "                    return relax_ce, tight_wit, err\n"
            "                if wit is not None:\n"
            "                    relax_ce = wit"
        ),
        replacement=(
            "                wit, err = _probe_asymmetric_profile(attr_flip=(attr_name, False, True), check_relax=True, meta=meta)\n"
            "                if err:\n"
            "                    return relax_ce, tight_wit, err\n"
            "                relax_ce = wit or meta"
        ),
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_7_exact_semantic_diff_no_false_regression_on_unused_registry_and_monotonic_shift",),
    ),
    ComplianceMutant(
        mutant_id="M34",
        module="argus_verify.prose_ast",
        description="PROBE_1/2B regression: drop Unicode category Cf check (allows U+00AD soft hyphen & U+E0000 tags)",
        target='        if cat == "Cf":',
        replacement='        if False and cat == "Cf":',
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probes_1_2_3_uts39_tag_block_variation_selectors_soft_hyphen_and_whole_script_cyrillic",),
    ),
    ComplianceMutant(
        mutant_id="M35",
        module="argus_verify.prose_ast",
        description="PROBE_2A regression: drop Unicode Variation Selector steganography check",
        target="        elif _VARIATION_SELECTOR_RE.match(ch):",
        replacement="        elif False and _VARIATION_SELECTOR_RE.match(ch):",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probes_1_2_3_uts39_tag_block_variation_selectors_soft_hyphen_and_whole_script_cyrillic",),
    ),
    ComplianceMutant(
        mutant_id="M36",
        module="argus_verify.prose_ast",
        description="PROBE_3 regression: restrict confusables to mixed-script only (allows pure-Cyrillic 'КР')",
        target="        if has_confusable_script:",
        replacement="        if has_confusable_script and _LATIN_OR_DIGIT_RE.search(token):",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probes_1_2_3_uts39_tag_block_variation_selectors_soft_hyphen_and_whole_script_cyrillic",),
    ),
    ComplianceMutant(
        mutant_id="M37",
        module="argus_verify.prose_ast",
        description="PROBE_4 regression: disable inbound 'received ... from' directional attribution audit",
        target="    for m in inbound_re.finditer(text):",
        replacement="    for m in ():",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_4_three_frame_directional_attribution_inbound_and_passive",),
    ),
    ComplianceMutant(
        mutant_id="M38",
        module="argus_verify.verifier",
        description="PROBE_6A regression: skip prompt-injection & false-filing audit on TypedHole.summary",
        target='        _audit_auxiliary_text(f"typed_holes[{hole.hole_id}].summary", hole.summary)',
        replacement="        pass",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_6_typed_hole_security_audit_and_canonical_narrative_visibility",),
    ),
    ComplianceMutant(
        mutant_id="M39",
        module="argus_verify.verifier",
        description="Skip UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL fail-closed gate",
        target='        if not hole.is_resolved and proposal.disposition == "AUTO_DISPOSITION_NO_SAR":',
        replacement="        if False and not hole.is_resolved:",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_6_typed_hole_security_audit_and_canonical_narrative_visibility",),
    ),
    ComplianceMutant(
        mutant_id="M40",
        module="argus_verify.verifier",
        description="Skip TYPED_HOLE_SELF_APPROVAL_FORBIDDEN contributor independence check",
        target="        if hole.resolved_by is not None and hole.resolved_by in contributor_set:",
        replacement="        if False and hole.resolved_by is not None:",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_6_typed_hole_security_audit_and_canonical_narrative_visibility",),
    ),
)

_WORKER_SCRIPT = r"""
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
payload = json.loads(sys.argv[1])
repo_root = Path(payload["repo_root"])
mod_name = payload["module"]
target = payload["target"]
replacement = payload["replacement"]
fast_tests = payload["fast_tests"]

if str(repo_root) not in sys.path:
    sys.path.insert(0, str(repo_root))

mod_path = repo_root / Path(*mod_name.split(".")).with_suffix(".py")
if not mod_path.exists():
    print(json.dumps({"status": "INCOMPETENT", "detail": f"Missing source file {mod_path}"}))
    sys.exit(0)

orig_src = mod_path.read_text(encoding="utf-8")
occ = orig_src.count(target)
if occ != 1:
    print(json.dumps({"status": "INCOMPETENT", "detail": f"Expected 1 occurrence of target, found {occ}"}))
    sys.exit(0)

mut_src = orig_src.replace(target, replacement, 1)
try:
    compiled_code = compile(mut_src, str(mod_path), "exec")
except SyntaxError as exc:
    print(json.dumps({"status": "INCOMPETENT", "detail": f"SyntaxError in mutant: {exc}"}))
    sys.exit(0)


class _MutatedLoader(importlib.abc.Loader):
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(compiled_code, module.__dict__)


class _MutatedFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname == mod_name:
            return importlib.machinery.ModuleSpec(
                name=fullname,
                loader=_MutatedLoader(),
                origin=str(mod_path),
            )
        return None


sys.meta_path.insert(0, _MutatedFinder())

try:
    importlib.import_module(mod_name)
except Exception as exc:
    print(json.dumps({"status": "INCOMPETENT", "detail": f"ImportError in mutant: {type(exc).__name__}: {exc}"}))
    sys.exit(0)

import pytest

base_args = ["-q", "-x", "-p", "no:cacheprovider", "--no-header", "--tb=no"]
rc = int(pytest.main([*base_args, *fast_tests]))
if rc == 1:
    print(json.dumps({"status": "KILLED", "detail": "killed_by_fast_target"}))
    sys.exit(0)
if rc >= 2:
    print(json.dumps({"status": "INCOMPETENT", "detail": f"pytest error rc={rc} on fast target"}))
    sys.exit(0)

# Fallback: run full suite if targeted tests unexpectedly passed
rc_full = int(pytest.main([*base_args, "tests/"]))
if rc_full == 1:
    print(json.dumps({"status": "KILLED", "detail": "killed_by_full_suite"}))
elif rc_full == 0:
    print(json.dumps({"status": "SURVIVED", "detail": "0 test failures across full suite"}))
else:
    print(json.dumps({"status": "INCOMPETENT", "detail": f"pytest error rc={rc_full} on full suite"}))
"""


@dataclass(frozen=True)
class MutantOutcome:
    """Execution outcome for one surgical compliance mutant."""

    mutant_id: str
    module: str
    description: str
    status: str  # KILLED | SURVIVED | INCOMPETENT
    detail: str
    elapsed_s: float


def run_single_mutant(mutant: ComplianceMutant) -> MutantOutcome:
    """Execute one source-level compliance mutant in an isolated bytecode-free subprocess."""
    t0 = time.perf_counter()
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONHASHSEED"] = "0"
    payload = json.dumps({
        "repo_root": str(REPO_ROOT),
        "module": mutant.module,
        "target": mutant.target,
        "replacement": mutant.replacement,
        "fast_tests": list(mutant.fast_tests),
    })
    proc = subprocess.run(
        [sys.executable, "-B", "-c", _WORKER_SCRIPT, payload],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    elapsed = time.perf_counter() - t0
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    parsed: dict[str, Any] | None = None
    for ln in reversed(lines):
        if ln.startswith("{") and ln.endswith("}"):
            try:
                parsed = json.loads(ln)
                break
            except json.JSONDecodeError:
                continue
    if parsed is None:
        return MutantOutcome(
            mutant_id=mutant.mutant_id,
            module=mutant.module,
            description=mutant.description,
            status="INCOMPETENT",
            detail=f"Worker produced no JSON result (rc={proc.returncode}, stderr={proc.stderr.strip()[:200]})",
            elapsed_s=elapsed,
        )
    return MutantOutcome(
        mutant_id=mutant.mutant_id,
        module=mutant.module,
        description=mutant.description,
        status=str(parsed.get("status", "INCOMPETENT")),
        detail=str(parsed.get("detail", "")),
        elapsed_s=elapsed,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the 40-mutant in-memory source-level compliance mutation gate."
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(6, max(1, os.cpu_count() or 4)),
        help="Parallel isolated worker count (default: min(6, cpu_count)).",
    )
    parser.add_argument(
        "--only",
        type=str,
        default="",
        help="Optional comma-separated subset of mutant IDs (e.g. M01,M14,M28).",
    )
    args = parser.parse_args(argv)

    selected = MUTANTS
    if args.only.strip():
        wanted = {m.strip().upper() for m in args.only.split(",") if m.strip()}
        selected = tuple(m for m in MUTANTS if m.mutant_id in wanted)
        if not selected:
            print(f"ERROR: no mutants matched --only={args.only!r}", file=sys.stderr)
            return 2

    t_start = time.perf_counter()
    outcomes_by_id: dict[str, MutantOutcome] = {}
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        fut_map = {pool.submit(run_single_mutant, m): m.mutant_id for m in selected}
        for fut in as_completed(fut_map):
            out = fut.result()
            outcomes_by_id[out.mutant_id] = out

    wall_s = time.perf_counter() - t_start
    ordered = [outcomes_by_id[m.mutant_id] for m in selected]
    killed = sum(1 for o in ordered if o.status == "KILLED")
    survived = [o for o in ordered if o.status == "SURVIVED"]
    incompetent = [o for o in ordered if o.status == "INCOMPETENT"]
    total = len(ordered)
    rate = (100.0 * killed / total) if total else 0.0

    print(f"=== ARGUS-VERIFY COMPLIANCE MUTATION GATE ({total} MUTANTS, workers={args.workers}) ===")
    for o in ordered:
        print(f"  [{o.status:11s}] {o.mutant_id} ({o.elapsed_s:5.2f}s) {o.module}: {o.description}")
        if o.status != "KILLED":
            print(f"      -> DETAIL: {o.detail}")
    print(
        f"SUMMARY: {killed}/{total} KILLED ({rate:.1f}%), "
        f"{len(survived)} SURVIVED, {len(incompetent)} INCOMPETENT in {wall_s:.2f}s wall time"
    )
    return 0 if (killed == total and not survived and not incompetent) else 1


if __name__ == "__main__":
    raise SystemExit(main())
