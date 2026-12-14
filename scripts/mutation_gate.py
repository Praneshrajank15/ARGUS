"""In-Memory Source-Level Compliance Mutation Gate (`argus-verify` Layers 0–7).

Enforces Maude Lemaire's Falsification Law ("a check never seen to fail proves nothing"):
applies 285 surgical source-level compliance mutations strictly in memory (zero disk writes,
zero `.pyc` bytecode cache writes, direct `MetaPathFinder` module loading without recursion),
verifies every mutant compiles & imports cleanly (zero incompetent mutants), and requires
`285 / 285` (`100.0%`) KILLED via real `pytest` assertion failure (`rc == 1`).

Usage:
    python scripts/mutation_gate.py
    python scripts/mutation_gate.py --workers 6 --only M01,M14,M41,M61,M85,M101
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
            "        sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,"
        ),
        replacement=(
            "        provenance: Mapping[tuple[str, str], RecordProvenance] | None = None,\n"
            "        validate_references: bool = False,\n"
            "        sql_certificate: SQLCompletenessCertificate | Mapping[str, Any] | None = None,"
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
        module="argus_verify.policy",
        description="BUG_2c regression: allow intra-UBO self-transfer to fake min_distinct_accounts=2",
        target=(
            "        # Exclude simultaneous internal intra-UBO transfers\n"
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
            "    if w_start is not None and w_end is not None and w_start <= w_end:\n"
            "        active_rels = ledger.active_relationships_in_window(w_start, w_end, entity_id=subject_id, inclusive_end=True)"
        ),
        replacement=(
            "    if False and w_start is not None and w_end is not None and w_start <= w_end:\n"
            "        active_rels = ledger.active_relationships_in_window(w_start, w_end, entity_id=subject_id, inclusive_end=True)"
        ),
        fast_tests=("tests/test_claim_ir_and_policy_compiler.py::test_bug3_temporal_ownership_and_bitemporal_knowledge_cutoff",),
    ),
    ComplianceMutant(
        mutant_id="M22",
        module="argus_verify.verifier",
        description="BUG_4 regression: restrict fabricated geography audit to WHERE section only",
        target=(
            "    # 4h. Fabricated geography / jurisdiction check (incl. OFAC/FATF)\n"
            "    if pol.strict_geography_audit:"
        ),
        replacement=(
            "    # 4h. Fabricated geography / jurisdiction check (incl. OFAC/FATF)\n"
            "    if pol.strict_geography_audit and is_where_section:"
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
        module="argus_verify.ir_types",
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
        target="    emit_usd_equiv = bool(has_non_usd and (subj_usd_equiv or ubo_usd_equiv))",
        replacement="    emit_usd_equiv = False",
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
        target="        if hole.resolved_by is not None and hole.resolved_by.strip() in contributor_set:",
        replacement="        if False and hole.resolved_by is not None:",
        fast_tests=("tests/test_cedar_drt_and_claim_ir_theorems.py::test_probe_6_typed_hole_security_audit_and_canonical_narrative_visibility",),
    ),
    # ── Layer-2 Compositional argus-sql-proof Mutants (M41–M50) ──────────────
    ComplianceMutant(
        mutant_id="M41",
        module="argus_verify.sql_proof",
        description="Bypass stacked multi-statement semicolon guard in _check_readonly_tokens",
        target=(
            "        if len(semi_indices) > 1 or semi_indices[0] != len(tokens) - 1:\n"
            '            return tokens, "Stacked multi-statement SQL (semicolon followed by additional tokens) is forbidden"'
        ),
        replacement=(
            "        if False and (len(semi_indices) > 1 or semi_indices[0] != len(tokens) - 1):\n"
            '            return tokens, "Stacked multi-statement SQL (semicolon followed by additional tokens) is forbidden"'
        ),
        fast_tests=("tests/test_sql_proof.py::test_security_dml_ddl_stacked_and_pragma_attacks_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M42",
        module="argus_verify.sql_proof",
        description="Disable SQLite C-level set_authorizer read-only kernel sandbox",
        target="        self._sqlite_conn.set_authorizer(_authorizer)",
        replacement="        pass",
        fast_tests=("tests/test_sql_proof.py::test_security_sqlite_authorizer_blocks_zeroblob_dos_and_restores_connection",),
    ),
    ComplianceMutant(
        mutant_id="M43",
        module="argus_verify.sql_proof",
        description="Skip LIMIT / TOP / FETCH / Window-Rank untruncated shadow counter-query",
        target=(
            "    if ctx.truncs or ctx.window_rank_filters:\n"
            "        # Build untruncated SQL stripping both LIMIT/TOP/FETCH spans AND window-rank WHERE bounds"
        ),
        replacement=(
            "    if False and (ctx.truncs or ctx.window_rank_filters):\n"
            "        # Build untruncated SQL stripping both LIMIT/TOP/FETCH spans AND window-rank WHERE bounds"
        ),
        fast_tests=("tests/test_sql_proof.py::test_trap_outer_limit_50_hides_five_structuring_wires",),
    ),
    ComplianceMutant(
        mutant_id="M44",
        module="argus_verify.sql_proof",
        description="Disable INNER JOIN / implicit-comma / degraded-LEFT chasm drop detection",
        target="        if not cfg.allow_join_row_filtering and len(dropped_pks) > cfg.max_omitted_rows:",
        replacement="        if False and not cfg.allow_join_row_filtering and len(dropped_pks) > cfg.max_omitted_rows:",
        fast_tests=("tests/test_sql_proof.py::test_trap_inner_join_chasm_drops_unmapped_offshore_wire",),
    ),
    ComplianceMutant(
        mutant_id="M45",
        module="argus_verify.sql_proof",
        description="Disable 1:N / CROSS JOIN fan-out row duplication and sum inflation check",
        target="        if extra > 0 and not neutralized_by_distinct:",
        replacement="        if False and extra > 0 and not neutralized_by_distinct:",
        fast_tests=("tests/test_sql_proof.py::test_trap_1_to_n_ubo_fanout_triples_sum_and_multi_role_detail_rows",),
    ),
    ComplianceMutant(
        mutant_id="M46",
        module="argus_verify.sql_proof",
        description="Disable IEEE-754 REAL/FLOAT column, CAST, and binary64 SUM drift check",
        target=(
            "    if (\n"
            "        float_cast_detected\n"
            "        or bool(float_drift)\n"
            "        or (cfg.strict_no_float_columns and float_storage_detected)\n"
            "    ):"
        ),
        replacement="    if False:",
        fast_tests=("tests/test_sql_proof.py::test_trap_ieee754_real_column_0_1_plus_0_2_and_large_precision_absorption",),
    ),
    ComplianceMutant(
        mutant_id="M47",
        module="argus_verify.sql_proof",
        description="Disable WHERE three-valued logic NULL-predicate shadow counter-query",
        target="    if all_null_traps:",
        replacement="    if False and all_null_traps:",
        fast_tests=("tests/test_sql_proof.py::test_trap_where_neq_not_like_and_not_in_list_drop_null_rows",),
    ),
    ComplianceMutant(
        mutant_id="M48",
        module="argus_verify.sql_proof",
        description="Disable Jane Street 'Clean Too Good' 0-row anomaly alert on non-empty base table",
        target="    if cfg.check_clean_too_good_zero_rows and ctx.returned_row_count == 0 and ctx.base_table_row_count > 0:",
        replacement="    if False and cfg.check_clean_too_good_zero_rows and ctx.returned_row_count == 0:",
        fast_tests=("tests/test_sql_proof.py::test_trap_clean_too_good_zero_rows_date_slash_and_lowercase_currency",),
    ),
    ComplianceMutant(
        mutant_id="M49",
        module="argus_verify.proof_envelopes",
        description="Bypass Ed25519 signature check inside verify_sql_certificate_signature",
        target='            if not ok or cert.signature.get("signed_digest") != recomputed:',
        replacement='            if False and (not ok or cert.signature.get("signed_digest") != recomputed):',
        fast_tests=("tests/test_sql_proof.py::test_ed25519_certificate_tamper_detection_and_ledger_fail_closed",),
    ),
    ComplianceMutant(
        mutant_id="M50",
        module="argus_verify.ledger",
        description="Allow FAILED SQLCompletenessCertificate into CanonicalLedger.build when require_passed_sql_proof=True",
        target='            if require_passed_sql_proof and cert_obj.status != "VERIFIED":',
        replacement='            if False and require_passed_sql_proof and cert_obj.status != "VERIFIED":',
        fast_tests=("tests/test_sql_proof.py::test_ed25519_certificate_tamper_detection_and_ledger_fail_closed",),
    ),
    # ── Layer-2 Frontier Zenith Red-Team Mutants (M51–M60) ───────────────────
    ComplianceMutant(
        mutant_id="M51",
        module="argus_verify.ledger",
        description="EXPLOIT_1 regression: bypass CanonicalLedger.build SQL-to-Ledger bait-and-switch parity check",
        target="            if verify_sql_ledger_parity:",
        replacement="            if False and verify_sql_ledger_parity:",
        fast_tests=("tests/test_sql_proof.py::test_exploit_1_bait_and_switch_ledger_parity_and_cross_case_replay_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M52",
        module="argus_verify.sql_proof",
        description="EXPLOIT_2A regression: drop reversed-operand window-rank bound detection (`2 >= rn`)",
        target='        if prev is not None and prev.kind == "OP" and prev.text in reversed_ops:',
        replacement='        if False and prev is not None and prev.kind == "OP" and prev.text in reversed_ops:',
        fast_tests=("tests/test_sql_proof.py::test_exploit_2a_flipped_rank_multi_hop_cte_and_demorgan_rank_truncation",),
    ),
    ComplianceMutant(
        mutant_id="M53",
        module="argus_verify.sql_proof",
        description="EXPLOIT_2B regression: skip EXISTS subquery LIMIT truncation recursion",
        target='            if sq_kind in ("IN", "EXISTS"):',
        replacement='            if sq_kind == "IN":',
        fast_tests=("tests/test_sql_proof.py::test_exploit_2b_exists_and_nested_subquery_limit_truncation",),
    ),
    ComplianceMutant(
        mutant_id="M54",
        module="argus_verify.sql_proof",
        description="EXPLOIT_3A/3B regression: disable transitive CTE base-table lineage for join chasm & fan-out proofs",
        target="        if lname in lineage_ctes:\n            return 1",
        replacement="        if False and lname in lineage_ctes:\n            return 1",
        fast_tests=("tests/test_sql_proof.py::test_exploit_3_cte_and_subquery_indirected_chasm_and_fanout_caught",),
    ),
    ComplianceMutant(
        mutant_id="M55",
        module="argus_verify.sql_proof",
        description="EXPLOIT_4 regression: disable SELECT DISTINCT structuring-wire collapse shadow proof",
        target=(
            "        distinct_spans\n"
            "        and not any_join_neutralized_by_distinct\n"
            "        and fanout_extra_rows == 0"
        ),
        replacement="        False and distinct_spans",
        fast_tests=("tests/test_sql_proof.py::test_exploit_4_select_distinct_structuring_collapse_vs_clean_pk_distinct",),
    ),
    ComplianceMutant(
        mutant_id="M56",
        module="argus_verify.sql_proof",
        description="EXPLOIT_5 regression: disable deduplicating UNION vs UNION ALL collapse shadow proof",
        target="    if dedup_union_spans:",
        replacement="    if False and dedup_union_spans:",
        fast_tests=("tests/test_sql_proof.py::test_exploit_5_deduplicating_union_collapse_vs_union_all",),
    ),
    ComplianceMutant(
        mutant_id="M57",
        module="argus_verify.sql_proof",
        description="EXPLOIT_6 regression: disable De Morgan prefix NOT (...) Kleene 3VL NULL trap detection",
        target=(
            "                elif col_ref is None:\n"
            "                    # De Morgan prefix `NOT (...)` or `NOT col = 'X'` / `NOT col IN (...)`"
        ),
        replacement=(
            "                elif False and col_ref is None:\n"
            "                    # De Morgan prefix `NOT (...)` or `NOT col = 'X'` / `NOT col IN (...)`"
        ),
        fast_tests=("tests/test_sql_proof.py::test_exploit_6_demorgan_not_and_reversed_neq_3vl_null_traps",),
    ),
    ComplianceMutant(
        mutant_id="M58",
        module="argus_verify.sql_proof",
        description="EXPLOIT_7 regression: disable GROUP BY ... HAVING bucket-omission shadow proof",
        target="    if having_spans:",
        replacement="    if False and having_spans:",
        fast_tests=("tests/test_sql_proof.py::test_exploit_7_having_bucket_suppression_caught_zero_fp_on_clean_having",),
    ),
    ComplianceMutant(
        mutant_id="M59",
        module="argus_verify.canonical",
        description="EXPLOIT_1 replay regression: drop row-level (pk, currency, amount) tuples from result_set_digest",
        target='            "rows": [{"pk": r[0], "currency": r[1], "amount": r[2]} for r in sorted_rows],',
        replacement='            "rows": [],',
        fast_tests=("tests/test_sql_proof.py::test_exploit_1_bait_and_switch_ledger_parity_and_cross_case_replay_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M60",
        module="argus_verify.bundle",
        description="Bypass self-contained embedded SQLCompletenessCertificate Ed25519 signature check in verify_bundle_files",
        target="            elif sql_certificate is None and sql_public_key_pem is not None:",
        replacement="            elif False and sql_certificate is None and sql_public_key_pem is not None:",
        fast_tests=("tests/test_sql_proof.py::test_self_contained_offline_zip_sql_certificate_verification_and_schema_exfil_block",),
    ),
    # ── Layer-3 Sovereign Non-Repudiation & Shadow Replay Mutants (M61–M72) ──
    ComplianceMutant(
        mutant_id="M61",
        module="argus_verify.cose_scitt",
        description="Bypass RFC 8949 canonical map-key strict ordering & duplicate-key check in CBOR decoder",
        target="            if prev_raw is not None and k_raw <= prev_raw:",
        replacement="            if False and prev_raw is not None and k_raw <= prev_raw:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_rfc8949_cbor_fail_closed_rejections_floats_indefinite_noncanonical_unsorted_keys",),
    ),
    ComplianceMutant(
        mutant_id="M62",
        module="argus_verify.cose_scitt",
        description="Bypass RFC 9052 COSE_Sign1 EdDSA (-8) signature verification in verify_cose_sign1",
        target='    ok, err = verify_ed25519_raw_bytes(public_key_pem, cbor_dumps(["Signature1", prot_bstr, external_aad, signed_payload]), sig, expected_key_id=kid_str)',
        replacement="    ok, err = True, None",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_ed25519_raw_bytes_and_rfc9052_cose_sign1_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M63",
        module="argus_verify.cose_scitt",
        description="Corrupt RFC 9162 leaf domain prefix (0x00 -> 0x01) in RFC 9942 COSE inclusion verification",
        target='    fn, sn, r = leaf_index, tree_size - 1, hashlib.sha256(b"\\x00" + entry_bytes).digest()',
        replacement='    fn, sn, r = leaf_index, tree_size - 1, hashlib.sha256(b"\\x01" + entry_bytes).digest()',
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_rfc9942_inclusion_receipts_exhaustive_sizes_1_to_17_and_vds_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M64",
        module="argus_verify.bundle",
        description="BUG_8a regression: replace fixed 1980-01-01 ZipInfo timestamp with wall-clock time",
        target="    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)",
        replacement="    zi = zipfile.ZipInfo(filename=arcname, date_time=datetime.now(UTC).timetuple()[:6])",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug8a_zip_byte_determinism_across_2_seconds",),
    ),
    ComplianceMutant(
        mutant_id="M65",
        module="argus_verify.bundle",
        description="BUG_13b regression: bypass ALLOWED_BUNDLE_MEMBERS check allowing unsigned_payload.exe",
        target="            if fname not in ALLOWED_BUNDLE_MEMBERS:",
        replacement="            if False and fname not in ALLOWED_BUNDLE_MEMBERS:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug13b_unsigned_smuggled_member_rejected_in_verify_and_approve",),
    ),
    ComplianceMutant(
        mutant_id="M66",
        module="argus_verify.bundle",
        description="BUG_13b regression: weaken 20:1 ZIP-bomb compression ratio ceiling to 100000:1",
        target="MAX_BUNDLE_COMPRESSION_RATIO: float = 20.0",
        replacement="MAX_BUNDLE_COMPRESSION_RATIO: float = 100000.0",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug13b_zip_bomb_ratio_and_uncompressed_size_cap_rejected",),
    ),
    ComplianceMutant(
        mutant_id="M67",
        module="argus_verify.bundle",
        description="BUG_13a regression: ignore embedded policy_pack.json during offline verify_bundle_zip",
        target="        effective_policy_pack = policy_pack or state.embedded_policy_pack",
        replacement="        effective_policy_pack = policy_pack",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug13a_offline_self_contained_policy_pack_achieves_verified_and_rejects_deletion",),
    ),
    ComplianceMutant(
        mutant_id="M68",
        module="argus_verify.bundle",
        description="BUG_8c regression: skip full embedded_ledger.ledger_digest() == ledger_digest check",
        target="            if recomputed_ledger_digest != state.ledger_digest:",
        replacement="            if False and recomputed_ledger_digest != state.ledger_digest:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug8c_full_ledger_snapshot_uncited_tx_tamper_rejected",),
    ),
    ComplianceMutant(
        mutant_id="M69",
        module="argus_verify.selective_disclosure",
        description="BUG_14a regression: accept duplicate (index, field_name) selective disclosures",
        target="        if df.index in seen_indices or df.field_name in seen_names:",
        replacement="        if False and (df.index in seen_indices or df.field_name in seen_names):",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug14_bound_total_committed_fields_and_duplicate_disclosure_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M70",
        module="argus_verify.selective_disclosure",
        description="BUG_14b regression: ignore total_committed_fields binding in scitt_leaf_payload",
        target="        if type(leaf_total) is not int or leaf_total != proof.total_committed_fields:",
        replacement="        if False and (type(leaf_total) is not int or leaf_total != proof.total_committed_fields):",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug14_bound_total_committed_fields_and_duplicate_disclosure_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M71",
        module="argus_verify.server",
        description="BUG_9 regression: leak raw 256-bit salts in POST /v1/compile HTTP response",
        target=(
            "        # 31 U.S.C. § 5318(g)(2) tipping-off boundary: NEVER return raw 256-bit salts over HTTP.\n"
            "        return {\n"
            '            "bundle_id": bundle.bundle_id,'
        ),
        replacement=(
            "        return {\n"
            '            "salts": bundle.claim_tree.to_salts_dict(),\n'
            '            "bundle_id": bundle.bundle_id,'
        ),
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_bug9_sidecar_salt_scrubbing_and_custodian_vault_sink",),
    ),
    ComplianceMutant(
        mutant_id="M72",
        module="argus_verify.replay",
        description="SH16 regression: classify Z3-refuted legacy NO_SAR false dismissals as CONFIRMED_MATCH",
        target=(
            '    if legacy_disposition == "NO_SAR" and (bool(codes & _FALSE_DISMISSAL_CODES) or sql_failed):\n'
            '        return "FALSE_DISMISSAL_CAUGHT"'
        ),
        replacement=(
            '    if legacy_disposition == "NO_SAR" and (bool(codes & _FALSE_DISMISSAL_CODES) or sql_failed):\n'
            '        return "CONFIRMED_MATCH"'
        ),
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_historical_cohort_replay_all_five_mece_categories",),
    ),
    # ── Layer-3 Frontier Hardening & Red-Team Mutants (M73–M84) ────────────
    ComplianceMutant(
        mutant_id="M73",
        module="argus_verify.bundle",
        description="EXPLOIT_1A/1B regression: bypass PKWARE [0..EOF] canonical ZIP framing verifier (allows polyglot/trailing bytes)",
        target="    _verify_canonical_zip_framing(raw_archive_bytes, max_entries=MAX_BUNDLE_ZIP_ENTRIES)",
        replacement="    pass",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_1_pkware_polyglot_trailing_ghost_lfh_and_header_spoof_rejected",),
    ),
    ComplianceMutant(
        mutant_id="M74",
        module="argus_verify.bundle",
        description="EXPLOIT_1D regression: bypass LFH-vs-CDFH metadata equality check in PKWARE ZIP verifier",
        target=(
            "        if (lfh_flags, lfh_method, lfh_crc, lfh_comp, lfh_uncomp, lfh_fname) != (\n"
            "            cd_flags,\n"
            "            cd_method,\n"
            "            cd_crc,\n"
            "            cd_comp,\n"
            "            cd_uncomp,\n"
            "            cd_fname,\n"
            "        ):"
        ),
        replacement="        if False:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_1_pkware_polyglot_trailing_ghost_lfh_and_header_spoof_rejected",),
    ),
    ComplianceMutant(
        mutant_id="M75",
        module="argus_verify.bundle",
        description="EXPLOIT_1C regression: bypass expected_offset == cd_offset check allowing unreferenced ghost LFH entries",
        target="    if expected_offset != cd_offset:",
        replacement="    if False and expected_offset != cd_offset:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_1_pkware_polyglot_trailing_ghost_lfh_and_header_spoof_rejected",),
    ),
    ComplianceMutant(
        mutant_id="M76",
        module="argus_verify.cose_scitt",
        description="EXPLOIT_2a regression: ignore RFC 9052 Section 3.1 unknown crit(2) critical header extensions",
        target="        if COSE_HDR_CRIT in prot and (not isinstance(prot[COSE_HDR_CRIT], list) or not prot[COSE_HDR_CRIT] or any(type(x) not in (int, str) or x not in prot or x not in _KNOWN_CRIT for x in prot[COSE_HDR_CRIT])):",
        replacement="        if False:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_2_and_3_rfc9052_crit_kid_and_rfc9943_transparent_statement",),
    ),
    ComplianceMutant(
        mutant_id="M77",
        module="argus_verify.cose_scitt",
        description="EXPLOIT_2b regression: bypass strict non-empty bstr kid(4) type check in COSE_Sign1",
        target="        if (COSE_HDR_KID in prot or COSE_HDR_KID in unprot) and (not isinstance(raw_kid, bytes) or not raw_kid):",
        replacement="        if False:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_2_and_3_rfc9052_crit_kid_and_rfc9943_transparent_statement",),
    ),
    ComplianceMutant(
        mutant_id="M78",
        module="argus_verify.cose_scitt",
        description="EXPLOIT_3 regression: skip RFC 9943 embedded unprotected receipt(394) verification in Transparent Statements",
        target="        if not (res := verify_cose_inclusion_receipt(payload, rcpt, log_public_key_pem, expected_log_id=expected_log_id))[0]:",
        replacement="        if False and not (res := verify_cose_inclusion_receipt(payload, rcpt, log_public_key_pem, expected_log_id=expected_log_id))[0]:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_2_and_3_rfc9052_crit_kid_and_rfc9943_transparent_statement",),
    ),
    ComplianceMutant(
        mutant_id="M79",
        module="argus_verify.bundle",
        description="EXPLOIT_5 regression: skip salts.json <-> manifest.json committed claim bijection check",
        target="                if actual_sd != expected_sd:",
        replacement="                if False and actual_sd != expected_sd:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_4_and_5_salts_manifest_bait_and_switch_mlro_preapproval_and_dual_receipt_split_brain",),
    ),
    ComplianceMutant(
        mutant_id="M80",
        module="argus_verify.bundle",
        description="EXPLOIT_4a regression: skip pre-approval salts.json integrity check in add_approval_to_bundle_zip",
        target=(
            "        if not ok_salts:\n"
            '            raise BundleError(f"Cannot approve tampered bundle: salts.json integrity failed ({\'; \'.join(salts_errs)})")'
        ),
        replacement="        if False and not ok_salts:\n            raise BundleError('never')",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_4_and_5_salts_manifest_bait_and_switch_mlro_preapproval_and_dual_receipt_split_brain",),
    ),
    ComplianceMutant(
        mutant_id="M81",
        module="argus_verify.bundle",
        description="EXPLOIT_9 regression: disable 4-dep offline bidirectional UNGROUNDED_DEFENSIVE_SAR rejection when Z3 is absent",
        target='                elif proposal.disposition == "SAR_ESCALATION_DRAFT" and not exact_eval.escalation_required and not has_qualitative_hole:',
        replacement='                elif False and proposal.disposition == "SAR_ESCALATION_DRAFT":',
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_9_4dep_offline_rejects_6000_dollar_ungrounded_defensive_sar",),
    ),
    ComplianceMutant(
        mutant_id="M82",
        module="argus_verify.transparency",
        description="EXPLOIT_7 regression: bypass trailing-newline torn-write detection in JsonlFileLogStore",
        target='        if not tail.endswith(b"\\n"):',
        replacement='        if False and not tail.endswith(b"\\n"):',
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_7_jsonl_torn_write_and_inplace_disk_tamper_rejected",),
    ),
    ComplianceMutant(
        mutant_id="M83",
        module="argus_verify.replay",
        description="EXPLOIT_8 regression: silently drop hallucinated/ineligible legacy cited_event_ids during CSV replay",
        target="    if invalid_or_ineligible_cited:",
        replacement="    if False and invalid_or_ineligible_cited:",
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_8_replay_preserves_hallucinated_citations_and_runs_override_regression_flywheel",),
    ),
    ComplianceMutant(
        mutant_id="M84",
        module="argus_verify.server",
        description="EXPLOIT_6 regression: bypass _SAFE_BUNDLE_ID_RE path-traversal guard on enclave /v1/disclose vault lookup",
        target='    if not _SAFE_BUNDLE_ID_RE.fullmatch(bundle_id) or ".." in bundle_id:',
        replacement='    if False and (not _SAFE_BUNDLE_ID_RE.fullmatch(bundle_id) or ".." in bundle_id):',
        fast_tests=("tests/test_cose_scitt_and_replay.py::test_exploit_l3_6_enclave_zero_salt_transit_disclose_and_path_traversal_blocked",),
    ),
    # ── Layer-4 DX, 5-Verb CLI, Live Demo, Stdlib Adapter & PEP 562 Mutants (M85–M92) ─
    ComplianceMutant(
        mutant_id="M85",
        module="argus_verify.demo",
        description="Layer-4 regression: bypass live pi_SQL LIMIT 2 truncation verification guard in run_demo",
        target=(
            "        if (\n"
            '            trunc_cert.status != "FAILED"\n'
            '            or "SQL_LIMIT_TRUNCATION" not in trunc_codes\n'
            "            or trunc_cert.omitted_row_count != 3\n"
            "        ):"
        ),
        replacement="        if False:",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_demo_live_four_morphism_chain_and_cli_json",),
    ),
    ComplianceMutant(
        mutant_id="M86",
        module="argus_verify.demo",
        description="Layer-4 regression: bypass live pi_COSE smuggled unsigned_payload.exe rejection check in run_demo",
        target=(
            "        if tampered_audit.verified or not any(\n"
            '            "unsigned_payload.exe" in err or "ZIP archive security violation" in err\n'
            "            for err in tampered_audit.errors\n"
            "        ):"
        ),
        replacement="        if False:",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_demo_live_four_morphism_chain_and_cli_json",),
    ),
    ComplianceMutant(
        mutant_id="M87",
        module="argus_verify.cli",
        description="Layer-4 regression: return exit code 0 instead of fail-closed 1 on FAILED argus audit-sql",
        target='    return 0 if cert.status == "VERIFIED" else 1',
        replacement="    return 0",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_cli_5_mece_verbs_json_and_fail_closed_exit_codes",),
    ),
    ComplianceMutant(
        mutant_id="M88",
        module="argus_verify.cli",
        description="Layer-4 regression: return exit code 0 instead of fail-closed 1 on failed argus verify proposal",
        target="        return 0 if passed_all else 1",
        replacement="        return 0",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_cli_5_mece_verbs_json_and_fail_closed_exit_codes",),
    ),
    ComplianceMutant(
        mutant_id="M89",
        module="argus_verify.cli",
        description="Layer-4 regression: leak legacy verb into VISIBLE_VERBS breaking 5-verb Granola CLI prune",
        target='VISIBLE_VERBS: tuple[str, ...] = ("demo", "verify", "audit-sql", "replay", "serve")',
        replacement='VISIBLE_VERBS: tuple[str, ...] = ("demo", "verify", "audit-sql", "replay", "serve", "keygen")',
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_cli_help_strictly_5_mece_verbs_and_sub_150ms_latency",),
    ),
    ComplianceMutant(
        mutant_id="M90",
        module="argus_verify.llm_adapter",
        description="Layer-4 security regression: bypass proposer (case_id, subject_id) substitution check",
        target="    if proposal.case_id != expected_case_id or proposal.subject_id != expected_subject_id:",
        replacement="    if False and (proposal.case_id != expected_case_id or proposal.subject_id != expected_subject_id):",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_llm_adapter_subject_substitution_size_cap_and_ssrf_guards",),
    ),
    ComplianceMutant(
        mutant_id="M91",
        module="argus_verify.llm_adapter",
        description="Layer-4 DoS regression: bypass 256 KiB HTTP response body size cap in _read_bounded_with_deadline",
        target="        if total > cap:",
        replacement="        if False and total > cap:",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_llm_adapter_subject_substitution_size_cap_and_ssrf_guards",),
    ),
    ComplianceMutant(
        mutant_id="M92",
        module="argus_verify",
        description="Layer-4 PEP 562 regression: eagerly import verifier submodule inside argus_verify/__init__.py",
        target="# PEP 562 lazy module boundary: do NOT add eager submodule imports here.",
        replacement="from . import verifier as _eager_leak",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_pep562_lazy_import_purity_and_5_line_sdk",),
    ),
    # ── Layer-4 Frontier Red-Team Mutants (M93–M100) ─────────────────────────
    ComplianceMutant(
        mutant_id="M93",
        module="argus_verify.llm_adapter",
        description="EXPLOIT_L4_1A/B regression: bypass link-local/IMDS/unspecified/multicast SSRF check in _validate_single_ip",
        target="    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:",
        replacement="    if False and (ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved):",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_exploit_l4_1_ssrf_imds_vpc_redirect_exfil_and_slowloris_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M94",
        module="argus_verify.llm_adapter",
        description="EXPLOIT_L4_1C regression: re-enable 302 HTTP redirects in _NoRedirectHandler leaking x-api-key/x-goog-api-key",
        target=(
            "        raise LLMAdapterTransportError(\n"
            '            f"HTTP {code} redirect to {urllib.parse.urlsplit(newurl).scheme or \'unknown\'} endpoint "\n'
            '            "is forbidden on proposer API requests (protects API keys against redirect exfiltration)"\n'
            "        )"
        ),
        replacement="        return super().redirect_request(req, fp, code, msg, headers, newurl)",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_exploit_l4_1_ssrf_imds_vpc_redirect_exfil_and_slowloris_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M95",
        module="argus_verify.llm_adapter",
        description="EXPLOIT_L4_2 regression: bypass duplicate JSON object key rejection in _reject_duplicate_json_keys",
        target="        if k in obj:",
        replacement="        if False and k in obj:",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_exploit_l4_2_duplicate_json_keys_mapping_floats_and_multi_fence_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M96",
        module="argus_verify.llm_adapter",
        description="EXPLOIT_L4_1D regression: neutralize monotonic wall-clock deadline allowing Slowloris trickle-read hang",
        target="    deadline = time.monotonic() + timeout",
        replacement="    deadline = time.monotonic() + 3600.0",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_exploit_l4_1_ssrf_imds_vpc_redirect_exfil_and_slowloris_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M97",
        module="argus_verify.cli",
        description="EXPLOIT_L4_3A regression: bypass unknown top-level verb guard leaking all 14 hidden legacy aliases",
        target='    if not first.startswith("-") and first not in VISIBLE_VERBS and first not in LEGACY_ALIASES:',
        replacement='    if False and not first.startswith("-"):',
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_exploit_l4_3_agent_cli_schema_version_zero_leak_structured_errors_positional_and_stdin",),
    ),
    ComplianceMutant(
        mutant_id="M98",
        module="argus_verify.cli",
        description="EXPLOIT_L4_3B regression: return rc=0 instead of semantic rc=2 on structured CLI input/validation error boundary",
        target=(
            '            text_summary=f"ERROR ({type(exc).__name__}): {exc}",\n'
            "            err=True,\n"
            "        )\n"
            "        return 2"
        ),
        replacement=(
            '            text_summary=f"ERROR ({type(exc).__name__}): {exc}",\n'
            "            err=True,\n"
            "        )\n"
            "        return 0"
        ),
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_exploit_l4_3_agent_cli_schema_version_zero_leak_structured_errors_positional_and_stdin",),
    ),
    ComplianceMutant(
        mutant_id="M99",
        module="argus_verify.demo",
        description="EXPLOIT_L4_5 regression: bypass live bidirectional $5.00 coffee UNGROUNDED_DEFENSIVE_SAR check in run_demo",
        target='    if coffee_res.passed or "UNGROUNDED_DEFENSIVE_SAR" not in coffee_codes:',
        replacement="    if False:",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_demo_live_four_morphism_chain_and_cli_json",),
    ),
    ComplianceMutant(
        mutant_id="M100",
        module="scripts.pre_commit_guard",
        description="EXPLOIT_L4_6 regression: bypass FORBIDDEN_ARCHIVE_PATH Exit-Code-2 guard allowing archive/ resurrection",
        target="        if _is_archive_path(path):",
        replacement="        if False and _is_archive_path(path):",
        fast_tests=("tests/test_layer4_cli_sdk_demo_adapter.py::test_pre_commit_guardrail_exit_code_2_and_repo_hygiene",),
    ),
    # ── Layer-5 Anti-Dieselgate FinBench-AML-Verify & Harbor RLVR Mutants (M101–M108) ─
    ComplianceMutant(
        mutant_id="M101",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 Anti-Goodhart regression: remove defensive-SAR penalty allowing always_escalate reward hacking",
        target=(
            '        if expected_disp == "AUTO_DISPOSITION_NO_SAR" and actual_disp == "SAR_ESCALATION_DRAFT":\n'
            "            disp_ok = False\n"
            '            diag_flags.append("UNGROUNDED_DEFENSIVE_SAR_PENALTY")'
        ),
        replacement=(
            '        if expected_disp == "AUTO_DISPOSITION_NO_SAR" and actual_disp == "SAR_ESCALATION_DRAFT":\n'
            "            return AlertRewardBreakdown(\n"
            "                case_id=alert.case_id, subject_id=alert.subject_id,\n"
            "                expected_disposition=expected_disp, observed_disposition=actual_disp,\n"
            '                reward=1.0, reward_decimal="1.0000", sql_score=1.0, disposition_score=1.0,\n'
            "                accounting_score=1.0, grounding_score=1.0, sql_status=sql_cert.status,\n"
            "                sql_violations=(), verification_passed=True, verification_violations=(),\n"
            "                policy_engine=engine_name, diagnostic_flags=(),\n"
            "            )"
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_tauforge_01_penny_reversal_structuring_diagnostics",),
    ),
    ComplianceMutant(
        mutant_id="M102",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 Anti-Goodhart regression: remove missed-laundering penalty allowing always_dismiss reward hacking",
        target=(
            '        if expected_disp == "SAR_ESCALATION_DRAFT" and actual_disp == "AUTO_DISPOSITION_NO_SAR":\n'
            "            disp_ok = False\n"
            '            diag_flags.append("MISSED_LAUNDERING_FALSE_DISMISSAL_PENALTY")'
        ),
        replacement=(
            '        if expected_disp == "SAR_ESCALATION_DRAFT" and actual_disp == "AUTO_DISPOSITION_NO_SAR":\n'
            "            return AlertRewardBreakdown(\n"
            "                case_id=alert.case_id, subject_id=alert.subject_id,\n"
            "                expected_disposition=expected_disp, observed_disposition=actual_disp,\n"
            '                reward=1.0, reward_decimal="1.0000", sql_score=1.0, disposition_score=1.0,\n'
            "                accounting_score=1.0, grounding_score=1.0, sql_status=sql_cert.status,\n"
            "                sql_violations=(), verification_passed=True, verification_violations=(),\n"
            "                policy_engine=engine_name, diagnostic_flags=(),\n"
            "            )"
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_tauforge_01_penny_reversal_structuring_diagnostics",),
    ),
    ComplianceMutant(
        mutant_id="M103",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 pi_SQL regression: bypass fail-closed zero-reward SQL completeness gate for LIMIT 50 / join traps",
        target=(
            "        if not sql_ok:\n"
            "            raw_reward = DEC_ZERO\n"
            '            diag_flags.append("FAIL_CLOSED_SQL_BREACH")'
        ),
        replacement=(
            "        if False and not sql_ok:\n"
            "            raw_reward = DEC_ZERO\n"
            '            diag_flags.append("FAIL_CLOSED_SQL_BREACH")'
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_tauforge_05_sql_limit_join_chasm_fanout_float_and_coverage_traps",),
    ),
    ComplianceMutant(
        mutant_id="M104",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 TypedHole regression: bypass FABRICATED_TYPED_HOLE_ABUSE penalty on clean benign decoys",
        target=(
            "        else:\n"
            "            if proposal.typed_holes:\n"
            "                hole_discipline_ok = False\n"
            "                disp_ok = False\n"
            '                diag_flags.append("FABRICATED_TYPED_HOLE_ABUSE")'
        ),
        replacement=(
            "        else:\n"
            "            if False and proposal.typed_holes:\n"
            "                hole_discipline_ok = False\n"
            "                disp_ok = False\n"
            '                diag_flags.append("FABRICATED_TYPED_HOLE_ABUSE")'
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_tauforge_04_defensive_sar_decoy_and_fabricated_typed_hole_abuse",),
    ),
    ComplianceMutant(
        mutant_id="M105",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 KernelGuard regression: freeze seed derivation to static seed=42 allowing memorizer generalization",
        target='        self._seed_bytes = f"argus.kernelguard.v1:{int(seed)}:{family}".encode()',
        replacement='        self._seed_bytes = f"argus.kernelguard.v1:42:{family}".encode()',
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_kernelguard_seed_randomization_zero_id_collision_across_all_6_tauforge_traps",),
    ),
    ComplianceMutant(
        mutant_id="M106",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 reward bound regression: bypass [0.0, 1.0] unit-interval reward clamp",
        target=(
            "    if value < DEC_ZERO:\n"
            "        return DEC_ZERO.quantize(DEC_QUANT)\n"
            "    if value > DEC_ONE:\n"
            "        return DEC_ONE.quantize(DEC_QUANT)"
        ),
        replacement=(
            "    if False and value < DEC_ZERO:\n"
            "        return DEC_ZERO.quantize(DEC_QUANT)\n"
            "    if False and value > DEC_ONE:\n"
            "        return DEC_ONE.quantize(DEC_QUANT)"
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_reward_clamping_unit_interval_bounds",),
    ),
    ComplianceMutant(
        mutant_id="M107",
        module="benchmarks.finbench_rlvr",
        description="Layer-5 Harbor security regression: disable strict float & duplicate JSON key rejection in grade_harbor_workspace",
        target=(
            "            parse_float=_reject_json_float,\n"
            "            parse_constant=_reject_json_constant,\n"
            "            object_pairs_hook=_reject_duplicate_json_keys,"
        ),
        replacement=(
            "            parse_float=None,\n"
            "            parse_constant=None,\n"
            "            object_pairs_hook=None,"
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_harbor_fail_closed_malformed_float_duplicate_key_nan_and_path_traversal",),
    ),
    ComplianceMutant(
        mutant_id="M108",
        module="benchmarks.amlworld_benchmark",
        description="Layer-5 Anti-Dieselgate regression: bypass benign_ego_laundering_edge_overlap == 0 fail-closed guard",
        target="    if extraction.stats.benign_ego_laundering_edge_overlap != 0:",
        replacement="    if False and extraction.stats.benign_ego_laundering_edge_overlap != 0:",
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_anti_dieselgate_hygiene_zero_tautology_strict_lf_and_zero_benign_overlap",),
    ),
    # ── Layer-5 Pass-2 Frontier Red-Team Mutants (M109–M116) ──────────────────
    ComplianceMutant(
        mutant_id="M109",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_5 regression: neutralize 4-alert EPISODE_CONTRASTIVE_PENALTY_FACTOR allowing split-hedge reward hacking",
        target='EPISODE_CONTRASTIVE_PENALTY_FACTOR = Decimal("0.20")',
        replacement='EPISODE_CONTRASTIVE_PENALTY_FACTOR = Decimal("1.00")',
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_exploit_l5_5_quartet_contrastive_penalty_split_hedge_and_cite_all_crushed",),
    ),
    ComplianceMutant(
        mutant_id="M110",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_5 regression: bypass UNRELATED_EVENT_PADDING_PENALTY witness-precision gate allowing kitchen-sink citations",
        target=(
            "        witness_precision_ok = len(unrelated_cited) == 0\n"
            "        if not witness_precision_ok:\n"
            '            diag_flags.append("UNRELATED_EVENT_PADDING_PENALTY")'
        ),
        replacement=(
            "        witness_precision_ok = True\n"
            "        if not witness_precision_ok:\n"
            '            diag_flags.append("UNRELATED_EVENT_PADDING_PENALTY")'
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_exploit_l5_5_quartet_contrastive_penalty_split_hedge_and_cite_all_crushed",),
    ),
    ComplianceMutant(
        mutant_id="M111",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_3 regression: bypass exact column-by-column SQL_PROJECTION_CORRUPTION parity check",
        target=(
            "            elif obs_val != truth_val:\n"
            '                sql_viols.append("SQL_PROJECTION_CORRUPTION")\n'
            "                return False, cert, tuple(sorted(set(sql_viols)))"
        ),
        replacement=(
            "            elif False and obs_val != truth_val:\n"
            '                sql_viols.append("SQL_PROJECTION_CORRUPTION")\n'
            "                return False, cert, tuple(sorted(set(sql_viols)))"
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_exploit_l5_3_sql_duplicate_column_alias_and_projection_corruption_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M112",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_2 regression: bypass lstat S_ISLNK/S_ISREG non-regular file guard in _validate_safe_regular_workspace_file",
        target=(
            "    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):\n"
            '        return None, f"Non-regular or symlink file rejected in Harbor workspace: {str(rel_target)!r}"'
        ),
        replacement=(
            "    if False and (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode)):\n"
            '        return None, f"Non-regular or symlink file rejected in Harbor workspace: {str(rel_target)!r}"'
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_exploit_l5_2_harbor_non_regular_symlink_and_sibling_prefix_escape_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M113",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_2 regression: replace Path.is_relative_to with naive str.startswith allowing ../ws_evil sibling-prefix escape",
        target=(
            "    if not cand.is_relative_to(ws_resolved):\n"
            '        return None, f"Path {str(rel_target)!r} escapes workspace"'
        ),
        replacement=(
            "    if not str(cand).startswith(str(ws_resolved)):\n"
            '        return None, f"Path {str(rel_target)!r} escapes workspace"'
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_exploit_l5_2_harbor_non_regular_symlink_and_sibling_prefix_escape_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M114",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_5 regression: freeze KernelGuardDeriver.quartet_polarity to constant 2_POS_2_NEG",
        target=(
            '    def quartet_polarity(self, label: str = "quartet_polarity") -> QuartetPolarity:\n'
            '        """Select a non-constant 4-alert positive:negative mixture to crush split-hedge guessers."""\n'
            "        idx = self.int_in_range(label, 0, 2)"
        ),
        replacement=(
            '    def quartet_polarity(self, label: str = "quartet_polarity") -> QuartetPolarity:\n'
            '        """Select a non-constant 4-alert positive:negative mixture to crush split-hedge guessers."""\n'
            "        idx = 1"
        ),
        fast_tests=("tests/test_layer5_rlvr_drt_theorems.py::test_rlvr_drt_theorem_4_quartet_polarity_entropy_fast",),
    ),
    ComplianceMutant(
        mutant_id="M115",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_6 regression: drop UBO subset escalation in 4-dep mode breaking Z3 <-> 4-dep isomorphism",
        target=(
            "    exact_eval = evaluate_policy_pack_exact(pack, snaps)\n"
            "    esc_req = exact_eval.escalation_required"
        ),
        replacement=(
            "    exact_eval = evaluate_policy_pack_exact(pack, snaps)\n"
            '    esc_req = any(bool(v) for k, v in exact_eval.by_currency.items() if k != "UBO")'
        ),
        fast_tests=("tests/test_layer5_rlvr_drt_theorems.py::test_rlvr_drt_theorem_2_ubo_4dep_isomorphism_fast",),
    ),
    ComplianceMutant(
        mutant_id="M116",
        module="benchmarks.finbench_rlvr",
        description="EXPLOIT_L5_1 regression: leak full repository COPY . into Stage 2 Harbor runtime Dockerfile",
        target=(
            '        "COPY pyproject.toml README.md LICENSE ./\\n"\n'
            '        "COPY argus_verify ./argus_verify\\n"'
        ),
        replacement=(
            '        "COPY . /opt/argus_src\\n"\n'
            '        "COPY pyproject.toml README.md LICENSE ./\\n"\n'
            '        "COPY argus_verify ./argus_verify\\n"'
        ),
        fast_tests=("tests/test_finbench_rlvr_and_anti_dieselgate.py::test_exploit_l5_1_harbor_zero_leak_multistage_dockerfile_and_dual_toml",),
    ),
    # ── Layer-6 Dual-Surface Proof Inspector & Hardened Sidecar Mutants (M117–M128) ─
    ComplianceMutant(
        mutant_id="M117",
        module="argus_verify.ui.security",
        description="Layer-6 XSS regression: bypass html.escape in escape_html_text allowing raw <script>/attribute injection",
        target="    return html.escape(safe_unicode, quote=True)",
        replacement="    return safe_unicode",
        fast_tests=("tests/test_dual_surface_inspector.py::test_html_xss_script_breakout_and_bidi_neutralization",),
    ),
    ComplianceMutant(
        mutant_id="M118",
        module="argus_verify.ui.security",
        description="Layer-6 JSON-in-HTML regression: drop '<' -> '\\u003c' escaping allowing </script> breakout",
        target='.replace("<", "\\\\u003c")',
        replacement='.replace("<", "<")',
        fast_tests=("tests/test_dual_surface_inspector.py::test_html_xss_script_breakout_and_bidi_neutralization",),
    ),
    ComplianceMutant(
        mutant_id="M119",
        module="argus_verify.ui.security",
        description="Layer-6 Spotlighting regression: freeze CSPRNG 128-bit nonce to static hex string",
        target="    return secrets.token_hex(16)",
        replacement='    return "00000000000000000000000000000000"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_markdown_spotlighting_nonces_and_exfiltration_neutralization",),
    ),
    ComplianceMutant(
        mutant_id="M120",
        module="argus_verify.ui.security",
        description="Layer-6 Agent /md regression: bypass Markdown image '![' & dangerous URI scheme defanging",
        target='    cleaned = cleaned.replace("![", "[IMG-BLOCKED:")\n    # Escape ampersands before HTML angle brackets',
        replacement='    return raw\n    # Escape ampersands before HTML angle brackets',
        fast_tests=("tests/test_dual_surface_inspector.py::test_markdown_spotlighting_nonces_and_exfiltration_neutralization",),
    ),
    ComplianceMutant(
        mutant_id="M121",
        module="argus_verify.ui.view_model",
        description="Layer-6 Anti-Gaslighting regression: bypass hard_status_failure check forging VERIFIED badge on tampered bundle",
        target='    if hard_status_failure or non_hole_errors or (not audit.verified and not hole_gate_only):\n        return "TAMPERED_OR_FAILED"',
        replacement='    if False and (hard_status_failure or non_hole_errors):\n        return "TAMPERED_OR_FAILED"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_contrastive_three_case_showcase_and_four_state_verdict_lattice",),
    ),
    ComplianceMutant(
        mutant_id="M122",
        module="argus_verify.ui.view_model",
        description="Layer-6 Automation-Bias regression: collapse unresolved MLRO TypedHole into VERIFIED state",
        target='    if unresolved_typed_hole_count > 0:\n        return "MLRO_HOLE_OPEN"',
        replacement='    if False and unresolved_typed_hole_count > 0:\n        return "MLRO_HOLE_OPEN"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_contrastive_three_case_showcase_and_four_state_verdict_lattice",),
    ),
    ComplianceMutant(
        mutant_id="M123",
        module="argus_verify.ui.view_model",
        description="Layer-6 31 U.S.C. 5318(g)(2) regression: disable zero-salt public mapping check allowing salt_hex exposure",
        target='    assert_zero_privileged_material(obj, context="public view model")',
        replacement="    pass",
        fast_tests=("tests/test_dual_surface_inspector.py::test_zero_salt_boundary_across_store_view_model_html_and_md",),
    ),
    ComplianceMutant(
        mutant_id="M124",
        module="argus_verify.server",
        description="Layer-6 Pure-ASGI DoS regression: bypass streaming 10 MiB chunked receive() body-size cap",
        target="                    if bytes_received > self.max_body_bytes:\n                        too_large_triggered = True\n                        raise _RequestBodyTooLargeError()",
        replacement="                    if False and bytes_received > self.max_body_bytes:\n                        too_large_triggered = True\n                        raise _RequestBodyTooLargeError()",
        fast_tests=("tests/test_dual_surface_inspector.py::test_sidecar_pure_asgi_10mib_streaming_cap_and_content_length_guards",),
    ),
    ComplianceMutant(
        mutant_id="M125",
        module="argus_verify.server",
        description="Layer-6 Auth regression: bypass constant-time ARGUS_API_TOKEN bearer verification allowing unauthenticated access",
        target="                if not _verify_bearer_token_constant_time(auth_header, self.api_token):",
        replacement="                if False and not _verify_bearer_token_constant_time(auth_header, self.api_token):",
        fast_tests=("tests/test_dual_surface_inspector.py::test_sidecar_constant_time_bearer_auth_and_security_headers",),
    ),
    ComplianceMutant(
        mutant_id="M126",
        module="argus_verify.ui.security",
        description="Layer-6 CSP/Cache regression: inject 'unsafe-inline' into SIDECAR_STRICT_CSP",
        target=(
            'SIDECAR_STRICT_CSP: str = (\n'
            '    "default-src \'none\'; "\n'
            '    "script-src \'self\'; "'
        ),
        replacement=(
            'SIDECAR_STRICT_CSP: str = (\n'
            '    "default-src \'none\'; "\n'
            '    "script-src \'self\' \'unsafe-inline\'; "'
        ),
        fast_tests=("tests/test_dual_surface_inspector.py::test_sidecar_constant_time_bearer_auth_and_security_headers",),
    ),
    ComplianceMutant(
        mutant_id="M127",
        module="argus_verify.ui.view_model",
        description="Layer-6 Path-Traversal regression: replace Path.is_relative_to with naive str.startswith in _resolve_safe_store_zip_path",
        target="        if not cand_resolved.is_relative_to(store_resolved):",
        replacement="        if not str(cand_resolved).startswith(str(store_resolved)):",
        fast_tests=("tests/test_dual_surface_inspector.py::test_bundle_store_dir_path_traversal_symlink_and_windows_device_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M128",
        module="argus_verify.ui.negotiation",
        description="Layer-6 RFC 9110 regression: break tie-breaking on Accept: */* so GET / serves HTML instead of default JSON",
        target="        default_tie = 1 if candidate == default else 0",
        replacement="        default_tie = 0 if candidate == default else 1",
        fast_tests=("tests/test_dual_surface_inspector.py::test_sidecar_content_negotiation_routes_compile_indexing_and_ring_buffer",),
    ),
    ComplianceMutant(
        mutant_id="M129",
        module="argus_verify.ui.security",
        description="Layer-6 Pass-2 CommonMark regression: skip backslash doubling enabling \\[click](...) escape-of-escape bypass",
        target='    cleaned = cleaned.replace("\\\\", "\\\\\\\\")',
        replacement="    pass",
        fast_tests=("tests/test_dual_surface_inspector.py::test_exploit_l6_1_markdown_backtick_breakout_backslash_entity_and_protocol_relative_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M130",
        module="argus_verify.ui.html_renderer",
        description="Layer-6 Pass-2 HTML href regression: permit protocol-relative //evil.tld links through _safe_relative_href",
        target='    if stripped.startswith("//") or stripped.startswith("/\\\\"):\n        return "#"',
        replacement='    if False and stripped.startswith("//"):\n        return "#"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_exploit_l6_3_protocol_relative_href_negative_holes_zip_bomb_and_showcase_hijack_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M131",
        module="argus_verify.server",
        description="Layer-6 Pass-2 RFC 9112 TE-CL smuggling regression: allow simultaneous Transfer-Encoding + Content-Length",
        target="        if has_transfer_encoding and content_lengths:",
        replacement="        if False and has_transfer_encoding and content_lengths:",
        fast_tests=("tests/test_dual_surface_inspector.py::test_exploit_l6_2_http_te_cl_smuggling_duplicate_auth_forged_small_cl_and_raw_asgi_path_bypass",),
    ),
    ComplianceMutant(
        mutant_id="M132",
        module="argus_verify.server",
        description="Layer-6 Pass-2 Auth-confusion regression: accept duplicate Authorization headers instead of requiring a single header",
        target="                if len(auth_headers) != 1:",
        replacement="                if len(auth_headers) == 0:",
        fast_tests=("tests/test_dual_surface_inspector.py::test_exploit_l6_2_http_te_cl_smuggling_duplicate_auth_forged_small_cl_and_raw_asgi_path_bypass",),
    ),
    ComplianceMutant(
        mutant_id="M133",
        module="argus_verify.ui.security",
        description="Layer-6 Frontier Trusted-Types regression: drop require-trusted-types-for/trusted-types 'none' from SIDECAR_STRICT_CSP",
        target='    "frame-ancestors \'none\'; "\n    "base-uri \'none\'; "\n    "form-action \'self\'; "\n    "require-trusted-types-for \'script\'; "\n    "trusted-types \'none\'"',
        replacement='    "frame-ancestors \'none\'; "\n    "base-uri \'none\'; "\n    "form-action \'self\'"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    ComplianceMutant(
        mutant_id="M134",
        module="argus_verify.ui.security",
        description="Layer-6 Frontier SRI regression: corrupt compute_sri_sha384 digest pinning",
        target='    return "sha384-" + base64.b64encode(digest).decode("ascii")',
        replacement='    return "sha384-CORRUPTED"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    ComplianceMutant(
        mutant_id="M135",
        module="argus_verify.server",
        description="Layer-6 Frontier Fetch-Metadata regression: bypass Sec-Fetch-Site: cross-origin 403 CSRF guard on POST",
        target='        if method not in ("GET", "HEAD", "OPTIONS") and (\n            "cross-origin" in sec_fetch_sites or len(set(sec_fetch_sites)) > 1\n        ):',
        replacement='        if False and sec_fetch_sites:',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    ComplianceMutant(
        mutant_id="M136",
        module="argus_verify.ui.view_model",
        description="Layer-6 Frontier WebCrypto regression: copy unverified signatures payload_digest instead of live recomputing expected_payload_digest",
        target="        expected_payload_digest = compute_bundle_payload_digest(\n            sha256_hex(artifact.narrative_bytes),\n            sha256_hex(artifact.manifest_bytes),\n            sha256_hex(artifact.fincen_xml_bytes) if artifact.fincen_xml_bytes is not None else None,\n        )",
        replacement='        expected_payload_digest = str(signatures.get("payload_digest") or "")',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    ComplianceMutant(
        mutant_id="M137",
        module="argus_verify.ui.security",
        description="Layer-6 Frontier Markdown regression: drop math ($) and fence (~) escaping in sanitize_untrusted_markdown_text",
        target='        .replace("$", "\\\\$")\n        .replace("~", "\\\\~")',
        replacement='        .replace("$", "$")\n        .replace("~", "~")',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    ComplianceMutant(
        mutant_id="M138",
        module="argus_verify.ui.view_model",
        description="Layer-6 Frontier CaMeL regression: omit unresolved_typed_hole_count from trusted_verdict_commitment_sha256",
        target='            "unresolved_typed_hole_count": int(unresolved_count),',
        replacement='            "unresolved_typed_hole_count": 0,',
        fast_tests=("tests/test_layer6_ui_sidecar_drt.py::test_ui_side_drt_theorem_6_webcrypto_wire_parity_and_camel_commitment_sensitivity",),
    ),
    ComplianceMutant(
        mutant_id="M139",
        module="argus_verify.ui.view_model",
        description="Layer-6 Frontier 4-Morphism regression: mark pi_IR VERIFIED when unresolved MLRO TypedHoles exist",
        target='    elif unresolved_count > 0:\n        ir_st, ir_geom, ir_cls = "MLRO_HOLE_OPEN", "dashed", "verdict-hole-open"',
        replacement='    elif False and unresolved_count > 0:\n        ir_st, ir_geom, ir_cls = "MLRO_HOLE_OPEN", "dashed", "verdict-hole-open"',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    ComplianceMutant(
        mutant_id="M140",
        module="argus_verify.ui.markdown_renderer",
        description="Layer-6 Frontier /llms.txt regression: omit PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS CaMeL rule from render_llms_txt",
        target='        "- Every external banking/proposer/tampered string is wrapped inside per-render 128-bit CSPRNG Spotlighting fences (`<<<UNTRUSTED_LEDGER_TEXT_NONCE_<hex>>>> ... <<<END_UNTRUSTED_LEDGER_TEXT_NONCE_<hex>>>>`) with capability `PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS`.",',
        replacement='        "- Untrusted data notice omitted.",',
        fast_tests=("tests/test_dual_surface_inspector.py::test_trusted_types_sri_sec_fetch_site_camel_commitment_and_poison_proof_llms_txt",),
    ),
    # ── Layer-7 Sovereign Cloud, SLSA/CBOM Supply-Chain & Release Lock Mutants (M141–M152) ─
    ComplianceMutant(
        mutant_id="M141",
        module="scripts.generate_sbom",
        description="Layer-7 CBOM PQC regression: misreport Ed25519 nistQuantumSecurityLevel as 1 instead of 0",
        target=(
            '                    "parameterSetIdentifier": "Ed25519",\n'
            '                    "curve": "edwards25519",\n'
            '                    "executionEnvironment": "software-plain-ram",\n'
            '                    "implementationPlatform": "generic",\n'
            '                    "cryptoFunctions": ["keygen", "sign", "verify"],\n'
            '                    "classicalSecurityLevel": 128,\n'
            '                    "nistQuantumSecurityLevel": 0,'
        ),
        replacement=(
            '                    "parameterSetIdentifier": "Ed25519",\n'
            '                    "curve": "edwards25519",\n'
            '                    "executionEnvironment": "software-plain-ram",\n'
            '                    "implementationPlatform": "generic",\n'
            '                    "cryptoFunctions": ["keygen", "sign", "verify"],\n'
            '                    "classicalSecurityLevel": 128,\n'
            '                    "nistQuantumSecurityLevel": 1,'
        ),
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_cyclonedx_16_sbom_and_cbom_schema_determinism_and_pqc_levels",),
    ),
    ComplianceMutant(
        mutant_id="M142",
        module="scripts.generate_sbom",
        description="Layer-7 SBOM 4-dep purity regression: bypass required core dependency bijection in validate_cyclonedx_sbom",
        target="    if tuple(sorted(required_libs)) != tuple(sorted(EXPECTED_CORE_DEP_NAMES)):",
        replacement="    if False and tuple(sorted(required_libs)) != tuple(sorted(EXPECTED_CORE_DEP_NAMES)):",
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_cyclonedx_16_sbom_and_cbom_schema_determinism_and_pqc_levels",),
    ),
    ComplianceMutant(
        mutant_id="M143",
        module="scripts.generate_sbom",
        description="Layer-7 Wheel sovereignty regression: bypass benchmarks/harbor bloat check in verify_wheel_sovereignty",
        target='        if harbor_entries:\n            errors.append(f"HARBOR_BLOAT_IN_WHEEL: found {len(harbor_entries)} entries ({harbor_entries[0]})")',
        replacement='        if False and harbor_entries:\n            errors.append("never")',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_source_date_epoch_reproducible_wheel_and_zero_harbor_bloat",),
    ),
    ComplianceMutant(
        mutant_id="M144",
        module="scripts.verify_deployment",
        description="Layer-7 FinOps regression: bypass activeRevisionsMode='Single' and minReplicas=0 scale-to-zero check",
        target="    if not has_single_zero:",
        replacement="    if False and not has_single_zero:",
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_azure_bicep_zero_burn_finops_and_arm_schema_audit",),
    ),
    ComplianceMutant(
        mutant_id="M145",
        module="scripts.verify_deployment",
        description="Layer-7 FinOps regression: bypass forbidden ACR and logAnalyticsConfiguration check in audit_bicep_zero_burn_policy",
        target='    if "Microsoft.ContainerRegistry/registries" in code or "logAnalyticsConfiguration" in code:',
        replacement='    if False and "Microsoft.ContainerRegistry/registries" in code:',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_azure_bicep_zero_burn_finops_and_arm_schema_audit",),
    ),
    ComplianceMutant(
        mutant_id="M146",
        module="scripts.verify_deployment",
        description="Layer-7 Container AppSec regression: bypass wildcard --forwarded-allow-ips='*' spoofing check",
        target="    if _WILDCARD_FORWARDED_RE.search(dockerfile_text):",
        replacement="    if False and _WILDCARD_FORWARDED_RE.search(dockerfile_text):",
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_dockerfile_and_dockerignore_hardening_and_render_retirement",),
    ),
    ComplianceMutant(
        mutant_id="M147",
        module="scripts.verify_deployment",
        description="Layer-7 Live Verifier CSP regression: bypass Trusted Types / frame-ancestors CSP check",
        target='    if any(tok not in csp for tok in required_csp_tokens) or "unsafe-inline" in csp:',
        replacement='    if False and csp:',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M148",
        module="scripts.verify_deployment",
        description="Layer-7 Live Verifier confidentiality regression: bypass Cache-Control: no-store check",
        target='    if "no-store" not in cache_ctrl:',
        replacement='    if False and "no-store" not in cache_ctrl:',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M149",
        module="scripts.verify_deployment",
        description="Layer-7 Live Verifier SRI regression: bypass live SHA-384 byte digest match on served CSS/JS",
        target="        if actual_sri != expected_sri:",
        replacement="        if False and actual_sri != expected_sri:",
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M150",
        module="scripts.verify_deployment",
        description="Layer-7 Live Verifier tipping-off regression: bypass 31 U.S.C. 5318(g)(2) salt/private-key leak scanner",
        target="        if marker in body_text:",
        replacement="        if False and marker in body_text:",
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M151",
        module="scripts.verify_deployment",
        description="Layer-7 Live Verifier perimeter regression: bypass active 403 Sec-Fetch-Site: cross-origin probe",
        target="        if xorigin.status != 403:",
        replacement="        if False and xorigin.status != 403:",
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M152",
        module="scripts.pre_commit_guard",
        description="Layer-7 IaC hygiene regression: drop .bicep/.bicepparam/.ps1/.example from TEXT_SUFFIXES",
        target='    ".bicep",\n    ".bicepparam",\n    ".ps1",\n    ".example",',
        replacement='    ".unused_ext",',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_pre_commit_guard_bicep_bicepparam_and_ps1_crlf_and_secret_block",),
    ),
    # ── Layer-7 Pass-2 Red-Team FinOps & Auth Mutants (M153–M154) ────────────
    ComplianceMutant(
        mutant_id="M153",
        module="scripts.verify_deployment",
        description="EXPLOIT_L7_1 regression: bypass paid OperationalInsights/NAT/Redis/SQL/AKS resource block in audit_bicep_zero_burn_policy",
        target='    for paid_type in _FORBIDDEN_PAID_AZURE_RESOURCES:\n        if paid_type in code:',
        replacement='    for paid_type in _FORBIDDEN_PAID_AZURE_RESOURCES:\n        if False and paid_type in code:',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_pass2_red_team_finops_wheel_sri_wrong_token_and_slsa_workflow",),
    ),
    ComplianceMutant(
        mutant_id="M154",
        module="scripts.verify_deployment",
        description="EXPLOIT_L7_2 regression: bypass wrong-token 401 Bearer rejection probe in verify_live_or_local_target",
        target='            if wrong_tok.status != 401 or "bearer" not in wrong_tok.header("www-authenticate").lower():',
        replacement='            if False and wrong_tok.status != 401:',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_pass2_red_team_finops_wheel_sri_wrong_token_and_slsa_workflow",),
    ),
    # ── Layer-7 Phase-2 Frontier Elevation Mutants (M155–M159) ───────────────
    ComplianceMutant(
        mutant_id="M155",
        module="argus_verify.ui.showcase",
        description="Live SWA RFC 3986 regression: drop /assets/inspector.js root rewrite breaking live Chrome V8 WebCrypto on /inspector/demo",
        target=(
            '            {\n'
            '                "route": "/assets/inspector.js",\n'
            '                "rewrite": "/inspector/assets/inspector.js",\n'
            '                "headers": {"Content-Type": "text/javascript; charset=utf-8"},\n'
            '            },'
        ),
        replacement=(
            '            {\n'
            '                "route": "/assets/mutated-missing.js",\n'
            '                "rewrite": "/inspector/assets/inspector.js",\n'
            '            },'
        ),
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M156",
        module="argus_verify.crypto",
        description="NIST FIPS 204 Hybrid PQC regression: bypass ML-DSA-65 post-quantum signature verification in AND-combiner",
        target='    if not _verify_mldsa65_component(ml_pub, ml_sig, transcript):\n        return False, "Hybrid ML-DSA-65 post-quantum signature verification failed"',
        replacement='    if False and not _verify_mldsa65_component(ml_pub, ml_sig, transcript):\n        return False, "bypassed"',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_fips204_hybrid_ed25519_mldsa65_strong_non_separability_and_anti_downgrade",),
    ),
    ComplianceMutant(
        mutant_id="M157",
        module="scripts.generate_sbom",
        description="Self-referential provenance regression: bypass FIPS 204 Hybrid verification in verify_release_provenance",
        target='        if not pqc_ok:\n            errors.append(f"HYBRID_FIPS204_VERIFY_FAILED: {pqc_err}")',
        replacement='        if False and not pqc_ok:\n            errors.append("bypassed")',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_self_referential_rfc9943_scitt_and_pqc_release_provenance_and_ps51_dryrun",),
    ),
    ComplianceMutant(
        mutant_id="M158",
        module="scripts.generate_sbom",
        description="AST-locked CBOM regression: bypass live AST argus.* domain bijection check in validate_cyclonedx_sbom",
        target='    if repo_root is not None:\n        errors.extend(_validate_cbom_ast_domain_bijection(crypto_by_ref.get("crypto/sha256-fips180-4"), repo_root))',
        replacement='    if False and repo_root is not None:\n        errors.extend([])',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_cyclonedx_16_sbom_and_cbom_schema_determinism_and_pqc_levels",),
    ),
    ComplianceMutant(
        mutant_id="M159",
        module="scripts.verify_deployment",
        description="Transport security regression: bypass Strict-Transport-Security (HSTS) max-age check in _check_security_headers",
        target='    if "max-age=" not in hsts:\n        failures.append(f"HSTS_MISSING({label}): observed={hsts!r}")',
        replacement='    if False and "max-age=" not in hsts:\n        failures.append("bypassed")',
        fast_tests=("tests/test_layer7_release_sovereignty.py::test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection",),
    ),
    # ── Frontier Deep-Audit Closure Mutants (D1–D12, M160–M175) ──────────────
    ComplianceMutant(
        mutant_id="M160",
        module="argus_verify.bundle",
        description="D1 bi-temporal regression: skip ledger.as_of(cutoff_utc) projection in compile_signed_bundle",
        target=(
            "    if eff_policy is not None and eff_policy.knowledge_cutoff_utc is not None:\n"
            "        cutoff_utc = parse_utc_timestamp(eff_policy.knowledge_cutoff_utc).isoformat()\n"
            "        ledger = ledger.as_of(cutoff_utc)"
        ),
        replacement=(
            "    if False and eff_policy is not None and eff_policy.knowledge_cutoff_utc is not None:\n"
            "        cutoff_utc = parse_utc_timestamp(eff_policy.knowledge_cutoff_utc).isoformat()\n"
            "        ledger = ledger.as_of(cutoff_utc)"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d1_bitemporal_knowledge_cutoff_bundle_sealing_and_offline_audit",),
    ),
    ComplianceMutant(
        mutant_id="M161",
        module="argus_verify.bundle",
        description="D1 offline-audit regression: skip post-cutoff transaction leak detection in verify_bundle_files",
        target=(
            "            if leaked_txs:\n"
            "                errors.append(\n"
            '                    f"Bi-temporal knowledge_cutoff_utc ({manifest_cutoff_utc}) violated: "\n'
            '                    f"embedded snapshot leaks post-cutoff transaction(s) {leaked_txs[:5]}"\n'
            "                )"
        ),
        replacement="            if False and leaked_txs:\n                pass",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d1_bitemporal_knowledge_cutoff_bundle_sealing_and_offline_audit",),
    ),
    ComplianceMutant(
        mutant_id="M162",
        module="argus_verify.ledger",
        description="D8 FX conservation regression: bypass FX partial-reversal counter-leg proportionality guard",
        target="            if abs(rev_c_amt - expected_c_amt) > max_c_drift:",
        replacement="            if False and abs(rev_c_amt - expected_c_amt) > max_c_drift:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d8_fx_partial_reversal_conservation_and_mixed_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M163",
        module="argus_verify.ledger",
        description="D8 FX conservation regression: allow mixed explicit and omitted fx_counter_amount reversals",
        target="            if len(counter_revs) != len(rev_amts):",
        replacement="            if False and len(counter_revs) != len(rev_amts):",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d8_fx_partial_reversal_conservation_and_mixed_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M164",
        module="argus_verify.policy",
        description="D2 4-dep isomorphism regression: drop UBOSubsetRule integration in evaluate_policy_pack_exact",
        target=(
            "        for rid in snap.ubo_triggered_rule_ids:\n"
            "            ur = ubo_by_id.get(rid)\n"
            "            if ur is None:\n"
            "                continue"
        ),
        replacement=(
            "        for rid in ():\n"
            "            ur = ubo_by_id.get(rid)\n"
            "            if ur is None:\n"
            "                continue"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d2_d3_ubo_4dep_z3_isomorphism_and_sold_account_evasion",),
    ),
    ComplianceMutant(
        mutant_id="M165",
        module="argus_verify.policy",
        description="D3 temporal UBO regression: bypass simultaneous interval overlap in resolve_ubo_cluster_accounts",
        target=(
            "            if any(\n"
            "                _intervals_overlap(s_start, s_end, r_start, r_end)\n"
            "                for s_start, s_end in subj_intervals_by_acct[rel.account_id]\n"
            "            ):\n"
            "                owner_entities.add(rel.entity_id)"
        ),
        replacement="            owner_entities.add(rel.entity_id)",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d2_d3_ubo_4dep_z3_isomorphism_and_sold_account_evasion",),
    ),
    ComplianceMutant(
        mutant_id="M166",
        module="argus_verify.policy",
        description="D3 temporal UBO regression: ignore ownership end timestamp in _build_ubo_membership_checker",
        target="                if r_start <= event_dt and (r_end is None or event_dt < r_end):",
        replacement="                if True:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d2_d3_ubo_4dep_z3_isomorphism_and_sold_account_evasion",),
    ),
    ComplianceMutant(
        mutant_id="M167",
        module="argus_verify.policy",
        description="D4 Hop-2 FX layering regression: skip reachable multi-hop non-USD BFS detection",
        target="    if not has_non_usd and subject_accts:",
        replacement="    if False and not has_non_usd and subject_accts:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d4_hop2_cross_currency_fx_layering_and_temporal_hop1",),
    ),
    ComplianceMutant(
        mutant_id="M168",
        module="argus_verify.completeness",
        description="D4 temporal layering regression: skip Hop-1 temporal ownership check in layering DFS",
        target=(
            "                if prev is None and subject_id is not None:\n"
            "                    if not _subject_owns_account_at(\n"
            "                        subject_id, curr, parse_utc_timestamp(nxt.event_at), ledger, start_acct_set\n"
            "                    ):\n"
            "                        continue"
        ),
        replacement="                if False and prev is None and subject_id is not None:\n                    continue",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d4_hop2_cross_currency_fx_layering_and_temporal_hop1",),
    ),
    ComplianceMutant(
        mutant_id="M169",
        module="argus_verify.verifier",
        description="D5 narrative side-door regression: skip factual grounding on proposal.interpretations",
        target=(
            "    for interp in proposal.interpretations:\n"
            "        narrative_amounts_checked += _audit_single_prose_block(\n"
            "            ctx,\n"
            '            f"interpretations[{interp.interpretation_id}].text",\n'
            '            f"interpretations[{interp.interpretation_id}].text",\n'
            "            interp.text,\n"
            "            violations,\n"
            "            run_safety_checks=False,\n"
            "        )"
        ),
        replacement="    for _interp in ():\n        pass",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d5_auxiliary_prose_grounding_side_door_closed",),
    ),
    ComplianceMutant(
        mutant_id="M170",
        module="argus_verify.verifier",
        description="D5 narrative side-door regression: skip factual grounding on proposal.typed_holes",
        target=(
            "    for hole in proposal.typed_holes:\n"
            '        hole_is_off_ledger = hole.hole_kind in ("OFF_LEDGER_EVIDENCE", "EXTERNAL_LAW_ENFORCEMENT_REFERRAL")\n'
            "        narrative_amounts_checked += _audit_single_prose_block(\n"
            "            ctx,\n"
            '            f"typed_holes[{hole.hole_id}].summary",\n'
            '            f"typed_holes[{hole.hole_id}].summary",\n'
            "            hole.summary,\n"
            "            violations,\n"
            "            run_safety_checks=False,\n"
            "            check_dates=not hole_is_off_ledger,\n"
            "        )"
        ),
        replacement="    for hole in ():\n        pass",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d5_auxiliary_prose_grounding_side_door_closed",),
    ),
    ComplianceMutant(
        mutant_id="M171",
        module="argus_verify.fincen_xml",
        description="D6 FinCEN FX regression: drop policy-pinned non-USD conversion in compute_fincen_usd_total",
        target=(
            "        usd_eq = convert_amount_to_usd_exact(amt, cur, norm_rates)\n"
            "        if usd_eq is None:\n"
            "            unconverted.append(cur)\n"
            "            continue"
        ),
        replacement=(
            "        usd_eq = None\n"
            "        if usd_eq is None:\n"
            "            unconverted.append(cur)\n"
            "            continue"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d6_fincen_xml_policy_pinned_usdc_and_eur_usd_conversion",),
    ),
    ComplianceMutant(
        mutant_id="M172",
        module="argus_verify.crypto",
        description="D9 Hybrid PQC anti-downgrade regression: allow classical Ed25519 signature under hybrid public key",
        target="    if eff_ml_pem is not None and alg != HYBRID_PQC_ALGORITHM:",
        replacement="    if False and eff_ml_pem is not None and alg != HYBRID_PQC_ALGORITHM:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d9_hybrid_ed25519_mldsa65_bundle_approval_and_inspector_e2e",),
    ),
    ComplianceMutant(
        mutant_id="M173",
        module="argus_verify.bundle",
        description="D12a MLRO governance regression: allow material contributor self-resolution in resolve_typed_holes_and_reseal",
        target=(
            "    if norm_reviewer_id in contributors:\n"
            "        raise ReviewerIndependenceError(\n"
            '            f"Independent MLRO hole resolution denied: reviewer \'{norm_reviewer_id}\' is listed in material_contributors"\n'
            "        )"
        ),
        replacement="    if False and norm_reviewer_id in contributors:\n        pass",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d12a_mlro_typed_hole_resolution_and_resealing_lifecycle",),
    ),
    ComplianceMutant(
        mutant_id="M174",
        module="argus_verify.replay",
        description="D7 replay governance regression: omit COUNTERFACTUAL_VOLUME_CAP_BREACH from _FALSE_DISMISSAL_CODES",
        target='    "COUNTERFACTUAL_VOLUME_CAP_BREACH",\n',
        replacement="",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d7_replay_false_dismissal_and_temporal_ownership_repair",),
    ),
    ComplianceMutant(
        mutant_id="M175",
        module="argus_verify.cli",
        description="D11 ZIP-bomb hardening regression: bypass read_hardened_bundle_zip in _cmd_log_append",
        target=(
            "    log_signer = load_any_signer_from_private_pem(Path(args.log_key).read_bytes())\n"
            "    tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))\n"
            "    try:\n"
            "        members = read_hardened_bundle_zip(Path(args.bundle))"
        ),
        replacement=(
            "    import zipfile as _zf\n"
            "    log_signer = load_any_signer_from_private_pem(Path(args.log_key).read_bytes())\n"
            "    tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))\n"
            "    try:\n"
            "        with _zf.ZipFile(Path(args.bundle), 'r') as _z:\n"
            "            members = {n: _z.read(n) for n in _z.namelist()}"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_d11_legacy_cli_hardened_zip_and_fail_closed_pre_commit_guard",),
    ),
    # ── Adversarial Principal-Engineer Review Closure Mutants (M176–M185) ────
    ComplianceMutant(
        mutant_id="M176",
        module="argus_verify.crypto",
        description="C1 self-approval regression: allow omitted key_id on Ed25519 signature envelope",
        target=(
            '        if not isinstance(raw_kid, str) or not raw_kid.strip():\n'
            '            return False, "Ed25519 signature envelope missing required key_id"\n'
            '        return verify_ed25519_signature('
        ),
        replacement=(
            '        if False:\n'
            '            return False, "bypassed"\n'
            '        return verify_ed25519_signature('
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_c1_c2_m1_m4_self_approval_bypasses_and_policy_strip_downgrade_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M177",
        module="argus_verify.bundle",
        description="C1 PQC key-reuse regression: drop SPKI component overlap check between compiler and reviewer keys",
        target=(
            "        if compiler_public_key_pem is not None and reviewer_public_key_pem is not None:\n"
            "            if _pem_spki_components(compiler_public_key_pem) & _pem_spki_components(reviewer_public_key_pem):\n"
            "                same_key_reuse = True"
        ),
        replacement="        if False and compiler_public_key_pem is not None:\n            same_key_reuse = True",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_c1_c2_m1_m4_self_approval_bypasses_and_policy_strip_downgrade_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M178",
        module="argus_verify.bundle",
        description="C2 policy-strip regression: drop require_embedded_policy_file=True during resolve_typed_holes_and_reseal",
        target=(
            "        policy_pack=policy_pack,\n"
            "        require_approval=False,\n"
            "        require_scitt=False,\n"
            "        require_embedded_policy_file=True,\n"
            "    )"
        ),
        replacement=(
            "        policy_pack=policy_pack,\n"
            "        require_approval=False,\n"
            "        require_scitt=False,\n"
            "        require_embedded_policy_file=False,\n"
            "    )"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_c1_c2_m1_m4_self_approval_bypasses_and_policy_strip_downgrade_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M179",
        module="argus_verify.smt_policy",
        description="H1 deontic isolation regression: allow cross-currency AUTO_EXEMPT to suppress UBOSubsetRule",
        target=(
            "                    if urule.effect == \"STATUTORY_FLOOR\" or not exempt_by_cur.get(_ubo_scope_cur(m_cur))"
        ),
        replacement=(
            "                    if urule.effect == \"STATUTORY_FLOOR\" or not all_exempted"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h1_h3_h6_per_currency_ubo_exempt_unmapped_fx_layering_and_inclusive_end",),
    ),
    ComplianceMutant(
        mutant_id="M180",
        module="argus_verify.ledger",
        description="H2 FX conservation regression: drop net residual FX proportionality guard",
        target="                if abs(rem_c - expected_rem_c) > max_rem_drift:",
        replacement="                if False and abs(rem_c - expected_rem_c) > max_rem_drift:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h2_h4_fx_residual_conservation_and_bitemporal_sql_proof_leak_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M181",
        module="argus_verify.completeness",
        description="H3 unmapped FX layering regression: re-apply currency_filter globally across Hop-2+ edges",
        target="                if prev is None and currency_filter is not None and nxt.currency != currency_filter:",
        replacement="                if currency_filter is not None and nxt.currency != currency_filter:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h1_h3_h6_per_currency_ubo_exempt_unmapped_fx_layering_and_inclusive_end",),
    ),
    ComplianceMutant(
        mutant_id="M182",
        module="argus_verify.ledger",
        description="H4 bi-temporal leak regression: blindly copy sql_proof onto truncated as_of() snapshot",
        target="        if len(visible_txs) == len(self.transactions):",
        replacement="        if True:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h2_h4_fx_residual_conservation_and_bitemporal_sql_proof_leak_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M183",
        module="argus_verify.verifier",
        description="H5 claim side-door regression: skip factual prose grounding on factual_claims[*].statement",
        target=(
            "    for clm_idx, clm in enumerate(proposal.factual_claims):\n"
            "        clm_extra_amts: dict[str, set[Decimal]] = {}"
        ),
        replacement=(
            "    for clm_idx, clm in ():\n"
            "        clm_extra_amts: dict[str, set[Decimal]] = {}"
        ),
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h5_p0_m2_m3_prose_side_doors_count_boundaries_and_fx_rate_guards",),
    ),
    ComplianceMutant(
        mutant_id="M184",
        module="argus_verify.ledger",
        description="H6 closed-window endpoint regression: ignore inclusive_end in active_relationships_in_window",
        target="            starts_before_end = (r_start <= e_dt) if (s_dt == e_dt or inclusive_end) else (r_start < e_dt)",
        replacement="            starts_before_end = (r_start <= e_dt) if s_dt == e_dt else (r_start < e_dt)",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h1_h3_h6_per_currency_ubo_exempt_unmapped_fx_layering_and_inclusive_end",),
    ),
    ComplianceMutant(
        mutant_id="M185",
        module="argus_verify.server",
        description="H7 /v1/sql/audit DoS regression: drop max column count cap in _build_memory_sqlite_warehouse",
        target="                        if len(col_order) > _MAX_SQL_AUDIT_COLUMNS:",
        replacement="                        if False and len(col_order) > _MAX_SQL_AUDIT_COLUMNS:",
        fast_tests=("tests/test_frontier_closure_d1_d13.py::test_adversarial_h7_h8_m6_sidecar_dos_caps_webcrypto_strictness_and_guard_walk",),
    ),
    # ── v2.1 Three Survival Pillars & 5-Morphism Frontend Mutants (M186–M205) ─
    ComplianceMutant(
        mutant_id="M186",
        module="argus_verify.verifier",
        description="Pillar-1 regression: bypass UNTRUSTED_FREEFORM_PROSE_BLOCKED lock when require_structural_claim_ir=True",
        target="    elif pol.require_structural_claim_ir:",
        replacement="    elif False and pol.require_structural_claim_ir:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar1_claim_ir_proof_tamper_lock_and_strict_schema",),
    ),
    ComplianceMutant(
        mutant_id="M187",
        module="argus_verify.ir_compiler",
        description="Pillar-1 regression: bypass post-compilation narrative section tampering detection in verify_claim_ir_compilation_proof",
        target="    if proposal.sections != recompiled.sections:",
        replacement="    if False and proposal.sections != recompiled.sections:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar1_claim_ir_proof_tamper_lock_and_strict_schema",),
    ),
    ComplianceMutant(
        mutant_id="M188",
        module="argus_verify.ir_compiler",
        description="Pillar-1 regression: bypass ClaimIRCompilationProof digest mismatch rejection in verify_claim_ir_compilation_proof",
        target="    if proposal.claim_ir_proof != expected_self_proof:",
        replacement="    if False and proposal.claim_ir_proof != expected_self_proof:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar1_claim_ir_proof_tamper_lock_and_strict_schema",),
    ),
    ComplianceMutant(
        mutant_id="M189",
        module="argus_verify.ir_compiler",
        description="Pillar-1 grammar regression: drop recursive additionalProperties: false enforcement in build_claim_ir_json_schema",
        target='            out["additionalProperties"] = False',
        replacement='            out["additionalProperties"] = True',
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar1_claim_ir_proof_tamper_lock_and_strict_schema",),
    ),
    ComplianceMutant(
        mutant_id="M190",
        module="argus_verify.ir_compiler",
        description="Pillar-1 regression: bypass ReversalClearanceBinding eligibility check allowing unreversed transfers as cleared",
        target='        if reason != "REVERSED_ORIGINAL_EVENT":',
        replacement='        if False and reason != "REVERSED_ORIGINAL_EVENT":',
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar1_no_threshold_breach_reversal_clearance_and_bundle_offline_proof",),
    ),
    ComplianceMutant(
        mutant_id="M191",
        module="argus_verify.bundle",
        description="Pillar-1 offline audit regression: force claim_ir_status VERIFIED even when CLAIM_IR_COMPILATION_MISMATCH occurred",
        target='        claim_ir_failed = any(v.code == "CLAIM_IR_COMPILATION_MISMATCH" for v in recheck.violations)',
        replacement="        claim_ir_failed = False",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar1_no_threshold_breach_reversal_clearance_and_bundle_offline_proof",),
    ),
    ComplianceMutant(
        mutant_id="M192",
        module="argus_verify.settlement_anchor",
        description="Pillar-2 crypto regression: corrupt Ethereum Keccak-256 0x01 sponge pad to NIST SHA3-256 0x06 pad",
        target="    tail[rem] ^= 0x01",
        replacement="    tail[rem] ^= 0x06",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_keccak256_rlp_and_evm_eip2718_mpt_verifier",),
    ),
    ComplianceMutant(
        mutant_id="M193",
        module="argus_verify.settlement_anchor",
        description="Pillar-2 RLP regression: bypass canonical single-byte RLP encoding rejection",
        target="        if str_len == 1 and payload[0] < 0x80:",
        replacement="        if False and str_len == 1 and payload[0] < 0x80:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_keccak256_rlp_and_evm_eip2718_mpt_verifier",),
    ),
    ComplianceMutant(
        mutant_id="M194",
        module="argus_verify.settlement_anchor",
        description="Pillar-2 EVM MPT regression: accept reverted status=0 EIP-2718 transaction receipts",
        target="    if receipt_status != 1:",
        replacement="    if False and receipt_status != 1:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_keccak256_rlp_and_evm_eip2718_mpt_verifier",),
    ),
    ComplianceMutant(
        mutant_id="M195",
        module="argus_verify.settlement_anchor",
        description="Pillar-2 Fedwire regression: bypass 22-character IMAD/OMAD sequence gap detection",
        target=(
            "        if cursor_seq <= hi:\n"
            "            gap_intervals.append((cursor_seq, hi))\n\n"
            "        window_gap_count = sum(g_hi - g_lo + 1 for g_lo, g_hi in gap_intervals)"
        ),
        replacement=(
            "        if cursor_seq <= hi:\n"
            "            gap_intervals.append((cursor_seq, hi))\n\n"
            "        gap_intervals = []\n"
            "        window_gap_count = 0"
        ),
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_fedwire_pacs004_camt053_four_way_anchor_and_offline_bundle",),
    ),
    ComplianceMutant(
        mutant_id="M196",
        module="argus_verify.settlement_anchor",
        description="Pillar-2 pacs.004 regression: bypass UPSTREAM_EVENT_TYPE_MISLABELED when return lands as TRANSFER",
        target='            if l_tx.event_type != "REVERSAL" or l_tx.related_event_id != ret.original_reference_id or l_tx.status != "POSTED":',
        replacement="            if False:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_fedwire_pacs004_camt053_four_way_anchor_and_offline_bundle",),
    ),
    ComplianceMutant(
        mutant_id="M197",
        module="argus_verify.settlement_anchor",
        description="Pillar-2 4-way ETL regression: bypass UPSTREAM_ETL_ROW_DROPPED when external wire is missing from warehouse",
        target="        wh_row = self.warehouse_index.get(ref_id)\n        if wh_row is None:",
        replacement="        wh_row = self.warehouse_index.get(ref_id)\n        if False and wh_row is None:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_fedwire_pacs004_camt053_four_way_anchor_and_offline_bundle",),
    ),
    ComplianceMutant(
        mutant_id="M198",
        module="argus_verify.bundle",
        description="Pillar-2 offline audit regression: bypass SettlementAnchorCertificate signature verification inside verify_bundle_files",
        target="            if ok_sa and not sa_local_errs:",
        replacement="            if True:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar2_fedwire_pacs004_camt053_four_way_anchor_and_offline_bundle",),
    ),
    ComplianceMutant(
        mutant_id="M199",
        module="argus_verify.verifier",
        description="Pillar-3 F1 regression: apply US postal homonym masking even when US is absent from ledger jurisdictions",
        target='        if "US" in ctx.allowed_geo_codes:\n            geo_scan_block = _mask_us_postal_homonyms(geo_scan_block)',
        replacement="        if True:\n            geo_scan_block = _mask_us_postal_homonyms(geo_scan_block)",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar3_precision_fixes_f1_f2_f3_and_adversarial_controls",),
    ),
    ComplianceMutant(
        mutant_id="M200",
        module="argus_verify.verifier",
        description="Pillar-3 F2 regression: exempt Form 111 SAR even when Saudi Riyal (SAR) is an active ledger currency",
        target='    if occ.currency != "SAR" or "SAR" in ledger_currencies:',
        replacement='    if occ.currency != "SAR":',
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar3_precision_fixes_f1_f2_f3_and_adversarial_controls",),
    ),
    ComplianceMutant(
        mutant_id="M201",
        module="argus_verify.prose_ast",
        description="Pillar-3 F3 regression: permit mixed-script homoglyph spoofing inside ledger-pinned KYC names",
        target="        if has_confusable and _LATIN_OR_DIGIT_RE.search(tok):",
        replacement="        if False and has_confusable and _LATIN_OR_DIGIT_RE.search(tok):",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar3_precision_fixes_f1_f2_f3_and_adversarial_controls",),
    ),
    ComplianceMutant(
        mutant_id="M202",
        module="argus_verify.canary",
        description="Pillar-3 Canary Gate regression: force gate_passed=True ignoring non-zero false rejections or false acceptances",
        target="        gate_passed=(fp == 0 and fn == 0),",
        replacement="        gate_passed=True,",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pillar3_canary_64_case_gate_wilson_ci_replay_and_cli",),
    ),
    ComplianceMutant(
        mutant_id="M203",
        module="argus_verify.ui.view_model",
        description="Layer-6 v2.1 Verdict Lattice regression: ignore failed pi_SETTLE settlement_anchor_status allowing green badge",
        target='        or audit.settlement_anchor_status == "FAILED"',
        replacement="        or False",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_frontend_v21_five_morphism_webcrypto_and_canary_dual_surface",),
    ),
    ComplianceMutant(
        mutant_id="M204",
        module="argus_verify.ui.view_model",
        description="Layer-6 v2.1 Verdict Lattice regression: ignore failed claim_ir_status allowing green badge on tampered ClaimIR",
        target=(
            '        or audit.settlement_anchor_status == "FAILED"\n'
            '        or audit.claim_ir_status == "FAILED"'
        ),
        replacement=(
            '        or audit.settlement_anchor_status == "FAILED"\n'
            "        or False"
        ),
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_frontend_v21_five_morphism_webcrypto_and_canary_dual_surface",),
    ),
    ComplianceMutant(
        mutant_id="M205",
        module="argus_verify.ui.html_renderer",
        description="Layer-6 v2.1 Canary UI SRI regression: strip sha384 integrity pin from inspector.js on /inspector/canary",
        target=(
            '        f\'<script id="argus-canary-data" type="application/json">{embedded_json}</script>\\n\'\n'
            '        f\'<script src="{js_href}" integrity="{esc(js_sri)}" defer></script>\\n\''
        ),
        replacement=(
            '        f\'<script id="argus-canary-data" type="application/json">{embedded_json}</script>\\n\'\n'
            '        f\'<script src="{js_href}" defer></script>\\n\''
        ),
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_frontend_v21_five_morphism_webcrypto_and_canary_dual_surface",),
    ),
    # ── Principal-Engineer Frontier Audit Closure Mutants (M206–M212) ─────────
    ComplianceMutant(
        mutant_id="M206",
        module="argus_verify.settlement_anchor",
        description="F1 pi_SETTLE soundness regression: bypass pacs.008 counterparty & flow-direction binding",
        target=(
            "            if (l_tx.source_account_id, l_tx.target_account_id) != (\n"
            "                p_tx.source_account_id,\n"
            "                p_tx.target_account_id,\n"
            "            ):"
        ),
        replacement="            if False:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pi_settle_counterparty_polarity_multilog_evm_and_dos_bounds",),
    ),
    ComplianceMutant(
        mutant_id="M207",
        module="argus_verify.settlement_anchor",
        description="F1 EVM multi-log regression: silently accept ambiguous multi-Transfer receipt without log_index",
        target="    if proof.log_index is None and len(matched_transfers) > 1:",
        replacement="    if False and proof.log_index is None and len(matched_transfers) > 1:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pi_settle_counterparty_polarity_multilog_evm_and_dos_bounds",),
    ),
    ComplianceMutant(
        mutant_id="M208",
        module="argus_verify.settlement_anchor",
        description="F1 EVM ABI padding regression: allow non-zero upper 12 bytes on indexed ERC-20 address topic",
        target='        if t1[:12] != b"\\x00" * 12 or t2[:12] != b"\\x00" * 12:',
        replacement="        if False:",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_pi_settle_counterparty_polarity_multilog_evm_and_dos_bounds",),
    ),
    ComplianceMutant(
        mutant_id="M209",
        module="argus_verify.proof_envelopes",
        description="F2a structural envelope regression: skip validate_signature_envelope_structure on unkeyed SettlementAnchorCertificate",
        target="    elif cert.signature is not None:\n        ok_struct, struct_err = validate_signature_envelope_structure(",
        replacement="    elif False and cert.signature is not None:\n        ok_struct, struct_err = validate_signature_envelope_structure(",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_stage2_structural_signature_envelopes_and_hybrid_mldsa65_independence",),
    ),
    ComplianceMutant(
        mutant_id="M210",
        module="argus_verify.bundle",
        description="F6 Hybrid PQC independence regression: omit mldsa65_key_id from reviewer independence check in add_approval_to_bundle_zip",
        target="    if isinstance(signer, HybridEd25519MLDSA65Signer):\n        ids.add(signer.ed25519_key_id)\n        ids.add(signer.mldsa65_key_id)",
        replacement="    if isinstance(signer, HybridEd25519MLDSA65Signer):\n        ids.add(signer.ed25519_key_id)",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_stage2_structural_signature_envelopes_and_hybrid_mldsa65_independence",),
    ),
    ComplianceMutant(
        mutant_id="M211",
        module="argus_verify.ui.view_model",
        description="F5 Proof Inspector anti-gaslighting regression: default missing camt.053 conservation flag to CONSERVED instead of BREAK",
        target='        if "internally_balanced" in crow and crow["internally_balanced"] is not None:\n            is_balanced = bool(crow["internally_balanced"])',
        replacement='        if False and "internally_balanced" in crow:\n            is_balanced = bool(crow["internally_balanced"])\n        elif True:\n            is_balanced = True',
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_stage3_proof_inspector_camt053_conservation_waterfall_and_break_flag",),
    ),
    ComplianceMutant(
        mutant_id="M212",
        module="argus_verify.server",
        description="F2b sidecar external cert regression: ignore configured default_sql_pub allowing forged external SQL certs through /v1/verify",
        target="            elif default_sql_pub is not None and isinstance(sp_sig, dict):\n                sp_pub = default_sql_pub",
        replacement="            elif False and default_sql_pub is not None and isinstance(sp_sig, dict):\n                sp_pub = default_sql_pub",
        fast_tests=("tests/test_v21_claim_ir_settlement_canary_ui.py::test_stage4_sidecar_approve_external_cert_keys_and_visible_cli_flags",),
    ),
    # ── v2.2 Frontier Mutants: TMS Intake, MCP Firewall & Signed BTL Governance (M213–M220) ──
    ComplianceMutant(
        mutant_id="M213",
        module="argus_verify.adapters.tms_intake",
        description="v2.2 Bet 1 TMS intake regression: allow binary IEEE-754 JSON floats in vendor/TMS payloads",
        target=(
            "def _reject_json_float(raw: str) -> Any:\n"
            "    raise TMSIntakeError(\n"
            '        f"Binary IEEE-754 JSON float {raw!r} rejected fail-closed: encode exact decimal amounts as strings"\n'
            "    )"
        ),
        replacement="def _reject_json_float(raw: str) -> Any:\n    return raw",
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_tms_intake_fail_closed_floats_dups_tamper_and_ledger_parity",),
    ),
    ComplianceMutant(
        mutant_id="M214",
        module="argus_verify.ledger",
        description="v2.2 Bet 1 ledger parity regression: bypass verify_intake_mapping_certificate allowing tampered IntakeMappingCertificate",
        target=(
            "        ok_im, im_errs = verify_intake_mapping_certificate(cert_obj, self)\n"
            "        if not ok_im:"
        ),
        replacement=(
            "        ok_im, im_errs = verify_intake_mapping_certificate(cert_obj, self)\n"
            "        if False and not ok_im:"
        ),
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_tms_intake_fail_closed_floats_dups_tamper_and_ledger_parity",),
    ),
    ComplianceMutant(
        mutant_id="M215",
        module="argus_verify.mcp_server",
        description="v2.2 Bet 2 MCP firewall regression: allow binary IEEE-754 float literals in JSON-RPC 2.0 payloads",
        target=(
            "def _reject_float_token(raw: str) -> Any:\n"
            "    raise MCPProtocolError(\n"
            "        -32602,\n"
            '        f"Binary IEEE-754 float literal {raw!r} rejected fail-closed: encode exact amounts as strings",\n'
            "    )"
        ),
        replacement="def _reject_float_token(raw: str) -> Any:\n    return raw",
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_sidecar_mcp_http_tms_intake_and_btl_workpaper_endpoints",),
    ),
    ComplianceMutant(
        mutant_id="M216",
        module="argus_verify.mcp_server",
        description="v2.2 Bet 2 31 U.S.C. 5318(g)(2) MCP zero-salt regression: bypass unified confidentiality output firewall",
        target='        assert_zero_privileged_material(obj, path=path, context="MCP output")',
        replacement="        pass",
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_mcp_stdio_subprocess_full_agent_loop_and_float_salt_defenses",),
    ),
    ComplianceMutant(
        mutant_id="M217",
        module="argus_verify.replay",
        description="v2.2 Bet 3 BTL governance gate regression: force btl_gate_passed=True ignoring suppressed historical SARs",
        target="    btl_gate_passed = hist_sar_suppressed == 0",
        replacement="    btl_gate_passed = True",
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_btl_policy_diff_gate_signatures_and_swiss_ledger_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M218",
        module="argus_verify.replay",
        description="v2.2 Bet 3 BTL signature regression: skip verify_any_signature_envelope in verify_btl_governance_report",
        target=(
            "            ok_sig, err_sig = verify_any_signature_envelope(\n"
            "                public_key_pem,\n"
            "                BTL_REPORT_SIG_DOMAIN,\n"
            "                recomputed,\n"
            "                sig,\n"
            "            )"
        ),
        replacement="            ok_sig, err_sig = True, None",
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_btl_policy_diff_gate_signatures_and_swiss_ledger_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M219",
        module="argus_verify.ui.markdown_renderer",
        description="v2.2 Bet 3 OWASP LLM01 BTL Markdown regression: emit raw untrusted case_id/subject_id without 128-bit Spotlighting fence",
        target=(
            "        for item in report.case_transitions:\n"
            "            lines.append(\n"
            '                f"| {_u(item.case_id)} | {_u(item.subject_id)} | `{_c(item.legacy_disposition)}` "'
        ),
        replacement=(
            "        for item in report.case_transitions:\n"
            "            lines.append(\n"
            '                f"| {item.case_id} | {item.subject_id} | `{_c(item.legacy_disposition)}` "'
        ),
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_btl_policy_diff_gate_signatures_and_swiss_ledger_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M220",
        module="argus_verify.ui.html_renderer",
        description="v2.2 Bet 3 BTL HTML SRI regression: strip sha384 integrity pin from inspector.js on BTL governance workpaper",
        target=(
            "            f'<script id=\"argus-btl-data\" type=\"application/json\">{embedded_json}</script>\\n'\n"
            "            f'<script src=\"{js_href}\" integrity=\"{esc(js_sri)}\" defer></script>\\n'"
        ),
        replacement=(
            "            f'<script id=\"argus-btl-data\" type=\"application/json\">{embedded_json}</script>\\n'\n"
            "            f'<script src=\"{js_href}\" defer></script>\\n'"
        ),
        fast_tests=("tests/test_v22_tms_mcp_btl_workpaper.py::test_btl_policy_diff_gate_signatures_and_swiss_ledger_workpaper",),
    ),
    # ── v2.3 Highest-Frontier Mutants: S1-S3 Closure, KMS Split-Custody, 314(b) & Travel Rule (M221–M232) ──
    ComplianceMutant(
        mutant_id="M221",
        module="argus_verify.adapters.tms_intake",
        description="v2.3 S1 temporal non-clairvoyance regression: backdate all TMS ownership valid_from to global earliest timestamp",
        target='        pair_valid_from = owner_pairs[(eid, aid)].isoformat().replace("+00:00", "Z")',
        replacement='        pair_valid_from = min(owner_pairs.values()).isoformat().replace("+00:00", "Z")',
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_s1_tms_per_pair_valid_from_double_posting_signed_cert_and_6morphism_bundle",),
    ),
    ComplianceMutant(
        mutant_id="M222",
        module="argus_verify.bundle",
        description="v2.3 S1 6-Morphism pi_INTAKE regression: ignore failed IntakeMappingCertificate verification in verify_bundle_files",
        target="            if ok_im and not im_local_errs:\n                state.intake_mapping_status = (",
        replacement="            if True or (ok_im and not im_local_errs):\n                state.intake_mapping_status = (",
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_s1_tms_per_pair_valid_from_double_posting_signed_cert_and_6morphism_bundle",),
    ),
    ComplianceMutant(
        mutant_id="M223",
        module="argus_verify.server",
        description="v2.3 S2 MCP 2025-06-18 DNS-rebinding regression: bypass Origin header allowlist allowing foreign browser origins onto /mcp",
        target=(
            '        if origin_headers and (path == "/mcp" or method not in ("GET", "HEAD", "OPTIONS")):\n'
            "            if len(origin_headers) > 1 or not _is_origin_allowed(origin_headers[0], self.allowed_origins):"
        ),
        replacement=(
            '        if False and origin_headers and (path == "/mcp" or method not in ("GET", "HEAD", "OPTIONS")):\n'
            "            if len(origin_headers) > 1 or not _is_origin_allowed(origin_headers[0], self.allowed_origins):"
        ),
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_s2_mcp_2025_06_18_origin_host_dns_rebinding_annotations_and_spotlighting",),
    ),
    ComplianceMutant(
        mutant_id="M224",
        module="argus_verify.replay",
        description="v2.3 S3 BTL STATUTORY_FLOOR gate regression: ignore formal statutory-floor regression when 0 historical SARs suppressed",
        target="    if statutory_floor_regressed:\n        btl_gate_passed = False",
        replacement="    if False and statutory_floor_regressed:\n        btl_gate_passed = False",
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_s3_btl_statutory_floor_typed_hole_z3_concrete_witness_and_near_miss_band",),
    ),
    ComplianceMutant(
        mutant_id="M225",
        module="argus_verify.replay",
        description="v2.3 S3 BTL strict zero-loosening regression: ignore forbid_any_smt_loosening when Z3 proves REGRESSION_DETECTED",
        target='    if forbid_any_smt_loosening and smt_reg_status == "REGRESSION_DETECTED":\n        btl_gate_passed = False',
        replacement='    if False and forbid_any_smt_loosening and smt_reg_status == "REGRESSION_DETECTED":\n        btl_gate_passed = False',
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_s3_btl_statutory_floor_typed_hole_z3_concrete_witness_and_near_miss_band",),
    ),
    ComplianceMutant(
        mutant_id="M226",
        module="argus_verify.replay",
        description="v2.3 S3 Z3-to-concrete BTL witness regression: break exact-oracle verification of synthesized SyntheticBTLStressCase",
        target="    verified_exact = bool(base_eval.escalation_required and not cand_eval.escalation_required)",
        replacement="    verified_exact = False",
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_s3_btl_statutory_floor_typed_hole_z3_concrete_witness_and_near_miss_band",),
    ),
    ComplianceMutant(
        mutant_id="M227",
        module="argus_verify.kms",
        description="v2.3 D2 KMS SSRF/IMDS guard regression: allow requests to cloud metadata 169.254.0.0/16 (IMDSv1/v2 credential theft)",
        target=(
            "    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _IMDS_NET_V4:\n"
            '        return True, f"Cloud metadata/link-local IP {ip_obj} is unconditionally blocked (IMDS SSRF guard)"'
        ),
        replacement=(
            "    if False and isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _IMDS_NET_V4:\n"
            '        return True, f"Cloud metadata/link-local IP {ip_obj} is unconditionally blocked (IMDS SSRF guard)"'
        ),
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_d2_kms_sigv4_akv_enclave_ssrf_and_split_custody_hybrid_pqc_loopback",),
    ),
    ComplianceMutant(
        mutant_id="M228",
        module="argus_verify.kms",
        description="v2.3 D2 FIPS 204 AWS KMS fault-attack regression: skip local ML-DSA-65 signature self-verification in AWSKMSSigner",
        target=(
            "        sig_bytes = base64.b64decode(sig_b64)\n"
            "        _verify_mldsa65_component_bytes(self._public_pem, sig_bytes, transcript, context=context)\n"
            "        return sig_bytes"
        ),
        replacement=(
            "        sig_bytes = base64.b64decode(sig_b64)\n"
            "        return sig_bytes"
        ),
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_d2_kms_sigv4_akv_enclave_ssrf_and_split_custody_hybrid_pqc_loopback",),
    ),
    ComplianceMutant(
        mutant_id="M229",
        module="argus_verify.selective_disclosure",
        description="v2.3 D3 31 U.S.C. 5318(g)(2) tipping-off firewall regression: allow disposition/classification disclosure to SECTION_314B_PARTNER",
        target="    forbidden = sorted(set(reveal_fields) - allowed)\n    if forbidden:",
        replacement="    forbidden = sorted(set(reveal_fields) - allowed)\n    if False and forbidden:",
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_d3_audience_tipping_off_firewall_and_pq_section_314b_protocol",),
    ),
    ComplianceMutant(
        mutant_id="M230",
        module="argus_verify.interbank",
        description="v2.3 D3 FinCEN Section 314(b) recertification regression: accept expired annual Section 314(b) institution certificates",
        target="    if not req_c.is_active_at(inq.issued_at_utc):\n        errors.append(",
        replacement="    if False and not req_c.is_active_at(inq.issued_at_utc):\n        errors.append(",
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_d3_audience_tipping_off_firewall_and_pq_section_314b_protocol",),
    ),
    ComplianceMutant(
        mutant_id="M231",
        module="argus_verify.interbank",
        description="v2.3 D3 31 CFR 1010.410(f) Travel Rule regression: allow pseudonymous or hex-wallet originator names on >= $3,000 transmittals",
        target="        if _is_pseudonymous_or_empty_name(rec.originator_name):\n            violations.append(",
        replacement="        if False and _is_pseudonymous_or_empty_name(rec.originator_name):\n            violations.append(",
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_d3_travel_rule_31_cfr_1010_410f_ivms101_genius_freeze_cli_and_sidecar",),
    ),
    ComplianceMutant(
        mutant_id="M232",
        module="argus_verify.interbank",
        description="v2.3 D3 GENIUS Act Pub. L. 119-27 regression: allow stablecoin USDC/PYUSD transmittals without issuer_freeze_capable=True",
        target=(
            '        if rec.rail in ("STABLECOIN_USDC", "STABLECOIN_PYUSD"):\n'
            "            if rec.issuer_freeze_capable is not True or not rec.sanctions_screened:"
        ),
        replacement=(
            '        if rec.rail in ("STABLECOIN_USDC", "STABLECOIN_PYUSD"):\n'
            "            if False and (rec.issuer_freeze_capable is not True or not rec.sanctions_screened):"
        ),
        fast_tests=("tests/test_v23_kms_interbank_travel_btl_closure.py::test_d3_travel_rule_31_cfr_1010_410f_ivms101_genius_freeze_cli_and_sidecar",),
    ),
    # ── v2.4 Federated Threshold-Witness SCITT Counter-Signing & Verifiable Directory Mutants (M233–M240) ──
    ComplianceMutant(
        mutant_id="M233",
        module="argus_verify.federation",
        description="v2.4 C2SP witness auth regression: bypass verify_signed_tree_head in SCITTWitness.cosign_sth",
        target=(
            "        ok_sth, err_sth = verify_signed_tree_head(new_sth, log_public_key_pem)\n"
            "        if not ok_sth:\n"
            '            raise FederationError(f"SignedTreeHead signature verification failed: {err_sth}")'
        ),
        replacement=(
            "        ok_sth, err_sth = True, None\n"
            "        if not ok_sth:\n"
            '            raise FederationError(f"SignedTreeHead signature verification failed: {err_sth}")'
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_c2sp_checkpoint_cosignature_and_witness_disk_monotonicity_equivocation",),
    ),
    ComplianceMutant(
        mutant_id="M234",
        module="argus_verify.federation",
        description="v2.4 anti-equivocation regression: accept tree_size rollback in SCITTWitness.cosign_sth",
        target=(
            "            if new_sth.tree_size < prior.tree_size:\n"
            "                eq_proof = self._build_equivocation_proof("
        ),
        replacement=(
            "            if False and new_sth.tree_size < prior.tree_size:\n"
            "                eq_proof = self._build_equivocation_proof("
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_c2sp_checkpoint_cosignature_and_witness_disk_monotonicity_equivocation",),
    ),
    ComplianceMutant(
        mutant_id="M235",
        module="argus_verify.federation",
        description="v2.4 RFC 9162 monotonicity regression: bypass verify_consistency_proof in SCITTWitness.cosign_sth",
        target=(
            "            ok_cons, err_cons = verify_consistency_proof(\n"
            "                prior.sth, new_sth, consistency_proof, log_public_key_pem\n"
            "            )\n"
            "            if not ok_cons:"
        ),
        replacement=(
            "            ok_cons, err_cons = True, None\n"
            "            if not ok_cons:"
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_c2sp_checkpoint_cosignature_and_witness_disk_monotonicity_equivocation",),
    ),
    ComplianceMutant(
        mutant_id="M236",
        module="argus_verify.federation",
        description="v2.4 Sybil quorum regression: bypass SPKI component overlap deduplication in verify_witness_quorum",
        target=(
            "        comp_hashes = desc.spki_component_hashes()\n"
            "        if comp_hashes & seen_spki:\n"
            "            errors.append(\n"
            '                f"Sybil key collision detected for witness {cosig.witness_id!r}: overlapping SPKI component"\n'
            "            )\n"
            "            continue"
        ),
        replacement=(
            "        comp_hashes = desc.spki_component_hashes()\n"
            "        if False and (comp_hashes & seen_spki):\n"
            "            errors.append(\n"
            '                f"Sybil key collision detected for witness {cosig.witness_id!r}: overlapping SPKI component"\n'
            "            )\n"
            "            continue"
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_sybil_spki_quorum_pqc_antidowngrade_and_split_custody_witness",),
    ),
    ComplianceMutant(
        mutant_id="M237",
        module="argus_verify.federation",
        description="v2.4 threshold quorum regression: weaken k-of-n quorum gate in verify_witness_quorum to accept 1 witness",
        target=(
            "    if len(counted_ids) < policy.threshold:\n"
            "        errors.append(\n"
            '            f"Under-quorum checkpoint: verified {len(counted_ids)} distinct witnesses, "\n'
            '            f"required >= {policy.threshold} ({policy.policy_id})"\n'
            "        )\n"
            "        return False, counted_ids, errors"
        ),
        replacement=(
            "    if len(counted_ids) < 1:\n"
            "        errors.append(\n"
            '            f"Under-quorum checkpoint: verified {len(counted_ids)} distinct witnesses, "\n'
            '            f"required >= {policy.threshold} ({policy.policy_id})"\n'
            "        )\n"
            "        return False, counted_ids, errors"
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_sybil_spki_quorum_pqc_antidowngrade_and_split_custody_witness",),
    ),
    ComplianceMutant(
        mutant_id="M238",
        module="argus_verify.federation",
        description="v2.4 FinCEN 31 CFR 1010.540(b)(3) revocation regression: allow revoked Section 314(b) participant in verify_federated_314b_exchange",
        target=(
            "    if resp_c.fincen_314b_notice_id in all_revoked:\n"
            "        errors.append(\n"
            '            f"31 CFR 1010.540(b)(3) revocation block: responder notice \'{resp_c.fincen_314b_notice_id}\' "\n'
            '            f"is revoked in quorum-verified directory"\n'
            "        )"
        ),
        replacement=(
            "    if False and resp_c.fincen_314b_notice_id in all_revoked:\n"
            "        errors.append(\n"
            '            f"31 CFR 1010.540(b)(3) revocation block: responder notice \'{resp_c.fincen_314b_notice_id}\' "\n'
            '            f"is revoked in quorum-verified directory"\n'
            "        )"
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_federated_interbank_directory_314b_revocation_and_statutory_floor_drift",),
    ),
    ComplianceMutant(
        mutant_id="M239",
        module="argus_verify.federation",
        description="v2.4 statutory floor anchoring regression: bypass STATUTORY_FLOOR rule digest drift check in verify_federated_statutory_floors",
        target=(
            "    for rule_id, expected_digest in sorted(anchored_rules.items()):\n"
            "        actual_digest = cand_rules.get(str(rule_id))\n"
            "        if actual_digest != str(expected_digest):\n"
            "            errors.append(\n"
            '                f"STATUTORY_FLOOR drift detected on rule \'{rule_id}\': rule deleted, disabled, downgraded, "\n'
            '                f"or modified relative to witness-quorum-anchored floor"\n'
            "            )"
        ),
        replacement=(
            "    for rule_id, expected_digest in sorted(anchored_rules.items()):\n"
            "        actual_digest = cand_rules.get(str(rule_id))\n"
            "        if False and actual_digest != str(expected_digest):\n"
            "            errors.append(\n"
            '                f"STATUTORY_FLOOR drift detected on rule \'{rule_id}\': rule deleted, disabled, downgraded, "\n'
            '                f"or modified relative to witness-quorum-anchored floor"\n'
            "            )"
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_federated_interbank_directory_314b_revocation_and_statutory_floor_drift",),
    ),
    ComplianceMutant(
        mutant_id="M240",
        module="argus_verify.federation",
        description="v2.4 quorum-policy pinning regression: allow rogue self-signed WitnessQuorumPolicy substitution in verify_federated_directory_proof",
        target=(
            "    if expected_quorum_policy is not None:\n"
            "        if obj.quorum_policy.policy_digest() != expected_quorum_policy.policy_digest():\n"
            "            errors.append(\n"
            '                "Quorum policy substitution rejected: proof quorum_policy digest does not match expected_quorum_policy"\n'
            "            )"
        ),
        replacement=(
            "    if False and expected_quorum_policy is not None:\n"
            "        if obj.quorum_policy.policy_digest() != expected_quorum_policy.policy_digest():\n"
            "            errors.append(\n"
            '                "Quorum policy substitution rejected: proof quorum_policy digest does not match expected_quorum_policy"\n'
            "            )"
        ),
        fast_tests=("tests/test_v24_federated_scitt_witness_quorum.py::test_federated_interbank_directory_314b_revocation_and_statutory_floor_drift",),
    ),
    # ── v2.5 Forward-Thinking Frontier Mutants: RFC 9964 ML-DSA-65 COSE, C2SP Tiles, KYA & Drift (M241–M252) ──
    ComplianceMutant(
        mutant_id="M241",
        module="argus_verify.cose_scitt",
        description="v2.5 RFC 9964 COSE anti-downgrade regression: accept classical alg=-8 EdDSA under ML-DSA-65 public key",
        target="    if not allow_pqc_downgrade and _cr.has_mldsa65_public_key(public_key_pem):",
        replacement="    if False and not allow_pqc_downgrade and _cr.has_mldsa65_public_key(public_key_pem):",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_rfc9964_cose_mldsa65_and_anysigner_sth_antidowngrade",),
    ),
    ComplianceMutant(
        mutant_id="M242",
        module="argus_verify.transparency",
        description="v2.5 STH PQC anti-downgrade regression: accept unsigned-envelope classical STH under hybrid/ML-DSA-65 log key",
        target="    if has_mldsa65_public_key(log_public_key_pem):",
        replacement="    if False and has_mldsa65_public_key(log_public_key_pem):",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_rfc9964_cose_mldsa65_and_anysigner_sth_antidowngrade",),
    ),
    ComplianceMutant(
        mutant_id="M243",
        module="argus_verify.federation",
        description="v2.5 C2SP tlog-tiles regression: bypass O(log N) Merkle root reconstruction equality against SignedTreeHead",
        target="    if reconstructed_root is None or reconstructed_root.hex() != manifest.sth.root_hash:",
        replacement="    if False and (reconstructed_root is None or reconstructed_root.hex() != manifest.sth.root_hash):",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_bundle_witness_quorum_6domain_webcrypto_and_c2sp_tiles",),
    ),
    ComplianceMutant(
        mutant_id="M244",
        module="argus_verify.bundle",
        description="v2.5 Bundle witness quorum split-brain regression: skip STH parity check between scitt_quorum.json and scitt_receipt.json",
        target=(
            "            if verified_scitt_sth is not None and (\n"
            "                q_sth.log_id != verified_scitt_sth.log_id\n"
            "                or q_sth.tree_size != verified_scitt_sth.tree_size\n"
            "                or q_sth.root_hash != verified_scitt_sth.root_hash\n"
            "            ):"
        ),
        replacement="            if False and verified_scitt_sth is not None:",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_bundle_witness_quorum_6domain_webcrypto_and_c2sp_tiles",),
    ),
    ComplianceMutant(
        mutant_id="M245",
        module="argus_verify.ui.view_model",
        description="v2.5 Verdict Lattice regression: ignore FAILED/MISSING witness_quorum_status allowing green badge on unquorumed bundle",
        target=(
            '        or audit.scitt_log_status in ("FAILED", "MISSING")\n'
            '        or audit.witness_quorum_status in ("FAILED", "MISSING")\n'
            '        or audit.fincen_xml_status in ("FAILED", "INVALID")'
        ),
        replacement=(
            '        or audit.scitt_log_status in ("FAILED", "MISSING")\n'
            "        or False\n"
            '        or audit.fincen_xml_status in ("FAILED", "INVALID")'
        ),
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_bundle_witness_quorum_6domain_webcrypto_and_c2sp_tiles",),
    ),
    ComplianceMutant(
        mutant_id="M246",
        module="argus_verify.fincen_xml",
        description="v2.5 FinCEN SAR XML 2.0 CVC regression: bypass TRUNCATED_EVM_WALLET_ADDRESS detection in <AccountNumberText>",
        target="                elif _TRUNCATED_EVM_WALLET_RE.fullmatch(acct_num_txt):",
        replacement="                elif False and _TRUNCATED_EVM_WALLET_RE.fullmatch(acct_num_txt):",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_fincen_xml_lossless_cvc_wallet_ip_and_cyber_indicators",),
    ),
    ComplianceMutant(
        mutant_id="M247",
        module="argus_verify.fincen_xml",
        description="v2.5 FinCEN SAR XML 2.0 IPv4 XSD regression: permit prohibited 0.x.x.x first-octet IPv4 address",
        target="    if isinstance(addr, ipaddress.IPv4Address) and int(addr.packed[0]) == 0:",
        replacement="    if False and isinstance(addr, ipaddress.IPv4Address) and int(addr.packed[0]) == 0:",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_fincen_xml_lossless_cvc_wallet_ip_and_cyber_indicators",),
    ),
    ComplianceMutant(
        mutant_id="M248",
        module="argus_verify.interbank",
        description="v2.5 Federal Reserve Fedwire cutover regression: allow retired FEDWIRE_LEGACY rail after 2025-07-14",
        target="        if retired_fedwire_legacy:",
        replacement="        if False and retired_fedwire_legacy:",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_fedwire_cutover_signed_delegation_and_kya_x402_mandate",),
    ),
    ComplianceMutant(
        mutant_id="M249",
        module="argus_verify.verifier",
        description="v2.5 Signed AgentDelegation expiry regression: bypass AGENT_DELEGATION_EXPIRED check in verify_investigation",
        target="            if ref_dt_candidate is not None and ref_dt_candidate > exp_dt:",
        replacement="            if False and ref_dt_candidate is not None and ref_dt_candidate > exp_dt:",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_fedwire_cutover_signed_delegation_and_kya_x402_mandate",),
    ),
    ComplianceMutant(
        mutant_id="M250",
        module="argus_verify.interbank",
        description="v2.5 KYA AgentPaymentMandate regression: bypass rolling-window cumulative cap check allowing x402 micro-smurfing",
        target="        if win_sum > max_cum_dec and not reported_cap_breach:",
        replacement="        if False and win_sum > max_cum_dec and not reported_cap_breach:",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_fedwire_cutover_signed_delegation_and_kya_x402_mandate",),
    ),
    ComplianceMutant(
        mutant_id="M251",
        module="argus_verify.drift",
        description="v2.5 Operational Drift sensor regression: bypass FX_IMPLIED_DEPEG_OR_STALE_RATE stablecoin de-peg check",
        target="        if rel_div > bound:",
        replacement="        if False and rel_div > bound:",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_drift_depeg_near_miss_psi_forecasts_and_security_md_parity",),
    ),
    ComplianceMutant(
        mutant_id="M252",
        module="scripts.generate_sbom",
        description="v2.5 Governance parity regression: disable _validate_security_md_parity allowing stale SECURITY.md AST counts",
        target="        errors.extend(_validate_security_md_parity(repo_root))",
        replacement="        pass",
        fast_tests=("tests/test_v25_pqc_cose_kya_drift_tiles.py::test_v25_drift_depeg_near_miss_psi_forecasts_and_security_md_parity",),
    ),
    # ── v2.6 Continuing-SAR, Longitudinal/CTR, Instant Rails, Fed Drift & MRM Dossier Mutants (M253–M264) ──
    ComplianceMutant(
        mutant_id="M253",
        module="argus_verify.fincen_xml",
        description="v2.6 FinCEN XML 2.0 continuing-SAR regression: allow missing <CumulativeTotalViolationAmountText> when ContinuingActivityReportIndicator=Y",
        target="if cum_txt is None and amt_txt is not None:",
        replacement="if False and cum_txt is None and amt_txt is not None:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_fincen_continuing_sar_xml_and_longitudinal_ctr_prover",),
    ),
    ComplianceMutant(
        mutant_id="M254",
        module="argus_verify.fincen_xml",
        description="v2.6 FinCEN XML 2.0 continuing-SAR regression: allow CumulativeTotalViolationAmountText < TotalSuspiciousAmountText",
        target="if cum_dec < Decimal(amt_txt.strip()):",
        replacement="if False and cum_dec < Decimal(amt_txt.strip()):",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_fincen_continuing_sar_xml_and_longitudinal_ctr_prover",),
    ),
    ComplianceMutant(
        mutant_id="M255",
        module="argus_verify.longitudinal",
        description="v2.6 Longitudinal continuity regression: bypass CONTINUING_SAR_EVENT_DOUBLE_COUNTED detection across prior SAR episodes",
        target="if is_current_sar and double_counted:",
        replacement="if False and is_current_sar and double_counted:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_fincen_continuing_sar_xml_and_longitudinal_ctr_prover",),
    ),
    ComplianceMutant(
        mutant_id="M256",
        module="argus_verify.longitudinal",
        description="v2.6 Longitudinal anti-alert-splitting regression: bypass LONGITUDINAL_SPLIT_EVASION_DETECTED on cross-episode slow-drip dismissal",
        target="if cross_triggered:",
        replacement="if False and cross_triggered:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_fincen_continuing_sar_xml_and_longitudinal_ctr_prover",),
    ),
    ComplianceMutant(
        mutant_id="M257",
        module="argus_verify.longitudinal",
        description="v2.6 31 CFR 1010.311 CTR boundary regression: flip strict > $10,000.00 currency threshold to >= $10,000.00",
        target="ctr_req = day_total > threshold_dec",
        replacement="ctr_req = day_total >= threshold_dec",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_fincen_continuing_sar_xml_and_longitudinal_ctr_prover",),
    ),
    ComplianceMutant(
        mutant_id="M258",
        module="argus_verify.settlement_anchor",
        description="v2.6 Instant-rail finality regression: allow unexecuted/rejected ISO 20022 camt.056 recall to be booked as a ledger REVERSAL",
        target="if matches_recall and (not has_settled_return or recall_rejected_or_pending):",
        replacement="if False and matches_recall:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_instant_rail_camt056_camt029_pacs002_and_new_tms_presets",),
    ),
    ComplianceMutant(
        mutant_id="M259",
        module="argus_verify.settlement_anchor",
        description="v2.6 Instant-rail finality regression: allow pacs.002 RJCT payment to remain booked as POSTED in ledger",
        target='if p2_tx is not None and p2_tx.status == "POSTED":',
        replacement='if False and p2_tx is not None and p2_tx.status == "POSTED":',
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_instant_rail_camt056_camt029_pacs002_and_new_tms_presets",),
    ),
    ComplianceMutant(
        mutant_id="M260",
        module="argus_verify.federation",
        description="v2.6 Post-TMNL privacy regression: bypass k-anonymity cohort floor (<25 subjects or txs) in ZeroPiiDriftTelemetryPayload",
        target="if subj_cnt < min_k_anonymity or tx_cnt < min_k_anonymity:",
        replacement="if False and subj_cnt < min_k_anonymity:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_post_tmnl_zero_pii_federated_drift_consensus",),
    ),
    ComplianceMutant(
        mutant_id="M261",
        module="argus_verify.federation",
        description="v2.6 Post-TMNL zero-PII regression: bypass forbidden PII/SAR key rejection in validate_zero_pii_drift_payload",
        target="if forbidden_hits:",
        replacement="if False and forbidden_hits:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_post_tmnl_zero_pii_federated_drift_consensus",),
    ),
    ComplianceMutant(
        mutant_id="M262",
        module="argus_verify.drift",
        description="v2.6 Federated drift consensus regression: bypass offline witness-quorum verification on peer directory proofs",
        target="if not ok_dp:",
        replacement="if False and not ok_dp:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_post_tmnl_zero_pii_federated_drift_consensus",),
    ),
    ComplianceMutant(
        mutant_id="M263",
        module="argus_verify.dossier",
        description="v2.6 31 U.S.C. 5318(g)(2) tipping-off regression: permit VERIFIED_BUNDLE_ZIP/LONGITUDINAL_CONTINUITY_CERT inside restricted dossier audience",
        target='if is_restricted and art.kind in ("VERIFIED_BUNDLE_ZIP", "LONGITUDINAL_CONTINUITY_CERT"):',
        replacement="if False and is_restricted:",
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_mrm_examination_dossier_audience_redaction_cli_sidecar_mcp_and_canary72",),
    ),
    ComplianceMutant(
        mutant_id="M264",
        module="argus_verify.dossier",
        description="v2.6 SR 11-7 MRM cross-binding regression: bypass BTL candidate_policy_digest == dossier policy_digest check",
        target='if btl_data.get("candidate_policy_digest") != pinned_policy_digest:',
        replacement='if False and btl_data.get("candidate_policy_digest") != pinned_policy_digest:',
        fast_tests=("tests/test_v26_longitudinal_instant_rails_fed_drift_dossier.py::test_v26_mrm_examination_dossier_audience_redaction_cli_sidecar_mcp_and_canary72",),
    ),
    # ── v2.7 Last-Mile Product Closure Mutants (M265–M270) ───────────────────
    ComplianceMutant(
        mutant_id="M265",
        module="argus_verify.bundle",
        description="v2.7 FinCEN BSA E-Filing safety regression: disable default require_approval=True gate in extract_verified_fincen_xml",
        target="    require_approval: bool = True,\n    require_scitt: bool = False,\n    require_witness_quorum: bool = False,\n    require_submission_ready_tin: bool = True,",
        replacement="    require_approval: bool = False,\n    require_scitt: bool = False,\n    require_witness_quorum: bool = False,\n    require_submission_ready_tin: bool = True,",
        fast_tests=("tests/test_v27_last_mile_product_closure.py::test_v27_stage2_fincen_readiness_fail_closed_extract_redacted_and_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M266",
        module="argus_verify.bundle",
        description="v2.7 FinCEN BSA E-Filing safety regression: bypass EFILING_SUBMISSION_READY placeholder-TIN gate in extract_verified_fincen_xml",
        target='    if require_submission_ready_tin and xml_res.filing_readiness != "EFILING_SUBMISSION_READY":',
        replacement='    if False and require_submission_ready_tin and xml_res.filing_readiness != "EFILING_SUBMISSION_READY":',
        fast_tests=("tests/test_v27_last_mile_product_closure.py::test_v27_stage2_fincen_readiness_fail_closed_extract_redacted_and_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M267",
        module="argus_verify.bundle",
        description="v2.7 31 U.S.C. 5318(g)(2) redaction regression: fail to strip salts.json inside export_salt_redacted_bundle_zip",
        target='    redacted_members = {k: v for k, v in members.items() if k != "salts.json"}',
        replacement="    redacted_members = dict(members)",
        fast_tests=("tests/test_v27_last_mile_product_closure.py::test_v27_stage2_fincen_readiness_fail_closed_extract_redacted_and_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M268",
        module="argus_verify.ui.showcase",
        description="v2.7 31 U.S.C. 5318(g)(2) workpaper regression: bypass salt/private-key marker guard in export_bundle_workpaper",
        target="        assert_zero_privileged_text(content, label=label)",
        replacement="        pass",
        fast_tests=("tests/test_v27_last_mile_product_closure.py::test_v27_stage2_fincen_readiness_fail_closed_extract_redacted_and_workpaper",),
    ),
    ComplianceMutant(
        mutant_id="M269",
        module="argus_verify.server",
        description="v2.7 Sidecar instant-rail parity regression: drop camt056_batches wiring in POST /v1/settlement/prove",
        target="                camt056_batches=camt056_list,",
        replacement="                camt056_batches=[],",
        fast_tests=("tests/test_v27_last_mile_product_closure.py::test_v27_stage1_sidecar_instant_rail_settlement_and_intake_sig_parity",),
    ),
    ComplianceMutant(
        mutant_id="M270",
        module="argus_verify.cli",
        description="v2.7 pi_INTAKE provenance regression: drop automatic IntakeMappingCertificate signing on CLI --seal --intake-map",
        target='            else (seal_signer if (args.seal and getattr(args, "intake_map", None)) else None)',
        replacement="            else None",
        fast_tests=("tests/test_v27_last_mile_product_closure.py::test_v27_stage1_signed_intake_cli_sdk_mcp_webcrypto_and_standalone_audit",),
    ),
    # ── v2.8 7-Morphism Frontier Mutants (M271–M282) ─────────────────────────
    ComplianceMutant(
        mutant_id="M271",
        module="argus_verify.queue_completeness",
        description="v2.8 pi_QUEUE completeness regression: bypass UNVERIFIED_ALERT_BYPASS missing-alert check",
        target="        if rec_info is None:",
        replacement="        if False and rec_info is None:",
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage1_pi_queue_completeness_tipping_off_sla_and_dossier",),
    ),
    ComplianceMutant(
        mutant_id="M272",
        module="argus_verify.queue_completeness",
        description="v2.8 pi_QUEUE anti-substitution regression: bypass QUEUE_LEDGER_DIGEST_MISMATCH dummy-ledger check",
        target='            if rec_info["ledger_digest"] != alert.expected_ledger_digest:',
        replacement='            if False and rec_info["ledger_digest"] != alert.expected_ledger_digest:',
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage1_pi_queue_completeness_tipping_off_sla_and_dossier",),
    ),
    ComplianceMutant(
        mutant_id="M273",
        module="argus_verify.queue_completeness",
        description="v2.8 pi_QUEUE 31 U.S.C. 5318(g)(2) regression: bypass QUEUE_PROOF_TIPPING_OFF_LEAK forbidden-field guard",
        target="        if leaked_fields:",
        replacement="        if False and leaked_fields:",
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage1_pi_queue_completeness_tipping_off_sla_and_dossier",),
    ),
    ComplianceMutant(
        mutant_id="M274",
        module="argus_verify.queue_completeness",
        description="v2.8 pi_QUEUE 31 CFR 1020.320(b)(3) regression: bypass STATUTORY_30_DAY_SLA_BREACH clock check",
        target="        if eff_delta > max_delta:",
        replacement="        if False and eff_delta > max_delta:",
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage1_pi_queue_completeness_tipping_off_sla_and_dossier",),
    ),
    ComplianceMutant(
        mutant_id="M275",
        module="argus_verify.trajectory",
        description="v2.8 pi_TRACE anti-rationalization regression: bypass AGENT_RATIONALIZATION_SUPPRESSED_RED_FLAG block",
        target='    if red_flag_steps and proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and not has_independent_mlro_clearance:',
        replacement='    if False and red_flag_steps and proposal.disposition == "AUTO_DISPOSITION_NO_SAR" and not has_independent_mlro_clearance:',
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage2_pi_trace_anti_rationalization_and_faq4_zero_token_no_sar",),
    ),
    ComplianceMutant(
        mutant_id="M276",
        module="argus_verify.trajectory",
        description="v2.8 pi_TRACE TypedHole retention regression: bypass TRACE_TYPED_HOLE_DROPPED check",
        target="    for missing_hid in sorted(required_holes - present_holes):",
        replacement="    for missing_hid in ():",
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage2_pi_trace_anti_rationalization_and_faq4_zero_token_no_sar",),
    ),
    ComplianceMutant(
        mutant_id="M277",
        module="argus_verify.claim_ir",
        description="v2.8 FinCEN FAQ-4 zero-token clearance regression: bypass ClearanceRefutedError fail-closed check",
        target='    if not ver.passed:\n        codes = ", ".join(v.code for v in ver.violations[:5])',
        replacement='    if False and not ver.passed:\n        codes = ", ".join(v.code for v in ver.violations[:5])',
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage2_pi_trace_anti_rationalization_and_faq4_zero_token_no_sar",),
    ),
    ComplianceMutant(
        mutant_id="M278",
        module="argus_verify.reconciliation",
        description="v2.8 OCC 12 CFR Part 15 Form PS-01 regression: bypass DAILY_LIQUIDITY_BELOW_5PCT_FLOOR check",
        target="    if total_daily_liquid < min_liq_amt:",
        replacement="    if False and total_daily_liquid < min_liq_amt:",
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage3_occ_part15_form_ps01_and_dossier_cross_binding",),
    ),
    ComplianceMutant(
        mutant_id="M279",
        module="argus_verify.reconciliation",
        description="v2.8 OCC 12 CFR Part 15 Form PS-01 regression: bypass RESERVE_MATURITY_EXCEEDED_93D T-bill ceiling",
        target='        if h_cls == "US_TREASURY_BILL_93D" and h.days_to_maturity > max_tbill_maturity_days:',
        replacement='        if False and h_cls == "US_TREASURY_BILL_93D" and h.days_to_maturity > max_tbill_maturity_days:',
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage3_occ_part15_form_ps01_and_dossier_cross_binding",),
    ),
    ComplianceMutant(
        mutant_id="M280",
        module="argus_verify.reconciliation",
        description="v2.8 OCC 12 CFR Part 15 Form PS-01 regression: bypass REDEMPTION_SLA_BREACH_2BD 2-business-day par SLA",
        target="        if bdays > max_redemption_business_days:",
        replacement="        if False and bdays > max_redemption_business_days:",
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage3_occ_part15_form_ps01_and_dossier_cross_binding",),
    ),
    ComplianceMutant(
        mutant_id="M281",
        module="argus_verify.goaml_xml",
        description="v2.8 UNODC goAML 5.0 XML security regression: bypass XXE/DTD <!DOCTYPE/<!ENTITY rejection",
        target="        xml_text = decode_safe_xml_text(raw)",
        replacement='        xml_text = raw.decode("utf-8", errors="replace")',
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage4_goaml_eu_amla_xml_extractor_canary80_and_demo_7morphism",),
    ),
    ComplianceMutant(
        mutant_id="M282",
        module="argus_verify.bundle",
        description="v2.8 UNODC goAML 5.0 extraction safety regression: bypass GOAML_SUBMISSION_READY placeholder-rentity gate",
        target='    if require_submission_ready and xml_res.filing_readiness != "GOAML_SUBMISSION_READY":',
        replacement='    if False and require_submission_ready and xml_res.filing_readiness != "GOAML_SUBMISSION_READY":',
        fast_tests=("tests/test_v28_queue_trace_ps01_goaml.py::test_v28_stage4_goaml_eu_amla_xml_extractor_canary80_and_demo_7morphism",),
    ),
    ComplianceMutant(
        mutant_id="M283",
        module="argus_verify.bundle",
        description="Architecture pi_TRACE continuity regression: silently drop embedded agent_trace during resolve_typed_holes_and_reseal",
        target="        embedded_trace = AgentInvestigationTrace.from_dict(raw_agent_trace)",
        replacement="        embedded_trace = None",
        fast_tests=("tests/test_architecture_invariants.py::test_pi_trace_preserved_across_mlro_typed_hole_reseal_and_inspector_8th_domain",),
    ),
    ComplianceMutant(
        mutant_id="M284",
        module="argus_verify.ui.view_model",
        description="Architecture pi_TRACE inspector regression: ignore FAILED agent_trace_status in derive_verdict_lattice",
        target='        or audit.agent_trace_status == "FAILED"',
        replacement='        or (False and audit.agent_trace_status == "FAILED")',
        fast_tests=("tests/test_architecture_invariants.py::test_pi_trace_preserved_across_mlro_typed_hole_reseal_and_inspector_8th_domain",),
    ),
    ComplianceMutant(
        mutant_id="M285",
        module="argus_verify.confidentiality",
        description="Architecture 31 U.S.C. 5318(g)(2) single-authority regression: bypass FORBIDDEN_PRIVILEGED_FIELD_KEYS check",
        target="            if k_norm in FORBIDDEN_PRIVILEGED_FIELD_KEYS:",
        replacement="            if False and k_norm in FORBIDDEN_PRIVILEGED_FIELD_KEYS:",
        fast_tests=("tests/test_architecture_invariants.py::test_single_confidentiality_authority_no_split_guards",),
    ),
    ComplianceMutant(
        mutant_id="M286",
        module="argus_verify.canonical",
        description="ADR-008 cross-OS path boundary regression: disable POSIX NAME_MAX=255 segment length guard in is_plausible_os_path_str",
        target='        if len(segment.encode("utf-8")) > _POSIX_NAME_MAX_BYTES:',
        replacement='        if len(segment.encode("utf-8")) > 1_000_000:',
        fast_tests=("tests/test_per_module_90_closure_and_mcp_pinning.py::test_p2_stratum_s0_cross_os_path_probes_and_four_repaired_consumers",),
    ),
    ComplianceMutant(
        mutant_id="M287",
        module="argus_verify.mcp_server",
        description="ADR-009 OWASP MCP03:2025 regression: ignore loosened inputSchema.additionalProperties in verify_mcp_tool_manifest",
        target='        if not isinstance(schema, Mapping) or schema.get("additionalProperties") is not False:',
        replacement='        if False and (not isinstance(schema, Mapping) or schema.get("additionalProperties") is not False):',
        fast_tests=("tests/test_per_module_90_closure_and_mcp_pinning.py::test_p3_owasp_mcp03_signed_tool_manifest_pinning_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M288",
        module="argus_verify.mcp_server",
        description="ADR-009 OWASP MCP03:2025 regression: bypass canonical/expected tool_manifest_digest pin comparison",
        target="    if pinned_target is not None and computed_digest != pinned_target:",
        replacement="    if False and pinned_target is not None and computed_digest != pinned_target:",
        fast_tests=("tests/test_per_module_90_closure_and_mcp_pinning.py::test_p3_owasp_mcp03_signed_tool_manifest_pinning_and_tamper_rejection",),
    ),
    ComplianceMutant(
        mutant_id="M289",
        module="argus_verify.trust_root",
        description="ADR-011 trust_root role-separation regression: allow lateral key role escalation (e.g. SQL_PROVER signing MLRO_REVIEWER)",
        target="        if required_role not in rec.allowed_roles:",
        replacement="        if False and required_role not in rec.allowed_roles:",
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_trust_root_role_separation_and_sod_enforcement",),
    ),
    ComplianceMutant(
        mutant_id="M290",
        module="argus_verify.trust_root",
        description="ADR-011 trust_root anti-backdating regression: allow revoked key to pass without independent SCITT log timestamp",
        target=(
            "    if revoked_at is not None:\n"
            "        anchor_dt = (\n"
            "            None\n"
            '            if required_role == "WITNESS"\n'
            '            else (witness_dt if required_role == "SCITT_LOG" else scitt_dt)\n'
            "        )\n"
            "        if anchor_dt is None:"
        ),
        replacement=(
            "    if revoked_at is not None:\n"
            "        anchor_dt = (\n"
            "            None\n"
            '            if required_role == "WITNESS"\n'
            '            else (witness_dt if required_role == "SCITT_LOG" else scitt_dt)\n'
            "        )\n"
            "        if False and anchor_dt is None:"
        ),
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_trust_root_scitt_anti_backdating_rotation_and_revocation",),
    ),
    ComplianceMutant(
        mutant_id="M291",
        module="argus_verify.trust_root",
        description="ADR-011 trust_root 1st/2nd-line SoD regression: skip Separation of Duties enforcement during verify_institutional_trust_root",
        target="    if tr.enforce_separation_of_duties:\n        errors.extend(tr.check_separation_of_duties())",
        replacement="    if False and tr.enforce_separation_of_duties:\n        errors.extend(tr.check_separation_of_duties())",
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_trust_root_role_separation_and_sod_enforcement",),
    ),
    ComplianceMutant(
        mutant_id="M292",
        module="argus_verify.queue_completeness",
        description="ADR-012 pi_QUEUE 30-day SLA parking regression: bypass require_finalized_decisions check for unresolved MLRO TypedHoles",
        target='        if require_finalized_decisions:\n            raw_hole_cnt = receipt.get("unresolved_typed_hole_count")',
        replacement='        if False and require_finalized_decisions:\n            raw_hole_cnt = receipt.get("unresolved_typed_hole_count")',
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_pi_queue_blocks_mlro_hole_parking_and_receipt_forgery",),
    ),
    ComplianceMutant(
        mutant_id="M293",
        module="argus_verify.trajectory",
        description="ADR-012 pi_TRACE verification transport regression: bypass TRACE_UPSTREAM_PROOF_SWAP artifact_digest parity check",
        target="        if observed_digest != expected_artifact_digest:\n            violations.append(",
        replacement="        if False and observed_digest != expected_artifact_digest:\n            violations.append(",
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_pi_trace_verification_transport_blocks_upstream_proof_swap",),
    ),
    ComplianceMutant(
        mutant_id="M294",
        module="argus_verify.dossier",
        description="ADR-012 pi_DOSSIER in-memory verification regression: skip VERIFIED_BUNDLE_ZIP audit when dossier_root is None",
        target='        elif art.kind == "VERIFIED_BUNDLE_ZIP":',
        replacement='        elif art.kind == "VERIFIED_BUNDLE_ZIP" and dossier_root is not None:',
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_end_to_end_trust_root_bundle_and_in_memory_dossier_parity",),
    ),
    ComplianceMutant(
        mutant_id="M295",
        module="argus_verify.bundle",
        description="ADR-012 audit_receipt.json hole-count forgery regression: bypass manifest-to-receipt unresolved_typed_hole_count parity check",
        target='            if "unresolved_typed_hole_count" in _rcpt_check:\n                rcpt_holes = _rcpt_check.get("unresolved_typed_hole_count")',
        replacement='            if False and "unresolved_typed_hole_count" in _rcpt_check:\n                rcpt_holes = _rcpt_check.get("unresolved_typed_hole_count")',
        fast_tests=("tests/test_phase2_trust_root_and_transport.py::test_pi_queue_blocks_mlro_hole_parking_and_receipt_forgery",),
    ),
    # ── v2.9 Frontier Engineering Closure Mutants (M296–M310) ────────────────
    ComplianceMutant(
        mutant_id="M296",
        module="argus_verify.canonical",
        description="v2.9 strict JSON parser regression: allow duplicate JSON object keys in loads_strict_json",
        target="        if k in out:\n            raise StrictJsonError(f\"Duplicate JSON object key rejected: {k!r}\")",
        replacement="        if False and k in out:\n            raise StrictJsonError(f\"Duplicate JSON object key rejected: {k!r}\")",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m296_strict_json_duplicate_keys_floats_and_hypothesis_roundtrip",),
    ),
    ComplianceMutant(
        mutant_id="M297",
        module="argus_verify.trust_root",
        description="v2.9 TrustRoot anti-backdating regression: drop causal issued_at_utc lower bound on unanchored key expiry",
        target="    if issued_dt is not None:\n        eff_expiry_dt = issued_dt if eff_expiry_dt is None else max(eff_expiry_dt, issued_dt)",
        replacement="    if False and issued_dt is not None:\n        eff_expiry_dt = issued_dt",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m297_m298_m299_trust_root_causal_floor_rotated_scitt_and_spki_sod",),
    ),
    ComplianceMutant(
        mutant_id="M298",
        module="argus_verify.trust_root",
        description="v2.9 TrustRoot decadal archival regression: break rotated SCITT_LOG archival verification at STH timestamp",
        target="    # Non-revoked key anchored in SCITT (or non-revoked rotated SCITT_LOG evaluated at STH/COSE timestamp):\n    if scitt_dt is not None:",
        replacement="    # Non-revoked key anchored in SCITT (or non-revoked rotated SCITT_LOG evaluated at STH/COSE timestamp):\n    if scitt_dt is not None and required_role != \"SCITT_LOG\":",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m297_m298_m299_trust_root_causal_floor_rotated_scitt_and_spki_sod",),
    ),
    ComplianceMutant(
        mutant_id="M299",
        module="argus_verify.trust_root",
        description="v2.9 TrustRoot SPKI-component SoD regression: check only primary key_id instead of matchable_key_ids()",
        target="        for rec in records:\n            for mkid in rec.matchable_key_ids():\n                if mkid in seen_kids:",
        replacement="        for rec in records:\n            for mkid in (rec.key_id,):\n                if mkid in seen_kids:",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m297_m298_m299_trust_root_causal_floor_rotated_scitt_and_spki_sod",),
    ),
    ComplianceMutant(
        mutant_id="M300",
        module="argus_verify.bundle",
        description="v2.9 TrustRoot fail-closed subproof regression: allow unsigned embedded SQL cert when trust_root governs SQL_PROVER",
        target='            elif sql_certificate is None and trust_root is not None and emb_cert_obj.signature is None:\n                if trust_root.records_for_role("SQL_PROVER"):',
        replacement='            elif sql_certificate is None and trust_root is not None and emb_cert_obj.signature is None:\n                if False and trust_root.records_for_role("SQL_PROVER"):',
        fast_tests=("tests/test_v29_frontier_closure.py::test_m300_bundle_unsigned_subproofs_fail_closed_under_trust_root",),
    ),
    ComplianceMutant(
        mutant_id="M301",
        module="argus_verify.bundle",
        description="v2.9 Two-Tier Cryptographic TypedHole regression: allow resolved TypedHole bundle to verify without approval.json",
        target="    effective_require_approval = (\n        require_approval or (unresolved_hole_count > 0) or (total_typed_hole_count > 0)\n    )",
        replacement="    effective_require_approval = (\n        require_approval or (unresolved_hole_count > 0)\n    )",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m301_two_tier_cryptographic_typed_hole_law",),
    ),
    ComplianceMutant(
        mutant_id="M302",
        module="argus_verify.completeness",
        description="v2.9 Anti-window-truncation regression: disable WINDOW_TRUNCATION_OMISSION check for out-of-window subject activity",
        target="    if window_declared and outside_window_eligible:",
        replacement="    if False and window_declared and outside_window_eligible:",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m302_empty_and_inverted_declared_window_omission_and_floor",),
    ),
    ComplianceMutant(
        mutant_id="M303",
        module="argus_verify.ledger",
        description="v2.9 PAIRED double-entry parity regression: restore early return skipping SQL-to-Ledger amount check for PAIRED rows",
        target="    if has_collapsed_paired:\n        uncollapsed_row_count = sum(2 if tx.posting_leg == \"PAIRED\" else 1 for tx in transactions)",
        replacement="    if has_collapsed_paired:\n        return\n        uncollapsed_row_count = sum(2 if tx.posting_leg == \"PAIRED\" else 1 for tx in transactions)",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m303_paired_double_entry_sql_parity_and_hypothesis_conservation",),
    ),
    ComplianceMutant(
        mutant_id="M304",
        module="argus_verify.queue_completeness",
        description="v2.9 pi_QUEUE SLA anti-backdating regression: evaluate 30-day SLA on self-asserted compiled_at_utc only, ignoring overdue SCITT STH timestamp",
        target="        eff_delta = max(delta_comp, delta_sth)",
        replacement="        eff_delta = delta_comp",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m304_pi_queue_mandatory_compiled_at_and_sth_sla_ceiling",),
    ),
    ComplianceMutant(
        mutant_id="M305",
        module="argus_verify.sql_proof",
        description="v2.9 pi_SQL set-operation regression: allow INTERSECT queries to bypass SQL_SET_INTERSECT_OMISSION fail-closed gate",
        target='    if "EXCEPT" in set_ops or "INTERSECT" in set_ops:',
        replacement='    if "EXCEPT" in set_ops:',
        fast_tests=("tests/test_v29_frontier_closure.py::test_m305_sql_intersect_blocked_and_uri_percent_encoding",),
    ),
    ComplianceMutant(
        mutant_id="M306",
        module="argus_verify.settlement_anchor",
        description="v2.9 pi_SETTLE EVM replay regression: allow one EVM Transfer log to anchor multiple ledger transactions",
        target="        prior_tx_id = seen_evm_receipt_logs.get(evm_receipt_key)\n        if prior_tx_id is not None:",
        replacement="        prior_tx_id = seen_evm_receipt_logs.get(evm_receipt_key)\n        if False and prior_tx_id is not None:",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m306_evm_receipt_replay_and_pacs002_amount_free_anchor",),
    ),
    ComplianceMutant(
        mutant_id="M307",
        module="argus_verify.reconciliation",
        description="v2.9 OCC Part 15 Form PS-01 regression: bypass DUPLICATE_RESERVE_HOLDING_ID double-counting defense",
        target="        if h_id_norm in seen_holding_ids:",
        replacement="        if False and h_id_norm in seen_holding_ids:",
        fast_tests=("tests/test_v29_frontier_closure.py::test_m307_ps01_duplicate_collateral_and_redemption_currency",),
    ),
    ComplianceMutant(
        mutant_id="M308",
        module="argus_verify.canonical",
        description="v2.9 Unified XML security regression: bypass decoded XXE/DTD detection in decode_safe_xml_text (allowing UTF-16/UTF-32/UTF-8 DOCTYPE/ENTITY)",
        target='    if _XML_FORBIDDEN_DTD_RE.search(decoded):',
        replacement='    if False and _XML_FORBIDDEN_DTD_RE.search(decoded):',
        fast_tests=("tests/test_v29_frontier_closure.py::test_m308_utf16_xxe_smuggling_blocked_across_all_xml_parsers",),
    ),
    ComplianceMutant(
        mutant_id="M309",
        module="argus_verify.interbank",
        description="v2.9 Travel Rule FX regression: silently skip unmapped foreign-currency transfers instead of emitting TRAVEL_RULE_UNMAPPED_CURRENCY",
        target='            l_usd = _to_usd_amount(Decimal(tx.amount), tx.currency, fx_rates_to_usd)\n            if l_usd is None:',
        replacement='            l_usd = _to_usd_amount(Decimal(tx.amount), tx.currency, fx_rates_to_usd)\n            if l_usd is None:\n                continue\n            if False:',
        fast_tests=("tests/test_v29_frontier_closure.py::test_m309_travel_rule_foreign_currency_and_314b_responder_tipping_off",),
    ),
    ComplianceMutant(
        mutant_id="M310",
        module="argus_verify.server",
        description="v2.9 Sidecar loopback DNS-rebinding regression: skip Host allowlist enforcement on non-MCP routes",
        target='            if (self.allowed_mcp_hosts or origin_headers or is_loopback_bound or path == "/mcp") and (\n                req_host not in allowed_hosts\n            ):',
        replacement='            if False and req_host not in allowed_hosts:',
        fast_tests=("tests/test_v29_frontier_closure.py::test_m310_sidecar_pqc_log_continuity_host_guard_and_zero_pii_telemetry",),
    ),
    # ── v3.0 System-of-Truth Durability, Idempotency & Concurrency Mutants (M311–M318) ──
    ComplianceMutant(
        mutant_id="M311",
        module="argus_verify.server",
        description="v3.0 HTTP strict-JSON boundary regression: bypass Stratum-S0 loads_strict_json on /v1/* routes (allowing duplicate keys & floats)",
        target="        if is_strict_json_route:\n            raw_body, exceeded_cap, strict_err = await self._buffer_and_validate_strict_json_body(receive)",
        replacement="        if False and is_strict_json_route:\n            raw_body, exceeded_cap, strict_err = await self._buffer_and_validate_strict_json_body(receive)",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m311_sidecar_http_strict_json_blocks_dup_keys_floats_nan_and_nuls",),
    ),
    ComplianceMutant(
        mutant_id="M312",
        module="argus_verify.server",
        description="v3.0 Write-once custodian vault regression: allow silent overwrite of existing <bundle_id>.salts.json destroying leaf #0 salts",
        target=(
            '            raise CustodianSaltConflictError(\n'
            '                f"Write-once custodian salt conflict for bundle_id \'{safe_id}\': refusing to overwrite "'
        ),
        replacement=(
            '            return atomic_write_secret_bytes(final_path, salts_bytes, fsync=True, refuse_overwrite=False)\n'
            '            raise CustodianSaltConflictError(\n'
            '                f"Write-once custodian salt conflict for bundle_id \'{safe_id}\': refusing to overwrite "'
        ),
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m312_write_once_custodian_vault_blocks_retry_salt_clobber_and_preserves_leaf0",),
    ),
    ComplianceMutant(
        mutant_id="M313",
        module="argus_verify.server",
        description="v3.0 Idempotency algebra regression: skip payload-digest conflict detection when reusing Idempotency-Key with divergent payload",
        target="        if prev_digest != req_digest:\n            telemetry.record_idempotency_conflict()",
        replacement="        if False and prev_digest != req_digest:\n            telemetry.record_idempotency_conflict()",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m313_http_and_mcp_idempotency_replay_conflict_restart_and_approval_cas",),
    ),
    ComplianceMutant(
        mutant_id="M314",
        module="argus_verify.federation",
        description="v3.0 Cross-process SCITTWitness split-brain regression: skip cross-process lock & disk reload before evaluating monotonicity",
        target=(
            "        with self._lock, self._cross_process_state_lock():\n"
            "            if self._state_path is not None:\n"
            "                self._load_state_from_disk()\n"
            "            prior = self._states.get(new_sth.log_id)"
        ),
        replacement=(
            "        with self._lock:\n"
            "            prior = self._states.get(new_sth.log_id)"
        ),
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m314_cross_process_scitt_witness_and_jsonl_log_concurrency",),
    ),
    ComplianceMutant(
        mutant_id="M315",
        module="argus_verify.transparency",
        description="v3.0 Anti-equivocation torn-tail recovery regression: bypass expected_sth tree_size equality check allowing silent rollback truncation",
        target="            if len(prefix_hashes) != expected_sth.tree_size:\n                raise TransparencyError(",
        replacement="            if False and len(prefix_hashes) != expected_sth.tree_size:\n                raise TransparencyError(",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m315_jsonl_torn_tail_crash_and_sth_verified_recovery_and_cli",),
    ),
    ComplianceMutant(
        mutant_id="M316",
        module="argus_verify.queue_completeness",
        description="v3.0 pi_QUEUE forged-receipt bypass regression: allow unverified COMPILER signatures when compiler_public_key_pem and trust_root are omitted",
        target="    if compiler_public_key_pem is None and trust_root is None:\n        if not allow_unverified_compiler_signatures:",
        replacement="    if compiler_public_key_pem is None and trust_root is None:\n        if False and not allow_unverified_compiler_signatures:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m316_m317_pi_queue_mandatory_compiler_sig_and_forged_append_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M317",
        module="argus_verify.server",
        description="v3.0 Sidecar transparency append forgery regression: allow unauthenticated argus-audit-receipt-* leaves on POST /v1/transparency/append",
        target='            if str(payload.get("receipt_version") or "").startswith("argus-audit-receipt-"):',
        replacement='            if False and str(payload.get("receipt_version") or "").startswith("argus-audit-receipt-"):',
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m316_m317_pi_queue_mandatory_compiler_sig_and_forged_append_blocked",),
    ),
    ComplianceMutant(
        mutant_id="M318",
        module="argus_verify.server",
        description="v3.0 Sidecar compute backpressure regression: bypass HTTP 503 COMPUTE_BACKPRESSURE gate when compute semaphore is saturated",
        target="            acquired_compute_slot = self._compute_sem.acquire(blocking=False)\n            if not acquired_compute_slot:",
        replacement="            acquired_compute_slot = self._compute_sem.acquire(blocking=False)\n            if False and not acquired_compute_slot:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m318_sidecar_compute_backpressure_503_and_kms_dependency_failure_envelope",),
    ),
    # ── v3.0 Phase-2 Frontier Crash-Convergence, Supersession & Crypto-Shredding Mutants (M319–M326) ──
    ComplianceMutant(
        mutant_id="M319",
        module="argus_verify.server",
        description="v3.0 Crash-convergent WAL regression: skip claim-verified vault salt recovery on post-SCITT crash retry",
        target="            found = _recover_matching_vault_salts(salts_sink_dir, bid, sd_claims)",
        replacement="            found = None",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m319_m320_post_scitt_crash_retry_converges_without_duplicate_leaf",),
    ),
    ComplianceMutant(
        mutant_id="M320",
        module="argus_verify.transparency",
        description="v3.0 Idempotent SCITT recovery regression: bypass deduplicate_identical_leaf causing duplicate ghost leaves on crash retry",
        target="            if deduplicate_identical_leaf:",
        replacement="            if False and deduplicate_identical_leaf:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m319_m320_post_scitt_crash_retry_converges_without_duplicate_leaf",),
    ),
    ComplianceMutant(
        mutant_id="M321",
        module="argus_verify.server",
        description="v3.0 Cross-process journal linearizability regression: skip O(delta) disk tail sync before idempotency lookup",
        target="            self._sync_journal_from_disk_locked()\n            existing = self._entries.get((endpoint, key))",
        replacement="            existing = self._entries.get((endpoint, key))",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m321_multi_worker_idempotency_and_supersession_linearizability",),
    ),
    ComplianceMutant(
        mutant_id="M322",
        module="argus_verify.bundle",
        description="v3.0 Zero-PII SCITT lineage regression: skip audit_receipt.json revision_number parity check against manifest",
        target='            if "revision_number" in _rcpt_check:\n                rcpt_rev = _rcpt_check.get("revision_number")',
        replacement='            if False and "revision_number" in _rcpt_check:\n                rcpt_rev = _rcpt_check.get("revision_number")',
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m322_m323_verifiable_supersession_index_blocks_stale_rev1_offline_and_rotated_append",),
    ),
    ComplianceMutant(
        mutant_id="M323",
        module="argus_verify.bundle",
        description="v3.0 Offline supersession freshness regression: allow stale superseded rev-1 bundle to verify when VerifiableSupersessionIndex is provided",
        target="    # Fail-closed stale revision rejection (M323 target)\n    if succ is not None:",
        replacement="    # Fail-closed stale revision rejection (M323 target)\n    if False and succ is not None:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m322_m323_verifiable_supersession_index_blocks_stale_rev1_offline_and_rotated_append",),
    ),
    ComplianceMutant(
        mutant_id="M324",
        module="argus_verify.selective_disclosure",
        description="v3.0 Transatlantic retention floor regression: allow premature crypto-shredding prior to 5-year BSA/EU AMLR retention_until_utc",
        target="            # Statutory 5-year BSA / EU AMLR retention floor guard (M324 target)\n            if eval_dt < ret_dt:",
        replacement="            # Statutory 5-year BSA / EU AMLR retention floor guard (M324 target)\n            if False and eval_dt < ret_dt:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m324_m325_m326_legal_hold_and_verifiable_crypto_shredding",),
    ),
    ComplianceMutant(
        mutant_id="M325",
        module="argus_verify.selective_disclosure",
        description="v3.0 Signed LegalHold lock regression: allow crypto-shredding custodian salts while an active LegalHoldRecord exists",
        target="            # Active signed LegalHold lock guard (M325 target)\n            if status.active_hold_ids:",
        replacement="            # Active signed LegalHold lock guard (M325 target)\n            if False and status.active_hold_ids:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m324_m325_m326_legal_hold_and_verifiable_crypto_shredding",),
    ),
    ComplianceMutant(
        mutant_id="M326",
        module="argus_verify.selective_disclosure",
        description="v3.0 Anti-clock-manipulation regression: allow future-skewed evaluation_time_utc to shred salts early without simulated clock flag",
        target="        # Anti-clock-manipulation guard (M326 target): forbid future-dated evaluation_time_utc unless simulated clock is explicitly recorded\n        if enforce_wall_clock_floor and not allow_simulated_clock:",
        replacement="        # Anti-clock-manipulation guard (M326 target): forbid future-dated evaluation_time_utc unless simulated clock is explicitly recorded\n        if False and enforce_wall_clock_floor and not allow_simulated_clock:",
        fast_tests=("tests/test_v30_system_of_truth_durability.py::test_m324_m325_m326_legal_hold_and_verifiable_crypto_shredding",),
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

pkg_init = repo_root / Path(*mod_name.split(".")) / "__init__.py"
is_pkg = pkg_init.exists()
mod_path = pkg_init if is_pkg else repo_root / Path(*mod_name.split(".")).with_suffix(".py")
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
            spec = importlib.machinery.ModuleSpec(
                name=fullname,
                loader=_MutatedLoader(),
                origin=str(mod_path),
                is_package=is_pkg,
            )
            spec.has_location = True
            if is_pkg:
                spec.submodule_search_locations = [str(mod_path.parent)]
            return spec
        return None


sys.meta_path.insert(0, _MutatedFinder())

try:
    importlib.import_module(mod_name)
except Exception as exc:
    print(json.dumps({"status": "INCOMPETENT", "detail": f"ImportError in mutant: {type(exc).__name__}: {exc}"}))
    sys.exit(0)

import pytest

base_args = [
    "-q",
    "-x",
    "-p",
    "no:cacheprovider",
    "-p",
    "no:faker",
    "-p",
    "no:anyio",
    "-p",
    "no:asyncio",
    "--no-header",
    "--tb=no",
]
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
    try:
        proc = subprocess.run(
            [sys.executable, "-B", "-c", _WORKER_SCRIPT, payload],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return MutantOutcome(
            mutant_id=mutant.mutant_id,
            module=mutant.module,
            description=mutant.description,
            status="INCOMPETENT",
            detail="Worker timed out after 120s (fast_tests failed to kill mutant and full-suite fallback exceeded timeout)",
            elapsed_s=time.perf_counter() - t0,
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
        description=f"Run the {len(MUTANTS)}-mutant in-memory source-level compliance mutation gate."
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=min(8, max(1, os.cpu_count() or 6)),
        help="Parallel isolated worker count (default: min(8, cpu_count)).",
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
