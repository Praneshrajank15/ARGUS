"""Architectural Fitness & Structural Invariant Suite (`tests/test_architecture_invariants.py`).

Encodes the non-negotiable structural laws of `argus-verify` as fast (`< 3s`), zero-mock,
fail-closed tests that prevent architectural erosion:
  1. Zero-Cycle Stratified DAG (`S0..S6`, 0 Tarjan SCCs > 1, 0 upward runtime imports);
  2. PEP 562 SDK Lazy-Export <-> `TYPE_CHECKING` <-> Module Attribute 3-way bijection & version parity;
  3. Single `31 U.S.C. § 5318(g)(2)` Confidentiality & Secret-Leak Authority (`confidentiality.py`);
  4. End-to-End `pi_TRACE` preservation across MLRO `TypedHole` `rev + 1` resealing, `OfflineAuditReport`,
     `InspectorViewModel` fail-closed lattice, and 8th-domain browser WebCrypto (`inspector.js`);
  5. Cross-Surface Parity (`kernel.py` < 500 LOC, CLI `_cmd_verify` < 200 LOC, Sidecar dynamic routes,
     bounded `MCP` LRU state);
  6. Static 100% Competence of all `scripts/mutation_gate.py` `MUTANTS` (`count == 1` + valid AST);
  7. Governance Documentation, ADR Registry (`ARCHITECTURE.md`), and CI Metric Parity.
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from scripts.pre_commit_guard import MODULE_STRATA, check_architecture_invariants

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_ROOT = REPO_ROOT / "argus_verify"
_PKG_AST_CACHE: dict[Path, tuple[str, ast.Module]] = {}


def _get_pkg_ast_cache() -> dict[Path, tuple[str, ast.Module]]:
    if not _PKG_AST_CACHE:
        for py_file in sorted(PKG_ROOT.rglob("*.py")):
            src = py_file.read_text(encoding="utf-8")
            _PKG_AST_CACHE[py_file] = (src, ast.parse(src, filename=str(py_file)))
    return _PKG_AST_CACHE


def test_zero_runtime_import_cycles_and_strict_strata_dag() -> None:
    """Prove 0 Tarjan SCCs > 1 (top-level + lazy) and 0 upward stratum imports across argus_verify."""
    violations = check_architecture_invariants(REPO_ROOT, preparsed=_get_pkg_ast_cache())
    assert violations == [], f"Architectural DAG/bijection violations: {violations}"
    assert len(MODULE_STRATA) >= 59


def test_sdk_lazy_export_and_type_checking_bijection() -> None:
    """Prove exact bijection between TYPE_CHECKING re-exports, _LAZY_MODULE_EXPORTS, and cold-import purity."""
    import argus_verify
    from argus_verify import _version

    assert argus_verify.__version__ == _version.__version__

    init_path = PKG_ROOT / "__init__.py"
    tree = ast.parse(init_path.read_text(encoding="utf-8"))

    tc_exports: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.unparse(node.test):
            for stmt in node.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.level >= 1:
                    for alias in stmt.names:
                        if alias.asname == alias.name:
                            tc_exports.add(alias.name)

    lazy_map: dict[str, str] = dict(argus_verify._SYMBOL_TO_MODULE)
    primary_fns = set(argus_verify.PRIMARY_SDK_EXPORTS)
    missing_tc = sorted(set(lazy_map) - tc_exports - primary_fns)
    assert missing_tc == [], f"_LAZY_MODULE_EXPORTS symbols missing from TYPE_CHECKING: {missing_tc}"

    orphan_tc = sorted(tc_exports - set(lazy_map) - set(argus_verify.__all__))
    assert orphan_tc == [], f"TYPE_CHECKING symbols missing from _LAZY_MODULE_EXPORTS: {orphan_tc}"

    out = subprocess.check_output(
        [
            sys.executable,
            "-B",
            "-c",
            (
                "import argus_verify; "
                "assert len(argus_verify._EAGER_IMPORTED_SUBMODULES) == 0, argus_verify._EAGER_IMPORTED_SUBMODULES; "
                "import argus_verify.replay; "
                "assert callable(argus_verify.replay); "
                "print('0:OK')"
            ),
        ],
        cwd=str(REPO_ROOT),
        text=True,
    ).strip()
    assert out == "0:OK", f"Cold import / replay callable check failed: {out}"


def test_single_confidentiality_authority_no_split_guards() -> None:
    """Prove 31 U.S.C. 5318(g)(2) salt/key guards are unified in confidentiality.py with zero split tables."""
    from argus_verify.confidentiality import (
        FORBIDDEN_PRIVILEGED_FIELD_KEYS,
        ConfidentialityViolationError,
        assert_zero_privileged_material,
    )

    for key in (
        "salts",
        "salts_bytes",
        "salts_json",
        "salts_b64",
        "salt_b64",
        "salt_hex",
        "claim_tree",
        "private_key",
        "private_key_pem",
        "reviewer_private_key_pem",
        "signing_key_pem",
    ):
        assert key in FORBIDDEN_PRIVILEGED_FIELD_KEYS
        with pytest.raises(ConfidentialityViolationError):
            assert_zero_privileged_material({"nested": {key: "secret"}})

    pem_fixture = "-----BEGIN " + "PRIVATE KEY-----\nAAAA"
    with pytest.raises(ConfidentialityViolationError):
        assert_zero_privileged_material({"blob": pem_fixture})

    offenders: list[str] = []
    for py_file in sorted(PKG_ROOT.rglob("*.py")):
        if py_file.name == "confidentiality.py":
            continue
        src = py_file.read_text(encoding="utf-8")
        if re.search(r"(?m)^_FORBIDDEN_(?:SALT|PUBLIC)_KEYS\b", src):
            offenders.append(py_file.relative_to(REPO_ROOT).as_posix())
    assert offenders == [], f"Ad-hoc salt/key guard tables outside confidentiality.py: {offenders}"


def test_pi_trace_preserved_across_mlro_typed_hole_reseal_and_inspector_8th_domain() -> None:
    """Prove rev=1 -> rev=2 MLRO TypedHole reseal preserves pi_TRACE + fails closed on trace break + 8th WebCrypto."""
    from dataclasses import replace

    from argus_verify.bundle import (
        compile_signed_bundle,
        resolve_typed_holes_and_reseal,
        verify_bundle_zip,
        write_bundle_zip,
    )
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TemporalOwnershipBinding,
        TypedHole,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.federation import SCITTWitness, WitnessQuorumPolicy
    from argus_verify.ledger import CanonicalLedger
    from argus_verify.policy import us_bsa_institutional_policy_pack
    from argus_verify.trajectory import AgentInvestigationTrace, sign_agent_trace
    from argus_verify.transparency import TransparencyLog
    from argus_verify.ui.view_model import build_inspector_view_model_from_zip, derive_verdict_lattice
    from argus_verify.verifier import VerificationPolicy

    comp = Ed25519Signer.generate()
    rev = Ed25519Signer.generate()
    trace_signer = Ed25519Signer.generate()
    log_signer = Ed25519Signer.generate()
    w1 = SCITTWitness("witness-alpha", Ed25519Signer.generate())
    tlog = TransparencyLog("argus-arch-log", log_signer)

    ledger = CanonicalLedger.build(
        namespace="arch_trace_reseal",
        entities=[
            {"id": "ENT-SUBJ", "entity_type": "BUSINESS", "name": "Apex Trade LLC", "country": "US"},
            {"id": "ENT-CP", "entity_type": "BUSINESS", "name": "Meridian Supply Corp", "country": "US"},
        ],
        accounts=[
            {"id": "ACCT-S1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-C1", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {"id": "REL-1", "entity_id": "ENT-SUBJ", "account_id": "ACCT-S1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
            {"id": "REL-2", "entity_id": "ENT-CP", "account_id": "ACCT-C1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        ],
        transactions=[
            {
                "id": "TX-1",
                "event_type": "TRANSFER",
                "source_account_id": "ACCT-S1",
                "target_account_id": "ACCT-C1",
                "amount": "2500.00",
                "currency": "USD",
                "event_at": "2026-06-10T10:00:00Z",
                "posted_at": "2026-06-10T10:01:00Z",
                "payment_format": "Wire",
            }
        ],
    )
    hole = TypedHole(
        hole_id="HOLE-314A-ARCH",
        hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
        required_approver_role="MLRO",
        summary="Off-ledger FinCEN 314(a) law enforcement inquiry matched Apex Trade LLC",
    )
    ir = ClaimIR(
        case_id="CASE-ARCH-TRACE-01",
        subject_id="ENT-SUBJ",
        event_legs=(EventLegBinding(binding_id="B1", section="WHAT", event_id="TX-1"),),
        aggregates=(
            AggregateMetricBinding(
                binding_id="B2",
                section="WHAT",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=("TX-1",),
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="B3",
                section="WHO",
                entity_id="ENT-SUBJ",
                account_id="ACCT-S1",
                at_utc="2026-06-10T10:00:00Z",
            ),
        ),
        typed_holes=(hole,),
        methodology_note="Verified off-ledger 314(a) hole escalation with monotonic pi_TRACE.",
    )
    prop, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["LAW_ENFORCEMENT_REFERRAL"],
        contributors=["agent-investigator"],
    )
    trace = AgentInvestigationTrace.start("sess-arch-1", "CASE-ARCH-TRACE-01", "ENT-SUBJ")
    trace = trace.append_step(
        "PROVISIONAL_TYPED_HOLE",
        status="INFO",
        summary="Opened off-ledger 314(a) hole",
        ledger_digest=ledger.ledger_digest(),
        provisional_hole_ids=("HOLE-314A-ARCH",),
    )
    signed_trace = sign_agent_trace(trace, trace_signer)
    pack = us_bsa_institutional_policy_pack()
    ver_pol = VerificationPolicy(
        bank_policy_pack=pack,
        allow_exact_policy_fallback=True,
        agent_trace=signed_trace,
        agent_trace_public_key_pem=trace_signer.public_key_pem(),
    )
    bundle_v1 = compile_signed_bundle(
        prop,
        ledger,
        comp,
        policy=ver_pol,
        transparency_log=tlog,
    )
    sth = tlog.current_sth()
    assert sth is not None
    cosig = w1.cosign_sth(sth, log_public_key_pem=log_signer.public_key_pem())
    qpol = WitnessQuorumPolicy(policy_id="arch-qpol-1", threshold=1, witnesses=(w1.descriptor(),))

    with tempfile.TemporaryDirectory() as tmp:
        z1 = Path(tmp) / "rev1.zip"
        z2 = Path(tmp) / "rev2.zip"
        write_bundle_zip(bundle_v1, z1, witness_cosignatures=[cosig])

        audit1 = verify_bundle_zip(
            z1,
            compiler_public_key_pem=comp.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            agent_trace_public_key_pem=trace_signer.public_key_pem(),
            witness_quorum_policy=qpol,
            require_approval=False,
        )
        assert audit1.agent_trace_digest == signed_trace.trace_digest
        assert audit1.agent_trace_status == "VERIFIED"

        resealed, _approval = resolve_typed_holes_and_reseal(
            z1,
            z2,
            hole_resolutions={"HOLE-314A-ARCH": "MLRO verified FinCEN 314(a) case file 2026-06-10 and approved filing."},
            reviewer_id="mlro-director-arch",
            reviewer_signer=rev,
            compiler_signer=comp,
            compiler_public_key_pem=comp.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            agent_trace_public_key_pem=trace_signer.public_key_pem(),
            witness_quorum_policy=qpol,
            policy_pack=pack,
            transparency_log=tlog,
        )
        assert (resealed.manifest.get("case") or {}).get("agent_trace") is not None
        assert resealed.signatures.get("agent_trace_digest") == signed_trace.trace_digest
        assert resealed.audit_receipt.get("agent_trace_digest") == signed_trace.trace_digest

        audit2 = verify_bundle_zip(
            z2,
            compiler_public_key_pem=comp.public_key_pem(),
            reviewer_public_key_pem=rev.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            agent_trace_public_key_pem=trace_signer.public_key_pem(),
            require_approval=True,
        )
        assert audit2.verified is True, f"rev=2 audit failed: {audit2.errors}"
        assert audit2.agent_trace_digest == signed_trace.trace_digest
        assert audit2.agent_trace_status == "VERIFIED"

        # Verdict lattice MUST fail closed if agent_trace_status == "FAILED" (kills M284)
        failed_trace_audit = replace(audit2, agent_trace_status="FAILED")
        assert derive_verdict_lattice(failed_trace_audit, unresolved_typed_hole_count=0) == "TAMPERED_OR_FAILED"

        vm = build_inspector_view_model_from_zip(
            z2,
            compiler_public_key_pem=comp.public_key_pem(),
            reviewer_public_key_pem=rev.public_key_pem(),
            log_public_key_pem=log_signer.public_key_pem(),
            agent_trace_public_key_pem=trace_signer.public_key_pem(),
            require_approval=True,
        )
        assert vm.verdict == "VERIFIED_MLRO_APPROVED"
        morphism_ids = [m.morphism_id for m in vm.morphism_chain]
        assert "pi_TRACE" in morphism_ids
        assert vm.webcrypto_envelope.agent_trace_digest == signed_trace.trace_digest
        assert vm.webcrypto_envelope.agent_trace_signature is not None
        assert vm.webcrypto_envelope.agent_trace_public_key_pem is not None

        js_src = (PKG_ROOT / "ui" / "assets" / "inspector.js").read_text(encoding="utf-8")
        assert "argus.agent.trace.sig.v1" in js_src


def test_surface_parity_kernel_budget_dynamic_routes_and_mcp_bounded_sessions() -> None:
    """Prove kernel.py < 500 LOC, _cmd_verify < 200 LOC, dynamic sidecar routes, and bounded MCP LRU."""
    kernel_lines = (PKG_ROOT / "kernel.py").read_text(encoding="utf-8").splitlines()
    assert len(kernel_lines) < 500, f"kernel.py exceeded 500-LOC budget ({len(kernel_lines)} LOC)"

    cli_tree = ast.parse((PKG_ROOT / "cli.py").read_text(encoding="utf-8"))
    cmd_verify = next(n for n in cli_tree.body if isinstance(n, ast.FunctionDef) and n.name == "_cmd_verify")
    assert cmd_verify.end_lineno is not None
    cmd_verify_loc = cmd_verify.end_lineno - cmd_verify.lineno + 1
    assert cmd_verify_loc < 200, f"_cmd_verify regressed above 200-LOC budget ({cmd_verify_loc} LOC)"

    fastapi = pytest.importorskip("fastapi")
    _ = fastapi
    from fastapi.testclient import TestClient

    from argus_verify.mcp_server import ArgusMCPServer
    from argus_verify.server import create_sidecar_app

    app = create_sidecar_app()
    client = TestClient(app)
    resp = client.get("/", headers={"Accept": "application/json"})
    assert resp.status_code == 200
    listed = set(resp.json()["endpoints"])

    live_v1 = {
        f"{method} {route.path}"
        for route in app.routes
        if hasattr(route, "path") and hasattr(route, "methods") and str(route.path).startswith("/v1/")
        for method in sorted(route.methods)
        if method in ("GET", "POST")
    }
    missing = sorted(live_v1 - listed)
    assert missing == [], f"Live /v1 routes missing from GET / endpoints: {missing}"

    openapi = app.openapi()
    vb_props = openapi["components"]["schemas"]["VerifyBundleRequest"]["properties"]
    assert "scitt_quorum_b64" in vb_props
    assert "agent_trace_public_key_pem" in vb_props
    assert "trust_root" in vb_props
    assert "trust_evaluation_time_utc" in vb_props
    pq_props = openapi["components"]["schemas"]["ProveQueueRequest"]["properties"]
    assert "trust_root" in pq_props
    assert "trust_evaluation_time_utc" in pq_props
    dv_props = openapi["components"]["schemas"]["DossierVerifyRequest"]["properties"]
    assert "trust_root" in dv_props
    assert "governance_root_public_key_pem" in dv_props
    v_props = openapi["components"]["schemas"]["VerifyRequest"]["properties"]
    assert "agent_trace" in v_props
    assert "agent_trace_public_key_pem" in v_props

    srv = ArgusMCPServer(max_session_traces=3, max_steps_per_session=2)
    for i in range(5):
        srv.record_session_step(
            f"sess-{i}",
            case_id=f"CASE-{i}",
            subject_id=f"ENT-{i}",
            kind="SQL_AUDIT",
            status="PASSED",
            summary=f"step {i}",
        )
    assert len(srv._session_traces) == 3
    assert srv.get_session_trace("sess-0") is None
    assert srv.get_session_trace("sess-4") is not None

    srv.record_session_step(
        "sess-4",
        case_id="CASE-4",
        subject_id="ENT-4",
        kind="SQL_AUDIT",
        status="PASSED",
        summary="step 2",
    )
    with pytest.raises(ValueError, match="step limit|max_steps"):
        srv.record_session_step(
            "sess-4",
            case_id="CASE-4",
            subject_id="ENT-4",
            kind="SQL_AUDIT",
            status="PASSED",
            summary="step 3 overflow",
        )


def test_all_compliance_mutants_statically_competent() -> None:
    """Fast (< 0.5s) static check proving 100% of MUTANTS hit uniquely and compile cleanly."""
    import bisect

    from scripts.mutation_gate import MUTANTS

    def _compile_mutant_slice(
        src: str,
        lines: list[str],
        line_offsets: list[int],
        top_spans: list[tuple[int, int]],
        target: str,
        replacement: str,
        filename: str,
    ) -> None:
        pos = src.index(target)
        end_pos = pos + len(target)
        start_line = bisect.bisect_right(line_offsets, pos)
        end_line = bisect.bisect_right(line_offsets, max(pos, end_pos - 1))
        lo_line: int | None = None
        hi_line: int | None = None
        for span_start, span_end in top_spans:
            if span_end < start_line:
                continue
            if span_start > end_line:
                break
            lo_line = span_start if lo_line is None else min(lo_line, span_start)
            hi_line = span_end if hi_line is None else max(hi_line, span_end)
        if lo_line is not None and hi_line is not None:
            snippet = "".join(lines[lo_line - 1 : hi_line])
            if target in snippet:
                ast.parse(snippet.replace(target, replacement, 1), filename=filename)
                return
        ast.parse(src.replace(target, replacement, 1), filename=filename)

    # Negative check proving malformed mutated slices reliably raise SyntaxError
    with pytest.raises(SyntaxError):
        _compile_mutant_slice(
            "def ok():\n    return 1\n",
            ["def ok():\n", "    return 1\n"],
            [0, 10],
            [(1, 2)],
            "return 1",
            "return (((",
            "<negative-syntax-probe>",
        )

    seen_ids: set[str] = set()
    failures: list[str] = []
    pkg_cache = _get_pkg_ast_cache()
    parsed_cache: dict[str, tuple[str, list[str], list[int], list[tuple[int, int]]]] = {}

    for m in MUTANTS:
        if m.mutant_id in seen_ids:
            failures.append(f"{m.mutant_id}: duplicate mutant_id")
        seen_ids.add(m.mutant_id)
        mod_path = REPO_ROOT.joinpath(*m.module.split(".")).with_suffix(".py")
        if not mod_path.exists():
            mod_path = REPO_ROOT.joinpath(*m.module.split(".")) / "__init__.py"
        if not mod_path.exists():
            failures.append(f"{m.mutant_id}: module file missing for {m.module}")
            continue
        key = str(mod_path)
        if key not in parsed_cache:
            cached = pkg_cache.get(mod_path)
            if cached is not None:
                src_txt, mod_ast = cached
            else:
                src_txt = mod_path.read_text(encoding="utf-8")
                mod_ast = ast.parse(src_txt, filename=key)
            lines_list = src_txt.splitlines(keepends=True)
            offsets: list[int] = []
            cur_off = 0
            for ln in lines_list:
                offsets.append(cur_off)
                cur_off += len(ln)
            spans: list[tuple[int, int]] = []
            for stmt in mod_ast.body:
                decs = getattr(stmt, "decorator_list", ())
                s_ln = min([stmt.lineno, *(d.lineno for d in decs)])
                e_ln = stmt.end_lineno or stmt.lineno
                spans.append((s_ln, e_ln))
            parsed_cache[key] = (src_txt, lines_list, offsets, spans)
        src, lines_list, offsets, spans = parsed_cache[key]
        hits = src.count(m.target)
        if hits != 1:
            failures.append(f"{m.mutant_id} ({m.module}): target matched {hits} times (expected 1)")
            continue
        try:
            _compile_mutant_slice(src, lines_list, offsets, spans, m.target, m.replacement, key)
        except SyntaxError as exc:
            failures.append(f"{m.mutant_id} ({m.module}): mutated source SyntaxError: {exc}")

    assert failures == [], "Incompetent compliance mutants detected:\n" + "\n".join(failures)
    assert len(MUTANTS) >= 310


def test_phase2_complexity_ceiling_kernel_adoption_and_single_owner_trace_codes() -> None:
    """Enforce ADR-013 & ADR-014: 0 functions >= 600 LOC, 4-surface kernel.py, single-owner trace codes."""
    from scripts.pre_commit_guard import FORBIDDEN_SURFACE_COERCION_HELPERS, MAX_FUNCTION_LOC

    assert MAX_FUNCTION_LOC <= 600

    pkg_cache = _get_pkg_ast_cache()
    over_limit: list[str] = []
    for py_file, (_src, tree) in pkg_cache.items():
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.end_lineno is not None:
                loc = node.end_lineno - node.lineno + 1
                if loc >= MAX_FUNCTION_LOC:
                    over_limit.append(f"{py_file.relative_to(REPO_ROOT).as_posix()}::{node.name}={loc}")
    assert over_limit == [], f"Functions exceeding {MAX_FUNCTION_LOC}-LOC ceiling: {over_limit}"

    for surf_file in ("server.py", "mcp_server.py"):
        _, surf_tree = pkg_cache[PKG_ROOT / surf_file]
        defined = {
            n.name for n in ast.walk(surf_tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        clones = sorted(defined & FORBIDDEN_SURFACE_COERCION_HELPERS)
        assert clones == [], f"Forbidden private coercion clones in {surf_file}: {clones}"

    for surf_file in ("__init__.py", "cli.py", "server.py", "mcp_server.py"):
        surf_src, _ = pkg_cache[PKG_ROOT / surf_file]
        assert ".kernel" in surf_src, f"Surface {surf_file} does not import argus_verify.kernel"

    bundle_src, _ = pkg_cache[PKG_ROOT / "bundle.py"]
    assert "TRAJECTORY_VIOLATION_CODES" in bundle_src
    assert "_trace_viol_codes" not in bundle_src


def test_governance_docs_and_ci_metric_parity() -> None:
    """Prevent stale mutant/journey/member/ADR counts across docs and CI workflows."""
    from scripts.mutation_gate import MUTANTS

    n_mutants = len(MUTANTS)
    e2e_path = REPO_ROOT / "scripts" / "verify_e2e_journeys.py"
    e2e_src = e2e_path.read_text(encoding="utf-8")
    e2e_tree = ast.parse(e2e_src, filename=str(e2e_path))
    n_journeys = sum(
        1
        for node in e2e_tree.body
        if isinstance(node, ast.FunctionDef) and re.match(r"^_journey_j\d+_", node.name)
    )

    arch_md = REPO_ROOT / "ARCHITECTURE.md"
    assert arch_md.is_file(), "ARCHITECTURE.md ADR registry missing"
    arch_text = arch_md.read_text(encoding="utf-8")
    for adr in (
        "ADR-001",
        "ADR-002",
        "ADR-003",
        "ADR-004",
        "ADR-005",
        "ADR-006",
        "ADR-007",
        "ADR-008",
        "ADR-009",
        "ADR-010",
        "ADR-011",
        "ADR-012",
        "ADR-013",
        "ADR-014",
        "ADR-015",
        "ADR-016",
        "ADR-017",
        "ADR-018",
        "ADR-019",
        "ADR-020",
    ):
        assert adr in arch_text, f"{adr} missing from ARCHITECTURE.md"

    claude_text = (REPO_ROOT / "CLAUDE.md").read_text(encoding="utf-8")
    assert len(claude_text.splitlines()) <= 79
    assert f"{n_mutants}/{n_mutants}" in claude_text
    assert f"{n_journeys}/{n_journeys}" in claude_text
    assert "v2.9" in claude_text
    assert "MAX_FUNCTION_LOC < 600" in claude_text
    assert "ARCHITECTURE.md" in claude_text

    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert f"{n_mutants}/{n_mutants}" in readme_text
    assert f"{n_journeys}/{n_journeys}" in readme_text
    assert "v2.9" in readme_text

    fmap_text = (REPO_ROOT / "FEATURE_MAP.md").read_text(encoding="utf-8")
    assert f"{n_mutants}" in fmap_text
    assert f"{n_journeys}/{n_journeys}" in fmap_text
    assert "252/252" not in fmap_text
    assert "270 / 270" not in fmap_text
    assert "23/23" not in fmap_text

    spec_text = (REPO_ROOT / "SPEC.md").read_text(encoding="utf-8")
    assert "11-file allowlist" not in spec_text
    assert f"{n_mutants}" in spec_text
    assert "v2.9" in spec_text

    sec_text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "8-domain" in sec_text
    assert "v2.9" in sec_text

    ci_text = (REPO_ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
    assert f"{n_mutants}-mutant" in ci_text
    assert f"{n_journeys}-journey" in ci_text

    e2e_first = (REPO_ROOT / "scripts" / "verify_e2e_journeys.py").read_text(encoding="utf-8").splitlines()[0]
    assert f"{n_journeys}-Journey" in e2e_first


def test_4dep_core_policy_fallback_across_cli_kernel_and_reseal_without_z3(tmp_path: Path) -> None:
    """Prove 4-dep (z3 absent) works across CLI --policy-pack --seal, 5-line SDK, and rev+1 reseal while keeping --require-smt & low-level VerificationPolicy fail-closed."""
    probe = r"""
import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path

_orig_find_spec = importlib.machinery.PathFinder.find_spec

@classmethod
def _block_z3(cls, fullname, path=None, target=None):
    if fullname == "z3" or fullname.startswith("z3."):
        return None
    return _orig_find_spec(fullname, path, target)

importlib.machinery.PathFinder.find_spec = _block_z3
assert importlib.util.find_spec("z3") is None

import argus_verify
from argus_verify.bundle import (
    compile_signed_bundle,
    resolve_typed_holes_and_reseal,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.claim_ir import (
    AggregateMetricBinding,
    ClaimIR,
    EventLegBinding,
    TemporalOwnershipBinding,
    TypedHole,
    compile_claim_ir_to_proposal,
)
from argus_verify.cli import main as cli_main
from argus_verify.crypto import Ed25519Signer
from argus_verify.demo import materialize_starter_workspace
from argus_verify.ledger import CanonicalLedger
from argus_verify.policy import us_bsa_institutional_policy_pack
from argus_verify.smt_policy import SMTUnavailableError
from argus_verify.verifier import VerificationPolicy, verify_investigation

root = Path(sys.argv[1])
ws = root / "ws"
materialize_starter_workspace(ws)

comp = Ed25519Signer.generate()
mlro = Ed25519Signer.generate()
ckey = root / "comp.pem"
ckey.write_bytes(comp.private_key_pem())
custom_zip = root / "cli_policy_sealed.zip"

# 1. Unified CLI `argus verify --policy-pack ... --seal` MUST succeed in 4-dep core mode (J27 / QUICKSTART)
rc_seal = cli_main([
    "verify",
    "--ledger", str(ws / "unit21_alert.csv"),
    "--intake-map", "auto",
    "--claim-ir", str(ws / "claim_ir.json"),
    "--policy-pack", str(ws / "bank_sop.yaml"),
    "--filing-config", str(ws / "filing_institution.json"),
    "--seal", str(custom_zip),
    "--key", str(ckey),
    "--format", "json",
])
assert rc_seal == 0 and custom_zip.is_file(), f"4-dep CLI --policy-pack --seal failed rc={rc_seal}"

# 2. Explicit `--require-smt` MUST fail closed with rc=2 when z3 is absent
rc_req_smt = cli_main([
    "verify",
    "--ledger", str(ws / "unit21_alert.csv"),
    "--intake-map", "auto",
    "--claim-ir", str(ws / "claim_ir.json"),
    "--policy-pack", str(ws / "bank_sop.yaml"),
    "--require-smt",
    "--format", "json",
])
assert rc_req_smt == 2, f"Expected rc=2 for --require-smt without z3, got {rc_req_smt}"

# 3. 5-line Python SDK `argus_verify.verify` / `argus_verify.seal` with SOP YAML path MUST succeed in 4-dep mode
sdk_res = argus_verify.verify(
    ws / "unit21_alert.csv",
    ws / "claim_ir.json",
    intake_map="auto",
    policy=ws / "bank_sop.yaml",
)
assert sdk_res.passed is True, sdk_res.violations

sdk_zip = root / "sdk_policy_sealed.zip"
argus_verify.seal(
    ws / "unit21_alert.csv",
    ws / "claim_ir.json",
    intake_map="auto",
    policy=ws / "bank_sop.yaml",
    signer=comp,
    out_path=sdk_zip,
)
assert sdk_zip.is_file()

# 4. Locked low-level VerificationPolicy(bank_policy_pack=pack) default MUST remain fail-closed (SMTUnavailableError)
led = CanonicalLedger.build(
    namespace="arch_4dep_reseal",
    entities=[
        {"id": "E1", "entity_type": "BUSINESS", "name": "Alpha LLC", "country": "US"},
        {"id": "E2", "entity_type": "BUSINESS", "name": "Beta Corp", "country": "US"},
    ],
    accounts=[
        {"id": "A1", "account_type": "CHECKING", "currency": "USD"},
        {"id": "A2", "account_type": "CHECKING", "currency": "USD"},
    ],
    relationships=[
        {"id": "R1", "entity_id": "E1", "account_id": "A1", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
        {"id": "R2", "entity_id": "E2", "account_id": "A2", "role": "OWNER", "valid_from": "2024-01-01T00:00:00Z"},
    ],
    transactions=[{
        "id": "T1",
        "event_type": "TRANSFER",
        "source_account_id": "A1",
        "target_account_id": "A2",
        "amount": "2500.00",
        "currency": "USD",
        "event_at": "2026-06-10T10:00:00Z",
        "posted_at": "2026-06-10T10:01:00Z",
    }],
)
hole = TypedHole(
    hole_id="H-4DEP",
    hole_kind="EXTERNAL_LAW_ENFORCEMENT_REFERRAL",
    required_approver_role="MLRO",
    summary="Off-ledger referral verified by MLRO.",
)
ir = ClaimIR(
    case_id="CASE-4DEP-1",
    subject_id="E1",
    event_legs=(EventLegBinding(binding_id="L1", section="WHAT", event_id="T1"),),
    aggregates=(AggregateMetricBinding(binding_id="A1", section="WHAT", metric="SUM_BY_CURRENCY", currency="USD", event_ids=("T1",)),),
    ownerships=(TemporalOwnershipBinding(binding_id="O1", section="WHO", entity_id="E1", account_id="A1", at_utc="2026-06-10T10:00:00Z"),),
    typed_holes=(hole,),
)
prop, _ = compile_claim_ir_to_proposal(
    ir, led, disposition="SAR_ESCALATION_DRAFT", classification="BSA_PRIVILEGED_SAR_DRAFT",
    typologies=["LAW_ENFORCEMENT_REFERRAL"], contributors=["agent-4dep"],
)
pack = us_bsa_institutional_policy_pack()
try:
    verify_investigation(prop, led, policy=VerificationPolicy(bank_policy_pack=pack))
    raise AssertionError("Expected SMTUnavailableError for low-level VerificationPolicy default")
except SMTUnavailableError:
    pass

# 5. MLRO rev+1 TypedHole reseal MUST succeed in 4-dep mode when policy_pack is pinned
b1 = compile_signed_bundle(
    prop, led, comp, policy=VerificationPolicy(bank_policy_pack=pack, allow_exact_policy_fallback=True),
)
z1 = root / "r1.zip"
z2 = root / "r2.zip"
write_bundle_zip(b1, z1)
resealed, _ = resolve_typed_holes_and_reseal(
    z1,
    z2,
    hole_resolutions={"H-4DEP": "MLRO verified off-ledger referral."},
    reviewer_id="mlro-4dep",
    reviewer_signer=mlro,
    compiler_signer=comp,
    policy_pack=pack,
)
assert (resealed.manifest.get("case") or {}).get("revision_number") == 2
rep2 = verify_bundle_zip(z2, compiler_public_key_pem=comp.public_key_pem(), reviewer_public_key_pem=mlro.public_key_pem(), require_approval=True)
assert rep2.verified is True, rep2.errors
assert "z3" not in sys.modules
print("ARCH_4DEP_ALL_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe, str(tmp_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"4-dep core guard failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "ARCH_4DEP_ALL_OK" in proc.stdout


def test_no_bare_json_loads_in_hardened_persistence_and_boundary_modules() -> None:
    """Enforce ADR-015 / ADR-019: zero bare json.loads() calls in authoritative persistence/boundary modules."""
    pkg_cache = _get_pkg_ast_cache()
    guarded_modules = (
        "transparency.py",
        "federation.py",
        "bundle.py",
        "dossier.py",
        "longitudinal.py",
        "replay.py",
        "policy_compiler.py",
        "kms.py",
        "server.py",
    )
    offenders: list[str] = []
    for mod_name in guarded_modules:
        _, tree = pkg_cache[PKG_ROOT / mod_name]
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
                and node.func.attr == "loads"
            ):
                offenders.append(f"argus_verify/{mod_name}:{node.lineno}")
    assert offenders == [], f"Forbidden bare json.loads() in hardened modules (use loads_strict_json): {offenders}"


