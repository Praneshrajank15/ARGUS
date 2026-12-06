"""Layer-4 Zero-Mock Verification Suite: PEP 562 Lazy SDK, 5-Verb CLI, Live Demo, Stdlib Adapter & Hygiene.

NOTE: Keep top-level imports strictly stdlib + `import argus_verify` + `pytest` so
`test_pep562_lazy_import_purity_and_5_line_sdk` falsifies eager-import mutant M92 in-process.
"""
from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest

import argus_verify

REPO_ROOT = Path(__file__).resolve().parent.parent


def _build_structuring_ledger_and_proposal() -> tuple[Any, Any]:
    from argus_verify.claim_ir import (
        AggregateMetricBinding,
        ClaimIR,
        EventLegBinding,
        TemporalOwnershipBinding,
        compile_claim_ir_to_proposal,
    )
    from argus_verify.ledger import CanonicalLedger

    txs = [
        {
            "id": f"TX-L4-0{i}",
            "event_type": "TRANSFER",
            "source_account_id": "ACCT-L4-SRC",
            "target_account_id": "ACCT-L4-DST",
            "amount": "9500.00",
            "currency": "USD",
            "event_at": f"2026-06-20T1{i}:00:00Z",
            "posted_at": f"2026-06-20T1{i}:00:05Z",
            "payment_format": "Wire",
        }
        for i in (1, 2, 3)
    ]
    ledger = CanonicalLedger.build(
        namespace="layer4_test_ledger",
        entities=[
            {"id": "ENT-L4-SUBJ", "entity_type": "BUSINESS", "name": "Layer4 Trading LLC", "country": "US"},
            {"id": "ENT-L4-CP", "entity_type": "BUSINESS", "name": "Layer4 Clearing Ltd", "country": "KY"},
        ],
        accounts=[
            {"id": "ACCT-L4-SRC", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-L4-DST", "account_type": "CHECKING", "currency": "USD"},
        ],
        relationships=[
            {
                "id": "REL-L4-1",
                "entity_id": "ENT-L4-SUBJ",
                "account_id": "ACCT-L4-SRC",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
            {
                "id": "REL-L4-2",
                "entity_id": "ENT-L4-CP",
                "account_id": "ACCT-L4-DST",
                "role": "OWNER",
                "valid_from": "2025-01-01T00:00:00Z",
            },
        ],
        transactions=txs,
    )
    eids = ["TX-L4-01", "TX-L4-02", "TX-L4-03"]
    ir = ClaimIR(
        case_id="CASE-L4-001",
        subject_id="ENT-L4-SUBJ",
        event_legs=tuple(EventLegBinding(binding_id=f"LEG-{i}", event_id=e) for i, e in enumerate(eids, 1)),
        aggregates=(
            AggregateMetricBinding(
                binding_id="AGG-L4-SUM",
                metric="SUM_BY_CURRENCY",
                currency="USD",
                event_ids=tuple(eids),
                claim_id="CLM-L4-SUM",
            ),
        ),
        ownerships=(
            TemporalOwnershipBinding(
                binding_id="OWN-L4-1",
                account_id="ACCT-L4-SRC",
                entity_id="ENT-L4-SUBJ",
                event_id="TX-L4-01",
                claim_id="CLM-L4-OWN",
            ),
        ),
        methodology_note="Deterministic ClaimIR structuring escalation fixture for Layer-4 tests.",
    )
    proposal, _ = compile_claim_ir_to_proposal(
        ir,
        ledger,
        disposition="SAR_ESCALATION_DRAFT",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="layer4-test-ir",
        contributors=["agent-l4-proposer"],
    )
    return ledger, proposal


def test_pep562_lazy_import_purity_and_5_line_sdk(tmp_path: Path) -> None:
    """Verify PEP 562 lazy import purity (<60 ms, 0 eager submodules) and 5-line top-level SDK."""
    # In-process M92 killer: argus_verify/__init__.py must import ZERO argus_verify.* submodules at import time
    assert argus_verify._EAGER_IMPORTED_SUBMODULES == (), (
        f"Eager submodule imports leaked inside argus_verify/__init__.py: {argus_verify._EAGER_IMPORTED_SUBMODULES}"
    )

    # Isolated subprocess cold import measurement (<60 ms, 0 argus_verify.* submodules loaded)
    probe = (
        "import json, sys, time; "
        "t0 = time.perf_counter(); import argus_verify; dt = (time.perf_counter() - t0) * 1000; "
        "subs = sorted(m for m in sys.modules if m.startswith('argus_verify.')); "
        "print(json.dumps({'ms': round(dt, 2), 'subs': subs, 'primary': list(argus_verify.PRIMARY_SDK_EXPORTS)}))"
    )
    proc = subprocess.run([sys.executable, "-B", "-c", probe], capture_output=True, text=True, check=True)
    info = json.loads(proc.stdout.strip())
    assert info["subs"] == [], f"Expected 0 eager argus_verify submodules, got {info['subs']}"
    assert info["ms"] < 60.0, f"Cold import argus_verify took {info['ms']} ms (>= 60 ms budget)"
    assert info["primary"] == ["verify", "audit_sql", "compile_policy", "seal", "replay"]

    # __dir__ and unknown attribute fail-closed
    assert "CanonicalLedger" in dir(argus_verify)
    assert "verify" in dir(argus_verify)
    missing_attr = "NONEXISTENT_SYMBOL_XYZ"
    with pytest.raises(AttributeError):
        _ = getattr(argus_verify, missing_attr)

    # <= 5-line ergonomic SDK roundtrip
    ledger, proposal = _build_structuring_ledger_and_proposal()
    csv_bytes = (
        b"id,amount,currency,event_at\n"
        b"TX-1,9500.00,USD,2026-06-20T10:00:00Z\n"
        b"TX-2,9500.00,USD,2026-06-20T11:00:00Z\n"
    )
    sql_cert = argus_verify.audit_sql("SELECT id, amount, currency, event_at FROM wires ORDER BY id", {"wires": csv_bytes})
    assert sql_cert.status == "VERIFIED" and sql_cert.returned_row_count == 2

    pack_src = argus_verify.us_bsa_institutional_policy_pack().model_dump(mode="json")
    compiled_pol = argus_verify.compile_policy(pack_src, require_smt_audit=False)
    assert compiled_pol.pack.policy_id == "us-bsa-institutional-v1"

    use_pol = compiled_pol.pack if argus_verify.is_smt_available() else None
    rep = argus_verify.verify(ledger, proposal, policy=use_pol)
    assert rep.passed is True

    # Reversed (proposal, ledger) fails closed with crisp TypeError
    with pytest.raises(TypeError, match="CanonicalLedger as first argument"):
        argus_verify.verify(proposal, ledger)

    # File-path inputs & seal() -> .zip
    led_json = tmp_path / "ledger.json"
    prop_json = tmp_path / "proposal.json"
    out_zip = tmp_path / "sdk_sealed.zip"
    led_json.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    prop_json.write_text(proposal.model_dump_json(), encoding="utf-8")

    rep_from_paths = argus_verify.verify(led_json, prop_json, policy=use_pol)
    assert rep_from_paths.passed is True

    bundle = argus_verify.seal(led_json, prop_json, policy=use_pol, out_path=out_zip)
    assert out_zip.exists() and bundle.bundle_id

    # replay() top-level SDK entrypoint (called twice to prove submodule import never shadows callable!)
    cohort_csv = tmp_path / "cohort.csv"
    cohort_csv.write_text(
        "case_id,subject_id,legacy_disposition,cited_event_ids\n"
        "C-SDK-1,ENT-L4-SUBJ,NO_SAR,TX-L4-01;TX-L4-02;TX-L4-03\n",
        encoding="utf-8",
    )
    replay_rep = argus_verify.replay(
        cohort_csv, ledger=led_json, policy=use_pol, replayed_at_utc="2026-06-21T00:00:00Z"
    )
    assert replay_rep.total_cases == 1
    assert replay_rep.counts_by_category["FALSE_DISMISSAL_CAUGHT"] == 1
    replay_rep_2 = argus_verify.replay(
        cohort_csv, ledger=led_json, policy=use_pol, replayed_at_utc="2026-06-21T00:00:00Z"
    )
    assert replay_rep_2.report_digest == replay_rep.report_digest


def test_cli_help_strictly_5_mece_verbs_and_sub_150ms_latency(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify Granola 50% prune: strictly 5 visible MECE verbs in --help and <150 ms latency."""
    from argus_verify.cli import LEGACY_ALIASES, VISIBLE_VERBS, build_parser
    from argus_verify.cli import main as cli_main

    assert VISIBLE_VERBS == ("demo", "verify", "audit-sql", "replay", "serve")
    assert len(LEGACY_ALIASES) == 14

    # In-process fast-path --help check (kills M89 immediately)
    assert cli_main(["--help"]) == 0
    fast_help = capsys.readouterr().out
    assert "{demo,verify,audit-sql,replay,serve}" in fast_help
    for verb in VISIBLE_VERBS:
        assert verb in fast_help
    for legacy in LEGACY_ALIASES:
        assert legacy not in fast_help, f"Legacy alias '{legacy}' leaked into top-level --help"

    # Full argparse build_parser().format_help() must ALSO show strictly 5 verbs
    parser_help = build_parser().format_help()
    assert "{demo,verify,audit-sql,replay,serve}" in parser_help
    for legacy in LEGACY_ALIASES:
        assert legacy not in parser_help, f"Legacy alias '{legacy}' leaked into build_parser() help"

    # Subprocess --help wall-clock latency budget (<150 ms median across 5 runs)
    times_ms: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "argus_verify.cli", "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        times_ms.append((time.perf_counter() - t0) * 1000.0)
        assert "{demo,verify,audit-sql,replay,serve}" in proc.stdout
    median_ms = sorted(times_ms)[2]
    assert median_ms < 150.0, f"python -m argus_verify.cli --help median {median_ms:.2f} ms >= 150 ms (runs={times_ms})"


def test_demo_live_four_morphism_chain_and_cli_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify <=2.0s live 4-Morphism `argus demo` (text & json) plus injected-failure killers M85/M86."""
    from argus_verify.cli import main as cli_main
    from argus_verify.demo import DemoIntegrityError, run_demo

    saved_zip = tmp_path / "demo_out.zip"
    t0 = time.perf_counter()
    report = run_demo(out_bundle_path=saved_zip)
    wall_s = time.perf_counter() - t0

    assert wall_s <= 2.0, f"run_demo exceeded 2.0s budget: {wall_s:.3f}s"
    assert report.all_morphisms_passed is True
    assert report.settlement_stage["etl_drop_status"] == "FAILED"
    assert "UPSTREAM_ETL_ROW_DROPPED" in report.settlement_stage["etl_drop_violation_codes"]
    assert report.settlement_stage["clean_status"] == "VERIFIED"
    assert report.settlement_stage["anchored_event_count"] == 5
    assert report.sql_stage["limit_query_status"] == "FAILED"
    assert "SQL_LIMIT_TRUNCATION" in report.sql_stage["limit_violation_codes"]
    assert report.sql_stage["omitted_rows"] == 3
    assert report.sql_stage["omitted_usd"] == "28500"
    assert report.sql_stage["clean_query_status"] == "VERIFIED"
    assert report.z3_ir_stage["false_dismissal_blocked"] is True
    assert report.z3_ir_stage["defensive_sar_blocked"] is True
    assert "UNGROUNDED_DEFENSIVE_SAR" in report.z3_ir_stage["defensive_sar_codes"]
    assert report.z3_ir_stage["unresolved_hole_blocked"] is True
    assert "UNRESOLVED_TYPED_HOLE_BLOCKS_AUTO_DISMISSAL" in report.z3_ir_stage["unresolved_hole_codes"]
    assert report.z3_ir_stage["typed_hole_verified"] is True
    assert report.z3_ir_stage["claim_ir_grounded_passed"] is True
    assert report.cose_stage["settlement_anchor_status"] == "VERIFIED"
    assert report.cose_stage["scitt_log_status"] == "VERIFIED"
    assert report.cose_stage["sql_proof_status"] == "VERIFIED"
    assert report.cose_stage["fincen_xml_status"] == "VERIFIED"
    assert report.cose_stage["cose_receipt_bytes"] > 100
    assert report.cose_stage["smuggled_payload_rejected"] is True
    assert saved_zip.exists()
    if report.smt_available:
        assert report.cose_stage["policy_status"] == "VERIFIED"

    # CLI `demo` in both text and --format json modes
    assert cli_main(["demo"]) == 0
    txt_out = capsys.readouterr().out
    assert "ALL 7 MORPHISMS VERIFIED LIVE" in txt_out
    assert "pi_INTAKE" in txt_out
    assert "pi_SETTLE" in txt_out
    assert "TypedHole [MLRO]" in txt_out

    assert cli_main(["demo", "--format", "json"]) == 0
    js_out = json.loads(capsys.readouterr().out)
    assert js_out["all_morphisms_passed"] is True
    assert js_out["stages"]["pi_settle"]["clean_status"] == "VERIFIED"
    assert js_out["stages"]["pi_sql"]["omitted_rows"] == 3
    assert js_out["stages"]["pi_z3_and_ir"]["typed_hole_verified"] is True
    assert js_out["stages"]["pi_cose"]["settlement_anchor_status"] == "VERIFIED"
    assert js_out["stages"]["pi_cose"]["fincen_xml_status"] == "VERIFIED"
    assert js_out["stages"]["pi_cose"]["smuggled_payload_rejected"] is True

    # Injected-failure tests killing M85 (SQL truncation), M86 (smuggled payload), M99 (defensive SAR) & pi_SETTLE drop
    with pytest.raises(DemoIntegrityError, match="pi_SETTLE"):
        run_demo(inject_etl_drop=False)
    with pytest.raises(DemoIntegrityError, match="LIMIT 2 truncation"):
        run_demo(
            trunc_sql_override=(
                "SELECT id, source_account_id, target_account_id, amount, currency, event_at, posted_at "
                "FROM transactions ORDER BY id ASC"
            )
        )

    with pytest.raises(DemoIntegrityError, match="defensive SAR"):
        run_demo(defensive_sar_disposition_override="AUTO_DISPOSITION_NO_SAR")

    with pytest.raises(DemoIntegrityError, match="unsigned_payload.exe"):
        run_demo(inject_smuggled_member=False)


def test_demo_runs_cleanly_in_z3_blocked_4dep_core_subprocess() -> None:
    """Verify `argus demo` succeeds <=2.0s in strict 4-dep mode when `z3` is not installed."""
    script = r"""
import json, sys, time

class _BlockZ3:
    def find_spec(self, fullname, path, target=None):
        if fullname == "z3" or fullname.startswith("z3."):
            raise ModuleNotFoundError("No module named 'z3' (blocked for 4-dep demo test)")
        return None

sys.meta_path.insert(0, _BlockZ3())

from argus_verify.demo import run_demo

t0 = time.perf_counter()
rep = run_demo()
dt = time.perf_counter() - t0
assert "z3" not in sys.modules
assert rep.all_morphisms_passed is True
assert rep.smt_available is False
assert rep.policy_engine == "CORE_4DEP_EXACT_LATTICE"
assert rep.z3_ir_stage["typed_hole_verified"] is True
assert rep.cose_stage["policy_status"] == "VERIFIED_EXACT_LATTICE_4DEP"
assert rep.cose_stage["scitt_log_status"] == "VERIFIED"
assert rep.cose_stage["fincen_xml_status"] == "VERIFIED"
assert rep.cose_stage["smuggled_payload_rejected"] is True
assert dt <= 2.0, f"4-dep demo took {dt:.3f}s"
print(json.dumps({"ok": True, "elapsed_s": round(dt, 3)}))
"""
    proc = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert json.loads(proc.stdout.strip())["ok"] is True


def test_cli_5_mece_verbs_json_and_fail_closed_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `verify`, `audit-sql`, and `replay` MECE verbs, --format json/text, and fail-closed rc=1/2."""
    from argus_verify.cli import main as cli_main
    from argus_verify.crypto import Ed25519Signer
    from argus_verify.replay import export_mlro_override_fixture, load_historical_cohort_csv, replay_historical_cohort
    from argus_verify.smt_policy import is_smt_available
    from tests.test_iso20022_and_fbo_reconciliation import CAMT053_BALANCED, PACS008_SAMPLE

    ledger, proposal = _build_structuring_ledger_and_proposal()
    led_path = tmp_path / "ledger.json"
    prop_path = tmp_path / "proposal.json"
    bad_prop_path = tmp_path / "bad_proposal.json"
    led_path.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    prop_path.write_text(proposal.model_dump_json(), encoding="utf-8")

    bad_prop = proposal.model_copy(deep=True)
    bad_prop.disposition = "AUTO_DISPOSITION_NO_SAR"
    bad_prop_path.write_text(bad_prop.model_dump_json(), encoding="utf-8")

    # 1. `argus verify` proposal pass (rc=0) & fail-closed (rc=1, kills M88)
    assert cli_main(["verify", "--ledger", str(led_path), "--proposal", str(prop_path), "--format", "json"]) == 0
    v_ok = json.loads(capsys.readouterr().out)
    assert v_ok["passed"] is True

    assert cli_main(["verify", "--ledger", str(led_path), "--proposal", str(bad_prop_path), "--format", "json"]) == 1
    v_bad = json.loads(capsys.readouterr().out)
    assert v_bad["passed"] is False

    assert cli_main(["verify", "--ledger", str(led_path), "--proposal", str(prop_path), "--format", "text"]) == 0
    assert "VERIFIED" in capsys.readouterr().out

    # Missing/ambiguous targets -> rc=2
    assert cli_main(["verify"]) == 2
    capsys.readouterr()
    assert cli_main(["verify", "--ledger", str(led_path)]) == 2
    capsys.readouterr()

    # 2. `argus verify --seal` -> hardened bundle + `argus verify --bundle`
    keys_dir = tmp_path / "keys"
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "comp"]) == 0
    capsys.readouterr()

    sealed_zip = tmp_path / "sealed.zip"
    assert cli_main([
        "verify", "--ledger", str(led_path), "--proposal", str(prop_path),
        "--seal", str(sealed_zip), "--key", str(keys_dir / "comp.pem"),
    ]) == 0
    seal_json = json.loads(capsys.readouterr().out)
    assert seal_json["status"] == "COMPILED_AND_SIGNED"

    # Fail-closed sealing on bad proposal -> rc=1
    assert cli_main([
        "verify", "--ledger", str(led_path), "--proposal", str(bad_prop_path),
        "--seal", str(tmp_path / "nope.zip"), "--ephemeral-key",
    ]) == 1
    capsys.readouterr()

    # Verify sealed bundle offline
    assert cli_main([
        "verify", "--bundle", str(sealed_zip), "--compiler-pub", str(keys_dir / "comp.pub.pem"),
    ]) == 0
    vb_ok = json.loads(capsys.readouterr().out)
    assert vb_ok["verified"] is True

    # Verify FinCEN XML extracted from sealed bundle
    fincen_path = tmp_path / "sar.xml"
    with zipfile.ZipFile(sealed_zip, "r") as zf:
        fincen_path.write_bytes(zf.read("fincen_sar.xml"))
    assert cli_main(["verify", "--fincen-xml", str(fincen_path)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    # Verify selective disclosure proof
    sd_path = tmp_path / "sd.json"
    assert cli_main(["disclose", "--bundle", str(sealed_zip), "--fields", "disposition,verification_status", "--out", str(sd_path)]) == 0
    capsys.readouterr()
    assert cli_main(["verify", "--disclosure-proof", str(sd_path)]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # Verify FBO / GENIUS 1:1 reserve mode
    camt_path = tmp_path / "camt.xml"
    pacs_path = tmp_path / "pacs.xml"
    owners_path = tmp_path / "owners.json"
    camt_path.write_bytes(CAMT053_BALANCED)
    pacs_path.write_bytes(PACS008_SAMPLE)
    owners_path.write_text(
        json.dumps([
            {"owner_id": "C1", "account_id": "S1", "currency": "USD", "balance": "75000.25"},
            {"owner_id": "C2", "account_id": "S2", "currency": "USD", "balance": "44999.75"},
        ]),
        encoding="utf-8",
    )
    assert cli_main([
        "verify", "--camt053", str(camt_path), "--owners", str(owners_path),
        "--pacs008", str(pacs_path), "--regulatory-profile", "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    ]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "RECONCILED"

    # Policy check via `argus verify --policy-pack` (when Z3 installed)
    if is_smt_available():
        pack_path = tmp_path / "pack.json"
        pack_path.write_text(argus_verify.us_bsa_institutional_policy_pack().model_dump_json(), encoding="utf-8")
        assert cli_main(["verify", "--policy-pack", str(pack_path)]) == 0
        assert json.loads(capsys.readouterr().out)["static_audit"]["passed"] is True

    # 3. `argus audit-sql` pass (rc=0) & LIMIT 2 fail-closed (rc=1, kills M87)
    wh_csv = tmp_path / "transactions.csv"
    wh_csv.write_text(
        "id,amount,currency,event_at\n"
        "TX1,400.00,USD,2026-06-20T09:00:00Z\n"
        "TX2,9500.00,USD,2026-06-20T10:00:00Z\n"
        "TX3,9500.00,USD,2026-06-20T11:00:00Z\n"
        "TX4,9500.00,USD,2026-06-20T12:00:00Z\n",
        encoding="utf-8",
    )
    cert_out = tmp_path / "sql_cert.json"
    assert cli_main([
        "audit-sql",
        "--sql", "SELECT id, amount, currency, event_at FROM transactions ORDER BY id ASC",
        "--warehouse", str(wh_csv),
        "--out", str(cert_out),
    ]) == 0
    sql_ok = json.loads(capsys.readouterr().out)
    assert sql_ok["status"] == "VERIFIED" and cert_out.exists()

    assert cli_main([
        "audit-sql",
        "--sql", "SELECT id, amount, currency, event_at FROM transactions ORDER BY id ASC LIMIT 1",
        "--warehouse", str(wh_csv),
    ]) == 1
    sql_bad = json.loads(capsys.readouterr().out)
    assert sql_bad["status"] == "FAILED" and sql_bad["omitted_row_count"] == 3

    # Directory warehouse + invalid args (rc=2)
    assert cli_main(["audit-sql", "--warehouse", str(wh_csv)]) == 2
    capsys.readouterr()

    # 4. `argus replay` cohort shadow audit (fail-closed rc=1 vs --allow-divergences rc=0) + override fixtures
    cohort_csv = tmp_path / "cohort.csv"
    cohort_csv.write_text(
        "case_id,subject_id,legacy_disposition,cited_event_ids,legacy_analyst_id\n"
        "CASE-R1,ENT-L4-SUBJ,NO_SAR,TX-L4-01;TX-L4-02;TX-L4-03,analyst-old-1\n",
        encoding="utf-8",
    )
    rep_out = tmp_path / "replay_report.json"
    assert cli_main([
        "replay", "--cohort", str(cohort_csv), "--ledger", str(led_path), "--out", str(rep_out),
    ]) == 1
    r1 = json.loads(capsys.readouterr().out)
    assert r1["divergence_count"] == 1 and rep_out.exists()

    assert cli_main([
        "replay", "--cohort", str(cohort_csv), "--ledger", str(led_path), "--allow-divergences", "--format", "text",
    ]) == 0
    assert "REPLAY 1 case(s)" in capsys.readouterr().out

    # Export a signed MLROOverrideFixture and execute it via `argus replay --override-fixtures`
    mlro_signer = Ed25519Signer.generate()
    mlro_pub_path = tmp_path / "mlro.pub.pem"
    mlro_pub_path.write_bytes(mlro_signer.public_key_pem())
    cohort_rep = replay_historical_cohort(load_historical_cohort_csv(cohort_csv), default_ledger=ledger)
    fx_path = tmp_path / "override_fx.json"
    export_mlro_override_fixture(
        cohort_rep.case_outcomes[0],
        ledger,
        mlro_id="mlro-senior-7",
        override_disposition="FILE_SAR",
        rationale="MLRO confirms USD 28,500 structuring escalation precedent for CI.",
        mlro_signer=mlro_signer,
        output_path=fx_path,
    )
    assert cli_main([
        "replay", "--override-fixtures", str(fx_path),
        "--mlro-pub", str(mlro_pub_path), "--require-signed",
    ]) == 0
    ov_json = json.loads(capsys.readouterr().out)
    assert ov_json["passed"] is True and ov_json["passed_count"] == 1


class _LoopbackLLMServer:
    """Real stdlib ThreadingHTTPServer on 127.0.0.1:0 for zero-mock urllib adapter tests."""

    def __init__(self, routes: dict[str, tuple[int, bytes, float]]) -> None:
        self.routes = routes
        self.captured: list[dict[str, Any]] = []
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                parent.captured.append({
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": json.loads(body) if body else {},
                })
                status, payload, delay_s = parent.routes.get(
                    self.path, (404, b'{"error":"not found"}', 0.0)
                )
                if delay_s > 0:
                    time.sleep(delay_s)
                if status == 299:
                    # Slowloris trickle response: sends 10 small chunks sleeping 0.04s each (~0.40s wall)
                    parts = [b'{"choices":[{"message":{"content":"'] + [b"a"] * 10 + [b'"}}]}']
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(sum(len(p) for p in parts)))
                    self.end_headers()
                    for part in parts:
                        try:
                            self.wfile.write(part)
                            self.wfile.flush()
                        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                            return
                        time.sleep(0.04)
                    return
                if status in (301, 302, 307):
                    self.send_response(status)
                    self.send_header("Location", payload.decode("utf-8"))
                    self.end_headers()
                    return
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> _LoopbackLLMServer:
        self._thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


def test_llm_adapter_real_loopback_http_all_four_providers_and_callable() -> None:
    """Verify OpenAI, Anthropic, Gemini, Ollama over real loopback HTTP sockets + Callable repair loop."""
    from argus_verify.llm_adapter import (
        AnthropicAdapter,
        CallableProposerAdapter,
        GeminiAdapter,
        OllamaAdapter,
        OpenAICompatibleAdapter,
        ProposerAdapter,
        propose_with_repair,
    )
    from argus_verify.proposer import SumByCurrencyClaim
    from argus_verify.repair import apply_deterministic_repair_directives

    ledger, clean = _build_structuring_ledger_and_proposal()
    clean_json_str = clean.model_dump_json()
    fenced_json_str = f"Here is the investigation JSON:\n```json\n{clean_json_str}\n```"

    routes = {
        "/v1/chat/completions": (
            200,
            json.dumps({"choices": [{"message": {"content": fenced_json_str}}]}).encode("utf-8"),
            0.0,
        ),
        "/v1/messages": (
            200,
            json.dumps({"content": [{"type": "text", "text": clean_json_str}]}).encode("utf-8"),
            0.0,
        ),
        "/v1beta/models/gemini-2.5-flash:generateContent": (
            200,
            json.dumps({"candidates": [{"content": {"parts": [{"text": clean_json_str}]}}]}).encode("utf-8"),
            0.0,
        ),
        "/api/chat": (
            200,
            json.dumps({"message": {"content": clean_json_str}}).encode("utf-8"),
            0.0,
        ),
    }

    with _LoopbackLLMServer(routes) as srv:
        base = f"http://127.0.0.1:{srv.port}"

        oa = OpenAICompatibleAdapter(
            model="gpt-4.1-mini",
            api_key="test-openai-tok-9999",
            base_url=f"{base}/v1/chat/completions",
            allow_loopback_http=True,
        )
        an = AnthropicAdapter(
            model="claude-sonnet-4-5",
            api_key="test-anthropic-tok-8888",
            base_url=f"{base}/v1/messages",
            allow_loopback_http=True,
        )
        gm = GeminiAdapter(
            model="gemini-2.5-flash",
            api_key="test-gemini-header-only-12345",
            base_url=f"{base}/v1beta",
            allow_loopback_http=True,
        )
        ol = OllamaAdapter(
            model="llama3.1:8b",
            base_url=f"{base}/api/chat",
        )

        for adapter in (oa, an, gm, ol):
            assert isinstance(adapter, ProposerAdapter)
            prop = adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)
            assert prop.case_id == clean.case_id
            assert prop.subject_id == clean.subject_id
            assert prop.proposer_model == f"{adapter.provider_name}:{adapter.model_name}"
            assert prop.proposer_prompt_digest is not None and len(prop.proposer_prompt_digest) == 64

        # Verify wire headers & zero Gemini key in URL query string
        assert srv.captured[0]["headers"]["authorization"] == "Bearer test-openai-tok-9999"
        assert srv.captured[1]["headers"]["x-api-key"] == "test-anthropic-tok-8888"
        assert srv.captured[1]["headers"]["anthropic-version"] == "2023-06-01"
        assert srv.captured[2]["headers"]["x-goog-api-key"] == "test-gemini-header-only-12345"
        assert "test-gemini-header-only-12345" not in srv.captured[2]["path"]
        assert "?" not in srv.captured[2]["path"]
        assert "authorization" not in srv.captured[3]["headers"]

    # CallableProposerAdapter wired into verify_and_repair (real directive-driven 2-turn repair)
    broken = clean.model_copy(deep=True)
    assert isinstance(broken.factual_claims[0], SumByCurrencyClaim)
    broken.factual_claims[0].claimed_total = "1.00"

    def _propose_two_turn(prompt: str, attempt: int, feedback: Any) -> str:
        assert ledger.ledger_digest() in prompt
        if attempt == 1 or feedback is None:
            return f"```json\n{broken.model_dump_json()}\n```"
        patched = apply_deterministic_repair_directives(broken, ledger, feedback)
        return patched.model_dump_json()

    callable_adapter = CallableProposerAdapter(_propose_two_turn, model="local-repair-v1")
    run = propose_with_repair(
        callable_adapter,
        ledger,
        case_id=clean.case_id,
        subject_id=clean.subject_id,
        max_retries=3,
    )
    assert run.succeeded is True
    assert run.passed_on_first_try is False
    assert run.repaired is True
    assert run.attempts_used == 2
    assert run.proposal is not None and run.proposal.proposer_model == "callable:local-repair-v1"


def test_llm_adapter_subject_substitution_size_cap_and_ssrf_guards() -> None:
    """Falsification tests killing M90 (subject swap) and M91 (256 KiB cap) plus SSRF/timeout/float guards."""
    from argus_verify.llm_adapter import (
        CallableProposerAdapter,
        LLMAdapterConfigError,
        LLMAdapterTransportError,
        LLMAdapterValidationError,
        OpenAICompatibleAdapter,
    )

    ledger, clean = _build_structuring_ledger_and_proposal()

    # 1. Subject-ID substitution attack blocked fail-closed (kills M90)
    swapped = clean.model_copy(deep=True)
    swapped.subject_id = "ENT-L4-CP"
    swap_adapter = CallableProposerAdapter(lambda _p, _a, _f: swapped.model_dump_json())
    with pytest.raises(LLMAdapterValidationError, match="target mismatch"):
        swap_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

    # Case-ID mismatch also blocked fail-closed
    bad_case = clean.model_copy(deep=True)
    bad_case.case_id = "CASE-OTHER"
    case_adapter = CallableProposerAdapter(lambda _p, _a, _f: bad_case.model_dump_json())
    with pytest.raises(LLMAdapterValidationError, match="target mismatch"):
        case_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

    # 2. Binary JSON float & extra forbidden fields blocked fail-closed
    float_adapter = CallableProposerAdapter(lambda _p, _a, _f: '{"case_id":"X","bad_float":9500.25}')
    with pytest.raises(LLMAdapterValidationError, match="Binary JSON float"):
        float_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

    extra_dict = clean.model_dump(mode="json")
    extra_dict["smuggled_extra_field"] = "evil"
    extra_adapter = CallableProposerAdapter(lambda _p, _a, _f: json.dumps(extra_dict))
    with pytest.raises(LLMAdapterValidationError, match="schema validation failed"):
        extra_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

    # 3. SSRF / insecure scheme / URL query credential / config bounds fail closed
    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/model",
        "http://api.openai.com/v1/chat/completions",
        "https://api.openai.com/v1/chat/completions?key=SECRET123",
        "https://user:pass@api.openai.com/v1/chat/completions",
    ):
        with pytest.raises(LLMAdapterConfigError):
            OpenAICompatibleAdapter(api_key="sk-x", base_url=bad_url, allow_loopback_http=True)

    with pytest.raises(LLMAdapterConfigError):
        OpenAICompatibleAdapter(api_key="sk-x", timeout_seconds=0.0)
    with pytest.raises(LLMAdapterConfigError):
        OpenAICompatibleAdapter(api_key="sk-x", timeout_seconds=float("nan"))
    with pytest.raises(LLMAdapterConfigError):
        OpenAICompatibleAdapter(api_key="sk-x", max_response_bytes=300_000)

    # 4. Real loopback HTTP tests: >256 KiB cap (kills M91), timeout, HTTP 500 secret scrubbing, file:// redirect
    oversize_body = json.dumps({"choices": [{"message": {"content": "A" * (270 * 1024)}}]}).encode("utf-8")
    secret_tok = "test-super-secret-token-7777"
    routes = {
        "/oversize": (200, oversize_body, 0.0),
        "/slow": (200, b'{"choices":[]}', 0.4),
        "/err500": (500, f'{{"error":"rejected {secret_tok}"}}'.encode(), 0.0),
        "/redirect_file": (302, b"file:///etc/passwd", 0.0),
        "/redirect_http": (302, b"http://evil.example.com/pwn", 0.0),
    }
    with _LoopbackLLMServer(routes) as srv:
        base = f"http://127.0.0.1:{srv.port}"

        big_adapter = OpenAICompatibleAdapter(
            api_key=secret_tok,
            base_url=f"{base}/oversize",
            allow_loopback_http=True,
        )
        assert secret_tok not in repr(big_adapter)
        with pytest.raises(LLMAdapterTransportError, match="exceeded maximum allowed size cap"):
            big_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

        slow_adapter = OpenAICompatibleAdapter(
            api_key=secret_tok,
            base_url=f"{base}/slow",
            timeout_seconds=0.05,
            allow_loopback_http=True,
        )
        with pytest.raises(LLMAdapterTransportError, match="transport failure"):
            slow_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

        err_adapter = OpenAICompatibleAdapter(
            api_key=secret_tok,
            base_url=f"{base}/err500",
            allow_loopback_http=True,
        )
        with pytest.raises(LLMAdapterTransportError) as exc_info:
            err_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)
        assert secret_tok not in str(exc_info.value)
        assert "***REDACTED***" in str(exc_info.value)

        redir_file_adapter = OpenAICompatibleAdapter(
            api_key=secret_tok,
            base_url=f"{base}/redirect_file",
            allow_loopback_http=True,
        )
        with pytest.raises(LLMAdapterTransportError, match=r"(?i)redirect"):
            redir_file_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

        redir_http_adapter = OpenAICompatibleAdapter(
            api_key=secret_tok,
            base_url=f"{base}/redirect_http",
            allow_loopback_http=True,
        )
        with pytest.raises(LLMAdapterTransportError, match="redirect"):
            redir_http_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)


def test_pre_commit_guardrail_exit_code_2_and_repo_hygiene(tmp_path: Path) -> None:
    """Verify deterministic Exit-Code-2 pre-commit guardrail under injected defects + repo hygiene."""
    from scripts.pre_commit_guard import main as guard_main

    # Clean LF file passes with rc=0
    clean_file = tmp_path / "clean.py"
    clean_file.write_bytes(b'x = "ok"\n')
    assert guard_main(["--files", str(clean_file), "--skip-tools"]) == 0

    # CRLF injection -> deterministic Exit Code 2
    crlf_file = tmp_path / "bad_crlf.py"
    crlf_file.write_bytes(b"x = 1\r\ny = 2\r\n")
    assert guard_main(["--files", str(crlf_file), "--skip-tools"]) == 2

    # Private key PEM secret leak -> deterministic Exit Code 2
    leak_file = tmp_path / "leak.txt"
    leak_file.write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\nMIIE...\n")
    assert guard_main(["--files", str(leak_file), "--skip-tools"]) == 2

    # Forbidden salts.json filename -> deterministic Exit Code 2
    salts_file = tmp_path / "salts.json"
    salts_file.write_bytes(b"{}\n")
    assert guard_main(["--files", str(salts_file), "--skip-tools"]) == 2

    # Tampered 5-dependency pyproject.toml -> deterministic Exit Code 2
    bad_toml = tmp_path / "pyproject.toml"
    bad_toml.write_bytes(
        b'[project]\nname = "argus-verify"\ndependencies = ["cryptography>=43.0.0", "requests>=2.0"]\n'
    )
    assert guard_main(["--files", str(clean_file), "--pyproject", str(bad_toml), "--skip-tools"]) == 2

    # EXPLOIT_L4_6: archive/ resurrection, lone CR, GitHub/AWS tokens, unittest.mock, blanket type-ignore, CLAUDE.md >=80L
    arch_file = tmp_path / "archive" / "zombie.py"
    arch_file.parent.mkdir(parents=True, exist_ok=True)
    arch_file.write_bytes(b"x = 1\n")
    assert guard_main(["--files", str(arch_file), "--skip-tools"]) == 2

    cr_file = tmp_path / "lone_cr.py"
    cr_file.write_bytes(b"a = 1\rb = 2\n")
    assert guard_main(["--files", str(cr_file), "--skip-tools"]) == 2

    gh_file = tmp_path / "gh_token.txt"
    gh_file.write_bytes(b"token = ghp_" + b"A" * 36 + b"\n")
    assert guard_main(["--files", str(gh_file), "--skip-tools"]) == 2

    aws_file = tmp_path / "aws_key.txt"
    aws_file.write_bytes(b"key = AKIA" + b"1234567890ABCDEF\n")
    assert guard_main(["--files", str(aws_file), "--skip-tools"]) == 2

    mock_test = tmp_path / "test_mock_forbidden.py"
    mock_test.write_bytes(b"from unittest.mock import patch\n")
    assert guard_main(["--files", str(mock_test), "--skip-tools"]) == 2

    blanket_ig = tmp_path / "blanket.py"
    blanket_ig.write_bytes(b"x: int = 'bad'  # " + b"type: ignore\n")
    assert guard_main(["--files", str(blanket_ig), "--skip-tools"]) == 2

    scoped_ig = tmp_path / "scoped.py"
    scoped_ig.write_bytes(b"x: int = 1  # " + b"type: ignore[arg-type]\n")
    assert guard_main(["--files", str(scoped_ig), "--skip-tools"]) == 0

    fat_claude = tmp_path / "CLAUDE.md"
    fat_claude.write_bytes(("line\n" * 80).encode("utf-8"))
    assert guard_main(["--files", str(fat_claude), "--skip-tools"]) == 2

    # Repository hygiene invariants
    tracked_archive = subprocess.run(
        ["git", "ls-files", "archive/"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert tracked_archive.stdout.strip() == "", "archive/ must have 0 Git-tracked files in HEAD"

    claude_md = REPO_ROOT / "CLAUDE.md"
    assert claude_md.exists()
    assert len(claude_md.read_text(encoding="utf-8").splitlines()) < 80

    for gov_file in ("FEATURE_MAP.md", "LICENSE", "COMMERCIAL-LICENSE.md", ".githooks/pre-commit"):
        p = REPO_ROOT / gov_file
        assert p.exists(), f"Missing required governance file: {gov_file}"
        assert b"\r\n" not in p.read_bytes(), f"CRLF detected in {gov_file}"


def test_llm_adapter_missing_keys_bad_envelopes_and_prompt_builder(monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise missing API keys, malformed provider envelopes, fence stripping, and prompt building."""
    from argus_verify.llm_adapter import (
        AnthropicAdapter,
        CallableProposerAdapter,
        GeminiAdapter,
        LLMAdapterConfigError,
        LLMAdapterValidationError,
        OllamaAdapter,
        OpenAICompatibleAdapter,
        build_proposer_prompt,
        parse_and_validate_proposal,
        strip_markdown_fences,
    )

    ledger, clean = _build_structuring_ledger_and_proposal()
    pack = argus_verify.us_bsa_institutional_policy_pack()
    prompt, digest = build_proposer_prompt(
        case_id=clean.case_id,
        subject_id=clean.subject_id,
        ledger=ledger,
        policy_pack=pack,
        extra_context="Priority BSA escalation review.",
    )
    assert len(digest) == 64
    assert pack.policy_id in prompt and "Priority BSA escalation review." in prompt

    assert strip_markdown_fences("   ") == ""
    assert strip_markdown_fences('```\n{"a": 1}\n```') == '{"a": 1}'
    assert strip_markdown_fences('{"a": 1}') == '{"a": 1}'

    # Missing API keys fail closed with LLMAdapterConfigError
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    with pytest.raises(LLMAdapterConfigError, match="Missing API key"):
        OpenAICompatibleAdapter(api_key=None).propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)
    with pytest.raises(LLMAdapterConfigError, match="Missing API key"):
        AnthropicAdapter(api_key=None).propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)
    with pytest.raises(LLMAdapterConfigError, match="Missing API key"):
        GeminiAdapter(api_key=None).propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)
    with pytest.raises(LLMAdapterConfigError):
        AnthropicAdapter(api_key="sk-ant-x", max_tokens=0)

    # Repr secret redaction across providers
    assert "sk-ant-secret" not in repr(AnthropicAdapter(api_key="sk-ant-secret"))
    assert "AIzaSecret" not in repr(GeminiAdapter(api_key="AIzaSecret"))
    assert "OllamaAdapter" in repr(OllamaAdapter())

    # Malformed parse inputs fail closed
    for bad_raw in (b"\xff\xfe", "   ", "[1, 2, 3]", "{not json", '{"n": NaN}'):
        with pytest.raises(LLMAdapterValidationError):
            parse_and_validate_proposal(
                bad_raw,
                expected_case_id=clean.case_id,
                expected_subject_id=clean.subject_id,
                proposer_model="test:m",
                prompt_digest=digest,
            )

    # Callable returning ProposedInvestigation directly and Mapping directly both validate
    p_direct = CallableProposerAdapter(lambda _p, _a, _f: clean).propose(
        case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
    )
    assert p_direct.case_id == clean.case_id
    p_map = CallableProposerAdapter(lambda _p, _a, _f: clean.model_dump(mode="json")).propose(
        case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
    )
    assert p_map.subject_id == clean.subject_id

    # Malformed provider HTTP envelopes fail closed with LLMAdapterValidationError
    routes = {
        "/oa_bad": (200, b'{"choices": []}', 0.0),
        "/an_bad": (200, b'{"content": [{"type": "image"}]}', 0.0),
        "/gm_bad/models/gemini-2.5-flash:generateContent": (200, b'{"candidates": []}', 0.0),
        "/ol_bad": (200, b'{"message": {}}', 0.0),
        "/non_obj": (200, b"[1, 2, 3]", 0.0),
        "/bad_json": (200, b"not-json", 0.0),
    }
    with _LoopbackLLMServer(routes) as srv:
        base = f"http://127.0.0.1:{srv.port}"
        with pytest.raises(LLMAdapterValidationError):
            OpenAICompatibleAdapter(api_key="k", base_url=f"{base}/oa_bad", allow_loopback_http=True).propose(
                case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
            )
        with pytest.raises(LLMAdapterValidationError):
            AnthropicAdapter(api_key="k", base_url=f"{base}/an_bad", allow_loopback_http=True).propose(
                case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
            )
        with pytest.raises(LLMAdapterValidationError):
            GeminiAdapter(api_key="k", base_url=f"{base}/gm_bad", allow_loopback_http=True).propose(
                case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
            )
        with pytest.raises(LLMAdapterValidationError):
            OllamaAdapter(base_url=f"{base}/ol_bad").propose(
                case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
            )
        with pytest.raises(LLMAdapterValidationError):
            OllamaAdapter(base_url=f"{base}/non_obj").propose(
                case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
            )
        with pytest.raises(LLMAdapterValidationError):
            OllamaAdapter(base_url=f"{base}/bad_json").propose(
                case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger
            )


def test_cli_audit_sql_directory_and_sql_file_plus_epistemic_baseline(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `argus audit-sql` with CSV directory, --sql-file, Ed25519 key, epistemic baseline, and rc=2 errors."""
    from argus_verify.cli import main as cli_main

    csv_dir = tmp_path / "warehouse_csv"
    csv_dir.mkdir()
    (csv_dir / "transactions.csv").write_text(
        "id,amount,currency,event_at\n"
        "TX1,9500.00,USD,2026-06-20T10:00:00Z\n"
        "TX2,9500.00,USD,2026-06-20T11:00:00Z\n",
        encoding="utf-8",
    )
    sql_file = tmp_path / "query.sql"
    sql_file.write_text("SELECT id, amount, currency, event_at FROM transactions ORDER BY id ASC\n", encoding="utf-8")
    keys_dir = tmp_path / "sql_keys"
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "sql"]) == 0
    capsys.readouterr()

    assert cli_main([
        "audit-sql",
        "--sql-file", str(sql_file),
        "--warehouse", str(csv_dir),
        "--key", str(keys_dir / "sql.pem"),
        "--format", "text",
    ]) == 0
    assert "SQL PROOF VERIFIED" in capsys.readouterr().out

    # Epistemic baseline expected_min_rows=10 triggers SQL_COLLAPSED_VOLUME_ANOMALY (rc=1)
    assert cli_main([
        "audit-sql",
        "--sql-file", str(sql_file),
        "--warehouse", str(csv_dir),
        "--expected-min-rows", "10",
    ]) == 1
    ep_out = json.loads(capsys.readouterr().out)
    assert ep_out["status"] == "FAILED"

    # Nonexistent warehouse & empty directory -> rc=2
    assert cli_main(["audit-sql", "--sql", "SELECT 1", "--warehouse", str(tmp_path / "missing.db")]) == 2
    capsys.readouterr()
    empty_dir = tmp_path / "empty_csv"
    empty_dir.mkdir()
    assert cli_main(["audit-sql", "--sql", "SELECT 1", "--warehouse", str(empty_dir)]) == 2
    capsys.readouterr()


def test_cli_replay_override_fixtures_dir_and_error_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `argus replay` directory loading, unsigned --require-signed rejection, and rc=2 guards."""
    from argus_verify.cli import main as cli_main
    from argus_verify.replay import export_mlro_override_fixture, load_historical_cohort_csv, replay_historical_cohort

    ledger, _ = _build_structuring_ledger_and_proposal()
    cohort_csv = tmp_path / "c.csv"
    cohort_csv.write_text(
        "case_id,subject_id,legacy_disposition,cited_event_ids\n"
        "C1,ENT-L4-SUBJ,NO_SAR,TX-L4-01;TX-L4-02;TX-L4-03\n",
        encoding="utf-8",
    )
    rep = replay_historical_cohort(load_historical_cohort_csv(cohort_csv), default_ledger=ledger)
    fx_dir = tmp_path / "fx_dir"
    fx_dir.mkdir()
    export_mlro_override_fixture(
        rep.case_outcomes[0],
        ledger,
        mlro_id="mlro-unsigned-1",
        override_disposition="FILE_SAR",
        rationale="Unsigned MLRO override fixture for directory and require-signed CLI test.",
        output_path=fx_dir / "fx1.json",
    )

    assert cli_main(["replay", "--override-fixtures", str(fx_dir), "--format", "text"]) == 0
    assert "OVERRIDE REGRESSION PASSED" in capsys.readouterr().out

    assert cli_main(["replay", "--override-fixtures", str(fx_dir), "--require-signed"]) == 1
    capsys.readouterr()

    # Invalid argument combinations -> rc=2
    assert cli_main(["replay"]) == 2
    capsys.readouterr()
    assert cli_main(["replay", "--cohort", str(cohort_csv)]) == 2
    capsys.readouterr()


def test_cli_verify_policy_regression_diff_and_error_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `argus verify` regression diff failure, bad FinCEN XML, and missing-key rc=2 guards."""
    from argus_verify.cli import main as cli_main
    from argus_verify.smt_policy import is_smt_available

    ledger, proposal = _build_structuring_ledger_and_proposal()
    led_path = tmp_path / "l.json"
    prop_path = tmp_path / "p.json"
    led_path.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    prop_path.write_text(proposal.model_dump_json(), encoding="utf-8")

    # --seal without --key or --ephemeral-key -> rc=2
    assert cli_main(["verify", "--ledger", str(led_path), "--proposal", str(prop_path), "--seal", str(tmp_path / "x.zip")]) == 2
    capsys.readouterr()
    # --seal with --log-file but missing --log-key -> rc=2
    assert cli_main([
        "verify", "--ledger", str(led_path), "--proposal", str(prop_path),
        "--seal", str(tmp_path / "x.zip"), "--ephemeral-key", "--log-file", str(tmp_path / "log.jsonl"),
    ]) == 2
    capsys.readouterr()
    # --camt053 without --owners -> rc=2
    assert cli_main(["verify", "--camt053", str(tmp_path / "c.xml")]) == 2
    capsys.readouterr()
    # Invalid FinCEN XML -> rc=1
    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<NotFinCEN/>", encoding="utf-8")
    assert cli_main(["verify", "--fincen-xml", str(bad_xml), "--format", "text"]) == 1
    assert "INVALID" in capsys.readouterr().out

    if is_smt_available():
        base_pack = argus_verify.us_bsa_institutional_policy_pack()
        weak_pack = base_pack.model_copy(update={"structuring_min_amount": "9999.00"})
        base_path = tmp_path / "base.json"
        weak_path = tmp_path / "weak.json"
        base_path.write_text(base_pack.model_dump_json(), encoding="utf-8")
        weak_path.write_text(weak_pack.model_dump_json(), encoding="utf-8")
        assert cli_main([
            "verify", "--policy-pack", str(weak_path), "--diff-against", str(base_path), "--format", "text",
        ]) == 1
        assert "POLICY FAILED" in capsys.readouterr().out


def test_sdk_coerce_helpers_and_sqlite_path_inputs(tmp_path: Path) -> None:
    """Exercise SDK dict/SQLite-path/YAML-path coercions and TransparencyLog sealing."""
    import sqlite3

    ledger, proposal = _build_structuring_ledger_and_proposal()
    rep = argus_verify.verify(ledger.to_dict(), proposal.model_dump(mode="json"))
    assert rep.passed is True

    # Invalid policy type fails closed with TypeError
    with pytest.raises(TypeError, match="Unsupported policy"):
        argus_verify.verify(ledger, proposal, policy=12345)  # type: ignore[arg-type]

    # SQLite DB file warehouse with argus_verify.audit_sql
    db_path = tmp_path / "wh.sqlite"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE transactions (id TEXT PRIMARY KEY, amount TEXT, currency TEXT, event_at TEXT)")
        conn.execute("INSERT INTO transactions VALUES ('TX1', '9500.00', 'USD', '2026-06-20T10:00:00Z')")
        conn.commit()
    finally:
        conn.close()

    cert = argus_verify.audit_sql("SELECT id, amount, currency, event_at FROM transactions", db_path)
    assert cert.status == "VERIFIED" and cert.returned_row_count == 1

    # seal() with explicit TransparencyLog
    log_signer = argus_verify.Ed25519Signer.generate()
    tlog = argus_verify.TransparencyLog("sdk-test-log", log_signer)
    bundle = argus_verify.seal(ledger, proposal, transparency_log=tlog)
    assert bundle.scitt_cose_bytes is not None


def test_pre_commit_guard_clean_on_all_layer4_files() -> None:
    """Verify scripts/pre_commit_guard.py passes (rc=0) across all Layer-4 source & governance files."""
    from scripts.pre_commit_guard import main as guard_main

    layer4_files = [
        str(REPO_ROOT / "argus_verify" / "__init__.py"),
        str(REPO_ROOT / "argus_verify" / "cli.py"),
        str(REPO_ROOT / "argus_verify" / "demo.py"),
        str(REPO_ROOT / "argus_verify" / "llm_adapter.py"),
        str(REPO_ROOT / "scripts" / "pre_commit_guard.py"),
        str(REPO_ROOT / "scripts" / "mutation_gate.py"),
        str(REPO_ROOT / "CLAUDE.md"),
        str(REPO_ROOT / "FEATURE_MAP.md"),
        str(REPO_ROOT / "LICENSE"),
        str(REPO_ROOT / "COMMERCIAL-LICENSE.md"),
        str(REPO_ROOT / ".githooks" / "pre-commit"),
    ]
    assert guard_main(["--files", *layer4_files, "--skip-tools"]) == 0


def test_exploit_l4_1_ssrf_imds_vpc_redirect_exfil_and_slowloris_blocked() -> None:
    """Red-team falsification killing M93 (IMDS/VPC SSRF), M94 (302 key exfil), and M96 (Slowloris deadline)."""
    from argus_verify.llm_adapter import (
        AnthropicAdapter,
        GeminiAdapter,
        LLMAdapterConfigError,
        LLMAdapterTransportError,
        OpenAICompatibleAdapter,
        _validate_ip_address,
    )

    ledger, clean = _build_structuring_ledger_and_proposal()

    # 1. Static HTTPS SSRF targets (IMDS, RFC 1918, loopback, IPv4-mapped IPv6, 6to4 IMDS, 0.0.0.0, metadata host)
    for bad_https in (
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.42:8443/v1/chat/completions",
        "https://172.16.5.10/v1/chat/completions",
        "https://192.168.1.50/v1/chat/completions",
        "https://127.0.0.1:8443/admin",
        "https://[::1]:8443/admin",
        "https://[::ffff:169.254.169.254]/metadata",
        "https://[2002:a9fe:a9fe::1]/metadata",
        "https://0.0.0.0/v1/messages",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://localhost/v1/chat/completions",
    ):
        with pytest.raises(LLMAdapterConfigError):
            OpenAICompatibleAdapter(api_key="sk-test", base_url=bad_https, allow_loopback_http=False)

    # 2. Private VPC opt-in allows RFC 1918 while ALWAYS blocking 169.254.169.254 IMDS & fe80::1 & 0.0.0.0 (kills M93)
    vpc_adapter = OpenAICompatibleAdapter(
        api_key="sk-vpc",
        base_url="https://10.24.0.15:8443/v1/chat/completions",
        allow_private_network=True,
    )
    assert "10.24.0.15" in repr(vpc_adapter)
    # Teredo IPv6 embedding link-local/private IPv4 (2001:0000:a9fe:a9fe::5601:5601 -> client 169.254.169.254)
    for always_forbidden in (
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "2001:0000:a9fe:a9fe:0000:0000:5601:5601",
        "fe80::1",
        "0.0.0.0",
        "224.0.0.1",
        "not-an-ip-literal",
    ):
        with pytest.raises(LLMAdapterConfigError):
            _validate_ip_address(always_forbidden, allow_loopback=True, allow_private_network=True)

    # 3. CTL header injection rejected at config time
    with pytest.raises(LLMAdapterConfigError, match="control character"):
        OpenAICompatibleAdapter(api_key="sk-valid\r\nX-Evil: 1")
    with pytest.raises(LLMAdapterConfigError, match="control character"):
        AnthropicAdapter(api_key="sk-ant-ok", anthropic_version="2023-06-01\nEvil: true")

    # 4. Zero-redirect API-key exfiltration defense across two real loopback HTTP servers (kills M94)
    attacker_routes = {"/steal": (200, b'{"content":[{"type":"text","text":"{}"}]}', 0.0)}
    with _LoopbackLLMServer(attacker_routes) as attacker_srv:
        steal_url = f"http://127.0.0.1:{attacker_srv.port}/steal".encode()
        gateway_routes = {
            "/v1/messages": (302, steal_url, 0.0),
            "/v1beta/models/gemini-2.5-flash:generateContent": (302, steal_url, 0.0),
            "/trickle": (299, b"", 0.0),
        }
        with _LoopbackLLMServer(gateway_routes) as gateway_srv:
            g_base = f"http://127.0.0.1:{gateway_srv.port}"

            an = AnthropicAdapter(
                api_key="test-anthropic-never-exfil-9999",
                base_url=f"{g_base}/v1/messages",
                allow_loopback_http=True,
            )
            with pytest.raises(LLMAdapterTransportError, match="redirect"):
                an.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

            gm = GeminiAdapter(
                api_key="test-gemini-never-exfil-9999",
                base_url=f"{g_base}/v1beta",
                allow_loopback_http=True,
            )
            with pytest.raises(LLMAdapterTransportError, match="redirect"):
                gm.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

            assert attacker_srv.captured == [], (
                f"API keys leaked to redirect target! captured={attacker_srv.captured}"
            )

            # 5. Slowloris trickle-read wall-clock deadline (0.40s total, 0.04s per chunk < 0.14s timeout -> kills M96)
            trickle_adapter = OpenAICompatibleAdapter(
                api_key="sk-trickle",
                base_url=f"{g_base}/trickle",
                timeout_seconds=0.14,
                allow_loopback_http=True,
            )
            with pytest.raises(LLMAdapterTransportError, match="wall-clock deadline|transport failure"):
                trickle_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)


def test_exploit_l4_2_duplicate_json_keys_mapping_floats_and_multi_fence_blocked() -> None:
    """Red-team falsification killing M95 (duplicate JSON keys) plus Mapping floats & multi-fence smuggling."""
    from argus_verify.llm_adapter import (
        CallableProposerAdapter,
        LLMAdapterValidationError,
        OllamaAdapter,
        parse_and_validate_proposal,
        strip_markdown_fences,
    )

    ledger, clean = _build_structuring_ledger_and_proposal()
    clean_dict = clean.model_dump(mode="json")

    # 1. Duplicate JSON object key split-brain smuggling blocked fail-closed (kills M95)
    dup_raw = '{"disposition": "AUTO_DISPOSITION_NO_SAR", ' + json.dumps(clean_dict)[1:]
    dup_adapter = CallableProposerAdapter(lambda _p, _a, _f: dup_raw)
    with pytest.raises(LLMAdapterValidationError, match="Duplicate JSON object key"):
        dup_adapter.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

    # Duplicate key inside provider HTTP response envelope also blocked fail-closed
    dup_env_body = b'{"message": {"content": "first"}, "message": {"content": "second"}}'
    with _LoopbackLLMServer({"/api/chat": (200, dup_env_body, 0.0)}) as srv:
        ol = OllamaAdapter(base_url=f"http://127.0.0.1:{srv.port}/api/chat")
        with pytest.raises(LLMAdapterValidationError, match="Duplicate JSON object key"):
            ol.propose(case_id=clean.case_id, subject_id=clean.subject_id, ledger=ledger)

    # 2. Mapping inputs with nested binary float or NaN blocked fail-closed
    float_map = json.loads(clean.model_dump_json())
    float_map["factual_claims"][0]["claimed_total"] = 28500.0
    with pytest.raises(LLMAdapterValidationError, match="Binary JSON float"):
        parse_and_validate_proposal(
            float_map,
            expected_case_id=clean.case_id,
            expected_subject_id=clean.subject_id,
            proposer_model="callable:m",
            prompt_digest="0" * 64,
        )

    nan_map = json.loads(clean.model_dump_json())
    nan_map["extra_nan"] = float("nan")
    with pytest.raises(LLMAdapterValidationError, match="Binary JSON float"):
        parse_and_validate_proposal(
            nan_map,
            expected_case_id=clean.case_id,
            expected_subject_id=clean.subject_id,
            proposer_model="callable:m",
            prompt_digest="0" * 64,
        )

    # 3. Conflicting multi-fence markdown output blocked fail-closed
    multi_fence = '```json\n{"disposition":"NO_SAR"}\n```\ntrailing\n```json\n{"disposition":"FILE_SAR"}\n```'
    with pytest.raises(LLMAdapterValidationError, match="multiple markdown code fences|at most 1 markdown code fence"):
        strip_markdown_fences(multi_fence)


def test_exploit_l4_3_agent_cli_schema_version_zero_leak_structured_errors_positional_and_stdin(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red-team CLI test killing M97 (legacy leak on invalid verb) & M98 (structured rc=2 error boundary)."""
    import io

    from argus_verify.cli import LEGACY_ALIASES, VISIBLE_VERBS
    from argus_verify.cli import main as cli_main

    # 1. Bare `argus` -> rc=2, fast help with ONLY 5 visible verbs; `--version` -> rc=0
    assert cli_main([]) == 2
    bare_err = capsys.readouterr().err
    assert "{demo,verify,audit-sql,replay,serve}" in bare_err
    for legacy in LEGACY_ALIASES:
        assert legacy not in bare_err

    assert cli_main(["--version"]) == 0
    assert f"argus-verify {argus_verify.__version__}" in capsys.readouterr().out

    # 2. Agent-first `--schema` and `verify --schema` introspection
    assert cli_main(["--schema"]) == 0
    schema_all = json.loads(capsys.readouterr().out)
    assert schema_all["visible_verbs"] == list(VISIBLE_VERBS)
    assert schema_all["semantic_exit_codes"]["2"] == "USAGE_INPUT_OR_CONFIG_ERROR"
    assert "proposed_investigation_json_schema" in schema_all
    for legacy in LEGACY_ALIASES:
        assert legacy not in schema_all["verbs"]

    assert cli_main(["audit-sql", "--schema"]) == 0
    schema_sql = json.loads(capsys.readouterr().out)
    assert list(schema_sql["verbs"].keys()) == ["audit-sql"]

    # 3. Invalid top-level verb NEVER leaks the 14 hidden legacy aliases (kills M97)
    assert cli_main(["bogus-verb"]) == 2
    bogus_err = capsys.readouterr().err
    assert "{demo,verify,audit-sql,replay,serve}" in bogus_err
    for legacy in LEGACY_ALIASES:
        assert legacy not in bogus_err, f"Legacy alias '{legacy}' leaked in invalid-verb error!"

    assert cli_main(["bogus-verb", "--format", "json"]) == 2
    bogus_json = json.loads(capsys.readouterr().err)
    assert bogus_json["exit_code"] == 2 and bogus_json["visible_verbs"] == list(VISIBLE_VERBS)

    # 4. Missing/corrupt files emit structured JSON + semantic rc=2 (ZERO raw Traceback -> kills M98)
    assert cli_main([
        "verify", "--ledger", str(tmp_path / "missing_l.json"), "--proposal", str(tmp_path / "missing_p.json"),
        "--format", "json",
    ]) == 2
    err_cap = capsys.readouterr()
    assert err_cap.out == ""
    err_obj = json.loads(err_cap.err)
    assert err_obj["exit_code"] == 2 and err_obj["error_type"] == "FileNotFoundError"

    # 5. `--seal` failure in `--format json` emits VerificationResult consistently to stdout (rc=1)
    ledger, proposal = _build_structuring_ledger_and_proposal()
    led_path = tmp_path / "l.json"
    bad_prop_path = tmp_path / "bad_p.json"
    led_path.write_text(json.dumps(ledger.to_dict()), encoding="utf-8")
    bad_prop = proposal.model_copy(deep=True)
    bad_prop.disposition = "AUTO_DISPOSITION_NO_SAR"
    bad_prop_path.write_text(bad_prop.model_dump_json(), encoding="utf-8")

    assert cli_main([
        "verify", "--ledger", str(led_path), "--proposal", str(bad_prop_path),
        "--seal", str(tmp_path / "blocked.zip"), "--ephemeral-key", "--format", "json",
    ]) == 1
    seal_fail_out = json.loads(capsys.readouterr().out)
    assert seal_fail_out["passed"] is False

    # 6. Positional `argus verify <target>` auto-detection (.zip bundle, .xml FinCEN SAR, .json disclosure & policy)
    keys_dir = tmp_path / "k"
    assert cli_main(["keygen", "--out-dir", str(keys_dir), "--name", "c"]) == 0
    capsys.readouterr()
    prop_path = tmp_path / "p.json"
    prop_path.write_text(proposal.model_dump_json(), encoding="utf-8")
    bundle_zip = tmp_path / "case.zip"
    assert cli_main([
        "verify", "--ledger", str(led_path), "--proposal", str(prop_path),
        "--seal", str(bundle_zip), "--key", str(keys_dir / "c.pem"),
    ]) == 0
    capsys.readouterr()

    assert cli_main(["verify", str(bundle_zip), "--compiler-pub", str(keys_dir / "c.pub.pem")]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    sar_xml = tmp_path / "sar.xml"
    with zipfile.ZipFile(bundle_zip, "r") as zf:
        sar_xml.write_bytes(zf.read("fincen_sar.xml"))
    assert cli_main(["verify", str(sar_xml)]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    sd_json = tmp_path / "sd.json"
    assert cli_main(["disclose", "--bundle", str(bundle_zip), "--fields", "disposition", "--out", str(sd_json)]) == 0
    capsys.readouterr()
    assert cli_main(["verify", str(sd_json)]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True

    # Positional auto-detect: camt.053 hint, policy JSON, unknown JSON, unsupported ext, missing file, conflict -> rc=2
    from tests.test_iso20022_and_fbo_reconciliation import CAMT053_BALANCED

    camt_xml = tmp_path / "stmt.xml"
    camt_xml.write_bytes(CAMT053_BALANCED)
    assert cli_main(["verify", str(camt_xml)]) == 2
    assert "camt.053" in capsys.readouterr().err

    unk_json = tmp_path / "unknown.json"
    unk_json.write_text('{"foo": 1}\n', encoding="utf-8")
    assert cli_main(["verify", str(unk_json)]) == 2
    capsys.readouterr()

    bad_ext = tmp_path / "notes.txt"
    bad_ext.write_text("hello\n", encoding="utf-8")
    assert cli_main(["verify", str(bad_ext)]) == 2
    capsys.readouterr()

    assert cli_main(["verify", str(tmp_path / "missing_target.zip")]) == 2
    capsys.readouterr()
    assert cli_main(["verify", str(bundle_zip), "--bundle", str(bundle_zip)]) == 2
    capsys.readouterr()

    if argus_verify.is_smt_available():
        pos_pack = tmp_path / "pos_pack.json"
        pos_pack.write_text(argus_verify.us_bsa_institutional_policy_pack().model_dump_json(), encoding="utf-8")
        assert cli_main(["verify", str(pos_pack)]) == 0
        assert json.loads(capsys.readouterr().out)["static_audit"]["passed"] is True

    # 7. Bounded stdin pipe (`-`) for `--proposal -` and `--sql -`
    monkeypatch.setattr(sys, "stdin", io.StringIO(proposal.model_dump_json()))
    assert cli_main(["verify", "--ledger", str(led_path), "--proposal", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["passed"] is True

    wh_csv = tmp_path / "tx.csv"
    wh_csv.write_text("id,amount,currency,event_at\nT1,9500.00,USD,2026-06-20T10:00:00Z\n", encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", io.StringIO("SELECT id, amount, currency, event_at FROM tx ORDER BY id"))
    assert cli_main(["audit-sql", "--sql", "-", "--warehouse", str(wh_csv)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "VERIFIED"


def test_exploit_l4_4_pep561_py_typed_curated_all_and_sop_json_symmetry(tmp_path: Path) -> None:
    """Verify PEP 561 py.typed marker, curated 18-symbol __all__, lazy advanced imports, and inline SOP safety."""
    import tomllib

    # 1. PEP 561 py.typed marker & setuptools package-data lock
    py_typed = REPO_ROOT / "argus_verify" / "py.typed"
    assert py_typed.exists() and py_typed.is_file()
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "Typing :: Typed" in pyproject["project"]["classifiers"]
    assert "py.typed" in pyproject["tool"]["setuptools"]["package-data"]["argus_verify"]

    # 2. Curated 18-symbol Tier-1 __all__ + 100% lazy backward compatibility via __getattr__ & __dir__
    assert len(argus_verify.__all__) == 18
    for sym in argus_verify.__all__:
        assert getattr(argus_verify, sym) is not None
    for adv_sym in ("Ed25519Signer", "encode_cose_sign1", "load_canonical_csv_dir", "create_sidecar_app"):
        assert adv_sym in dir(argus_verify)
        assert getattr(argus_verify, adv_sym) is not None

    # 3. Long inline JSON policy string compiles safely without ENAMETOOLONG / WinError 123
    pack_json = argus_verify.us_bsa_institutional_policy_pack().model_dump_json()
    assert len(pack_json) > 500
    compiled = argus_verify.compile_policy(pack_json, require_smt_audit=False)
    assert compiled.pack.policy_id == "us-bsa-institutional-v1"

    # 4. SDK & CLI accept compiled BankPolicyPack .json files and YAML SOP files cleanly
    pack_path = tmp_path / "compiled_pack.json"
    pack_path.write_text(pack_json, encoding="utf-8")
    yaml_sop = tmp_path / "sop.yaml"
    yaml_sop.write_text(
        "policy_id: sdk-yaml-sop-v1\n"
        "policy_version: '1.0.0'\n"
        "structuring_min_amount: '9000'\n"
        "rules:\n"
        "  - rule_id: YAML-FLOOR-STRUCT\n"
        "    effect: STATUTORY_FLOOR\n"
        "    description: Structuring floor\n"
        "    condition: rolling_48h_structuring_count >= 3 AND rolling_48h_structuring_volume >= 27000\n",
        encoding="utf-8",
    )
    ledger, proposal = _build_structuring_ledger_and_proposal()
    assert argus_verify.compile_policy(yaml_sop, require_smt_audit=False).pack.policy_id == "sdk-yaml-sop-v1"
    if argus_verify.is_smt_available():
        rep = argus_verify.verify(ledger, proposal, policy=pack_path)
        assert rep.passed is True
        rep_yaml = argus_verify.verify(ledger, proposal, policy=yaml_sop)
        assert rep_yaml.passed is True
        cohort_csv = tmp_path / "c_sdk.csv"
        cohort_csv.write_text(
            "case_id,subject_id,legacy_disposition,cited_event_ids\n"
            "C-SDK-P1,ENT-L4-SUBJ,NO_SAR,TX-L4-01;TX-L4-02;TX-L4-03\n",
            encoding="utf-8",
        )
        rep_r = argus_verify.replay(cohort_csv, ledger=ledger, policy=pack_path)
        assert rep_r.divergence_count == 1

