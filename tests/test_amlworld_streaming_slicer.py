"""Zero-Mock Tests for Bounded-RAM Streaming IBM AMLworld Slicer & Symmetric k-Hop Benign Controls."""
from __future__ import annotations

import hashlib
from pathlib import Path

from argus_verify.adapters.amlworld import (
    ALL_AMLWORLD_TOPOLOGIES,
    load_amlworld_dataset,
    stream_extract_amlworld_cases,
)
from argus_verify.bundle import compile_signed_bundle, verify_bundle_files
from argus_verify.crypto import Ed25519Signer
from argus_verify.verifier import verify_investigation
from benchmarks.amlworld_benchmark import build_clean_proposal, run_real_kaggle_empirical_benchmark


def _write_synthetic_8_topology_csv_and_patterns(tmp_path: Path) -> tuple[Path, Path]:
    """Create a realistic IBM AMLworld CSV covering all 8 topologies, duplicate edges, FX, BTC decimals, and benign hubs."""
    csv_lines = [
        "Timestamp,From Bank,Account,To Bank,Account.1,Amount Received,Receiving Currency,Amount Paid,Payment Currency,Payment Format,Is Laundering"
    ]
    pat_lines: list[str] = []

    def _add_pat(typology: str, rows: list[str]) -> None:
        pat_lines.append(f"BEGIN LAUNDERING ATTEMPT - {typology}: Synthetic test")
        for r in rows:
            csv_lines.append(r)
            pat_lines.append(r)
        pat_lines.append(f"END LAUNDERING ATTEMPT - {typology}")
        pat_lines.append("")

    # 1. FAN-IN (USD + duplicate-signature parallel edge!)
    _add_pat("FAN-IN", [
        "2022/09/01 01:00,010,FI_S1,020,FI_HUB,9400.50,US Dollar,9400.50,US Dollar,Wire,1",
        "2022/09/01 01:00,010,FI_S1,020,FI_HUB,9400.50,US Dollar,9400.50,US Dollar,Wire,1",  # Exact duplicate parallel edge!
        "2022/09/01 02:00,011,FI_S2,020,FI_HUB,9500.00,US Dollar,9500.00,US Dollar,Wire,1",
    ])
    # 2. FAN-OUT (Euro + Saudi Riyal mixed currencies!)
    _add_pat("FAN-OUT", [
        "2022/09/01 03:00,020,FO_HUB,011,FO_D1,12000.00,Euro,12000.00,Euro,ACH,1",
        "2022/09/01 04:00,020,FO_HUB,012,FO_D2,45000.25,Saudi Riyal,45000.25,Saudi Riyal,ACH,1",
    ])
    # 3. CYCLE (3-hop decaying USD cycle)
    _add_pat("CYCLE", [
        "2022/09/01 05:00,010,CY_A,011,CY_B,50000.00,US Dollar,50000.00,US Dollar,Wire,1",
        "2022/09/01 07:00,011,CY_B,012,CY_C,48500.00,US Dollar,48500.00,US Dollar,Wire,1",
        "2022/09/01 09:00,012,CY_C,010,CY_A,47000.00,US Dollar,47000.00,US Dollar,Wire,1",
    ])
    # 4. SCATTER-GATHER (Ruble + Mexican Peso)
    _add_pat("SCATTER-GATHER", [
        "2022/09/01 10:00,010,SG_SRC,011,SG_M1,20000.00,Ruble,20000.00,Ruble,Wire,1",
        "2022/09/01 10:30,010,SG_SRC,012,SG_M2,21000.00,Ruble,21000.00,Ruble,Wire,1",
        "2022/09/01 12:00,011,SG_M1,013,SG_COL,19200.00,Ruble,19200.00,Ruble,Wire,1",
        "2022/09/01 12:30,012,SG_M2,013,SG_COL,20100.00,Ruble,20100.00,Ruble,Wire,1",
    ])
    # 5. GATHER-SCATTER (Brazil Real)
    _add_pat("GATHER-SCATTER", [
        "2022/09/01 14:00,010,GS_S1,020,GS_HUB,15000.00,Brazil Real,15000.00,Brazil Real,Wire,1",
        "2022/09/01 14:30,011,GS_S2,020,GS_HUB,16000.00,Brazil Real,16000.00,Brazil Real,Wire,1",
        "2022/09/01 16:00,020,GS_HUB,012,GS_D1,14500.00,Brazil Real,14500.00,Brazil Real,Wire,1",
        "2022/09/01 16:30,020,GS_HUB,013,GS_D2,15500.00,Brazil Real,15500.00,Brazil Real,Wire,1",
    ])
    # 6. STACK (Shekel)
    _add_pat("STACK", [
        "2022/09/01 17:00,010,ST_0,011,ST_1,30000.00,Shekel,30000.00,Shekel,Wire,1",
        "2022/09/01 19:00,011,ST_1,012,ST_2,28800.00,Shekel,28800.00,Shekel,Wire,1",
        "2022/09/01 21:00,012,ST_2,013,ST_3,27600.00,Shekel,27600.00,Shekel,Wire,1",
    ])
    # 7. BIPARTITE (Mexican Peso)
    _add_pat("BIPARTITE", [
        "2022/09/02 01:00,010,BP_L1,020,BP_R1,18000.00,Mexican Peso,18000.00,Mexican Peso,ACH,1",
        "2022/09/02 02:00,010,BP_L1,021,BP_R2,19000.00,Mexican Peso,19000.00,Mexican Peso,ACH,1",
    ])
    # 8. RANDOM (Bitcoin with scientific notation & high-precision decimal!)
    _add_pat("RANDOM", [
        "2022/09/02 03:00,010,RN_A,011,RN_B,1.25e-02,Bitcoin,1.25e-02,Bitcoin,Bitcoin,1",
        "2022/09/02 05:00,011,RN_B,012,RN_C,0.012345678912,Bitcoin,0.012345678912,Bitcoin,Bitcoin,1",
    ])

    # Background noise: in-window benign tx touching FI_HUB, FX leg, self-loop Reinvestment, zero-amount row
    csv_lines.extend([
        "2022/09/01 01:30,020,FI_HUB,099,BG_MERCH,250.00,US Dollar,250.00,US Dollar,Cheque,0",
        "2022/09/01 01:45,020,FI_HUB,020,FI_HUB,500.00,US Dollar,500.00,US Dollar,Reinvestment,0",
        "2022/09/01 01:50,020,FI_HUB,088,FX_DST,1000.00,Euro,1080.00,US Dollar,Wire,0",
        "2022/09/01 01:55,020,FI_HUB,077,ZERO_DST,0.00,US Dollar,0.00,US Dollar,Cheque,0",
    ])

    # Strictly-clean high-volume Hard Benign Controls with true 2-hop neighborhoods
    for b in range(3):
        hub = f"BEN_HUB_{b}"
        for k in range(3):
            in_peer = f"BEN_IN_{b}_{k}"
            mid_peer = f"BEN_MID_{b}_{k}"
            hop2_peer = f"BEN_H2_{b}_{k}"
            csv_lines.append(
                f"2022/09/01 {1 + k:02d}:10,030,{in_peer},031,{hub},4200.00,US Dollar,4200.00,US Dollar,ACH,0"
            )
            csv_lines.append(
                f"2022/09/01 {5 + k:02d}:10,031,{hub},032,{mid_peer},400.00,US Dollar,400.00,US Dollar,ACH,0"
            )
            # True hop-2 edge from mid_peer -> hop2_peer (NOT touching hub directly!)
            csv_lines.append(
                f"2022/09/01 {7 + k:02d}:10,032,{mid_peer},033,{hop2_peer},380.00,US Dollar,380.00,US Dollar,ACH,0"
            )

    trans_csv = tmp_path / "Synth8_Trans.csv"
    patterns_txt = tmp_path / "Synth8_Patterns.txt"
    trans_csv.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
    patterns_txt.write_text("\n".join(pat_lines) + "\n", encoding="utf-8")
    return trans_csv, patterns_txt


def test_streaming_slicer_all_8_topologies_duplicates_btc_and_symmetric_benign_controls(tmp_path: Path) -> None:
    trans_csv, patterns_txt = _write_synthetic_8_topology_csv_and_patterns(tmp_path)
    expected_csv_sha = hashlib.sha256(trans_csv.read_bytes()).hexdigest()
    expected_pat_sha = hashlib.sha256(patterns_txt.read_bytes()).hexdigest()

    res_2hop = stream_extract_amlworld_cases(
        trans_csv,
        patterns_txt,
        cases_per_typology=1,
        benign_control_count=3,
        ego_hops=2,
        window_pad_hours=12,
        max_bg_txs_per_case=100,
        seed=42,
    )
    stats = res_2hop.stats
    assert stats.trans_csv_sha256 == expected_csv_sha
    assert stats.patterns_txt_sha256 == expected_pat_sha
    assert stats.skipped_zero_or_invalid_rows == 1
    assert stats.fx_rows_in_csv == 1
    assert stats.self_loop_rows_in_csv == 1
    assert stats.duplicate_pattern_edges_matched == 1
    assert stats.rows_per_second > 0
    assert stats.peak_rss_mb >= 0

    # All 8 IBM AMLworld topologies extracted
    extracted_typs = {c.typology for c in res_2hop.laundering_cases}
    assert extracted_typs == set(ALL_AMLWORLD_TOPOLOGIES)

    # Duplicate-signature parallel edges preserved as 2 distinct IBM-xxxxxxx IDs in FAN-IN
    fan_in = next(c for c in res_2hop.laundering_cases if c.typology == "FAN-IN")
    assert len(fan_in.ground_truth_event_ids) == 3
    assert len(set(fan_in.ground_truth_event_ids)) == 3

    # Bitcoin scientific notation & 12-decimal quantization normalized cleanly, account_type == CRYPTO
    rnd_case = next(c for c in res_2hop.laundering_cases if c.typology == "RANDOM")
    assert all(rnd_case.ledger.accounts[a].account_type == "CRYPTO" for a in rnd_case.ground_truth_account_ids)
    btc_amts = {rnd_case.ledger.transactions[tid].amount for tid in rnd_case.ground_truth_event_ids}
    assert "0.0125" in btc_amts
    assert "0.0123456789" in btc_amts

    # Symmetric 2-hop benign controls capture hop-2 edges (strictly more edges than 1-hop) & zero dirty accounts
    res_1hop = stream_extract_amlworld_cases(
        trans_csv, patterns_txt, cases_per_typology=1, benign_control_count=3, ego_hops=1, seed=42
    )
    assert len(res_2hop.benign_controls) == 3
    dirty_subjs = {c.subject_account_id for c in res_2hop.laundering_cases}
    for bc in res_2hop.benign_controls:
        assert bc.subject_account_id not in dirty_subjs
        assert "BEN_HUB_" in bc.subject_account_id
        # Zero label leakage into CanonicalLedger serialized dict
        ledger_json = str(bc.ledger.to_dict())
        assert "Is Laundering" not in ledger_json
        assert "is_laundering" not in ledger_json
    total_txs_2hop = sum(len(bc.ledger.transactions) for bc in res_2hop.benign_controls)
    total_txs_1hop = sum(len(bc.ledger.transactions) for bc in res_1hop.benign_controls)
    assert total_txs_2hop > total_txs_1hop

    # Every multi-currency / non-USD / noisy case passes clean verification & Ed25519 + FinCEN XML 2.0
    signer = Ed25519Signer.generate()
    for case in res_2hop.laundering_cases:
        prop = build_clean_proposal(case)
        vres = verify_investigation(prop, case.ledger)
        assert vres.passed, f"{case.case_id} ({case.typology}) failed: {vres.violations}"
        bundle = compile_signed_bundle(prop, case.ledger, signer, include_fincen_xml=True)
        audit = verify_bundle_files(
            narrative_bytes=bundle.narrative_bytes,
            manifest_bytes=bundle.manifest_bytes,
            signatures_bytes=bundle.signatures_bytes,
            fincen_xml_bytes=bundle.fincen_xml_bytes,
            compiler_public_key_pem=signer.public_key_pem(),
        )
        assert audit.verified, f"{case.case_id} offline bundle failed: {audit.errors}"

    # Full real-Kaggle benchmark runner executes cleanly end-to-end on the 8-topology extraction
    bench = run_real_kaggle_empirical_benchmark(res_2hop, compare_smt_policy=True)
    assert bench["all_8_topologies_covered"] is True
    assert bench["clean_baseline"]["false_rejection_rate"] == 0.0
    assert bench["adversarial_on_real_slices"]["verified_leakage_rate"] == 0.0
    assert len(bench["pareto_frontier_auto_disposition"]["operating_points"]) >= 2


def test_load_amlworld_dataset_streams_and_matches_duplicate_edges(tmp_path: Path) -> None:
    trans_csv, patterns_txt = _write_synthetic_8_topology_csv_and_patterns(tmp_path)
    ledger, patterns = load_amlworld_dataset(trans_csv, patterns_path=patterns_txt, max_rows=1000)
    fan_in_pat = next(p for p in patterns if p.typology == "FAN-IN")
    assert len(fan_in_pat.transaction_ids) == 3
    assert len(set(fan_in_pat.transaction_ids)) == 3
    assert len(ledger.source_files) == 1
    assert ledger.source_files[0].sha256 == hashlib.sha256(trans_csv.read_bytes()).hexdigest()


def test_bug10a_benign_ego_excludes_hop2_laundering_edges_and_conserves_fx_counter_amount(tmp_path: Path) -> None:
    trans_csv, patterns_txt = _write_synthetic_8_topology_csv_and_patterns(tmp_path)
    # Inject a laundering-flagged hop-2 outgoing edge from BEN_MID_0_0 -> LAUND_MULE_HOP2
    extra_laund_line = (
        "2022/09/01 08:30,032,BEN_MID_0_0,099,LAUND_MULE_HOP2,9500.00,US Dollar,9500.00,US Dollar,Wire,1\n"
    )
    trans_csv.write_text(trans_csv.read_text(encoding="utf-8") + extra_laund_line, encoding="utf-8")

    res = stream_extract_amlworld_cases(
        trans_csv,
        patterns_txt,
        cases_per_typology=1,
        benign_control_count=3,
        ego_hops=2,
        window_pad_hours=12,
        max_bg_txs_per_case=100,
        seed=42,
    )
    assert res.stats.benign_ego_laundering_edge_overlap == 0
    for bc in res.benign_controls:
        assert "B099_LAUND_MULE_HOP2" not in bc.ledger.accounts
        for tx in bc.ledger.transactions.values():
            assert tx.target_account_id != "B099_LAUND_MULE_HOP2"

    # Verify FX_CONVERSION row in FAN-IN slice preserves Amount Received (fx_counter_amount = 1000 EUR)
    fan_in = next(c for c in res.laundering_cases if c.typology == "FAN-IN")
    fx_txs = [tx for tx in fan_in.ledger.transactions.values() if tx.event_type == "FX_CONVERSION"]
    assert len(fx_txs) == 1
    assert fx_txs[0].amount == "1080"
    assert fx_txs[0].currency == "USD"
    assert fx_txs[0].fx_counter_amount == "1000"
    assert fx_txs[0].fx_counter_currency == "EUR"
    assert fan_in.ledger.eligibility(fx_txs[0].id) == (True, None)
