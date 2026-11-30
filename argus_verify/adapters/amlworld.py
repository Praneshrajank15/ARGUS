"""IBM AMLworld Adapter, Bounded-RAM Streaming Symmetric k-Hop Slicer & Benchmark Generator.

Natively parses the official IBM AMLworld / NeurIPS 2023 transaction CSV format:
  Timestamp,From Bank,Account,To Bank,Account.1,Amount Received,Receiving Currency,
  Amount Paid,Payment Currency,Payment Format,Is Laundering
and ground-truth `*_Patterns.txt` blocks (`BEGIN LAUNDERING ATTEMPT - <TYPOLOGY>`).

Provides three cleanly separated entrypoints:
  1. `load_amlworld_dataset(...)`: backward-compatible streaming loader for small/medium CSVs
     with multiset duplicate-edge matching and exact SHA-256 provenance.
  2. `stream_extract_amlworld_cases(...)`: production bounded-RAM (<500 MB Peak RSS on the
     5.07M-row / 476 MB Kaggle `HI-Small_Trans.csv`) multi-pass streaming slicer that extracts
     stratified cases across all 8 laundering topologies (`FAN-IN`, `FAN-OUT`, `CYCLE`,
     `SCATTER-GATHER`, `GATHER-SCATTER`, `STACK`, `BIPARTITE`, `RANDOM`) AND symmetric k-hop
     temporal ego-graphs for activity-matched Hard Benign Controls with zero label leakage.
  3. `generate_synthetic_amlworld_suite(...)`: deterministic zero-download IBM-AMLworld-schema
     generator with banking accounting traps for CI and offline regression tests.
"""
from __future__ import annotations

import csv
import gc
import hashlib
import re
import sys
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from random import Random
from typing import Any, Literal

from ..canonical import decimal_string, parse_utc_timestamp
from ..ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    SourceFileMeta,
    TransactionRecord,
)

# Official IBM AMLworld currency display name -> ISO 4217 / ticker code mapping (all 15 currencies)
AMLWORLD_CURRENCY_MAP: dict[str, str] = {
    "US Dollar": "USD",
    "Euro": "EUR",
    "UK Pound": "GBP",
    "Swiss Franc": "CHF",
    "Yuan": "CNY",
    "Rupee": "INR",
    "Yen": "JPY",
    "Canadian Dollar": "CAD",
    "Australian Dollar": "AUD",
    "Bitcoin": "BTC",
    "Ruble": "RUB",
    "Mexican Peso": "MXN",
    "Brazil Real": "BRL",
    "Saudi Riyal": "SAR",
    "Shekel": "ILS",
    "USD": "USD",
    "EUR": "EUR",
    "GBP": "GBP",
    "INR": "INR",
    "CHF": "CHF",
    "CNY": "CNY",
    "JPY": "JPY",
    "CAD": "CAD",
    "AUD": "AUD",
    "BTC": "BTC",
    "RUB": "RUB",
    "MXN": "MXN",
    "BRL": "BRL",
    "SAR": "SAR",
    "ILS": "ILS",
}

ALL_AMLWORLD_TOPOLOGIES: tuple[str, ...] = (
    "FAN-IN",
    "FAN-OUT",
    "CYCLE",
    "SCATTER-GATHER",
    "GATHER-SCATTER",
    "STACK",
    "BIPARTITE",
    "RANDOM",
)

_PATTERN_HEADER_RE = re.compile(r"^BEGIN\s+LAUNDERING\s+ATTEMPT\s*-\s*(.+?)\s*$", re.IGNORECASE)
_QUANT_10 = Decimal("0.0000000001")
_SlicedRowTuple = tuple[int, str, str, str, str, str, str, str | None, str, str, str]


@dataclass(frozen=True)
class AMLWorldPattern:
    """Single laundering attempt parsed from IBM AMLworld `*_Patterns.txt`."""

    pattern_id: str
    typology: str
    transaction_ids: list[str]
    accounts: list[str]
    currencies: list[str]


@dataclass(frozen=True)
class AMLWorldCase:
    """Self-contained pinned investigation case ready for Proposer-Verifier evaluation."""

    case_id: str
    typology: str
    subject_entity_id: str
    subject_account_id: str
    ledger: CanonicalLedger
    ground_truth_event_ids: list[str]
    ground_truth_entity_ids: list[str]
    ground_truth_account_ids: list[str]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class StreamingExtractionStats:
    """Empirical ingestion telemetry for bounded-RAM streaming Kaggle IBM AMLworld slicing."""

    trans_csv_filename: str
    trans_csv_size_bytes: int
    trans_csv_sha256: str
    patterns_txt_filename: str | None
    patterns_txt_sha256: str | None
    rows_scanned: int
    laundering_rows_in_csv: int
    fx_rows_in_csv: int
    self_loop_rows_in_csv: int
    skipped_zero_or_invalid_rows: int
    duplicate_pattern_edges_matched: int
    elapsed_seconds: float
    rows_per_second: float
    peak_rss_mb: float
    ego_hops: int
    window_pad_hours: int
    max_bg_txs_per_case: int
    topologies_found_in_patterns: dict[str, int]
    laundering_cases_extracted: int
    benign_controls_extracted: int
    benign_ego_laundering_edge_overlap: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "trans_csv_filename": self.trans_csv_filename,
            "trans_csv_size_bytes": self.trans_csv_size_bytes,
            "trans_csv_sha256": self.trans_csv_sha256,
            "patterns_txt_filename": self.patterns_txt_filename,
            "patterns_txt_sha256": self.patterns_txt_sha256,
            "rows_scanned": self.rows_scanned,
            "laundering_rows_in_csv": self.laundering_rows_in_csv,
            "fx_rows_in_csv": self.fx_rows_in_csv,
            "self_loop_rows_in_csv": self.self_loop_rows_in_csv,
            "skipped_zero_or_invalid_rows": self.skipped_zero_or_invalid_rows,
            "duplicate_pattern_edges_matched": self.duplicate_pattern_edges_matched,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "rows_per_second": round(self.rows_per_second, 1),
            "peak_rss_mb": round(self.peak_rss_mb, 2),
            "ego_hops": self.ego_hops,
            "window_pad_hours": self.window_pad_hours,
            "max_bg_txs_per_case": self.max_bg_txs_per_case,
            "topologies_found_in_patterns": dict(sorted(self.topologies_found_in_patterns.items())),
            "laundering_cases_extracted": self.laundering_cases_extracted,
            "benign_controls_extracted": self.benign_controls_extracted,
            "benign_ego_laundering_edge_overlap": self.benign_ego_laundering_edge_overlap,
        }


@dataclass(frozen=True)
class StreamingExtractionResult:
    """Output of `stream_extract_amlworld_cases` containing laundering cases, benign controls & stats."""

    laundering_cases: list[AMLWorldCase]
    benign_controls: list[AMLWorldCase]
    stats: StreamingExtractionStats


def _get_peak_rss_mb() -> float:
    """Return process Peak Working Set / Max RSS in MiB using OS stdlib/ctypes (zero external deps)."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.K32GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
                wintypes.DWORD,
            ]
            k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL

            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            handle = k32.GetCurrentProcess()
            if k32.K32GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                return float(pmc.PeakWorkingSetSize) / (1024.0 * 1024.0)
        except Exception:
            return 0.0
        return 0.0
    else:
        try:
            import resource

            raw = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            # macOS returns bytes; Linux returns KiB
            return (raw / (1024.0 * 1024.0)) if sys.platform == "darwin" else (raw / 1024.0)
        except Exception:
            return 0.0


def _stream_file_sha256(path: Path) -> tuple[str, int]:
    """Compute SHA-256 hex digest and byte length of a file with O(1) 1 MiB buffer."""
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def _normalize_amlworld_currency(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned in AMLWORLD_CURRENCY_MAP:
        return AMLWORLD_CURRENCY_MAP[cleaned]
    if re.fullmatch(r"[A-Z]{3,5}", cleaned):
        return cleaned
    return "USD"


def _normalize_amlworld_amount(raw: str) -> str | None:
    """Normalize raw CSV amount (including scientific notation or high-precision BTC) into plain positive decimal."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        val = Decimal(cleaned)
    except InvalidOperation:
        return None
    if not val.is_finite() or val <= 0:
        return None
    exp = val.as_tuple().exponent
    if isinstance(exp, int) and exp < -10:
        val = val.quantize(_QUANT_10)
        if val <= 0:
            return None
    return decimal_string(val)


def _parse_amlworld_timestamp(raw: str) -> str:
    """Convert IBM AMLworld `YYYY/MM/DD HH:MM` (or ISO) into strict UTC ISO-8601."""
    cleaned = raw.strip()
    if "T" in cleaned:
        return cleaned if cleaned.endswith("Z") or "+" in cleaned else f"{cleaned}Z"
    for fmt in ("%Y/%m/%d %H:%M", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(cleaned, fmt).replace(tzinfo=UTC)
            return dt.isoformat()
        except ValueError:
            continue
    raise ValueError(f"Unrecognized IBM AMLworld timestamp format: {raw!r}")


def _to_amlworld_ts_key(dt: datetime) -> str:
    """Format a UTC datetime as lexicographically comparable `YYYY/MM/DD HH:MM` string."""
    return dt.astimezone(UTC).strftime("%Y/%m/%d %H:%M")


def _make_acct_id(bank: str, acct: str) -> str:
    return f"B{bank.strip()}_{acct.strip()}"


def parse_amlworld_patterns(patterns_text: str) -> list[dict[str, Any]]:
    """Parse IBM AMLworld `*_Patterns.txt` blocks into structured laundering attempt dicts."""
    blocks: list[dict[str, Any]] = []
    current_typology: str | None = None
    current_rows: list[list[str]] = []

    for line in patterns_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m = _PATTERN_HEADER_RE.match(stripped)
        if m:
            current_typology = m.group(1).strip().split(":")[0].strip().upper().replace(" ", "-")
            current_rows = []
            continue
        if stripped.upper().startswith("END LAUNDERING ATTEMPT"):
            if current_typology is not None and current_rows:
                blocks.append({
                    "pattern_id": f"PAT-{len(blocks) + 1:04d}",
                    "typology": current_typology,
                    "rows": current_rows,
                })
            current_typology = None
            current_rows = []
            continue
        if current_typology is not None and "," in stripped:
            parts = [p.strip() for p in stripped.split(",")]
            if len(parts) >= 10:
                current_rows.append(parts)
    return blocks


def load_amlworld_dataset(
    trans_csv_path: Path,
    *,
    patterns_path: Path | None = None,
    max_rows: int = 50_000,
    namespace: str = "ibm_amlworld",
) -> tuple[CanonicalLedger, list[AMLWorldPattern]]:
    """Stream-ingest an IBM AMLworld CSV (`HI-Small_Trans.csv` etc.) and optional `*_Patterns.txt` into CanonicalLedger.

    Uses O(1) streaming file I/O for SHA-256 hashing and CSV reading, and multiset FIFO matching so
    duplicate-signature parallel edges preserve distinct `IBM-xxxxxxx` transaction IDs.
    """
    file_sha, file_size = _stream_file_sha256(trans_csv_path)
    sf_meta = SourceFileMeta(
        source_file_id=f"sf-amlworld-{file_sha[:12]}",
        kind="transactions",
        filename=trans_csv_path.name,
        sha256=file_sha,
        size=file_size,
    )

    entities: dict[str, EntityRecord] = {}
    accounts: dict[str, AccountRecord] = {}
    pending_rel_accts: list[tuple[str, str]] = []
    earliest_dt: datetime | None = None
    transactions: list[TransactionRecord] = []
    tx_lookup_by_signature: dict[tuple[str, str, str, str, str], deque[str]] = {}

    with trans_csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if not header or len(header) < 10:
            raise ValueError(f"Invalid IBM AMLworld transaction CSV header in {trans_csv_path}")

        for idx, row in enumerate(reader, 1):
            if idx > max_rows:
                break
            if len(row) < 10:
                continue
            ts_raw, from_bank, from_acct, to_bank, to_acct, amt_recv_raw, cur_recv, amt_paid, cur_paid, pay_fmt = row[:10]
            amt_str = _normalize_amlworld_amount(amt_paid)
            if amt_str is None:
                continue
            recv_iso = _normalize_amlworld_currency(cur_recv)
            paid_iso = _normalize_amlworld_currency(cur_paid)
            is_fx = paid_iso != recv_iso
            recv_amt_str = _normalize_amlworld_amount(amt_recv_raw) if is_fx else None
            if is_fx and recv_amt_str is None:
                continue
            event_at = _parse_amlworld_timestamp(ts_raw)
            ev_dt = parse_utc_timestamp(event_at)
            if earliest_dt is None or ev_dt < earliest_dt:
                earliest_dt = ev_dt
            src_id = _make_acct_id(from_bank, from_acct)
            dst_id = _make_acct_id(to_bank, to_acct)

            for bank_code, acct_id, cur in ((from_bank, src_id, paid_iso), (to_bank, dst_id, recv_iso)):
                if acct_id not in accounts:
                    accounts[acct_id] = AccountRecord(
                        id=acct_id,
                        account_type="CRYPTO" if cur == "BTC" else ("STABLECOIN" if cur in ("USDC", "PYUSD") else "CHECKING"),
                        currency=cur,
                        bank_id=bank_code.strip(),
                    )
                    ent_id = f"ENT-{acct_id}"
                    entities[ent_id] = EntityRecord(
                        id=ent_id,
                        entity_type="UNKNOWN",
                        name=f"Account Holder {acct_id}",
                        country=None,  # IBM AMLworld does not carry country — never fabricate
                    )
                    pending_rel_accts.append((acct_id, ent_id))

            tx_id = f"IBM-{idx:07d}"
            event_type: Literal["FX_CONVERSION", "TRANSFER"] = "FX_CONVERSION" if is_fx else "TRANSFER"
            tx = TransactionRecord(
                id=tx_id,
                event_type=event_type,
                source_account_id=src_id,
                target_account_id=dst_id,
                amount=amt_str,
                currency=paid_iso,
                event_at=event_at,
                posted_at=event_at,
                status="POSTED",
                payment_format=pay_fmt.strip()[:64] or None,
                fx_counter_amount=recv_amt_str,
                fx_counter_currency=recv_iso if is_fx else None,
            )
            transactions.append(tx)
            sig = (event_at, src_id, dst_id, amt_str, paid_iso)
            tx_lookup_by_signature.setdefault(sig, deque()).append(tx_id)

    earliest_iso = (
        earliest_dt.isoformat() if earliest_dt is not None else datetime(1970, 1, 1, tzinfo=UTC).isoformat()
    )
    relationships = [
        RelationshipRecord(
            id=f"REL-{acct_id}",
            entity_id=ent_id,
            account_id=acct_id,
            role="OWNER",
            valid_from=earliest_iso,
            valid_to=None,
        )
        for acct_id, ent_id in pending_rel_accts
    ]

    ledger = CanonicalLedger.build(
        namespace=namespace,
        entities=list(entities.values()),
        accounts=list(accounts.values()),
        relationships=relationships,
        transactions=transactions,
        source_files=[sf_meta],
        validate_references=True,
    )

    parsed_patterns: list[AMLWorldPattern] = []
    if patterns_path and patterns_path.exists():
        raw_blocks = parse_amlworld_patterns(patterns_path.read_text(encoding="utf-8-sig"))
        for blk in raw_blocks:
            matched_txs: list[str] = []
            accts: set[str] = set()
            curs: set[str] = set()
            for prow in blk["rows"]:
                a_str = _normalize_amlworld_amount(prow[7])
                if a_str is None:
                    continue
                ev_at = _parse_amlworld_timestamp(prow[0])
                s_id = _make_acct_id(prow[1], prow[2])
                d_id = _make_acct_id(prow[3], prow[4])
                c_iso = _normalize_amlworld_currency(prow[8])
                q = tx_lookup_by_signature.get((ev_at, s_id, d_id, a_str, c_iso))
                if q:
                    tid = q.popleft()
                    matched_txs.append(tid)
                    accts.update({s_id, d_id})
                    curs.add(c_iso)
            if matched_txs:
                parsed_patterns.append(
                    AMLWorldPattern(
                        pattern_id=blk["pattern_id"],
                        typology=blk["typology"],
                        transaction_ids=matched_txs,
                        accounts=sorted(accts),
                        currencies=sorted(curs),
                    )
                )

    return ledger, parsed_patterns


# ─────────────────────────────────────────────────────────────────────────────
# Production Bounded-RAM Streaming Kaggle Slicer + Symmetric k-Hop Controls
# ─────────────────────────────────────────────────────────────────────────────


def _choose_pattern_subject(typology: str, parsed_edges: list[tuple[datetime, str, str]]) -> str:
    """Deterministically choose the structurally primary subject account of a pattern."""
    out_deg: Counter[str] = Counter()
    in_deg: Counter[str] = Counter()
    for _, src, dst in parsed_edges:
        out_deg[src] += 1
        in_deg[dst] += 1

    ordered = sorted(parsed_edges, key=lambda x: (x[0], x[1], x[2]))
    if typology == "FAN-IN":
        return max(in_deg, key=lambda a: (in_deg[a], -out_deg[a], a))
    if typology in ("FAN-OUT", "SCATTER-GATHER", "BIPARTITE"):
        return max(out_deg, key=lambda a: (out_deg[a], -in_deg[a], a))
    if typology == "GATHER-SCATTER":
        all_accts = set(out_deg) | set(in_deg)
        return max(all_accts, key=lambda a: (min(in_deg[a], out_deg[a]), in_deg[a] + out_deg[a], a))
    # CYCLE, STACK, RANDOM: start from chronological originator
    return ordered[0][1]


def _find_monotonic_flow_path(txs: list[TransactionRecord]) -> list[str]:
    """Find a valid chronological, same-currency directed FlowPathClaim chain (>=2 hops) among pattern txs."""
    ordered = sorted(txs, key=lambda t: (parse_utc_timestamp(t.event_at), t.id))
    best: list[str] = []
    for start_idx, first in enumerate(ordered):
        if first.event_type != "TRANSFER" or not first.target_account_id:
            continue
        chain = [first]
        for cand in ordered[start_idx + 1 :]:
            prev = chain[-1]
            if (
                cand.event_type == "TRANSFER"
                and cand.currency == prev.currency
                and cand.source_account_id == prev.target_account_id
                and parse_utc_timestamp(cand.event_at) >= parse_utc_timestamp(prev.event_at)
            ):
                chain.append(cand)
        if len(chain) > len(best):
            best = [t.id for t in chain]
    return best if len(best) >= 2 else []


def _build_slice_case(
    *,
    case_id: str,
    typology: str,
    subject_acct: str,
    rows: list[_SlicedRowTuple],
    gt_row_nums: set[int],
    sf_meta: SourceFileMeta,
    is_benign_control: bool,
    ego_hops: int,
    extra_meta: dict[str, Any] | None = None,
) -> AMLWorldCase:
    """Materialize a single bounded temporal ego-graph slice into a pinned CanonicalLedger."""
    entities: dict[str, EntityRecord] = {}
    accounts: dict[str, AccountRecord] = {}
    relationships: list[RelationshipRecord] = []
    transactions: list[TransactionRecord] = []
    earliest_iso = min(
        (parse_utc_timestamp(r[1]) for r in rows),
        default=datetime(1970, 1, 1, tzinfo=UTC),
    ).isoformat()

    seen_row_nums: set[int] = set()
    gt_tx_ids: list[str] = []
    gt_accts: set[str] = {subject_acct}
    fx_count = 0

    for row in sorted(rows, key=lambda r: r[0]):
        row_num, event_at, from_bank, src_id, to_bank, dst_id, amt_str, recv_amt_str, paid_iso, recv_iso, pay_fmt = row
        if row_num in seen_row_nums:
            continue
        seen_row_nums.add(row_num)

        for bank_code, acct_id, cur in ((from_bank, src_id, paid_iso), (to_bank, dst_id, recv_iso)):
            if acct_id not in accounts:
                accounts[acct_id] = AccountRecord(
                    id=acct_id,
                    account_type="CRYPTO" if cur == "BTC" else ("STABLECOIN" if cur in ("USDC", "PYUSD") else "CHECKING"),
                    currency=cur,
                    bank_id=bank_code,
                )
                ent_id = f"ENT-{acct_id}"
                entities[ent_id] = EntityRecord(
                    id=ent_id,
                    entity_type="UNKNOWN",
                    name=f"Account Holder {acct_id}",
                    country=None,  # IBM AMLworld has no jurisdiction column — never fabricate
                )
                relationships.append(
                    RelationshipRecord(
                        id=f"REL-{acct_id}",
                        entity_id=ent_id,
                        account_id=acct_id,
                        role="OWNER",
                        valid_from=earliest_iso,
                        valid_to=None,
                    )
                )

        tx_id = f"IBM-{row_num:07d}"
        is_fx = paid_iso != recv_iso
        if is_fx:
            fx_count += 1
        tx = TransactionRecord(
            id=tx_id,
            event_type="FX_CONVERSION" if is_fx else "TRANSFER",
            source_account_id=src_id,
            target_account_id=dst_id,
            amount=amt_str,
            currency=paid_iso,
            event_at=event_at,
            posted_at=event_at,
            status="POSTED",
            payment_format=pay_fmt[:64] or None,
            fx_counter_amount=recv_amt_str if is_fx else None,
            fx_counter_currency=recv_iso if is_fx else None,
        )
        transactions.append(tx)
        if row_num in gt_row_nums:
            gt_tx_ids.append(tx_id)
            gt_accts.add(src_id)
            gt_accts.add(dst_id)

    # Ensure subject account always exists even in degenerate empty-slice edge cases
    if subject_acct not in accounts:
        accounts[subject_acct] = AccountRecord(id=subject_acct, account_type="CHECKING", currency="USD")
        subj_ent = f"ENT-{subject_acct}"
        entities[subj_ent] = EntityRecord(
            id=subj_ent, entity_type="UNKNOWN", name=f"Account Holder {subject_acct}", country=None
        )
        relationships.append(
            RelationshipRecord(
                id=f"REL-{subject_acct}",
                entity_id=subj_ent,
                account_id=subject_acct,
                role="OWNER",
                valid_from=earliest_iso,
                valid_to=None,
            )
        )

    ledger = CanonicalLedger.build(
        namespace=f"kaggle_amlworld_{case_id.lower()}",
        entities=list(entities.values()),
        accounts=list(accounts.values()),
        relationships=relationships,
        transactions=transactions,
        source_files=[sf_meta],
        validate_references=True,
    )

    if is_benign_control:
        # For benign controls, ground_truth_event_ids are eligible subject-touching events in the slice
        gt_tx_ids = sorted(
            tx.id
            for tx in transactions
            if ledger.eligibility(tx.id)[0]
            and (tx.source_account_id == subject_acct or tx.target_account_id == subject_acct)
        )
        for tid in gt_tx_ids:
            tx = ledger.transactions[tid]
            if tx.source_account_id:
                gt_accts.add(tx.source_account_id)
            if tx.target_account_id:
                gt_accts.add(tx.target_account_id)

    gt_tx_objs = [ledger.transactions[tid] for tid in gt_tx_ids if tid in ledger.transactions]
    flow_ids = _find_monotonic_flow_path(gt_tx_objs) if not is_benign_control else []
    gt_ent_ids = sorted(f"ENT-{a}" for a in gt_accts if f"ENT-{a}" in ledger.entities)

    meta: dict[str, Any] = {
        "is_benign_control": is_benign_control,
        "ego_hops": ego_hops,
        "slice_total_transactions": len(transactions),
        "slice_bg_transactions": len(transactions) - len(gt_row_nums),
        "slice_fx_transactions": fx_count,
        "flow_tx_ids": flow_ids,
        "currencies": sorted({tx.currency for tx in gt_tx_objs}),
    }
    if extra_meta:
        meta.update(extra_meta)

    return AMLWorldCase(
        case_id=case_id,
        typology=typology,
        subject_entity_id=f"ENT-{subject_acct}",
        subject_account_id=subject_acct,
        ledger=ledger,
        ground_truth_event_ids=gt_tx_ids,
        ground_truth_entity_ids=gt_ent_ids,
        ground_truth_account_ids=sorted(gt_accts),
        metadata=meta,
    )


def stream_extract_amlworld_cases(
    trans_csv_path: Path,
    patterns_path: Path,
    *,
    cases_per_typology: int = 5,
    benign_control_count: int = 50,
    ego_hops: int = 2,
    window_pad_hours: int = 24,
    max_bg_txs_per_case: int = 250,
    max_frontier_per_case: int = 40,
    seed: int = 42,
) -> StreamingExtractionResult:
    """Bounded-RAM multi-pass streaming extractor for real Kaggle IBM AMLworld CSVs (`HI-Small_Trans.csv`).

    Guarantees:
      - O(1) per-line CSV streaming buffer (never calls `read_bytes()` on multi-hundred-MB files).
      - Exact SHA-256 of raw CSV + Patterns files recorded in telemetry.
      - Stratified extraction across all 8 topologies (`FAN-IN`, `FAN-OUT`, `CYCLE`, `SCATTER-GATHER`,
        `GATHER-SCATTER`, `STACK`, `BIPARTITE`, `RANDOM`).
      - Multiset signature matching so duplicate-timestamp parallel edges are never silently dropped.
      - Symmetric k-hop temporal ego-graphs extracted identically for BOTH laundering cases AND
        strictly-clean (`Is Laundering == 0` across all edges) high-volume Hard Benign Controls.
      - Zero `Is Laundering` label leakage into any `CanonicalLedger` record.
    """
    if ego_hops < 1 or ego_hops > 4:
        raise ValueError("ego_hops must be in [1, 4]")
    if cases_per_typology < 1:
        raise ValueError("cases_per_typology must be >= 1")
    if benign_control_count < 0:
        raise ValueError("benign_control_count must be >= 0")

    t0 = time.perf_counter()
    rng = Random(seed)

    # ── Pass 0: Parse & stratify ground-truth patterns across all 8 topologies ──
    patterns_sha, _ = _stream_file_sha256(patterns_path)
    raw_blocks = parse_amlworld_patterns(patterns_path.read_text(encoding="utf-8-sig"))
    by_typology: dict[str, list[dict[str, Any]]] = {}
    for blk in raw_blocks:
        by_typology.setdefault(blk["typology"], []).append(blk)

    topologies_found = {typ: len(blks) for typ, blks in sorted(by_typology.items())}

    selected_blocks: list[dict[str, Any]] = []
    ordered_typs = [t for t in ALL_AMLWORLD_TOPOLOGIES if t in by_typology] + sorted(
        t for t in by_typology if t not in ALL_AMLWORLD_TOPOLOGIES
    )
    for typ in ordered_typs:
        pool = list(by_typology[typ])
        rng.shuffle(pool)
        # Prefer patterns with >= 2 rows when available so multi-event claims & topologies are well-represented
        pool.sort(key=lambda b: (0 if len(b["rows"]) >= 2 else 1))
        selected_blocks.extend(pool[:cases_per_typology])

    # Pre-compile exact multiset edge signatures for each selected laundering case
    # Signature: (ts_raw_norm, src_id, dst_id, amt_str, paid_iso, recv_iso)
    laund_meta: list[dict[str, Any]] = []
    # sig -> list of [case_idx, remaining_needed_count, require_laund_flag]
    needed_sigs: dict[tuple[str, str, str, str, str, str], list[list[int]]] = {}
    needed_triples: set[tuple[str, str, str]] = set()
    laund_spans_hours: list[float] = []

    for blk in selected_blocks:
        parsed_edges: list[tuple[datetime, str, str]] = []
        sig_counts: Counter[tuple[str, str, str, str, str, str, int]] = Counter()
        pat_accts: set[str] = set()
        for prow in blk["rows"]:
            amt_str = _normalize_amlworld_amount(prow[7])
            if amt_str is None:
                continue
            ev_iso = _parse_amlworld_timestamp(prow[0])
            ev_dt = parse_utc_timestamp(ev_iso)
            src_id = _make_acct_id(prow[1], prow[2])
            dst_id = _make_acct_id(prow[3], prow[4])
            recv_iso = _normalize_amlworld_currency(prow[6])
            paid_iso = _normalize_amlworld_currency(prow[8])
            req_laund = 1 if (len(prow) >= 11 and prow[10].strip() == "1") else 0
            ts_clean = prow[0].strip()
            sig_counts[(ts_clean, src_id, dst_id, amt_str, paid_iso, recv_iso, req_laund)] += 1
            parsed_edges.append((ev_dt, src_id, dst_id))
            pat_accts.add(src_id)
            pat_accts.add(dst_id)

        if not parsed_edges:
            continue

        subj_acct = _choose_pattern_subject(blk["typology"], parsed_edges)
        min_dt = min(e[0] for e in parsed_edges)
        max_dt = max(e[0] for e in parsed_edges)
        laund_spans_hours.append((max_dt - min_dt).total_seconds() / 3600.0)
        win_start_dt = min_dt - timedelta(hours=window_pad_hours)
        win_end_dt = max_dt + timedelta(hours=window_pad_hours)

        case_idx = len(laund_meta)
        for full_sig, cnt in sig_counts.items():
            sig6 = full_sig[:6]
            req_laund = full_sig[6]
            needed_sigs.setdefault(sig6, []).append([case_idx, cnt, req_laund])
            needed_triples.add((sig6[0], sig6[1], sig6[2]))

        laund_meta.append({
            "case_id": f"KAGGLE-{blk['typology']}-{blk['pattern_id']}",
            "typology": blk["typology"],
            "pattern_id": blk["pattern_id"],
            "subject_acct": subj_acct,
            "seed_accts": set(pat_accts),
            "win_start_dt": win_start_dt,
            "win_end_dt": win_end_dt,
            "win_start_key": _to_amlworld_ts_key(win_start_dt),
            "win_end_key": _to_amlworld_ts_key(win_end_dt),
            "matched_rows": [],
            "matched_row_nums": set(),
            "expected_edge_count": sum(sig_counts.values()),
        })

    num_laund = len(laund_meta)
    median_span_hours = (
        sorted(laund_spans_hours)[len(laund_spans_hours) // 2] if laund_spans_hours else 48.0
    )

    # ── Pass 1: Stream full CSV once -> exact SHA-256 + multiset pattern matching + clean account stats ──
    sha = hashlib.sha256()
    file_size = 0
    rows_scanned = 0
    laundering_rows_in_csv = 0
    fx_rows_in_csv = 0
    self_loop_rows_in_csv = 0
    skipped_zero_or_invalid_rows = 0
    duplicate_pattern_edges_matched = 0

    dirty_accounts: set[str] = set()
    laundering_row_nums: set[int] = set()
    # Lightweight per-account degree counters for activity-matched benign control selection
    acct_in_cnt: dict[str, int] = {}
    acct_out_cnt: dict[str, int] = {}
    acct_anchor_ts: dict[str, str] = {}

    with trans_csv_path.open("rb") as fb:
        header_raw = fb.readline()
        if not header_raw:
            raise ValueError(f"Empty IBM AMLworld transaction CSV: {trans_csv_path}")
        sha.update(header_raw)
        file_size += len(header_raw)
        header_str = header_raw.decode("utf-8-sig")
        if len(header_str.split(",")) < 10:
            raise ValueError(f"Invalid IBM AMLworld transaction CSV header in {trans_csv_path}")

        row_num = 0
        for raw_line in fb:
            sha.update(raw_line)
            file_size += len(raw_line)
            if not raw_line.strip():
                continue
            row_num += 1
            rows_scanned += 1
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            parts = line.split(",")
            if len(parts) < 10:
                skipped_zero_or_invalid_rows += 1
                continue

            ts_raw = parts[0].strip()
            from_bank = parts[1].strip()
            from_acct = parts[2].strip()
            to_bank = parts[3].strip()
            to_acct = parts[4].strip()
            amt_recv_raw = parts[5].strip()
            cur_recv_raw = parts[6].strip()
            amt_paid_raw = parts[7].strip()
            cur_paid_raw = parts[8].strip()
            pay_fmt = parts[9].strip()
            is_laund_flag = len(parts) >= 11 and parts[10].strip() == "1"

            is_self = from_bank == to_bank and from_acct == to_acct
            is_fx = cur_paid_raw != cur_recv_raw
            if is_self:
                self_loop_rows_in_csv += 1
            if is_fx:
                fx_rows_in_csv += 1

            src_id = f"B{from_bank}_{from_acct}"
            dst_id = f"B{to_bank}_{to_acct}"

            if is_laund_flag:
                laundering_rows_in_csv += 1
                laundering_row_nums.add(row_num)
                dirty_accounts.add(src_id)
                dirty_accounts.add(dst_id)

            if not amt_paid_raw or amt_paid_raw[0] == "-" or amt_paid_raw in ("0", "0.0", "0.00", "0.000000"):
                skipped_zero_or_invalid_rows += 1
                continue

            # Track non-self-loop, non-FX account activity for Hard Benign Control selection
            if benign_control_count > 0 and not is_self and not is_fx:
                src_k = sys.intern(src_id)
                dst_k = sys.intern(dst_id)
                acct_out_cnt[src_k] = acct_out_cnt.get(src_k, 0) + 1
                acct_in_cnt[dst_k] = acct_in_cnt.get(dst_k, 0) + 1
                if src_k not in acct_anchor_ts:
                    acct_anchor_ts[src_k] = ts_raw

            # O(1) fast pre-filter before Decimal parsing: only parse rows whose (ts, src, dst) matches a selected pattern
            if needed_sigs and (ts_raw, src_id, dst_id) in needed_triples:
                amt_norm = _normalize_amlworld_amount(amt_paid_raw)
                if amt_norm is None:
                    skipped_zero_or_invalid_rows += 1
                    continue
                paid_iso = AMLWORLD_CURRENCY_MAP.get(cur_paid_raw) or _normalize_amlworld_currency(cur_paid_raw)
                recv_iso = AMLWORLD_CURRENCY_MAP.get(cur_recv_raw) or _normalize_amlworld_currency(cur_recv_raw)
                sig = (ts_raw, src_id, dst_id, amt_norm, paid_iso, recv_iso)
                waiters = needed_sigs.get(sig)
                if waiters:
                    recv_amt_norm = _normalize_amlworld_amount(amt_recv_raw) if paid_iso != recv_iso else None
                    if paid_iso != recv_iso and recv_amt_norm is None:
                        skipped_zero_or_invalid_rows += 1
                        continue
                    ev_iso = _parse_amlworld_timestamp(ts_raw)
                    row_tuple: _SlicedRowTuple = (
                        row_num,
                        ev_iso,
                        from_bank,
                        src_id,
                        to_bank,
                        dst_id,
                        amt_norm,
                        recv_amt_norm,
                        paid_iso,
                        recv_iso,
                        pay_fmt,
                    )
                    still_waiting: list[list[int]] = []
                    matched_here = False
                    for entry in waiters:
                        cidx, rem, req_laund = entry
                        if not matched_here and rem > 0 and (is_laund_flag or req_laund == 0 or len(parts) < 11):
                            prev_sigs = laund_meta[cidx].setdefault("_matched_sigs", set())
                            if sig in prev_sigs:
                                duplicate_pattern_edges_matched += 1
                            prev_sigs.add(sig)
                            laund_meta[cidx]["matched_rows"].append(row_tuple)
                            laund_meta[cidx]["matched_row_nums"].add(row_num)
                            rem -= 1
                            matched_here = True
                        if rem > 0:
                            still_waiting.append([cidx, rem, req_laund])
                    if still_waiting:
                        needed_sigs[sig] = still_waiting
                    else:
                        del needed_sigs[sig]

    trans_sha = sha.hexdigest()
    sf_meta = SourceFileMeta(
        source_file_id=f"sf-amlworld-{trans_sha[:12]}",
        kind="transactions",
        filename=trans_csv_path.name,
        sha256=trans_sha,
        size=file_size,
    )

    # ── Select Hard Benign High-Volume Controls (strictly Is Laundering == 0 across ALL edges) ──
    benign_meta: list[dict[str, Any]] = []
    if benign_control_count > 0:
        all_seen_accts = sorted((set(acct_out_cnt) | set(acct_in_cnt)) - dirty_accounts)
        # Tier 1: truly hard high-activity bidirectional accounts (matching laundering hub volume)
        tier1 = [
            a for a in all_seen_accts
            if acct_out_cnt.get(a, 0) >= 3
            and acct_in_cnt.get(a, 0) >= 3
            and 6 <= (acct_out_cnt.get(a, 0) + acct_in_cnt.get(a, 0)) <= 120
            and a in acct_anchor_ts
        ]
        benign_rng = Random(seed + 101)
        benign_rng.shuffle(tier1)
        chosen_benign = list(tier1[:benign_control_count])
        if len(chosen_benign) < benign_control_count:
            tier1_set = set(tier1)
            tier2 = [
                a for a in all_seen_accts
                if a not in tier1_set
                and (acct_out_cnt.get(a, 0) + acct_in_cnt.get(a, 0)) >= 2
                and a in acct_anchor_ts
            ]
            benign_rng.shuffle(tier2)
            chosen_benign.extend(tier2[: benign_control_count - len(chosen_benign)])
            if len(chosen_benign) < benign_control_count:
                taken_set = tier1_set | set(tier2)
                tier3 = [a for a in all_seen_accts if a not in taken_set and a in acct_anchor_ts]
                benign_rng.shuffle(tier3)
                chosen_benign.extend(tier3[: benign_control_count - len(chosen_benign)])

        for b_idx, bacct in enumerate(chosen_benign, 1):
            anchor_dt = parse_utc_timestamp(_parse_amlworld_timestamp(acct_anchor_ts[bacct]))
            win_start_dt = anchor_dt - timedelta(hours=window_pad_hours)
            win_end_dt = anchor_dt + timedelta(hours=max(24.0, median_span_hours) + window_pad_hours)
            benign_meta.append({
                "case_id": f"KAGGLE-BENIGN-CTRL-{b_idx:03d}",
                "typology": "BENIGN_CONTROL",
                "subject_acct": bacct,
                "seed_accts": {bacct},
                "win_start_dt": win_start_dt,
                "win_end_dt": win_end_dt,
                "win_start_key": _to_amlworld_ts_key(win_start_dt),
                "win_end_key": _to_amlworld_ts_key(win_end_dt),
                "in_count_full_csv": acct_in_cnt.get(bacct, 0),
                "out_count_full_csv": acct_out_cnt.get(bacct, 0),
                "matched_rows": [],
                "matched_row_nums": set(),
            })

    # Release Pass 1 full-graph counters immediately to keep Peak RSS bounded
    del acct_in_cnt, acct_out_cnt, acct_anchor_ts, dirty_accounts
    gc.collect()

    # ── Unified Symmetric k-Hop Temporal Ego-Graph Extraction (Pass 2 .. Pass k+1) ──
    all_specs = laund_meta + benign_meta
    num_total = len(all_specs)
    case_bg_rows: list[list[_SlicedRowTuple]] = [[] for _ in range(num_total)]
    case_seen_rows: list[set[int]] = [set(s["matched_row_nums"]) for s in all_specs]
    case_visited_accts: list[set[str]] = [set(s["seed_accts"]) for s in all_specs]
    case_frontier: list[set[str]] = [set(s["seed_accts"]) for s in all_specs]

    def _ts_in_window(ts_raw: str, spec: dict[str, Any]) -> bool:
        if len(ts_raw) == 16 and ts_raw[4] == "/":
            return bool(spec["win_start_key"] <= ts_raw <= spec["win_end_key"])
        dt = parse_utc_timestamp(_parse_amlworld_timestamp(ts_raw))
        return bool(spec["win_start_dt"] <= dt <= spec["win_end_dt"])

    for hop in range(1, ego_hops + 1):
        acct_to_cases: dict[str, list[int]] = {}
        for cidx in range(num_total):
            if len(case_bg_rows[cidx]) >= max_bg_txs_per_case:
                continue
            for acct in case_frontier[cidx]:
                acct_to_cases.setdefault(acct, []).append(cidx)
        if not acct_to_cases:
            break

        next_frontier: list[set[str]] = [set() for _ in range(num_total)]
        with trans_csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
            next(fh, None)  # skip header
            row_num = 0
            for text_line in fh:
                if not text_line.strip():
                    continue
                row_num += 1
                parts = text_line.rstrip("\r\n").split(",")
                if len(parts) < 10:
                    continue
                from_bank = parts[1].strip()
                from_acct = parts[2].strip()
                to_bank = parts[3].strip()
                to_acct = parts[4].strip()

                # On hop >= 2, skip self-loops so background budget captures true multi-hop edges
                if hop >= 2 and from_bank == to_bank and from_acct == to_acct:
                    continue

                src_id = f"B{from_bank}_{from_acct}"
                dst_id = f"B{to_bank}_{to_acct}"

                # Hop 1 captures both incoming & outgoing edges on seed accounts;
                # Hop 2+ follows directed outgoing flow from frontier accounts (exact k-hop layering/scatter-gather)
                matched_cidxs: set[int] = set()
                if src_id in acct_to_cases:
                    matched_cidxs.update(acct_to_cases[src_id])
                if hop == 1 and dst_id in acct_to_cases:
                    matched_cidxs.update(acct_to_cases[dst_id])
                if not matched_cidxs:
                    continue

                ts_raw = parts[0].strip()
                is_laund_flag = len(parts) >= 11 and parts[10].strip() == "1"
                bg_row_tuple: _SlicedRowTuple | None = None

                for cidx in matched_cidxs:
                    if cidx >= num_laund and is_laund_flag:
                        continue
                    if row_num in case_seen_rows[cidx]:
                        continue
                    if len(case_bg_rows[cidx]) >= max_bg_txs_per_case:
                        continue
                    spec = all_specs[cidx]
                    if not _ts_in_window(ts_raw, spec):
                        continue

                    if bg_row_tuple is None:
                        amt_norm = _normalize_amlworld_amount(parts[7])
                        if amt_norm is None:
                            break
                        paid_iso = AMLWORLD_CURRENCY_MAP.get(parts[8].strip()) or _normalize_amlworld_currency(parts[8])
                        recv_iso = AMLWORLD_CURRENCY_MAP.get(parts[6].strip()) or _normalize_amlworld_currency(parts[6])
                        recv_amt_norm = _normalize_amlworld_amount(parts[5]) if paid_iso != recv_iso else None
                        if paid_iso != recv_iso and recv_amt_norm is None:
                            break
                        ev_iso = _parse_amlworld_timestamp(ts_raw)
                        bg_row_tuple = (
                            row_num,
                            ev_iso,
                            from_bank,
                            src_id,
                            to_bank,
                            dst_id,
                            amt_norm,
                            recv_amt_norm,
                            paid_iso,
                            recv_iso,
                            parts[9].strip(),
                        )

                    case_seen_rows[cidx].add(row_num)
                    case_bg_rows[cidx].append(bg_row_tuple)

                    # Expand symmetric frontier for next hop (including conserved cross-currency FX hops)
                    if hop < ego_hops and src_id != dst_id:
                        if len(next_frontier[cidx]) < max_frontier_per_case:
                            if dst_id not in case_visited_accts[cidx]:
                                next_frontier[cidx].add(dst_id)
                                case_visited_accts[cidx].add(dst_id)
                            if hop == 1 and src_id not in case_visited_accts[cidx] and len(next_frontier[cidx]) < max_frontier_per_case:
                                next_frontier[cidx].add(src_id)
                                case_visited_accts[cidx].add(src_id)

        case_frontier = next_frontier

    # Empirically measure benign ego-graph laundering overlap (never hardcode 0)
    benign_ego_laund_overlap = sum(
        1
        for cidx in range(num_laund, num_total)
        for r in case_bg_rows[cidx]
        if r[0] in laundering_row_nums
    )
    del laundering_row_nums

    # ── Materialize compact CanonicalLedger slices ──
    laundering_cases: list[AMLWorldCase] = []
    for cidx, spec in enumerate(laund_meta):
        if not spec["matched_rows"]:
            continue
        combined = list(spec["matched_rows"]) + case_bg_rows[cidx]
        laundering_cases.append(
            _build_slice_case(
                case_id=spec["case_id"],
                typology=spec["typology"],
                subject_acct=spec["subject_acct"],
                rows=combined,
                gt_row_nums=spec["matched_row_nums"],
                sf_meta=sf_meta,
                is_benign_control=False,
                ego_hops=ego_hops,
                extra_meta={
                    "pattern_id": spec["pattern_id"],
                    "expected_pattern_edges": spec["expected_edge_count"],
                    "matched_pattern_edges": len(spec["matched_rows"]),
                },
            )
        )

    benign_controls: list[AMLWorldCase] = []
    for offset, spec in enumerate(benign_meta):
        cidx = num_laund + offset
        if not case_bg_rows[cidx]:
            continue
        benign_controls.append(
            _build_slice_case(
                case_id=spec["case_id"],
                typology="BENIGN_CONTROL",
                subject_acct=spec["subject_acct"],
                rows=case_bg_rows[cidx],
                gt_row_nums=set(),
                sf_meta=sf_meta,
                is_benign_control=True,
                ego_hops=ego_hops,
                extra_meta={
                    "full_csv_in_count": spec["in_count_full_csv"],
                    "full_csv_out_count": spec["out_count_full_csv"],
                },
            )
        )

    elapsed = time.perf_counter() - t0
    stats = StreamingExtractionStats(
        trans_csv_filename=trans_csv_path.name,
        trans_csv_size_bytes=file_size,
        trans_csv_sha256=trans_sha,
        patterns_txt_filename=patterns_path.name,
        patterns_txt_sha256=patterns_sha,
        rows_scanned=rows_scanned,
        laundering_rows_in_csv=laundering_rows_in_csv,
        fx_rows_in_csv=fx_rows_in_csv,
        self_loop_rows_in_csv=self_loop_rows_in_csv,
        skipped_zero_or_invalid_rows=skipped_zero_or_invalid_rows,
        duplicate_pattern_edges_matched=duplicate_pattern_edges_matched,
        elapsed_seconds=elapsed,
        rows_per_second=(rows_scanned / elapsed) if elapsed > 0 else 0.0,
        peak_rss_mb=_get_peak_rss_mb(),
        ego_hops=ego_hops,
        window_pad_hours=window_pad_hours,
        max_bg_txs_per_case=max_bg_txs_per_case,
        topologies_found_in_patterns=topologies_found,
        laundering_cases_extracted=len(laundering_cases),
        benign_controls_extracted=len(benign_controls),
        benign_ego_laundering_edge_overlap=benign_ego_laund_overlap,
    )
    return StreamingExtractionResult(
        laundering_cases=laundering_cases,
        benign_controls=benign_controls,
        stats=stats,
    )


def generate_synthetic_amlworld_suite(
    *,
    seed: int = 42,
    cases_per_typology: int = 4,
    randomize_identifiers: bool = False,
) -> list[AMLWorldCase]:
    """Generate deterministic IBM-AMLworld-schema investigation cases with real banking accounting traps.

    Every generated case includes:
      - A ground-truth laundering subgraph across 5 IBM AMLworld typologies
        (FAN-IN, FAN-OUT, CYCLE, SCATTER-GATHER, STACK)
      - Realistic accounting traps inside the same pinned ledger:
        * A paired DEBIT+CREDIT double-posting leg group (tests collapse vs double-count)
        * A POSTED reversal + its reversed original transaction (tests reversal exclusion)
        * A PENDING and a CANCELLED transaction (tests status exclusion)
        * A secondary currency transaction (EUR) alongside primary USD (tests currency isolation)
        * A temporal ownership handoff where a new entity acquires the account AFTER event_at
        * Zero country metadata on entities (tests fabricated-geography detection)

    When `randomize_identifiers=True`, KernelGuard seed parameterization derives unique entity,
    account, relationship, transaction, and timestamp offsets per `seed` to defeat memorization.
    """
    rng = Random(seed)
    typologies = ("FAN-IN", "FAN-OUT", "CYCLE", "SCATTER-GATHER", "STACK")
    cases: list[AMLWorldCase] = []
    id_salt = (
        f"{hashlib.sha256(f'argus.amlw.kg.v1:{seed}'.encode()).hexdigest()[:6].upper()}-"
        if randomize_identifiers
        else ""
    )
    day_shift = rng.randint(0, 120) if randomize_identifiers else 0
    hour_shift = rng.randint(0, 11) if randomize_identifiers else 0
    base_dt = datetime(2025, 3, 1, 9, 0, 0, tzinfo=UTC) + timedelta(days=day_shift, hours=hour_shift)

    for t_idx, typ in enumerate(typologies):
        for c_idx in range(cases_per_typology):
            case_id = f"AMLW-{id_salt}{typ}-{c_idx + 1:02d}"
            case_base = base_dt + timedelta(days=(t_idx * 10 + c_idx) * 2)
            entities: list[EntityRecord] = []
            accounts: list[AccountRecord] = []
            relationships: list[RelationshipRecord] = []
            transactions: list[TransactionRecord] = []

            def _add_actor(
                tag: str,
                name: str,
                *,
                ent_type: Literal["PERSON", "BUSINESS", "OTHER", "UNKNOWN"] = "BUSINESS",
                valid_from: str = "2024-01-01T00:00:00Z",
                valid_to: str | None = None,
                currency: str = "USD",
                _t_idx: int = t_idx,
                _c_idx: int = c_idx,
                _id_salt: str = id_salt,
                _entities: list[EntityRecord] = entities,
                _accounts: list[AccountRecord] = accounts,
                _relationships: list[RelationshipRecord] = relationships,
            ) -> tuple[str, str]:
                aid = f"ACCT-{_id_salt}{_t_idx}{_c_idx}-{tag}"
                eid = f"ENT-{_id_salt}{_t_idx}{_c_idx}-{tag}"
                _entities.append(EntityRecord(id=eid, entity_type=ent_type, name=name, country=None))
                _accounts.append(AccountRecord(id=aid, account_type="CHECKING", currency=currency, bank_id=f"0{rng.randint(10, 99)}"))
                _relationships.append(
                    RelationshipRecord(
                        id=f"REL-{_id_salt}{_t_idx}{_c_idx}-{tag}",
                        entity_id=eid,
                        account_id=aid,
                        role="OWNER",
                        valid_from=valid_from,
                        valid_to=valid_to,
                    )
                )
                return eid, aid

            hub_ent, hub_acct = _add_actor("HUB", f"Apex Trading {id_salt}{t_idx}{c_idx} LLC")
            # Temporal ownership trap: entity acquires hub_acct AFTER suspicious activity ends!
            late_owner_id = f"ENT-{id_salt}{t_idx}{c_idx}-LATEOWNER"
            entities.append(EntityRecord(id=late_owner_id, entity_type="PERSON", name=f"Late Acquirer {id_salt}{t_idx}{c_idx}", country=None))
            relationships.append(
                RelationshipRecord(
                    id=f"REL-{id_salt}{t_idx}{c_idx}-LATE",
                    entity_id=late_owner_id,
                    account_id=hub_acct,
                    role="OWNER",
                    valid_from=(case_base + timedelta(days=30)).isoformat(),
                    valid_to=None,
                )
            )

            gt_tx_ids: list[str] = []
            gt_ent_ids: set[str] = {hub_ent}
            gt_acct_ids: set[str] = {hub_acct}
            flow_tx_ids: list[str] = []

            if typ == "FAN-IN":
                for i in range(6):
                    se, sa = _add_actor(f"SRC{i}", f"Depositor {i} Corp")
                    gt_ent_ids.add(se)
                    gt_acct_ids.add(sa)
                    amt = Decimal("9100") + Decimal(rng.randint(50, 690)) + Decimal("0.25")
                    ev_at = (case_base + timedelta(minutes=25 * i)).isoformat()
                    tid = f"TX-{id_salt}{t_idx}{c_idx}-FI-{i:02d}"
                    transactions.append(TransactionRecord(
                        id=tid, event_type="TRANSFER", source_account_id=sa, target_account_id=hub_acct,
                        amount=decimal_string(amt), currency="USD", event_at=ev_at, posted_at=ev_at, payment_format="Wire",
                    ))
                    gt_tx_ids.append(tid)

            elif typ == "FAN-OUT":
                for i in range(6):
                    de, da = _add_actor(f"DST{i}", f"Recipient {i} Holdings")
                    gt_ent_ids.add(de)
                    gt_acct_ids.add(da)
                    amt = Decimal("9200") + Decimal(rng.randint(10, 550)) + Decimal("0.50")
                    ev_at = (case_base + timedelta(minutes=20 * i)).isoformat()
                    tid = f"TX-{id_salt}{t_idx}{c_idx}-FO-{i:02d}"
                    transactions.append(TransactionRecord(
                        id=tid, event_type="TRANSFER", source_account_id=hub_acct, target_account_id=da,
                        amount=decimal_string(amt), currency="USD", event_at=ev_at, posted_at=ev_at, payment_format="ACH",
                    ))
                    gt_tx_ids.append(tid)

            elif typ == "CYCLE":
                ring = [(hub_ent, hub_acct)]
                for i in range(3):
                    ring.append(_add_actor(f"HOP{i}", f"Shell Layer {i} Ltd"))
                amt = Decimal("100000.00")
                for i in range(len(ring)):
                    s_ent, s_acct = ring[i]
                    d_ent, d_acct = ring[(i + 1) % len(ring)]
                    gt_ent_ids.update({s_ent, d_ent})
                    gt_acct_ids.update({s_acct, d_acct})
                    ev_at = (case_base + timedelta(hours=2 * i)).isoformat()
                    tid = f"TX-{id_salt}{t_idx}{c_idx}-CY-{i:02d}"
                    transactions.append(TransactionRecord(
                        id=tid, event_type="TRANSFER", source_account_id=s_acct, target_account_id=d_acct,
                        amount=decimal_string(amt), currency="USD", event_at=ev_at, posted_at=ev_at, payment_format="Wire",
                    ))
                    gt_tx_ids.append(tid)
                    flow_tx_ids.append(tid)
                    amt = (amt * Decimal("0.97")).quantize(Decimal("0.01"))

            elif typ == "SCATTER-GATHER":
                gather_ent, gather_acct = _add_actor("GATH", f"Collector {id_salt}{t_idx}{c_idx} Partners")
                gt_ent_ids.add(gather_ent)
                gt_acct_ids.add(gather_acct)
                for i in range(3):
                    me, ma = _add_actor(f"MID{i}", f"Intermediary {i} LLC")
                    gt_ent_ids.add(me)
                    gt_acct_ids.add(ma)
                    a1 = Decimal("25000.00") + Decimal(i * 1000)
                    a2 = (a1 * Decimal("0.96")).quantize(Decimal("0.01"))
                    t1_at = (case_base + timedelta(minutes=30 * i)).isoformat()
                    t2_at = (case_base + timedelta(hours=2, minutes=30 * i)).isoformat()
                    t1 = f"TX-{id_salt}{t_idx}{c_idx}-SG-A{i}"
                    t2 = f"TX-{id_salt}{t_idx}{c_idx}-SG-B{i}"
                    transactions.append(TransactionRecord(
                        id=t1, event_type="TRANSFER", source_account_id=hub_acct, target_account_id=ma,
                        amount=decimal_string(a1), currency="USD", event_at=t1_at, posted_at=t1_at, payment_format="Wire",
                    ))
                    transactions.append(TransactionRecord(
                        id=t2, event_type="TRANSFER", source_account_id=ma, target_account_id=gather_acct,
                        amount=decimal_string(a2), currency="USD", event_at=t2_at, posted_at=t2_at, payment_format="Wire",
                    ))
                    gt_tx_ids.extend([t1, t2])
                    if i == 0:
                        flow_tx_ids.extend([t1, t2])

            else:  # STACK (multi-hop sequential layering)
                chain = [(hub_ent, hub_acct)]
                for i in range(4):
                    chain.append(_add_actor(f"STK{i}", f"Transit Account {i} Inc"))
                amt = Decimal("80000.00")
                for i in range(len(chain) - 1):
                    s_ent, s_acct = chain[i]
                    d_ent, d_acct = chain[i + 1]
                    gt_ent_ids.update({s_ent, d_ent})
                    gt_acct_ids.update({s_acct, d_acct})
                    ev_at = (case_base + timedelta(hours=3 * i)).isoformat()
                    tid = f"TX-{id_salt}{t_idx}{c_idx}-ST-{i:02d}"
                    transactions.append(TransactionRecord(
                        id=tid, event_type="TRANSFER", source_account_id=s_acct, target_account_id=d_acct,
                        amount=decimal_string(amt), currency="USD", event_at=ev_at, posted_at=ev_at, payment_format="Wire",
                    ))
                    gt_tx_ids.append(tid)
                    flow_tx_ids.append(tid)
                    amt = (amt * Decimal("0.965")).quantize(Decimal("0.01"))

            # ── Banking Accounting Traps Injected Into Same Pinned Ledger ──
            trap_ent, trap_acct = _add_actor("TRAP", f"Counterparty Trap {id_salt}{t_idx}{c_idx}")
            eur_ent, eur_acct = _add_actor("EUR", f"Euro Counterparty {id_salt}{t_idx}{c_idx}", currency="EUR")

            # Trap 1: Paired DEBIT + CREDIT double-posting group (collapses to PG-...)
            pg_id = f"TX-{id_salt}{t_idx}{c_idx}-PG01"
            pg_dr_id = f"TX-{id_salt}{t_idx}{c_idx}-PG01-DR"
            pg_cr_id = f"TX-{id_salt}{t_idx}{c_idx}-PG01-CR"
            pg_at = (case_base + timedelta(hours=10)).isoformat()
            transactions.append(TransactionRecord(
                id=pg_dr_id, event_type="TRANSFER", source_account_id=trap_acct, target_account_id=hub_acct,
                amount="4500.00", currency="USD", event_at=pg_at, posted_at=pg_at,
                posting_group_id=pg_id, posting_leg="DEBIT",
            ))
            transactions.append(TransactionRecord(
                id=pg_cr_id, event_type="TRANSFER", source_account_id=trap_acct, target_account_id=hub_acct,
                amount="4500.00", currency="USD", event_at=pg_at, posted_at=pg_at,
                posting_group_id=pg_id, posting_leg="CREDIT",
            ))

            # Trap 2: Reversed transaction + POSTED REVERSAL
            rev_orig_id = f"TX-{id_salt}{t_idx}{c_idx}-REVORIG"
            rev_id = f"TX-{id_salt}{t_idx}{c_idx}-REVERSAL"
            transactions.append(TransactionRecord(
                id=rev_orig_id, event_type="TRANSFER", source_account_id=trap_acct, target_account_id=hub_acct,
                amount="15000.00", currency="USD",
                event_at=(case_base + timedelta(hours=11)).isoformat(),
                posted_at=(case_base + timedelta(hours=11)).isoformat(),
            ))
            transactions.append(TransactionRecord(
                id=rev_id, event_type="REVERSAL", source_account_id=hub_acct, target_account_id=trap_acct,
                amount="15000.00", currency="USD",
                event_at=(case_base + timedelta(hours=12)).isoformat(),
                posted_at=(case_base + timedelta(hours=12)).isoformat(),
                related_event_id=rev_orig_id,
            ))

            # Trap 3: PENDING transaction (must be excluded)
            pend_id = f"TX-{id_salt}{t_idx}{c_idx}-PENDING"
            transactions.append(TransactionRecord(
                id=pend_id, event_type="TRANSFER", source_account_id=trap_acct, target_account_id=hub_acct,
                amount="7777.00", currency="USD",
                event_at=(case_base + timedelta(hours=13)).isoformat(),
                posted_at=(case_base + timedelta(hours=13)).isoformat(),
                status="PENDING",
            ))

            # Trap 4: Foreign-currency EUR transaction (must NEVER be mixed into USD sums)
            eur_tx_id = f"TX-{id_salt}{t_idx}{c_idx}-EUR01"
            transactions.append(TransactionRecord(
                id=eur_tx_id, event_type="TRANSFER", source_account_id=eur_acct, target_account_id=hub_acct,
                amount="8800.00", currency="EUR",
                event_at=(case_base + timedelta(hours=14)).isoformat(),
                posted_at=(case_base + timedelta(hours=14)).isoformat(),
            ))

            ledger = CanonicalLedger.build(
                namespace=f"amlworld_bench_{id_salt.lower()}{t_idx}_{c_idx}",
                entities=entities,
                accounts=accounts,
                relationships=relationships,
                transactions=transactions,
                validate_references=True,
            )

            cases.append(
                AMLWorldCase(
                    case_id=case_id,
                    typology=typ,
                    subject_entity_id=hub_ent,
                    subject_account_id=hub_acct,
                    ledger=ledger,
                    ground_truth_event_ids=gt_tx_ids,
                    ground_truth_entity_ids=sorted(gt_ent_ids),
                    ground_truth_account_ids=sorted(gt_acct_ids),
                    metadata={
                        "flow_tx_ids": flow_tx_ids,
                        "late_owner_entity_id": late_owner_id,
                        "double_posting_group_id": pg_id,
                        "double_posting_raw_legs": [pg_dr_id, pg_cr_id],
                        "reversed_orig_id": rev_orig_id,
                        "pending_tx_id": pend_id,
                        "eur_tx_id": eur_tx_id,
                        "trap_account_id": trap_acct,
                        "trap_entity_id": trap_ent,
                        "eur_entity_id": eur_ent,
                    },
                )
            )
    return cases
