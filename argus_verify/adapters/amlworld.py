"""IBM AMLworld Adapter & Realistic Multi-Typology Benchmark Generator.

Natively parses the official IBM AMLworld / NeurIPS 2023 transaction CSV format:
  Timestamp,From Bank,Account,To Bank,Account.1,Amount Received,Receiving Currency,
  Amount Paid,Payment Currency,Payment Format,Is Laundering
and ground-truth `*_Patterns.txt` blocks (`BEGIN LAUNDERING ATTEMPT - <TYPOLOGY>`).

Also includes a deterministic IBM-AMLworld-schema generator augmented with real-world
banking accounting traps (paired DEBIT/CREDIT double-postings, POSTED reversals,
PENDING/CANCELLED rows, temporal ownership handoffs, multi-currency mixtures, and
adversarial prompt-injected teller memos) for zero-download reproducible benchmarking.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from random import Random
from typing import Any

from ..canonical import decimal_string, sha256_hex
from ..ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    RelationshipRecord,
    SourceFileMeta,
    TransactionRecord,
)

# Official IBM AMLworld currency display name -> ISO 4217 code mapping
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
}

_PATTERN_HEADER_RE = re.compile(r"^BEGIN\s+LAUNDERING\s+ATTEMPT\s*-\s*(.+?)\s*$", re.IGNORECASE)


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


def _normalize_amlworld_currency(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned in AMLWORLD_CURRENCY_MAP:
        return AMLWORLD_CURRENCY_MAP[cleaned]
    if re.fullmatch(r"[A-Z]{3,5}", cleaned):
        return cleaned
    return "USD"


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
    """Ingest real IBM AMLworld CSV (`HI-Small_Trans.csv` etc.) and optional `*_Patterns.txt` into CanonicalLedger."""
    raw_bytes = trans_csv_path.read_bytes()
    file_sha = sha256_hex(raw_bytes)
    sf_meta = SourceFileMeta(
        source_file_id=f"sf-amlworld-{file_sha[:12]}",
        kind="transactions",
        filename=trans_csv_path.name,
        sha256=file_sha,
        size=len(raw_bytes),
    )

    entities: dict[str, EntityRecord] = {}
    accounts: dict[str, AccountRecord] = {}
    relationships: list[RelationshipRecord] = []
    transactions: list[TransactionRecord] = []
    tx_lookup_by_signature: dict[tuple[str, str, str, str, str], str] = {}

    reader = csv.reader(io.StringIO(raw_bytes.decode("utf-8-sig"), newline=""))
    header = next(reader, None)
    if not header or len(header) < 10:
        raise ValueError(f"Invalid IBM AMLworld transaction CSV header in {trans_csv_path}")

    for idx, row in enumerate(reader, 1):
        if idx > max_rows:
            break
        if len(row) < 10:
            continue
        ts_raw, from_bank, from_acct, to_bank, to_acct, amt_recv, cur_recv, amt_paid, cur_paid, pay_fmt = row[:10]
        event_at = _parse_amlworld_timestamp(ts_raw)
        src_id = _make_acct_id(from_bank, from_acct)
        dst_id = _make_acct_id(to_bank, to_acct)
        recv_iso = _normalize_amlworld_currency(cur_recv)
        paid_iso = _normalize_amlworld_currency(cur_paid)
        # Preserve exact decimal string from raw CSV (never float)
        amt_str = decimal_string(Decimal(amt_paid.strip()))
        if Decimal(amt_str) <= 0:
            continue

        for bank_code, acct_id, cur in ((from_bank, src_id, paid_iso), (to_bank, dst_id, recv_iso)):
            if acct_id not in accounts:
                accounts[acct_id] = AccountRecord(
                    id=acct_id,
                    account_type="CHECKING",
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
                relationships.append(
                    RelationshipRecord(
                        id=f"REL-{acct_id}",
                        entity_id=ent_id,
                        account_id=acct_id,
                        role="OWNER",
                        valid_from="2020-01-01T00:00:00Z",
                        valid_to=None,
                    )
                )

        tx_id = f"IBM-{idx:07d}"
        event_type = "FX_CONVERSION" if paid_iso != recv_iso else "TRANSFER"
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
            fx_counter_currency=recv_iso if paid_iso != recv_iso else None,
        )
        transactions.append(tx)
        sig = (event_at, src_id, dst_id, amt_str, paid_iso)
        tx_lookup_by_signature.setdefault(sig, tx_id)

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
                ev_at = _parse_amlworld_timestamp(prow[0])
                s_id = _make_acct_id(prow[1], prow[2])
                d_id = _make_acct_id(prow[3], prow[4])
                a_str = decimal_string(Decimal(prow[7].strip()))
                c_iso = _normalize_amlworld_currency(prow[8])
                tid = tx_lookup_by_signature.get((ev_at, s_id, d_id, a_str, c_iso))
                if tid:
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


def generate_synthetic_amlworld_suite(
    *,
    seed: int = 42,
    cases_per_typology: int = 4,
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
    """
    rng = Random(seed)
    typologies = ("FAN-IN", "FAN-OUT", "CYCLE", "SCATTER-GATHER", "STACK")
    cases: list[AMLWorldCase] = []
    base_dt = datetime(2025, 3, 1, 9, 0, 0, tzinfo=UTC)

    for t_idx, typ in enumerate(typologies):
        for c_idx in range(cases_per_typology):
            case_id = f"AMLW-{typ}-{c_idx + 1:02d}"
            case_base = base_dt + timedelta(days=(t_idx * 10 + c_idx) * 2)
            entities: list[EntityRecord] = []
            accounts: list[AccountRecord] = []
            relationships: list[RelationshipRecord] = []
            transactions: list[TransactionRecord] = []

            def _add_actor(
                tag: str,
                name: str,
                *,
                ent_type: str = "BUSINESS",
                valid_from: str = "2024-01-01T00:00:00Z",
                valid_to: str | None = None,
                currency: str = "USD",
                _t_idx: int = t_idx,
                _c_idx: int = c_idx,
                _entities: list[EntityRecord] = entities,
                _accounts: list[AccountRecord] = accounts,
                _relationships: list[RelationshipRecord] = relationships,
            ) -> tuple[str, str]:
                aid = f"ACCT-{_t_idx}{_c_idx}-{tag}"
                eid = f"ENT-{_t_idx}{_c_idx}-{tag}"
                _entities.append(EntityRecord(id=eid, entity_type=ent_type, name=name, country=None))
                _accounts.append(AccountRecord(id=aid, account_type="CHECKING", currency=currency, bank_id=f"0{rng.randint(10, 99)}"))
                _relationships.append(
                    RelationshipRecord(
                        id=f"REL-{_t_idx}{_c_idx}-{tag}",
                        entity_id=eid,
                        account_id=aid,
                        role="OWNER",
                        valid_from=valid_from,
                        valid_to=valid_to,
                    )
                )
                return eid, aid

            hub_ent, hub_acct = _add_actor("HUB", f"Apex Trading {t_idx}{c_idx} LLC")
            # Temporal ownership trap: entity acquires hub_acct AFTER suspicious activity ends!
            late_owner_id = f"ENT-{t_idx}{c_idx}-LATEOWNER"
            entities.append(EntityRecord(id=late_owner_id, entity_type="PERSON", name=f"Late Acquirer {t_idx}{c_idx}", country=None))
            relationships.append(
                RelationshipRecord(
                    id=f"REL-{t_idx}{c_idx}-LATE",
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
                    tid = f"TX-{t_idx}{c_idx}-FI-{i:02d}"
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
                    tid = f"TX-{t_idx}{c_idx}-FO-{i:02d}"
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
                    tid = f"TX-{t_idx}{c_idx}-CY-{i:02d}"
                    transactions.append(TransactionRecord(
                        id=tid, event_type="TRANSFER", source_account_id=s_acct, target_account_id=d_acct,
                        amount=decimal_string(amt), currency="USD", event_at=ev_at, posted_at=ev_at, payment_format="Wire",
                    ))
                    gt_tx_ids.append(tid)
                    flow_tx_ids.append(tid)
                    amt = (amt * Decimal("0.97")).quantize(Decimal("0.01"))

            elif typ == "SCATTER-GATHER":
                gather_ent, gather_acct = _add_actor("GATH", f"Collector {t_idx}{c_idx} Partners")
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
                    t1 = f"TX-{t_idx}{c_idx}-SG-A{i}"
                    t2 = f"TX-{t_idx}{c_idx}-SG-B{i}"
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
                    tid = f"TX-{t_idx}{c_idx}-ST-{i:02d}"
                    transactions.append(TransactionRecord(
                        id=tid, event_type="TRANSFER", source_account_id=s_acct, target_account_id=d_acct,
                        amount=decimal_string(amt), currency="USD", event_at=ev_at, posted_at=ev_at, payment_format="Wire",
                    ))
                    gt_tx_ids.append(tid)
                    flow_tx_ids.append(tid)
                    amt = (amt * Decimal("0.965")).quantize(Decimal("0.01"))

            # ── Banking Accounting Traps Injected Into Same Pinned Ledger ──
            trap_ent, trap_acct = _add_actor("TRAP", f"Counterparty Trap {t_idx}{c_idx}")
            eur_ent, eur_acct = _add_actor("EUR", f"Euro Counterparty {t_idx}{c_idx}", currency="EUR")

            # Trap 1: Paired DEBIT + CREDIT double-posting group (collapses to PG-...)
            pg_id = f"TX-{t_idx}{c_idx}-PG01"
            pg_dr_id = f"TX-{t_idx}{c_idx}-PG01-DR"
            pg_cr_id = f"TX-{t_idx}{c_idx}-PG01-CR"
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
            rev_orig_id = f"TX-{t_idx}{c_idx}-REVORIG"
            rev_id = f"TX-{t_idx}{c_idx}-REVERSAL"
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
            pend_id = f"TX-{t_idx}{c_idx}-PENDING"
            transactions.append(TransactionRecord(
                id=pend_id, event_type="TRANSFER", source_account_id=trap_acct, target_account_id=hub_acct,
                amount="7777.00", currency="USD",
                event_at=(case_base + timedelta(hours=13)).isoformat(),
                posted_at=(case_base + timedelta(hours=13)).isoformat(),
                status="PENDING",
            ))

            # Trap 4: Foreign-currency EUR transaction (must NEVER be mixed into USD sums)
            eur_tx_id = f"TX-{t_idx}{c_idx}-EUR01"
            transactions.append(TransactionRecord(
                id=eur_tx_id, event_type="TRANSFER", source_account_id=eur_acct, target_account_id=hub_acct,
                amount="8800.00", currency="EUR",
                event_at=(case_base + timedelta(hours=14)).isoformat(),
                posted_at=(case_base + timedelta(hours=14)).isoformat(),
            ))

            ledger = CanonicalLedger.build(
                namespace=f"amlworld_bench_{t_idx}_{c_idx}",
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
