"""Canonical 4-CSV intake adapter with cryptographic file provenance and row-ordinal pointers."""
from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..canonical import canonical_digest, sha256_hex
from ..ledger import (
    AccountRecord,
    CanonicalLedger,
    EntityRecord,
    LedgerError,
    RecordProvenance,
    RelationshipRecord,
    SourceFileMeta,
    TransactionRecord,
    _BaseRecord,
    collapse_double_postings,
)

REQUIRED_HEADERS: dict[str, tuple[str, ...]] = {
    "entities": ("id", "entity_type", "name"),
    "accounts": ("id", "account_type", "currency"),
    "relationships": ("id", "entity_id", "account_id", "role", "valid_from", "valid_to"),
    "transactions": (
        "id",
        "event_type",
        "source_account_id",
        "target_account_id",
        "amount",
        "currency",
        "event_at",
        "posted_at",
        "related_event_id",
    ),
}

_MODEL_BY_KIND: dict[str, type[_BaseRecord]] = {
    "entities": EntityRecord,
    "accounts": AccountRecord,
    "relationships": RelationshipRecord,
    "transactions": TransactionRecord,
}

MAX_BATCH_BYTES = 50 * 1024 * 1024
MAX_ROWS_PER_FILE = 250_000


def load_canonical_csv_bytes(
    files: dict[str, bytes],
    namespace: str,
    *,
    controls: dict[str, Any] | None = None,
    extract_id: str | None = None,
    validate_references: bool = True,
) -> CanonicalLedger:
    """Parse canonical CSV files (entities/accounts/relationships/transactions) into a pinned CanonicalLedger."""
    if not files:
        raise LedgerError("At least one canonical CSV file is required")
    unknown_kinds = set(files) - set(REQUIRED_HEADERS)
    if unknown_kinds:
        raise LedgerError(f"Unsupported CSV file kind(s): {sorted(unknown_kinds)}")
    if sum(len(v) for v in files.values()) > MAX_BATCH_BYTES:
        raise LedgerError(f"CSV batch exceeds maximum byte budget ({MAX_BATCH_BYTES} bytes)")

    parsed_by_kind: dict[str, list[Any]] = {k: [] for k in REQUIRED_HEADERS}
    source_files: list[SourceFileMeta] = []
    provenance: dict[tuple[str, str], RecordProvenance] = {}

    for kind in sorted(files):
        raw = files[kind]
        if not isinstance(raw, bytes) or b"\x00" in raw:
            raise LedgerError(f"Invalid binary/NUL content in {kind}.csv")
        file_sha = sha256_hex(raw)
        sf_id = f"sf-{kind}-{file_sha[:12]}"
        source_files.append(
            SourceFileMeta(
                source_file_id=sf_id,
                kind=kind,
                filename=f"{kind}.csv",
                sha256=file_sha,
                size=len(raw),
                extract_id=extract_id,
            )
        )
        model = _MODEL_BY_KIND[kind]
        try:
            reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
            headers = reader.fieldnames or []
            if (
                not headers
                or any(not h or not h.strip() for h in headers)
                or len(headers) != len(set(headers))
                or not set(REQUIRED_HEADERS[kind]).issubset(headers)
            ):
                raise LedgerError(f"Invalid headers in {kind}.csv: {headers}")
            known_fields = set(model.model_fields)
            tx_first_row: dict[str, int] = {}
            for ordinal, row in enumerate(reader, 1):
                if ordinal > MAX_ROWS_PER_FILE:
                    raise LedgerError(f"{kind}.csv exceeds row budget ({MAX_ROWS_PER_FILE})")
                if None in row or any(v is None or len(v) > 4096 for v in row.values()):
                    raise LedgerError(f"Malformed row {ordinal} in {kind}.csv")
                filtered_row = {k: v for k, v in row.items() if k in known_fields}
                obj = model.model_validate(filtered_row)
                parsed_by_kind[kind].append(obj)
                payload = obj.model_dump(exclude={"supersedes_hash"})
                if kind == "transactions":
                    raw_group_id = payload.get("posting_group_id")
                    canonical_id = (
                        raw_group_id
                        if isinstance(raw_group_id, str) and raw_group_id
                        else str(payload["id"])
                    )
                    tx_first_row.setdefault(canonical_id, ordinal)
                else:
                    key = (kind, str(payload["id"]))
                    if key not in provenance:
                        provenance[key] = RecordProvenance(
                            source_file_id=sf_id,
                            row_number=ordinal,
                            record_digest=canonical_digest(payload),
                        )
            if kind == "transactions":
                tx_objs = [t for t in parsed_by_kind["transactions"] if isinstance(t, TransactionRecord)]
                collapsed_txs, _ = collapse_double_postings(tx_objs)
                for ctx in collapsed_txs:
                    tkey = ("transactions", ctx.id)
                    if tkey not in provenance:
                        provenance[tkey] = RecordProvenance(
                            source_file_id=sf_id,
                            row_number=tx_first_row.get(ctx.id, 1),
                            record_digest=canonical_digest(ctx.model_dump(exclude={"supersedes_hash"})),
                        )
        except (csv.Error, UnicodeError, ValidationError) as exc:
            raise LedgerError(f"Failed parsing {kind}.csv: {exc}") from exc

    return CanonicalLedger.build(
        namespace=namespace,
        entities=parsed_by_kind["entities"],
        accounts=parsed_by_kind["accounts"],
        relationships=parsed_by_kind["relationships"],
        transactions=parsed_by_kind["transactions"],
        controls=controls,
        source_files=source_files,
        provenance=provenance,
        validate_references=validate_references,
    )


def load_canonical_csv_dir(
    directory: Path,
    namespace: str,
    *,
    controls: dict[str, Any] | None = None,
    extract_id: str | None = None,
) -> CanonicalLedger:
    """Load canonical CSVs (`entities.csv`, `accounts.csv`, `relationships.csv`, `transactions.csv`) from disk."""
    files: dict[str, bytes] = {}
    for kind in REQUIRED_HEADERS:
        p = directory / f"{kind}.csv"
        if p.exists():
            files[kind] = p.read_bytes()
    return load_canonical_csv_bytes(files, namespace, controls=controls, extract_id=extract_id)
