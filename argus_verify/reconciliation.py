"""Custodial Deposit Account (FBO) & GENIUS Act 1:1 Stablecoin Reserve Reconciliation Engine.

Supports both:
  - Proposed FDIC 12 CFR Part 375 (89 FR 80135, RIN 3064-AG07) Daily Custodial FBO Controls
  - Enacted U.S. GENIUS Act (Pub. L. 119-27) Permitted Payment Stablecoin 1:1 Reserve Attestation

Prevents Synapse-style custodial ledger shortfalls and unbacked stablecoin drift via exact `Decimal`
daily 3-way reconciliation across:
  1. Bank `camt.053` statement internal balance conservation (`OPBD + CRDT - DBIT == CLBD`) and unique booked reference hygiene,
  2. Bank `camt.053` closing cash (`CLBD`) vs. beneficial owner / token-holder sub-ledger sum,
  3. Optional ISO 20022 `pacs.008` settled wire ledger vs. booked `camt.053` statement entries.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from decimal import ROUND_HALF_EVEN, Decimal, localcontext
from typing import Any, Literal
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .adapters.iso20022 import Camt053Entry, Camt053Statement
from .canonical import (
    canonical_digest,
    canonical_json,
    decimal_string,
    exact_sum,
    parse_positive_money,
    parse_signed_decimal,
    parse_utc_timestamp,
)
from .crypto import AnySigner, serialize_signature_envelope, verify_any_signature_envelope
from .ledger import CanonicalLedger
from .transparency import InclusionProof, TransparencyLog, verify_inclusion_proof

FBO_ATTESTATION_DIGEST_DOMAIN = b"argus.fbo.reconciliation.v1"
FBO_ATTESTATION_SIG_DOMAIN = b"argus.fbo.reconciliation.sig.v1"
OCC_PS01_DIGEST_DOMAIN = b"argus.genius.ps01.v1"
OCC_PS01_SIG_DOMAIN = b"argus.genius.ps01.sig.v1"
OCC_PS01_VERSION = "argus-occ-part15-ps01-v1"
OCC_PS01_CITATION = (
    "OCC Final Rule 12 CFR Part 15 (Issued Oct 21, 2026; Effective Jan 18, 2027; Weekly Form PS-01) "
    "/ GENIUS Act (Pub. L. 119-27)"
)

ELIGIBLE_PART15_ASSET_CLASSES: frozenset[str] = frozenset({
    "INSURED_DEMAND_DEPOSIT",
    "FED_MASTER_ACCOUNT_CASH",
    "OVERNIGHT_TREASURY_REVERSE_REPO",
    "US_TREASURY_BILL_93D",
    "GOVT_MONEY_MARKET_FUND",
})
DAILY_LIQUID_PART15_ASSET_CLASSES: frozenset[str] = frozenset({
    "INSURED_DEMAND_DEPOSIT",
    "FED_MASTER_ACCOUNT_CASH",
    "OVERNIGHT_TREASURY_REVERSE_REPO",
})
CASH_STATEMENT_PART15_ASSET_CLASSES: frozenset[str] = frozenset({
    "INSURED_DEMAND_DEPOSIT",
    "FED_MASTER_ACCOUNT_CASH",
})

ReconciliationProfile = Literal[
    "PROPOSED_FDIC_12_CFR_PART_375_FBO",
    "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
]

REGULATORY_PROFILE_METADATA: dict[str, dict[str, str]] = {
    "PROPOSED_FDIC_12_CFR_PART_375_FBO": {
        "citation": "Proposed FDIC 12 CFR Part 375 (89 FR 80135, RIN 3064-AG07) — Daily Custodial FBO Controls",
        "framework_status": "PROPOSED_NPRM_SPONSOR_BANK_CONTROL",
        "short_label": "Proposed FDIC 12 CFR Part 375",
    },
    "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE": {
        "citation": (
            "GENIUS Act (Pub. L. 119-27 § 4(a)(1)(A)) & OCC Final Rule 12 CFR Part 15 "
            "(Eff. Jan 18, 2027) — Permitted Payment Stablecoin >= 1:1 Reserve Attestation"
        ),
        "framework_status": "ENACTED_STATUTE_AND_FINAL_OCC_RULE",
        "short_label": "GENIUS Act (Pub. L. 119-27) / OCC 12 CFR Part 15",
    },
}

_PROFILE_ALIASES: dict[str, ReconciliationProfile] = {
    "PROPOSED_FDIC_12_CFR_PART_375_FBO": "PROPOSED_FDIC_12_CFR_PART_375_FBO",
    "FDIC_12_CFR_PART_375": "PROPOSED_FDIC_12_CFR_PART_375_FBO",
    "FDIC_PART_375_NPRM": "PROPOSED_FDIC_12_CFR_PART_375_FBO",
    "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE": "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    "GENIUS_ACT_1_TO_1_RESERVE": "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
    "GENIUS_ACT": "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE",
}


class BeneficialOwnerBalance(BaseModel):
    """Single beneficial owner's end-of-day sub-ledger balance under an FBO custodial account."""

    model_config = ConfigDict(extra="forbid", strict=True)

    owner_id: str = Field(min_length=1, max_length=128)
    account_id: str = Field(min_length=1, max_length=128)
    currency: str = Field(pattern=r"^[A-Z]{3,5}$")
    balance: str

    @field_validator("balance")
    @classmethod
    def _norm_bal(cls, value: str) -> str:
        return decimal_string(parse_signed_decimal(value))


@dataclass(frozen=True)
class FboReconciliationBreak:
    """Deterministic reconciliation discrepancy discovered during 3-way FBO verification."""

    kind: str
    reference_id: str
    currency: str
    expected: str
    observed: str
    delta: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "reference_id": self.reference_id,
            "currency": self.currency,
            "expected": self.expected,
            "observed": self.observed,
            "delta": self.delta,
            "message": self.message,
        }


@dataclass(frozen=True)
class FboReconciliationAttestation:
    """Cryptographically verifiable custodial FBO or GENIUS Act 1:1 reserve reconciliation attestation."""

    status: str  # RECONCILED | BREAK_DETECTED
    as_of_utc: str
    bank_account_id: str
    statement_id: str
    statement_sha256: str
    currency: str
    bank_opening_balance: str
    bank_closing_balance: str
    expected_bank_closing_balance: str
    beneficial_owner_count: int
    total_beneficial_owner_balance: str
    custodial_variance: str
    wire_ledger_digest: str | None
    wires_matched: int
    breaks: list[FboReconciliationBreak]
    attestation_digest: str
    signature: dict[str, str] | None = None
    scitt_leaf_payload: dict[str, Any] | None = None
    scitt_inclusion_proof: InclusionProof | None = None
    regulatory_profile: str = "PROPOSED_FDIC_12_CFR_PART_375_FBO"
    regulatory_citation: str = REGULATORY_PROFILE_METADATA["PROPOSED_FDIC_12_CFR_PART_375_FBO"]["citation"]
    allow_overcollateralization: bool = False
    reserve_coverage_ratio: str = "1"

    def body_dict(self) -> dict[str, Any]:
        return {
            "attestation_version": "argus-fbo-recon-v1",
            "regulatory_profile": self.regulatory_profile,
            "regulatory_citation": self.regulatory_citation,
            "allow_overcollateralization": self.allow_overcollateralization,
            "reserve_coverage_ratio": self.reserve_coverage_ratio,
            "status": self.status,
            "as_of_utc": self.as_of_utc,
            "bank_account_id": self.bank_account_id,
            "statement_id": self.statement_id,
            "statement_sha256": self.statement_sha256,
            "currency": self.currency,
            "bank_opening_balance": self.bank_opening_balance,
            "bank_closing_balance": self.bank_closing_balance,
            "expected_bank_closing_balance": self.expected_bank_closing_balance,
            "beneficial_owner_count": self.beneficial_owner_count,
            "total_beneficial_owner_balance": self.total_beneficial_owner_balance,
            "custodial_variance": self.custodial_variance,
            "wire_ledger_digest": self.wire_ledger_digest,
            "wires_matched": self.wires_matched,
            "breaks": [b.to_dict() for b in self.breaks],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.body_dict(),
            "attestation_digest": self.attestation_digest,
            "signature": self.signature,
            "scitt_leaf_payload": self.scitt_leaf_payload,
            "scitt_inclusion_proof": self.scitt_inclusion_proof.to_dict() if self.scitt_inclusion_proof else None,
        }


def reconcile_custodial_fbo(
    bank_statement: Camt053Statement,
    owner_balances: Sequence[BeneficialOwnerBalance | Mapping[str, Any]],
    *,
    wire_ledger: CanonicalLedger | None = None,
    signer: AnySigner | None = None,
    transparency_log: TransparencyLog | None = None,
    as_of_utc: str | None = None,
    regulatory_profile: str = "PROPOSED_FDIC_12_CFR_PART_375_FBO",
    allow_overcollateralization: bool | None = None,
) -> FboReconciliationAttestation:
    """Execute exact 3-way Proposed FDIC Part 375 FBO or GENIUS Act / OCC 12 CFR Part 15 reserve reconciliation."""
    norm_profile = _PROFILE_ALIASES.get(regulatory_profile.strip().upper())
    if norm_profile is None:
        raise ValueError(
            f"Unsupported regulatory_profile {regulatory_profile!r}; expected one of {sorted(REGULATORY_PROFILE_METADATA)}"
        )
    profile_meta = REGULATORY_PROFILE_METADATA[norm_profile]
    profile_citation = profile_meta["citation"]
    profile_short = profile_meta["short_label"]
    overcollat_allowed = (
        (norm_profile == "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE")
        if allow_overcollateralization is None
        else allow_overcollateralization
    )

    owners = [
        ob if isinstance(ob, BeneficialOwnerBalance) else BeneficialOwnerBalance.model_validate(dict(ob))
        for ob in owner_balances
    ]
    breaks: list[FboReconciliationBreak] = []
    ccy = bank_statement.currency

    # 1. Bank statement internal balance conservation: OPBD + BOOK CRDT - BOOK DBIT == CLBD
    if not bank_statement.internally_balanced:
        breaks.append(
            FboReconciliationBreak(
                kind="STATEMENT_IMBALANCE",
                reference_id=bank_statement.statement_id,
                currency=ccy,
                expected=bank_statement.expected_closing_balance,
                observed=bank_statement.closing_balance,
                delta=bank_statement.internal_balance_delta,
                message=(
                    f"Bank statement {bank_statement.statement_id} violates balance conservation: "
                    f"OPBD({bank_statement.opening_balance}) + CRDT({bank_statement.booked_credits_total}) "
                    f"- DBIT({bank_statement.booked_debits_total}) = {bank_statement.expected_closing_balance} "
                    f"!= CLBD({bank_statement.closing_balance})"
                ),
            )
        )

    # 2. Sub-ledger hygiene & Bank CLBD vs. sum(beneficial_owner_balances)
    seen_pairs: set[tuple[str, str]] = set()
    same_ccy_balances: list[Decimal] = []
    for ob in owners:
        pair = (ob.owner_id, ob.account_id)
        if pair in seen_pairs:
            breaks.append(
                FboReconciliationBreak(
                    kind="DUPLICATE_OWNER_ACCOUNT",
                    reference_id=f"{ob.owner_id}:{ob.account_id}",
                    currency=ob.currency,
                    expected="unique (owner_id, account_id)",
                    observed=f"duplicate {pair}",
                    delta="0",
                    message=f"Duplicate beneficial owner sub-ledger row for {ob.owner_id}/{ob.account_id}",
                )
            )
            continue
        seen_pairs.add(pair)

        bal_dec = Decimal(ob.balance)
        if ob.currency != ccy:
            breaks.append(
                FboReconciliationBreak(
                    kind="CURRENCY_MISMATCH",
                    reference_id=f"{ob.owner_id}:{ob.account_id}",
                    currency=ob.currency,
                    expected=ccy,
                    observed=ob.currency,
                    delta=ob.balance,
                    message=f"Beneficial owner {ob.owner_id} currency {ob.currency} mismatches FBO statement currency {ccy}",
                )
            )
            continue
        if bal_dec < 0:
            breaks.append(
                FboReconciliationBreak(
                    kind="NEGATIVE_OWNER_BALANCE",
                    reference_id=f"{ob.owner_id}:{ob.account_id}",
                    currency=ccy,
                    expected=">= 0",
                    observed=ob.balance,
                    delta=ob.balance,
                    message=f"Beneficial owner {ob.owner_id} has negative custodial deposit balance {ob.balance}",
                )
            )
        same_ccy_balances.append(bal_dec)

    owner_total = exact_sum(same_ccy_balances)
    bank_clbd = Decimal(bank_statement.closing_balance)
    custodial_variance = bank_clbd - owner_total
    if owner_total > 0:
        with localcontext() as ctx:
            ctx.prec = 64
            cov_dec = (bank_clbd / owner_total).quantize(Decimal("0.000001"), rounding=ROUND_HALF_EVEN)
        coverage_ratio_str = decimal_string(cov_dec)
    else:
        coverage_ratio_str = "1" if bank_clbd >= 0 else "0"

    if custodial_variance < 0:
        breaks.append(
            FboReconciliationBreak(
                kind="CUSTODIAL_SHORTFALL",
                reference_id=bank_statement.account_id,
                currency=ccy,
                expected=decimal_string(owner_total),
                observed=decimal_string(bank_clbd),
                delta=decimal_string(custodial_variance),
                message=(
                    f"{profile_short} CUSTODIAL SHORTFALL on account {bank_statement.account_id}: "
                    f"bank CLBD {ccy} {decimal_string(bank_clbd)} is short of liability total "
                    f"{ccy} {decimal_string(owner_total)} by {decimal_string(-custodial_variance)}"
                ),
            )
        )
    elif custodial_variance > 0 and not overcollat_allowed:
        breaks.append(
            FboReconciliationBreak(
                kind="CUSTODIAL_SURPLUS",
                reference_id=bank_statement.account_id,
                currency=ccy,
                expected=decimal_string(owner_total),
                observed=decimal_string(bank_clbd),
                delta=decimal_string(custodial_variance),
                message=(
                    f"{profile_short} CUSTODIAL SURPLUS on account {bank_statement.account_id}: "
                    f"bank CLBD {ccy} {decimal_string(bank_clbd)} exceeds beneficial owner total "
                    f"{ccy} {decimal_string(owner_total)} by {decimal_string(custodial_variance)} (unallocated funds)"
                ),
            )
        )

    # 1b. Booked camt.053 statement reference uniqueness & unreferenced-entry tracking
    stmt_by_ref: dict[str, tuple[Decimal, str, str]] = {}
    unreferenced_booked_entries: list[Camt053Entry] = []
    for entry in bank_statement.entries:
        if entry.status != "BOOK":
            continue
        if not entry.reference_id:
            unreferenced_booked_entries.append(entry)
            continue
        if entry.reference_id in stmt_by_ref:
            first_amt, first_ccy, first_dir = stmt_by_ref[entry.reference_id]
            breaks.append(
                FboReconciliationBreak(
                    kind="DUPLICATE_STATEMENT_REFERENCE",
                    reference_id=entry.reference_id,
                    currency=entry.currency,
                    expected=f"unique booked reference_id (first={first_dir} {first_ccy} {decimal_string(first_amt)})",
                    observed=f"duplicate entry #{entry.entry_index} ({entry.credit_debit} {entry.currency} {entry.amount})",
                    delta=entry.amount,
                    message=(
                        f"Booked camt.053 statement {bank_statement.statement_id} contains duplicate reference_id "
                        f"'{entry.reference_id}' at entry #{entry.entry_index} ({entry.credit_debit} {entry.currency} {entry.amount})"
                    ),
                )
            )
            continue
        stmt_by_ref[entry.reference_id] = (Decimal(entry.amount), entry.currency, entry.credit_debit)

    # 3. Optional 3rd leg: pacs.008 settled wire ledger vs. booked camt.053 entries
    wires_matched = 0
    wire_digest: str | None = None
    if wire_ledger is not None:
        wire_digest = wire_ledger.ledger_digest()
        fbo_acct = bank_statement.account_id

        matched_refs: set[str] = set()
        for tx_id in sorted(wire_ledger.transactions):
            elig, _ = wire_ledger.eligibility(tx_id)
            if not elig:
                continue
            tx = wire_ledger.transactions[tx_id]
            if tx.source_account_id != fbo_acct and tx.target_account_id != fbo_acct:
                continue
            expected_dir = "CRDT" if tx.target_account_id == fbo_acct else "DBIT"
            w_amt = wire_ledger.net_amount(tx_id)
            w_amt_str = decimal_string(w_amt)
            stmt_entry = stmt_by_ref.get(tx.id)
            if stmt_entry is None:
                breaks.append(
                    FboReconciliationBreak(
                        kind="UNMATCHED_WIRE_IN_LEDGER",
                        reference_id=tx.id,
                        currency=tx.currency,
                        expected=f"{expected_dir} {tx.currency} {w_amt_str}",
                        observed="MISSING_IN_CAMT053",
                        delta=w_amt_str,
                        message=f"Settled pacs.008 wire '{tx.id}' ({expected_dir} {tx.currency} {w_amt_str}) not found in booked camt.053 entries",
                    )
                )
                continue
            matched_refs.add(tx.id)
            s_amt, s_ccy, s_dir = stmt_entry
            if s_amt != w_amt or s_ccy != tx.currency or s_dir != expected_dir:
                breaks.append(
                    FboReconciliationBreak(
                        kind="WIRE_AMOUNT_MISMATCH",
                        reference_id=tx.id,
                        currency=tx.currency,
                        expected=f"{expected_dir} {tx.currency} {w_amt_str}",
                        observed=f"{s_dir} {s_ccy} {decimal_string(s_amt)}",
                        delta=decimal_string(s_amt - w_amt),
                        message=f"Wire '{tx.id}' mismatch between pacs.008 ({expected_dir} {tx.currency} {w_amt_str}) and camt.053 ({s_dir} {s_ccy} {decimal_string(s_amt)})",
                    )
                )
            else:
                wires_matched += 1

        for ref_id, (s_amt, s_ccy, s_dir) in sorted(stmt_by_ref.items()):
            if ref_id not in matched_refs:
                breaks.append(
                    FboReconciliationBreak(
                        kind="UNMATCHED_STATEMENT_ENTRY",
                        reference_id=ref_id,
                        currency=s_ccy,
                        expected="PRESENT_IN_PACS008",
                        observed=f"{s_dir} {s_ccy} {decimal_string(s_amt)}",
                        delta=decimal_string(s_amt),
                        message=f"Booked camt.053 entry '{ref_id}' ({s_dir} {s_ccy} {decimal_string(s_amt)}) has no matching wire in pacs.008 ledger",
                    )
                )

        for u_entry in unreferenced_booked_entries:
            u_ref = f"UNREFERENCED_ENTRY_{u_entry.entry_index}"
            breaks.append(
                FboReconciliationBreak(
                    kind="UNMATCHED_STATEMENT_ENTRY",
                    reference_id=u_ref,
                    currency=u_entry.currency,
                    expected="PRESENT_IN_PACS008_WITH_UETR",
                    observed=f"{u_entry.credit_debit} {u_entry.currency} {u_entry.amount} (missing reference_id)",
                    delta=u_entry.amount,
                    message=(
                        f"Booked camt.053 entry #{u_entry.entry_index} ({u_entry.credit_debit} {u_entry.currency} {u_entry.amount}) "
                        f"has no reference_id/UETR and cannot match settled pacs.008 wires"
                    ),
                )
            )

    ts = as_of_utc or datetime.now(UTC).isoformat()
    status = "RECONCILED" if not breaks else "BREAK_DETECTED"

    # Build canonical body and digest
    provisional = FboReconciliationAttestation(
        status=status,
        as_of_utc=ts,
        bank_account_id=bank_statement.account_id,
        statement_id=bank_statement.statement_id,
        statement_sha256=bank_statement.statement_sha256,
        currency=ccy,
        bank_opening_balance=bank_statement.opening_balance,
        bank_closing_balance=bank_statement.closing_balance,
        expected_bank_closing_balance=bank_statement.expected_closing_balance,
        beneficial_owner_count=len(owners),
        total_beneficial_owner_balance=decimal_string(owner_total),
        custodial_variance=decimal_string(custodial_variance),
        wire_ledger_digest=wire_digest,
        wires_matched=wires_matched,
        breaks=breaks,
        attestation_digest="",
        regulatory_profile=norm_profile,
        regulatory_citation=profile_citation,
        allow_overcollateralization=overcollat_allowed,
        reserve_coverage_ratio=coverage_ratio_str,
    )
    digest = canonical_digest(provisional.body_dict(), domain=FBO_ATTESTATION_DIGEST_DOMAIN)

    sig_dict: dict[str, str] | None = None
    if signer is not None:
        sig_dict = serialize_signature_envelope(signer, FBO_ATTESTATION_SIG_DOMAIN, digest)

    scitt_leaf: dict[str, Any] | None = None
    scitt_proof: InclusionProof | None = None
    if transparency_log is not None:
        # Zero-PII digest leaf committed to append-only SCITT log
        scitt_leaf = {
            "leaf_type": "argus-fbo-recon-v1",
            "regulatory_profile": norm_profile,
            "status": status,
            "as_of_utc": ts,
            "attestation_digest": digest,
            "statement_sha256": bank_statement.statement_sha256,
            "break_count": len(breaks),
            "signer_key_id": signer.key_id if signer else None,
        }
        _, scitt_proof = transparency_log.append_digest_leaf(scitt_leaf, timestamp_utc=ts)

    return FboReconciliationAttestation(
        status=status,
        as_of_utc=ts,
        bank_account_id=bank_statement.account_id,
        statement_id=bank_statement.statement_id,
        statement_sha256=bank_statement.statement_sha256,
        currency=ccy,
        bank_opening_balance=bank_statement.opening_balance,
        bank_closing_balance=bank_statement.closing_balance,
        expected_bank_closing_balance=bank_statement.expected_closing_balance,
        beneficial_owner_count=len(owners),
        total_beneficial_owner_balance=decimal_string(owner_total),
        custodial_variance=decimal_string(custodial_variance),
        wire_ledger_digest=wire_digest,
        wires_matched=wires_matched,
        breaks=breaks,
        attestation_digest=digest,
        signature=sig_dict,
        scitt_leaf_payload=scitt_leaf,
        scitt_inclusion_proof=scitt_proof,
        regulatory_profile=norm_profile,
        regulatory_citation=profile_citation,
        allow_overcollateralization=overcollat_allowed,
        reserve_coverage_ratio=coverage_ratio_str,
    )


def verify_fbo_attestation(
    attestation_dict: dict[str, Any],
    *,
    public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify a custodial FBO or GENIUS Act 1:1 reserve attestation digest, signature, and SCITT receipt."""
    errors: list[str] = []
    required_keys = (
        "attestation_version",
        "regulatory_profile",
        "status",
        "as_of_utc",
        "bank_account_id",
        "statement_id",
        "statement_sha256",
        "currency",
        "bank_opening_balance",
        "bank_closing_balance",
        "expected_bank_closing_balance",
        "beneficial_owner_count",
        "total_beneficial_owner_balance",
        "custodial_variance",
        "wire_ledger_digest",
        "wires_matched",
        "breaks",
    )
    missing = [k for k in required_keys if k not in attestation_dict]
    if missing:
        return False, [f"Missing required attestation field(s): {missing}"]

    body: dict[str, Any] = {k: attestation_dict[k] for k in required_keys}
    for opt_key in ("regulatory_citation", "allow_overcollateralization", "reserve_coverage_ratio"):
        if opt_key in attestation_dict:
            body[opt_key] = attestation_dict[opt_key]
    recomputed = canonical_digest(body, domain=FBO_ATTESTATION_DIGEST_DOMAIN)
    if attestation_dict.get("attestation_digest") != recomputed:
        errors.append("FBO attestation_digest does not match canonical body")

    expected_status = "RECONCILED" if not body["breaks"] else "BREAK_DETECTED"
    if body["status"] != expected_status:
        errors.append(f"Attestation status {body['status']!r} inconsistent with breaks count {len(body['breaks'])}")

    sig = attestation_dict.get("signature")
    if sig is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed FBO attestation")
        else:
            ok, err = verify_any_signature_envelope(
                public_key_pem,
                FBO_ATTESTATION_SIG_DOMAIN,
                recomputed,
                sig,
            )
            if not ok or sig.get("signed_digest") != recomputed:
                errors.append(f"FBO attestation signature invalid: {err or 'signed_digest mismatch'}")
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied but FBO attestation has no signature")

    scitt_raw = attestation_dict.get("scitt_inclusion_proof")
    if scitt_raw is not None:
        leaf = attestation_dict.get("scitt_leaf_payload")
        if not isinstance(leaf, dict):
            errors.append("SCITT inclusion proof present without scitt_leaf_payload")
        elif leaf.get("attestation_digest") != recomputed:
            errors.append("SCITT leaf attestation_digest does not match FBO attestation")
        elif log_public_key_pem is None:
            errors.append("log_public_key_pem required to verify attached SCITT receipt")
        else:
            ok_log, err_log = verify_inclusion_proof(
                canonical_json(leaf),
                InclusionProof.from_dict(scitt_raw),
                log_public_key_pem,
            )
            if not ok_log:
                errors.append(f"SCITT receipt verification failed: {err_log}")

    return len(errors) == 0, errors


# ─────────────────────────────────────────────────────────────────────────────
# Enacted OCC Final Rule 12 CFR Part 15 (Weekly Form PS-01) Prudential Prover
# ─────────────────────────────────────────────────────────────────────────────


def _observed_fixed_us_holiday(year: int, month: int, day: int) -> date:
    d = date(year, month, day)
    if d.weekday() == 5:  # Saturday -> Friday
        return d - timedelta(days=1)
    if d.weekday() == 6:  # Sunday -> Monday
        return d + timedelta(days=1)
    return d


def _nth_weekday(year: int, month: int, weekday: int, n: int) -> date:
    first = date(year, month, 1)
    offset = (weekday - first.weekday()) % 7
    return first + timedelta(days=offset + (n - 1) * 7)


def _last_weekday(year: int, month: int, weekday: int) -> date:
    next_month = date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)
    last = next_month - timedelta(days=1)
    offset = (last.weekday() - weekday) % 7
    return last - timedelta(days=offset)


def _us_fed_banking_holidays(year: int) -> set[date]:
    """Standard US Federal Reserve banking holidays for exact 12 CFR Part 15 business-day math."""
    holidays = {
        _observed_fixed_us_holiday(year, 1, 1),   # New Year's Day
        _nth_weekday(year, 1, 0, 3),              # MLK Jr. Day (3rd Mon Jan)
        _nth_weekday(year, 2, 0, 3),              # Washington's Birthday (3rd Mon Feb)
        _last_weekday(year, 5, 0),                # Memorial Day (last Mon May)
        _observed_fixed_us_holiday(year, 6, 19),  # Juneteenth
        _observed_fixed_us_holiday(year, 7, 4),   # Independence Day
        _nth_weekday(year, 9, 0, 1),              # Labor Day (1st Mon Sep)
        _nth_weekday(year, 10, 0, 2),             # Columbus Day (2nd Mon Oct)
        _observed_fixed_us_holiday(year, 11, 11), # Veterans Day
        _nth_weekday(year, 11, 3, 4),             # Thanksgiving (4th Thu Nov)
        _observed_fixed_us_holiday(year, 12, 25), # Christmas Day
    }
    # If Jan 1 of year+1 falls on Saturday, observed on Dec 31 of year
    ny_next = _observed_fixed_us_holiday(year + 1, 1, 1)
    if ny_next.year == year:
        holidays.add(ny_next)
    return holidays


def count_us_business_days_between(
    requested_at_utc: str,
    settled_at_utc: str,
    *,
    business_day_tz: str = "America/New_York",
) -> int:
    """Count US banking business days elapsed from request date to settlement date (exclusive of start)."""
    tz = ZoneInfo(business_day_tz)
    req_dt = parse_utc_timestamp(requested_at_utc).astimezone(tz)
    set_dt = parse_utc_timestamp(settled_at_utc).astimezone(tz)
    d1 = req_dt.date()
    d2 = set_dt.date()
    if d2 <= d1:
        return 0
    holidays: set[date] = set()
    for yr in range(d1.year, d2.year + 1):
        holidays.update(_us_fed_banking_holidays(yr))
    bdays = 0
    cur = d1 + timedelta(days=1)
    while cur <= d2:
        if cur.weekday() < 5 and cur not in holidays:
            bdays += 1
        cur += timedelta(days=1)
    return bdays


@dataclass(frozen=True)
class ReserveAssetHolding:
    """Single PPSI stablecoin reserve asset line reported on OCC Form PS-01."""

    holding_id: str
    asset_class: str
    custodian: str
    currency: str
    market_value: str
    cusip_or_account_id: str
    days_to_maturity: int = 0
    encumbered: bool = False

    def __post_init__(self) -> None:
        if not self.holding_id.strip():
            raise ValueError("ReserveAssetHolding.holding_id must be non-empty")
        if not self.asset_class.strip():
            raise ValueError("ReserveAssetHolding.asset_class must be non-empty")
        if not self.custodian.strip():
            raise ValueError("ReserveAssetHolding.custodian must be non-empty")
        if not self.cusip_or_account_id.strip():
            raise ValueError("ReserveAssetHolding.cusip_or_account_id must be non-empty")
        if not isinstance(self.days_to_maturity, int) or isinstance(self.days_to_maturity, bool) or self.days_to_maturity < 0:
            raise ValueError("ReserveAssetHolding.days_to_maturity must be a non-negative integer")
        parse_positive_money(self.market_value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "holding_id": self.holding_id,
            "asset_class": self.asset_class.strip().upper(),
            "custodian": self.custodian,
            "currency": self.currency.strip().upper(),
            "market_value": decimal_string(parse_positive_money(self.market_value)),
            "cusip_or_account_id": self.cusip_or_account_id,
            "days_to_maturity": self.days_to_maturity,
            "encumbered": bool(self.encumbered),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ReserveAssetHolding:
        mv = raw.get("market_value")
        if isinstance(mv, float):
            raise ValueError("ReserveAssetHolding.market_value rejects IEEE-754 float; pass exact string")
        dtm = raw.get("days_to_maturity", 0)
        if not isinstance(dtm, int) or isinstance(dtm, bool):
            raise ValueError("ReserveAssetHolding.days_to_maturity must be integer")
        return cls(
            holding_id=str(raw["holding_id"]).strip(),
            asset_class=str(raw["asset_class"]).strip().upper(),
            custodian=str(raw["custodian"]).strip(),
            currency=str(raw.get("currency", "USD")).strip().upper(),
            market_value=str(mv).strip(),
            cusip_or_account_id=str(raw["cusip_or_account_id"]).strip(),
            days_to_maturity=dtm,
            encumbered=bool(raw.get("encumbered", False)),
        )


@dataclass(frozen=True)
class StablecoinRedemptionRecord:
    """Single PPSI par-redemption execution event audited against 12 CFR Part 15 <= 2 business-day SLA."""

    redemption_id: str
    holder_id: str
    requested_at_utc: str
    settled_at_utc: str
    redeemed_token_amount: str
    fiat_paid_amount: str
    currency: str = "USD"
    discretionary_gate_applied: bool = False

    def __post_init__(self) -> None:
        if not self.redemption_id.strip() or not self.holder_id.strip():
            raise ValueError("StablecoinRedemptionRecord requires non-empty redemption_id and holder_id")
        parse_utc_timestamp(self.requested_at_utc)
        parse_utc_timestamp(self.settled_at_utc)
        parse_positive_money(self.redeemed_token_amount)
        paid_dec = parse_signed_decimal(self.fiat_paid_amount)
        if paid_dec < 0:
            raise ValueError("fiat_paid_amount cannot be negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "redemption_id": self.redemption_id,
            "holder_id": self.holder_id,
            "requested_at_utc": parse_utc_timestamp(self.requested_at_utc).isoformat(),
            "settled_at_utc": parse_utc_timestamp(self.settled_at_utc).isoformat(),
            "redeemed_token_amount": decimal_string(parse_positive_money(self.redeemed_token_amount)),
            "fiat_paid_amount": decimal_string(parse_signed_decimal(self.fiat_paid_amount)),
            "currency": self.currency.strip().upper(),
            "discretionary_gate_applied": bool(self.discretionary_gate_applied),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> StablecoinRedemptionRecord:
        tok = raw.get("redeemed_token_amount")
        paid = raw.get("fiat_paid_amount")
        if isinstance(tok, float) or isinstance(paid, float):
            raise ValueError("StablecoinRedemptionRecord rejects IEEE-754 floats; pass exact strings")
        return cls(
            redemption_id=str(raw["redemption_id"]).strip(),
            holder_id=str(raw["holder_id"]).strip(),
            requested_at_utc=str(raw["requested_at_utc"]).strip(),
            settled_at_utc=str(raw["settled_at_utc"]).strip(),
            redeemed_token_amount=str(tok).strip(),
            fiat_paid_amount=str(paid).strip(),
            currency=str(raw.get("currency", "USD")).strip().upper(),
            discretionary_gate_applied=bool(raw.get("discretionary_gate_applied", False)),
        )


@dataclass(frozen=True)
class OCCPart15Break:
    """Deterministic OCC 12 CFR Part 15 prudential reserve or par-redemption SLA breach."""

    code: str
    reference_id: str
    expected: str
    observed: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "reference_id": self.reference_id,
            "expected": self.expected,
            "observed": self.observed,
            "message": self.message,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> OCCPart15Break:
        return cls(
            code=str(raw["code"]),
            reference_id=str(raw["reference_id"]),
            expected=str(raw["expected"]),
            observed=str(raw["observed"]),
            message=str(raw["message"]),
        )


@dataclass(frozen=True)
class OCCFormPS01Attestation:
    """Cryptographically signed weekly OCC Form PS-01 (12 CFR Part 15) prudential attestation."""

    status: Literal["COMPLIANT", "BREACH_DETECTED"]
    issuer_id: str
    reporting_period_end_utc: str
    currency: str
    total_outstanding_token_liabilities: str
    total_eligible_unencumbered_reserves: str
    total_daily_liquid_reserves: str
    reserve_coverage_ratio: str
    daily_liquidity_ratio: str
    min_daily_liquidity_ratio: str
    max_tbill_maturity_days: int
    max_redemption_business_days: int
    holdings_checked: int
    redemptions_checked: int
    camt053_statement_sha256: str | None
    breaks: tuple[OCCPart15Break, ...]
    attestation_digest: str
    signature: dict[str, str] | None = None
    scitt_leaf_payload: dict[str, Any] | None = None
    scitt_inclusion_proof: InclusionProof | None = None
    attestation_version: str = OCC_PS01_VERSION
    regulatory_citation: str = OCC_PS01_CITATION

    def body_dict(self) -> dict[str, Any]:
        return {
            "attestation_version": self.attestation_version,
            "regulatory_citation": self.regulatory_citation,
            "status": self.status,
            "issuer_id": self.issuer_id,
            "reporting_period_end_utc": self.reporting_period_end_utc,
            "currency": self.currency,
            "total_outstanding_token_liabilities": self.total_outstanding_token_liabilities,
            "total_eligible_unencumbered_reserves": self.total_eligible_unencumbered_reserves,
            "total_daily_liquid_reserves": self.total_daily_liquid_reserves,
            "reserve_coverage_ratio": self.reserve_coverage_ratio,
            "daily_liquidity_ratio": self.daily_liquidity_ratio,
            "min_daily_liquidity_ratio": self.min_daily_liquidity_ratio,
            "max_tbill_maturity_days": self.max_tbill_maturity_days,
            "max_redemption_business_days": self.max_redemption_business_days,
            "holdings_checked": self.holdings_checked,
            "redemptions_checked": self.redemptions_checked,
            "camt053_statement_sha256": self.camt053_statement_sha256,
            "breaks": [b.to_dict() for b in self.breaks],
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["attestation_digest"] = self.attestation_digest
        if self.signature is not None:
            out["signature"] = dict(self.signature)
        if self.scitt_leaf_payload is not None:
            out["scitt_leaf_payload"] = dict(self.scitt_leaf_payload)
        if self.scitt_inclusion_proof is not None:
            out["scitt_inclusion_proof"] = self.scitt_inclusion_proof.to_dict()
        return out


def audit_occ_part15_ps01_reserves(
    issuer_id: str,
    total_outstanding_token_liabilities: str | Decimal,
    reserve_holdings: Sequence[ReserveAssetHolding | Mapping[str, Any]],
    *,
    redemption_records: Sequence[StablecoinRedemptionRecord | Mapping[str, Any]] = (),
    camt053_statement: Camt053Statement | None = None,
    currency: str = "USD",
    min_daily_liquidity_ratio: str | Decimal = Decimal("0.05"),
    max_tbill_maturity_days: int = 93,
    max_redemption_business_days: int = 2,
    business_day_tz: str = "America/New_York",
    reporting_period_end_utc: str | None = None,
    signer: AnySigner | None = None,
    transparency_log: TransparencyLog | None = None,
) -> OCCFormPS01Attestation:
    """Audit PPSI reserve holdings & par-redemptions against OCC Final Rule 12 CFR Part 15 (Form PS-01).

    Fail-closed checks:
      1. Eligible HQLA asset classes only; pledged/encumbered collateral rejected (`ENCUMBERED_RESERVE_COLLATERAL`).
      2. U.S. Treasury Bills strictly `<= 93` days remaining maturity (`RESERVE_MATURITY_EXCEEDED_93D`, M279).
      3. Unencumbered eligible HQLA `>= 100%` of total token liabilities (`RESERVE_BACKING_BELOW_100PCT`).
      4. Immediately available daily liquid assets `>= 5%` of total liabilities (`DAILY_LIQUIDITY_BELOW_5PCT_FLOOR`, M278).
      5. Optional ISO 20022 `camt.053` closing cash parity against reported demand-deposit/Fed cash holdings.
      6. Every redemption settled at par (`fiat_paid >= token_amount`), zero discretionary gates, and
         `<= 2` US business days via `tzdata` (`REDEMPTION_SLA_BREACH_2BD`, M280).
    """
    iss = issuer_id.strip()
    if not iss:
        raise ValueError("audit_occ_part15_ps01_reserves requires non-empty issuer_id")
    ccy = currency.strip().upper()
    if isinstance(total_outstanding_token_liabilities, float) or isinstance(min_daily_liquidity_ratio, float):
        raise ValueError("OCC Form PS-01 rejects IEEE-754 floats; encode amounts/ratios as exact Decimal or string")
    liab_dec = parse_positive_money(str(total_outstanding_token_liabilities))
    min_liq_dec = Decimal(str(min_daily_liquidity_ratio))
    if not min_liq_dec.is_finite() or min_liq_dec < 0 or min_liq_dec > Decimal("1"):
        raise ValueError(f"min_daily_liquidity_ratio must be in [0, 1], got {min_daily_liquidity_ratio!r}")

    holdings: list[ReserveAssetHolding] = [
        h if isinstance(h, ReserveAssetHolding) else ReserveAssetHolding.from_dict(h)
        for h in reserve_holdings
    ]
    redemptions: list[StablecoinRedemptionRecord] = [
        r if isinstance(r, StablecoinRedemptionRecord) else StablecoinRedemptionRecord.from_dict(r)
        for r in redemption_records
    ]

    breaks: list[OCCPart15Break] = []
    eligible_values: list[Decimal] = []
    daily_liquid_values: list[Decimal] = []
    cash_deposit_values: list[Decimal] = []
    seen_holding_ids: set[str] = set()
    seen_collateral_keys: set[tuple[str, str]] = set()

    for h in holdings:
        h_id_norm = h.holding_id.strip()
        if h_id_norm in seen_holding_ids:
            breaks.append(
                OCCPart15Break(
                    code="DUPLICATE_RESERVE_HOLDING_ID",
                    reference_id=h.holding_id,
                    expected="Unique reserve holding_id per Form PS-01 schedule",
                    observed=h.holding_id,
                    message=f"Duplicate reserve holding_id '{h.holding_id}' rejected (double-counting defense)",
                )
            )
            continue
        seen_holding_ids.add(h_id_norm)
        collat_key = (h.custodian.strip().upper(), h.cusip_or_account_id.strip().upper())
        if collat_key in seen_collateral_keys:
            breaks.append(
                OCCPart15Break(
                    code="DUPLICATE_RESERVE_COLLATERAL_CUSIP",
                    reference_id=h.holding_id,
                    expected="Unique (custodian, cusip_or_account_id) per Form PS-01 schedule",
                    observed=f"{collat_key[0]}:{collat_key[1]}",
                    message=(
                        f"Duplicate collateral position ({collat_key[0]} / {collat_key[1]}) in holding "
                        f"'{h.holding_id}' rejected (double-counting defense)"
                    ),
                )
            )
            continue
        seen_collateral_keys.add(collat_key)
        h_cls = h.asset_class.strip().upper()
        h_ccy = h.currency.strip().upper()
        h_val = parse_positive_money(h.market_value)
        if h_ccy != ccy:
            breaks.append(
                OCCPart15Break(
                    code="RESERVE_CURRENCY_MISMATCH",
                    reference_id=h.holding_id,
                    expected=ccy,
                    observed=h_ccy,
                    message=f"Reserve holding '{h.holding_id}' currency {h_ccy} mismatches liability currency {ccy}",
                )
            )
            continue
        if h_cls not in ELIGIBLE_PART15_ASSET_CLASSES:
            breaks.append(
                OCCPart15Break(
                    code="INELIGIBLE_RESERVE_ASSET_CLASS",
                    reference_id=h.holding_id,
                    expected=",".join(sorted(ELIGIBLE_PART15_ASSET_CLASSES)),
                    observed=h_cls,
                    message=(
                        f"Reserve holding '{h.holding_id}' asset class {h_cls!r} is ineligible under "
                        f"OCC 12 CFR Part 15 / GENIUS Act"
                    ),
                )
            )
            continue
        if h.encumbered:
            breaks.append(
                OCCPart15Break(
                    code="ENCUMBERED_RESERVE_COLLATERAL",
                    reference_id=h.holding_id,
                    expected="encumbered=False",
                    observed="encumbered=True",
                    message=(
                        f"Reserve holding '{h.holding_id}' ({h_cls}) is pledged/encumbered and excluded "
                        f"from unencumbered 12 CFR Part 15 reserve backing"
                    ),
                )
            )
            continue
        if h_cls == "US_TREASURY_BILL_93D" and h.days_to_maturity > max_tbill_maturity_days:
            breaks.append(
                OCCPart15Break(
                    code="RESERVE_MATURITY_EXCEEDED_93D",
                    reference_id=h.holding_id,
                    expected=f"<= {max_tbill_maturity_days} days",
                    observed=f"{h.days_to_maturity} days",
                    message=(
                        f"Treasury holding '{h.holding_id}' remaining maturity {h.days_to_maturity} days exceeds "
                        f"OCC 12 CFR Part 15 / GENIUS Act ceiling of {max_tbill_maturity_days} days"
                    ),
                )
            )
            continue

        eligible_values.append(h_val)
        if h_cls in DAILY_LIQUID_PART15_ASSET_CLASSES:
            daily_liquid_values.append(h_val)
        if h_cls in CASH_STATEMENT_PART15_ASSET_CLASSES:
            cash_deposit_values.append(h_val)

    total_eligible = exact_sum(eligible_values)
    total_daily_liquid = exact_sum(daily_liquid_values)
    total_cash_deposits = exact_sum(cash_deposit_values)

    with localcontext() as ctx:
        ctx.prec = 64
        cov_ratio = (total_eligible / liab_dec).quantize(Decimal("0.000001"), rounding=ROUND_HALF_EVEN)
        liq_ratio = (total_daily_liquid / liab_dec).quantize(Decimal("0.000001"), rounding=ROUND_HALF_EVEN)

    if total_eligible < liab_dec:
        breaks.append(
            OCCPart15Break(
                code="RESERVE_BACKING_BELOW_100PCT",
                reference_id=iss,
                expected=f">= {decimal_string(liab_dec)} ({ccy})",
                observed=f"{decimal_string(total_eligible)} ({ccy}, ratio={decimal_string(cov_ratio)})",
                message=(
                    f"Unencumbered eligible Part 15 reserves {ccy} {decimal_string(total_eligible)} fall below "
                    f"100% of outstanding token liabilities {ccy} {decimal_string(liab_dec)}"
                ),
            )
        )

    min_liq_amt = liab_dec * min_liq_dec
    if total_daily_liquid < min_liq_amt:
        breaks.append(
            OCCPart15Break(
                code="DAILY_LIQUIDITY_BELOW_5PCT_FLOOR",
                reference_id=iss,
                expected=f">= {decimal_string(min_liq_dec)} ({ccy} {decimal_string(min_liq_amt)})",
                observed=f"{decimal_string(liq_ratio)} ({ccy} {decimal_string(total_daily_liquid)})",
                message=(
                    f"Daily liquid Part 15 reserves {ccy} {decimal_string(total_daily_liquid)} "
                    f"(ratio {decimal_string(liq_ratio)}) breach statutory floor {decimal_string(min_liq_dec)}"
                ),
            )
        )

    stmt_sha: str | None = None
    if camt053_statement is not None:
        stmt_sha = camt053_statement.statement_sha256
        if not camt053_statement.internally_balanced:
            breaks.append(
                OCCPart15Break(
                    code="PS01_STATEMENT_CASH_MISMATCH",
                    reference_id=camt053_statement.statement_id,
                    expected=camt053_statement.expected_closing_balance,
                    observed=camt053_statement.closing_balance,
                    message="Linked camt.053 custodial cash statement failed internal balance conservation",
                )
            )
        elif camt053_statement.currency != ccy:
            breaks.append(
                OCCPart15Break(
                    code="PS01_STATEMENT_CASH_MISMATCH",
                    reference_id=camt053_statement.statement_id,
                    expected=ccy,
                    observed=camt053_statement.currency,
                    message=f"Linked camt.053 currency {camt053_statement.currency} mismatches PS-01 currency {ccy}",
                )
            )
        else:
            stmt_clbd = Decimal(camt053_statement.closing_balance)
            if stmt_clbd < total_cash_deposits:
                breaks.append(
                    OCCPart15Break(
                        code="PS01_STATEMENT_CASH_MISMATCH",
                        reference_id=camt053_statement.statement_id,
                        expected=f">= {decimal_string(total_cash_deposits)}",
                        observed=decimal_string(stmt_clbd),
                        message=(
                            f"Linked camt.053 closing cash {ccy} {decimal_string(stmt_clbd)} is short of reported "
                            f"Part 15 cash deposit holdings {ccy} {decimal_string(total_cash_deposits)}"
                        ),
                    )
                )

    seen_redemption_ids: set[str] = set()
    for r in redemptions:
        r_id_norm = r.redemption_id.strip()
        if r_id_norm in seen_redemption_ids:
            breaks.append(
                OCCPart15Break(
                    code="DUPLICATE_REDEMPTION_ID",
                    reference_id=r.redemption_id,
                    expected="Unique redemption_id per Form PS-01 reporting period",
                    observed=r.redemption_id,
                    message=f"Duplicate redemption_id '{r.redemption_id}' rejected",
                )
            )
            continue
        seen_redemption_ids.add(r_id_norm)
        r_ccy = r.currency.strip().upper()
        if r_ccy != ccy:
            breaks.append(
                OCCPart15Break(
                    code="REDEMPTION_CURRENCY_MISMATCH",
                    reference_id=r.redemption_id,
                    expected=ccy,
                    observed=r_ccy,
                    message=(
                        f"Redemption '{r.redemption_id}' settled in {r_ccy}, mismatching "
                        f"OCC Form PS-01 token par currency {ccy}"
                    ),
                )
            )
            continue
        req_dt = parse_utc_timestamp(r.requested_at_utc)
        set_dt = parse_utc_timestamp(r.settled_at_utc)
        if set_dt < req_dt:
            breaks.append(
                OCCPart15Break(
                    code="REDEMPTION_SETTLED_BEFORE_REQUEST",
                    reference_id=r.redemption_id,
                    expected=f">= {req_dt.isoformat()}",
                    observed=set_dt.isoformat(),
                    message=f"Redemption '{r.redemption_id}' settled_at_utc precedes requested_at_utc",
                )
            )
            continue
        bdays = count_us_business_days_between(
            r.requested_at_utc,
            r.settled_at_utc,
            business_day_tz=business_day_tz,
        )
        if bdays > max_redemption_business_days:
            breaks.append(
                OCCPart15Break(
                    code="REDEMPTION_SLA_BREACH_2BD",
                    reference_id=r.redemption_id,
                    expected=f"<= {max_redemption_business_days} US business days",
                    observed=f"{bdays} US business days",
                    message=(
                        f"Redemption '{r.redemption_id}' settled in {bdays} US business days, breaching "
                        f"OCC 12 CFR Part 15 <= {max_redemption_business_days} business-day par-redemption SLA"
                    ),
                )
            )
        tok_dec = parse_positive_money(r.redeemed_token_amount)
        paid_dec = parse_signed_decimal(r.fiat_paid_amount)
        if paid_dec < tok_dec:
            breaks.append(
                OCCPart15Break(
                    code="REDEMPTION_BELOW_PAR_HAIRCUT",
                    reference_id=r.redemption_id,
                    expected=f">= {decimal_string(tok_dec)}",
                    observed=decimal_string(paid_dec),
                    message=(
                        f"Redemption '{r.redemption_id}' paid {decimal_string(paid_dec)} below par "
                        f"({decimal_string(tok_dec)})"
                    ),
                )
            )
        if r.discretionary_gate_applied:
            breaks.append(
                OCCPart15Break(
                    code="DISCRETIONARY_REDEMPTION_GATE_FORBIDDEN",
                    reference_id=r.redemption_id,
                    expected="discretionary_gate_applied=False",
                    observed="discretionary_gate_applied=True",
                    message=(
                        f"Redemption '{r.redemption_id}' applied a discretionary redemption gate forbidden "
                        f"under OCC 12 CFR Part 15"
                    ),
                )
            )

    ts_iso = (
        parse_utc_timestamp(reporting_period_end_utc).isoformat()
        if reporting_period_end_utc is not None
        else datetime.now(UTC).isoformat()
    )
    status: Literal["COMPLIANT", "BREACH_DETECTED"] = "COMPLIANT" if not breaks else "BREACH_DETECTED"
    provisional = OCCFormPS01Attestation(
        status=status,
        issuer_id=iss,
        reporting_period_end_utc=ts_iso,
        currency=ccy,
        total_outstanding_token_liabilities=decimal_string(liab_dec),
        total_eligible_unencumbered_reserves=decimal_string(total_eligible),
        total_daily_liquid_reserves=decimal_string(total_daily_liquid),
        reserve_coverage_ratio=decimal_string(cov_ratio),
        daily_liquidity_ratio=decimal_string(liq_ratio),
        min_daily_liquidity_ratio=decimal_string(min_liq_dec),
        max_tbill_maturity_days=max_tbill_maturity_days,
        max_redemption_business_days=max_redemption_business_days,
        holdings_checked=len(holdings),
        redemptions_checked=len(redemptions),
        camt053_statement_sha256=stmt_sha,
        breaks=tuple(breaks),
        attestation_digest="",
    )
    digest = canonical_digest(provisional.body_dict(), domain=OCC_PS01_DIGEST_DOMAIN)
    sig_dict = serialize_signature_envelope(signer, OCC_PS01_SIG_DOMAIN, digest) if signer is not None else None

    scitt_leaf: dict[str, Any] | None = None
    scitt_proof: InclusionProof | None = None
    if transparency_log is not None:
        scitt_leaf = {
            "leaf_type": "argus-occ-ps01-v1",
            "issuer_id": iss,
            "status": status,
            "reporting_period_end_utc": ts_iso,
            "attestation_digest": digest,
            "reserve_coverage_ratio": provisional.reserve_coverage_ratio,
            "daily_liquidity_ratio": provisional.daily_liquidity_ratio,
            "break_count": len(breaks),
            "signer_key_id": signer.key_id if signer else None,
        }
        _, scitt_proof = transparency_log.append_digest_leaf(scitt_leaf, timestamp_utc=ts_iso)

    return OCCFormPS01Attestation(
        status=provisional.status,
        issuer_id=provisional.issuer_id,
        reporting_period_end_utc=provisional.reporting_period_end_utc,
        currency=provisional.currency,
        total_outstanding_token_liabilities=provisional.total_outstanding_token_liabilities,
        total_eligible_unencumbered_reserves=provisional.total_eligible_unencumbered_reserves,
        total_daily_liquid_reserves=provisional.total_daily_liquid_reserves,
        reserve_coverage_ratio=provisional.reserve_coverage_ratio,
        daily_liquidity_ratio=provisional.daily_liquidity_ratio,
        min_daily_liquidity_ratio=provisional.min_daily_liquidity_ratio,
        max_tbill_maturity_days=provisional.max_tbill_maturity_days,
        max_redemption_business_days=provisional.max_redemption_business_days,
        holdings_checked=provisional.holdings_checked,
        redemptions_checked=provisional.redemptions_checked,
        camt053_statement_sha256=provisional.camt053_statement_sha256,
        breaks=provisional.breaks,
        attestation_digest=digest,
        signature=sig_dict,
        scitt_leaf_payload=scitt_leaf,
        scitt_inclusion_proof=scitt_proof,
    )


def verify_occ_ps01_attestation(
    attestation: OCCFormPS01Attestation | Mapping[str, Any],
    *,
    public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Offline-verify an OCC Form PS-01 (12 CFR Part 15) prudential attestation digest, signature, and SCITT receipt."""
    att_dict = attestation.to_dict() if isinstance(attestation, OCCFormPS01Attestation) else dict(attestation)
    errors: list[str] = []
    required_keys = (
        "attestation_version",
        "regulatory_citation",
        "status",
        "issuer_id",
        "reporting_period_end_utc",
        "currency",
        "total_outstanding_token_liabilities",
        "total_eligible_unencumbered_reserves",
        "total_daily_liquid_reserves",
        "reserve_coverage_ratio",
        "daily_liquidity_ratio",
        "min_daily_liquidity_ratio",
        "max_tbill_maturity_days",
        "max_redemption_business_days",
        "holdings_checked",
        "redemptions_checked",
        "camt053_statement_sha256",
        "breaks",
    )
    missing = [k for k in required_keys if k not in att_dict]
    if missing:
        return False, [f"Missing required OCC Form PS-01 field(s): {missing}"]

    body = {k: att_dict[k] for k in required_keys}
    recomputed = canonical_digest(body, domain=OCC_PS01_DIGEST_DOMAIN)
    if att_dict.get("attestation_digest") != recomputed:
        errors.append("OCC Form PS-01 attestation_digest does not match canonical body")

    expected_status = "COMPLIANT" if not body["breaks"] else "BREACH_DETECTED"
    if body["status"] != expected_status:
        errors.append(
            f"OCC Form PS-01 status {body['status']!r} inconsistent with breaks count {len(body['breaks'])}"
        )

    sig = att_dict.get("signature")
    if sig is not None:
        if public_key_pem is None:
            errors.append("public_key_pem required to verify signed OCC Form PS-01 attestation")
        else:
            ok_s, err_s = verify_any_signature_envelope(
                public_key_pem,
                OCC_PS01_SIG_DOMAIN,
                recomputed,
                sig,
            )
            if not ok_s or sig.get("signed_digest") != recomputed:
                errors.append(f"OCC Form PS-01 signature invalid: {err_s or 'signed_digest mismatch'}")
    elif public_key_pem is not None:
        errors.append("public_key_pem supplied but OCC Form PS-01 attestation is unsigned")

    scitt_raw = att_dict.get("scitt_inclusion_proof")
    if scitt_raw is not None:
        leaf = att_dict.get("scitt_leaf_payload")
        if not isinstance(leaf, dict):
            errors.append("SCITT inclusion proof present without scitt_leaf_payload")
        elif leaf.get("attestation_digest") != recomputed:
            errors.append("SCITT leaf attestation_digest does not match OCC Form PS-01 attestation")
        elif log_public_key_pem is None:
            errors.append("log_public_key_pem required to verify attached SCITT receipt")
        else:
            ok_log, err_log = verify_inclusion_proof(
                canonical_json(leaf),
                InclusionProof.from_dict(scitt_raw),
                log_public_key_pem,
            )
            if not ok_log:
                errors.append(f"OCC Form PS-01 SCITT receipt verification failed: {err_log}")

    return len(errors) == 0, errors
