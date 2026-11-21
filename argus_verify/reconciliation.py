"""FDIC 12 CFR Part 375 Custodial Deposit Account (FBO) 3-Way Reconciliation Engine.

Prevents Synapse-style custodial ledger shortfalls by performing exact `Decimal`
daily 3-way reconciliation across:
  1. Bank `camt.053` statement internal balance conservation (`OPBD + CRDT - DBIT == CLBD`),
  2. Bank `camt.053` closing cash (`CLBD`) vs. fintech/program-manager beneficial owner sub-ledger sum,
  3. Optional ISO 20022 `pacs.008` settled wire ledger vs. booked `camt.053` statement entries.

Produces an RFC-8785 canonical, Ed25519-signable, SCITT-loggable `FboReconciliationAttestation`
with zero-PII digest logging so sponsor banks and examiners can verify daily reconciliation
completeness without exposing beneficial owner identities in the transparency log.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .adapters.iso20022 import Camt053Statement
from .canonical import (
    canonical_digest,
    canonical_json,
    decimal_string,
    exact_sum,
    parse_signed_decimal,
)
from .crypto import Signer, verify_ed25519_signature
from .ledger import CanonicalLedger
from .transparency import InclusionProof, TransparencyLog, verify_inclusion_proof

FBO_ATTESTATION_DIGEST_DOMAIN = b"argus.fbo.reconciliation.v1"
FBO_ATTESTATION_SIG_DOMAIN = b"argus.fbo.reconciliation.sig.v1"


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
    """Cryptographically verifiable FDIC 12 CFR Part 375 daily custodial reconciliation attestation."""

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

    def body_dict(self) -> dict[str, Any]:
        return {
            "attestation_version": "argus-fbo-recon-v1",
            "regulatory_profile": "FDIC_12_CFR_PART_375",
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
    owner_balances: list[BeneficialOwnerBalance | dict[str, Any]],
    *,
    wire_ledger: CanonicalLedger | None = None,
    signer: Signer | None = None,
    transparency_log: TransparencyLog | None = None,
    as_of_utc: str | None = None,
) -> FboReconciliationAttestation:
    """Execute exact 3-way FDIC Part 375 custodial FBO reconciliation and optionally sign + SCITT-log."""
    owners = [
        ob if isinstance(ob, BeneficialOwnerBalance) else BeneficialOwnerBalance.model_validate(ob)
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
                    f"FDIC Part 375 CUSTODIAL SHORTFALL on FBO account {bank_statement.account_id}: "
                    f"bank CLBD {ccy} {decimal_string(bank_clbd)} is short of beneficial owner total "
                    f"{ccy} {decimal_string(owner_total)} by {decimal_string(-custodial_variance)}"
                ),
            )
        )
    elif custodial_variance > 0:
        breaks.append(
            FboReconciliationBreak(
                kind="CUSTODIAL_SURPLUS",
                reference_id=bank_statement.account_id,
                currency=ccy,
                expected=decimal_string(owner_total),
                observed=decimal_string(bank_clbd),
                delta=decimal_string(custodial_variance),
                message=(
                    f"FDIC Part 375 CUSTODIAL SURPLUS on FBO account {bank_statement.account_id}: "
                    f"bank CLBD {ccy} {decimal_string(bank_clbd)} exceeds beneficial owner total "
                    f"{ccy} {decimal_string(owner_total)} by {decimal_string(custodial_variance)} (unallocated funds)"
                ),
            )
        )

    # 3. Optional 3rd leg: pacs.008 settled wire ledger vs. booked camt.053 entries
    wires_matched = 0
    wire_digest: str | None = None
    if wire_ledger is not None:
        wire_digest = wire_ledger.ledger_digest()
        fbo_acct = bank_statement.account_id
        # Map booked camt.053 entries by reference_id
        stmt_by_ref: dict[str, tuple[Decimal, str, str]] = {}
        for entry in bank_statement.entries:
            if entry.status != "BOOK" or not entry.reference_id:
                continue
            stmt_by_ref[entry.reference_id] = (Decimal(entry.amount), entry.currency, entry.credit_debit)

        matched_refs: set[str] = set()
        for tx_id in sorted(wire_ledger.transactions):
            elig, _ = wire_ledger.eligibility(tx_id)
            if not elig:
                continue
            tx = wire_ledger.transactions[tx_id]
            if tx.source_account_id != fbo_acct and tx.target_account_id != fbo_acct:
                continue
            expected_dir = "CRDT" if tx.target_account_id == fbo_acct else "DBIT"
            stmt_entry = stmt_by_ref.get(tx.id)
            if stmt_entry is None:
                breaks.append(
                    FboReconciliationBreak(
                        kind="UNMATCHED_WIRE_IN_LEDGER",
                        reference_id=tx.id,
                        currency=tx.currency,
                        expected=f"{expected_dir} {tx.currency} {tx.amount}",
                        observed="MISSING_IN_CAMT053",
                        delta=tx.amount,
                        message=f"Settled pacs.008 wire '{tx.id}' ({expected_dir} {tx.currency} {tx.amount}) not found in booked camt.053 entries",
                    )
                )
                continue
            matched_refs.add(tx.id)
            s_amt, s_ccy, s_dir = stmt_entry
            w_amt = Decimal(tx.amount)
            if s_amt != w_amt or s_ccy != tx.currency or s_dir != expected_dir:
                breaks.append(
                    FboReconciliationBreak(
                        kind="WIRE_AMOUNT_MISMATCH",
                        reference_id=tx.id,
                        currency=tx.currency,
                        expected=f"{expected_dir} {tx.currency} {decimal_string(w_amt)}",
                        observed=f"{s_dir} {s_ccy} {decimal_string(s_amt)}",
                        delta=decimal_string(s_amt - w_amt),
                        message=f"Wire '{tx.id}' mismatch between pacs.008 ({expected_dir} {tx.currency} {tx.amount}) and camt.053 ({s_dir} {s_ccy} {decimal_string(s_amt)})",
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
    )
    digest = canonical_digest(provisional.body_dict(), domain=FBO_ATTESTATION_DIGEST_DOMAIN)

    sig_dict: dict[str, str] | None = None
    if signer is not None:
        sig_dict = {
            "algorithm": signer.algorithm,
            "key_id": signer.key_id,
            "domain": FBO_ATTESTATION_SIG_DOMAIN.decode("ascii"),
            "signed_digest": digest,
            "signature_b64": signer.sign_digest(FBO_ATTESTATION_SIG_DOMAIN, digest),
        }

    scitt_leaf: dict[str, Any] | None = None
    scitt_proof: InclusionProof | None = None
    if transparency_log is not None:
        # Zero-PII digest leaf committed to append-only SCITT log
        scitt_leaf = {
            "leaf_type": "argus-fbo-recon-v1",
            "regulatory_profile": "FDIC_12_CFR_PART_375",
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
    )


def verify_fbo_attestation(
    attestation_dict: dict[str, Any],
    *,
    public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
) -> tuple[bool, list[str]]:
    """Independently verify an FDIC Part 375 FBO reconciliation attestation digest, signature, and SCITT receipt."""
    errors: list[str] = []
    body_keys = (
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
    missing = [k for k in body_keys if k not in attestation_dict]
    if missing:
        return False, [f"Missing required attestation field(s): {missing}"]

    body = {k: attestation_dict[k] for k in body_keys}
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
            ok, err = verify_ed25519_signature(
                public_key_pem,
                FBO_ATTESTATION_SIG_DOMAIN,
                recomputed,
                str(sig.get("signature_b64", "")),
                expected_key_id=sig.get("key_id"),
            )
            if not ok or sig.get("signed_digest") != recomputed:
                errors.append(f"FBO attestation Ed25519 signature invalid: {err or 'signed_digest mismatch'}")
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
