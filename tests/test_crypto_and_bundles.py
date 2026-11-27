"""Tests for Ed25519 asymmetric signing, forged-digest rejection, tipping-off isolation, and offline bundle audit."""
from __future__ import annotations

import csv
import io
import json
import uuid
from pathlib import Path

import pytest

from argus_verify.adapters.csv_intake import REQUIRED_HEADERS, load_canonical_csv_bytes
from argus_verify.bundle import (
    ReviewerIndependenceError,
    StaleEvidenceError,
    VerificationFailedError,
    compile_signed_bundle,
    compute_bundle_payload_digest,
    sign_approval_envelope,
    verify_bundle_files,
    verify_bundle_zip,
    write_bundle_zip,
)
from argus_verify.canonical import canonical_digest, canonical_json, sha256_hex
from argus_verify.crypto import BUNDLE_SIG_DOMAIN, RECEIPT_SIG_DOMAIN, Ed25519Signer, verify_ed25519_signature
from argus_verify.ledger import CanonicalLedger
from argus_verify.proposer import (
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)


def _csv_bytes(kind: str, rows: list[dict[str, str]], extra_cols: tuple[str, ...] = ()) -> bytes:
    cols = list(REQUIRED_HEADERS[kind]) + list(extra_cols)
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for row in rows:
        writer.writerow({c: row.get(c, "") for c in cols})
    return buf.getvalue().encode("utf-8")


def _sample_csvs_and_proposal() -> tuple[dict[str, bytes], CanonicalLedger, ProposedInvestigation]:
    raw_files = {
        "entities": _csv_bytes("entities", [
            {"id": "ENT-1", "entity_type": "BUSINESS", "name": "Meridian Holdings LLC"},
            {"id": "ENT-2", "entity_type": "PERSON", "name": "Jane Doe"},
        ]),
        "accounts": _csv_bytes("accounts", [
            {"id": "ACCT-1", "account_type": "CHECKING", "currency": "USD"},
            {"id": "ACCT-2", "account_type": "CHECKING", "currency": "USD"},
        ]),
        "relationships": _csv_bytes("relationships", [
            {"id": "REL-1", "entity_id": "ENT-1", "account_id": "ACCT-1", "role": "OWNER",
             "valid_from": "2024-01-01T00:00:00Z", "valid_to": ""},
            {"id": "REL-2", "entity_id": "ENT-2", "account_id": "ACCT-2", "role": "OWNER",
             "valid_from": "2024-01-01T00:00:00Z", "valid_to": ""},
        ]),
        "transactions": _csv_bytes("transactions", [
            {"id": "TX-001", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
             "amount": "9500.25", "currency": "USD", "event_at": "2025-01-02T10:00:00Z",
             "posted_at": "2025-01-02T10:00:00Z", "related_event_id": ""},
            {"id": "TX-002", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
             "amount": "9500.00", "currency": "USD", "event_at": "2025-01-02T11:00:00Z",
             "posted_at": "2025-01-02T11:00:00Z", "related_event_id": ""},
        ]),
    }
    ledger = load_canonical_csv_bytes(raw_files, "bank_prod")
    proposal = ProposedInvestigation(
        case_id="CASE-2026-001",
        subject_id="ENT-1",
        classification="BSA_PRIVILEGED_SAR_DRAFT",
        typologies=["STRUCTURING"],
        proposer_model="claude-sonnet-4",
        cited_event_ids=["TX-001", "TX-002"],
        cited_entity_ids=["ENT-1", "ENT-2"],
        cited_account_ids=["ACCT-1", "ACCT-2"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-001",
                section="WHAT",
                statement="Two USD transfers total 19000.25.",
                cited_event_ids=["TX-001", "TX-002"],
                currency="USD",
                claimed_total="19000.25",
                claimed_count=2,
            )
        ],
        sections=NarrativeSections(
            who="Subject ENT-1 (Meridian Holdings LLC) transferring via ACCT-1 to ACCT-2 (ENT-2).",
            what="Two sub-$10,000 transfers totaling USD 19,000.25.",
            where="Not provided in source records.",
            when="2025-01-02T10:00:00+00:00 to 2025-01-02T11:00:00+00:00 UTC.",
            why="Repeated structured transfers TX-001 ($9,500.25) and TX-002 ($9,500) below $10,000 threshold.",
            how="Deterministic proof-carrying check over pinned ledger.",
        ),
        contributors=["analyst-1"],
    )
    return raw_files, ledger, proposal


def test_ed25519_signer_roundtrip_and_domain_separation() -> None:
    signer = Ed25519Signer.generate()
    reloaded = Ed25519Signer.from_private_pem(signer.private_key_pem())
    assert reloaded.key_id == signer.key_id
    digest = "a" * 64
    sig = signer.sign_digest(BUNDLE_SIG_DOMAIN, digest)
    ok, err = verify_ed25519_signature(signer.public_key_pem(), BUNDLE_SIG_DOMAIN, digest, sig, expected_key_id=signer.key_id)
    assert ok is True and err is None
    # Cross-domain replay must fail
    ok_cross, _ = verify_ed25519_signature(signer.public_key_pem(), RECEIPT_SIG_DOMAIN, digest, sig)
    assert ok_cross is False


def test_compile_fails_closed_on_hallucinated_proposal() -> None:
    _, ledger, proposal = _sample_csvs_and_proposal()
    bad = proposal.model_copy(deep=True)
    assert isinstance(bad.factual_claims[0], SumByCurrencyClaim)
    bad.factual_claims[0].claimed_total = "19000.99"
    signer = Ed25519Signer.generate()
    with pytest.raises(VerificationFailedError) as exc_info:
        compile_signed_bundle(bad, ledger, signer)
    assert any(v.code == "ARITHMETIC_TOTAL_MISMATCH" for v in exc_info.value.result.violations)


def test_signed_bundle_forged_digest_rejected_and_tipping_off_receipt_redacted(tmp_path: Path) -> None:
    raw_files, ledger, proposal = _sample_csvs_and_proposal()
    compiler = Ed25519Signer.generate()
    reviewer = Ed25519Signer.generate()

    bundle = compile_signed_bundle(proposal, ledger, compiler, include_fincen_xml=True)

    # Tipping-off audit receipt MUST NOT contain PII, subject names, amounts, or SAR existence confirmation
    receipt_json = bundle.audit_receipt_bytes.decode("utf-8")
    assert "Meridian Holdings" not in receipt_json
    assert "Jane Doe" not in receipt_json
    assert "19000.25" not in receipt_json
    assert "BSA_PRIVILEGED_SAR_DRAFT" not in receipt_json
    assert bundle.audit_receipt["bsa_tipping_off_redacted"] is True
    ok_rcpt, _ = verify_ed25519_signature(
        compiler.public_key_pem(),
        RECEIPT_SIG_DOMAIN,
        bundle.audit_receipt["receipt_digest"],
        bundle.audit_receipt["receipt_signature"]["signature_b64"],
        expected_key_id=compiler.key_id,
    )
    assert ok_rcpt is True

    # Reviewer independence checks: contributor or same signing key MUST fail
    with pytest.raises(ReviewerIndependenceError):
        sign_approval_envelope(bundle, "analyst-1", reviewer)
    with pytest.raises(ReviewerIndependenceError):
        sign_approval_envelope(bundle, "reviewer-1", compiler, require_distinct_signing_key=True)
    with pytest.raises(StaleEvidenceError):
        sign_approval_envelope(bundle, "reviewer-1", reviewer, current_ledger_digest="f" * 64)

    approval = sign_approval_envelope(
        bundle, "reviewer-1", reviewer, review_note="Independently verified.", current_ledger_digest=bundle.ledger_digest
    )
    zip_path = write_bundle_zip(bundle, tmp_path / "case_approved.zip", approval=approval)

    # Write original CSVs to source_dir for full provenance roundtrip
    src_dir = tmp_path / "source_csvs"
    src_dir.mkdir()
    for sf in ledger.source_files:
        (src_dir / sf.filename).write_bytes(raw_files[sf.kind])

    report = verify_bundle_zip(
        zip_path,
        compiler_public_key_pem=compiler.public_key_pem(),
        reviewer_public_key_pem=reviewer.public_key_pem(),
        source_dir=src_dir,
        require_approval=True,
    )
    assert report.verified is True
    assert report.compiler_signature_status == "VERIFIED"
    assert report.reviewer_signature_status == "VERIFIED"
    assert report.claim_verification_status == "VERIFIED"
    assert report.fincen_xml_status == "VERIFIED"
    assert report.provenance_status == "VERIFIED"
    assert report.provenance_files_checked == 4

    # Attack: tamper narrative AND recompute all SHA-256 digests without Ed25519 private key -> MUST FAIL
    assert bundle.fincen_xml_bytes is not None
    forged_narr = bundle.narrative_bytes + b"\nInjected forged note\n"
    forged_manifest = json.loads(bundle.manifest_bytes.decode("utf-8"))
    forged_manifest["narrative_sha256"] = sha256_hex(forged_narr)
    forged_manifest_bytes = canonical_json(forged_manifest)
    forged_pd = compute_bundle_payload_digest(
        sha256_hex(forged_narr), sha256_hex(forged_manifest_bytes), sha256_hex(bundle.fincen_xml_bytes)
    )
    forged_sigs = json.loads(bundle.signatures_bytes.decode("utf-8"))
    forged_sigs["payload_digest"] = forged_pd
    forged_sigs["narrative_sha256"] = sha256_hex(forged_narr)
    forged_sigs["manifest_sha256"] = sha256_hex(forged_manifest_bytes)
    forged_sigs["compiler_signature"]["signed_digest"] = forged_pd

    tamper_report = verify_bundle_files(
        narrative_bytes=forged_narr,
        manifest_bytes=forged_manifest_bytes,
        signatures_bytes=canonical_json(forged_sigs),
        fincen_xml_bytes=bundle.fincen_xml_bytes,
        compiler_public_key_pem=compiler.public_key_pem(),
    )
    assert tamper_report.verified is False
    assert tamper_report.compiler_signature_status == "FAILED"


def test_bundle_id_is_deterministic_rfc9562_uuid7_and_additive_csv_source_audit_passes(tmp_path: Path) -> None:
    raw_files = {
        "entities": _csv_bytes(
            "entities",
            [
                {"id": "ENT-1", "entity_type": "BUSINESS", "name": "Meridian Holdings LLC", "kyc_tier": "T1"},
                {"id": "ENT-2", "entity_type": "PERSON", "name": "Jane Doe", "kyc_tier": "T2"},
            ],
            extra_cols=("kyc_tier",),
        ),
        "accounts": _csv_bytes(
            "accounts",
            [
                {"id": "ACCT-1", "account_type": "CHECKING", "currency": "USD", "gl_sub": "101"},
                {"id": "ACCT-2", "account_type": "CHECKING", "currency": "USD", "gl_sub": "102"},
            ],
            extra_cols=("gl_sub",),
        ),
        "relationships": _csv_bytes(
            "relationships",
            [
                {"id": "REL-1", "entity_id": "ENT-1", "account_id": "ACCT-1", "role": "OWNER",
                 "valid_from": "2024-01-01T00:00:00Z", "valid_to": ""},
                {"id": "REL-2", "entity_id": "ENT-2", "account_id": "ACCT-2", "role": "OWNER",
                 "valid_from": "2024-01-01T00:00:00Z", "valid_to": ""},
            ],
        ),
        "transactions": _csv_bytes(
            "transactions",
            [
                {"id": "TX-001", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
                 "amount": "9500.25", "currency": "USD", "event_at": "2025-01-02T10:00:00Z",
                 "posted_at": "2025-01-02T10:00:00Z", "related_event_id": "", "uetr_v2": "u-1"},
                {"id": "TX-002", "event_type": "TRANSFER", "source_account_id": "ACCT-1", "target_account_id": "ACCT-2",
                 "amount": "9500.00", "currency": "USD", "event_at": "2025-01-02T11:00:00Z",
                 "posted_at": "2025-01-02T11:00:00Z", "related_event_id": "", "uetr_v2": "u-2"},
            ],
            extra_cols=("uetr_v2",),
        ),
    }
    ledger = load_canonical_csv_bytes(raw_files, "bank_prod")
    _, _, proposal = _sample_csvs_and_proposal()
    compiler = Ed25519Signer.generate()

    b1 = compile_signed_bundle(proposal, ledger, compiler, compiled_at_utc="2026-11-25T15:00:00Z")
    b2 = compile_signed_bundle(proposal, ledger, compiler, compiled_at_utc="2026-11-25T15:00:00Z")
    assert b1.bundle_id == b2.bundle_id
    parsed_uuid = uuid.UUID(b1.bundle_id)
    assert parsed_uuid.version == 7
    assert parsed_uuid.variant == uuid.RFC_4122

    src_dir = tmp_path / "additive_csv_sources"
    src_dir.mkdir()
    for sf in ledger.source_files:
        (src_dir / sf.filename).write_bytes(raw_files[sf.kind])

    zpath = write_bundle_zip(b1, tmp_path / "uuid7_bundle.zip")
    audit = verify_bundle_zip(
        zpath,
        compiler_public_key_pem=compiler.public_key_pem(),
        source_dir=src_dir,
    )
    assert audit.verified is True, audit.errors
    assert audit.provenance_status == "VERIFIED"
    assert audit.provenance_files_checked == 4


def test_dual_leg_cross_currency_fx_csv_bundle_and_source_dir_provenance(tmp_path: Path) -> None:
    raw_files = {
        "entities": _csv_bytes("entities", [
            {"id": "E-US", "entity_type": "BUSINESS", "name": "US Treasury Desk"},
            {"id": "E-EU", "entity_type": "BUSINESS", "name": "EU Settlement Desk"},
        ]),
        "accounts": _csv_bytes("accounts", [
            {"id": "A-USD", "account_type": "CHECKING", "currency": "USD"},
            {"id": "A-EUR", "account_type": "CHECKING", "currency": "EUR"},
        ]),
        "relationships": _csv_bytes("relationships", [
            {"id": "R-US", "entity_id": "E-US", "account_id": "A-USD", "role": "OWNER",
             "valid_from": "2025-01-01T00:00:00Z", "valid_to": ""},
            {"id": "R-EU", "entity_id": "E-EU", "account_id": "A-EUR", "role": "OWNER",
             "valid_from": "2025-01-01T00:00:00Z", "valid_to": ""},
        ]),
        "transactions": _csv_bytes(
            "transactions",
            [
                {
                    "id": "FX-LEG-DR", "event_type": "FX_CONVERSION",
                    "source_account_id": "A-USD", "target_account_id": "",
                    "amount": "10800.00", "currency": "USD",
                    "event_at": "2026-08-01T10:00:00Z", "posted_at": "2026-08-01T10:00:00Z",
                    "related_event_id": "", "posting_group_id": "PG-FX-CSV", "posting_leg": "DEBIT",
                },
                {
                    "id": "FX-LEG-CR", "event_type": "FX_CONVERSION",
                    "source_account_id": "", "target_account_id": "A-EUR",
                    "amount": "10000.00", "currency": "EUR",
                    "event_at": "2026-08-01T10:00:00Z", "posted_at": "2026-08-01T10:00:00Z",
                    "related_event_id": "", "posting_group_id": "PG-FX-CSV", "posting_leg": "CREDIT",
                },
            ],
            extra_cols=("posting_group_id", "posting_leg"),
        ),
    }
    ledger = load_canonical_csv_bytes(raw_files, "dual_fx_csv_ns")
    prov = ledger.provenance[("transactions", "PG-FX-CSV")]
    assert prov.record_digest == canonical_digest(ledger.record_payload("transactions", "PG-FX-CSV"))

    proposal = ProposedInvestigation(
        case_id="CASE-FX-DUAL-CSV",
        subject_id="E-US",
        typologies=["LAYERING"],
        cited_event_ids=["PG-FX-CSV"],
        cited_entity_ids=["E-US", "E-EU"],
        cited_account_ids=["A-USD", "A-EUR"],
        factual_claims=[
            SumByCurrencyClaim(
                claim_id="CLM-FX-EUR",
                section="WHAT",
                statement="Paired cross-currency FX credited 10000 EUR.",
                cited_event_ids=["PG-FX-CSV"],
                currency="EUR",
                claimed_total="10000",
                claimed_count=1,
            )
        ],
        sections=NarrativeSections(
            who="E-US (A-USD) and E-EU (A-EUR).",
            what="Paired FX conversion PG-FX-CSV converting USD 10800 into EUR 10000.",
            where="Not provided in source records.",
            when="2026-08-01T10:00:00+00:00 UTC.",
            why="Cross-currency settlement review.",
            how="Dual-leg CSV intake collapse.",
        ),
    )
    compiler = Ed25519Signer.generate()
    bundle = compile_signed_bundle(proposal, ledger, compiler, include_fincen_xml=True)
    src_dir = tmp_path / "fx_csv_sources"
    src_dir.mkdir()
    for sf in ledger.source_files:
        (src_dir / sf.filename).write_bytes(raw_files[sf.kind])

    zip_path = write_bundle_zip(bundle, tmp_path / "fx_dual_bundle.zip")
    audit = verify_bundle_zip(zip_path, compiler_public_key_pem=compiler.public_key_pem(), source_dir=src_dir)
    assert audit.verified is True, audit.errors
    assert audit.provenance_status == "VERIFIED"
