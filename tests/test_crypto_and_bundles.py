"""Tests for Ed25519 asymmetric signing, forged-digest rejection, tipping-off isolation, and offline bundle audit."""
from __future__ import annotations

import csv
import io
import json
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
from argus_verify.canonical import canonical_json, sha256_hex
from argus_verify.crypto import BUNDLE_SIG_DOMAIN, RECEIPT_SIG_DOMAIN, Ed25519Signer, verify_ed25519_signature
from argus_verify.proposer import (
    NarrativeSections,
    ProposedInvestigation,
    SumByCurrencyClaim,
)


def _csv_bytes(kind: str, rows: list[dict[str, str]]) -> bytes:
    cols = list(REQUIRED_HEADERS[kind])
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=cols)
    writer.writeheader()
    for row in rows:
        writer.writerow({c: row.get(c, "") for c in cols})
    return buf.getvalue().encode("utf-8")


def _sample_csvs_and_proposal():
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


def test_ed25519_signer_roundtrip_and_domain_separation():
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


def test_compile_fails_closed_on_hallucinated_proposal():
    _, ledger, proposal = _sample_csvs_and_proposal()
    bad = proposal.model_copy(deep=True)
    bad.factual_claims[0].claimed_total = "19000.99"
    signer = Ed25519Signer.generate()
    with pytest.raises(VerificationFailedError) as exc_info:
        compile_signed_bundle(bad, ledger, signer)
    assert any(v.code == "ARITHMETIC_TOTAL_MISMATCH" for v in exc_info.value.result.violations)


def test_signed_bundle_forged_digest_rejected_and_tipping_off_receipt_redacted(tmp_path: Path):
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
