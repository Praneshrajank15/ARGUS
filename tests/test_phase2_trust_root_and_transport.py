"""Phase 2 Highest-Frontier Tests: InstitutionalTrustRoot (S0), Compositional Transport & Surface Parity.

Zero mocks, deterministic offline cryptography, strict LF. Covers:
  - Step 1: InstitutionalTrustRoot role-capability separation (M286), SCITT anti-backdating
    for rotated/revoked keys (M287), 1st/2nd-line Separation of Duties (M288), Hybrid PQC keys,
    private-key PEM leak rejection, and signed root verification.
"""
from __future__ import annotations

import pytest

from argus_verify.canonical import sha256_hex
from argus_verify.crypto import (
    APPROVAL_SIG_DOMAIN,
    BUNDLE_SIG_DOMAIN,
    Ed25519Signer,
    HybridEd25519MLDSA65Signer,
    compute_any_public_key_id,
    is_mldsa65_available,
    serialize_signature_envelope,
)
from argus_verify.trust_root import (
    InstitutionalTrustRoot,
    KeyGovernanceRecord,
    TrustRootError,
    load_institutional_trust_root,
    verify_institutional_trust_root,
)


def test_trust_root_role_separation_and_sod_enforcement() -> None:
    """M286 + M288 killer: blocks lateral role escalation and 1st/2nd-line dual-hat SoD."""
    gov_root = Ed25519Signer.generate()
    compiler_key = Ed25519Signer.generate()
    mlro_key = Ed25519Signer.generate()
    sql_key = Ed25519Signer.generate()

    # M288: Same principal_id holding COMPILER + MLRO_REVIEWER is rejected fail-closed!
    with pytest.raises(TrustRootError, match="SOD_PRINCIPAL_CONFLICT"):
        InstitutionalTrustRoot.build(
            "BANK-US-01",
            [
                KeyGovernanceRecord.create(
                    principal_id="svc:shared-principal",
                    allowed_roles=("COMPILER",),
                    public_key_pem=compiler_key.public_key_pem(),
                    valid_from_utc="2025-01-01T00:00:00Z",
                ),
                KeyGovernanceRecord.create(
                    principal_id="svc:shared-principal",
                    allowed_roles=("MLRO_REVIEWER",),
                    public_key_pem=mlro_key.public_key_pem(),
                    valid_from_utc="2025-01-01T00:00:00Z",
                ),
            ],
        )

    # Also verify tampered trust root loaded via from_dict fails verify_institutional_trust_root (M288)
    valid_root = InstitutionalTrustRoot.build(
        "BANK-US-01",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler",
                allowed_roles=("COMPILER",),
                public_key_pem=compiler_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
                custody_mode="HSM_FIPS_140_3_L3",
            ),
            KeyGovernanceRecord.create(
                principal_id="mlro:jane.doe",
                allowed_roles=("MLRO_REVIEWER",),
                public_key_pem=mlro_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:sql-prover",
                allowed_roles=("SQL_PROVER",),
                public_key_pem=sql_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
            ),
        ],
        issued_at_utc="2025-01-01T00:00:00Z",
        root_signer=gov_root,
    )
    ok_tr, tr_errs = verify_institutional_trust_root(
        valid_root,
        governance_root_public_key_pem=gov_root.public_key_pem(),
    )
    assert ok_tr and not tr_errs

    # M288 verification-time check: forged unsigned root violating SoD is rejected
    bad_dict = valid_root.to_dict()
    bad_dict.pop("signature", None)
    bad_dict["records"][1]["principal_id"] = "svc:compiler"
    bad_tr = InstitutionalTrustRoot.from_dict(bad_dict)
    ok_bad, bad_errs = verify_institutional_trust_root(bad_tr)
    assert not ok_bad
    assert any("SOD_PRINCIPAL_CONFLICT" in e for e in bad_errs)

    # M286: SQL_PROVER key attempting to sign MLRO_REVIEWER approval envelope is rejected!
    digest = sha256_hex(b"sample-bundle-payload")
    sql_forged_approval = serialize_signature_envelope(sql_key, APPROVAL_SIG_DOMAIN, digest)
    v_esc = valid_root.verify_role_signature(
        sql_forged_approval,
        required_role="MLRO_REVIEWER",
        domain=APPROVAL_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-06-15T12:00:00Z",
    )
    assert not v_esc.verified
    assert v_esc.code == "TRUST_KEY_ROLE_UNAUTHORIZED"

    # Authorized MLRO_REVIEWER key succeeds
    legit_approval = serialize_signature_envelope(mlro_key, APPROVAL_SIG_DOMAIN, digest)
    v_ok = valid_root.verify_role_signature(
        legit_approval,
        required_role="MLRO_REVIEWER",
        domain=APPROVAL_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-06-15T12:00:00Z",
    )
    assert v_ok.verified and v_ok.code == "OK" and v_ok.principal_id == "mlro:jane.doe"


def test_trust_root_scitt_anti_backdating_rotation_and_revocation() -> None:
    """M287 killer: 10-year post-rotation validity via T_SCITT & anti-backdating on revoked keys."""
    rotated_key = Ed25519Signer.generate()
    compromised_key = Ed25519Signer.generate()
    trust_root = InstitutionalTrustRoot.build(
        "BANK-US-01",
        [
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-2025",
                allowed_roles=("COMPILER",),
                public_key_pem=rotated_key.public_key_pem(),
                valid_from_utc="2025-01-01T00:00:00Z",
                valid_until_utc="2025-12-31T23:59:59Z",
            ),
            KeyGovernanceRecord.create(
                principal_id="svc:compiler-compromised",
                allowed_roles=("COMPILER",),
                public_key_pem=compromised_key.public_key_pem(),
                valid_from_utc="2026-01-01T00:00:00Z",
                valid_until_utc="2026-12-31T23:59:59Z",
                revoked_at_utc="2026-06-01T00:00:00Z",
                revocation_reason="HSM key ceremony compromise suspected",
            ),
        ],
        issued_at_utc="2026-06-02T00:00:00Z",
    )

    digest = sha256_hex(b"historical-2025-case")
    sig_2025 = serialize_signature_envelope(rotated_key, BUNDLE_SIG_DOMAIN, digest)

    # 1. In year 2031 (6 years later), rotated 2025 key verifies when SCITT timestamp is in 2025!
    v_hist = trust_root.verify_role_signature(
        sig_2025,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2025-08-15T10:00:00Z",
        evaluation_time_utc="2031-08-15T10:00:00Z",
    )
    assert v_hist.verified and v_hist.code == "OK" and v_hist.anchored_by_scitt is True

    # 2. Without SCITT anchor, expired 2025 key CANNOT be rescued by backdated self_asserted_timestamp!
    v_exp_backdated = trust_root.verify_role_signature(
        sig_2025,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc=None,
        self_asserted_timestamp_utc="2025-08-15T10:00:00Z",
        evaluation_time_utc="2026-08-15T10:00:00Z",
    )
    assert not v_exp_backdated.verified and v_exp_backdated.code == "TRUST_KEY_EXPIRED_UNANCHORED"

    # 3. M287: Compromised/revoked key attempting clock backdating without SCITT fails closed!
    sig_rev = serialize_signature_envelope(compromised_key, BUNDLE_SIG_DOMAIN, digest)
    v_rev_backdated = trust_root.verify_role_signature(
        sig_rev,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc=None,
        self_asserted_timestamp_utc="2026-05-01T10:00:00Z",
        evaluation_time_utc="2026-05-01T10:00:00Z",
    )
    assert not v_rev_backdated.verified and v_rev_backdated.code == "TRUST_KEY_REVOKED_OR_UNANCHORED"

    # 4. Revoked key with SCITT timestamp AT/AFTER revocation fails closed!
    v_rev_after = trust_root.verify_role_signature(
        sig_rev,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-06-01T00:00:00Z",
    )
    assert not v_rev_after.verified and v_rev_after.code == "TRUST_KEY_REVOKED_BEFORE_SCITT"

    # 5. Revoked key with verified SCITT timestamp STRICTLY BEFORE revocation passes historical audit!
    v_rev_before = trust_root.verify_role_signature(
        sig_rev,
        required_role="COMPILER",
        domain=BUNDLE_SIG_DOMAIN,
        signed_digest=digest,
        trusted_scitt_timestamp_utc="2026-05-31T23:59:59Z",
    )
    assert v_rev_before.verified and v_rev_before.code == "OK" and v_rev_before.anchored_by_scitt is True


def test_trust_root_private_key_rejection_and_hybrid_pqc_roundtrip() -> None:
    """Reject private PEM material in trust root and verify Hybrid Ed25519 + ML-DSA-65 if available."""
    fake_priv = "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n"
    with pytest.raises(TrustRootError, match="Private key PEM"):
        KeyGovernanceRecord.create(
            principal_id="svc:bad",
            allowed_roles=("COMPILER",),
            public_key_pem=fake_priv,
            valid_from_utc="2026-01-01T00:00:00Z",
        )

    ed = Ed25519Signer.generate()
    assert compute_any_public_key_id(ed.public_key_pem()) == ed.key_id

    if is_mldsa65_available():
        hyb = HybridEd25519MLDSA65Signer.generate()
        assert compute_any_public_key_id(hyb.public_key_pem()) == hyb.key_id
        tr = InstitutionalTrustRoot.build(
            "BANK-PQC-01",
            [
                KeyGovernanceRecord.create(
                    principal_id="svc:pqc-compiler",
                    allowed_roles=("COMPILER",),
                    public_key_pem=hyb.public_key_pem(),
                    valid_from_utc="2026-01-01T00:00:00Z",
                )
            ],
            issued_at_utc="2026-01-01T00:00:00Z",
        )
        reloaded = load_institutional_trust_root(tr.to_dict())
        digest = sha256_hex(b"pqc-bundle")
        env = serialize_signature_envelope(hyb, BUNDLE_SIG_DOMAIN, digest)
        verdict = reloaded.verify_role_signature(
            env,
            required_role="COMPILER",
            domain=BUNDLE_SIG_DOMAIN,
            signed_digest=digest,
            trusted_scitt_timestamp_utc="2026-06-01T00:00:00Z",
        )
        assert verdict.verified and verdict.key_id == hyb.key_id
