"""Optional Stateless FastAPI Verification Sidecar (`argus-verify serve`).

Drops cleanly alongside any existing AML / LLM / agentic pipeline (Hummingbird,
Sardine, Unit21, Verafin export, BaaS sponsor bank FBO batch jobs, or internal bank
VPC LLM agents) without requiring a database migration or workflow rewrite.
"""
from __future__ import annotations

import base64
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .adapters.iso20022 import parse_iso20022_camt053, parse_iso20022_pacs008
from .bundle import (
    VerificationFailedError,
    compile_signed_bundle,
    verify_bundle_files,
)
from .crypto import Ed25519Signer
from .fincen_xml import FilingInstitutionConfig, validate_fincen_sar_xml
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
from .policy_compiler import compile_sop_policy
from .proposer import ProposedInvestigation
from .reconciliation import reconcile_custodial_fbo
from .repair import build_repair_feedback
from .selective_disclosure import SaltedClaimTree, create_selective_disclosure
from .smt_policy import (
    SMTConfig,
    SMTUnavailableError,
    check_policy_regression_smt,
    is_smt_available,
    verify_policy_pack_smt,
)
from .transparency import InclusionProof, TransparencyLog
from .verifier import VERIFIER_VERSION, VerificationPolicy, verify_investigation


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any]
    proposal: dict[str, Any]
    strict_narrative_audit: bool = True
    strict_geography_audit: bool = True
    policy_pack: dict[str, Any] | None = None
    smt_rlimit: int = Field(default=2_000_000, ge=1, le=10_000_000)
    smt_timeout_ms: int = Field(default=2_000, ge=1, le=10_000)


class PolicyCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_pack: dict[str, Any] | None = None
    baseline_policy_pack: dict[str, Any] | None = None
    sop_source: str | None = None
    sop_format: Literal["JSON", "CSV", "YAML"] | None = None
    baseline_sop_source: str | None = None
    baseline_sop_format: Literal["JSON", "CSV", "YAML"] | None = None
    smt_rlimit: int = Field(default=2_000_000, ge=1, le=10_000_000)
    smt_timeout_ms: int = Field(default=2_000, ge=1, le=10_000)


class CompileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any]
    proposal: dict[str, Any]
    include_fincen_xml: bool = True
    log_to_scitt: bool = True
    institution: dict[str, Any] | None = None
    policy_pack: dict[str, Any] | None = None
    smt_rlimit: int = Field(default=2_000_000, ge=1, le=10_000_000)
    smt_timeout_ms: int = Field(default=2_000, ge=1, le=10_000)


class VerifyXMLRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    xml_text: str


class VerifyBundleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    narrative_b64: str
    manifest_b64: str
    signatures_b64: str
    fincen_xml_b64: str | None = None
    approval_b64: str | None = None
    audit_receipt_b64: str | None = None
    scitt_receipt_b64: str | None = None
    compiler_public_key_pem: str | None = None
    reviewer_public_key_pem: str | None = None
    log_public_key_pem: str | None = None
    policy_pack: dict[str, Any] | None = None
    expected_policy_digest: str | None = None
    require_approval: bool = False
    require_scitt: bool = False


class ReconcileFboRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    camt053_xml: str
    owner_balances: list[dict[str, Any]]
    pacs008_xml: str | None = None
    sign: bool = True
    log_to_scitt: bool = True
    regulatory_profile: str = "PROPOSED_FDIC_12_CFR_PART_375_FBO"
    allow_overcollateralization: bool | None = None


class TransparencyAppendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    leaf_payload: dict[str, Any]


class SelectiveDiscloseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle_id: str
    salts: dict[str, Any]
    reveal_fields: list[str]
    scitt_leaf_payload: dict[str, Any] | None = None
    scitt_inclusion_proof: dict[str, Any] | None = None


def create_sidecar_app(
    *,
    compiler_signer: Ed25519Signer | None = None,
    transparency_log: TransparencyLog | None = None,
) -> FastAPI:
    """Create the stateless argus-verify v1.1 HTTP sidecar service."""
    signer = compiler_signer or Ed25519Signer.generate()
    tlog = transparency_log or TransparencyLog("argus-sidecar-log", Ed25519Signer.generate())

    app = FastAPI(
        title="argus-verify Verification Sidecar",
        description=(
            "Stateless Proof-Carrying AML Investigation, Counterfactual Auto-Disposition, "
            "Z3 Formal Bank Policy SMT Verification, IETF SCITT Transparency, "
            "FDIC Part 375 FBO Reconciliation & FinCEN SAR XML 2.0 API"
        ),
        version="1.1.0",
    )
    app.state.compiler_signer = signer
    app.state.transparency_log = tlog

    def _health_payload() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "1.1.0",
            "verifier_version": VERIFIER_VERSION,
            "smt_available": is_smt_available(),
            "compiler_key_id": signer.key_id,
            "log_id": tlog.log_id,
            "log_key_id": tlog.signer.key_id,
            "scitt_tree_size": tlog.tree_size,
        }

    @app.get("/")
    def index() -> dict[str, Any]:
        return {
            "service": "argus-verify Verification Sidecar",
            "protocol": "ARGUS-PC-SAR",
            "version": "1.1.0",
            "verifier_version": VERIFIER_VERSION,
            "smt_available": is_smt_available(),
            "docs_url": "/docs",
            "openapi_url": "/openapi.json",
            "health_url": "/health",
            "endpoints": [
                "GET /health",
                "GET /api/health",
                "GET /v1/public-key",
                "POST /v1/policy/check",
                "POST /v1/verify",
                "POST /v1/verify-disposition",
                "POST /v1/compile",
                "POST /v1/verify-bundle",
                "POST /v1/fincen-xml/validate",
                "POST /v1/reconcile/fbo",
                "POST /v1/transparency/append",
                "GET /v1/transparency/sth",
                "POST /v1/disclose",
            ],
        }

    @app.get("/health")
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return _health_payload()

    @app.get("/v1/public-key")
    def get_public_key() -> dict[str, str]:
        return {
            "key_id": signer.key_id,
            "algorithm": signer.algorithm,
            "public_key_pem": signer.public_key_pem().decode("utf-8"),
            "log_id": tlog.log_id,
            "log_key_id": tlog.signer.key_id,
            "log_public_key_pem": tlog.signer.public_key_pem().decode("utf-8"),
        }

    @app.post("/v1/policy/check")
    def policy_check_endpoint(req: PolicyCheckRequest) -> dict[str, Any]:
        """Formally audit a BankPolicyPack or raw JSON/YAML/CSV SOP via Z3 SMT (+ optional baseline diff)."""
        try:
            if req.policy_pack is not None:
                pack = BankPolicyPack.model_validate(req.policy_pack)
            elif req.sop_source is not None:
                pack = compile_sop_policy(
                    req.sop_source, fmt=req.sop_format, require_smt_audit=False
                ).pack
            else:
                raise ValueError("Provide either 'policy_pack' or 'sop_source'")

            if req.baseline_policy_pack is not None:
                baseline: BankPolicyPack | None = BankPolicyPack.model_validate(req.baseline_policy_pack)
            elif req.baseline_sop_source is not None:
                baseline = compile_sop_policy(
                    req.baseline_sop_source,
                    fmt=req.baseline_sop_format,
                    require_smt_audit=False,
                ).pack
            else:
                baseline = None
            cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid BankPolicyPack, SOP source, or SMT config: {exc}") from None
        try:
            audit = verify_policy_pack_smt(pack, config=cfg)
            out: dict[str, Any] = {"static_audit": audit.to_dict()}
            if baseline is not None:
                diff = check_policy_regression_smt(baseline, pack, config=cfg)
                out["regression_diff"] = diff.to_dict()
            return out
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None

    @app.post("/v1/verify")
    def verify_endpoint(req: VerifyRequest) -> dict[str, Any]:
        try:
            ledger = CanonicalLedger.from_dict(req.ledger)
            proposal = ProposedInvestigation.model_validate(req.proposal)
            pack = BankPolicyPack.model_validate(req.policy_pack) if req.policy_pack is not None else None
            smt_cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms) if pack is not None else None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ledger, proposal, or policy pack schema: {exc}") from None
        pol = VerificationPolicy(
            strict_narrative_audit=req.strict_narrative_audit,
            strict_geography_audit=req.strict_geography_audit,
            bank_policy_pack=pack,
            smt_config=smt_cfg,
        )
        try:
            res = verify_investigation(proposal, ledger, policy=pol)
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        return res.to_dict()

    @app.post("/v1/verify-disposition")
    def verify_disposition_endpoint(req: VerifyRequest) -> dict[str, Any]:
        """Verify an AI investigation or autonomous No-SAR disposition and emit repair directives if rejected."""
        try:
            ledger = CanonicalLedger.from_dict(req.ledger)
            proposal = ProposedInvestigation.model_validate(req.proposal)
            pack = BankPolicyPack.model_validate(req.policy_pack) if req.policy_pack is not None else None
            smt_cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms) if pack is not None else None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ledger, proposal, or policy pack schema: {exc}") from None
        pol = VerificationPolicy(
            strict_narrative_audit=req.strict_narrative_audit,
            strict_geography_audit=req.strict_geography_audit,
            bank_policy_pack=pack,
            smt_config=smt_cfg,
        )
        try:
            res = verify_investigation(proposal, ledger, policy=pol)
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        out = res.to_dict()
        out["disposition"] = proposal.disposition
        if not res.passed:
            fb = build_repair_feedback(1, res)
            out["repair_directives"] = [d.to_dict() for d in fb.directives]
        else:
            out["repair_directives"] = []
        return out

    @app.post("/v1/compile")
    def compile_endpoint(req: CompileRequest) -> dict[str, Any]:
        try:
            ledger = CanonicalLedger.from_dict(req.ledger)
            proposal = ProposedInvestigation.model_validate(req.proposal)
            inst = FilingInstitutionConfig(**req.institution) if req.institution else None
            pack = BankPolicyPack.model_validate(req.policy_pack) if req.policy_pack is not None else None
            smt_cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms) if pack is not None else None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid compile input: {exc}") from None

        pol = VerificationPolicy(bank_policy_pack=pack, smt_config=smt_cfg) if pack is not None else None
        try:
            bundle = compile_signed_bundle(
                proposal,
                ledger,
                signer,
                policy=pol,
                include_fincen_xml=req.include_fincen_xml,
                institution=inst,
                transparency_log=tlog if req.log_to_scitt else None,
            )
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        except VerificationFailedError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "VERIFICATION_FAILED",
                    "verification": exc.result.to_dict(),
                },
            ) from None

        return {
            "bundle_id": bundle.bundle_id,
            "disposition": bundle.disposition,
            "classification": bundle.classification,
            "payload_digest": bundle.payload_digest,
            "ledger_digest": bundle.ledger_digest,
            "policy_digest": bundle.policy_digest,
            "field_merkle_root": bundle.field_merkle_root,
            "compiler_key_id": signer.key_id,
            "verification": bundle.verification.to_dict(),
            "audit_receipt": bundle.audit_receipt,
            "signatures": bundle.signatures,
            "scitt_inclusion_proof": bundle.scitt_inclusion_proof.to_dict() if bundle.scitt_inclusion_proof else None,
            "salts": bundle.claim_tree.to_salts_dict(),
            "narrative_b64": base64.b64encode(bundle.narrative_bytes).decode("ascii"),
            "manifest_b64": base64.b64encode(bundle.manifest_bytes).decode("ascii"),
            "signatures_b64": base64.b64encode(bundle.signatures_bytes).decode("ascii"),
            "audit_receipt_b64": base64.b64encode(bundle.audit_receipt_bytes).decode("ascii"),
            "fincen_xml_b64": base64.b64encode(bundle.fincen_xml_bytes).decode("ascii") if bundle.fincen_xml_bytes else None,
        }

    @app.post("/v1/verify-bundle")
    def verify_bundle_endpoint(req: VerifyBundleRequest) -> dict[str, Any]:
        try:
            pub_pem = req.compiler_public_key_pem.encode("utf-8") if req.compiler_public_key_pem else signer.public_key_pem()
            rev_pem = req.reviewer_public_key_pem.encode("utf-8") if req.reviewer_public_key_pem else None
            log_pem = (
                req.log_public_key_pem.encode("utf-8")
                if req.log_public_key_pem
                else (tlog.signer.public_key_pem() if req.scitt_receipt_b64 else None)
            )
            pack = BankPolicyPack.model_validate(req.policy_pack) if req.policy_pack is not None else None
            report = verify_bundle_files(
                narrative_bytes=base64.b64decode(req.narrative_b64),
                manifest_bytes=base64.b64decode(req.manifest_b64),
                signatures_bytes=base64.b64decode(req.signatures_b64),
                fincen_xml_bytes=base64.b64decode(req.fincen_xml_b64) if req.fincen_xml_b64 else None,
                approval_bytes=base64.b64decode(req.approval_b64) if req.approval_b64 else None,
                audit_receipt_bytes=base64.b64decode(req.audit_receipt_b64) if req.audit_receipt_b64 else None,
                scitt_receipt_bytes=base64.b64decode(req.scitt_receipt_b64) if req.scitt_receipt_b64 else None,
                compiler_public_key_pem=pub_pem,
                reviewer_public_key_pem=rev_pem,
                log_public_key_pem=log_pem,
                policy_pack=pack,
                expected_policy_digest=req.expected_policy_digest,
                require_approval=req.require_approval,
                require_scitt=req.require_scitt,
            )
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Malformed bundle payload: {exc}") from None
        return report.to_dict()

    @app.post("/v1/fincen-xml/validate")
    def validate_xml_endpoint(req: VerifyXMLRequest) -> dict[str, Any]:
        res = validate_fincen_sar_xml(req.xml_text.encode("utf-8"))
        return res.to_dict()

    @app.post("/v1/reconcile/fbo")
    def reconcile_fbo_endpoint(req: ReconcileFboRequest) -> dict[str, Any]:
        try:
            stmt = parse_iso20022_camt053(req.camt053_xml.encode("utf-8"))
            wire_ledger = parse_iso20022_pacs008(req.pacs008_xml.encode("utf-8")) if req.pacs008_xml else None
            att = reconcile_custodial_fbo(
                stmt,
                req.owner_balances,
                wire_ledger=wire_ledger,
                signer=signer if req.sign else None,
                transparency_log=tlog if req.log_to_scitt else None,
                regulatory_profile=req.regulatory_profile,
                allow_overcollateralization=req.allow_overcollateralization,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ISO 20022 or FBO reconciliation input: {exc}") from None
        return att.to_dict()

    @app.post("/v1/transparency/append")
    def transparency_append_endpoint(req: TransparencyAppendRequest) -> dict[str, Any]:
        try:
            _, proof = tlog.append_digest_leaf(req.leaf_payload)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid transparency leaf payload: {exc}") from None
        return proof.to_dict()

    @app.get("/v1/transparency/sth")
    def transparency_sth_endpoint() -> dict[str, Any]:
        return tlog.current_sth().to_dict()

    @app.post("/v1/disclose")
    def disclose_endpoint(req: SelectiveDiscloseRequest) -> dict[str, Any]:
        try:
            tree = SaltedClaimTree.from_salts_dict(req.salts)
            scitt_proof = InclusionProof.from_dict(req.scitt_inclusion_proof) if req.scitt_inclusion_proof else None
            proof = create_selective_disclosure(
                req.bundle_id,
                tree,
                req.reveal_fields,
                scitt_leaf_payload=req.scitt_leaf_payload,
                scitt_inclusion_proof=scitt_proof,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid selective disclosure request: {exc}") from None
        return proof.to_dict()

    return app
