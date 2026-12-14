"""Stratum-S4 Shared Application Service Kernel (`argus_verify/kernel.py`).

Single canonical coercion, policy-pack loading, verification, SQL audit, bundle sealing,
and cohort replay entrypoints consumed cleanly by the Python SDK (`__init__.py`), CLI (`cli.py`),
HTTP Sidecar (`server.py`), and MCP server (`mcp_server.py`), eliminating surface-to-surface drift
while preserving strict S0..S6 DAG layering and 4-dep core purity.
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from .adapters.csv_intake import load_canonical_csv_dir
from .adapters.tms_intake import TMSMappingSpec, ingest_external_tms_export
from .bundle import CompiledBundle, compile_signed_bundle, write_bundle_zip
from .canonical import (
    loads_strict_json,
)
from .canonical import (
    safe_existing_dir as safe_existing_dir,
)
from .canonical import (
    safe_existing_file as safe_existing_file,
)
from .cohort_types import HistoricalCohortCase
from .crypto import AnySigner, Ed25519Signer
from .federation import WitnessCosignature
from .fincen_xml import FilingInstitutionConfig, load_filing_institution_config
from .ir_compiler import compile_claim_ir_submission_to_proposal, compile_claim_ir_to_proposal
from .ir_types import ClaimIR
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
from .policy_compiler import CompiledPolicyArtifact, compile_policy_from_json, compile_sop_policy
from .proof_envelopes import SQLCompletenessCertificate
from .proposer import ClaimIRSubmission, ProposedInvestigation
from .replay import CohortReplayReport, replay_cohort_auto
from .smt_policy import SMTConfig
from .sql_proof import SQLAuditConfig, audit_sql_query, load_csv_tables_to_readonly_sqlite
from .trajectory import AgentInvestigationTrace
from .transparency import TransparencyLog
from .trust_root import (
    InstitutionalTrustRoot,
    TrustRootError,
    load_institutional_trust_root,
    verify_institutional_trust_root,
)
from .verifier import VerificationPolicy, VerificationResult, verify_investigation


def coerce_ledger(
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str,
    *,
    namespace: str = "sdk_ledger",
    intake_map: TMSMappingSpec | Mapping[str, Any] | Path | str | None = None,
    intake_signer: AnySigner | None = None,
) -> CanonicalLedger:
    """Coerce a `CanonicalLedger`, dict, JSON file, canonical CSV dir, or TMS export into a pinned ledger."""
    if isinstance(ledger, ProposedInvestigation):
        raise TypeError(
            "Expected CanonicalLedger as first argument (ledger, proposal); "
            "got ProposedInvestigation instead"
        )
    if isinstance(ledger, CanonicalLedger):
        return ledger
    if intake_map is not None:
        if isinstance(ledger, (str, Path)):
            return ingest_external_tms_export(
                ledger,
                spec_or_preset=intake_map,
                namespace=namespace,
                signer=intake_signer,
            ).ledger
        raw_json = json.dumps(dict(ledger)).encode("utf-8")
        return ingest_external_tms_export(
            raw_json,
            spec_or_preset=intake_map,
            namespace=namespace,
            source_format="JSON",
            signer=intake_signer,
        ).ledger
    if isinstance(ledger, (str, Path)):
        existing_dir = safe_existing_dir(ledger)
        if existing_dir is not None:
            return load_canonical_csv_dir(existing_dir, namespace)
        existing_file = safe_existing_file(ledger)
        if existing_file is not None:
            return CanonicalLedger.from_dict(loads_strict_json(existing_file.read_bytes()))
        if isinstance(ledger, str) and ledger.lstrip().startswith("{"):
            return CanonicalLedger.from_dict(loads_strict_json(ledger))
        raise FileNotFoundError(f"Ledger file or directory not found: {ledger}")
    return CanonicalLedger.from_dict(dict(ledger))


def coerce_proposal(
    proposal: ProposedInvestigation | ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str,
    *,
    ledger: CanonicalLedger | None = None,
) -> ProposedInvestigation:
    """Coerce a `ProposedInvestigation`, `ClaimIRSubmission`, `ClaimIR`, JSON path, or dict."""
    if isinstance(proposal, CanonicalLedger):
        raise TypeError(
            "Expected ProposedInvestigation, ClaimIRSubmission, or ClaimIR as second argument "
            "(ledger, proposal); got CanonicalLedger instead"
        )
    if isinstance(proposal, ProposedInvestigation):
        return proposal
    if isinstance(proposal, ClaimIRSubmission):
        if ledger is None:
            raise TypeError("Compiling a ClaimIRSubmission requires a pinned CanonicalLedger")
        compiled, _ = compile_claim_ir_submission_to_proposal(proposal, ledger)
        return compiled
    if isinstance(proposal, ClaimIR):
        if ledger is None:
            raise TypeError("Compiling a ClaimIR requires a pinned CanonicalLedger")
        compiled, _ = compile_claim_ir_to_proposal(proposal, ledger)
        return compiled

    if isinstance(proposal, (str, Path)):
        existing_prop = safe_existing_file(proposal)
        if existing_prop is not None:
            raw_obj: Any = loads_strict_json(existing_prop.read_bytes())
        elif isinstance(proposal, str) and proposal.lstrip().startswith("{"):
            raw_obj = loads_strict_json(proposal)
        else:
            raise FileNotFoundError(f"Proposal file not found: {proposal}")
    else:
        raw_obj = dict(proposal)
    if isinstance(raw_obj, dict) and "sections" not in raw_obj:
        if "claim_ir" in raw_obj:
            if ledger is None:
                raise TypeError("Compiling a ClaimIRSubmission payload requires a pinned CanonicalLedger")
            sub = ClaimIRSubmission.model_validate(raw_obj)
            compiled, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
            return compiled
        if "case_id" in raw_obj and "subject_id" in raw_obj and any(
            k in raw_obj
            for k in (
                "aggregates",
                "event_legs",
                "ownerships",
                "flow_chains",
                "no_threshold_breaches",
                "reversal_clearances",
                "exclusions",
                "methodology_note",
            )
        ):
            if ledger is None:
                raise TypeError("Compiling a ClaimIR payload requires a pinned CanonicalLedger")
            ir = ClaimIR.model_validate(raw_obj)
            compiled, _ = compile_claim_ir_to_proposal(ir, ledger)
            return compiled
    return ProposedInvestigation.model_validate(raw_obj)


def coerce_surface_proposal(
    ledger: CanonicalLedger,
    *,
    proposal_input: ProposedInvestigation | ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str | None = None,
    claim_ir_input: ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str | None = None,
) -> ProposedInvestigation:
    """Single-authority proposal / ClaimIR coercion shared by SDK, CLI, Sidecar, and MCP."""
    if proposal_input is not None and claim_ir_input is not None:
        raise ValueError("Provide either 'claim_ir' or 'proposal', not both")
    if claim_ir_input is not None:
        if isinstance(claim_ir_input, (ClaimIRSubmission, ClaimIR)):
            return coerce_proposal(claim_ir_input, ledger=ledger)
        if isinstance(claim_ir_input, (str, Path)):
            existing_ir = safe_existing_file(claim_ir_input)
            if existing_ir is not None:
                raw_ir: Any = loads_strict_json(existing_ir.read_bytes())
            elif isinstance(claim_ir_input, str) and claim_ir_input.lstrip().startswith("{"):
                raw_ir = loads_strict_json(claim_ir_input)
            else:
                raise FileNotFoundError(f"ClaimIR file not found: {claim_ir_input}")
        else:
            raw_ir = dict(claim_ir_input)
        if not isinstance(raw_ir, dict):
            raise ValueError("ClaimIR payload must be a JSON object")
        if "claim_ir" in raw_ir:
            sub = ClaimIRSubmission.model_validate(raw_ir)
            compiled, _ = compile_claim_ir_submission_to_proposal(sub, ledger)
            return compiled
        ir = ClaimIR.model_validate(raw_ir)
        compiled, _ = compile_claim_ir_to_proposal(ir, ledger)
        return compiled
    if proposal_input is not None:
        return coerce_proposal(proposal_input, ledger=ledger)
    raise ValueError("Provide either 'claim_ir' (recommended) or 'proposal'")


def coerce_policy_pack(
    *,
    policy_pack: BankPolicyPack | Mapping[str, Any] | Path | str | None = None,
    sop_source: str | Path | None = None,
    sop_format: str | None = None,
    require_smt_audit: bool = False,
) -> BankPolicyPack | None:
    """Single-authority BankPolicyPack / SOP resolution shared across all 4 surfaces."""
    if policy_pack is not None:
        if isinstance(policy_pack, BankPolicyPack):
            return policy_pack
        if isinstance(policy_pack, (str, Path)):
            return load_or_compile_policy_pack(policy_pack)
        return BankPolicyPack.model_validate(dict(policy_pack))
    if sop_source is not None:
        fmt_arg: Any = sop_format
        return compile_sop_policy(sop_source, fmt=fmt_arg, require_smt_audit=require_smt_audit).pack
    return None


def load_optional_trust_root(
    source: InstitutionalTrustRoot | Mapping[str, Any] | Path | str | None,
    *,
    verify: bool = False,
) -> InstitutionalTrustRoot | None:
    """Load an optional sovereign InstitutionalTrustRoot from object, dict, or JSON file."""
    if source is None:
        return None
    tr = load_institutional_trust_root(source)
    if verify:
        ok, errs = verify_institutional_trust_root(tr, require_root_key_if_signed=False)
        if not ok:
            raise TrustRootError(f"Invalid InstitutionalTrustRoot: {'; '.join(errs)}")
    return tr


def load_or_compile_policy_pack(source: Path | str) -> BankPolicyPack:
    """Load either a compiled BankPolicyPack JSON or compile an SOP YAML/CSV/JSON policy file."""
    p = Path(source)
    if p.suffix.lower() in (".yaml", ".yml", ".csv"):
        return compile_sop_policy(p, require_smt_audit=False).pack
    raw = p.read_text(encoding="utf-8")
    try:
        return BankPolicyPack.model_validate_json(raw)
    except Exception:
        return compile_policy_from_json(raw.encode("utf-8"), require_smt_audit=False).pack


def coerce_verification_policy(
    policy: VerificationPolicy | BankPolicyPack | Path | str | None,
    *,
    agent_trace: AgentInvestigationTrace | Mapping[str, Any] | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    knowledge_cutoff_utc: str | None = None,
) -> VerificationPolicy | None:
    """Resolve a `VerificationPolicy` and apply optional `pi_TRACE` / bi-temporal cutoff overrides."""
    base: VerificationPolicy | None
    if policy is None:
        base = None
    elif isinstance(policy, VerificationPolicy):
        base = policy
    elif isinstance(policy, BankPolicyPack):
        base = VerificationPolicy(bank_policy_pack=policy, allow_exact_policy_fallback=True)
    elif isinstance(policy, (str, Path)):
        base = VerificationPolicy(
            bank_policy_pack=load_or_compile_policy_pack(policy),
            allow_exact_policy_fallback=True,
        )
    else:
        raise TypeError(f"Unsupported policy argument type: {type(policy).__name__}")

    if agent_trace is None and agent_trace_public_key_pem is None and knowledge_cutoff_utc is None:
        return base
    if base is None:
        return VerificationPolicy(
            agent_trace=agent_trace,
            agent_trace_public_key_pem=agent_trace_public_key_pem,
            knowledge_cutoff_utc=knowledge_cutoff_utc,
        )
    updates: dict[str, Any] = {}
    if agent_trace is not None:
        updates["agent_trace"] = agent_trace
    if agent_trace_public_key_pem is not None:
        updates["agent_trace_public_key_pem"] = agent_trace_public_key_pem
    if knowledge_cutoff_utc is not None:
        updates["knowledge_cutoff_utc"] = knowledge_cutoff_utc
    return replace(base, **updates)


def verify(
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str,
    proposal: ProposedInvestigation | ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str,
    *,
    policy: VerificationPolicy | BankPolicyPack | Path | str | None = None,
    namespace: str = "sdk_ledger",
    intake_map: TMSMappingSpec | Mapping[str, Any] | Path | str | None = None,
    agent_trace: AgentInvestigationTrace | Mapping[str, Any] | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    knowledge_cutoff_utc: str | None = None,
) -> VerificationResult:
    """Deterministically verify an untrusted proposal or structural ClaimIR against a pinned CanonicalLedger."""
    led = coerce_ledger(ledger, namespace=namespace, intake_map=intake_map)
    prop = coerce_proposal(proposal, ledger=led)
    ver_pol = coerce_verification_policy(
        policy,
        agent_trace=agent_trace,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        knowledge_cutoff_utc=knowledge_cutoff_utc,
    )
    return verify_investigation(prop, led, policy=ver_pol)


def audit_sql(
    sql: str,
    warehouse: str | Path | sqlite3.Connection | Mapping[str, Path | bytes | str] | Any,
    *,
    config: SQLAuditConfig | None = None,
    params: Sequence[Any] | Mapping[str, Any] | None = None,
    signer: AnySigner | None = None,
    audited_at_utc: str | None = None,
) -> SQLCompletenessCertificate:
    """Audit an untrusted SQL query against a read-only warehouse, CSV file/dir, or CSV table mapping."""
    csv_mapping: Mapping[str, Path | bytes | str] | None = None
    if isinstance(warehouse, Mapping):
        csv_mapping = warehouse
    elif isinstance(warehouse, (str, Path)):
        wh_dir = safe_existing_dir(warehouse)
        if wh_dir is not None:
            csv_mapping = {p.stem: p for p in sorted(wh_dir.glob("*.csv"))}
            if not csv_mapping:
                raise ValueError(f"No .csv tables found in warehouse directory: {wh_dir}")
        else:
            wh_file = safe_existing_file(warehouse)
            if wh_file is not None and wh_file.suffix.lower() == ".csv":
                table_name = (
                    config.base_table if config is not None and config.base_table else None
                ) or wh_file.stem
                csv_mapping = {table_name: wh_file}

    if csv_mapping is not None:
        conn = load_csv_tables_to_readonly_sqlite(csv_mapping)
        try:
            return audit_sql_query(
                sql,
                conn,
                config=config,
                params=params,
                signer=signer,
                audited_at_utc=audited_at_utc,
            )
        finally:
            conn.close()
    return audit_sql_query(
        sql,
        warehouse,
        config=config,
        params=params,
        signer=signer,
        audited_at_utc=audited_at_utc,
    )


def compile_policy(
    source: Path | str | bytes | Mapping[str, Any],
    *,
    source_format: str | None = None,
    baseline_pack: BankPolicyPack | None = None,
    require_smt_audit: bool = False,
    smt_config: SMTConfig | None = None,
) -> CompiledPolicyArtifact:
    """Compile a bank SOP policy (JSON/YAML/CSV/dict) into a verified BankPolicyPack artifact."""
    if isinstance(source, Mapping):
        return compile_policy_from_json(
            json.dumps(dict(source)).encode("utf-8"),
            baseline_pack=baseline_pack,
            require_smt_audit=require_smt_audit,
            smt_config=smt_config,
        )
    fmt_lit: Any = source_format
    resolved_file = safe_existing_file(source) if isinstance(source, str) else None
    return compile_sop_policy(
        resolved_file if resolved_file is not None else source,
        fmt=fmt_lit,
        baseline_pack=baseline_pack,
        require_smt_audit=require_smt_audit,
        smt_config=smt_config,
    )


def seal(
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str,
    proposal: ProposedInvestigation | ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str,
    *,
    signer: AnySigner | None = None,
    intake_signer: AnySigner | None = None,
    policy: VerificationPolicy | BankPolicyPack | Path | str | None = None,
    out_path: Path | str | None = None,
    transparency_log: TransparencyLog | None = None,
    include_fincen_xml: bool = True,
    filing_config: FilingInstitutionConfig | Mapping[str, Any] | Path | str | None = None,
    compiled_at_utc: str | None = None,
    namespace: str = "sdk_ledger",
    intake_map: TMSMappingSpec | Mapping[str, Any] | Path | str | None = None,
    agent_trace: AgentInvestigationTrace | Mapping[str, Any] | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    knowledge_cutoff_utc: str | None = None,
    witness_cosignatures: Sequence[WitnessCosignature | Mapping[str, Any]] | None = None,
) -> CompiledBundle:
    """Verify and compile a signed RFC-8785 / RFC-9942 Evidence Bundle (optionally writing `.zip`)."""
    eff_signer = signer if signer is not None else Ed25519Signer.generate()
    eff_intake_signer = intake_signer if intake_signer is not None else (eff_signer if intake_map is not None else None)
    led = coerce_ledger(
        ledger,
        namespace=namespace,
        intake_map=intake_map,
        intake_signer=eff_intake_signer,
    )
    prop = coerce_proposal(proposal, ledger=led)
    ver_pol = coerce_verification_policy(
        policy,
        agent_trace=agent_trace,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        knowledge_cutoff_utc=knowledge_cutoff_utc,
    )
    inst_cfg: FilingInstitutionConfig | None = None
    if filing_config is not None:
        inst_cfg = load_filing_institution_config(filing_config)
    bundle = compile_signed_bundle(
        prop,
        led,
        eff_signer,
        policy=ver_pol,
        agent_trace=agent_trace,
        include_fincen_xml=include_fincen_xml,
        institution=inst_cfg,
        transparency_log=transparency_log,
        witness_cosignatures=witness_cosignatures,
        compiled_at_utc=compiled_at_utc,
    )
    if out_path is not None:
        write_bundle_zip(bundle, Path(out_path), witness_cosignatures=witness_cosignatures)
    return bundle


def replay(
    cases: Sequence[HistoricalCohortCase] | Path | str | bytes,
    *,
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str | None = None,
    policy: BankPolicyPack | Path | str | None = None,
    smt_config: SMTConfig | None = None,
    replayed_at_utc: str | None = None,
    namespace: str = "sdk_replay",
    intake_map: TMSMappingSpec | Mapping[str, Any] | Path | str | None = None,
) -> CohortReplayReport:
    """Shadow-audit a historical bank disposition cohort read-only against argus-verify."""
    return replay_cohort_auto(
        cases,
        ledger=ledger,
        policy=policy,
        smt_config=smt_config,
        replayed_at_utc=replayed_at_utc,
        namespace=namespace,
        intake_map=intake_map,
    )
