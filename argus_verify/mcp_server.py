"""Zero-Dependency Air-Gapped MCP (`Model Context Protocol`) Verification Firewall & Tool Bridge.

Turns `argus-verify` into a native deterministic tool server callable directly by autonomous
AI compliance agents (Claude / Anthropic MCP, OpenAI Agents SDK, Cursor / Codex, Gemini ADK,
LangGraph, or internal VPC orchestrators) over:
  1. Air-gapped `stdio` (`argus serve --mcp-stdio`) — strictly 4-dep pure Python (`0` FastAPI/mcp deps).
  2. Hardened Sidecar HTTP (`POST /mcp`) behind `_HardenedSidecarASGIMiddleware`.
  3. Direct in-process Python tool schemas (`export_agent_tool_schemas`) & dispatcher
     (`dispatch_agent_tool_call`) for OpenAI, Anthropic, Gemini, and MCP runtimes.

Hard Fail-Closed Security & Compliance Invariants:
  - Strict JSON-RPC 2.0 parsing rejecting duplicate JSON keys (`object_pairs_hook`), IEEE-754
    binary floats / `NaN` / `Infinity` (`parse_float` / `parse_constant`), NUL bytes, and
    oversized frames (`> 4 MiB`).
  - Zero `31 U.S.C. § 5318(g)(2)` salt or private-key leakage: every tool payload passes a
    recursive zero-salt / zero-private-key assertion before serialization.
  - Filesystem isolation: `argus_audit_sql` forbids host file paths unless `allow_filesystem_paths=True`.
  - Zero runtime LLM calls inside any MCP tool or resource handler.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import sys
import threading
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO, Literal

from .adapters.tms_intake import (
    TMS_PRESET_NAMES,
    TMS_PRESETS,
    ingest_external_tms_export,
)
from .bundle import VerificationFailedError, compile_signed_bundle
from .canonical import canonical_digest
from .claim_ir import (
    ClearanceRefutedError,
    build_claim_ir_json_schema,
    compile_faq4_no_sar_clearance,
)
from .confidentiality import (
    ConfidentialityViolationError,
    assert_zero_privileged_material,
)
from .crypto import (
    HYBRID_PQC_ALGORITHM,
    AnySigner,
    Ed25519Signer,
    serialize_signature_envelope,
    verify_any_signature_envelope,
)
from .drift import (
    audit_forecast_registry,
    evaluate_operational_drift,
    verify_operational_drift_report,
)
from .federation import (
    WitnessQuorumPolicy,
    verify_equivocation_proof,
    verify_federated_314b_exchange,
    verify_federated_directory_proof,
    verify_federated_statutory_floors,
)
from .interbank import (
    audit_agent_payment_mandate,
    audit_travel_rule_ivms101,
    verify_314b_exchange,
    verify_agent_mandate_certificate,
    verify_travel_rule_certificate,
)
from .kernel import coerce_policy_pack, coerce_surface_proposal, load_optional_trust_root
from .ledger import CanonicalLedger
from .policy import (
    BankPolicyPack,
    amlworld_tuned_policy_pack,
    baas_sponsor_bank_policy_pack,
    us_bsa_institutional_policy_pack,
)
from .policy_compiler import compile_sop_policy
from .repair import build_repair_feedback
from .replay import (
    HistoricalCohortCase,
    load_historical_cohort_csv,
    normalize_legacy_disposition,
    replay_historical_cohort,
)
from .selective_disclosure import (
    AUDIENCE_ALLOWED_FIELDS,
    SelectiveDisclosureProof,
    TippingOffViolationError,
    validate_audience_disclosure_fields,
    verify_selective_disclosure,
)
from .smt_policy import SMTConfig, is_smt_available
from .sql_proof import SQLAuditConfig, audit_sql_query, load_csv_tables_to_readonly_sqlite
from .trajectory import AgentInvestigationTrace, TraceStepKind, TraceStepStatus, sign_agent_trace
from .transparency import TransparencyLog
from .ui.markdown_renderer import render_inspector_markdown, render_llms_txt
from .ui.security import generate_spotlighting_nonce, spotlight_untrusted_text
from .ui.view_model import SealedInspectorArtifact, build_inspector_view_model
from .verifier import VERIFIER_VERSION, VerificationPolicy, verify_investigation

MCP_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_MCP_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-06-18", "2024-11-05")
MCP_SERVER_NAME = "argus-verify"
MCP_SERVER_VERSION = "1.1.0"
MCP_TOOL_MANIFEST_VERSION = "argus-mcp-tool-manifest-v1"
MCP_TOOL_MANIFEST_DOMAIN: bytes = b"argus.mcp.tools.manifest.v1"
MCP_TOOL_MANIFEST_SIG_DOMAIN: bytes = b"argus.mcp.tools.manifest.sig.v1"
MAX_MCP_MESSAGE_BYTES: int = 4 * 1024 * 1024  # 4 MiB hard JSON-RPC frame cap

ToolProvider = Literal["mcp", "openai", "anthropic", "gemini"]


class MCPProtocolError(ValueError):
    """Fail-closed JSON-RPC 2.0 / MCP protocol or security violation."""

    def __init__(self, code: int, message: str, *, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise MCPProtocolError(-32602, f"Duplicate JSON key rejected fail-closed: {k!r}")
        out[k] = v
    return out


def _reject_float_token(raw: str) -> Any:
    raise MCPProtocolError(
        -32602,
        f"Binary IEEE-754 float literal {raw!r} rejected fail-closed: encode exact amounts as strings",
    )


def parse_mcp_json_strict(raw: str | bytes, *, max_bytes: int = MAX_MCP_MESSAGE_BYTES) -> Any:
    """Strictly parse JSON-RPC 2.0 input forbidding NULs, >4 MiB payloads, duplicate keys, and floats."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if not raw_bytes or not raw_bytes.strip():
        raise MCPProtocolError(-32700, "Empty JSON-RPC message")
    if len(raw_bytes) > max_bytes:
        raise MCPProtocolError(-32600, f"JSON-RPC message exceeds maximum size ({max_bytes} bytes)")
    if b"\x00" in raw_bytes:
        raise MCPProtocolError(-32700, "NUL byte rejected in JSON-RPC message")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MCPProtocolError(-32700, f"Invalid UTF-8 in JSON-RPC message: {exc}") from None
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_float=_reject_float_token,
            parse_constant=_reject_float_token,
        )
    except MCPProtocolError:
        raise
    except json.JSONDecodeError as exc:
        raise MCPProtocolError(-32700, f"JSON parse error: {exc}") from None


def _reject_python_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise MCPProtocolError(
            -32602,
            f"Binary IEEE-754 float rejected at {path}: encode monetary/numeric thresholds as exact strings",
        )
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            _reject_python_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _reject_python_floats(item, f"{path}[{idx}]")


def _assert_zero_salts_and_keys(obj: Any, path: str = "$") -> None:
    """Enforce 31 U.S.C. § 5318(g)(2) zero-salt & zero-private-key boundary on every MCP response."""
    try:
        assert_zero_privileged_material(obj, path=path, context="MCP output")
    except ConfidentialityViolationError as exc:
        raise MCPProtocolError(-32603, str(exc)) from None


def _mcp_tool_definitions() -> list[dict[str, Any]]:
    """Canonical MCP 2025-06-18 tool schemas (strict additionalProperties=false, ToolAnnotations)."""
    read_only_ann = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    seal_ann = {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }
    return [
        {
            "name": "argus_ingest_tms",
            "annotations": read_only_ann,
            "description": (
                "Deterministically ingest a flat vendor/TMS CSV, JSONL, or JSON export "
                "(Unit21, Sardine, Hummingbird, Actimize, PPSI stablecoin, Chainalysis, Stripe Treasury, "
                "auto, or custom TMSMappingSpec) into a provenance-pinned CanonicalLedger + signed "
                "IntakeMappingCertificate + optional cohort cases."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "source_text": {
                        "type": "string",
                        "description": "Raw UTF-8 CSV, JSONL, or JSON TMS export text (exact decimal strings, no floats).",
                    },
                    "records": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "Alternative to source_text: JSON array of flat TMS transaction/alert rows.",
                    },
                    "preset_or_spec": {
                        "description": "Preset name ('auto', 'unit21', 'sardine', 'hummingbird', 'actimize', 'ppsi_stablecoin', 'chainalysis', 'stripe_treasury') or inline TMSMappingSpec object.",
                        "oneOf": [{"type": "string"}, {"type": "object"}],
                        "default": "auto",
                    },
                    "source_format": {
                        "type": "string",
                        "enum": ["AUTO", "CSV", "JSONL", "JSON"],
                        "default": "AUTO",
                    },
                    "namespace": {"type": "string"},
                    "include_ledger": {"type": "boolean", "default": True},
                    "sign": {
                        "type": "boolean",
                        "default": True,
                        "description": "Cryptographically sign the emitted IntakeMappingCertificate (argus.intake.mapping.sig.v1).",
                    },
                    "session_id": {"type": "string"},
                    "case_id": {"type": "string"},
                    "subject_id": {"type": "string"},
                },
            },
        },
        {
            "name": "argus_audit_sql",
            "annotations": read_only_ann,
            "description": (
                "Prove upstream SQL query completeness (pi_SQL) against CSV warehouse tables "
                "(detects LIMIT truncation, INNER/LEFT join chasms, 1:N fan-out inflation, float drift, "
                "3VL NULL drops, DISTINCT/HAVING collapse, and Clean-Too-Good anomalies) and emit a signed SQLCompletenessCertificate."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["sql"],
                "properties": {
                    "sql": {"type": "string", "description": "Read-only SELECT/WITH SQL query to audit."},
                    "csv_tables": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Mapping of table_name -> UTF-8 CSV text loaded into an isolated read-only SQLite sandbox.",
                    },
                    "warehouse_path": {
                        "type": "string",
                        "description": "Optional read-only SQLite file path (only allowed when server enables allow_filesystem_paths).",
                    },
                    "base_table": {"type": "string"},
                    "pk_column": {"type": "string", "default": "id"},
                    "amount_column": {"type": "string", "default": "amount"},
                    "currency_column": {"type": "string", "default": "currency"},
                    "event_at_column": {"type": "string", "default": "event_at"},
                    "sign": {"type": "boolean", "default": True},
                    "session_id": {"type": "string"},
                    "case_id": {"type": "string"},
                    "subject_id": {"type": "string"},
                },
            },
        },
        {
            "name": "argus_compile_policy",
            "annotations": read_only_ann,
            "description": (
                "Compile an institutional BSA/AML SOP policy (JSON, YAML, or CSV) into a formally verified "
                "BankPolicyPack (pi_Z3 static contradiction/dead-rule/statutory-floor audit + optional baseline diff)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "sop_source": {"type": "string", "description": "Raw JSON, YAML, or CSV institutional SOP policy text."},
                    "sop_format": {"type": "string", "enum": ["JSON", "YAML", "CSV"]},
                    "policy_pack": {"type": "object", "description": "Alternative to sop_source: BankPolicyPack JSON object."},
                    "baseline_sop_source": {"type": "string"},
                    "baseline_sop_format": {"type": "string", "enum": ["JSON", "YAML", "CSV"]},
                    "baseline_policy_pack": {"type": "object"},
                    "require_smt_audit": {"type": "boolean", "default": False},
                },
            },
        },
        {
            "name": "argus_verify_investigation",
            "annotations": read_only_ann,
            "description": (
                "Deterministically verify a structural ClaimIRSubmission (recommended) or ProposedInvestigation "
                "against a pinned CanonicalLedger and optional BankPolicyPack (zero LLM calls). Returns exact "
                "violations, Z3 minimal UNSAT core, and structured RepairFeedback directives for agent self-repair."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["ledger"],
                "properties": {
                    "ledger": {"type": "object", "description": "CanonicalLedger JSON object."},
                    "claim_ir": {
                        "type": "object",
                        "description": "Primary structural ClaimIRSubmission or ClaimIR object (eliminates prose hallucination).",
                    },
                    "proposal": {
                        "type": "object",
                        "description": "Legacy ProposedInvestigation JSON object.",
                    },
                    "policy_pack": {"type": "object"},
                    "sop_source": {"type": "string"},
                    "sop_format": {"type": "string", "enum": ["JSON", "YAML", "CSV"]},
                    "require_structural_claim_ir": {"type": "boolean", "default": False},
                    "knowledge_cutoff_utc": {"type": "string"},
                    "prior_case_anchors": {"type": "array", "items": {"type": "object"}},
                    "check_ctr_aggregation": {"type": "boolean", "default": False},
                    "business_day_tz": {"type": "string", "default": "America/New_York"},
                    "session_id": {"type": "string"},
                    "agent_trace": {"type": "object"},
                    "auto_clear_no_sar": {"type": "boolean", "default": False},
                    "case_id": {"type": "string"},
                    "subject_id": {"type": "string"},
                    "trust_root": {
                        "type": "object",
                        "description": "Optional signed InstitutionalTrustRoot JSON governing key roles, validity windows, and revocations.",
                    },
                    "trust_evaluation_time_utc": {"type": "string"},
                },
            },
        },
        {
            "name": "argus_seal_bundle",
            "annotations": seal_ann,
            "description": (
                "Verify and cryptographically seal an investigation into an Ed25519/Hybrid + RFC 9942 COSE SCITT "
                "evidence bundle (with FinCEN SAR XML 2.0 when applicable). Strictly enforces 31 U.S.C. 5318(g)(2): "
                "NEVER returns disclosure salts or private keys over MCP."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["ledger"],
                "properties": {
                    "ledger": {"type": "object"},
                    "claim_ir": {"type": "object"},
                    "proposal": {"type": "object"},
                    "policy_pack": {"type": "object"},
                    "sop_source": {"type": "string"},
                    "sop_format": {"type": "string", "enum": ["JSON", "YAML", "CSV"]},
                    "require_structural_claim_ir": {"type": "boolean", "default": False},
                    "include_fincen_xml": {"type": "boolean", "default": True},
                    "include_goaml_xml": {"type": "boolean", "default": False},
                    "goaml_config": {
                        "type": "object",
                        "description": "Optional GoAMLReportingEntityConfig JSON for UNODC goAML 5.0 / EU AMLR Art. 69 STR XML output.",
                    },
                    "filing_config": {
                        "type": "object",
                        "description": "Optional FilingInstitutionConfig JSON (transmitter/filing/activity names, 9-digit TINs, continuing-SAR metadata, IP/cyber indicators).",
                    },
                    "include_inspector_markdown": {"type": "boolean", "default": False},
                    "log_to_scitt": {"type": "boolean", "default": True},
                    "knowledge_cutoff_utc": {"type": "string"},
                    "compiled_at_utc": {"type": "string"},
                    "session_id": {"type": "string"},
                    "agent_trace": {"type": "object"},
                    "auto_clear_no_sar": {"type": "boolean", "default": False},
                    "case_id": {"type": "string"},
                    "subject_id": {"type": "string"},
                    "idempotency_key": {
                        "type": "string",
                        "description": "Optional caller idempotency key preventing duplicate SCITT appends on retry; conflicting payloads fail closed.",
                    },
                    "trust_root": {
                        "type": "object",
                        "description": "Optional signed InstitutionalTrustRoot JSON governing key roles, validity windows, and revocations.",
                    },
                    "trust_evaluation_time_utc": {"type": "string"},
                },
            },
        },
        {
            "name": "argus_replay_cohort",
            "annotations": read_only_ann,
            "description": (
                "Run a read-only historical cohort shadow audit or Below-the-Line (BTL) baseline-vs-candidate "
                "policy counterfactual governance diff over cohort cases (optionally ingested directly from a flat TMS export)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "ledger": {"type": "object"},
                    "cases": {"type": "array", "items": {"type": "object"}},
                    "cohort_csv": {"type": "string"},
                    "tms_source_text": {"type": "string"},
                    "tms_preset_or_spec": {
                        "oneOf": [{"type": "string"}, {"type": "object"}],
                        "default": "auto",
                    },
                    "policy_pack": {"type": "object"},
                    "sop_source": {"type": "string"},
                    "sop_format": {"type": "string", "enum": ["JSON", "YAML", "CSV"]},
                    "baseline_policy_pack": {"type": "object"},
                    "baseline_sop_source": {"type": "string"},
                    "baseline_sop_format": {"type": "string", "enum": ["JSON", "YAML", "CSV"]},
                    "sign_btl": {"type": "boolean", "default": True},
                    "include_workpaper_markdown": {"type": "boolean", "default": False},
                    "queue_manifest": {
                        "type": "object",
                        "description": "Optional 7th-morphism pi_QUEUE AlertQueueManifest JSON for population alert queue completeness proof.",
                    },
                    "queue_proofs": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "List of zero-tipping-off QueueCaseProofEntry objects for pi_QUEUE.",
                    },
                    "authorized_policy_digests": {"type": "array", "items": {"type": "string"}},
                    "max_decision_latency_hours": {"type": "integer", "default": 720},
                    "log_public_key_pem": {"type": "string"},
                    "compiler_public_key_pem": {"type": "string"},
                    "trust_root": {
                        "type": "object",
                        "description": "Optional signed InstitutionalTrustRoot JSON governing key roles, validity windows, and revocations.",
                    },
                    "trust_evaluation_time_utc": {"type": "string"},
                },
            },
        },
        {
            "name": "argus_verify_travel_rule",
            "annotations": read_only_ann,
            "description": (
                "Deterministically audit transmittal orders against 31 CFR 1010.410(f) / FATF Rec. 16 IVMS101 "
                "and GENIUS Act (Pub. L. 119-27) stablecoin freeze-readiness controls, or verify a signed "
                "TravelRuleComplianceCertificate."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "records": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "List of IVMS101TransmittalRecord JSON objects (amounts encoded as exact strings).",
                    },
                    "ledger": {
                        "type": "object",
                        "description": "Optional CanonicalLedger JSON object for exact amount/currency and coverage parity.",
                    },
                    "regulatory_profile": {
                        "type": "string",
                        "enum": ["US_FINCEN_31_CFR_1010_410F_3000", "FATF_REC16_1000"],
                        "default": "US_FINCEN_31_CFR_1010_410F_3000",
                    },
                    "fx_rates_to_usd": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                    },
                    "sign": {"type": "boolean", "default": True},
                    "certificate": {
                        "type": "object",
                        "description": "Alternative to records: pre-signed TravelRuleComplianceCertificate JSON to verify.",
                    },
                    "public_key_pem": {"type": "string"},
                    "session_id": {"type": "string"},
                    "case_id": {"type": "string"},
                    "subject_id": {"type": "string"},
                },
            },
        },
        {
            "name": "argus_disclose_314b_safe",
            "annotations": read_only_ann,
            "description": (
                "Enforce the 31 U.S.C. 5318(g)(2) audience-scoped tipping-off firewall without ever touching raw "
                "salts: pre-validate disclosure field allowlists, verify an audience-scoped SelectiveDisclosureProof, "
                "or verify a post-quantum bilateral FinCEN Section 314(b) risk exchange."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "audience": {
                        "type": "string",
                        "enum": sorted(AUDIENCE_ALLOWED_FIELDS.keys()),
                        "default": "SECTION_314B_PARTNER",
                    },
                    "reveal_fields": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Field names to pre-check against the statutory audience tipping-off allowlist.",
                    },
                    "joint_sar_agreement_digest": {"type": "string"},
                    "disclosure_proof": {
                        "type": "object",
                        "description": "SelectiveDisclosureProof JSON to verify under expected audience policy.",
                    },
                    "expected_field_root": {"type": "string"},
                    "log_public_key_pem": {"type": "string"},
                    "exchange_314b": {
                        "type": "object",
                        "description": "Bilateral Section 314(b) exchange object {requester_cert, responder_cert, inquiry, response?}.",
                    },
                },
            },
        },
        {
            "name": "argus_verify_federated_proof",
            "annotations": read_only_ann,
            "description": (
                "Offline-verify a witness-quorum-cosigned FederatedDirectoryProof, federated Section 314(b) "
                "exchange with head-leaf revocation enforcement, quorum-anchored STATUTORY_FLOOR drift check, "
                "or cryptographic SCITT log EquivocationProof (zero network calls, zero salts)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "directory_proof": {"type": "object"},
                    "federated_314b": {"type": "object"},
                    "statutory_floor_check": {"type": "object"},
                    "equivocation_proof": {"type": "object"},
                    "expected_quorum_policy": {"type": "object"},
                    "expected_log_public_key_pem": {"type": "string"},
                    "witness_public_key_pem": {"type": "string"},
                    "min_tree_size": {"type": "integer", "default": 0},
                    "max_checkpoint_age_seconds": {"type": "integer"},
                },
            },
        },
        {
            "name": "argus_audit_agent_mandate_and_drift",
            "annotations": read_only_ann,
            "description": (
                "Deterministically audit a Know-Your-Agent (KYA) signed AgentPaymentMandate against ledger flows "
                "(catching x402/AP2 micro-smurfing, unauthorized rails/counterparties, or window breaches), verify a "
                "signed AgentMandateAuditCertificate, evaluate operational FX de-peg / near-miss PSI drift, or "
                "audit a FORECASTS.md horizon registry (zero LLM calls, zero salts)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "agent_mandate": {"type": "object"},
                    "mandate_certificate": {"type": "object"},
                    "drift_check": {"type": "object"},
                    "drift_report": {"type": "object"},
                    "ps01_audit": {
                        "type": "object",
                        "description": "Optional OCC 12 CFR Part 15 Form PS-01 prudential reserve & 2-BD par-redemption audit payload.",
                    },
                    "forecast_registry_markdown": {"type": "string"},
                    "ledger": {"type": "object"},
                    "baseline_ledger": {"type": "object"},
                    "policy_pack": {"type": "object"},
                    "delegator_public_key_pem": {"type": "string"},
                    "public_key_pem": {"type": "string"},
                    "fx_rates_to_usd": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                    },
                    "reference_utc": {"type": "string"},
                    "sign": {"type": "boolean", "default": True},
                    "peer_directory_proofs": {"type": "array", "items": {"type": "object"}},
                    "local_institution_id": {"type": "string"},
                    "expected_quorum_policy": {"type": "object"},
                    "expected_log_public_key_pem": {"type": "string"},
                    "min_peer_institutions": {"type": "integer", "default": 3},
                    "session_id": {"type": "string"},
                    "case_id": {"type": "string"},
                    "subject_id": {"type": "string"},
                },
            },
        },
    ]


def export_agent_tool_schemas(provider: ToolProvider = "mcp") -> list[dict[str, Any]]:
    """Export all 10 deterministic argus-verify tool definitions for MCP, OpenAI, Anthropic, or Gemini."""
    base = _mcp_tool_definitions()
    if provider == "mcp":
        return base
    if provider == "openai":
        return [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["inputSchema"],
                },
            }
            for t in base
        ]
    if provider == "anthropic":
        return [
            {
                "name": t["name"],
                "description": t["description"],
                "input_schema": t["inputSchema"],
            }
            for t in base
        ]
    if provider == "gemini":
        return [
            {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["inputSchema"],
            }
            for t in base
        ]
    raise ValueError(f"Unsupported tool provider: {provider!r}")


def compute_mcp_tool_manifest_digest(
    tools: Sequence[Mapping[str, Any]] | None = None,
    *,
    protocol_version: str = MCP_PROTOCOL_VERSION,
    server_name: str = MCP_SERVER_NAME,
    server_version: str = MCP_SERVER_VERSION,
) -> str:
    """Compute canonical RFC-8785 JCS domain-separated SHA-256 pinning MCP tool schemas (OWASP MCP03:2025)."""
    eff_tools = _mcp_tool_definitions() if tools is None else [dict(t) for t in tools]
    payload: dict[str, Any] = {
        "manifest_version": MCP_TOOL_MANIFEST_VERSION,
        "server_name": str(server_name),
        "server_version": str(server_version),
        "protocol_version": str(protocol_version),
        "tools": eff_tools,
    }
    return canonical_digest(payload, domain=MCP_TOOL_MANIFEST_DOMAIN)


def build_signed_mcp_tool_manifest(
    signer: AnySigner,
    *,
    tools: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Emit a signed Ed25519 / Hybrid ML-DSA-65 MCP tool manifest defeating MCP03:2025 Rug-Pull attacks."""
    eff_tools = _mcp_tool_definitions() if tools is None else [dict(t) for t in tools]
    digest = compute_mcp_tool_manifest_digest(eff_tools)
    sig_env = serialize_signature_envelope(signer, MCP_TOOL_MANIFEST_SIG_DOMAIN, digest)
    manifest: dict[str, Any] = {
        "manifest_version": MCP_TOOL_MANIFEST_VERSION,
        "owasp_control": "MCP03:2025_TOOL_MANIFEST_PINNING",
        "server_name": MCP_SERVER_NAME,
        "server_version": MCP_SERVER_VERSION,
        "protocol_version": MCP_PROTOCOL_VERSION,
        "tool_count": len(eff_tools),
        "tool_names": [str(t.get("name", "")) for t in eff_tools],
        "tool_manifest_digest": digest,
        "tools": eff_tools,
        "signature": sig_env,
        "signer_key_id": signer.key_id,
        "signer_public_key_pem": signer.public_key_pem().decode("utf-8"),
    }
    _assert_zero_salts_and_keys(manifest, "mcp.tool_manifest")
    return manifest


def verify_mcp_tool_manifest(
    manifest_or_tools: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    expected_digest: str | None = None,
    pin_to_canonical: bool = True,
    public_key_pem: bytes | None = None,
    mldsa65_public_key_pem: bytes | None = None,
    require_hybrid_pqc: bool = False,
) -> tuple[bool, list[str]]:
    """Fail-closed offline verifier detecting OWASP MCP03:2025 tool poisoning and rug-pull mutations."""
    errors: list[str] = []
    manifest_map: Mapping[str, Any] | None = None
    protocol_version = MCP_PROTOCOL_VERSION
    server_name = MCP_SERVER_NAME
    server_version = MCP_SERVER_VERSION

    if isinstance(manifest_or_tools, Mapping):
        manifest_map = manifest_or_tools
        raw_tools = manifest_map.get("tools")
        if not isinstance(raw_tools, list) or not raw_tools:
            return False, ["MCP03_INVALID_MANIFEST: 'tools' must be a non-empty list"]
        tools_list: list[Mapping[str, Any]] = [t for t in raw_tools if isinstance(t, Mapping)]
        if len(tools_list) != len(raw_tools):
            return False, ["MCP03_INVALID_MANIFEST: every tool definition must be an object"]
        if manifest_map.get("manifest_version") != MCP_TOOL_MANIFEST_VERSION:
            errors.append(
                f"MCP03_MANIFEST_VERSION_MISMATCH: got {manifest_map.get('manifest_version')!r}, "
                f"expected {MCP_TOOL_MANIFEST_VERSION!r}"
            )
        protocol_version = str(manifest_map.get("protocol_version") or MCP_PROTOCOL_VERSION)
        server_name = str(manifest_map.get("server_name") or MCP_SERVER_NAME)
        server_version = str(manifest_map.get("server_version") or MCP_SERVER_VERSION)
    else:
        tools_list = [t for t in manifest_or_tools if isinstance(t, Mapping)]
        if not tools_list or len(tools_list) != len(manifest_or_tools):
            return False, ["MCP03_INVALID_TOOL_LIST: tool list must be non-empty sequence of objects"]

    try:
        assert_zero_privileged_material(manifest_or_tools, path="$", context="MCP manifest")
    except ConfidentialityViolationError as exc:
        errors.append(f"MCP03_PRIVILEGED_MATERIAL_LEAK: {exc}")

    seen_names: set[str] = set()
    for idx, tool in enumerate(tools_list):
        tname = tool.get("name")
        if not isinstance(tname, str) or not tname.strip():
            errors.append(f"MCP03_INVALID_TOOL_NAME: tool[{idx}] missing non-empty name")
            continue
        if tname in seen_names:
            errors.append(f"MCP03_DUPLICATE_TOOL_SHADOWING: duplicate tool name {tname!r}")
        seen_names.add(tname)
        desc = tool.get("description")
        if not isinstance(desc, str) or not desc.strip():
            errors.append(f"MCP03_EMPTY_DESCRIPTION: tool {tname!r} missing description")
        schema = tool.get("inputSchema")
        if not isinstance(schema, Mapping) or schema.get("additionalProperties") is not False:
            errors.append(f"MCP03_SCHEMA_LOOSENING: tool {tname!r} must enforce inputSchema.additionalProperties=false")
        ann = tool.get("annotations")
        if not isinstance(ann, Mapping) or ann.get("openWorldHint") is not False:
            errors.append(f"MCP03_OPEN_WORLD_MUTATION: tool {tname!r} must enforce annotations.openWorldHint=false")

    try:
        computed_digest = compute_mcp_tool_manifest_digest(
            tools_list,
            protocol_version=protocol_version,
            server_name=server_name,
            server_version=server_version,
        )
    except Exception as exc:
        return False, errors + [f"MCP03_CANONICALIZATION_FAILED: {exc}"]

    if manifest_map is not None:
        claimed_digest = manifest_map.get("tool_manifest_digest")
        if claimed_digest != computed_digest:
            errors.append(
                f"MCP03_MANIFEST_DIGEST_MISMATCH: claimed={claimed_digest!r} computed={computed_digest!r}"
            )
        if manifest_map.get("tool_count") != len(tools_list):
            errors.append(
                f"MCP03_TOOL_COUNT_MISMATCH: claimed={manifest_map.get('tool_count')!r} actual={len(tools_list)}"
            )

    pinned_target = expected_digest if expected_digest is not None else (
        compute_mcp_tool_manifest_digest() if pin_to_canonical else None
    )
    if pinned_target is not None and computed_digest != pinned_target:
        errors.append(
            f"MCP03_TOOL_POISONING_OR_RUG_PULL_DETECTED: computed={computed_digest} pinned={pinned_target}"
        )

    if public_key_pem is not None or require_hybrid_pqc:
        if manifest_map is None or not isinstance(manifest_map.get("signature"), Mapping):
            errors.append("MCP03_MISSING_SIGNATURE: signed manifest envelope required for cryptographic verification")
        else:
            sig_obj = manifest_map["signature"]
            if require_hybrid_pqc and sig_obj.get("algorithm") != HYBRID_PQC_ALGORITHM:
                errors.append(
                    f"MCP03_PQC_DOWNGRADE_REJECTED: expected {HYBRID_PQC_ALGORITHM!r}, got {sig_obj.get('algorithm')!r}"
                )
            if public_key_pem is None:
                errors.append("MCP03_MISSING_PUBLIC_KEY: public_key_pem is required to verify manifest signature")
            else:
                ok_sig, sig_err = verify_any_signature_envelope(
                    public_key_pem,
                    MCP_TOOL_MANIFEST_SIG_DOMAIN,
                    computed_digest,
                    sig_obj,
                    mldsa65_public_key_pem=mldsa65_public_key_pem,
                )
                if not ok_sig:
                    errors.append(f"MCP03_SIGNATURE_INVALID: {sig_err}")

    return len(errors) == 0, errors


class ArgusMCPServer:
    """Stateful-optional, zero-LLM, zero-salt Model Context Protocol (JSON-RPC 2.0) server."""

    def __init__(
        self,
        *,
        signer: AnySigner | None = None,
        transparency_log: TransparencyLog | None = None,
        allow_filesystem_paths: bool = False,
        spotlight_output: bool = False,
        max_session_traces: int = 256,
        max_steps_per_session: int = 128,
    ) -> None:
        if max_session_traces < 1:
            raise ValueError("max_session_traces must be >= 1")
        if max_steps_per_session < 1:
            raise ValueError("max_steps_per_session must be >= 1")
        self._signer: AnySigner = signer if signer is not None else Ed25519Signer.generate()
        if transparency_log is not None:
            self._tlog = transparency_log
        else:
            self._tlog = TransparencyLog("argus-mcp-scitt-log", self._signer)
        self._allow_filesystem_paths = bool(allow_filesystem_paths)
        self._spotlight_output = bool(spotlight_output)
        self._max_session_traces = int(max_session_traces)
        self._max_steps_per_session = int(max_steps_per_session)
        self._trace_lock = threading.Lock()
        self._session_traces: OrderedDict[tuple[str, str], AgentInvestigationTrace] = OrderedDict()
        self._seal_idempotency_lock = threading.Lock()
        self._seal_idempotency: OrderedDict[str, tuple[str, dict[str, Any]]] = OrderedDict()
        self._max_seal_idempotency_entries = 256

    def get_session_trace(
        self,
        session_id: str,
        *,
        case_id: str | None = None,
    ) -> AgentInvestigationTrace | None:
        """Return the current hash-chained AgentInvestigationTrace for `(session_id, case_id)` (or latest for `session_id`)."""
        sid = session_id.strip()
        cid = (case_id or "").strip()
        with self._trace_lock:
            if cid:
                key = (sid, cid)
                trace = self._session_traces.get(key)
                if trace is not None:
                    self._session_traces.move_to_end(key)
                return trace
            for key, trace in reversed(self._session_traces.items()):
                if key[0] == sid:
                    self._session_traces.move_to_end(key)
                    return trace
            return None

    def record_session_step(
        self,
        session_id: str,
        *,
        case_id: str | None = None,
        subject_id: str | None = None,
        kind: TraceStepKind,
        status: TraceStepStatus,
        summary: str,
        ledger_digest: str | None = None,
        artifact_digest: str | None = None,
        violation_codes: Sequence[str] = (),
        provisional_hole_ids: Sequence[str] = (),
    ) -> AgentInvestigationTrace | None:
        """Thread-safely append a monotonic observation step to `(session_id, case_id)`'s bounded LRU trace."""
        sid = session_id.strip()
        if not sid:
            return None
        cid = (case_id or "").strip()
        with self._trace_lock:
            trace: AgentInvestigationTrace | None = None
            target_key: tuple[str, str] | None = None
            if cid:
                target_key = (sid, cid)
                trace = self._session_traces.get(target_key)
            else:
                for key, existing in reversed(self._session_traces.items()):
                    if key[0] == sid:
                        target_key = key
                        trace = existing
                        break
            if trace is None:
                sub = (subject_id or "").strip()
                if not cid or not sub:
                    return None
                target_key = (sid, cid)
                trace = AgentInvestigationTrace.start(sid, cid, sub)
            assert target_key is not None
            if len(trace.steps) >= self._max_steps_per_session:
                raise ValueError(
                    f"MCP session '{sid}' (case '{target_key[1]}') exceeded max_steps_per_session step limit ({self._max_steps_per_session})"
                )
            trace = trace.append_step(
                kind,
                status=status,
                summary=summary,
                ledger_digest=ledger_digest,
                artifact_digest=artifact_digest,
                violation_codes=violation_codes,
                provisional_hole_ids=provisional_hole_ids,
            )
            self._session_traces[target_key] = trace
            self._session_traces.move_to_end(target_key)
            while len(self._session_traces) > self._max_session_traces:
                self._session_traces.popitem(last=False)
            return trace

    @property
    def signer(self) -> AnySigner:
        return self._signer

    @property
    def transparency_log(self) -> TransparencyLog:
        return self._tlog

    def list_tools(self) -> list[dict[str, Any]]:
        return _mcp_tool_definitions()

    def signed_tool_manifest(self) -> dict[str, Any]:
        """Return the signed RFC-8785 MCP03:2025 tool manifest bound to this server's signing key."""
        return build_signed_mcp_tool_manifest(self._signer)

    def list_resources(self) -> list[dict[str, Any]]:
        return [
            {
                "uri": "argus://llms.txt",
                "name": "argus-verify Agent Protocol Manifest",
                "description": "Static poison-proof protocol instructions, exit codes, and 5-morphism verification guide.",
                "mimeType": "text/markdown",
            },
            {
                "uri": "argus://schema/claim-ir",
                "name": "ClaimIRSubmission Strict JSON Schema",
                "description": "Recursive additionalProperties=false JSON Schema for hallucination-impossible ClaimIR submissions.",
                "mimeType": "application/json",
            },
            {
                "uri": "argus://policy/presets",
                "name": "Institutional BSA/AML Policy Presets",
                "description": "Built-in BankPolicyPack presets (US BSA institutional, BaaS sponsor bank, AMLworld EFT) and policy digests.",
                "mimeType": "application/json",
            },
            {
                "uri": "argus://intake/presets",
                "name": "External Vendor/TMS Intake Presets",
                "description": "Built-in Unit21, Sardine, Hummingbird, Actimize, and GENIUS Act PPSI stablecoin column mappings.",
                "mimeType": "application/json",
            },
            {
                "uri": "argus://manifest/tools",
                "name": "Signed OWASP MCP03:2025 Tool Manifest",
                "description": "RFC-8785 canonical digest & Ed25519/ML-DSA-65 signed attestation over all 10 deterministic MCP tool schemas.",
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str) -> dict[str, Any]:
        if uri == "argus://llms.txt":
            return {
                "contents": [
                    {"uri": uri, "mimeType": "text/markdown", "text": render_llms_txt()}
                ]
            }
        if uri == "argus://schema/claim-ir":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(build_claim_ir_json_schema(), indent=2, sort_keys=True),
                    }
                ]
            }
        if uri == "argus://policy/presets":
            packs = [
                us_bsa_institutional_policy_pack(),
                baas_sponsor_bank_policy_pack(),
                amlworld_tuned_policy_pack(),
            ]
            payload = {
                "smt_available": is_smt_available(),
                "presets": [
                    {
                        "policy_id": p.policy_id,
                        "policy_version": p.policy_version,
                        "policy_digest": p.policy_digest(),
                        "rule_count": len(p.rules),
                        "ubo_subset_rule_count": len(p.ubo_subset_rules),
                    }
                    for p in packs
                ],
            }
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2, sort_keys=True),
                    }
                ]
            }
        if uri == "argus://intake/presets":
            payload = {
                "presets": {
                    name: {
                        "spec_id": TMS_PRESETS[name].spec_id,
                        "vendor": TMS_PRESETS[name].vendor,
                        "required_columns": list(TMS_PRESETS[name].required_columns()),
                        "spec_digest": TMS_PRESETS[name].spec_digest(),
                    }
                    for name in TMS_PRESET_NAMES
                }
            }
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2, sort_keys=True),
                    }
                ]
            }
        if uri == "argus://manifest/tools":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(self.signed_tool_manifest(), indent=2, sort_keys=True),
                    }
                ]
            }
        raise MCPProtocolError(-32602, f"Unknown resource URI: {uri!r}")

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        """Execute one deterministic compliance tool. Returns `(result_dict, is_error)`."""
        _reject_python_floats(arguments, f"tools/call.{name}")
        args = dict(arguments)
        try:
            if name == "argus_ingest_tms":
                result = self._tool_ingest_tms(args)
            elif name == "argus_audit_sql":
                result = self._tool_audit_sql(args)
            elif name == "argus_compile_policy":
                result = self._tool_compile_policy(args)
            elif name == "argus_verify_investigation":
                result = self._tool_verify_investigation(args)
            elif name == "argus_seal_bundle":
                result = self._tool_seal_bundle(args)
            elif name == "argus_replay_cohort":
                result = self._tool_replay_cohort(args)
            elif name == "argus_verify_travel_rule":
                result = self._tool_verify_travel_rule(args)
            elif name == "argus_disclose_314b_safe":
                result = self._tool_disclose_314b_safe(args)
            elif name == "argus_verify_federated_proof":
                result = self._tool_verify_federated_proof(args)
            elif name == "argus_audit_agent_mandate_and_drift":
                result = self._tool_audit_agent_mandate_and_drift(args)
            else:
                raise MCPProtocolError(-32601, f"Unknown MCP tool: {name!r}")
            _assert_zero_salts_and_keys(result, f"tool_result.{name}")
            return result, False
        except MCPProtocolError:
            raise
        except VerificationFailedError as exc:
            fb = build_repair_feedback(1, exc.result)
            err_payload: dict[str, Any] = {
                "error": "VERIFICATION_FAILED",
                "passed": False,
                "verification": exc.result.to_dict(),
                "repair_feedback": {
                    "violation_count": fb.violation_count,
                    "directives": [d.to_dict() for d in fb.directives],
                    "smt_unsat_core": list(fb.smt_unsat_core),
                    "smt_witness_event_ids": list(fb.smt_witness_event_ids),
                    "prompt_text": fb.to_prompt_text(),
                },
            }
            _assert_zero_salts_and_keys(err_payload, f"tool_error.{name}")
            return err_payload, True
        except Exception as exc:
            err_out = {"error": type(exc).__name__, "detail": str(exc)}
            _assert_zero_salts_and_keys(err_out, f"tool_error.{name}")
            return err_out, True

    def _tool_ingest_tms(self, args: dict[str, Any]) -> dict[str, Any]:
        src_text = args.get("source_text")
        records = args.get("records")
        if (src_text is None) == (records is None):
            raise ValueError("Provide either 'source_text' or 'records', not both")
        preset_or_spec = args.get("preset_or_spec", "auto")
        source_format: Any = args.get("source_format", "AUTO")
        namespace = args.get("namespace")
        include_ledger = bool(args.get("include_ledger", True))

        if records is not None:
            raw_bytes = json.dumps(records, separators=(",", ":")).encode("utf-8")
            fmt_eff: Any = "JSON"
            fname = "mcp_tms_records.json"
        else:
            raw_bytes = str(src_text).encode("utf-8")
            fmt_eff = source_format
            fname = "mcp_tms_export.csv" if fmt_eff == "CSV" else "mcp_tms_export.txt"

        want_sign = bool(args.get("sign", True))
        res = ingest_external_tms_export(
            raw_bytes,
            spec_or_preset=preset_or_spec,
            namespace=str(namespace) if namespace else None,
            source_format=fmt_eff,
            source_filename=fname,
            signer=self._signer if want_sign else None,
        )
        out: dict[str, Any] = {
            "ledger_digest": res.ledger.ledger_digest(),
            "namespace": res.ledger.namespace,
            "certificate": res.certificate.to_dict(),
            "signer_public_key_pem": (
                self._signer.public_key_pem().decode("utf-8") if want_sign else None
            ),
            "cohort_case_count": len(res.cohort_cases),
            "cohort_cases": [
                {
                    "case_id": c.case_id,
                    "subject_id": c.subject_id,
                    "legacy_disposition": c.legacy_disposition,
                    "cited_event_ids": list(c.cited_event_ids),
                    "legacy_analyst_id": c.legacy_analyst_id,
                }
                for c in res.cohort_cases
            ],
        }
        if include_ledger:
            out["ledger"] = res.ledger.to_dict()
        sid = str(args.get("session_id") or "").strip()
        if sid:
            tr = self.record_session_step(
                sid,
                case_id=str(args.get("case_id") or "").strip() or None,
                subject_id=str(args.get("subject_id") or "").strip() or None,
                kind="INTAKE_INGEST",
                status="PASSED",
                summary=f"Ingested TMS ledger ({res.ledger.namespace})",
                ledger_digest=res.ledger.ledger_digest(),
                artifact_digest=res.certificate.certificate_digest,
            )
            if tr is not None:
                out["session_trace_digest"] = tr.trace_digest
        return out

    def _tool_audit_sql(self, args: dict[str, Any]) -> dict[str, Any]:
        sql = str(args.get("sql") or "")
        if not sql.strip():
            raise ValueError("'sql' must be a non-empty SELECT/WITH query")
        csv_tables = args.get("csv_tables")
        wh_path = args.get("warehouse_path")
        if (csv_tables is None) == (wh_path is None):
            raise ValueError("Provide either 'csv_tables' or 'warehouse_path', not both")
        if wh_path is not None and not self._allow_filesystem_paths:
            raise PermissionError(
                "Filesystem warehouse_path is disabled in sandboxed MCP mode; pass inline 'csv_tables'"
            )
        cfg = SQLAuditConfig(
            base_table=str(args["base_table"]) if args.get("base_table") else None,
            pk_column=str(args.get("pk_column", "id")),
            amount_column=str(args.get("amount_column", "amount")),
            currency_column=str(args.get("currency_column", "currency")),
            event_time_column=str(args.get("event_at_column", "event_at")),
        )
        signer_eff = self._signer if bool(args.get("sign", True)) else None
        if csv_tables is not None:
            if not isinstance(csv_tables, Mapping) or not csv_tables:
                raise ValueError("'csv_tables' must be a non-empty mapping of table_name -> CSV text")
            conn = load_csv_tables_to_readonly_sqlite(
                {str(k): str(v).encode("utf-8") for k, v in csv_tables.items()}
            )
            try:
                cert = audit_sql_query(sql, conn, config=cfg, signer=signer_eff)
            finally:
                conn.close()
        else:
            cert = audit_sql_query(sql, Path(str(wh_path)), config=cfg, signer=signer_eff)
        res_sql = {
            "passed": cert.status == "VERIFIED",
            "status": cert.status,
            "certificate": cert.to_dict(),
            "signer_public_key_pem": (
                self._signer.public_key_pem().decode("utf-8") if signer_eff is not None else None
            ),
        }
        sid = str(args.get("session_id") or "").strip()
        if sid:
            tr = self.record_session_step(
                sid,
                case_id=str(args.get("case_id") or "").strip() or None,
                subject_id=str(args.get("subject_id") or "").strip() or None,
                kind="SQL_AUDIT",
                status="PASSED" if cert.status == "VERIFIED" else "FAILED",
                summary=f"SQL completeness audit status={cert.status}",
                artifact_digest=cert.certificate_digest(),
                violation_codes=[v.code for v in cert.violations],
            )
            if tr is not None:
                res_sql["session_trace_digest"] = tr.trace_digest
        return res_sql

    def _tool_compile_policy(self, args: dict[str, Any]) -> dict[str, Any]:
        sop_source = args.get("sop_source")
        policy_pack = args.get("policy_pack")
        if (sop_source is None) == (policy_pack is None):
            raise ValueError("Provide either 'sop_source' or 'policy_pack', not both")
        raw_src = (
            json.dumps(dict(policy_pack), separators=(",", ":"))
            if policy_pack is not None
            else str(sop_source)
        )
        fmt: Any = "JSON" if policy_pack is not None else args.get("sop_format")
        baseline = coerce_policy_pack(
            policy_pack=args.get("baseline_policy_pack"),
            sop_source=args.get("baseline_sop_source"),
            sop_format=args.get("baseline_sop_format"),
        )
        compiled = compile_sop_policy(
            raw_src,
            fmt=fmt,
            baseline_pack=baseline,
            require_smt_audit=bool(args.get("require_smt_audit", False)),
        )
        return compiled.to_dict()

    def _tool_verify_investigation(self, args: dict[str, Any]) -> dict[str, Any]:
        if args.get("trust_root") is not None:
            load_optional_trust_root(args.get("trust_root"), verify=True)
        ledger = CanonicalLedger.from_dict(dict(args["ledger"]))
        pack = coerce_policy_pack(
            policy_pack=args.get("policy_pack"),
            sop_source=args.get("sop_source"),
            sop_format=args.get("sop_format"),
        )
        req_ir = bool(args.get("require_structural_claim_ir", False))
        cutoff = str(args["knowledge_cutoff_utc"]) if args.get("knowledge_cutoff_utc") else None
        sid = str(args.get("session_id") or "").strip()
        raw_trace = args.get("agent_trace")
        req_case_id = str(args.get("case_id") or "").strip()
        if not req_case_id:
            raw_prop = args.get("proposal")
            raw_cir = args.get("claim_ir")
            if isinstance(raw_prop, Mapping) and raw_prop.get("case_id"):
                req_case_id = str(raw_prop["case_id"]).strip()
            elif isinstance(raw_cir, Mapping) and raw_cir.get("case_id"):
                req_case_id = str(raw_cir["case_id"]).strip()
        eff_trace: AgentInvestigationTrace | Mapping[str, Any] | None = (
            raw_trace
            if isinstance(raw_trace, Mapping)
            else (self.get_session_trace(sid, case_id=req_case_id or None) if sid else None)
        )

        if bool(args.get("auto_clear_no_sar", False)):
            cid = str(args.get("case_id") or "").strip()
            sub = str(args.get("subject_id") or "").strip()
            if not cid or not sub:
                raise ValueError("'auto_clear_no_sar=True' requires non-empty 'case_id' and 'subject_id'")
            try:
                proposal, res = compile_faq4_no_sar_clearance(
                    cid,
                    sub,
                    ledger,
                    policy_pack=pack,
                    smt_config=SMTConfig() if (pack is not None and is_smt_available()) else None,
                    allow_exact_policy_fallback=True,
                    agent_trace=eff_trace,
                    knowledge_cutoff_utc=cutoff,
                )
            except ClearanceRefutedError as exc:
                proposal = (
                    exc.proposal
                    if exc.proposal is not None
                    else coerce_surface_proposal(ledger, proposal_input=None, claim_ir_input=None)
                )
                res = exc.verification_result
        else:
            proposal = coerce_surface_proposal(
                ledger,
                proposal_input=args.get("proposal"),
                claim_ir_input=args.get("claim_ir"),
            )
            ver_pol = VerificationPolicy(
                require_structural_claim_ir=req_ir,
                bank_policy_pack=pack,
                smt_config=SMTConfig() if (pack is not None and is_smt_available()) else None,
                knowledge_cutoff_utc=cutoff,
                agent_trace=eff_trace,
            )
            res = verify_investigation(proposal, ledger, policy=ver_pol)
        out: dict[str, Any] = res.to_dict()
        if bool(args.get("auto_clear_no_sar", False)):
            out["faq4_auto_cleared"] = res.passed
            out["compiled_proposal"] = proposal.model_dump(mode="json")
        if sid:
            tr = self.record_session_step(
                sid,
                case_id=proposal.case_id,
                subject_id=proposal.subject_id,
                kind="PROPOSAL_ATTEMPT",
                status="PASSED" if res.passed else "FAILED",
                summary=f"Verification disposition={proposal.disposition} status={res.status}",
                ledger_digest=res.ledger_digest,
                violation_codes=[v.code for v in res.violations],
                provisional_hole_ids=[h.hole_id for h in proposal.typed_holes],
            )
            if tr is not None:
                out["session_trace_digest"] = tr.trace_digest
        passed_eff = res.passed
        raw_priors = args.get("prior_case_anchors")
        if raw_priors:
            from .longitudinal import prove_longitudinal_case_continuity

            lc = prove_longitudinal_case_continuity(
                proposal,
                ledger,
                list(raw_priors),
                bank_policy_pack=pack,
                signer=self._signer,
            )
            out["longitudinal_certificate"] = lc.to_dict()
            if lc.status != "VERIFIED":
                passed_eff = False
        if bool(args.get("check_ctr_aggregation", False)):
            from .longitudinal import audit_ctr_cash_aggregation

            ctr = audit_ctr_cash_aggregation(
                ledger,
                proposal.subject_id,
                business_day_tz=str(args.get("business_day_tz", "America/New_York") or "America/New_York"),
                signer=self._signer,
            )
            out["ctr_certificate"] = ctr.to_dict()
            if ctr.status != "VERIFIED":
                passed_eff = False
        out["passed"] = passed_eff
        if not res.passed:
            fb = build_repair_feedback(1, res)
            out["repair_feedback"] = {
                "violation_count": fb.violation_count,
                "directives": [d.to_dict() for d in fb.directives],
                "smt_unsat_core": list(fb.smt_unsat_core),
                "smt_witness_event_ids": list(fb.smt_witness_event_ids),
                "prompt_text": fb.to_prompt_text(),
            }
        return out

    def _tool_seal_bundle(self, args: dict[str, Any]) -> dict[str, Any]:
        if args.get("trust_root") is not None:
            load_optional_trust_root(args.get("trust_root"), verify=True)
        idem_key_raw = args.get("idempotency_key")
        idem_key = str(idem_key_raw).strip() if isinstance(idem_key_raw, str) and idem_key_raw.strip() else None
        idem_req_digest: str | None = None
        if idem_key is not None:
            idem_req_digest = canonical_digest(
                {"tool": "argus_seal_bundle", "args": {k: v for k, v in args.items() if k != "idempotency_key"}}
            )
            with self._seal_idempotency_lock:
                cached = self._seal_idempotency.get(idem_key)
                if cached is not None:
                    prev_digest, prev_resp = cached
                    if prev_digest != idem_req_digest:
                        raise ValueError(
                            f"IDEMPOTENCY_KEY_PAYLOAD_CONFLICT: idempotency_key '{idem_key}' was previously "
                            "committed with a different argus_seal_bundle payload"
                        )
                    self._seal_idempotency.move_to_end(idem_key)
                    replayed = dict(prev_resp)
                    replayed["idempotent_replay"] = True
                    return replayed
        ledger = CanonicalLedger.from_dict(dict(args["ledger"]))
        pack = coerce_policy_pack(
            policy_pack=args.get("policy_pack"),
            sop_source=args.get("sop_source"),
            sop_format=args.get("sop_format"),
        )
        req_ir = bool(args.get("require_structural_claim_ir", False))
        cutoff = str(args["knowledge_cutoff_utc"]) if args.get("knowledge_cutoff_utc") else None
        sid = str(args.get("session_id") or "").strip()
        raw_trace = args.get("agent_trace")
        req_case_id = str(args.get("case_id") or "").strip()
        if not req_case_id:
            raw_prop = args.get("proposal")
            raw_cir = args.get("claim_ir")
            if isinstance(raw_prop, Mapping) and raw_prop.get("case_id"):
                req_case_id = str(raw_prop["case_id"]).strip()
            elif isinstance(raw_cir, Mapping) and raw_cir.get("case_id"):
                req_case_id = str(raw_cir["case_id"]).strip()
        eff_trace: AgentInvestigationTrace | Mapping[str, Any] | None = (
            raw_trace
            if isinstance(raw_trace, Mapping)
            else (self.get_session_trace(sid, case_id=req_case_id or None) if sid else None)
        )
        if isinstance(eff_trace, AgentInvestigationTrace) and eff_trace.signature is None:
            eff_trace = sign_agent_trace(eff_trace, self._signer)

        if bool(args.get("auto_clear_no_sar", False)):
            cid = str(args.get("case_id") or "").strip()
            sub = str(args.get("subject_id") or "").strip()
            if not cid or not sub:
                raise ValueError("'auto_clear_no_sar=True' requires non-empty 'case_id' and 'subject_id'")
            try:
                proposal, _ = compile_faq4_no_sar_clearance(
                    cid,
                    sub,
                    ledger,
                    policy_pack=pack,
                    smt_config=SMTConfig() if (pack is not None and is_smt_available()) else None,
                    allow_exact_policy_fallback=True,
                    agent_trace=eff_trace,
                    knowledge_cutoff_utc=cutoff,
                )
            except ClearanceRefutedError as exc:
                raise VerificationFailedError(exc.verification_result) from None
        else:
            proposal = coerce_surface_proposal(
                ledger,
                proposal_input=args.get("proposal"),
                claim_ir_input=args.get("claim_ir"),
            )

        ver_pol = VerificationPolicy(
            require_structural_claim_ir=req_ir,
            bank_policy_pack=pack,
            smt_config=SMTConfig() if (pack is not None and is_smt_available()) else None,
            allow_exact_policy_fallback=bool(args.get("auto_clear_no_sar", False)),
            knowledge_cutoff_utc=cutoff,
            agent_trace=eff_trace,
        )
        log_to_scitt = bool(args.get("log_to_scitt", True))
        raw_fcfg = args.get("filing_config")
        inst_cfg = None
        if raw_fcfg is not None:
            from .fincen_xml import load_filing_institution_config

            inst_cfg = load_filing_institution_config(raw_fcfg)
        bundle = compile_signed_bundle(
            proposal,
            ledger,
            self._signer,
            policy=ver_pol,
            include_fincen_xml=bool(args.get("include_fincen_xml", True)),
            institution=inst_cfg,
            transparency_log=self._tlog if log_to_scitt else None,
            compiled_at_utc=str(args["compiled_at_utc"]) if args.get("compiled_at_utc") else None,
        )
        # 31 U.S.C. § 5318(g)(2) tipping-off boundary: NEVER emit salts or private keys over MCP
        out: dict[str, Any] = {
            "bundle_id": bundle.bundle_id,
            "disposition": bundle.disposition,
            "classification": bundle.classification,
            "payload_digest": bundle.payload_digest,
            "ledger_digest": bundle.ledger_digest,
            "policy_digest": bundle.policy_digest,
            "field_merkle_root": bundle.field_merkle_root,
            "compiler_key_id": self._signer.key_id,
            "compiler_public_key_pem": self._signer.public_key_pem().decode("utf-8"),
            "verification": bundle.verification.to_dict(),
            "audit_receipt": bundle.audit_receipt,
            "signatures": bundle.signatures,
            "scitt_cose_receipt_b64": (
                base64.b64encode(bundle.scitt_cose_bytes).decode("ascii")
                if bundle.scitt_cose_bytes is not None
                else None
            ),
            "scitt_statement_b64": (
                base64.b64encode(bundle.scitt_statement_bytes).decode("ascii")
                if bundle.scitt_statement_bytes is not None
                else None
            ),
            "fincen_xml_present": bundle.fincen_xml_bytes is not None,
        }
        if bool(args.get("include_goaml_xml", False)) and bundle.disposition == "SAR_ESCALATION_DRAFT":
            from .goaml_xml import compile_goaml_str_xml, load_goaml_reporting_entity_config

            gcfg = load_goaml_reporting_entity_config(args["goaml_config"]) if args.get("goaml_config") else None
            gcomp = compile_goaml_str_xml(
                proposal,
                ledger,
                config=gcfg,
                narrative_text=bundle.narrative_bytes.decode("utf-8"),
            )
            out["goaml_xml_b64"] = base64.b64encode(gcomp.xml_bytes).decode("ascii")
            out["goaml_metadata"] = gcomp.to_dict()
        if bool(args.get("include_inspector_markdown", False)):
            im_meta = ledger.reconciliation.get("intake_mapping")
            im_sig = im_meta.get("signature") if isinstance(im_meta, Mapping) else None
            eff_intake_pub = (
                self._signer.public_key_pem()
                if isinstance(im_sig, Mapping) and im_sig.get("key_id") == self._signer.key_id
                else None
            )
            artifact = SealedInspectorArtifact.from_compiled_bundle(
                bundle,
                compiler_public_key_pem=self._signer.public_key_pem(),
                log_public_key_pem=self._tlog.signer.public_key_pem() if log_to_scitt else None,
                intake_public_key_pem=eff_intake_pub,
                showcase_slug=bundle.bundle_id,
                showcase_label=f"MCP Sealed Case {proposal.case_id}",
            )
            vm = build_inspector_view_model(artifact)
            out["inspector_markdown"] = render_inspector_markdown(vm)
        if idem_key is not None and idem_req_digest is not None:
            with self._seal_idempotency_lock:
                existing = self._seal_idempotency.get(idem_key)
                if existing is not None:
                    prev_digest, prev_resp = existing
                    if prev_digest != idem_req_digest:
                        raise ValueError(
                            f"IDEMPOTENCY_KEY_PAYLOAD_CONFLICT: idempotency_key '{idem_key}' was previously "
                            "committed with a different argus_seal_bundle payload"
                        )
                    replayed = dict(prev_resp)
                    replayed["idempotent_replay"] = True
                    return replayed
                self._seal_idempotency[idem_key] = (idem_req_digest, dict(out))
                self._seal_idempotency.move_to_end(idem_key)
                while len(self._seal_idempotency) > self._max_seal_idempotency_entries:
                    self._seal_idempotency.popitem(last=False)
        return out

    def _tool_replay_cohort(self, args: dict[str, Any]) -> dict[str, Any]:
        if args.get("queue_manifest") is not None:
            from .queue_completeness import (
                QueueCaseProofEntry,
                load_alert_queue_manifest,
                prove_alert_queue_completeness,
            )

            qman = load_alert_queue_manifest(dict(args["queue_manifest"]))
            raw_proofs = args.get("queue_proofs")
            if not isinstance(raw_proofs, list):
                raise ValueError("'queue_proofs' must be a JSON array when 'queue_manifest' is supplied")
            qproofs = [QueueCaseProofEntry.from_dict(dict(p)) for p in raw_proofs]
            auth_pols_raw = args.get("authorized_policy_digests")
            auth_pols = tuple(str(x) for x in auth_pols_raw) if isinstance(auth_pols_raw, list) and auth_pols_raw else None
            trust_root_obj = load_optional_trust_root(args.get("trust_root"))
            eval_time_utc = (
                str(args["trust_evaluation_time_utc"])
                if args.get("trust_evaluation_time_utc")
                else None
            )
            log_pub_raw = args.get("log_public_key_pem")
            eff_log_pub = (
                str(log_pub_raw).encode("utf-8")
                if log_pub_raw
                else (None if trust_root_obj is not None else self._tlog.signer.public_key_pem())
            )
            comp_pub_raw = args.get("compiler_public_key_pem")
            eff_comp_pub = (
                str(comp_pub_raw).encode("utf-8")
                if comp_pub_raw
                else (None if trust_root_obj is not None else self._signer.public_key_pem())
            )
            want_sign_q = bool(args.get("sign_btl", True))
            qcert = prove_alert_queue_completeness(
                qman,
                qproofs,
                log_public_key_pem=eff_log_pub,
                authorized_policy_digests=auth_pols,
                compiler_public_key_pem=eff_comp_pub,
                max_decision_latency_hours=int(args.get("max_decision_latency_hours", 720)),
                signer=self._signer if want_sign_q else None,
                trust_root=trust_root_obj,
                evaluation_time_utc=eval_time_utc,
            )
            q_out: dict[str, Any] = {
                "mode": "PROVE_ALERT_QUEUE_COMPLETENESS",
                "verified": qcert.status == "VERIFIED",
                "queue_certificate": qcert.to_dict(),
            }
            if want_sign_q:
                q_out["signer_public_key_pem"] = self._signer.public_key_pem().decode("utf-8")
            return q_out

        default_ledger: CanonicalLedger | None = None
        cases: list[HistoricalCohortCase] = []
        intake_cert_dict: dict[str, Any] | None = None

        if args.get("tms_source_text") is not None:
            ingested = ingest_external_tms_export(
                str(args["tms_source_text"]).encode("utf-8"),
                spec_or_preset=args.get("tms_preset_or_spec", "auto"),
            )
            default_ledger = ingested.ledger
            cases = ingested.cohort_cases
            intake_cert_dict = ingested.certificate.to_dict()
        else:
            if args.get("ledger") is not None:
                default_ledger = CanonicalLedger.from_dict(dict(args["ledger"]))
            if args.get("cohort_csv") is not None:
                cases = load_historical_cohort_csv(str(args["cohort_csv"]))
            elif isinstance(args.get("cases"), list):
                for raw_c in args["cases"]:
                    c = dict(raw_c)
                    cases.append(
                        HistoricalCohortCase(
                            case_id=str(c["case_id"]),
                            subject_id=str(c["subject_id"]),
                            legacy_disposition=normalize_legacy_disposition(str(c["legacy_disposition"])),
                            ledger=c.get("ledger"),
                            proposal=c.get("proposal"),
                            window_start_utc=c.get("window_start_utc"),
                            window_end_utc=c.get("window_end_utc"),
                            cited_event_ids=tuple(str(x) for x in (c.get("cited_event_ids") or ())),
                            legacy_analyst_id=c.get("legacy_analyst_id"),
                            legacy_notes=str(c.get("legacy_notes") or ""),
                        )
                    )
            else:
                raise ValueError("Provide 'tms_source_text', 'cohort_csv', or 'cases'")

        cand_pack = coerce_policy_pack(
            policy_pack=args.get("policy_pack"),
            sop_source=args.get("sop_source"),
            sop_format=args.get("sop_format"),
        )
        base_pack = coerce_policy_pack(
            policy_pack=args.get("baseline_policy_pack"),
            sop_source=args.get("baseline_sop_source"),
            sop_format=args.get("baseline_sop_format"),
        )
        if base_pack is not None:
            if cand_pack is None:
                raise ValueError("Below-the-Line comparison requires both baseline policy and candidate policy")
            from .replay import compare_cohort_policies_btl

            btl = compare_cohort_policies_btl(
                cases,
                baseline_policy_pack=base_pack,
                candidate_policy_pack=cand_pack,
                default_ledger=default_ledger,
                signer=self._signer if bool(args.get("sign_btl", True)) else None,
            )
            out: dict[str, Any] = {
                "mode": "BELOW_THE_LINE_POLICY_DIFF",
                "btl_report": btl.to_dict(),
                "signer_public_key_pem": (
                    self._signer.public_key_pem().decode("utf-8") if btl.signature is not None else None
                ),
            }
            if intake_cert_dict is not None:
                out["intake_certificate"] = intake_cert_dict
            if bool(args.get("include_workpaper_markdown", False)):
                from .ui.markdown_renderer import render_replay_workpaper_markdown

                out["workpaper_markdown"] = render_replay_workpaper_markdown(btl)
            return out

        rep = replay_historical_cohort(
            cases,
            default_ledger=default_ledger,
            policy_pack=cand_pack,
            allow_exact_policy_fallback=True,
        )
        out = {"mode": "COHORT_SHADOW_REPLAY", "replay_report": rep.to_dict()}
        if intake_cert_dict is not None:
            out["intake_certificate"] = intake_cert_dict
        if bool(args.get("include_workpaper_markdown", False)):
            from .ui.markdown_renderer import render_replay_workpaper_markdown

            out["workpaper_markdown"] = render_replay_workpaper_markdown(rep)
        return out

    def _tool_verify_travel_rule(self, args: dict[str, Any]) -> dict[str, Any]:
        cert_raw = args.get("certificate")
        records_raw = args.get("records")
        if (cert_raw is None) == (records_raw is None):
            raise ValueError("Provide exactly one of 'records' or 'certificate'")
        if cert_raw is not None:
            pub_raw = args.get("public_key_pem")
            pub_pem = str(pub_raw).encode("utf-8") if pub_raw else None
            ok, errs = verify_travel_rule_certificate(dict(cert_raw), public_key_pem=pub_pem)
            return {
                "mode": "VERIFY_CERTIFICATE",
                "verified": ok,
                "status": str(cert_raw.get("status", "UNKNOWN")),
                "certificate_digest": cert_raw.get("certificate_digest"),
                "errors": errs,
            }
        if not isinstance(records_raw, list):
            raise ValueError("'records' must be a JSON array of IVMS101 transmittal records")
        led = CanonicalLedger.from_dict(dict(args["ledger"])) if args.get("ledger") is not None else None
        prof: Any = str(args.get("regulatory_profile") or "US_FINCEN_31_CFR_1010_410F_3000")
        fx_raw = args.get("fx_rates_to_usd")
        fx_map = {str(k): str(v) for k, v in dict(fx_raw).items()} if isinstance(fx_raw, Mapping) else None
        want_sign = bool(args.get("sign", True))
        cert = audit_travel_rule_ivms101(
            records_raw,
            ledger=led,
            regulatory_profile=prof,
            fx_rates_to_usd=fx_map,
            signer=self._signer if want_sign else None,
        )
        out: dict[str, Any] = {
            "mode": "AUDIT_TRANSMITTALS",
            "verified": cert.status == "VERIFIED",
            "certificate": cert.to_dict(),
        }
        if want_sign:
            out["signer_public_key_pem"] = self._signer.public_key_pem().decode("utf-8")
        sid = str(args.get("session_id") or "").strip()
        if sid:
            tr = self.record_session_step(
                sid,
                case_id=str(args.get("case_id") or "").strip() or None,
                subject_id=str(args.get("subject_id") or "").strip() or None,
                kind="TRAVEL_RULE_AUDIT",
                status="PASSED" if cert.status == "VERIFIED" else "FAILED",
                summary=f"Travel Rule IVMS101 audit status={cert.status}",
                ledger_digest=led.ledger_digest() if led is not None else None,
                artifact_digest=cert.certificate_digest,
                violation_codes=[v.code for v in cert.violations],
            )
            if tr is not None:
                out["session_trace_digest"] = tr.trace_digest
        return out

    def _tool_disclose_314b_safe(self, args: dict[str, Any]) -> dict[str, Any]:
        exchange_raw = args.get("exchange_314b")
        proof_raw = args.get("disclosure_proof")
        reveal_raw = args.get("reveal_fields")
        mode_count = sum(int(x is not None) for x in (exchange_raw, proof_raw, reveal_raw))
        if mode_count != 1:
            raise ValueError("Provide exactly one of 'reveal_fields', 'disclosure_proof', or 'exchange_314b'")

        log_pub_raw = args.get("log_public_key_pem")
        log_pub_pem = str(log_pub_raw).encode("utf-8") if log_pub_raw else None

        if exchange_raw is not None:
            ex = dict(exchange_raw)
            ok_ex, errs_ex = verify_314b_exchange(
                ex["inquiry"],
                ex.get("response"),
                requester_cert=ex["requester_cert"],
                responder_cert=ex["responder_cert"],
                log_public_key_pem=log_pub_pem,
            )
            return {
                "mode": "VERIFY_314B_EXCHANGE",
                "verified": ok_ex,
                "errors": errs_ex,
            }

        aud: Any = str(args.get("audience") or "SECTION_314B_PARTNER")
        joint_dig = str(args["joint_sar_agreement_digest"]) if args.get("joint_sar_agreement_digest") else None

        if reveal_raw is not None:
            if not isinstance(reveal_raw, list):
                raise ValueError("'reveal_fields' must be a list of field names")
            fields_list = [str(f) for f in reveal_raw]
            try:
                validate_audience_disclosure_fields(
                    fields_list,
                    audience=aud,
                    joint_sar_agreement_digest=joint_dig,
                )
            except TippingOffViolationError as exc:
                return {
                    "mode": "AUDIENCE_POLICY_CHECK",
                    "allowed": False,
                    "audience": aud,
                    "requested_fields": fields_list,
                    "violation": str(exc),
                }
            return {
                "mode": "AUDIENCE_POLICY_CHECK",
                "allowed": True,
                "audience": aud,
                "requested_fields": fields_list,
                "violation": None,
            }

        assert proof_raw is not None
        proof_obj = SelectiveDisclosureProof.from_dict(dict(proof_raw))
        exp_root = str(args["expected_field_root"]) if args.get("expected_field_root") else None
        ok_sd, errs_sd = verify_selective_disclosure(
            proof_obj,
            expected_field_root=exp_root,
            log_public_key_pem=log_pub_pem,
            expected_audience=aud,
        )
        return {
            "mode": "VERIFY_AUDIENCE_DISCLOSURE",
            "verified": ok_sd,
            "audience": aud,
            "bundle_id": proof_obj.bundle_id,
            "field_merkle_root": proof_obj.field_merkle_root,
            "disclosed_values": {d.field_name: d.value for d in proof_obj.disclosed_fields},
            "errors": errs_sd,
        }

    def _tool_verify_federated_proof(self, args: dict[str, Any]) -> dict[str, Any]:
        dir_raw = args.get("directory_proof")
        f314_raw = args.get("federated_314b")
        sf_raw = args.get("statutory_floor_check")
        eq_raw = args.get("equivocation_proof")
        mode_count = sum(int(x is not None) for x in (dir_raw, f314_raw, sf_raw, eq_raw))
        if mode_count != 1:
            raise ValueError(
                "Provide exactly one of 'directory_proof', 'federated_314b', "
                "'statutory_floor_check', or 'equivocation_proof'"
            )

        qpol_raw = args.get("expected_quorum_policy")
        exp_pol = WitnessQuorumPolicy.from_dict(dict(qpol_raw)) if isinstance(qpol_raw, Mapping) else None
        log_pub_raw = args.get("expected_log_public_key_pem")
        exp_log_pub = str(log_pub_raw).encode("utf-8") if log_pub_raw else None
        wit_pub_raw = args.get("witness_public_key_pem")
        wit_pub = str(wit_pub_raw).encode("utf-8") if wit_pub_raw else None
        min_sz = int(args.get("min_tree_size", 0))
        max_age = int(args["max_checkpoint_age_seconds"]) if args.get("max_checkpoint_age_seconds") is not None else None

        if eq_raw is not None:
            if exp_log_pub is None:
                raise ValueError("expected_log_public_key_pem is required to verify equivocation_proof")
            ok_eq, errs_eq = verify_equivocation_proof(
                dict(eq_raw),
                log_public_key_pem=exp_log_pub,
                witness_public_key_pem=wit_pub,
            )
            return {"mode": "EQUIVOCATION_PROOF", "verified": ok_eq, "errors": errs_eq}

        if f314_raw is not None:
            if exp_pol is None or exp_log_pub is None:
                raise ValueError(
                    "expected_quorum_policy and expected_log_public_key_pem are required for federated_314b"
                )
            f314 = dict(f314_raw)
            ok_f, errs_f = verify_federated_314b_exchange(
                inquiry=f314["inquiry"],
                response=f314.get("response"),
                requester_cert=f314["requester_cert"],
                responder_cert=f314["responder_cert"],
                requester_directory_proof=f314["requester_directory_proof"],
                responder_directory_proof=f314["responder_directory_proof"],
                expected_quorum_policy=exp_pol,
                expected_log_public_key_pem=exp_log_pub,
                min_tree_size=min_sz,
                max_checkpoint_age_seconds=max_age,
            )
            return {"mode": "FEDERATED_314B_EXCHANGE", "verified": ok_f, "errors": errs_f}

        if sf_raw is not None:
            if exp_pol is None or exp_log_pub is None:
                raise ValueError(
                    "expected_quorum_policy and expected_log_public_key_pem are required for statutory_floor_check"
                )
            sfc = dict(sf_raw)
            cand_pack = BankPolicyPack.model_validate(dict(sfc["candidate_policy_pack"]))
            ok_sf, errs_sf = verify_federated_statutory_floors(
                cand_pack,
                institution_id=str(sfc["institution_id"]),
                floor_directory_proof=sfc["floor_directory_proof"],
                expected_quorum_policy=exp_pol,
                expected_log_public_key_pem=exp_log_pub,
                min_tree_size=min_sz,
            )
            return {"mode": "FEDERATED_STATUTORY_FLOORS", "verified": ok_sf, "errors": errs_sf}

        assert dir_raw is not None
        ok_dp, errs_dp = verify_federated_directory_proof(
            dict(dir_raw),
            expected_quorum_policy=exp_pol,
            expected_log_public_key_pem=exp_log_pub,
            min_tree_size=min_sz,
            max_checkpoint_age_seconds=max_age,
        )
        return {"mode": "FEDERATED_DIRECTORY_PROOF", "verified": ok_dp, "errors": errs_dp}

    def _tool_audit_agent_mandate_and_drift(self, args: dict[str, Any]) -> dict[str, Any]:
        mandate_raw = args.get("agent_mandate")
        cert_raw = args.get("mandate_certificate")
        drift_raw = args.get("drift_check")
        drift_rep_raw = args.get("drift_report")
        ps01_raw = args.get("ps01_audit")
        fc_md = args.get("forecast_registry_markdown")
        mode_count = sum(int(x is not None) for x in (mandate_raw, cert_raw, drift_raw, drift_rep_raw, ps01_raw))
        if mode_count == 0 and fc_md is not None:
            fc_audit = audit_forecast_registry(
                str(fc_md),
                as_of_utc=str(args["reference_utc"]) if args.get("reference_utc") else None,
            )
            return {
                "mode": "FORECAST_REGISTRY_AUDIT",
                "verified": fc_audit.valid and len(fc_audit.due_forecast_ids) == 0,
                "forecast_audit": fc_audit.to_dict(),
            }
        if mode_count != 1:
            raise ValueError(
                "Provide exactly one of 'agent_mandate', 'mandate_certificate', 'drift_check', "
                "'drift_report', 'ps01_audit', or standalone 'forecast_registry_markdown'"
            )

        want_sign = bool(args.get("sign", True))
        ref_utc = str(args["reference_utc"]) if args.get("reference_utc") else None

        if ps01_raw is not None:
            from .adapters.iso20022 import parse_iso20022_camt053
            from .reconciliation import audit_occ_part15_ps01_reserves

            ps = dict(ps01_raw)
            stmt = parse_iso20022_camt053(str(ps["camt053_xml"]).encode("utf-8")) if ps.get("camt053_xml") else None
            att = audit_occ_part15_ps01_reserves(
                str(ps["issuer_id"]),
                str(ps["total_outstanding_token_liabilities"]),
                list(ps.get("reserve_holdings") or ()),
                redemption_records=list(ps.get("redemption_records") or ()),
                camt053_statement=stmt,
                currency=str(ps.get("currency", "USD")),
                min_daily_liquidity_ratio=str(ps.get("min_daily_liquidity_ratio", "0.05")),
                max_tbill_maturity_days=int(ps.get("max_tbill_maturity_days", 93)),
                max_redemption_business_days=int(ps.get("max_redemption_business_days", 2)),
                reporting_period_end_utc=str(ps["reporting_period_end_utc"]) if ps.get("reporting_period_end_utc") else ref_utc,
                signer=self._signer if want_sign else None,
            )
            ps_out: dict[str, Any] = {
                "mode": "OCC_FORM_PS01_AUDIT",
                "verified": att.status == "COMPLIANT",
                "ps01_attestation": att.to_dict(),
            }
            if want_sign:
                ps_out["signer_public_key_pem"] = self._signer.public_key_pem().decode("utf-8")
            return ps_out

        if cert_raw is not None:
            pub_raw = args.get("public_key_pem")
            pub_pem = str(pub_raw).encode("utf-8") if pub_raw else None
            ok_c, errs_c = verify_agent_mandate_certificate(dict(cert_raw), public_key_pem=pub_pem)
            return {
                "mode": "VERIFY_AGENT_MANDATE_CERTIFICATE",
                "verified": ok_c,
                "status": str(cert_raw.get("status", "UNKNOWN")),
                "certificate_digest": cert_raw.get("certificate_digest"),
                "errors": errs_c,
            }

        if drift_rep_raw is not None:
            pub_raw = args.get("public_key_pem")
            pub_pem = str(pub_raw).encode("utf-8") if pub_raw else None
            ok_dr, errs_dr = verify_operational_drift_report(dict(drift_rep_raw), public_key_pem=pub_pem)
            return {
                "mode": "VERIFY_OPERATIONAL_DRIFT_REPORT",
                "verified": ok_dr,
                "status": str(drift_rep_raw.get("status", "UNKNOWN")),
                "report_digest": drift_rep_raw.get("report_digest"),
                "errors": errs_dr,
            }

        if mandate_raw is not None:
            if args.get("ledger") is None:
                raise ValueError("'ledger' is required when auditing 'agent_mandate'")
            del_pub_raw = args.get("delegator_public_key_pem") or args.get("public_key_pem")
            if not del_pub_raw:
                raise ValueError("'delegator_public_key_pem' is required when auditing 'agent_mandate'")
            led = CanonicalLedger.from_dict(dict(args["ledger"]))
            fx_raw = args.get("fx_rates_to_usd")
            fx_map = {str(k): str(v) for k, v in dict(fx_raw).items()} if isinstance(fx_raw, Mapping) else None
            cert = audit_agent_payment_mandate(
                dict(mandate_raw),
                led,
                delegator_public_key_pem=str(del_pub_raw).encode("utf-8"),
                fx_rates_to_usd=fx_map,
                auditor_signer=self._signer if want_sign else None,
                audited_at_utc=ref_utc,
            )
            out: dict[str, Any] = {
                "mode": "AUDIT_AGENT_MANDATE",
                "verified": cert.status == "VERIFIED",
                "certificate": cert.to_dict(),
            }
            if want_sign:
                out["signer_public_key_pem"] = self._signer.public_key_pem().decode("utf-8")
            sid = str(args.get("session_id") or "").strip()
            if sid:
                tr = self.record_session_step(
                    sid,
                    case_id=str(args.get("case_id") or "").strip() or None,
                    subject_id=str(args.get("subject_id") or "").strip() or None,
                    kind="KYA_MANDATE_AUDIT",
                    status="PASSED" if cert.status == "VERIFIED" else "FAILED",
                    summary=f"KYA mandate audit status={cert.status}",
                    ledger_digest=led.ledger_digest(),
                    artifact_digest=cert.certificate_digest,
                    violation_codes=[v.code for v in cert.violations],
                )
                if tr is not None:
                    out["session_trace_digest"] = tr.trace_digest
            return out

        assert drift_raw is not None
        dc = dict(drift_raw)
        led_raw = dc.get("ledger") if dc.get("ledger") is not None else args.get("ledger")
        if not isinstance(led_raw, Mapping):
            raise ValueError("'drift_check' requires 'ledger' CanonicalLedger object")
        led = CanonicalLedger.from_dict(dict(led_raw))
        base_raw = dc.get("baseline_ledger") if dc.get("baseline_ledger") is not None else args.get("baseline_ledger")
        base_led = CanonicalLedger.from_dict(dict(base_raw)) if isinstance(base_raw, Mapping) else None
        pack_raw = dc.get("policy_pack") if dc.get("policy_pack") is not None else args.get("policy_pack")
        pack = BankPolicyPack.model_validate(dict(pack_raw)) if isinstance(pack_raw, Mapping) else None
        from decimal import Decimal

        rep = evaluate_operational_drift(
            led,
            policy_pack=pack,
            baseline_ledger=base_led,
            threshold_usd=Decimal(str(dc.get("threshold_usd", "10000"))),
            min_sample_size=int(dc.get("min_sample_size", 10)),
            max_near_miss_share=Decimal(str(dc.get("max_near_miss_share", "0.35"))),
            psi_alert_threshold=Decimal(str(dc.get("psi_alert_threshold", "0.25"))),
            max_fx_divergence_ratio=Decimal(str(dc.get("max_fx_divergence_ratio", "0.05"))),
            max_stablecoin_depeg_ratio=Decimal(str(dc.get("max_stablecoin_depeg_ratio", "0.02"))),
            mlro_override_count=int(dc["mlro_override_count"]) if dc.get("mlro_override_count") is not None else None,
            total_reviewed_cases=int(dc["total_reviewed_cases"]) if dc.get("total_reviewed_cases") is not None else None,
            max_override_rate=Decimal(str(dc.get("max_override_rate", "0.15"))),
            forecasts_source=str(dc["forecast_registry_markdown"]) if dc.get("forecast_registry_markdown") is not None else (str(fc_md) if fc_md is not None else None),
            evaluated_at_utc=str(dc["evaluated_at_utc"]) if dc.get("evaluated_at_utc") else ref_utc,
            signer=self._signer if want_sign else None,
        )
        out_dr: dict[str, Any] = {
            "mode": "OPERATIONAL_DRIFT_CHECK",
            "verified": rep.status == "NOMINAL",
            "drift_report": rep.to_dict(),
        }
        raw_peers = args.get("peer_directory_proofs")
        if raw_peers:
            from .drift import evaluate_federated_drift_consensus
            from .federation import WitnessQuorumPolicy

            qpol_raw = args.get("expected_quorum_policy")
            lpub_raw = args.get("expected_log_public_key_pem")
            local_inst = str(args.get("local_institution_id") or "").strip()
            if not isinstance(qpol_raw, Mapping) or not lpub_raw or not local_inst:
                raise ValueError(
                    "Federated drift consensus requires 'local_institution_id', 'expected_quorum_policy', and 'expected_log_public_key_pem'"
                )
            cons = evaluate_federated_drift_consensus(
                rep,
                list(raw_peers),
                local_institution_id=local_inst,
                expected_quorum_policy=WitnessQuorumPolicy.from_dict(dict(qpol_raw)),
                expected_log_public_key_pem=str(lpub_raw).encode("utf-8"),
                min_peer_institutions=int(args.get("min_peer_institutions", 3)),
                signer=self._signer if want_sign else None,
                evaluated_at_utc=ref_utc,
            )
            out_dr["federated_drift_consensus"] = cons.to_dict()
        if want_sign:
            out_dr["signer_public_key_pem"] = self._signer.public_key_pem().decode("utf-8")
        return out_dr

    def handle_jsonrpc_message(self, raw_message: str | bytes | Mapping[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 MCP message. Returns response dict, or `None` for notifications."""
        req_id: str | int | None = None
        try:
            msg: Any = (
                parse_mcp_json_strict(raw_message)
                if isinstance(raw_message, (str, bytes))
                else raw_message
            )
            if not isinstance(msg, Mapping):
                raise MCPProtocolError(-32600, "JSON-RPC request must be a JSON object")
            _reject_python_floats(msg, "$")

            has_id = "id" in msg
            raw_id = msg.get("id")
            if has_id:
                if isinstance(raw_id, bool) or (raw_id is not None and not isinstance(raw_id, (str, int))):
                    raise MCPProtocolError(-32600, "JSON-RPC 'id' must be string, integer, or null")
                req_id = raw_id

            if msg.get("jsonrpc") != "2.0":
                raise MCPProtocolError(-32600, "JSON-RPC 'jsonrpc' field must be '2.0'")
            method = msg.get("method")
            if not isinstance(method, str) or not method.strip():
                raise MCPProtocolError(-32600, "JSON-RPC 'method' must be a non-empty string")
            params = msg.get("params")
            if params is None:
                params_map: Mapping[str, Any] = {}
            elif isinstance(params, Mapping):
                params_map = params
            else:
                raise MCPProtocolError(-32602, "JSON-RPC 'params' must be an object")

            # Notifications produce zero response
            if method.startswith("notifications/") or not has_id:
                return None

            if method == "initialize":
                req_ver = str(params_map.get("protocolVersion") or MCP_PROTOCOL_VERSION)
                chosen_ver = (
                    req_ver if req_ver in SUPPORTED_MCP_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
                )
                result: dict[str, Any] = {
                    "protocolVersion": chosen_ver,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": MCP_SERVER_NAME,
                        "version": MCP_SERVER_VERSION,
                        "verifierVersion": VERIFIER_VERSION,
                        "toolManifestDigest": compute_mcp_tool_manifest_digest(),
                        "signerKeyId": self._signer.key_id,
                    },
                    "instructions": (
                        "argus-verify deterministic AML/BSA verification firewall (zero runtime LLMs). "
                        "Encode all monetary values as exact plain decimal strings (binary floats are rejected). "
                        "Prefer structural ClaimIRSubmission on argus_verify_investigation and use returned "
                        "repair_feedback directives to self-repair failed claims before calling argus_seal_bundle."
                    ),
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.list_tools()}
            elif method == "tools/call":
                tool_name = params_map.get("name")
                if not isinstance(tool_name, str) or not tool_name.strip():
                    raise MCPProtocolError(-32602, "tools/call requires non-empty string 'name'")
                tool_args = params_map.get("arguments")
                if tool_args is None:
                    tool_args_map: Mapping[str, Any] = {}
                elif isinstance(tool_args, Mapping):
                    tool_args_map = tool_args
                else:
                    raise MCPProtocolError(-32602, "tools/call 'arguments' must be a JSON object")
                payload, is_error = self.call_tool(tool_name, tool_args_map)
                raw_text_out = json.dumps(payload, sort_keys=True, separators=(",", ":"))
                if self._spotlight_output:
                    nonce = generate_spotlighting_nonce()
                    content_text = (
                        f"DATA_PLANE_CAPABILITY=PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS\n"
                        f"{spotlight_untrusted_text(raw_text_out, nonce=nonce)}"
                    )
                else:
                    content_text = raw_text_out
                result = {
                    "content": [
                        {
                            "type": "text",
                            "text": content_text,
                        }
                    ],
                    "structuredContent": payload,
                    "isError": is_error,
                }
            elif method == "resources/list":
                result = {"resources": self.list_resources()}
            elif method == "resources/read":
                uri = params_map.get("uri")
                if not isinstance(uri, str) or not uri.strip():
                    raise MCPProtocolError(-32602, "resources/read requires non-empty string 'uri'")
                result = self.read_resource(uri)
            else:
                raise MCPProtocolError(-32601, f"Method not found: {method!r}")

            _assert_zero_salts_and_keys(result, f"jsonrpc.{method}")
            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except MCPProtocolError as exc:
            err_body: dict[str, Any] = {"code": exc.code, "message": exc.message}
            if exc.data is not None:
                err_body["data"] = exc.data
            return {"jsonrpc": "2.0", "id": req_id, "error": err_body}


def dispatch_agent_tool_call(
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    server: ArgusMCPServer | None = None,
    signer: AnySigner | None = None,
    allow_filesystem_paths: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Dispatch an in-process OpenAI / Anthropic / Gemini / LangGraph tool call deterministically."""
    srv = (
        server
        if server is not None
        else ArgusMCPServer(signer=signer, allow_filesystem_paths=allow_filesystem_paths)
    )
    return srv.call_tool(tool_name, arguments)


def _read_next_stdio_frame(in_stream: BinaryIO, *, max_bytes: int = MAX_MCP_MESSAGE_BYTES) -> tuple[bytes | None, bool]:
    """Read next MCP stdio message supporting both NDJSON lines and `Content-Length:` LSP framing.

    Returns `(raw_payload_bytes, used_content_length_framing)` or `(None, False)` on clean EOF.
    """
    while True:
        first_line = in_stream.readline(max_bytes + 1)
        if not first_line:
            return None, False
        if len(first_line) > max_bytes:
            raise MCPProtocolError(-32600, f"MCP stdio line exceeds maximum frame size ({max_bytes} bytes)")
        stripped = first_line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            raw_len = stripped.split(b":", 1)[1].strip()
            if not raw_len.isdigit():
                raise MCPProtocolError(-32700, "Malformed Content-Length header")
            content_len = int(raw_len)
            if content_len <= 0 or content_len > max_bytes:
                raise MCPProtocolError(-32600, f"Content-Length {content_len} outside [1, {max_bytes}]")
            # Consume remaining headers until blank line
            header_count = 0
            while True:
                hdr = in_stream.readline(4096)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
                header_count += 1
                if header_count > 32:
                    raise MCPProtocolError(-32600, "Too many MCP framing headers")
            body = in_stream.read(content_len)
            if len(body) != content_len:
                raise MCPProtocolError(-32700, "Truncated MCP Content-Length frame")
            return body, True
        return stripped, False


def _write_stdio_frame(out_stream: BinaryIO, response: Mapping[str, Any], *, content_length_framed: bool) -> None:
    payload = json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if content_length_framed:
        header = f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii")
        out_stream.write(header + payload)
    else:
        out_stream.write(payload + b"\n")
    out_stream.flush()


def run_mcp_stdio_server(
    server: ArgusMCPServer | None = None,
    *,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
    allow_filesystem_paths: bool = False,
) -> int:
    """Run the air-gapped JSON-RPC 2.0 MCP server loop over stdin/stdout (zero stdout pollution)."""
    srv = server if server is not None else ArgusMCPServer(allow_filesystem_paths=allow_filesystem_paths)
    inp: BinaryIO = in_stream if in_stream is not None else sys.stdin.buffer
    outp: BinaryIO = out_stream if out_stream is not None else sys.stdout.buffer

    # Redirect any stray Python stdout prints strictly to stderr so wire JSON-RPC stays uncorrupted
    stderr_redirect = io.StringIO()
    with contextlib.redirect_stdout(stderr_redirect):
        while True:
            try:
                raw_msg, framed = _read_next_stdio_frame(inp)
            except MCPProtocolError as exc:
                _write_stdio_frame(
                    outp,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": exc.code, "message": exc.message}},
                    content_length_framed=False,
                )
                continue
            if raw_msg is None:
                break
            resp = srv.handle_jsonrpc_message(raw_msg)
            if resp is not None:
                _write_stdio_frame(outp, resp, content_length_framed=framed)
    return 0


def list_mcp_tool_names() -> Sequence[str]:
    """Return sorted canonical names of all registered MCP verification firewall tools."""
    return tuple(t["name"] for t in _mcp_tool_definitions())
