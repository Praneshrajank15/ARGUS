"""argus-verify: Proof-Carrying Financial Compliance Verification Protocol (v2.0 Layer-4 SDK).

Primary 5-line Python SDK (PEP 562 lazy-loaded, <60 ms cold import):
    import argus_verify

    cert   = argus_verify.audit_sql("SELECT * FROM transactions", warehouse_path)
    policy = argus_verify.compile_policy("bank_sop.yaml")
    report = argus_verify.verify(ledger, proposal, policy=policy.pack)
    bundle = argus_verify.seal(ledger, proposal, policy=policy.pack, out_path="case.zip")
    diff   = argus_verify.replay(cohort_csv_path, ledger=ledger, policy=policy.pack)

All advanced protocol classes, functions, and domain constants remain 100% importable
from `argus_verify` on demand via PEP 562 `__getattr__` with full `mypy --strict` typing.
"""
from __future__ import annotations

import sys as _sys
from typing import TYPE_CHECKING, Any

_PRE_IMPORT_SUBMODULES: frozenset[str] = frozenset(
    m for m in _sys.modules if m.startswith("argus_verify.")
)

# PEP 562 lazy module boundary: do NOT add eager submodule imports here.

__version__ = "1.1.0"

if TYPE_CHECKING:
    import sqlite3
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from .adapters.amlworld import (
        ALL_AMLWORLD_TOPOLOGIES as ALL_AMLWORLD_TOPOLOGIES,
    )
    from .adapters.amlworld import (
        AMLWorldCase as AMLWorldCase,
    )
    from .adapters.amlworld import (
        AMLWorldPattern as AMLWorldPattern,
    )
    from .adapters.amlworld import (
        StreamingExtractionResult as StreamingExtractionResult,
    )
    from .adapters.amlworld import (
        StreamingExtractionStats as StreamingExtractionStats,
    )
    from .adapters.amlworld import (
        generate_synthetic_amlworld_suite as generate_synthetic_amlworld_suite,
    )
    from .adapters.amlworld import (
        load_amlworld_dataset as load_amlworld_dataset,
    )
    from .adapters.amlworld import (
        stream_extract_amlworld_cases as stream_extract_amlworld_cases,
    )
    from .adapters.csv_intake import (
        load_canonical_csv_bytes as load_canonical_csv_bytes,
    )
    from .adapters.csv_intake import (
        load_canonical_csv_dir as load_canonical_csv_dir,
    )
    from .adapters.iso20022 import (
        Camt029Resolution as Camt029Resolution,
    )
    from .adapters.iso20022 import (
        Camt029ResolutionBatch as Camt029ResolutionBatch,
    )
    from .adapters.iso20022 import (
        Camt053Entry as Camt053Entry,
    )
    from .adapters.iso20022 import (
        Camt053Statement as Camt053Statement,
    )
    from .adapters.iso20022 import (
        Camt056RecallBatch as Camt056RecallBatch,
    )
    from .adapters.iso20022 import (
        Camt056RecallRequest as Camt056RecallRequest,
    )
    from .adapters.iso20022 import (
        ISO20022Error as ISO20022Error,
    )
    from .adapters.iso20022 import (
        Pacs002StatusBatch as Pacs002StatusBatch,
    )
    from .adapters.iso20022 import (
        Pacs002StatusEntry as Pacs002StatusEntry,
    )
    from .adapters.iso20022 import (
        Pacs004Batch as Pacs004Batch,
    )
    from .adapters.iso20022 import (
        Pacs004Return as Pacs004Return,
    )
    from .adapters.iso20022 import (
        parse_iso20022_camt029 as parse_iso20022_camt029,
    )
    from .adapters.iso20022 import (
        parse_iso20022_camt053 as parse_iso20022_camt053,
    )
    from .adapters.iso20022 import (
        parse_iso20022_camt056 as parse_iso20022_camt056,
    )
    from .adapters.iso20022 import (
        parse_iso20022_pacs002 as parse_iso20022_pacs002,
    )
    from .adapters.iso20022 import (
        parse_iso20022_pacs004 as parse_iso20022_pacs004,
    )
    from .adapters.iso20022 import (
        parse_iso20022_pacs008 as parse_iso20022_pacs008,
    )
    from .adapters.tms_intake import (
        INTAKE_MAPPING_DIGEST_DOMAIN as INTAKE_MAPPING_DIGEST_DOMAIN,
    )
    from .adapters.tms_intake import (
        INTAKE_MAPPING_SIG_DOMAIN as INTAKE_MAPPING_SIG_DOMAIN,
    )
    from .adapters.tms_intake import (
        INTAKE_MAPPING_VERSION as INTAKE_MAPPING_VERSION,
    )
    from .adapters.tms_intake import (
        TMS_PRESET_NAMES as TMS_PRESET_NAMES,
    )
    from .adapters.tms_intake import (
        TMS_PRESETS as TMS_PRESETS,
    )
    from .adapters.tms_intake import (
        IntakeMappingCertificate as IntakeMappingCertificate,
    )
    from .adapters.tms_intake import (
        TMSIntakeError as TMSIntakeError,
    )
    from .adapters.tms_intake import (
        TMSIntakeResult as TMSIntakeResult,
    )
    from .adapters.tms_intake import (
        TMSMappingSpec as TMSMappingSpec,
    )
    from .adapters.tms_intake import (
        detect_tms_preset as detect_tms_preset,
    )
    from .adapters.tms_intake import (
        ingest_external_tms_export as ingest_external_tms_export,
    )
    from .adapters.tms_intake import (
        load_tms_mapping_spec as load_tms_mapping_spec,
    )
    from .adapters.tms_intake import (
        verify_intake_mapping_certificate as verify_intake_mapping_certificate,
    )
    from .bundle import (
        ALLOWED_BUNDLE_MEMBERS as ALLOWED_BUNDLE_MEMBERS,
    )
    from .bundle import (
        BUNDLE_QUORUM_DOMAIN as BUNDLE_QUORUM_DOMAIN,
    )
    from .bundle import (
        BUNDLE_SPEC_VERSION as BUNDLE_SPEC_VERSION,
    )
    from .bundle import (
        FIXED_ZIP_DATE_TIME as FIXED_ZIP_DATE_TIME,
    )
    from .bundle import (
        MAX_BUNDLE_COMPRESSION_RATIO as MAX_BUNDLE_COMPRESSION_RATIO,
    )
    from .bundle import (
        MAX_BUNDLE_UNCOMPRESSED_BYTES as MAX_BUNDLE_UNCOMPRESSED_BYTES,
    )
    from .bundle import (
        BundleError as BundleError,
    )
    from .bundle import (
        BundleSecurityError as BundleSecurityError,
    )
    from .bundle import (
        CompiledBundle as CompiledBundle,
    )
    from .bundle import (
        OfflineAuditReport as OfflineAuditReport,
    )
    from .bundle import (
        ReviewerIndependenceError as ReviewerIndependenceError,
    )
    from .bundle import (
        SignedApproval as SignedApproval,
    )
    from .bundle import (
        StaleEvidenceError as StaleEvidenceError,
    )
    from .bundle import (
        VerificationFailedError as VerificationFailedError,
    )
    from .bundle import (
        add_approval_to_bundle_zip as add_approval_to_bundle_zip,
    )
    from .bundle import (
        build_bundle_quorum_bytes as build_bundle_quorum_bytes,
    )
    from .bundle import (
        compile_signed_bundle as compile_signed_bundle,
    )
    from .bundle import (
        compute_bundle_payload_digest as compute_bundle_payload_digest,
    )
    from .bundle import (
        export_salt_redacted_bundle_zip as export_salt_redacted_bundle_zip,
    )
    from .bundle import (
        extract_verified_fincen_xml as extract_verified_fincen_xml,
    )
    from .bundle import (
        extract_verified_goaml_xml as extract_verified_goaml_xml,
    )
    from .bundle import (
        read_hardened_bundle_zip as read_hardened_bundle_zip,
    )
    from .bundle import (
        resolve_typed_holes_and_reseal as resolve_typed_holes_and_reseal,
    )
    from .bundle import (
        sign_approval_envelope as sign_approval_envelope,
    )
    from .bundle import (
        verify_bundle_files as verify_bundle_files,
    )
    from .bundle import (
        verify_bundle_zip as verify_bundle_zip,
    )
    from .bundle import (
        write_bundle_zip as write_bundle_zip,
    )
    from .canary import (
        CANARY_REPORT_DOMAIN as CANARY_REPORT_DOMAIN,
    )
    from .canary import (
        CANARY_REPORT_VERSION as CANARY_REPORT_VERSION,
    )
    from .canary import (
        CanaryCaseResult as CanaryCaseResult,
    )
    from .canary import (
        CanaryEvaluationReport as CanaryEvaluationReport,
    )
    from .canary import (
        CanarySliceSummary as CanarySliceSummary,
    )
    from .canary import (
        run_canary_evaluation as run_canary_evaluation,
    )
    from .canary import (
        wilson_score_interval as wilson_score_interval,
    )
    from .canonical import (
        CanonicalError as CanonicalError,
    )
    from .canonical import (
        canonical_digest as canonical_digest,
    )
    from .canonical import (
        canonical_json as canonical_json,
    )
    from .canonical import (
        decimal_string as decimal_string,
    )
    from .canonical import (
        domain_sha256 as domain_sha256,
    )
    from .canonical import (
        exact_sum as exact_sum,
    )
    from .canonical import (
        exact_sum_strings as exact_sum_strings,
    )
    from .canonical import (
        parse_positive_money as parse_positive_money,
    )
    from .canonical import (
        parse_utc_timestamp as parse_utc_timestamp,
    )
    from .canonical import (
        sha256_hex as sha256_hex,
    )
    from .canonical import (
        uuid7 as uuid7,
    )
    from .canonical import (
        uuid7_from_digest as uuid7_from_digest,
    )
    from .claim_ir import (
        CLAIM_IR_AST_DOMAIN as CLAIM_IR_AST_DOMAIN,
    )
    from .claim_ir import (
        CLAIM_IR_COMPILER_VERSION as CLAIM_IR_COMPILER_VERSION,
    )
    from .claim_ir import (
        CLAIM_IR_PROOF_DOMAIN as CLAIM_IR_PROOF_DOMAIN,
    )
    from .claim_ir import (
        EXCLUSION_REASON_CODES as EXCLUSION_REASON_CODES,
    )
    from .claim_ir import (
        QUALITATIVE_OVERRIDE_HOLE_KINDS as QUALITATIVE_OVERRIDE_HOLE_KINDS,
    )
    from .claim_ir import (
        AggregateMetricBinding as AggregateMetricBinding,
    )
    from .claim_ir import (
        ClaimIR as ClaimIR,
    )
    from .claim_ir import (
        ClaimIRCompilationProof as ClaimIRCompilationProof,
    )
    from .claim_ir import (
        ClaimIRError as ClaimIRError,
    )
    from .claim_ir import (
        ClearanceRefutedError as ClearanceRefutedError,
    )
    from .claim_ir import (
        EventLegBinding as EventLegBinding,
    )
    from .claim_ir import (
        ExclusionReasonCode as ExclusionReasonCode,
    )
    from .claim_ir import (
        FlowChainBinding as FlowChainBinding,
    )
    from .claim_ir import (
        NoThresholdBreachBinding as NoThresholdBreachBinding,
    )
    from .claim_ir import (
        ReversalClearanceBinding as ReversalClearanceBinding,
    )
    from .claim_ir import (
        StructuredExclusion as StructuredExclusion,
    )
    from .claim_ir import (
        TemporalOwnershipBinding as TemporalOwnershipBinding,
    )
    from .claim_ir import (
        TypedHole as TypedHole,
    )
    from .claim_ir import (
        TypedHoleKind as TypedHoleKind,
    )
    from .claim_ir import (
        build_claim_ir_json_schema as build_claim_ir_json_schema,
    )
    from .claim_ir import (
        compile_claim_ir_submission_to_proposal as compile_claim_ir_submission_to_proposal,
    )
    from .claim_ir import (
        compile_claim_ir_to_claims as compile_claim_ir_to_claims,
    )
    from .claim_ir import (
        compile_claim_ir_to_proposal as compile_claim_ir_to_proposal,
    )
    from .claim_ir import (
        compile_claim_ir_to_sections as compile_claim_ir_to_sections,
    )
    from .claim_ir import (
        compile_faq4_no_sar_clearance as compile_faq4_no_sar_clearance,
    )
    from .claim_ir import (
        compute_claim_ir_compilation_proof as compute_claim_ir_compilation_proof,
    )
    from .claim_ir import (
        validate_exclusion_explanation as validate_exclusion_explanation,
    )
    from .claim_ir import (
        verify_claim_ir_compilation_proof as verify_claim_ir_compilation_proof,
    )
    from .completeness import (
        DEFAULT_FX_RATES_TO_USD as DEFAULT_FX_RATES_TO_USD,
    )
    from .completeness import (
        CompletenessPolicy as CompletenessPolicy,
    )
    from .completeness import (
        CompletenessReport as CompletenessReport,
    )
    from .completeness import (
        CounterfactualPolicy as CounterfactualPolicy,
    )
    from .completeness import (
        LayeringSearchResult as LayeringSearchResult,
    )
    from .completeness import (
        check_material_completeness as check_material_completeness,
    )
    from .completeness import (
        convert_amount_to_usd_exact as convert_amount_to_usd_exact,
    )
    from .completeness import (
        resolve_subject_accounts as resolve_subject_accounts,
    )
    from .completeness import (
        verify_disposition_claims_and_counterfactuals as verify_disposition_claims_and_counterfactuals,
    )
    from .cose_scitt import (
        COSE_ALG_EDDSA as COSE_ALG_EDDSA,
    )
    from .cose_scitt import (
        COSE_ALG_ML_DSA_65 as COSE_ALG_ML_DSA_65,
    )
    from .cose_scitt import (
        COSE_HDR_CONTENT_TYPE as COSE_HDR_CONTENT_TYPE,
    )
    from .cose_scitt import (
        COSE_HDR_CRIT as COSE_HDR_CRIT,
    )
    from .cose_scitt import (
        COSE_HDR_RECEIPTS as COSE_HDR_RECEIPTS,
    )
    from .cose_scitt import (
        COSE_SIGN1_TAG as COSE_SIGN1_TAG,
    )
    from .cose_scitt import (
        VDS_RFC9162_SHA256 as VDS_RFC9162_SHA256,
    )
    from .cose_scitt import (
        CborError as CborError,
    )
    from .cose_scitt import (
        CborTag as CborTag,
    )
    from .cose_scitt import (
        cbor_dumps as cbor_dumps,
    )
    from .cose_scitt import (
        cbor_loads as cbor_loads,
    )
    from .cose_scitt import (
        encode_cose_consistency_receipt as encode_cose_consistency_receipt,
    )
    from .cose_scitt import (
        encode_cose_inclusion_receipt as encode_cose_inclusion_receipt,
    )
    from .cose_scitt import (
        encode_cose_sign1 as encode_cose_sign1,
    )
    from .cose_scitt import (
        encode_scitt_transparent_statement as encode_scitt_transparent_statement,
    )
    from .cose_scitt import (
        inspect_cose_algorithm as inspect_cose_algorithm,
    )
    from .cose_scitt import (
        inspect_cose_inclusion_metadata as inspect_cose_inclusion_metadata,
    )
    from .cose_scitt import (
        verify_cose_consistency_receipt as verify_cose_consistency_receipt,
    )
    from .cose_scitt import (
        verify_cose_inclusion_receipt as verify_cose_inclusion_receipt,
    )
    from .cose_scitt import (
        verify_cose_sign1 as verify_cose_sign1,
    )
    from .cose_scitt import (
        verify_scitt_transparent_statement as verify_scitt_transparent_statement,
    )
    from .crypto import (
        APPROVAL_SIG_DOMAIN as APPROVAL_SIG_DOMAIN,
    )
    from .crypto import (
        BUNDLE_SIG_DOMAIN as BUNDLE_SIG_DOMAIN,
    )
    from .crypto import (
        HYBRID_PQC_ALGORITHM as HYBRID_PQC_ALGORITHM,
    )
    from .crypto import (
        HYBRID_PQC_PROTOCOL_PREFIX as HYBRID_PQC_PROTOCOL_PREFIX,
    )
    from .crypto import (
        MLDSA65_SIGNATURE_BYTES as MLDSA65_SIGNATURE_BYTES,
    )
    from .crypto import (
        RECEIPT_SIG_DOMAIN as RECEIPT_SIG_DOMAIN,
    )
    from .crypto import (
        RELEASE_PROVENANCE_SIG_DOMAIN as RELEASE_PROVENANCE_SIG_DOMAIN,
    )
    from .crypto import (
        AnySigner as AnySigner,
    )
    from .crypto import (
        CryptoError as CryptoError,
    )
    from .crypto import (
        Ed25519Signer as Ed25519Signer,
    )
    from .crypto import (
        HybridEd25519MLDSA65Signer as HybridEd25519MLDSA65Signer,
    )
    from .crypto import (
        HybridSignatureEnvelope as HybridSignatureEnvelope,
    )
    from .crypto import (
        HybridSigner as HybridSigner,
    )
    from .crypto import (
        SignatureEnvelope as SignatureEnvelope,
    )
    from .crypto import (
        Signer as Signer,
    )
    from .crypto import (
        compute_hybrid_key_id as compute_hybrid_key_id,
    )
    from .crypto import (
        compute_key_id as compute_key_id,
    )
    from .crypto import (
        compute_mldsa65_key_id as compute_mldsa65_key_id,
    )
    from .crypto import (
        extract_cose_public_keys as extract_cose_public_keys,
    )
    from .crypto import (
        has_mldsa65_public_key as has_mldsa65_public_key,
    )
    from .crypto import (
        is_mldsa65_available as is_mldsa65_available,
    )
    from .crypto import (
        load_any_signer_from_private_pem as load_any_signer_from_private_pem,
    )
    from .crypto import (
        parse_public_key_pem_bundle as parse_public_key_pem_bundle,
    )
    from .crypto import (
        serialize_signature_envelope as serialize_signature_envelope,
    )
    from .crypto import (
        validate_signature_envelope_structure as validate_signature_envelope_structure,
    )
    from .crypto import (
        verify_any_signature_envelope as verify_any_signature_envelope,
    )
    from .crypto import (
        verify_ed25519_raw_bytes as verify_ed25519_raw_bytes,
    )
    from .crypto import (
        verify_ed25519_signature as verify_ed25519_signature,
    )
    from .crypto import (
        verify_hybrid_ed25519_mldsa65_signature as verify_hybrid_ed25519_mldsa65_signature,
    )
    from .crypto import (
        verify_mldsa65_raw_bytes as verify_mldsa65_raw_bytes,
    )
    from .demo import (
        DemoIntegrityError as DemoIntegrityError,
    )
    from .demo import (
        DemoReport as DemoReport,
    )
    from .demo import (
        materialize_starter_workspace as materialize_starter_workspace,
    )
    from .demo import (
        run_demo as run_demo,
    )
    from .dossier import (
        MRM_DOSSIER_DOMAIN as MRM_DOSSIER_DOMAIN,
    )
    from .dossier import (
        MRM_DOSSIER_SIG_DOMAIN as MRM_DOSSIER_SIG_DOMAIN,
    )
    from .dossier import (
        MRM_DOSSIER_VERSION as MRM_DOSSIER_VERSION,
    )
    from .dossier import (
        DossierArtifactRecord as DossierArtifactRecord,
    )
    from .dossier import (
        DossierAudience as DossierAudience,
    )
    from .dossier import (
        DossierError as DossierError,
    )
    from .dossier import (
        MRMExaminationDossier as MRMExaminationDossier,
    )
    from .dossier import (
        compile_mrm_examination_dossier as compile_mrm_examination_dossier,
    )
    from .dossier import (
        export_mrm_examination_dossier as export_mrm_examination_dossier,
    )
    from .dossier import (
        render_dossier_index_html as render_dossier_index_html,
    )
    from .dossier import (
        render_dossier_index_markdown as render_dossier_index_markdown,
    )
    from .dossier import (
        verify_mrm_examination_dossier as verify_mrm_examination_dossier,
    )
    from .drift import (
        DRIFT_REPORT_DOMAIN as DRIFT_REPORT_DOMAIN,
    )
    from .drift import (
        DRIFT_REPORT_SIG_DOMAIN as DRIFT_REPORT_SIG_DOMAIN,
    )
    from .drift import (
        DRIFT_REPORT_VERSION as DRIFT_REPORT_VERSION,
    )
    from .drift import (
        FEDERATED_DRIFT_CONSENSUS_DOMAIN as FEDERATED_DRIFT_CONSENSUS_DOMAIN,
    )
    from .drift import (
        FEDERATED_DRIFT_CONSENSUS_SIG_DOMAIN as FEDERATED_DRIFT_CONSENSUS_SIG_DOMAIN,
    )
    from .drift import (
        FEDERATED_DRIFT_CONSENSUS_VERSION as FEDERATED_DRIFT_CONSENSUS_VERSION,
    )
    from .drift import (
        DriftSignal as DriftSignal,
    )
    from .drift import (
        FederatedConsensusRegime as FederatedConsensusRegime,
    )
    from .drift import (
        FederatedDriftConsensusReport as FederatedDriftConsensusReport,
    )
    from .drift import (
        ForecastEntry as ForecastEntry,
    )
    from .drift import (
        ForecastRegistryAudit as ForecastRegistryAudit,
    )
    from .drift import (
        OperationalDriftReport as OperationalDriftReport,
    )
    from .drift import (
        audit_forecast_registry as audit_forecast_registry,
    )
    from .drift import (
        compute_psi_and_jsd as compute_psi_and_jsd,
    )
    from .drift import (
        evaluate_federated_drift_consensus as evaluate_federated_drift_consensus,
    )
    from .drift import (
        evaluate_operational_drift as evaluate_operational_drift,
    )
    from .drift import (
        load_default_forecasts_path as load_default_forecasts_path,
    )
    from .drift import (
        validate_forecasts_markdown_text as validate_forecasts_markdown_text,
    )
    from .drift import (
        verify_federated_drift_consensus_report as verify_federated_drift_consensus_report,
    )
    from .drift import (
        verify_operational_drift_report as verify_operational_drift_report,
    )
    from .federation import (
        C2SP_TILES_MANIFEST_DOMAIN as C2SP_TILES_MANIFEST_DOMAIN,
    )
    from .federation import (
        DEFAULT_MIN_K_ANONYMITY as DEFAULT_MIN_K_ANONYMITY,
    )
    from .federation import (
        FEDERATED_DRIFT_TELEMETRY_DOMAIN as FEDERATED_DRIFT_TELEMETRY_DOMAIN,
    )
    from .federation import (
        FEDERATED_DRIFT_TELEMETRY_SIG_DOMAIN as FEDERATED_DRIFT_TELEMETRY_SIG_DOMAIN,
    )
    from .federation import (
        FEDERATION_DIRECTORY_ENTRY_DOMAIN as FEDERATION_DIRECTORY_ENTRY_DOMAIN,
    )
    from .federation import (
        FEDERATION_EQUIVOCATION_DOMAIN as FEDERATION_EQUIVOCATION_DOMAIN,
    )
    from .federation import (
        FEDERATION_PROTOCOL_VERSION as FEDERATION_PROTOCOL_VERSION,
    )
    from .federation import (
        FEDERATION_WITNESS_COSIG_DOMAIN as FEDERATION_WITNESS_COSIG_DOMAIN,
    )
    from .federation import (
        FEDERATION_WITNESS_SIG_DOMAIN as FEDERATION_WITNESS_SIG_DOMAIN,
    )
    from .federation import (
        C2SPTileExportManifest as C2SPTileExportManifest,
    )
    from .federation import (
        DirectoryEntryType as DirectoryEntryType,
    )
    from .federation import (
        EquivocationKind as EquivocationKind,
    )
    from .federation import (
        EquivocationProof as EquivocationProof,
    )
    from .federation import (
        FederatedComplianceDirectory as FederatedComplianceDirectory,
    )
    from .federation import (
        FederatedDirectoryProof as FederatedDirectoryProof,
    )
    from .federation import (
        FederationEquivocationError as FederationEquivocationError,
    )
    from .federation import (
        FederationError as FederationError,
    )
    from .federation import (
        FederationPrivacyError as FederationPrivacyError,
    )
    from .federation import (
        RemoteHTTPWitnessClient as RemoteHTTPWitnessClient,
    )
    from .federation import (
        SCITTWitness as SCITTWitness,
    )
    from .federation import (
        WitnessCheckpointState as WitnessCheckpointState,
    )
    from .federation import (
        WitnessConflictError as WitnessConflictError,
    )
    from .federation import (
        WitnessCosignature as WitnessCosignature,
    )
    from .federation import (
        WitnessDescriptor as WitnessDescriptor,
    )
    from .federation import (
        WitnessQuorumPolicy as WitnessQuorumPolicy,
    )
    from .federation import (
        ZeroPiiDriftTelemetryPayload as ZeroPiiDriftTelemetryPayload,
    )
    from .federation import (
        build_zero_pii_drift_telemetry as build_zero_pii_drift_telemetry,
    )
    from .federation import (
        collect_quorum_cosignatures as collect_quorum_cosignatures,
    )
    from .federation import (
        compute_c2sp_witness_key_hash4 as compute_c2sp_witness_key_hash4,
    )
    from .federation import (
        dispatch_witness_http_add_checkpoint as dispatch_witness_http_add_checkpoint,
    )
    from .federation import (
        export_c2sp_tiles as export_c2sp_tiles,
    )
    from .federation import (
        extract_public_key_spki_hashes as extract_public_key_spki_hashes,
    )
    from .federation import (
        extract_statutory_floor_fingerprints as extract_statutory_floor_fingerprints,
    )
    from .federation import (
        format_c2sp_checkpoint as format_c2sp_checkpoint,
    )
    from .federation import (
        format_c2sp_cosignature_note_line as format_c2sp_cosignature_note_line,
    )
    from .federation import (
        format_c2sp_cosignature_v1_input as format_c2sp_cosignature_v1_input,
    )
    from .federation import (
        format_c2sp_tile_path as format_c2sp_tile_path,
    )
    from .federation import (
        has_pqc_hybrid_public_key as has_pqc_hybrid_public_key,
    )
    from .federation import (
        parse_c2sp_checkpoint as parse_c2sp_checkpoint,
    )
    from .federation import (
        validate_zero_pii_drift_payload as validate_zero_pii_drift_payload,
    )
    from .federation import (
        verify_c2sp_cosignature_note_line as verify_c2sp_cosignature_note_line,
    )
    from .federation import (
        verify_c2sp_tile_inclusion as verify_c2sp_tile_inclusion,
    )
    from .federation import (
        verify_equivocation_proof as verify_equivocation_proof,
    )
    from .federation import (
        verify_federated_314b_exchange as verify_federated_314b_exchange,
    )
    from .federation import (
        verify_federated_directory_proof as verify_federated_directory_proof,
    )
    from .federation import (
        verify_federated_statutory_floors as verify_federated_statutory_floors,
    )
    from .federation import (
        verify_witness_cosignature as verify_witness_cosignature,
    )
    from .federation import (
        verify_witness_quorum as verify_witness_quorum,
    )
    from .federation import (
        verify_zero_pii_drift_telemetry_payload as verify_zero_pii_drift_telemetry_payload,
    )
    from .fincen_xml import (
        FilingInstitutionConfig as FilingInstitutionConfig,
    )
    from .fincen_xml import (
        FinCENCompilationResult as FinCENCompilationResult,
    )
    from .fincen_xml import (
        FinCENCyberEventIndicator as FinCENCyberEventIndicator,
    )
    from .fincen_xml import (
        FinCENFilingReadiness as FinCENFilingReadiness,
    )
    from .fincen_xml import (
        FinCENIPAddressIndicator as FinCENIPAddressIndicator,
    )
    from .fincen_xml import (
        FinCENXMLValidationResult as FinCENXMLValidationResult,
    )
    from .fincen_xml import (
        compile_fincen_sar_xml as compile_fincen_sar_xml,
    )
    from .fincen_xml import (
        fincen_whole_dollar_ceiling as fincen_whole_dollar_ceiling,
    )
    from .fincen_xml import (
        is_digital_wallet_address as is_digital_wallet_address,
    )
    from .fincen_xml import (
        load_filing_institution_config as load_filing_institution_config,
    )
    from .fincen_xml import (
        validate_fincen_ip_address as validate_fincen_ip_address,
    )
    from .fincen_xml import (
        validate_fincen_sar_xml as validate_fincen_sar_xml,
    )
    from .goaml_xml import (
        AMLA_OBLIGED_SECTORS as AMLA_OBLIGED_SECTORS,
    )
    from .goaml_xml import (
        EU_AMLR_CITATION as EU_AMLR_CITATION,
    )
    from .goaml_xml import (
        GOAML_SCHEMA_VERSION as GOAML_SCHEMA_VERSION,
    )
    from .goaml_xml import (
        GOAML_STR_DIGEST_DOMAIN as GOAML_STR_DIGEST_DOMAIN,
    )
    from .goaml_xml import (
        TYPOLOGY_TO_GOAML_INDICATORS as TYPOLOGY_TO_GOAML_INDICATORS,
    )
    from .goaml_xml import (
        GoAMLCompilationResult as GoAMLCompilationResult,
    )
    from .goaml_xml import (
        GoAMLFilingReadiness as GoAMLFilingReadiness,
    )
    from .goaml_xml import (
        GoAMLReportingEntityConfig as GoAMLReportingEntityConfig,
    )
    from .goaml_xml import (
        GoAMLValidationResult as GoAMLValidationResult,
    )
    from .goaml_xml import (
        compile_goaml_str_xml as compile_goaml_str_xml,
    )
    from .goaml_xml import (
        load_goaml_reporting_entity_config as load_goaml_reporting_entity_config,
    )
    from .goaml_xml import (
        validate_goaml_str_xml as validate_goaml_str_xml,
    )
    from .interbank import (
        AGENT_MANDATE_CERT_DOMAIN as AGENT_MANDATE_CERT_DOMAIN,
    )
    from .interbank import (
        AGENT_MANDATE_CERT_SIG_DOMAIN as AGENT_MANDATE_CERT_SIG_DOMAIN,
    )
    from .interbank import (
        AGENT_MANDATE_DIGEST_DOMAIN as AGENT_MANDATE_DIGEST_DOMAIN,
    )
    from .interbank import (
        AGENT_MANDATE_SIG_DOMAIN as AGENT_MANDATE_SIG_DOMAIN,
    )
    from .interbank import (
        AGENT_MANDATE_VERSION as AGENT_MANDATE_VERSION,
    )
    from .interbank import (
        FEDWIRE_ISO20022_CUTOVER_UTC as FEDWIRE_ISO20022_CUTOVER_UTC,
    )
    from .interbank import (
        SECTION_314B_CERT_DOMAIN as SECTION_314B_CERT_DOMAIN,
    )
    from .interbank import (
        SECTION_314B_INQUIRY_DOMAIN as SECTION_314B_INQUIRY_DOMAIN,
    )
    from .interbank import (
        SECTION_314B_PROTOCOL_VERSION as SECTION_314B_PROTOCOL_VERSION,
    )
    from .interbank import (
        SECTION_314B_PSI_DOMAIN as SECTION_314B_PSI_DOMAIN,
    )
    from .interbank import (
        SECTION_314B_RESPONSE_DOMAIN as SECTION_314B_RESPONSE_DOMAIN,
    )
    from .interbank import (
        SECTION_314B_SIG_DOMAIN as SECTION_314B_SIG_DOMAIN,
    )
    from .interbank import (
        TRAVEL_RULE_CERT_DOMAIN as TRAVEL_RULE_CERT_DOMAIN,
    )
    from .interbank import (
        TRAVEL_RULE_SIG_DOMAIN as TRAVEL_RULE_SIG_DOMAIN,
    )
    from .interbank import (
        TRAVEL_RULE_VERSION as TRAVEL_RULE_VERSION,
    )
    from .interbank import (
        AgentMandateAuditCertificate as AgentMandateAuditCertificate,
    )
    from .interbank import (
        AgentMandateViolation as AgentMandateViolation,
    )
    from .interbank import (
        AgentPaymentMandate as AgentPaymentMandate,
    )
    from .interbank import (
        InterbankProtocolError as InterbankProtocolError,
    )
    from .interbank import (
        IVMS101TransmittalRecord as IVMS101TransmittalRecord,
    )
    from .interbank import (
        Section314bInquiry as Section314bInquiry,
    )
    from .interbank import (
        Section314bParticipantCert as Section314bParticipantCert,
    )
    from .interbank import (
        Section314bPurpose as Section314bPurpose,
    )
    from .interbank import (
        Section314bResponse as Section314bResponse,
    )
    from .interbank import (
        SubjectIdentifierKind as SubjectIdentifierKind,
    )
    from .interbank import (
        TravelRuleComplianceCertificate as TravelRuleComplianceCertificate,
    )
    from .interbank import (
        TravelRuleProfile as TravelRuleProfile,
    )
    from .interbank import (
        TravelRuleRail as TravelRuleRail,
    )
    from .interbank import (
        TravelRuleViolation as TravelRuleViolation,
    )
    from .interbank import (
        audit_agent_payment_mandate as audit_agent_payment_mandate,
    )
    from .interbank import (
        audit_travel_rule_ivms101 as audit_travel_rule_ivms101,
    )
    from .interbank import (
        compute_blinded_314b_subject_token as compute_blinded_314b_subject_token,
    )
    from .interbank import (
        create_314b_inquiry as create_314b_inquiry,
    )
    from .interbank import (
        create_314b_response as create_314b_response,
    )
    from .interbank import (
        create_agent_payment_mandate as create_agent_payment_mandate,
    )
    from .interbank import (
        verify_314b_exchange as verify_314b_exchange,
    )
    from .interbank import (
        verify_agent_mandate_certificate as verify_agent_mandate_certificate,
    )
    from .interbank import (
        verify_travel_rule_certificate as verify_travel_rule_certificate,
    )
    from .kms import (
        AWSKMSSigner as AWSKMSSigner,
    )
    from .kms import (
        AzureKeyVaultSigner as AzureKeyVaultSigner,
    )
    from .kms import (
        CustodyMode as CustodyMode,
    )
    from .kms import (
        HttpEnclaveSigner as HttpEnclaveSigner,
    )
    from .kms import (
        KMSError as KMSError,
    )
    from .kms import (
        KMSKeySpec as KMSKeySpec,
    )
    from .kms import (
        SplitCustodyHybridSigner as SplitCustodyHybridSigner,
    )
    from .kms import (
        compute_aws_sigv4_headers as compute_aws_sigv4_headers,
    )
    from .kms import (
        resolve_signer_from_uri as resolve_signer_from_uri,
    )
    from .ledger import (
        LEDGER_SCHEMA_VERSION as LEDGER_SCHEMA_VERSION,
    )
    from .ledger import (
        AccountRecord as AccountRecord,
    )
    from .ledger import (
        CanonicalLedger as CanonicalLedger,
    )
    from .ledger import (
        EntityRecord as EntityRecord,
    )
    from .ledger import (
        LedgerError as LedgerError,
    )
    from .ledger import (
        LedgerIntegrityError as LedgerIntegrityError,
    )
    from .ledger import (
        RecordProvenance as RecordProvenance,
    )
    from .ledger import (
        RelationshipRecord as RelationshipRecord,
    )
    from .ledger import (
        SourceFileMeta as SourceFileMeta,
    )
    from .ledger import (
        TransactionRecord as TransactionRecord,
    )
    from .ledger import (
        is_conserved_fx as is_conserved_fx,
    )
    from .ledger import (
        verify_sql_certificate_ledger_parity as verify_sql_certificate_ledger_parity,
    )
    from .llm_adapter import (
        DEFAULT_TIMEOUT_SECONDS as DEFAULT_TIMEOUT_SECONDS,
    )
    from .llm_adapter import (
        LOOPBACK_HOSTS as LOOPBACK_HOSTS,
    )
    from .llm_adapter import (
        MAX_LLM_RESPONSE_BYTES as MAX_LLM_RESPONSE_BYTES,
    )
    from .llm_adapter import (
        MAX_TIMEOUT_SECONDS as MAX_TIMEOUT_SECONDS,
    )
    from .llm_adapter import (
        AnthropicAdapter as AnthropicAdapter,
    )
    from .llm_adapter import (
        CallableProposerAdapter as CallableProposerAdapter,
    )
    from .llm_adapter import (
        GeminiAdapter as GeminiAdapter,
    )
    from .llm_adapter import (
        LLMAdapterConfigError as LLMAdapterConfigError,
    )
    from .llm_adapter import (
        LLMAdapterError as LLMAdapterError,
    )
    from .llm_adapter import (
        LLMAdapterTransportError as LLMAdapterTransportError,
    )
    from .llm_adapter import (
        LLMAdapterValidationError as LLMAdapterValidationError,
    )
    from .llm_adapter import (
        OllamaAdapter as OllamaAdapter,
    )
    from .llm_adapter import (
        OpenAICompatibleAdapter as OpenAICompatibleAdapter,
    )
    from .llm_adapter import (
        ProposerAdapter as ProposerAdapter,
    )
    from .llm_adapter import (
        build_claim_ir_prompt as build_claim_ir_prompt,
    )
    from .llm_adapter import (
        build_proposer_prompt as build_proposer_prompt,
    )
    from .llm_adapter import (
        parse_and_validate_claim_ir as parse_and_validate_claim_ir,
    )
    from .llm_adapter import (
        parse_and_validate_proposal as parse_and_validate_proposal,
    )
    from .llm_adapter import (
        propose_claim_ir_with_repair as propose_claim_ir_with_repair,
    )
    from .llm_adapter import (
        propose_with_repair as propose_with_repair,
    )
    from .llm_adapter import (
        strip_markdown_fences as strip_markdown_fences,
    )
    from .longitudinal import (
        CTR_AGGREGATION_DOMAIN as CTR_AGGREGATION_DOMAIN,
    )
    from .longitudinal import (
        CTR_AGGREGATION_SIG_DOMAIN as CTR_AGGREGATION_SIG_DOMAIN,
    )
    from .longitudinal import (
        CTR_AGGREGATION_VERSION as CTR_AGGREGATION_VERSION,
    )
    from .longitudinal import (
        LONGITUDINAL_CHAIN_DOMAIN as LONGITUDINAL_CHAIN_DOMAIN,
    )
    from .longitudinal import (
        LONGITUDINAL_CHAIN_SIG_DOMAIN as LONGITUDINAL_CHAIN_SIG_DOMAIN,
    )
    from .longitudinal import (
        LONGITUDINAL_VERSION as LONGITUDINAL_VERSION,
    )
    from .longitudinal import (
        STATUTORY_CTR_THRESHOLD_USD as STATUTORY_CTR_THRESHOLD_USD,
    )
    from .longitudinal import (
        CTRAggregationCertificate as CTRAggregationCertificate,
    )
    from .longitudinal import (
        CTRBusinessDaySummary as CTRBusinessDaySummary,
    )
    from .longitudinal import (
        LongitudinalContinuityCertificate as LongitudinalContinuityCertificate,
    )
    from .longitudinal import (
        LongitudinalError as LongitudinalError,
    )
    from .longitudinal import (
        LongitudinalViolation as LongitudinalViolation,
    )
    from .longitudinal import (
        PriorCaseAnchor as PriorCaseAnchor,
    )
    from .longitudinal import (
        audit_ctr_cash_aggregation as audit_ctr_cash_aggregation,
    )
    from .longitudinal import (
        extract_prior_case_anchor_from_bundle_zip as extract_prior_case_anchor_from_bundle_zip,
    )
    from .longitudinal import (
        prove_longitudinal_case_continuity as prove_longitudinal_case_continuity,
    )
    from .longitudinal import (
        verify_ctr_aggregation_certificate as verify_ctr_aggregation_certificate,
    )
    from .longitudinal import (
        verify_longitudinal_continuity_certificate as verify_longitudinal_continuity_certificate,
    )
    from .mcp_server import (
        MAX_MCP_MESSAGE_BYTES as MAX_MCP_MESSAGE_BYTES,
    )
    from .mcp_server import (
        MCP_PROTOCOL_VERSION as MCP_PROTOCOL_VERSION,
    )
    from .mcp_server import (
        SUPPORTED_MCP_PROTOCOL_VERSIONS as SUPPORTED_MCP_PROTOCOL_VERSIONS,
    )
    from .mcp_server import (
        ArgusMCPServer as ArgusMCPServer,
    )
    from .mcp_server import (
        MCPProtocolError as MCPProtocolError,
    )
    from .mcp_server import (
        dispatch_agent_tool_call as dispatch_agent_tool_call,
    )
    from .mcp_server import (
        export_agent_tool_schemas as export_agent_tool_schemas,
    )
    from .mcp_server import (
        list_mcp_tool_names as list_mcp_tool_names,
    )
    from .mcp_server import (
        parse_mcp_json_strict as parse_mcp_json_strict,
    )
    from .mcp_server import (
        run_mcp_stdio_server as run_mcp_stdio_server,
    )
    from .policy import (
        ALL_POLICY_ATTRIBUTES as ALL_POLICY_ATTRIBUTES,
    )
    from .policy import (
        ALL_POLICY_METRICS as ALL_POLICY_METRICS,
    )
    from .policy import (
        DECIMAL_METRICS as DECIMAL_METRICS,
    )
    from .policy import (
        INTEGER_METRICS as INTEGER_METRICS,
    )
    from .policy import (
        MAX_AST_DEPTH as MAX_AST_DEPTH,
    )
    from .policy import (
        MAX_AST_NODES as MAX_AST_NODES,
    )
    from .policy import (
        MAX_POLICY_RULES as MAX_POLICY_RULES,
    )
    from .policy import (
        POLICY_DIGEST_DOMAIN as POLICY_DIGEST_DOMAIN,
    )
    from .policy import (
        POLICY_SCHEMA_VERSION as POLICY_SCHEMA_VERSION,
    )
    from .policy import (
        AllOfExpr as AllOfExpr,
    )
    from .policy import (
        AnyOfExpr as AnyOfExpr,
    )
    from .policy import (
        BankPolicyPack as BankPolicyPack,
    )
    from .policy import (
        EntityAttributePredicate as EntityAttributePredicate,
    )
    from .policy import (
        ExactPolicyEvalSummary as ExactPolicyEvalSummary,
    )
    from .policy import (
        ImpliesExpr as ImpliesExpr,
    )
    from .policy import (
        MetricComparison as MetricComparison,
    )
    from .policy import (
        NotExpr as NotExpr,
    )
    from .policy import (
        PolicyError as PolicyError,
    )
    from .policy import (
        PolicyExpr as PolicyExpr,
    )
    from .policy import (
        PolicyRule as PolicyRule,
    )
    from .policy import (
        RatioComparison as RatioComparison,
    )
    from .policy import (
        SubjectMetricSnapshot as SubjectMetricSnapshot,
    )
    from .policy import (
        UBOSubsetRule as UBOSubsetRule,
    )
    from .policy import (
        amlworld_tuned_policy_pack as amlworld_tuned_policy_pack,
    )
    from .policy import (
        ast_metrics as ast_metrics,
    )
    from .policy import (
        baas_sponsor_bank_policy_pack as baas_sponsor_bank_policy_pack,
    )
    from .policy import (
        evaluate_policy_expr_exact as evaluate_policy_expr_exact,
    )
    from .policy import (
        evaluate_policy_pack_exact as evaluate_policy_pack_exact,
    )
    from .policy import (
        extract_subject_policy_metrics as extract_subject_policy_metrics,
    )
    from .policy import (
        parse_policy_expr as parse_policy_expr,
    )
    from .policy import (
        resolve_ubo_cluster_accounts as resolve_ubo_cluster_accounts,
    )
    from .policy import (
        us_bsa_institutional_policy_pack as us_bsa_institutional_policy_pack,
    )
    from .policy_compiler import (
        CompiledPolicyArtifact as CompiledPolicyArtifact,
    )
    from .policy_compiler import (
        PolicyCompilationError as PolicyCompilationError,
    )
    from .policy_compiler import (
        compile_policy_from_csv as compile_policy_from_csv,
    )
    from .policy_compiler import (
        compile_policy_from_json as compile_policy_from_json,
    )
    from .policy_compiler import (
        compile_policy_from_yaml as compile_policy_from_yaml,
    )
    from .policy_compiler import (
        compile_sop_policy as compile_sop_policy,
    )
    from .proposer import (
        AGENT_DELEGATION_DIGEST_DOMAIN as AGENT_DELEGATION_DIGEST_DOMAIN,
    )
    from .proposer import (
        AGENT_DELEGATION_SIG_DOMAIN as AGENT_DELEGATION_SIG_DOMAIN,
    )
    from .proposer import (
        FORBIDDEN_AGENT_DELEGATION_SCOPES as FORBIDDEN_AGENT_DELEGATION_SCOPES,
    )
    from .proposer import (
        AgentDelegation as AgentDelegation,
    )
    from .proposer import (
        AnalystInterpretation as AnalystInterpretation,
    )
    from .proposer import (
        ClaimIRSubmission as ClaimIRSubmission,
    )
    from .proposer import (
        CountEventsClaim as CountEventsClaim,
    )
    from .proposer import (
        FactualClaim as FactualClaim,
    )
    from .proposer import (
        FlowPathClaim as FlowPathClaim,
    )
    from .proposer import (
        NarrativeSections as NarrativeSections,
    )
    from .proposer import (
        NoThresholdBreachClaim as NoThresholdBreachClaim,
    )
    from .proposer import (
        ProposedInvestigation as ProposedInvestigation,
    )
    from .proposer import (
        ReconciliationStatusClaim as ReconciliationStatusClaim,
    )
    from .proposer import (
        ReversalClearanceClaim as ReversalClearanceClaim,
    )
    from .proposer import (
        SumByCurrencyClaim as SumByCurrencyClaim,
    )
    from .proposer import (
        TemporalOwnershipClaim as TemporalOwnershipClaim,
    )
    from .proposer import (
        TimeWindowClaim as TimeWindowClaim,
    )
    from .proposer import (
        sign_agent_delegation as sign_agent_delegation,
    )
    from .proposer import (
        verify_agent_delegation_signature as verify_agent_delegation_signature,
    )
    from .prose_ast import (
        GroundedSpanProof as GroundedSpanProof,
    )
    from .prose_ast import (
        ProseDiagnostic as ProseDiagnostic,
    )
    from .prose_ast import (
        audit_prose_directions as audit_prose_directions,
    )
    from .prose_ast import (
        compile_grounded_prose as compile_grounded_prose,
    )
    from .prose_ast import (
        extract_prose_counts as extract_prose_counts,
    )
    from .prose_ast import (
        extract_prose_dates as extract_prose_dates,
    )
    from .prose_ast import (
        extract_spelled_amounts as extract_spelled_amounts,
    )
    from .prose_ast import (
        find_unicode_smuggling_issues as find_unicode_smuggling_issues,
    )
    from .prose_ast import (
        parse_english_number as parse_english_number,
    )
    from .prose_ast import (
        scan_unicode_smuggling as scan_unicode_smuggling,
    )
    from .prose_ast import (
        strip_invisible_and_normalize_for_audit as strip_invisible_and_normalize_for_audit,
    )
    from .queue_completeness import (
        QUEUE_COMPLETENESS_DOMAIN as QUEUE_COMPLETENESS_DOMAIN,
    )
    from .queue_completeness import (
        QUEUE_COMPLETENESS_SIG_DOMAIN as QUEUE_COMPLETENESS_SIG_DOMAIN,
    )
    from .queue_completeness import (
        QUEUE_COMPLETENESS_VERSION as QUEUE_COMPLETENESS_VERSION,
    )
    from .queue_completeness import (
        QUEUE_MANIFEST_DOMAIN as QUEUE_MANIFEST_DOMAIN,
    )
    from .queue_completeness import (
        AlertQueueEntry as AlertQueueEntry,
    )
    from .queue_completeness import (
        AlertQueueManifest as AlertQueueManifest,
    )
    from .queue_completeness import (
        QueueCaseProofEntry as QueueCaseProofEntry,
    )
    from .queue_completeness import (
        QueueCompletenessCertificate as QueueCompletenessCertificate,
    )
    from .queue_completeness import (
        QueueCompletenessError as QueueCompletenessError,
    )
    from .queue_completeness import (
        QueueViolation as QueueViolation,
    )
    from .queue_completeness import (
        build_queue_case_proof_from_bundle_zip as build_queue_case_proof_from_bundle_zip,
    )
    from .queue_completeness import (
        load_alert_queue_manifest as load_alert_queue_manifest,
    )
    from .queue_completeness import (
        prove_alert_queue_completeness as prove_alert_queue_completeness,
    )
    from .queue_completeness import (
        verify_queue_completeness_certificate as verify_queue_completeness_certificate,
    )
    from .reconciliation import (
        CASH_STATEMENT_PART15_ASSET_CLASSES as CASH_STATEMENT_PART15_ASSET_CLASSES,
    )
    from .reconciliation import (
        DAILY_LIQUID_PART15_ASSET_CLASSES as DAILY_LIQUID_PART15_ASSET_CLASSES,
    )
    from .reconciliation import (
        ELIGIBLE_PART15_ASSET_CLASSES as ELIGIBLE_PART15_ASSET_CLASSES,
    )
    from .reconciliation import (
        FBO_ATTESTATION_DIGEST_DOMAIN as FBO_ATTESTATION_DIGEST_DOMAIN,
    )
    from .reconciliation import (
        FBO_ATTESTATION_SIG_DOMAIN as FBO_ATTESTATION_SIG_DOMAIN,
    )
    from .reconciliation import (
        OCC_PS01_CITATION as OCC_PS01_CITATION,
    )
    from .reconciliation import (
        OCC_PS01_DIGEST_DOMAIN as OCC_PS01_DIGEST_DOMAIN,
    )
    from .reconciliation import (
        OCC_PS01_SIG_DOMAIN as OCC_PS01_SIG_DOMAIN,
    )
    from .reconciliation import (
        OCC_PS01_VERSION as OCC_PS01_VERSION,
    )
    from .reconciliation import (
        REGULATORY_PROFILE_METADATA as REGULATORY_PROFILE_METADATA,
    )
    from .reconciliation import (
        BeneficialOwnerBalance as BeneficialOwnerBalance,
    )
    from .reconciliation import (
        FboReconciliationAttestation as FboReconciliationAttestation,
    )
    from .reconciliation import (
        FboReconciliationBreak as FboReconciliationBreak,
    )
    from .reconciliation import (
        OCCFormPS01Attestation as OCCFormPS01Attestation,
    )
    from .reconciliation import (
        OCCPart15Break as OCCPart15Break,
    )
    from .reconciliation import (
        ReserveAssetHolding as ReserveAssetHolding,
    )
    from .reconciliation import (
        StablecoinRedemptionRecord as StablecoinRedemptionRecord,
    )
    from .reconciliation import (
        audit_occ_part15_ps01_reserves as audit_occ_part15_ps01_reserves,
    )
    from .reconciliation import (
        count_us_business_days_between as count_us_business_days_between,
    )
    from .reconciliation import (
        reconcile_custodial_fbo as reconcile_custodial_fbo,
    )
    from .reconciliation import (
        verify_fbo_attestation as verify_fbo_attestation,
    )
    from .reconciliation import (
        verify_occ_ps01_attestation as verify_occ_ps01_attestation,
    )
    from .repair import (
        RepairDirective as RepairDirective,
    )
    from .repair import (
        RepairFeedback as RepairFeedback,
    )
    from .repair import (
        RepairRunResult as RepairRunResult,
    )
    from .repair import (
        apply_deterministic_repair_directives as apply_deterministic_repair_directives,
    )
    from .repair import (
        build_repair_feedback as build_repair_feedback,
    )
    from .repair import (
        verify_and_repair as verify_and_repair,
    )
    from .replay import (
        ALL_EFFECTIVE_ACTIONS as ALL_EFFECTIVE_ACTIONS,
    )
    from .replay import (
        ALL_REPLAY_CATEGORIES as ALL_REPLAY_CATEGORIES,
    )
    from .replay import (
        BTL_REPORT_DIGEST_DOMAIN as BTL_REPORT_DIGEST_DOMAIN,
    )
    from .replay import (
        BTL_REPORT_SIG_DOMAIN as BTL_REPORT_SIG_DOMAIN,
    )
    from .replay import (
        BTL_REPORT_VERSION as BTL_REPORT_VERSION,
    )
    from .replay import (
        OVERRIDE_FIXTURE_DIGEST_DOMAIN as OVERRIDE_FIXTURE_DIGEST_DOMAIN,
    )
    from .replay import (
        OVERRIDE_FIXTURE_SIG_DOMAIN as OVERRIDE_FIXTURE_SIG_DOMAIN,
    )
    from .replay import (
        OVERRIDE_FIXTURE_VERSION as OVERRIDE_FIXTURE_VERSION,
    )
    from .replay import (
        REPLAY_REPORT_DIGEST_DOMAIN as REPLAY_REPORT_DIGEST_DOMAIN,
    )
    from .replay import (
        REPLAY_REPORT_VERSION as REPLAY_REPORT_VERSION,
    )
    from .replay import (
        BelowTheLineGovernanceReport as BelowTheLineGovernanceReport,
    )
    from .replay import (
        BTLRiskFlag as BTLRiskFlag,
    )
    from .replay import (
        CaseReplayOutcome as CaseReplayOutcome,
    )
    from .replay import (
        CohortReplayReport as CohortReplayReport,
    )
    from .replay import (
        EffectivePolicyAction as EffectivePolicyAction,
    )
    from .replay import (
        HistoricalCohortCase as HistoricalCohortCase,
    )
    from .replay import (
        LegacyDisposition as LegacyDisposition,
    )
    from .replay import (
        MLROOverrideFixture as MLROOverrideFixture,
    )
    from .replay import (
        NearMissBTLCase as NearMissBTLCase,
    )
    from .replay import (
        OverrideRegressionItem as OverrideRegressionItem,
    )
    from .replay import (
        OverrideRegressionReport as OverrideRegressionReport,
    )
    from .replay import (
        PolicyTransitionCase as PolicyTransitionCase,
    )
    from .replay import (
        ReplayCategory as ReplayCategory,
    )
    from .replay import (
        ReplayError as ReplayError,
    )
    from .replay import (
        SyntheticBTLStressCase as SyntheticBTLStressCase,
    )
    from .replay import (
        TransitionKind as TransitionKind,
    )
    from .replay import (
        compare_cohort_policies_btl as compare_cohort_policies_btl,
    )
    from .replay import (
        export_mlro_override_fixture as export_mlro_override_fixture,
    )
    from .replay import (
        load_historical_cohort_csv as load_historical_cohort_csv,
    )
    from .replay import (
        normalize_legacy_disposition as normalize_legacy_disposition,
    )
    from .replay import (
        replay_historical_cohort as replay_historical_cohort,
    )
    from .replay import (
        replay_override_fixtures as replay_override_fixtures,
    )
    from .replay import (
        synthesize_btl_counterexample_witness as synthesize_btl_counterexample_witness,
    )
    from .replay import (
        verify_btl_governance_report as verify_btl_governance_report,
    )
    from .replay import (
        verify_mlro_override_fixture as verify_mlro_override_fixture,
    )
    from .selective_disclosure import (
        AUDIENCE_ALLOWED_FIELDS as AUDIENCE_ALLOWED_FIELDS,
    )
    from .selective_disclosure import (
        SAR_EXISTENCE_PRIVILEGED_FIELDS as SAR_EXISTENCE_PRIVILEGED_FIELDS,
    )
    from .selective_disclosure import (
        DisclosedFieldProof as DisclosedFieldProof,
    )
    from .selective_disclosure import (
        DisclosureAudience as DisclosureAudience,
    )
    from .selective_disclosure import (
        SaltedClaimTree as SaltedClaimTree,
    )
    from .selective_disclosure import (
        SaltedFieldLeaf as SaltedFieldLeaf,
    )
    from .selective_disclosure import (
        SelectiveDisclosureProof as SelectiveDisclosureProof,
    )
    from .selective_disclosure import (
        TippingOffViolationError as TippingOffViolationError,
    )
    from .selective_disclosure import (
        create_selective_disclosure as create_selective_disclosure,
    )
    from .selective_disclosure import (
        validate_audience_disclosure_fields as validate_audience_disclosure_fields,
    )
    from .selective_disclosure import (
        verify_salted_claim_tree as verify_salted_claim_tree,
    )
    from .selective_disclosure import (
        verify_selective_disclosure as verify_selective_disclosure,
    )
    from .server import (
        create_sidecar_app as create_sidecar_app,
    )
    from .settlement_anchor import (
        ERC20_TRANSFER_TOPIC0 as ERC20_TRANSFER_TOPIC0,
    )
    from .settlement_anchor import (
        SETTLEMENT_ANCHOR_DIGEST_DOMAIN as SETTLEMENT_ANCHOR_DIGEST_DOMAIN,
    )
    from .settlement_anchor import (
        SETTLEMENT_ANCHOR_SIG_DOMAIN as SETTLEMENT_ANCHOR_SIG_DOMAIN,
    )
    from .settlement_anchor import (
        SETTLEMENT_ANCHOR_VERSION as SETTLEMENT_ANCHOR_VERSION,
    )
    from .settlement_anchor import (
        EvmBlockAnchor as EvmBlockAnchor,
    )
    from .settlement_anchor import (
        EvmReceiptInclusionProof as EvmReceiptInclusionProof,
    )
    from .settlement_anchor import (
        FedwireContinuityReport as FedwireContinuityReport,
    )
    from .settlement_anchor import (
        FedwireSequenceWindow as FedwireSequenceWindow,
    )
    from .settlement_anchor import (
        SettlementAnchorCertificate as SettlementAnchorCertificate,
    )
    from .settlement_anchor import (
        SettlementAnchorError as SettlementAnchorError,
    )
    from .settlement_anchor import (
        SettlementViolation as SettlementViolation,
    )
    from .settlement_anchor import (
        VerifiedEvmTransferReceipt as VerifiedEvmTransferReceipt,
    )
    from .settlement_anchor import (
        audit_fedwire_imad_continuity as audit_fedwire_imad_continuity,
    )
    from .settlement_anchor import (
        build_evm_receipt_mpt_and_proof as build_evm_receipt_mpt_and_proof,
    )
    from .settlement_anchor import (
        encode_eip2718_erc20_transfer_receipt as encode_eip2718_erc20_transfer_receipt,
    )
    from .settlement_anchor import (
        keccak256 as keccak256,
    )
    from .settlement_anchor import (
        prove_upstream_settlement_completeness as prove_upstream_settlement_completeness,
    )
    from .settlement_anchor import (
        rlp_decode as rlp_decode,
    )
    from .settlement_anchor import (
        rlp_encode as rlp_encode,
    )
    from .settlement_anchor import (
        verify_evm_receipt_mpt_proof as verify_evm_receipt_mpt_proof,
    )
    from .settlement_anchor import (
        verify_settlement_anchor_signature as verify_settlement_anchor_signature,
    )
    from .smt_policy import (
        PolicyRegressionReport as PolicyRegressionReport,
    )
    from .smt_policy import (
        SMTConfig as SMTConfig,
    )
    from .smt_policy import (
        SMTPolicyEvalResult as SMTPolicyEvalResult,
    )
    from .smt_policy import (
        SMTUnavailableError as SMTUnavailableError,
    )
    from .smt_policy import (
        SMTViolationSpec as SMTViolationSpec,
    )
    from .smt_policy import (
        StaticPolicyAuditReport as StaticPolicyAuditReport,
    )
    from .smt_policy import (
        StaticPolicyFinding as StaticPolicyFinding,
    )
    from .smt_policy import (
        check_policy_regression_smt as check_policy_regression_smt,
    )
    from .smt_policy import (
        is_smt_available as is_smt_available,
    )
    from .smt_policy import (
        verify_policy_pack_smt as verify_policy_pack_smt,
    )
    from .smt_policy import (
        verify_proposal_with_policy_smt as verify_proposal_with_policy_smt,
    )
    from .sql_proof import (
        SQL_PROOF_DIGEST_DOMAIN as SQL_PROOF_DIGEST_DOMAIN,
    )
    from .sql_proof import (
        SQL_PROOF_SIG_DOMAIN as SQL_PROOF_SIG_DOMAIN,
    )
    from .sql_proof import (
        SQL_PROOF_VERSION as SQL_PROOF_VERSION,
    )
    from .sql_proof import (
        SQL_RESULTSET_DIGEST_DOMAIN as SQL_RESULTSET_DIGEST_DOMAIN,
    )
    from .sql_proof import (
        EpistemicBaseline as EpistemicBaseline,
    )
    from .sql_proof import (
        RelationalAuditSpec as RelationalAuditSpec,
    )
    from .sql_proof import (
        RelationalOracleResult as RelationalOracleResult,
    )
    from .sql_proof import (
        SQLAuditConfig as SQLAuditConfig,
    )
    from .sql_proof import (
        SQLCompletenessCertificate as SQLCompletenessCertificate,
    )
    from .sql_proof import (
        SQLProofError as SQLProofError,
    )
    from .sql_proof import (
        SQLProofViolation as SQLProofViolation,
    )
    from .sql_proof import (
        audit_sql_query as audit_sql_query,
    )
    from .sql_proof import (
        compute_result_set_digest as compute_result_set_digest,
    )
    from .sql_proof import (
        evaluate_relational_spec_exact as evaluate_relational_spec_exact,
    )
    from .sql_proof import (
        is_duckdb_available as is_duckdb_available,
    )
    from .sql_proof import (
        load_csv_tables_to_readonly_sqlite as load_csv_tables_to_readonly_sqlite,
    )
    from .sql_proof import (
        verify_sql_certificate_signature as verify_sql_certificate_signature,
    )
    from .trajectory import (
        AGENT_TRACE_DIGEST_DOMAIN as AGENT_TRACE_DIGEST_DOMAIN,
    )
    from .trajectory import (
        AGENT_TRACE_SIG_DOMAIN as AGENT_TRACE_SIG_DOMAIN,
    )
    from .trajectory import (
        AGENT_TRACE_STEP_DOMAIN as AGENT_TRACE_STEP_DOMAIN,
    )
    from .trajectory import (
        TRACE_SPEC_VERSION as TRACE_SPEC_VERSION,
    )
    from .trajectory import (
        AgentInvestigationTrace as AgentInvestigationTrace,
    )
    from .trajectory import (
        AgentTraceStep as AgentTraceStep,
    )
    from .trajectory import (
        TraceStepKind as TraceStepKind,
    )
    from .trajectory import (
        TraceStepStatus as TraceStepStatus,
    )
    from .trajectory import (
        TrajectoryError as TrajectoryError,
    )
    from .trajectory import (
        TrajectoryViolation as TrajectoryViolation,
    )
    from .trajectory import (
        audit_proposal_against_trajectory as audit_proposal_against_trajectory,
    )
    from .trajectory import (
        sign_agent_trace as sign_agent_trace,
    )
    from .trajectory import (
        verify_agent_trace_integrity as verify_agent_trace_integrity,
    )
    from .transparency import (
        STH_DIGEST_DOMAIN as STH_DIGEST_DOMAIN,
    )
    from .transparency import (
        STH_SIG_DOMAIN as STH_SIG_DOMAIN,
    )
    from .transparency import (
        ConsistencyProof as ConsistencyProof,
    )
    from .transparency import (
        InclusionProof as InclusionProof,
    )
    from .transparency import (
        JsonlFileLogStore as JsonlFileLogStore,
    )
    from .transparency import (
        LogStore as LogStore,
    )
    from .transparency import (
        MemoryLogStore as MemoryLogStore,
    )
    from .transparency import (
        SignedTreeHead as SignedTreeHead,
    )
    from .transparency import (
        TransparencyError as TransparencyError,
    )
    from .transparency import (
        TransparencyLog as TransparencyLog,
    )
    from .transparency import (
        verify_consistency_proof as verify_consistency_proof,
    )
    from .transparency import (
        verify_inclusion_proof as verify_inclusion_proof,
    )
    from .transparency import (
        verify_signed_tree_head as verify_signed_tree_head,
    )
    from .ui import (
        InspectorBundleStore as InspectorBundleStore,
    )
    from .ui import (
        InspectorVerdict as InspectorVerdict,
    )
    from .ui import (
        InspectorViewModel as InspectorViewModel,
    )
    from .ui import (
        MorphismStepVM as MorphismStepVM,
    )
    from .ui import (
        SealedInspectorArtifact as SealedInspectorArtifact,
    )
    from .ui import (
        WebCryptoEnvelopeVM as WebCryptoEnvelopeVM,
    )
    from .ui import (
        build_inspector_view_model as build_inspector_view_model,
    )
    from .ui import (
        build_inspector_view_model_from_zip as build_inspector_view_model_from_zip,
    )
    from .ui import (
        compute_sri_sha384 as compute_sri_sha384,
    )
    from .ui import (
        export_bundle_workpaper as export_bundle_workpaper,
    )
    from .ui import (
        export_replay_workpaper_bundle as export_replay_workpaper_bundle,
    )
    from .ui import (
        export_static_inspector_bundle as export_static_inspector_bundle,
    )
    from .ui import (
        render_canary_workpaper_html as render_canary_workpaper_html,
    )
    from .ui import (
        render_canary_workpaper_markdown as render_canary_workpaper_markdown,
    )
    from .ui import (
        render_inspector_html as render_inspector_html,
    )
    from .ui import (
        render_inspector_markdown as render_inspector_markdown,
    )
    from .ui import (
        render_llms_txt as render_llms_txt,
    )
    from .ui import (
        render_replay_workpaper_html as render_replay_workpaper_html,
    )
    from .ui import (
        render_replay_workpaper_markdown as render_replay_workpaper_markdown,
    )
    from .verifier import (
        VERIFIER_VERSION as VERIFIER_VERSION,
    )
    from .verifier import (
        VerificationPolicy as VerificationPolicy,
    )
    from .verifier import (
        VerificationResult as VerificationResult,
    )
    from .verifier import (
        Violation as Violation,
    )
    from .verifier import (
        extract_narrative_amounts as extract_narrative_amounts,
    )
    from .verifier import (
        verify_investigation as verify_investigation,
    )


# ── Primary <= 5-Line Ergonomic Python SDK Entrypoints (Lazy Internal Imports) ──


def _coerce_ledger(
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str,
    *,
    namespace: str = "sdk_ledger",
    intake_map: TMSMappingSpec | Mapping[str, Any] | Path | str | None = None,
    intake_signer: AnySigner | None = None,
) -> CanonicalLedger:
    import json
    from pathlib import Path

    from .adapters.csv_intake import load_canonical_csv_dir
    from .ledger import CanonicalLedger
    from .proposer import ProposedInvestigation

    if isinstance(ledger, ProposedInvestigation):
        raise TypeError(
            "Expected CanonicalLedger as first argument (ledger, proposal); "
            "got ProposedInvestigation instead"
        )
    if isinstance(ledger, CanonicalLedger):
        return ledger
    if intake_map is not None:
        from .adapters.tms_intake import ingest_external_tms_export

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
        p = Path(ledger)
        if p.is_dir():
            return load_canonical_csv_dir(p, namespace)
        return CanonicalLedger.from_dict(json.loads(p.read_text(encoding="utf-8")))
    return CanonicalLedger.from_dict(dict(ledger))


def _coerce_proposal(
    proposal: ProposedInvestigation | ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str,
    *,
    ledger: CanonicalLedger | None = None,
) -> ProposedInvestigation:
    import json
    from pathlib import Path

    from .claim_ir import (
        ClaimIR,
        compile_claim_ir_submission_to_proposal,
        compile_claim_ir_to_proposal,
    )
    from .ledger import CanonicalLedger
    from .proposer import ClaimIRSubmission, ProposedInvestigation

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

    raw_obj: Any = (
        json.loads(Path(proposal).read_text(encoding="utf-8"))
        if isinstance(proposal, (str, Path))
        else dict(proposal)
    )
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


def _safe_existing_file(source: Path | str) -> Path | None:
    """Safely check if a path string points to an existing file without ENAMETOOLONG/WinError 123."""
    from pathlib import Path

    if isinstance(source, Path):
        return source if source.is_file() else None
    if "\n" in source or "\r" in source or "\x00" in source or len(source) > 1024:
        return None
    p = Path(source)
    try:
        return p if p.is_file() else None
    except OSError:
        return None


def _load_or_compile_policy_pack(source: Path | str) -> BankPolicyPack:
    """Load either a compiled BankPolicyPack JSON or compile an SOP YAML/CSV/JSON policy file."""
    from pathlib import Path

    from .policy import BankPolicyPack
    from .policy_compiler import compile_policy_from_json, compile_sop_policy

    p = Path(source)
    if p.suffix.lower() in (".yaml", ".yml", ".csv"):
        return compile_sop_policy(p, require_smt_audit=False).pack
    raw = p.read_text(encoding="utf-8")
    try:
        return BankPolicyPack.model_validate_json(raw)
    except Exception:
        return compile_policy_from_json(raw.encode("utf-8"), require_smt_audit=False).pack


def _coerce_verification_policy(
    policy: VerificationPolicy | BankPolicyPack | Path | str | None,
) -> VerificationPolicy | None:
    from pathlib import Path

    from .policy import BankPolicyPack
    from .verifier import VerificationPolicy

    if policy is None:
        return None
    if isinstance(policy, VerificationPolicy):
        return policy
    if isinstance(policy, BankPolicyPack):
        return VerificationPolicy(bank_policy_pack=policy)
    if isinstance(policy, (str, Path)):
        pack = _load_or_compile_policy_pack(policy)
        return VerificationPolicy(bank_policy_pack=pack)
    raise TypeError(f"Unsupported policy argument type: {type(policy).__name__}")


def verify(
    ledger: CanonicalLedger | Mapping[str, Any] | Path | str,
    proposal: ProposedInvestigation | ClaimIRSubmission | ClaimIR | Mapping[str, Any] | Path | str,
    *,
    policy: VerificationPolicy | BankPolicyPack | Path | str | None = None,
    namespace: str = "sdk_ledger",
    intake_map: TMSMappingSpec | Mapping[str, Any] | Path | str | None = None,
) -> VerificationResult:
    """Deterministically verify an untrusted proposal or structural ClaimIR against a pinned CanonicalLedger."""
    from .verifier import verify_investigation

    led = _coerce_ledger(ledger, namespace=namespace, intake_map=intake_map)
    prop = _coerce_proposal(proposal, ledger=led)
    ver_pol = _coerce_verification_policy(policy)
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
    from collections.abc import Mapping as _Mapping
    from pathlib import Path

    from .sql_proof import audit_sql_query, load_csv_tables_to_readonly_sqlite

    csv_mapping: Mapping[str, Path | bytes | str] | None = None
    if isinstance(warehouse, _Mapping):
        csv_mapping = warehouse
    elif isinstance(warehouse, (str, Path)):
        wh_path = Path(warehouse)
        if wh_path.is_dir():
            csv_mapping = {p.stem: p for p in sorted(wh_path.glob("*.csv"))}
            if not csv_mapping:
                raise ValueError(f"No .csv tables found in warehouse directory: {wh_path}")
        elif wh_path.is_file() and wh_path.suffix.lower() == ".csv":
            table_name = (config.base_table if config is not None and config.base_table else None) or wh_path.stem
            csv_mapping = {table_name: wh_path}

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
    from collections.abc import Mapping as _Mapping

    from .policy_compiler import compile_policy_from_json, compile_sop_policy

    if isinstance(source, _Mapping):
        import json

        return compile_policy_from_json(
            json.dumps(dict(source)).encode("utf-8"),
            baseline_pack=baseline_pack,
            require_smt_audit=require_smt_audit,
            smt_config=smt_config,
        )
    fmt_lit: Any = source_format
    resolved_file = _safe_existing_file(source) if isinstance(source, str) else None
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
) -> CompiledBundle:
    """Verify and compile a signed RFC-8785 / RFC-9942 Evidence Bundle (optionally writing `.zip`)."""
    from pathlib import Path

    from .bundle import compile_signed_bundle, write_bundle_zip
    from .crypto import Ed25519Signer

    eff_signer = signer if signer is not None else Ed25519Signer.generate()
    eff_intake_signer = intake_signer if intake_signer is not None else (eff_signer if intake_map is not None else None)
    led = _coerce_ledger(
        ledger,
        namespace=namespace,
        intake_map=intake_map,
        intake_signer=eff_intake_signer,
    )
    prop = _coerce_proposal(proposal, ledger=led)
    ver_pol = _coerce_verification_policy(policy)
    inst_cfg: FilingInstitutionConfig | None = None
    if filing_config is not None:
        from .fincen_xml import load_filing_institution_config

        inst_cfg = load_filing_institution_config(filing_config)
    bundle = compile_signed_bundle(
        prop,
        led,
        eff_signer,
        policy=ver_pol,
        include_fincen_xml=include_fincen_xml,
        institution=inst_cfg,
        transparency_log=transparency_log,
        compiled_at_utc=compiled_at_utc,
    )
    if out_path is not None:
        write_bundle_zip(bundle, Path(out_path))
    return bundle


def _replay_sdk(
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
    from pathlib import Path

    from .policy import BankPolicyPack
    from .replay import load_historical_cohort_csv, replay_historical_cohort

    default_led: CanonicalLedger | None = None
    if intake_map is not None and isinstance(cases, (Path, str, bytes)):
        from .adapters.tms_intake import ingest_external_tms_export

        ingested = ingest_external_tms_export(cases, spec_or_preset=intake_map, namespace=namespace)
        cohort_cases = ingested.cohort_cases
        default_led = (
            _coerce_ledger(ledger, namespace=namespace, intake_map=intake_map)
            if ledger is not None
            else ingested.ledger
        )
    else:
        cohort_cases = (
            load_historical_cohort_csv(cases)
            if isinstance(cases, (Path, str, bytes))
            else list(cases)
        )
        default_led = (
            _coerce_ledger(ledger, namespace=namespace, intake_map=intake_map)
            if ledger is not None
            else None
        )
    pack: BankPolicyPack | None = None
    if isinstance(policy, BankPolicyPack):
        pack = policy
    elif isinstance(policy, (str, Path)):
        pack = _load_or_compile_policy_pack(policy)
    return replay_historical_cohort(
        cohort_cases,
        default_ledger=default_led,
        policy_pack=pack,
        smt_config=smt_config,
        replayed_at_utc=replayed_at_utc,
        allow_exact_policy_fallback=True,
    )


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
    return _replay_sdk(
        cases,
        ledger=ledger,
        policy=policy,
        smt_config=smt_config,
        replayed_at_utc=replayed_at_utc,
        namespace=namespace,
        intake_map=intake_map,
    )


# ── PEP 562 Lazy Export Registry (100% Backward Compatible With All v1.1/v2.0 Symbols) ──

_LAZY_MODULE_EXPORTS: dict[str, tuple[str, ...]] = {
    ".adapters.amlworld": (
        "ALL_AMLWORLD_TOPOLOGIES",
        "AMLWorldCase",
        "AMLWorldPattern",
        "StreamingExtractionResult",
        "StreamingExtractionStats",
        "generate_synthetic_amlworld_suite",
        "load_amlworld_dataset",
        "stream_extract_amlworld_cases",
    ),
    ".adapters.csv_intake": (
        "load_canonical_csv_bytes",
        "load_canonical_csv_dir",
    ),
    ".adapters.iso20022": (
        "Camt029Resolution",
        "Camt029ResolutionBatch",
        "Camt053Entry",
        "Camt053Statement",
        "Camt056RecallBatch",
        "Camt056RecallRequest",
        "ISO20022Error",
        "Pacs002StatusBatch",
        "Pacs002StatusEntry",
        "Pacs004Batch",
        "Pacs004Return",
        "parse_iso20022_camt029",
        "parse_iso20022_camt053",
        "parse_iso20022_camt056",
        "parse_iso20022_pacs002",
        "parse_iso20022_pacs004",
        "parse_iso20022_pacs008",
    ),
    ".adapters.tms_intake": (
        "INTAKE_MAPPING_DIGEST_DOMAIN",
        "INTAKE_MAPPING_SIG_DOMAIN",
        "INTAKE_MAPPING_VERSION",
        "TMS_PRESET_NAMES",
        "TMS_PRESETS",
        "IntakeMappingCertificate",
        "TMSIntakeError",
        "TMSIntakeResult",
        "TMSMappingSpec",
        "detect_tms_preset",
        "ingest_external_tms_export",
        "load_tms_mapping_spec",
        "verify_intake_mapping_certificate",
    ),
    ".bundle": (
        "ALLOWED_BUNDLE_MEMBERS",
        "BUNDLE_QUORUM_DOMAIN",
        "BUNDLE_SPEC_VERSION",
        "FIXED_ZIP_DATE_TIME",
        "MAX_BUNDLE_COMPRESSION_RATIO",
        "MAX_BUNDLE_UNCOMPRESSED_BYTES",
        "BundleError",
        "BundleSecurityError",
        "CompiledBundle",
        "OfflineAuditReport",
        "ReviewerIndependenceError",
        "SignedApproval",
        "StaleEvidenceError",
        "VerificationFailedError",
        "add_approval_to_bundle_zip",
        "build_bundle_quorum_bytes",
        "compile_signed_bundle",
        "compute_bundle_payload_digest",
        "export_salt_redacted_bundle_zip",
        "extract_verified_fincen_xml",
        "extract_verified_goaml_xml",
        "read_hardened_bundle_zip",
        "resolve_typed_holes_and_reseal",
        "sign_approval_envelope",
        "verify_bundle_files",
        "verify_bundle_zip",
        "write_bundle_zip",
    ),
    ".canary": (
        "CANARY_REPORT_DOMAIN",
        "CANARY_REPORT_VERSION",
        "CanaryCaseResult",
        "CanaryEvaluationReport",
        "CanarySliceSummary",
        "run_canary_evaluation",
        "wilson_score_interval",
    ),
    ".canonical": (
        "CanonicalError",
        "canonical_digest",
        "canonical_json",
        "decimal_string",
        "domain_sha256",
        "exact_sum",
        "exact_sum_strings",
        "parse_positive_money",
        "parse_utc_timestamp",
        "sha256_hex",
        "uuid7",
        "uuid7_from_digest",
    ),
    ".claim_ir": (
        "CLAIM_IR_AST_DOMAIN",
        "CLAIM_IR_COMPILER_VERSION",
        "CLAIM_IR_PROOF_DOMAIN",
        "EXCLUSION_REASON_CODES",
        "QUALITATIVE_OVERRIDE_HOLE_KINDS",
        "AggregateMetricBinding",
        "ClaimIR",
        "ClaimIRCompilationProof",
        "ClaimIRError",
        "ClearanceRefutedError",
        "EventLegBinding",
        "ExclusionReasonCode",
        "FlowChainBinding",
        "NoThresholdBreachBinding",
        "ReversalClearanceBinding",
        "StructuredExclusion",
        "TemporalOwnershipBinding",
        "TypedHole",
        "TypedHoleKind",
        "build_claim_ir_json_schema",
        "compile_claim_ir_submission_to_proposal",
        "compile_claim_ir_to_claims",
        "compile_claim_ir_to_proposal",
        "compile_claim_ir_to_sections",
        "compile_faq4_no_sar_clearance",
        "compute_claim_ir_compilation_proof",
        "validate_exclusion_explanation",
        "verify_claim_ir_compilation_proof",
    ),
    ".completeness": (
        "DEFAULT_FX_RATES_TO_USD",
        "CompletenessPolicy",
        "CompletenessReport",
        "CounterfactualPolicy",
        "LayeringSearchResult",
        "check_material_completeness",
        "convert_amount_to_usd_exact",
        "resolve_subject_accounts",
        "verify_disposition_claims_and_counterfactuals",
    ),
    ".cose_scitt": (
        "COSE_ALG_EDDSA",
        "COSE_ALG_ML_DSA_65",
        "COSE_HDR_CONTENT_TYPE",
        "COSE_HDR_CRIT",
        "COSE_HDR_RECEIPTS",
        "COSE_SIGN1_TAG",
        "VDS_RFC9162_SHA256",
        "CborError",
        "CborTag",
        "cbor_dumps",
        "cbor_loads",
        "encode_cose_consistency_receipt",
        "encode_cose_inclusion_receipt",
        "encode_cose_sign1",
        "encode_scitt_transparent_statement",
        "inspect_cose_algorithm",
        "inspect_cose_inclusion_metadata",
        "verify_cose_consistency_receipt",
        "verify_cose_inclusion_receipt",
        "verify_cose_sign1",
        "verify_scitt_transparent_statement",
    ),
    ".crypto": (
        "APPROVAL_SIG_DOMAIN",
        "BUNDLE_SIG_DOMAIN",
        "HYBRID_PQC_ALGORITHM",
        "HYBRID_PQC_PROTOCOL_PREFIX",
        "MLDSA65_SIGNATURE_BYTES",
        "RECEIPT_SIG_DOMAIN",
        "RELEASE_PROVENANCE_SIG_DOMAIN",
        "AnySigner",
        "CryptoError",
        "Ed25519Signer",
        "HybridEd25519MLDSA65Signer",
        "HybridSignatureEnvelope",
        "HybridSigner",
        "SignatureEnvelope",
        "Signer",
        "compute_hybrid_key_id",
        "compute_key_id",
        "compute_mldsa65_key_id",
        "extract_cose_public_keys",
        "has_mldsa65_public_key",
        "is_mldsa65_available",
        "load_any_signer_from_private_pem",
        "parse_public_key_pem_bundle",
        "serialize_signature_envelope",
        "validate_signature_envelope_structure",
        "verify_any_signature_envelope",
        "verify_ed25519_raw_bytes",
        "verify_ed25519_signature",
        "verify_hybrid_ed25519_mldsa65_signature",
        "verify_mldsa65_raw_bytes",
    ),
    ".demo": (
        "DemoIntegrityError",
        "DemoReport",
        "materialize_starter_workspace",
        "run_demo",
    ),
    ".dossier": (
        "MRM_DOSSIER_DOMAIN",
        "MRM_DOSSIER_SIG_DOMAIN",
        "MRM_DOSSIER_VERSION",
        "DossierArtifactRecord",
        "DossierAudience",
        "DossierError",
        "MRMExaminationDossier",
        "compile_mrm_examination_dossier",
        "export_mrm_examination_dossier",
        "render_dossier_index_html",
        "render_dossier_index_markdown",
        "verify_mrm_examination_dossier",
    ),
    ".drift": (
        "DRIFT_REPORT_DOMAIN",
        "DRIFT_REPORT_SIG_DOMAIN",
        "DRIFT_REPORT_VERSION",
        "FEDERATED_DRIFT_CONSENSUS_DOMAIN",
        "FEDERATED_DRIFT_CONSENSUS_SIG_DOMAIN",
        "FEDERATED_DRIFT_CONSENSUS_VERSION",
        "DriftSignal",
        "FederatedConsensusRegime",
        "FederatedDriftConsensusReport",
        "ForecastEntry",
        "ForecastRegistryAudit",
        "OperationalDriftReport",
        "audit_forecast_registry",
        "compute_psi_and_jsd",
        "evaluate_federated_drift_consensus",
        "evaluate_operational_drift",
        "load_default_forecasts_path",
        "validate_forecasts_markdown_text",
        "verify_federated_drift_consensus_report",
        "verify_operational_drift_report",
    ),
    ".federation": (
        "C2SP_TILES_MANIFEST_DOMAIN",
        "DEFAULT_MIN_K_ANONYMITY",
        "FEDERATED_DRIFT_TELEMETRY_DOMAIN",
        "FEDERATED_DRIFT_TELEMETRY_SIG_DOMAIN",
        "FEDERATION_DIRECTORY_ENTRY_DOMAIN",
        "FEDERATION_EQUIVOCATION_DOMAIN",
        "FEDERATION_PROTOCOL_VERSION",
        "FEDERATION_WITNESS_COSIG_DOMAIN",
        "FEDERATION_WITNESS_SIG_DOMAIN",
        "C2SPTileExportManifest",
        "DirectoryEntryType",
        "EquivocationKind",
        "EquivocationProof",
        "FederatedComplianceDirectory",
        "FederatedDirectoryProof",
        "FederationEquivocationError",
        "FederationError",
        "FederationPrivacyError",
        "RemoteHTTPWitnessClient",
        "SCITTWitness",
        "WitnessCheckpointState",
        "WitnessConflictError",
        "WitnessCosignature",
        "WitnessDescriptor",
        "WitnessQuorumPolicy",
        "ZeroPiiDriftTelemetryPayload",
        "build_zero_pii_drift_telemetry",
        "collect_quorum_cosignatures",
        "compute_c2sp_witness_key_hash4",
        "dispatch_witness_http_add_checkpoint",
        "export_c2sp_tiles",
        "extract_public_key_spki_hashes",
        "extract_statutory_floor_fingerprints",
        "format_c2sp_checkpoint",
        "format_c2sp_cosignature_note_line",
        "format_c2sp_cosignature_v1_input",
        "format_c2sp_tile_path",
        "has_pqc_hybrid_public_key",
        "parse_c2sp_checkpoint",
        "validate_zero_pii_drift_payload",
        "verify_c2sp_cosignature_note_line",
        "verify_c2sp_tile_inclusion",
        "verify_equivocation_proof",
        "verify_federated_314b_exchange",
        "verify_federated_directory_proof",
        "verify_federated_statutory_floors",
        "verify_witness_cosignature",
        "verify_witness_quorum",
        "verify_zero_pii_drift_telemetry_payload",
    ),
    ".goaml_xml": (
        "AMLA_OBLIGED_SECTORS",
        "EU_AMLR_CITATION",
        "GOAML_SCHEMA_VERSION",
        "GOAML_STR_DIGEST_DOMAIN",
        "TYPOLOGY_TO_GOAML_INDICATORS",
        "GoAMLCompilationResult",
        "GoAMLFilingReadiness",
        "GoAMLReportingEntityConfig",
        "GoAMLValidationResult",
        "compile_goaml_str_xml",
        "load_goaml_reporting_entity_config",
        "validate_goaml_str_xml",
    ),
    ".longitudinal": (
        "CTR_AGGREGATION_DOMAIN",
        "CTR_AGGREGATION_SIG_DOMAIN",
        "CTR_AGGREGATION_VERSION",
        "LONGITUDINAL_CHAIN_DOMAIN",
        "LONGITUDINAL_CHAIN_SIG_DOMAIN",
        "LONGITUDINAL_VERSION",
        "STATUTORY_CTR_THRESHOLD_USD",
        "CTRAggregationCertificate",
        "CTRBusinessDaySummary",
        "LongitudinalContinuityCertificate",
        "LongitudinalError",
        "LongitudinalViolation",
        "PriorCaseAnchor",
        "audit_ctr_cash_aggregation",
        "extract_prior_case_anchor_from_bundle_zip",
        "prove_longitudinal_case_continuity",
        "verify_ctr_aggregation_certificate",
        "verify_longitudinal_continuity_certificate",
    ),
    ".fincen_xml": (
        "FilingInstitutionConfig",
        "FinCENCompilationResult",
        "FinCENCyberEventIndicator",
        "FinCENFilingReadiness",
        "FinCENIPAddressIndicator",
        "FinCENXMLValidationResult",
        "compile_fincen_sar_xml",
        "fincen_whole_dollar_ceiling",
        "is_digital_wallet_address",
        "load_filing_institution_config",
        "validate_fincen_ip_address",
        "validate_fincen_sar_xml",
    ),
    ".interbank": (
        "AGENT_MANDATE_CERT_DOMAIN",
        "AGENT_MANDATE_CERT_SIG_DOMAIN",
        "AGENT_MANDATE_DIGEST_DOMAIN",
        "AGENT_MANDATE_SIG_DOMAIN",
        "AGENT_MANDATE_VERSION",
        "FEDWIRE_ISO20022_CUTOVER_UTC",
        "SECTION_314B_CERT_DOMAIN",
        "SECTION_314B_INQUIRY_DOMAIN",
        "SECTION_314B_PROTOCOL_VERSION",
        "SECTION_314B_PSI_DOMAIN",
        "SECTION_314B_RESPONSE_DOMAIN",
        "SECTION_314B_SIG_DOMAIN",
        "TRAVEL_RULE_CERT_DOMAIN",
        "TRAVEL_RULE_SIG_DOMAIN",
        "TRAVEL_RULE_VERSION",
        "AgentMandateAuditCertificate",
        "AgentMandateViolation",
        "AgentPaymentMandate",
        "InterbankProtocolError",
        "IVMS101TransmittalRecord",
        "Section314bInquiry",
        "Section314bParticipantCert",
        "Section314bPurpose",
        "Section314bResponse",
        "SubjectIdentifierKind",
        "TravelRuleComplianceCertificate",
        "TravelRuleProfile",
        "TravelRuleRail",
        "TravelRuleViolation",
        "audit_agent_payment_mandate",
        "audit_travel_rule_ivms101",
        "compute_blinded_314b_subject_token",
        "create_314b_inquiry",
        "create_314b_response",
        "create_agent_payment_mandate",
        "verify_314b_exchange",
        "verify_agent_mandate_certificate",
        "verify_travel_rule_certificate",
    ),
    ".kms": (
        "AWSKMSSigner",
        "AzureKeyVaultSigner",
        "CustodyMode",
        "HttpEnclaveSigner",
        "KMSError",
        "KMSKeySpec",
        "SplitCustodyHybridSigner",
        "compute_aws_sigv4_headers",
        "resolve_signer_from_uri",
    ),
    ".ledger": (
        "LEDGER_SCHEMA_VERSION",
        "AccountRecord",
        "CanonicalLedger",
        "EntityRecord",
        "LedgerError",
        "LedgerIntegrityError",
        "RecordProvenance",
        "RelationshipRecord",
        "SourceFileMeta",
        "TransactionRecord",
        "is_conserved_fx",
        "verify_sql_certificate_ledger_parity",
    ),
    ".llm_adapter": (
        "DEFAULT_TIMEOUT_SECONDS",
        "LOOPBACK_HOSTS",
        "MAX_LLM_RESPONSE_BYTES",
        "MAX_TIMEOUT_SECONDS",
        "AnthropicAdapter",
        "CallableProposerAdapter",
        "GeminiAdapter",
        "LLMAdapterConfigError",
        "LLMAdapterError",
        "LLMAdapterTransportError",
        "LLMAdapterValidationError",
        "OllamaAdapter",
        "OpenAICompatibleAdapter",
        "ProposerAdapter",
        "build_claim_ir_prompt",
        "build_proposer_prompt",
        "parse_and_validate_claim_ir",
        "parse_and_validate_proposal",
        "propose_claim_ir_with_repair",
        "propose_with_repair",
        "strip_markdown_fences",
    ),
    ".mcp_server": (
        "MAX_MCP_MESSAGE_BYTES",
        "MCP_PROTOCOL_VERSION",
        "SUPPORTED_MCP_PROTOCOL_VERSIONS",
        "ArgusMCPServer",
        "MCPProtocolError",
        "dispatch_agent_tool_call",
        "export_agent_tool_schemas",
        "list_mcp_tool_names",
        "parse_mcp_json_strict",
        "run_mcp_stdio_server",
    ),
    ".policy": (
        "ALL_POLICY_ATTRIBUTES",
        "ALL_POLICY_METRICS",
        "DECIMAL_METRICS",
        "INTEGER_METRICS",
        "MAX_AST_DEPTH",
        "MAX_AST_NODES",
        "MAX_POLICY_RULES",
        "POLICY_DIGEST_DOMAIN",
        "POLICY_SCHEMA_VERSION",
        "AllOfExpr",
        "AnyOfExpr",
        "BankPolicyPack",
        "EntityAttributePredicate",
        "ExactPolicyEvalSummary",
        "ImpliesExpr",
        "MetricComparison",
        "NotExpr",
        "PolicyError",
        "PolicyExpr",
        "PolicyRule",
        "RatioComparison",
        "SubjectMetricSnapshot",
        "UBOSubsetRule",
        "amlworld_tuned_policy_pack",
        "ast_metrics",
        "baas_sponsor_bank_policy_pack",
        "evaluate_policy_expr_exact",
        "evaluate_policy_pack_exact",
        "extract_subject_policy_metrics",
        "parse_policy_expr",
        "resolve_ubo_cluster_accounts",
        "us_bsa_institutional_policy_pack",
    ),
    ".policy_compiler": (
        "CompiledPolicyArtifact",
        "PolicyCompilationError",
        "compile_policy_from_csv",
        "compile_policy_from_json",
        "compile_policy_from_yaml",
        "compile_sop_policy",
    ),
    ".proposer": (
        "AGENT_DELEGATION_DIGEST_DOMAIN",
        "AGENT_DELEGATION_SIG_DOMAIN",
        "FORBIDDEN_AGENT_DELEGATION_SCOPES",
        "AgentDelegation",
        "AnalystInterpretation",
        "ClaimIRSubmission",
        "CountEventsClaim",
        "FactualClaim",
        "FlowPathClaim",
        "NarrativeSections",
        "NoThresholdBreachClaim",
        "ProposedInvestigation",
        "ReconciliationStatusClaim",
        "ReversalClearanceClaim",
        "SumByCurrencyClaim",
        "TemporalOwnershipClaim",
        "TimeWindowClaim",
        "sign_agent_delegation",
        "verify_agent_delegation_signature",
    ),
    ".prose_ast": (
        "GroundedSpanProof",
        "ProseDiagnostic",
        "audit_prose_directions",
        "compile_grounded_prose",
        "extract_prose_counts",
        "extract_prose_dates",
        "extract_spelled_amounts",
        "find_unicode_smuggling_issues",
        "parse_english_number",
        "scan_unicode_smuggling",
        "strip_invisible_and_normalize_for_audit",
    ),
    ".queue_completeness": (
        "QUEUE_COMPLETENESS_DOMAIN",
        "QUEUE_COMPLETENESS_SIG_DOMAIN",
        "QUEUE_COMPLETENESS_VERSION",
        "QUEUE_MANIFEST_DOMAIN",
        "AlertQueueEntry",
        "AlertQueueManifest",
        "QueueCaseProofEntry",
        "QueueCompletenessCertificate",
        "QueueCompletenessError",
        "QueueViolation",
        "build_queue_case_proof_from_bundle_zip",
        "load_alert_queue_manifest",
        "prove_alert_queue_completeness",
        "verify_queue_completeness_certificate",
    ),
    ".reconciliation": (
        "CASH_STATEMENT_PART15_ASSET_CLASSES",
        "DAILY_LIQUID_PART15_ASSET_CLASSES",
        "ELIGIBLE_PART15_ASSET_CLASSES",
        "FBO_ATTESTATION_DIGEST_DOMAIN",
        "FBO_ATTESTATION_SIG_DOMAIN",
        "OCC_PS01_CITATION",
        "OCC_PS01_DIGEST_DOMAIN",
        "OCC_PS01_SIG_DOMAIN",
        "OCC_PS01_VERSION",
        "REGULATORY_PROFILE_METADATA",
        "BeneficialOwnerBalance",
        "FboReconciliationAttestation",
        "FboReconciliationBreak",
        "OCCFormPS01Attestation",
        "OCCPart15Break",
        "ReserveAssetHolding",
        "StablecoinRedemptionRecord",
        "audit_occ_part15_ps01_reserves",
        "count_us_business_days_between",
        "reconcile_custodial_fbo",
        "verify_fbo_attestation",
        "verify_occ_ps01_attestation",
    ),
    ".repair": (
        "RepairDirective",
        "RepairFeedback",
        "RepairRunResult",
        "apply_deterministic_repair_directives",
        "build_repair_feedback",
        "verify_and_repair",
    ),
    ".replay": (
        "ALL_EFFECTIVE_ACTIONS",
        "ALL_REPLAY_CATEGORIES",
        "BTL_REPORT_DIGEST_DOMAIN",
        "BTL_REPORT_SIG_DOMAIN",
        "BTL_REPORT_VERSION",
        "OVERRIDE_FIXTURE_DIGEST_DOMAIN",
        "OVERRIDE_FIXTURE_SIG_DOMAIN",
        "OVERRIDE_FIXTURE_VERSION",
        "REPLAY_REPORT_DIGEST_DOMAIN",
        "REPLAY_REPORT_VERSION",
        "BTLRiskFlag",
        "BelowTheLineGovernanceReport",
        "CaseReplayOutcome",
        "CohortReplayReport",
        "EffectivePolicyAction",
        "HistoricalCohortCase",
        "LegacyDisposition",
        "MLROOverrideFixture",
        "NearMissBTLCase",
        "OverrideRegressionItem",
        "OverrideRegressionReport",
        "PolicyTransitionCase",
        "ReplayCategory",
        "ReplayError",
        "SyntheticBTLStressCase",
        "TransitionKind",
        "compare_cohort_policies_btl",
        "export_mlro_override_fixture",
        "load_historical_cohort_csv",
        "normalize_legacy_disposition",
        "replay_historical_cohort",
        "replay_override_fixtures",
        "synthesize_btl_counterexample_witness",
        "verify_btl_governance_report",
        "verify_mlro_override_fixture",
    ),
    ".selective_disclosure": (
        "AUDIENCE_ALLOWED_FIELDS",
        "SAR_EXISTENCE_PRIVILEGED_FIELDS",
        "DisclosedFieldProof",
        "DisclosureAudience",
        "SaltedClaimTree",
        "SaltedFieldLeaf",
        "SelectiveDisclosureProof",
        "TippingOffViolationError",
        "create_selective_disclosure",
        "validate_audience_disclosure_fields",
        "verify_salted_claim_tree",
        "verify_selective_disclosure",
    ),
    ".server": (
        "create_sidecar_app",
    ),
    ".settlement_anchor": (
        "ERC20_TRANSFER_TOPIC0",
        "SETTLEMENT_ANCHOR_DIGEST_DOMAIN",
        "SETTLEMENT_ANCHOR_SIG_DOMAIN",
        "SETTLEMENT_ANCHOR_VERSION",
        "EvmBlockAnchor",
        "EvmReceiptInclusionProof",
        "FedwireContinuityReport",
        "FedwireSequenceWindow",
        "SettlementAnchorCertificate",
        "SettlementAnchorError",
        "SettlementViolation",
        "VerifiedEvmTransferReceipt",
        "audit_fedwire_imad_continuity",
        "build_evm_receipt_mpt_and_proof",
        "encode_eip2718_erc20_transfer_receipt",
        "keccak256",
        "prove_upstream_settlement_completeness",
        "rlp_decode",
        "rlp_encode",
        "verify_evm_receipt_mpt_proof",
        "verify_settlement_anchor_signature",
    ),
    ".smt_policy": (
        "PolicyRegressionReport",
        "SMTConfig",
        "SMTPolicyEvalResult",
        "SMTUnavailableError",
        "SMTViolationSpec",
        "StaticPolicyAuditReport",
        "StaticPolicyFinding",
        "check_policy_regression_smt",
        "is_smt_available",
        "verify_policy_pack_smt",
        "verify_proposal_with_policy_smt",
    ),
    ".sql_proof": (
        "SQL_PROOF_DIGEST_DOMAIN",
        "SQL_PROOF_SIG_DOMAIN",
        "SQL_PROOF_VERSION",
        "SQL_RESULTSET_DIGEST_DOMAIN",
        "EpistemicBaseline",
        "RelationalAuditSpec",
        "RelationalOracleResult",
        "SQLAuditConfig",
        "SQLCompletenessCertificate",
        "SQLProofError",
        "SQLProofViolation",
        "audit_sql_query",
        "compute_result_set_digest",
        "evaluate_relational_spec_exact",
        "is_duckdb_available",
        "load_csv_tables_to_readonly_sqlite",
        "verify_sql_certificate_signature",
    ),
    ".trajectory": (
        "AGENT_TRACE_DIGEST_DOMAIN",
        "AGENT_TRACE_SIG_DOMAIN",
        "AGENT_TRACE_STEP_DOMAIN",
        "TRACE_SPEC_VERSION",
        "AgentInvestigationTrace",
        "AgentTraceStep",
        "TraceStepKind",
        "TraceStepStatus",
        "TrajectoryError",
        "TrajectoryViolation",
        "audit_proposal_against_trajectory",
        "sign_agent_trace",
        "verify_agent_trace_integrity",
    ),
    ".transparency": (
        "STH_DIGEST_DOMAIN",
        "STH_SIG_DOMAIN",
        "ConsistencyProof",
        "InclusionProof",
        "JsonlFileLogStore",
        "LogStore",
        "MemoryLogStore",
        "SignedTreeHead",
        "TransparencyError",
        "TransparencyLog",
        "verify_consistency_proof",
        "verify_inclusion_proof",
        "verify_signed_tree_head",
    ),
    ".ui": (
        "InspectorBundleStore",
        "InspectorVerdict",
        "InspectorViewModel",
        "MorphismStepVM",
        "SealedInspectorArtifact",
        "WebCryptoEnvelopeVM",
        "build_inspector_view_model",
        "build_inspector_view_model_from_zip",
        "compute_sri_sha384",
        "export_bundle_workpaper",
        "export_replay_workpaper_bundle",
        "export_static_inspector_bundle",
        "render_canary_workpaper_html",
        "render_canary_workpaper_markdown",
        "render_inspector_html",
        "render_inspector_markdown",
        "render_llms_txt",
        "render_replay_workpaper_html",
        "render_replay_workpaper_markdown",
    ),
    ".verifier": (
        "VERIFIER_VERSION",
        "VerificationPolicy",
        "VerificationResult",
        "Violation",
        "extract_narrative_amounts",
        "verify_investigation",
    ),
}

_SYMBOL_TO_MODULE: dict[str, str] = {
    sym: mod for mod, syms in _LAZY_MODULE_EXPORTS.items() for sym in syms
}

PRIMARY_SDK_EXPORTS: tuple[str, ...] = (
    "verify",
    "audit_sql",
    "compile_policy",
    "seal",
    "replay",
)

__all__ = [
    "__version__",
    "PRIMARY_SDK_EXPORTS",
    *PRIMARY_SDK_EXPORTS,
    "run_demo",
    "CanonicalLedger",
    "ProposedInvestigation",
    "ClaimIR",
    "TypedHole",
    "BankPolicyPack",
    "SQLCompletenessCertificate",
    "VerificationPolicy",
    "VerificationResult",
    "CompiledBundle",
    "ProposerAdapter",
]


def __getattr__(name: str) -> Any:
    mod_rel = _SYMBOL_TO_MODULE.get(name)
    if mod_rel is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    mod = importlib.import_module(mod_rel, __name__)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__) | set(_SYMBOL_TO_MODULE))


_EAGER_IMPORTED_SUBMODULES: tuple[str, ...] = tuple(
    sorted(m for m in _sys.modules if m.startswith("argus_verify.") and m not in _PRE_IMPORT_SUBMODULES)
)
