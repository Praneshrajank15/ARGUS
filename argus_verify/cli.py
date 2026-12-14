"""Production CLI for `argus` / `argus-verify` (Layer-4 Granola 5-Verb Prune).

Five MECE top-level verbs (zero eager heavy imports -> `--help` < 150 ms):
  argus demo       <=2.0s zero-key live 6-Morphism showcase (pi_INTAKE, pi_SETTLE, pi_SQL, pi_Z3/IR, pi_COSE) + --workspace
  argus verify     Unified deterministic verifier (intake/proposal/seal, bundle/export, settlement, policy, FinCEN, FBO)
  argus audit-sql  Layer-2 anti-LIMIT/join-fanout/float-drift/"Clean Too Good" SQL completeness prover
  argus replay     Layer-3 <2-hr read-only historical cohort shadow auditor & MLRO override regression gate
  argus serve      Hardened FastAPI verification sidecar or zero-dep MCP stdio firewall (--mcp-stdio)

400-day backward-compatible legacy aliases remain invokable without cluttering `--help`:
  keygen, policy-check, verify-proposal, compile, approve, verify-bundle, validate-fincen,
  log-append, log-verify-consistency, disclose, verify-disclosure, ingest-iso20022,
  reconcile-fbo, benchmark.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse
    from collections.abc import Callable

VISIBLE_VERBS: tuple[str, ...] = ("demo", "verify", "audit-sql", "replay", "serve")
_VERB_HELP: dict[str, str] = {
    "demo": "Run <=2.0s zero-key live 6-Morphism showcase (pi_INTAKE + pi_SETTLE + pi_SQL + pi_Z3/IR + pi_COSE) or --workspace",
    "verify": "Verify intake CSVs, proposals (+ --seal), bundles (+ MLRO sign-off/export), settlement rails, policies, FinCEN XML, or FBO reserves",
    "audit-sql": "Prove SQL-to-ledger completeness (anti-LIMIT, join chasm/fan-out, float drift, Clean Too Good)",
    "replay": "Shadow-audit historical bank disposition cohorts or run signed MLRO override regression fixtures",
    "serve": "Start the hardened FastAPI verification sidecar or zero-dep MCP stdio server (--mcp-stdio)",
}
LEGACY_ALIASES: tuple[str, ...] = (
    "keygen",
    "policy-check",
    "verify-proposal",
    "compile",
    "approve",
    "verify-bundle",
    "validate-fincen",
    "log-append",
    "log-verify-consistency",
    "disclose",
    "verify-disclosure",
    "ingest-iso20022",
    "reconcile-fbo",
    "benchmark",
)


def _clean_cli_error(text: str) -> str:
    """Strip external internet documentation URLs (e.g. errors.pydantic.dev) for air-gapped terminals."""
    cleaned_lines = [
        line
        for line in text.splitlines()
        if "https://errors.pydantic.dev/" not in line and "http://errors.pydantic.dev/" not in line
    ]
    cleaned = "\n".join(cleaned_lines).strip()
    return cleaned if cleaned else text


def _emit(payload: dict[str, Any], *, fmt: str = "json", text_summary: str | None = None, err: bool = False) -> None:
    import json

    stream = sys.stderr if err else sys.stdout
    if fmt == "text" and text_summary is not None:
        print(text_summary, file=stream)
    else:
        print(json.dumps(payload, indent=2, sort_keys=True), file=stream)


def _load_signing_key(pem_path: str) -> Any:
    """Load either an Ed25519 or Hybrid Ed25519 + ML-DSA-65 private PEM key."""
    from pathlib import Path

    from .crypto import load_any_signer_from_private_pem

    return load_any_signer_from_private_pem(Path(pem_path).read_bytes())


def _load_signing_key_or_kms(
    pem_path: str | None,
    kms_uri: str | None,
    *,
    allow_insecure_loopback_http: bool = False,
) -> Any:
    """Resolve either a local PEM key path or a zero-dep KMS/Enclave/Split-Custody URI."""
    if pem_path and kms_uri:
        raise ValueError("Specify either --key or --kms-uri, not both")
    if kms_uri:
        from .kms import resolve_signer_from_uri

        return resolve_signer_from_uri(
            kms_uri,
            allow_insecure_loopback_http=allow_insecure_loopback_http,
        )
    if pem_path:
        return _load_signing_key(pem_path)
    return None


def _load_log_signing_key(pem_path: str) -> Any:
    """Load an Ed25519 signer for RFC 9052 SCITT logs (extracting Ed25519 from Hybrid PEM if needed)."""
    from .crypto import HybridEd25519MLDSA65Signer
    from .kms import SplitCustodyHybridSigner

    signer = _load_signing_key(pem_path)
    if isinstance(signer, (HybridEd25519MLDSA65Signer, SplitCustodyHybridSigner)):
        return signer.ed25519_signer
    return signer


def _load_ledger(
    ledger_path_str: str,
    namespace: str = "cli_ledger",
    *,
    sql_cert_path: str | None = None,
    sql_pub_path: str | None = None,
    settlement_anchor_path: str | None = None,
    settlement_pub_path: str | None = None,
    intake_map: str | None = None,
    intake_signer: Any = None,
    intake_pub_path: str | None = None,
) -> Any:
    import json
    from pathlib import Path

    from .adapters.csv_intake import load_canonical_csv_dir
    from .ledger import CanonicalLedger

    sql_pub = Path(sql_pub_path).read_bytes() if sql_pub_path else None
    settle_pub = Path(settlement_pub_path).read_bytes() if settlement_pub_path else None
    intake_pub = Path(intake_pub_path).read_bytes() if intake_pub_path else None

    ledger_path = Path(ledger_path_str)
    if intake_map:
        from .adapters.tms_intake import ingest_external_tms_export

        ledger = ingest_external_tms_export(
            ledger_path,
            spec_or_preset=intake_map,
            namespace=namespace,
            signer=intake_signer,
        ).ledger
    elif ledger_path.is_dir():
        ledger = load_canonical_csv_dir(ledger_path, namespace)
    else:
        data = json.loads(ledger_path.read_text(encoding="utf-8"))
        ledger = CanonicalLedger.from_dict(
            data,
            sql_public_key_pem=sql_pub if sql_cert_path is None else None,
            settlement_public_key_pem=settle_pub if settlement_anchor_path is None else None,
            intake_public_key_pem=intake_pub,
        )

    if sql_cert_path:
        raw_sp = json.loads(Path(sql_cert_path).read_text(encoding="utf-8"))
        if not isinstance(raw_sp, dict):
            raise ValueError("--sql-cert JSON must be an object")
        cert_dict = raw_sp["certificate"] if isinstance(raw_sp.get("certificate"), dict) else raw_sp
        controls = ledger.reconciliation.get("controls") if isinstance(ledger.reconciliation, dict) else None
        existing_settle = (
            ledger.reconciliation.get("settlement_anchor")
            if isinstance(ledger.reconciliation, dict) and settlement_anchor_path is None
            else None
        )
        ledger = CanonicalLedger.build(
            namespace=ledger.namespace,
            entities=list(ledger.entities.values()),
            accounts=list(ledger.accounts.values()),
            relationships=list(ledger.relationships),
            transactions=list(ledger.transactions.values()),
            controls=controls if isinstance(controls, dict) else None,
            source_files=ledger.source_files,
            provenance=ledger.provenance,
            sql_certificate=cert_dict,
            sql_public_key_pem=sql_pub,
            require_passed_sql_proof=True,
            verify_sql_ledger_parity=True,
            settlement_anchor=existing_settle if isinstance(existing_settle, dict) else None,
            settlement_public_key_pem=settle_pub if existing_settle is not None else None,
            require_passed_settlement_anchor=True,
            _allow_unkeyed_signed_sql_proof=(sql_pub is None),
        )

    if settlement_anchor_path:
        raw_sa = json.loads(Path(settlement_anchor_path).read_text(encoding="utf-8"))
        if not isinstance(raw_sa, dict):
            raise ValueError("--settlement-anchor JSON must be an object")
        ledger.bind_settlement_anchor(
            raw_sa,
            public_key_pem=settle_pub,
            require_passed=True,
        )
    return ledger


_MAX_STDIN_BYTES: int = 10 * 1024 * 1024  # 10 MiB bounded stdin pipe cap


def _read_text_arg_or_stdin(path_or_dash: str, *, max_bytes: int = _MAX_STDIN_BYTES) -> str:
    """Read UTF-8 text from a file path or bounded stdin (`-`)."""
    from pathlib import Path

    if path_or_dash == "-":
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            raw: bytes = buf.read(max_bytes + 1)
        else:
            raw = sys.stdin.read(max_bytes + 1).encode("utf-8")
        if len(raw) > max_bytes:
            raise ValueError(f"stdin input exceeded maximum allowed size cap ({max_bytes} bytes)")
        return raw.decode("utf-8")
    return Path(path_or_dash).read_text(encoding="utf-8")


def _load_policy_pack(pack_path: str | None) -> Any:
    if not pack_path:
        return None
    from pathlib import Path

    from .policy import BankPolicyPack
    from .policy_compiler import compile_policy_from_json, compile_sop_policy

    p = Path(pack_path)
    if p.suffix.lower() in (".yaml", ".yml", ".csv"):
        return compile_sop_policy(p, require_smt_audit=False).pack
    raw = p.read_text(encoding="utf-8")
    try:
        return BankPolicyPack.model_validate_json(raw)
    except Exception:
        return compile_policy_from_json(raw.encode("utf-8"), require_smt_audit=False).pack


# ── 5 Visible MECE Verbs ─────────────────────────────────────────────────────


def _cmd_demo(args: argparse.Namespace) -> int:
    from pathlib import Path

    from .demo import DemoIntegrityError, materialize_starter_workspace, run_demo

    out_bundle = Path(args.out_bundle) if args.out_bundle else None
    try:
        report = run_demo(out_bundle_path=out_bundle)
    except DemoIntegrityError as exc:
        _emit({"all_morphisms_passed": False, "error": str(exc)}, fmt=args.format, text_summary=f"DEMO FAILED: {exc}", err=True)
        return 1
    payload = report.to_dict()
    text_out = report.render_text()
    if getattr(args, "export_ui", None):
        from .ui import export_static_inspector_bundle

        ui_summary = export_static_inspector_bundle(Path(args.export_ui))
        payload["ui_export"] = ui_summary
        text_out = f"{text_out}\nUI EXPORTED: {ui_summary['out_dir']} ({len(ui_summary['files'])} files)"
    if getattr(args, "workspace", None):
        ws_summary = materialize_starter_workspace(Path(args.workspace))
        payload["workspace"] = ws_summary
        text_out = (
            f"{text_out}\nWORKSPACE WRITTEN: {ws_summary['workspace_dir']} "
            f"({len(ws_summary['files'])} editable starter files, 0 private keys; see QUICKSTART.txt)"
        )
    _emit(payload, fmt=args.format, text_summary=text_out)
    return 0 if report.all_morphisms_passed else 1


def _resolve_positional_verify_target(args: argparse.Namespace) -> None:
    """Auto-route positional `argus verify <target>` to bundle, FinCEN XML, certificates, disclosure, or policy."""
    import json
    from pathlib import Path

    target = getattr(args, "target", None)
    if not target:
        return

    explicit_conflict = any(
        bool(getattr(args, attr, None))
        for attr in (
            "ledger",
            "proposal",
            "claim_ir",
            "canary",
            "bundle",
            "fincen_xml",
            "disclosure_proof",
            "camt053",
            "owners",
            "sql_cert",
            "settlement_anchor",
            "fbo_attestation",
            "override_fixture",
            "travel_rule",
            "exchange_314b",
            "federated_proof",
            "agent_mandate",
            "drift_check",
            "verify_tiles",
        )
    )
    if explicit_conflict:
        raise ValueError(
            "Do not combine a positional target with explicit --ledger/--proposal/--claim-ir/--canary/--bundle/"
            "--fincen-xml/--disclosure-proof/--camt053/--sql-cert/--settlement-anchor/--fbo-attestation/"
            "--override-fixture/--travel-rule/--314b-exchange/--federated-proof/--agent-mandate/--drift-check/--verify-tiles flags"
        )

    tp = Path(target)
    if not tp.exists():
        raise FileNotFoundError(f"Verification target does not exist: {tp}")
    if tp.is_dir():
        if (tp / "dossier_manifest.json").is_file():
            args.dossier = target
            return
        raise ValueError(f"Positional directory target must be an MRM Examination Dossier containing dossier_manifest.json: {tp}")
    if not tp.is_file():
        raise ValueError(f"Positional verification target must be a file or dossier directory: {tp}")

    sfx = tp.suffix.lower()
    if sfx in (".zip", ".argus"):
        args.bundle = target
        return
    if sfx == ".xml":
        head = tp.read_bytes()[:4096]
        if b"BkToCstmrStmt" in head or b"camt.053" in head:
            raise ValueError(
                "ISO 20022 camt.053 statement detected; run `argus verify --camt053 <xml> --owners <owners.json>`"
            )
        if b"<report" in head and b"EFilingBatchXML" not in head:
            args.goaml_xml = target
            return
        args.fincen_xml = target
        return
    if sfx in (".yaml", ".yml"):
        if args.policy_pack:
            raise ValueError("Specify either positional policy file or --policy-pack, not both")
        args.policy_pack = target
        return
    if sfx == ".csv":
        import csv

        with tp.open("r", encoding="utf-8-sig", newline="") as fh:
            header_row = next(csv.reader(fh), [])
        headers_clean = [h.strip() for h in header_row if h.strip()]
        headers_lower = {h.lower() for h in headers_clean}
        if not {"rule_id", "effect", "description"}.issubset(headers_lower):
            from .adapters.tms_intake import TMSIntakeError, detect_tms_preset

            matched_preset: str | None = None
            try:
                matched_preset, _ = detect_tms_preset(headers_clean)
            except TMSIntakeError:
                matched_preset = None
            if matched_preset is not None:
                raise ValueError(
                    f"Transaction/TMS CSV detected (matched preset {matched_preset!r}); run "
                    f"`argus verify --ledger {tp} --intake-map {matched_preset}` "
                    f"(or add `--claim-ir <claim_ir.json> --seal <out.zip> --key <key.pem>`). "
                    "Run `argus --schema presets` to inspect built-in TMS preset columns."
                )
            tx_markers = {
                "amount",
                "txn_amount",
                "tx_amount",
                "transaction_id",
                "txn_id",
                "tx_id",
                "sender_account_id",
                "receiver_account_id",
                "source_account_id",
                "target_account_id",
                "currency",
                "currency_code",
                "event_at",
                "txn_timestamp",
                "created_at",
            }
            if headers_lower & tx_markers:
                raise ValueError(
                    f"Transaction CSV detected ({tp.name}) rather than a policy SOP CSV "
                    "(policy SOP CSVs require columns rule_id, effect, description). "
                    f"To ingest transactions, run `argus verify --ledger {tp} --intake-map auto` "
                    "(or pass a custom mapping spec). Run `argus --schema presets` to list the 7 built-in TMS presets."
                )
        if args.policy_pack:
            raise ValueError("Specify either positional policy file or --policy-pack, not both")
        args.policy_pack = target
        return
    if sfx == ".json":
        raw_obj = json.loads(tp.read_text(encoding="utf-8"))
        if not isinstance(raw_obj, dict):
            raise ValueError(f"JSON target {tp.name} must be an object")
        if "disclosed_fields" in raw_obj and "field_merkle_root" in raw_obj:
            args.disclosure_proof = target
            return
        if "policy_id" in raw_obj and any(k in raw_obj for k in ("rules", "thresholds", "sop_rules")):
            if args.policy_pack:
                raise ValueError("Specify either positional policy file or --policy-pack, not both")
            args.policy_pack = target
            return
        if "certificate_version" in raw_obj and "anchor_digest" in raw_obj and "rails_verified" in raw_obj:
            args.settlement_anchor = target
            return
        if (
            "certificate_version" in raw_obj
            and "certificate_digest" in raw_obj
            and "result_set_digest" in raw_obj
        ) or (
            isinstance(raw_obj.get("certificate"), dict)
            and "result_set_digest" in raw_obj["certificate"]
        ):
            args.sql_cert = target
            return
        if "attestation_version" in raw_obj and "attestation_digest" in raw_obj and "statement_id" in raw_obj:
            args.fbo_attestation = target
            return
        if "fixture_version" in raw_obj and "fixture_digest" in raw_obj and "override_disposition" in raw_obj:
            args.override_fixture = target
            return
        if (
            raw_obj.get("certificate_version") == "argus-travel-rule-ivms101-v1"
            or "transmittals" in raw_obj
            or "records" in raw_obj
        ):
            args.travel_rule = target
            return
        if (
            ("violation_kind" in raw_obj and "prior_sth" in raw_obj and "conflicting_sth" in raw_obj)
            or ("requester_directory_proof" in raw_obj and "responder_directory_proof" in raw_obj)
            or ("candidate_policy_pack" in raw_obj and "floor_directory_proof" in raw_obj)
            or ("entry_leaf" in raw_obj and "latest_state_leaf" in raw_obj and "witness_cosignatures" in raw_obj)
        ):
            args.federated_proof = target
            return
        if "inquiry" in raw_obj and "requester_cert" in raw_obj and "responder_cert" in raw_obj:
            args.exchange_314b = target
            return
        if raw_obj.get("dossier_version") == "argus-mrm-dossier-v1":
            args.dossier = target
            return
        if raw_obj.get("certificate_version") == "argus-queue-completeness-v1":
            args.queue_cert = target
            return
        if raw_obj.get("attestation_version") == "argus-occ-part15-ps01-v1":
            args.ps01_attestation = target
            return
        if raw_obj.get("spec_version") == "argus-agent-trace-v1":
            args.agent_trace_cert = target
            return
        if (
            raw_obj.get("mandate_version") == "argus-kya-mandate-v1"
            or raw_obj.get("certificate_version") == "argus-kya-mandate-v1"
        ):
            args.agent_mandate = target
            return
        raise ValueError(
            f"Could not auto-detect JSON target {tp.name}; use explicit --ledger/--proposal, --policy-pack, "
            "--disclosure-proof, --sql-cert, --settlement-anchor, --fbo-attestation, --override-fixture, "
            "--travel-rule, --314b-exchange, --federated-proof, or --agent-mandate"
        )
    raise ValueError(f"Unsupported positional target extension {sfx!r}; specify an explicit verification flag")


class _VerifyModeHandlers:
    """Declarative per-mode verification handlers dispatched by `_cmd_verify`."""

    @staticmethod
    def dossier(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .dossier import verify_mrm_examination_dossier
        from .kernel import load_optional_trust_root

        d_pub = Path(args.compiler_pub).read_bytes() if getattr(args, "compiler_pub", None) else None
        rev_pub = Path(args.reviewer_pub).read_bytes() if getattr(args, "reviewer_pub", None) else None
        log_pub = Path(args.log_pub).read_bytes() if getattr(args, "log_pub", None) else None
        sql_pub = Path(args.sql_pub).read_bytes() if getattr(args, "sql_pub", None) else None
        settle_pub = Path(args.settlement_pub).read_bytes() if getattr(args, "settlement_pub", None) else None
        intake_pub = Path(args.intake_pub).read_bytes() if getattr(args, "intake_pub", None) else None
        trace_pub = Path(args.agent_trace_pub).read_bytes() if getattr(args, "agent_trace_pub", None) else None
        gov_pub = Path(args.governance_root_pub).read_bytes() if getattr(args, "governance_root_pub", None) else None
        trust_root_obj = load_optional_trust_root(getattr(args, "trust_root", None))
        trust_eval_time = getattr(args, "trust_eval_time", None)
        qpol_obj = None
        if getattr(args, "quorum_policy", None):
            from .federation import WitnessQuorumPolicy

            qpol_obj = WitnessQuorumPolicy.from_dict(json.loads(Path(args.quorum_policy).read_text(encoding="utf-8")))
        dos_exp_aud: Any = getattr(args, "audience", None)
        ok_dos, errs_dos, dos_summary = verify_mrm_examination_dossier(
            Path(str(args.dossier)),
            public_key_pem=d_pub,
            expected_audience=dos_exp_aud,
            compiler_public_key_pem=d_pub,
            reviewer_public_key_pem=rev_pub,
            log_public_key_pem=log_pub,
            sql_public_key_pem=sql_pub,
            settlement_public_key_pem=settle_pub,
            intake_public_key_pem=intake_pub,
            agent_trace_public_key_pem=trace_pub,
            witness_quorum_policy=qpol_obj,
            trust_root=trust_root_obj,
            governance_root_public_key_pem=gov_pub,
            trust_evaluation_time_utc=trust_eval_time,
        )
        _emit(
            dos_summary,
            fmt=fmt,
            text_summary=(
                f"MRM EXAMINATION DOSSIER VERIFIED (audience={dos_summary.get('audience')}, artifacts={dos_summary.get('artifact_count')})"
                if ok_dos
                else f"MRM EXAMINATION DOSSIER FAILED ({len(errs_dos)} error(s): {errs_dos[:3]})"
            ),
        )
        return 0 if ok_dos else 1

    @staticmethod
    def prove_queue(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .federation import WitnessQuorumPolicy
        from .kernel import load_optional_trust_root
        from .queue_completeness import (
            QueueCaseProofEntry,
            build_queue_case_proof_from_bundle_zip,
            load_alert_queue_manifest,
            prove_alert_queue_completeness,
        )

        qman_path = getattr(args, "queue_manifest", None)
        qproofs_path = getattr(args, "queue_proofs", None)
        if not qman_path or not qproofs_path:
            msg = "--prove-queue / --queue-manifest requires both --queue-manifest <manifest.json> and --queue-proofs <proofs.json|bundle_dir>"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        qman = load_alert_queue_manifest(Path(qman_path))
        comp_pub_q = Path(args.compiler_pub).read_bytes() if getattr(args, "compiler_pub", None) else None
        log_pub_q = Path(args.log_pub).read_bytes() if getattr(args, "log_pub", None) else None
        trust_root_q = load_optional_trust_root(getattr(args, "trust_root", None))
        trust_eval_time_q = getattr(args, "trust_eval_time", None)
        if log_pub_q is None and trust_root_q is None:
            msg = "--prove-queue requires --log-pub <scitt_log.pub.pem> or --trust-root <trust_root.json> to offline-verify SCITT inclusion receipts"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        qp_p = Path(qproofs_path)
        qproofs: list[QueueCaseProofEntry] = []
        if qp_p.is_dir():
            for zp in sorted(qp_p.glob("*.zip")):
                qproofs.append(build_queue_case_proof_from_bundle_zip(zp))
        else:
            from .canonical import loads_strict_json

            raw_qp = loads_strict_json(qp_p.read_bytes())
            items = raw_qp.get("case_proofs", raw_qp) if isinstance(raw_qp, dict) else raw_qp
            if not isinstance(items, list):
                raise ValueError("--queue-proofs JSON must be a list of QueueCaseProofEntry objects")
            qproofs = [QueueCaseProofEntry.from_dict(p) for p in items]
        auth_pols_arg = getattr(args, "authorized_policy_digest", None)
        from .canonical import loads_strict_json as _load_q_strict

        qpol_q = (
            WitnessQuorumPolicy.from_dict(_load_q_strict(Path(args.quorum_policy).read_bytes()))
            if getattr(args, "quorum_policy", None)
            else None
        )
        q_signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        eff_comp_pub_q = comp_pub_q or (q_signer.public_key_pem() if (q_signer is not None and trust_root_q is None) else None)
        qcert = prove_alert_queue_completeness(
            qman,
            qproofs,
            log_public_key_pem=log_pub_q,
            authorized_policy_digests=tuple(auth_pols_arg) if auth_pols_arg else None,
            max_decision_latency_hours=int(getattr(args, "max_decision_latency_hours", 720)),
            compiler_public_key_pem=eff_comp_pub_q,
            witness_quorum_policy=qpol_q,
            signer=q_signer,
            trust_root=trust_root_q,
            evaluation_time_utc=trust_eval_time_q,
        )
        q_pure = qcert.to_dict()
        out_q = getattr(args, "prove_queue", None) or args.out
        if out_q and str(out_q) != "-":
            Path(out_q).parent.mkdir(parents=True, exist_ok=True)
            Path(out_q).write_text(json.dumps(q_pure, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        q_dict = dict(q_pure)
        q_dict["verified"] = qcert.status == "VERIFIED"
        if q_signer is not None:
            q_dict["signer_public_key_pem"] = q_signer.public_key_pem().decode("utf-8")
        _emit(
            q_dict,
            fmt=fmt,
            text_summary=(
                f"QUEUE COMPLETENESS {qcert.status}: {qcert.verified_alerts}/{qcert.total_alerts} "
                f"(bypassed={len(qcert.bypassed_case_ids)}, violations={len(qcert.violations)})"
            ),
        )
        return 0 if qcert.status == "VERIFIED" else 1

    @staticmethod
    def queue_cert(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .queue_completeness import verify_queue_completeness_certificate

        raw_qc = json.loads(Path(args.queue_cert).read_text(encoding="utf-8"))
        q_pub = Path(args.compiler_pub).read_bytes() if getattr(args, "compiler_pub", None) else None
        ok_qc, errs_qc = verify_queue_completeness_certificate(raw_qc, public_key_pem=q_pub)
        q_st = str(raw_qc.get("status", "UNKNOWN"))
        if q_st != "VERIFIED":
            errs_qc.append(f"QueueCompletenessCertificate status is {q_st}, not VERIFIED")
        ok_qf = ok_qc and not errs_qc and q_st == "VERIFIED"
        _emit(
            {
                "verified": ok_qf,
                "certificate_type": "QueueCompletenessCertificate",
                "status": q_st,
                "certificate_digest": raw_qc.get("certificate_digest"),
                "errors": errs_qc,
            },
            fmt=fmt,
            text_summary=f"QUEUE CERTIFICATE {'VERIFIED' if ok_qf else 'FAILED'} (status={q_st})",
        )
        return 0 if ok_qf else 1

    @staticmethod
    def ps01(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .adapters.iso20022 import parse_iso20022_camt053
        from .reconciliation import audit_occ_part15_ps01_reserves

        liab_arg = getattr(args, "ps01_liabilities", None)
        if not liab_arg:
            msg = "--ps01-reserves requires --ps01-liabilities <exact_decimal_string>"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        raw_res = json.loads(Path(args.ps01_reserves).read_text(encoding="utf-8"))
        holdings = raw_res.get("reserve_holdings", raw_res) if isinstance(raw_res, dict) else raw_res
        if not isinstance(holdings, list):
            raise ValueError("--ps01-reserves JSON must be a list of ReserveAssetHolding objects")
        redemptions: list[Any] = []
        if getattr(args, "ps01_redemptions", None):
            raw_red = json.loads(Path(args.ps01_redemptions).read_text(encoding="utf-8"))
            r_items = raw_red.get("redemption_records", raw_red) if isinstance(raw_red, dict) else raw_red
            if not isinstance(r_items, list):
                raise ValueError("--ps01-redemptions JSON must be a list of StablecoinRedemptionRecord objects")
            redemptions = r_items
        stmt_ps = parse_iso20022_camt053(Path(args.camt053).read_bytes()) if args.camt053 else None
        ps_signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        att_ps = audit_occ_part15_ps01_reserves(
            str(getattr(args, "ps01_issuer_id", None) or "PPSI-ISSUER"),
            str(liab_arg),
            holdings,
            redemption_records=redemptions,
            camt053_statement=stmt_ps,
            reporting_period_end_utc=getattr(args, "reference_utc", None),
            signer=ps_signer,
        )
        ps_pure = att_ps.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(ps_pure, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        ps_dict = dict(ps_pure)
        ps_dict["verified"] = att_ps.status == "COMPLIANT"
        if ps_signer is not None:
            ps_dict["signer_public_key_pem"] = ps_signer.public_key_pem().decode("utf-8")
        _emit(
            ps_dict,
            fmt=fmt,
            text_summary=(
                f"OCC FORM PS-01 {att_ps.status} (coverage={att_ps.reserve_coverage_ratio}, "
                f"daily_liq={att_ps.daily_liquidity_ratio}, breaks={len(att_ps.breaks)})"
            ),
        )
        return 0 if att_ps.status == "COMPLIANT" else 1

    @staticmethod
    def ps01_cert(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .reconciliation import verify_occ_ps01_attestation

        raw_ps = json.loads(Path(args.ps01_attestation).read_text(encoding="utf-8"))
        ps_pub = Path(args.compiler_pub).read_bytes() if getattr(args, "compiler_pub", None) else None
        log_pub_ps = Path(args.log_pub).read_bytes() if getattr(args, "log_pub", None) else None
        ok_ps, errs_ps = verify_occ_ps01_attestation(raw_ps, public_key_pem=ps_pub, log_public_key_pem=log_pub_ps)
        ps_st = str(raw_ps.get("status", "UNKNOWN"))
        if ps_st != "COMPLIANT":
            errs_ps.append(f"OCCFormPS01Attestation status is {ps_st}, not COMPLIANT")
        ok_psf = ok_ps and not errs_ps and ps_st == "COMPLIANT"
        _emit(
            {
                "verified": ok_psf,
                "certificate_type": "OCCFormPS01Attestation",
                "status": ps_st,
                "attestation_digest": raw_ps.get("attestation_digest"),
                "errors": errs_ps,
            },
            fmt=fmt,
            text_summary=f"OCC FORM PS-01 ATTESTATION {'VERIFIED' if ok_psf else 'FAILED'} (status={ps_st})",
        )
        return 0 if ok_psf else 1

    @staticmethod
    def goaml_xml(args: argparse.Namespace, fmt: str) -> int:
        from pathlib import Path

        from .goaml_xml import validate_goaml_str_xml

        res_ga = validate_goaml_str_xml(Path(args.goaml_xml).read_bytes())
        _emit(
            res_ga.to_dict(),
            fmt=fmt,
            text_summary=(
                f"GOAML 5.0 STR XML VALID (readiness={res_ga.filing_readiness})"
                if res_ga.valid
                else f"GOAML 5.0 STR XML INVALID: {res_ga.errors[:3]}"
            ),
        )
        return 0 if res_ga.valid else 1

    @staticmethod
    def agent_trace_cert(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .trajectory import verify_agent_trace_integrity

        raw_tr = json.loads(Path(args.agent_trace_cert).read_text(encoding="utf-8"))
        tr_pub_path = getattr(args, "agent_trace_pub", None) or getattr(args, "compiler_pub", None)
        tr_pub = Path(tr_pub_path).read_bytes() if tr_pub_path else None
        ok_tr_i, errs_tr_i = verify_agent_trace_integrity(raw_tr, public_key_pem=tr_pub)
        _emit(
            {
                "verified": ok_tr_i,
                "certificate_type": "AgentInvestigationTrace",
                "trace_digest": raw_tr.get("trace_digest"),
                "step_count": len(raw_tr.get("steps") or []),
                "errors": errs_tr_i,
            },
            fmt=fmt,
            text_summary=f"AGENT TRACE {'VERIFIED' if ok_tr_i else 'FAILED'}",
        )
        return 0 if ok_tr_i else 1

    @staticmethod
    def ctr_only(args: argparse.Namespace, fmt: str) -> int:
        from .longitudinal import audit_ctr_cash_aggregation

        if not args.ledger or not getattr(args, "subject_id", None):
            msg = "--ctr-check (standalone) requires --ledger and --subject-id"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        c_ledger = _load_ledger(args.ledger, namespace=args.namespace, intake_map=getattr(args, "intake_map", None))
        c_signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        ctr_cert = audit_ctr_cash_aggregation(
            c_ledger,
            str(args.subject_id),
            business_day_tz=str(getattr(args, "ctr_tz", "America/New_York") or "America/New_York"),
            signer=c_signer,
        )
        ctr_dict = ctr_cert.to_dict()
        _emit(
            ctr_dict,
            fmt=fmt,
            text_summary=f"CTR CASH AGGREGATION {ctr_cert.status} (tz={ctr_cert.business_day_tz}, undeclared={len(ctr_cert.undeclared_ctr_days)})",
        )
        return 0 if ctr_cert.status == "VERIFIED" else 1

    @staticmethod
    def prove_settlement(args: argparse.Namespace, fmt: str) -> int:
        return _run_prove_settlement(args, out_path=str(args.prove_settlement), fmt=fmt)

    @staticmethod
    def approve_bundle(args: argparse.Namespace, fmt: str) -> int:
        if not args.bundle:
            msg = "--approve-out requires --bundle <bundle.zip> (or a positional .zip target)"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        if not getattr(args, "reviewer_id", None) or not args.key:
            msg = "--approve-out requires both --reviewer-id and --key <reviewer_private.pem>"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        return _run_bundle_approval(args, out_path=str(args.approve_out), fmt=fmt)

    @staticmethod
    def canary(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .canary import run_canary_evaluation

        rep = run_canary_evaluation()
        rep_dict = rep.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(rep_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary = (
            f"CANARY GATE {'PASSED' if rep.gate_passed else 'FAILED'}: "
            f"total={rep.total_cases} (TN={rep.true_negatives}, TP={rep.true_positives}, "
            f"FP={rep.false_rejections}, FN={rep.false_acceptances}, MCC={rep.matthews_corrcoef}, "
            f"FRR_95={rep.frr_wilson_95})"
        )
        _emit(rep_dict, fmt=fmt, text_summary=summary)
        return 0 if rep.gate_passed else 1

    @staticmethod
    def ledger_only(args: argparse.Namespace, fmt: str) -> int:
        import json
        from decimal import Decimal
        from pathlib import Path

        from .canonical import decimal_string, exact_sum

        intake_key_arg = getattr(args, "intake_key", None)
        kms_uri_lo = getattr(args, "kms_uri", None)
        allow_lb_lo = bool(getattr(args, "allow_insecure_loopback_http", False))
        lo_signer = (
            _load_signing_key(intake_key_arg)
            if intake_key_arg
            else _load_signing_key_or_kms(args.key, kms_uri_lo, allow_insecure_loopback_http=allow_lb_lo)
        )
        lo_ledger = _load_ledger(
            str(args.ledger),
            namespace=args.namespace,
            sql_cert_path=getattr(args, "sql_cert", None),
            sql_pub_path=getattr(args, "sql_pub", None),
            settlement_anchor_path=getattr(args, "settlement_anchor", None),
            settlement_pub_path=getattr(args, "settlement_pub", None),
            intake_map=getattr(args, "intake_map", None),
            intake_signer=lo_signer,
            intake_pub_path=getattr(args, "intake_pub", None),
        )
        vols: dict[str, list[Decimal]] = {}
        for tx in lo_ledger.transactions.values():
            vols.setdefault(tx.currency, []).append(Decimal(tx.amount))
        vol_str = {ccy: decimal_string(exact_sum(vals)) for ccy, vals in sorted(vols.items())}
        im_cert_dict = (
            dict(lo_ledger.reconciliation["intake_mapping"])
            if isinstance(lo_ledger.reconciliation.get("intake_mapping"), dict)
            else None
        )
        lo_payload: dict[str, Any] = {
            "verified": True,
            "mode": "LEDGER_INTAKE_AUDIT",
            "namespace": lo_ledger.namespace,
            "ledger_digest": lo_ledger.ledger_digest(),
            "entity_count": len(lo_ledger.entities),
            "account_count": len(lo_ledger.accounts),
            "relationship_count": len(lo_ledger.relationships),
            "transaction_count": len(lo_ledger.transactions),
            "volume_by_currency": vol_str,
            "intake_certificate": im_cert_dict,
            "intake_signed": bool(im_cert_dict and im_cert_dict.get("signature")),
        }
        if lo_signer is not None and im_cert_dict is not None:
            lo_payload["signer_public_key_pem"] = lo_signer.public_key_pem().decode("utf-8")
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(
                json.dumps(lo_ledger.to_dict(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            lo_payload["written_ledger_path"] = str(out_p)
        _emit(
            lo_payload,
            fmt=fmt,
            text_summary=(
                f"LEDGER VERIFIED ({lo_ledger.namespace}: {len(lo_ledger.transactions)} tx, "
                f"{len(lo_ledger.entities)} entities, volume={vol_str}, "
                f"intake_signed={lo_payload['intake_signed']}, digest={lo_ledger.ledger_digest()[:16]}...)"
            ),
        )
        return 0

    @staticmethod
    def proposal(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        auto_clear_mode = bool(getattr(args, "auto_clear_no_sar", False))
        claim_ir_arg = getattr(args, "claim_ir", None)
        if bool(args.proposal) and bool(claim_ir_arg):
            msg = "Specify either --proposal or --claim-ir, not both"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        if not auto_clear_mode and not (args.ledger and (args.proposal or claim_ir_arg)):
            msg = (
                "Proposal verification requires --ledger and either --proposal, --claim-ir, or --auto-clear-no-sar "
                "(or pass --intake-map / --intake-pub with --ledger for standalone TMS intake audit)"
            )
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        if auto_clear_mode and not (args.ledger and getattr(args, "case_id", None) and getattr(args, "subject_id", None)):
            msg = "--auto-clear-no-sar requires --ledger, --case-id, and --subject-id"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        from .claim_ir import (
            ClaimIRError,
            ClearanceRefutedError,
            compile_faq4_no_sar_clearance,
        )
        from .kernel import coerce_surface_proposal
        from .smt_policy import SMTUnavailableError
        from .verifier import VerificationPolicy, verify_investigation

        seal_signer: Any = None
        if args.seal:
            from .crypto import Ed25519Signer, HybridEd25519MLDSA65Signer

            kms_uri = getattr(args, "kms_uri", None)
            allow_lb = bool(getattr(args, "allow_insecure_loopback_http", False))
            if args.key or kms_uri:
                seal_signer = _load_signing_key_or_kms(args.key, kms_uri, allow_insecure_loopback_http=allow_lb)
            elif args.ephemeral_key:
                seal_signer = (
                    HybridEd25519MLDSA65Signer.generate()
                    if getattr(args, "hybrid", False)
                    else Ed25519Signer.generate()
                )
            else:
                msg = "--seal requires --key PEM or --kms-uri (or explicit --ephemeral-key for non-production runs)"
                _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
                return 2

        intake_key_arg = getattr(args, "intake_key", None)
        eff_intake_signer = (
            _load_signing_key(intake_key_arg)
            if intake_key_arg
            else (seal_signer if (args.seal and getattr(args, "intake_map", None)) else None)
        )

        ledger = _load_ledger(
            args.ledger,
            namespace=args.namespace,
            sql_cert_path=getattr(args, "sql_cert", None),
            sql_pub_path=getattr(args, "sql_pub", None),
            settlement_anchor_path=getattr(args, "settlement_anchor", None),
            settlement_pub_path=getattr(args, "settlement_pub", None),
            intake_map=getattr(args, "intake_map", None),
            intake_signer=eff_intake_signer,
            intake_pub_path=getattr(args, "intake_pub", None),
        )
        raw_trace_obj: dict[str, Any] | None = None
        if getattr(args, "agent_trace", None):
            raw_trace_obj = json.loads(Path(args.agent_trace).read_text(encoding="utf-8"))
        trace_pub_bytes = (
            Path(args.agent_trace_pub).read_bytes()
            if getattr(args, "agent_trace_pub", None)
            else None
        )
        pack = _load_policy_pack(args.policy_pack)
        try:
            if auto_clear_mode:
                proposal, _ = compile_faq4_no_sar_clearance(
                    str(args.case_id),
                    str(args.subject_id),
                    ledger,
                    policy_pack=pack,
                    allow_exact_policy_fallback=True,
                    agent_trace=raw_trace_obj,
                    agent_trace_public_key_pem=trace_pub_bytes,
                )
            elif claim_ir_arg:
                raw_ir_obj = json.loads(_read_text_arg_or_stdin(claim_ir_arg))
                proposal = coerce_surface_proposal(ledger, claim_ir_input=raw_ir_obj)
            else:
                raw_prop_obj = json.loads(_read_text_arg_or_stdin(args.proposal))
                proposal = coerce_surface_proposal(ledger, proposal_input=raw_prop_obj)
        except ClearanceRefutedError as exc:
            ref_out = exc.verification_result.to_dict()
            ref_out["faq4_auto_cleared"] = False
            _emit(
                ref_out,
                fmt=fmt,
                text_summary=f"FAQ-4 AUTO-CLEARANCE REFUTED: {exc}",
                err=(fmt == "text"),
            )
            return 1
        except ClaimIRError as exc:
            clean_err = _clean_cli_error(str(exc))
            hint = "Run `argus --schema claim-ir` (or `argus --schema verify`) for exact ClaimIR/Proposal schema fields."
            _emit(
                {"error": clean_err, "error_type": type(exc).__name__, "hint": hint, "exit_code": 1, "verified": False},
                fmt=fmt,
                text_summary=f"CLAIM-IR ERROR: {clean_err}\nHINT: {hint}",
                err=True,
            )
            return 1
        except ValueError as exc:
            clean_err = _clean_cli_error(str(exc))
            hint = "Run `argus --schema claim-ir` (or `argus --schema verify`) for exact ClaimIR/Proposal schema fields."
            _emit(
                {"error": clean_err, "error_type": type(exc).__name__, "hint": hint, "exit_code": 2, "verified": False},
                fmt=fmt,
                text_summary=f"INPUT SCHEMA ERROR ({type(exc).__name__}): {clean_err}\nHINT: {hint}",
                err=True,
            )
            return 2
        req_ir = bool(getattr(args, "require_claim_ir", False))
        req_smt = bool(getattr(args, "require_smt", False))
        pol = (
            VerificationPolicy(
                bank_policy_pack=pack,
                require_structural_claim_ir=req_ir,
                allow_exact_policy_fallback=not req_smt,
                agent_trace=raw_trace_obj,
                agent_trace_public_key_pem=trace_pub_bytes,
            )
            if (pack is not None or req_ir or raw_trace_obj is not None or auto_clear_mode)
            else None
        )

        if args.seal:
            from .bundle import VerificationFailedError, compile_signed_bundle, write_bundle_zip
            from .transparency import JsonlFileLogStore, TransparencyLog

            signer = seal_signer

            tlog = None
            if args.log_file:
                if not args.log_key:
                    msg = "--log-key is required when --log-file is supplied"
                    _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
                    return 2
                log_signer = _load_log_signing_key(args.log_key)
                tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))

            inst_cfg = None
            if getattr(args, "filing_config", None):
                from .fincen_xml import load_filing_institution_config

                inst_cfg = load_filing_institution_config(Path(args.filing_config))
            try:
                bundle = compile_signed_bundle(
                    proposal,
                    ledger,
                    signer,
                    policy=pol,
                    include_fincen_xml=not args.no_fincen_xml,
                    institution=inst_cfg,
                    transparency_log=tlog,
                )
            except SMTUnavailableError as exc:
                _emit({"error": str(exc), "verified": False}, fmt=fmt, text_summary=str(exc), err=True)
                return 2
            except VerificationFailedError as exc:
                d_fail = exc.result.to_dict()
                _emit(
                    d_fail,
                    fmt=fmt,
                    text_summary=f"FAIL-CLOSED: {len(exc.result.violations)} violation(s) blocked sealing",
                    err=(fmt == "text"),
                )
                return 1

            out_path = write_bundle_zip(bundle, Path(args.seal))
            payload = {
                "status": "COMPILED_AND_SIGNED",
                "bundle_path": str(out_path),
                "bundle_id": bundle.bundle_id,
                "disposition": bundle.disposition,
                "classification": bundle.classification,
                "payload_digest": bundle.payload_digest,
                "ledger_digest": bundle.ledger_digest,
                "policy_digest": bundle.policy_digest,
                "field_merkle_root": bundle.field_merkle_root,
                "compiler_key_id": signer.key_id,
                "scitt_leaf_index": bundle.scitt_inclusion_proof.leaf_index if bundle.scitt_inclusion_proof else None,
                "fincen_filing_readiness": (
                    (bundle.manifest.get("fincen_reconciliation") or {}).get("filing_readiness")
                    if isinstance(bundle.manifest.get("fincen_reconciliation"), dict)
                    else None
                ),
            }
            _emit(payload, fmt=fmt, text_summary=f"SEALED {out_path} (bundle_id={bundle.bundle_id})")
            return 0

        try:
            res = verify_investigation(proposal, ledger, policy=pol)
        except SMTUnavailableError as exc:
            _emit({"error": str(exc), "passed": False}, fmt=fmt, text_summary=str(exc), err=True)
            return 2
        res_out = res.to_dict()
        passed_all = res.passed
        prior_cases_path = getattr(args, "prior_cases", None)
        if prior_cases_path:
            from .longitudinal import prove_longitudinal_case_continuity

            raw_priors = json.loads(Path(prior_cases_path).read_text(encoding="utf-8"))
            if not isinstance(raw_priors, list):
                raise ValueError("--prior-cases JSON must be a list of PriorCaseAnchor objects")
            lc_cert = prove_longitudinal_case_continuity(
                proposal,
                ledger,
                raw_priors,
                bank_policy_pack=pack,
            )
            res_out["longitudinal_certificate"] = lc_cert.to_dict()
            if lc_cert.status != "VERIFIED":
                passed_all = False
        if bool(getattr(args, "ctr_check", False)):
            from .longitudinal import audit_ctr_cash_aggregation

            ctr_cert = audit_ctr_cash_aggregation(
                ledger,
                proposal.subject_id,
                business_day_tz=str(getattr(args, "ctr_tz", "America/New_York") or "America/New_York"),
            )
            res_out["ctr_certificate"] = ctr_cert.to_dict()
            if ctr_cert.status != "VERIFIED":
                passed_all = False
        res_out["passed"] = passed_all
        _emit(
            res_out,
            fmt=fmt,
            text_summary=(
                f"VERIFIED (disposition={proposal.disposition}, claims={res.claims_checked})"
                if passed_all
                else f"FAILED ({len(res.violations)} violation(s): {[v.code for v in res.violations]})"
            ),
        )
        return 0 if passed_all else 1

    @staticmethod
    def bundle(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .bundle import (
            BundleError,
            export_salt_redacted_bundle_zip,
            extract_verified_fincen_xml,
            extract_verified_goaml_xml,
            verify_bundle_zip,
        )
        from .kernel import load_optional_trust_root
        from .smt_policy import SMTUnavailableError

        comp_pub = Path(args.compiler_pub).read_bytes() if args.compiler_pub else None
        rev_pub = Path(args.reviewer_pub).read_bytes() if args.reviewer_pub else None
        log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
        sql_pub = Path(args.sql_pub).read_bytes() if args.sql_pub else None
        settle_pub = Path(args.settlement_pub).read_bytes() if getattr(args, "settlement_pub", None) else None
        intake_pub = Path(args.intake_pub).read_bytes() if getattr(args, "intake_pub", None) else None
        trace_pub = Path(args.agent_trace_pub).read_bytes() if getattr(args, "agent_trace_pub", None) else None
        trust_root_b = load_optional_trust_root(getattr(args, "trust_root", None))
        trust_eval_time = getattr(args, "trust_eval_time", None)
        src_dir = Path(args.source_dir) if args.source_dir else None
        pack = _load_policy_pack(args.policy_pack)
        qpol_path = getattr(args, "quorum_policy", None)
        qpol_obj = None
        if qpol_path:
            from .federation import WitnessQuorumPolicy

            qpol_obj = WitnessQuorumPolicy.from_dict(json.loads(Path(qpol_path).read_text(encoding="utf-8")))

        extract_xml_out = getattr(args, "extract_fincen_xml", None)
        if extract_xml_out:
            try:
                ext_res = extract_verified_fincen_xml(
                    Path(args.bundle),
                    out_xml_path=Path(extract_xml_out),
                    compiler_public_key_pem=comp_pub,
                    reviewer_public_key_pem=rev_pub,
                    log_public_key_pem=log_pub,
                    sql_public_key_pem=sql_pub,
                    settlement_public_key_pem=settle_pub,
                    intake_public_key_pem=intake_pub,
                    agent_trace_public_key_pem=trace_pub,
                    trust_root=trust_root_b,
                    trust_evaluation_time_utc=trust_eval_time,
                    witness_quorum_policy=qpol_obj,
                    policy_pack=pack,
                    require_approval=not bool(getattr(args, "allow_unapproved_draft", False)),
                    require_scitt=args.require_scitt,
                    require_witness_quorum=bool(getattr(args, "require_witness_quorum", False)),
                    require_submission_ready_tin=not bool(getattr(args, "allow_draft_tin", False)),
                )
            except BundleError as exc:
                _emit(
                    {"error": str(exc), "verified": False, "status": "FINCEN_XML_EXTRACTION_BLOCKED"},
                    fmt=fmt,
                    text_summary=f"FINCEN XML EXTRACTION BLOCKED: {exc}",
                    err=True,
                )
                return 1
            except SMTUnavailableError as exc:
                _emit({"error": str(exc), "verified": False}, fmt=fmt, text_summary=str(exc), err=True)
                return 2
            _emit(
                ext_res,
                fmt=fmt,
                text_summary=(
                    f"FINCEN XML EXTRACTED: {ext_res['out_xml_path']} "
                    f"(readiness={ext_res['filing_readiness']}, amount=${ext_res['total_suspicious_amount']})"
                ),
            )
            return 0

        extract_goaml_out = getattr(args, "extract_goaml_xml", None)
        if extract_goaml_out:
            goaml_cfg_path = getattr(args, "goaml_config", None)
            try:
                ext_ga = extract_verified_goaml_xml(
                    Path(args.bundle),
                    goaml_config=Path(goaml_cfg_path) if goaml_cfg_path else None,
                    out_xml_path=Path(extract_goaml_out),
                    compiler_public_key_pem=comp_pub,
                    reviewer_public_key_pem=rev_pub,
                    log_public_key_pem=log_pub,
                    sql_public_key_pem=sql_pub,
                    settlement_public_key_pem=settle_pub,
                    intake_public_key_pem=intake_pub,
                    agent_trace_public_key_pem=trace_pub,
                    trust_root=trust_root_b,
                    trust_evaluation_time_utc=trust_eval_time,
                    witness_quorum_policy=qpol_obj,
                    policy_pack=pack,
                    require_approval=not bool(getattr(args, "allow_unapproved_draft", False)),
                    require_scitt=args.require_scitt,
                    require_witness_quorum=bool(getattr(args, "require_witness_quorum", False)),
                    require_submission_ready=not bool(getattr(args, "allow_draft_goaml", False)),
                )
            except BundleError as exc:
                _emit(
                    {"error": str(exc), "verified": False, "status": "GOAML_XML_EXTRACTION_BLOCKED"},
                    fmt=fmt,
                    text_summary=f"GOAML XML EXTRACTION BLOCKED: {exc}",
                    err=True,
                )
                return 1
            except SMTUnavailableError as exc:
                _emit({"error": str(exc), "verified": False}, fmt=fmt, text_summary=str(exc), err=True)
                return 2
            _emit(
                ext_ga,
                fmt=fmt,
                text_summary=(
                    f"GOAML 5.0 STR XML EXTRACTED: {ext_ga['out_xml_path']} "
                    f"(readiness={ext_ga['filing_readiness']}, {ext_ga['currency_code_local']} {ext_ga['total_suspicious_amount']})"
                ),
            )
            return 0

        redacted_zip_out = getattr(args, "export_redacted_bundle", None)
        if redacted_zip_out:
            try:
                red_res = export_salt_redacted_bundle_zip(
                    Path(args.bundle),
                    Path(redacted_zip_out),
                    compiler_public_key_pem=comp_pub,
                    reviewer_public_key_pem=rev_pub,
                    log_public_key_pem=log_pub,
                    sql_public_key_pem=sql_pub,
                    settlement_public_key_pem=settle_pub,
                    intake_public_key_pem=intake_pub,
                    agent_trace_public_key_pem=trace_pub,
                    trust_root=trust_root_b,
                    trust_evaluation_time_utc=trust_eval_time,
                    witness_quorum_policy=qpol_obj,
                    policy_pack=pack,
                    require_approval=args.require_approval,
                    require_scitt=args.require_scitt,
                    require_witness_quorum=bool(getattr(args, "require_witness_quorum", False)),
                )
            except BundleError as exc:
                _emit(
                    {"error": str(exc), "verified": False, "status": "REDACTED_EXPORT_BLOCKED"},
                    fmt=fmt,
                    text_summary=f"REDACTED BUNDLE EXPORT BLOCKED: {exc}",
                    err=True,
                )
                return 1
            except SMTUnavailableError as exc:
                _emit({"error": str(exc), "verified": False}, fmt=fmt, text_summary=str(exc), err=True)
                return 2
            _emit(
                red_res,
                fmt=fmt,
                text_summary=(
                    f"SALT-REDACTED BUNDLE EXPORTED: {red_res['out_zip']} "
                    f"(salts_stripped=True, members={len(red_res['members'])})"
                ),
            )
            return 0

        sup_idx_path = getattr(args, "supersession_index", None)
        sup_idx_obj = None
        if sup_idx_path:
            from .canonical import loads_strict_json

            sup_idx_obj = loads_strict_json(Path(sup_idx_path).read_bytes())
        try:
            report = verify_bundle_zip(
                Path(args.bundle),
                compiler_public_key_pem=comp_pub,
                reviewer_public_key_pem=rev_pub,
                log_public_key_pem=log_pub,
                sql_public_key_pem=sql_pub,
                settlement_public_key_pem=settle_pub,
                intake_public_key_pem=intake_pub,
                agent_trace_public_key_pem=trace_pub,
                trust_root=trust_root_b,
                trust_evaluation_time_utc=trust_eval_time,
                witness_quorum_policy=qpol_obj,
                source_dir=src_dir,
                policy_pack=pack,
                require_approval=args.require_approval,
                require_scitt=args.require_scitt,
                require_witness_quorum=bool(getattr(args, "require_witness_quorum", False)),
                supersession_index=sup_idx_obj,
            )
        except SMTUnavailableError as exc:
            _emit({"error": str(exc), "verified": False}, fmt=fmt, text_summary=str(exc), err=True)
            return 2
        rep_out = report.to_dict()
        workpaper_dir = getattr(args, "export_workpaper", None)
        wp_note = ""
        if workpaper_dir:
            from .ui import export_bundle_workpaper

            wp_summary = export_bundle_workpaper(
                Path(args.bundle),
                Path(workpaper_dir),
                compiler_public_key_pem=comp_pub,
                reviewer_public_key_pem=rev_pub,
                log_public_key_pem=log_pub,
                sql_public_key_pem=sql_pub,
                settlement_public_key_pem=settle_pub,
                intake_public_key_pem=intake_pub,
                agent_trace_public_key_pem=trace_pub,
                witness_quorum_policy=qpol_obj,
                require_approval=args.require_approval,
                require_scitt=args.require_scitt,
                require_witness_quorum=bool(getattr(args, "require_witness_quorum", False)),
            )
            rep_out["workpaper_export"] = wp_summary
            wp_note = f" | workpaper={wp_summary['out_dir']}"
        _emit(
            rep_out,
            fmt=fmt,
            text_summary=(
                f"BUNDLE VERIFIED (policy={report.policy_status}, scitt={report.scitt_log_status}){wp_note}"
                if report.verified
                else f"BUNDLE FAILED ({len(report.errors)} error(s): {report.errors[:3]}){wp_note}"
            ),
        )
        return 0 if report.verified else 1

    @staticmethod
    def policy(args: argparse.Namespace, fmt: str) -> int:
        from .smt_policy import (
            SMTConfig,
            SMTUnavailableError,
            check_policy_regression_smt,
            verify_policy_pack_smt,
        )

        pack = _load_policy_pack(args.policy_pack)
        assert pack is not None
        cfg = SMTConfig(rlimit=args.rlimit, timeout_ms=args.timeout_ms)
        try:
            audit = verify_policy_pack_smt(pack, config=cfg)
            out: dict[str, Any] = {"static_audit": audit.to_dict()}
            ok = audit.passed
            if args.diff_against:
                baseline = _load_policy_pack(args.diff_against)
                assert baseline is not None
                diff = check_policy_regression_smt(baseline, pack, config=cfg)
                out["regression_diff"] = diff.to_dict()
                ok = ok and not diff.regression_detected
        except SMTUnavailableError as exc:
            _emit({"error": str(exc), "passed": False}, fmt=fmt, text_summary=str(exc), err=True)
            return 2
        _emit(out, fmt=fmt, text_summary=f"POLICY {'VERIFIED' if ok else 'FAILED'} (digest={audit.policy_digest[:16]}...)")
        return 0 if ok else 1

    @staticmethod
    def fincen(args: argparse.Namespace, fmt: str) -> int:
        from pathlib import Path

        from .fincen_xml import validate_fincen_sar_xml

        res_fx = validate_fincen_sar_xml(Path(args.fincen_xml).read_bytes())
        _emit(
            res_fx.to_dict(),
            fmt=fmt,
            text_summary="FINCEN XML 2.0 VALID" if res_fx.valid else f"FINCEN XML INVALID: {res_fx.errors[:3]}",
        )
        return 0 if res_fx.valid else 1

    @staticmethod
    def disclosure(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .selective_disclosure import SelectiveDisclosureProof, verify_selective_disclosure

        proof = SelectiveDisclosureProof.from_dict(
            json.loads(Path(args.disclosure_proof).read_text(encoding="utf-8"))
        )
        log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
        exp_aud: Any = getattr(args, "audience", None)
        ok_sd, errors_sd = verify_selective_disclosure(
            proof,
            expected_field_root=args.expected_root,
            log_public_key_pem=log_pub,
            expected_audience=exp_aud,
        )
        sd_payload: dict[str, Any] = {
            "verified": ok_sd,
            "bundle_id": proof.bundle_id,
            "audience": proof.audience,
            "field_merkle_root": proof.field_merkle_root,
            "disclosed_fields": {d.field_name: d.value for d in proof.disclosed_fields},
            "errors": errors_sd,
        }
        _emit(sd_payload, fmt=fmt, text_summary=f"DISCLOSURE {'VERIFIED' if ok_sd else 'FAILED'}")
        return 0 if ok_sd else 1

    @staticmethod
    def sql_cert(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .sql_proof import SQLCompletenessCertificate, verify_sql_certificate_signature

        raw_sp = json.loads(Path(args.sql_cert).read_text(encoding="utf-8"))
        if not isinstance(raw_sp, dict):
            raise ValueError("SQLCompletenessCertificate JSON must be an object")
        cert_raw = raw_sp["certificate"] if isinstance(raw_sp.get("certificate"), dict) else raw_sp
        sql_pub = Path(args.sql_pub).read_bytes() if args.sql_pub else None
        ok_sig, errs_sp = verify_sql_certificate_signature(cert_raw, public_key_pem=sql_pub)
        cert_status = str(cert_raw.get("status", "UNKNOWN"))
        if ok_sig:
            cert_obj = SQLCompletenessCertificate.from_dict(cert_raw)
            cert_status = cert_obj.status
            if cert_obj.status != "VERIFIED":
                errs_sp.append(f"SQLCompletenessCertificate status is {cert_obj.status}, not VERIFIED")
        ok_sp = ok_sig and not errs_sp and cert_status == "VERIFIED"
        _emit(
            {
                "verified": ok_sp,
                "certificate_type": "SQLCompletenessCertificate",
                "status": cert_status,
                "certificate_digest": cert_raw.get("certificate_digest"),
                "errors": errs_sp,
            },
            fmt=fmt,
            text_summary=f"SQL CERTIFICATE {'VERIFIED' if ok_sp else 'FAILED'} (status={cert_status})",
        )
        return 0 if ok_sp else 1

    @staticmethod
    def settlement_cert(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .settlement_anchor import SettlementAnchorCertificate, verify_settlement_anchor_signature

        raw_sa = json.loads(Path(args.settlement_anchor).read_text(encoding="utf-8"))
        if not isinstance(raw_sa, dict):
            raise ValueError("SettlementAnchorCertificate JSON must be an object")
        settle_pub = Path(args.settlement_pub).read_bytes() if getattr(args, "settlement_pub", None) else None
        ok_sa_sig, errs_sa = verify_settlement_anchor_signature(raw_sa, public_key_pem=settle_pub)
        cert_sa = SettlementAnchorCertificate.from_dict(raw_sa)
        if cert_sa.signature is not None and settle_pub is None:
            errs_sa.append("--settlement-pub is required to verify a signed SettlementAnchorCertificate")
        if cert_sa.status != "VERIFIED":
            errs_sa.append(f"SettlementAnchorCertificate status is {cert_sa.status}, not VERIFIED")
        ok_sa = ok_sa_sig and not errs_sa and cert_sa.status == "VERIFIED"
        _emit(
            {
                "verified": ok_sa,
                "certificate_type": "SettlementAnchorCertificate",
                "status": cert_sa.status,
                "anchor_digest": cert_sa.anchor_digest,
                "rails_verified": list(cert_sa.rails_verified),
                "errors": errs_sa,
            },
            fmt=fmt,
            text_summary=f"SETTLEMENT ANCHOR {'VERIFIED' if ok_sa else 'FAILED'} (status={cert_sa.status})",
        )
        return 0 if ok_sa else 1

    @staticmethod
    def fbo_attestation(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .reconciliation import verify_fbo_attestation

        raw_att = json.loads(Path(args.fbo_attestation).read_text(encoding="utf-8"))
        if not isinstance(raw_att, dict):
            raise ValueError("FboReconciliationAttestation JSON must be an object")
        fbo_pub_path = getattr(args, "compiler_pub", None) or getattr(args, "fbo_pub", None)
        fbo_pub = Path(fbo_pub_path).read_bytes() if fbo_pub_path else None
        log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
        ok_att, errs_att = verify_fbo_attestation(raw_att, public_key_pem=fbo_pub, log_public_key_pem=log_pub)
        att_status = str(raw_att.get("status", "UNKNOWN"))
        if att_status != "RECONCILED":
            errs_att.append(f"FBO attestation status is {att_status}, not RECONCILED")
        ok_fbo_cert = ok_att and not errs_att and att_status == "RECONCILED"
        _emit(
            {
                "verified": ok_fbo_cert,
                "certificate_type": "FboReconciliationAttestation",
                "status": att_status,
                "regulatory_profile": raw_att.get("regulatory_profile"),
                "attestation_digest": raw_att.get("attestation_digest"),
                "errors": errs_att,
            },
            fmt=fmt,
            text_summary=f"FBO ATTESTATION {'VERIFIED' if ok_fbo_cert else 'FAILED'} (status={att_status})",
        )
        return 0 if ok_fbo_cert else 1

    @staticmethod
    def override_fixture(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .replay import verify_mlro_override_fixture

        raw_fx = json.loads(Path(args.override_fixture).read_text(encoding="utf-8"))
        if not isinstance(raw_fx, dict):
            raise ValueError("MLROOverrideFixture JSON must be an object")
        mlro_pub_path = getattr(args, "reviewer_pub", None) or getattr(args, "mlro_pub", None)
        mlro_pub = Path(mlro_pub_path).read_bytes() if mlro_pub_path else None
        ok_fx, errs_fx = verify_mlro_override_fixture(raw_fx, mlro_public_key_pem=mlro_pub)
        _emit(
            {
                "verified": ok_fx,
                "certificate_type": "MLROOverrideFixture",
                "fixture_id": raw_fx.get("fixture_id"),
                "case_id": raw_fx.get("case_id"),
                "fixture_digest": raw_fx.get("fixture_digest"),
                "errors": errs_fx,
            },
            fmt=fmt,
            text_summary=f"OVERRIDE FIXTURE {'VERIFIED' if ok_fx else 'FAILED'}",
        )
        return 0 if ok_fx else 1

    @staticmethod
    def travel_rule(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .interbank import audit_travel_rule_ivms101, verify_travel_rule_certificate

        raw_tr = json.loads(Path(args.travel_rule).read_text(encoding="utf-8"))
        if isinstance(raw_tr, dict) and raw_tr.get("certificate_version") == "argus-travel-rule-ivms101-v1":
            pub_path = getattr(args, "compiler_pub", None)
            pub_pem = Path(pub_path).read_bytes() if pub_path else None
            ok_tr, errs_tr = verify_travel_rule_certificate(raw_tr, public_key_pem=pub_pem)
            tr_status = str(raw_tr.get("status", "UNKNOWN"))
            if tr_status != "VERIFIED":
                errs_tr.append(f"TravelRuleComplianceCertificate status is {tr_status}, not VERIFIED")
            ok_final = ok_tr and not errs_tr and tr_status == "VERIFIED"
            _emit(
                {
                    "verified": ok_final,
                    "certificate_type": "TravelRuleComplianceCertificate",
                    "status": tr_status,
                    "certificate_digest": raw_tr.get("certificate_digest"),
                    "errors": errs_tr,
                },
                fmt=fmt,
                text_summary=f"TRAVEL RULE {'VERIFIED' if ok_final else 'FAILED'} (status={tr_status})",
            )
            return 0 if ok_final else 1
        if isinstance(raw_tr, list):
            tr_records: list[Any] = raw_tr
            fx_rates = None
        elif isinstance(raw_tr, dict):
            tr_records_raw = raw_tr.get("records") or raw_tr.get("transmittals")
            fx_rates = raw_tr.get("fx_rates_to_usd")
            if not isinstance(tr_records_raw, list):
                raise ValueError("--travel-rule JSON object must contain 'records' or 'transmittals' array")
            tr_records = tr_records_raw
        else:
            raise ValueError("--travel-rule JSON must be a certificate object, records array, or {records/transmittals}")
        tr_signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        tr_prof: Any = getattr(args, "travel_rule_profile", "US_FINCEN_31_CFR_1010_410F_3000")
        tr_cert = audit_travel_rule_ivms101(
            tr_records,
            regulatory_profile=tr_prof,
            fx_rates_to_usd=fx_rates,
            signer=tr_signer,
        )
        tr_dict = tr_cert.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(tr_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _emit(
            tr_dict,
            fmt=fmt,
            text_summary=f"TRAVEL RULE {tr_cert.status} (in_scope={tr_cert.in_scope_transmittal_count}, violations={len(tr_cert.violations)})",
        )
        return 0 if tr_cert.status == "VERIFIED" else 1

    @staticmethod
    def exchange_314b(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .interbank import verify_314b_exchange

        raw_ex = json.loads(Path(args.exchange_314b).read_text(encoding="utf-8"))
        if not isinstance(raw_ex, dict):
            raise ValueError("--314b-exchange JSON must be an object with requester_cert, responder_cert, inquiry")
        log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
        ok_314b, errs_314b = verify_314b_exchange(
            raw_ex["inquiry"],
            raw_ex.get("response"),
            requester_cert=raw_ex["requester_cert"],
            responder_cert=raw_ex["responder_cert"],
            log_public_key_pem=log_pub,
        )
        _emit(
            {
                "verified": ok_314b,
                "protocol": "SECTION_314B_COLLABORATIVE_RISK",
                "errors": errs_314b,
            },
            fmt=fmt,
            text_summary=f"SECTION 314(B) EXCHANGE {'VERIFIED' if ok_314b else 'FAILED'}",
        )
        return 0 if ok_314b else 1

    @staticmethod
    def federated_proof(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .federation import (
            WitnessQuorumPolicy,
            verify_equivocation_proof,
            verify_federated_314b_exchange,
            verify_federated_directory_proof,
            verify_federated_statutory_floors,
        )
        from .policy import BankPolicyPack

        raw_fp = json.loads(_read_text_arg_or_stdin(str(args.federated_proof)))
        if not isinstance(raw_fp, dict):
            raise ValueError("--federated-proof JSON must be an object")

        qpol_path = getattr(args, "quorum_policy", None)
        exp_qpol = (
            WitnessQuorumPolicy.from_dict(json.loads(Path(qpol_path).read_text(encoding="utf-8")))
            if qpol_path
            else (
                WitnessQuorumPolicy.from_dict(raw_fp["expected_quorum_policy"])
                if isinstance(raw_fp.get("expected_quorum_policy"), dict)
                else None
            )
        )
        exp_log_pub = (
            Path(args.log_pub).read_bytes()
            if args.log_pub
            else (
                str(raw_fp["expected_log_public_key_pem"]).encode("utf-8")
                if raw_fp.get("expected_log_public_key_pem")
                else (
                    str(raw_fp["log_public_key_pem"]).encode("utf-8")
                    if raw_fp.get("log_public_key_pem")
                    else None
                )
            )
        )
        wit_pub = Path(args.compiler_pub).read_bytes() if getattr(args, "compiler_pub", None) else None
        min_sz = int(getattr(args, "min_tree_size", 0) or 0)

        if "violation_kind" in raw_fp and "prior_sth" in raw_fp and "conflicting_sth" in raw_fp:
            if exp_log_pub is None:
                raise ValueError("Verifying EquivocationProof requires --log-pub (or embedded log_public_key_pem)")
            ok_fp, errs_fp = verify_equivocation_proof(
                raw_fp,
                log_public_key_pem=exp_log_pub,
                witness_public_key_pem=wit_pub,
            )
            kind_label = "EQUIVOCATION_PROOF"
        elif "requester_directory_proof" in raw_fp and "responder_directory_proof" in raw_fp:
            if exp_qpol is None or exp_log_pub is None:
                raise ValueError(
                    "Federated Section 314(b) verification requires pinned --quorum-policy and --log-pub "
                    "(or embedded expected_quorum_policy + expected_log_public_key_pem)"
                )
            ok_fp, errs_fp = verify_federated_314b_exchange(
                inquiry=raw_fp["inquiry"],
                response=raw_fp.get("response"),
                requester_cert=raw_fp["requester_cert"],
                responder_cert=raw_fp["responder_cert"],
                requester_directory_proof=raw_fp["requester_directory_proof"],
                responder_directory_proof=raw_fp["responder_directory_proof"],
                expected_quorum_policy=exp_qpol,
                expected_log_public_key_pem=exp_log_pub,
                min_tree_size=min_sz,
            )
            kind_label = "FEDERATED_314B_EXCHANGE"
        elif "candidate_policy_pack" in raw_fp and "floor_directory_proof" in raw_fp:
            if exp_qpol is None or exp_log_pub is None:
                raise ValueError(
                    "Federated STATUTORY_FLOOR verification requires pinned --quorum-policy and --log-pub "
                    "(or embedded expected_quorum_policy + expected_log_public_key_pem)"
                )
            cand_pack = BankPolicyPack.model_validate(raw_fp["candidate_policy_pack"])
            ok_fp, errs_fp = verify_federated_statutory_floors(
                cand_pack,
                institution_id=str(raw_fp["institution_id"]),
                floor_directory_proof=raw_fp["floor_directory_proof"],
                expected_quorum_policy=exp_qpol,
                expected_log_public_key_pem=exp_log_pub,
                min_tree_size=min_sz,
            )
            kind_label = "FEDERATED_STATUTORY_FLOORS"
        else:
            ok_fp, errs_fp = verify_federated_directory_proof(
                raw_fp,
                expected_quorum_policy=exp_qpol,
                expected_log_public_key_pem=exp_log_pub,
                min_tree_size=min_sz,
            )
            kind_label = "FEDERATED_DIRECTORY_PROOF"

        _emit(
            {
                "verified": ok_fp,
                "protocol": kind_label,
                "errors": errs_fp,
            },
            fmt=fmt,
            text_summary=f"{kind_label} {'VERIFIED' if ok_fp else 'FAILED'}",
        )
        return 0 if ok_fp else 1

    @staticmethod
    def agent_mandate(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .interbank import audit_agent_payment_mandate, verify_agent_mandate_certificate

        raw_am = json.loads(_read_text_arg_or_stdin(str(args.agent_mandate)))
        if not isinstance(raw_am, dict):
            raise ValueError("--agent-mandate JSON must be an object")
        if "certificate_digest" in raw_am and "violations" in raw_am:
            pub_pem = Path(args.compiler_pub).read_bytes() if args.compiler_pub else None
            ok_am, errs_am = verify_agent_mandate_certificate(raw_am, public_key_pem=pub_pem)
            _emit(
                {
                    "mode": "VERIFY_CERTIFICATE",
                    "verified": ok_am,
                    "status": raw_am.get("status", "UNKNOWN"),
                    "certificate_digest": raw_am.get("certificate_digest"),
                    "errors": errs_am,
                },
                fmt=fmt,
                text_summary=f"AGENT MANDATE CERTIFICATE {'VERIFIED' if ok_am else 'FAILED'}",
            )
            return 0 if ok_am else 1
        if not args.ledger or not getattr(args, "delegator_pub", None):
            msg = "Auditing --agent-mandate requires both --ledger and --delegator-pub"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        am_ledger = _load_ledger(
            args.ledger,
            namespace=args.namespace,
            intake_map=getattr(args, "intake_map", None),
        )
        del_pub = Path(args.delegator_pub).read_bytes()
        am_signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        am_cert = audit_agent_payment_mandate(
            raw_am,
            am_ledger,
            delegator_public_key_pem=del_pub,
            auditor_signer=am_signer,
            audited_at_utc=getattr(args, "reference_utc", None),
        )
        am_dict = am_cert.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(am_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _emit(
            am_dict,
            fmt=fmt,
            text_summary=f"AGENT MANDATE {am_cert.status} (txs={am_cert.audited_outbound_tx_count}, violations={len(am_cert.violations)})",
        )
        return 0 if am_cert.status == "VERIFIED" else 1

    @staticmethod
    def drift_check(args: argparse.Namespace, fmt: str) -> int:
        import json
        from decimal import Decimal
        from pathlib import Path

        from .drift import audit_forecast_registry, evaluate_operational_drift

        fc_path_arg = getattr(args, "forecast_registry", None)
        ref_utc = getattr(args, "reference_utc", None)
        if not args.ledger:
            if not fc_path_arg:
                msg = "--drift-check requires --ledger and/or --forecast-registry"
                _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
                return 2
            fc_audit = audit_forecast_registry(Path(fc_path_arg), as_of_utc=ref_utc)
            fc_ok = fc_audit.valid and len(fc_audit.due_forecast_ids) == 0
            _emit(
                fc_audit.to_dict(),
                fmt=fmt,
                text_summary=f"FORECAST REGISTRY {'NOMINAL' if fc_ok else 'ACTION_REQUIRED'} (due={len(fc_audit.due_forecast_ids)}, errors={len(fc_audit.errors)})",
            )
            return 0 if fc_ok else 1
        d_ledger = _load_ledger(
            args.ledger,
            namespace=args.namespace,
            intake_map=getattr(args, "intake_map", None),
        )
        base_led = (
            _load_ledger(args.baseline_ledger, namespace=f"{args.namespace}_baseline")
            if getattr(args, "baseline_ledger", None)
            else None
        )
        pack = _load_policy_pack(args.policy_pack)
        d_signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        d_rep = evaluate_operational_drift(
            d_ledger,
            policy_pack=pack,
            baseline_ledger=base_led,
            threshold_usd=Decimal(str(getattr(args, "drift_threshold_usd", "10000") or "10000")),
            forecasts_source=Path(fc_path_arg) if fc_path_arg else None,
            evaluated_at_utc=ref_utc,
            signer=d_signer,
        )
        d_dict = d_rep.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(d_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _emit(
            d_dict,
            fmt=fmt,
            text_summary=f"OPERATIONAL DRIFT {d_rep.status} (signals={len(d_rep.signals)}, near_miss={d_rep.near_miss_share})",
        )
        return 0 if d_rep.status == "NOMINAL" else 1

    @staticmethod
    def verify_tiles(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path

        from .canonical import canonical_json
        from .federation import WitnessQuorumPolicy, verify_c2sp_tile_inclusion

        if not args.log_pub or getattr(args, "tile_leaf", None) is None or getattr(args, "tile_leaf_index", None) is None:
            msg = "--verify-tiles requires --log-pub, --tile-leaf, and --tile-leaf-index"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        raw_leaf_bytes = Path(args.tile_leaf).read_bytes()
        try:
            leaf_obj = json.loads(raw_leaf_bytes.decode("utf-8"))
            leaf_bytes = canonical_json(leaf_obj)
        except Exception:
            leaf_bytes = raw_leaf_bytes.strip()
        qpol_path = getattr(args, "quorum_policy", None)
        qpol_obj = (
            WitnessQuorumPolicy.from_dict(json.loads(Path(qpol_path).read_text(encoding="utf-8")))
            if qpol_path
            else None
        )
        ok_t, errs_t = verify_c2sp_tile_inclusion(
            Path(args.verify_tiles),
            leaf_bytes,
            leaf_index=int(args.tile_leaf_index),
            log_public_key_pem=Path(args.log_pub).read_bytes(),
            quorum_policy=qpol_obj,
        )
        _emit(
            {
                "verified": ok_t,
                "protocol": "C2SP_TLOG_TILES_V1",
                "leaf_index": int(args.tile_leaf_index),
                "errors": errs_t,
            },
            fmt=fmt,
            text_summary=f"C2SP TLOG-TILES {'VERIFIED' if ok_t else 'FAILED'} (leaf={args.tile_leaf_index})",
        )
        return 0 if ok_t else 1

    @staticmethod
    def recover_log_tail(args: argparse.Namespace, fmt: str) -> int:
        from pathlib import Path

        from .canonical import loads_strict_json
        from .transparency import JsonlFileLogStore, SignedTreeHead, TransparencyError

        if not getattr(args, "expected_sth", None) or not getattr(args, "log_pub", None):
            msg = "--recover-log-tail requires --expected-sth <sth.json> and --log-pub <log.pub.pem>"
            _emit({"error": msg, "recovered": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        sth_obj = SignedTreeHead.from_dict(loads_strict_json(Path(args.expected_sth).read_bytes()))
        log_pub_bytes = Path(args.log_pub).read_bytes()
        store = JsonlFileLogStore(Path(args.recover_log_tail), fsync=True)
        try:
            report = store.recover_torn_tail(expected_sth=sth_obj, log_public_key_pem=log_pub_bytes)
        except TransparencyError as exc:
            _emit({"error": str(exc), "recovered": False}, fmt=fmt, text_summary=f"RECOVERY REFUSED: {exc}", err=True)
            return 1
        _emit(
            report,
            fmt=fmt,
            text_summary=(
                f"LOG RECOVERY {report['status']} "
                f"(tree_size={report['verified_tree_size']}, quarantined={report['quarantined_bytes']}B)"
            ),
        )
        return 0

    @staticmethod
    def verify_shred_cert(args: argparse.Namespace, fmt: str) -> int:
        from pathlib import Path

        from .canonical import loads_strict_json
        from .kernel import load_optional_trust_root
        from .selective_disclosure import CryptoShreddingCertificate, verify_crypto_shredding_certificate

        cert_obj = CryptoShreddingCertificate.from_dict(
            loads_strict_json(Path(args.verify_shred_cert).read_bytes())
        )
        pub_path = getattr(args, "compiler_pub", None) or getattr(args, "pub", None)
        pub_pem = Path(pub_path).read_bytes() if pub_path else None
        log_pub = Path(args.log_pub).read_bytes() if getattr(args, "log_pub", None) else None
        tr_obj = load_optional_trust_root(getattr(args, "trust_root", None), verify=True)
        ok_c, errs_c = verify_crypto_shredding_certificate(
            cert_obj,
            public_key_pem=pub_pem,
            log_public_key_pem=log_pub,
            trust_root=tr_obj,
            evaluation_time_utc=getattr(args, "trust_eval_time", None),
        )
        out = {
            "verified": ok_c,
            "certificate_id": cert_obj.certificate_id,
            "bundle_id": cert_obj.bundle_id,
            "field_merkle_root": cert_obj.field_merkle_root,
            "shredded_at_utc": cert_obj.shredded_at_utc,
            "errors": errs_c,
        }
        _emit(
            out,
            fmt=fmt,
            text_summary=f"CRYPTO-SHRED CERT {'VERIFIED' if ok_c else 'FAILED'} ({cert_obj.bundle_id})",
        )
        return 0 if ok_c else 1

    @staticmethod
    def fbo(args: argparse.Namespace, fmt: str) -> int:
        import json
        from pathlib import Path


        # FBO / GENIUS Act 1:1 Reserve reconciliation mode
        if not (args.camt053 and args.owners):
            msg = "Custodial FBO / GENIUS reserve verification requires both --camt053 and --owners"
            _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        from .adapters.iso20022 import parse_iso20022_camt053, parse_iso20022_pacs008
        from .reconciliation import reconcile_custodial_fbo
        from .transparency import JsonlFileLogStore, TransparencyLog

        camt_path = Path(args.camt053)
        stmt = parse_iso20022_camt053(camt_path.read_bytes(), filename=camt_path.name)
        owners_raw = json.loads(Path(args.owners).read_text(encoding="utf-8"))
        if isinstance(owners_raw, dict) and "owners" in owners_raw:
            owners_raw = owners_raw["owners"]
        wire_ledger = None
        if args.pacs008:
            p_path = Path(args.pacs008)
            wire_ledger = parse_iso20022_pacs008(p_path.read_bytes(), filename=p_path.name)
        signer_fbo = _load_signing_key(args.key) if args.key else None
        tlog_fbo = None
        if args.log_file:
            if not args.log_key:
                msg = "--log-key is required when --log-file is supplied"
                _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
                return 2
            tlog_fbo = TransparencyLog(
                args.log_id,
                _load_log_signing_key(args.log_key),
                store=JsonlFileLogStore(Path(args.log_file)),
            )
        att = reconcile_custodial_fbo(
            stmt,
            owners_raw,
            wire_ledger=wire_ledger,
            regulatory_profile=args.regulatory_profile,
            signer=signer_fbo,
            transparency_log=tlog_fbo,
        )
        att_dict = att.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(att_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _emit(att_dict, fmt=fmt, text_summary=f"RECONCILIATION {att.status} (breaks={len(att.breaks)})")
        return 0 if att.status == "RECONCILED" else 1


_VERIFY_MODE_DISPATCH: tuple[tuple[str, Callable[[argparse.Namespace, str], int]], ...] = (
    ("dossier", _VerifyModeHandlers.dossier),
    ("prove_queue", _VerifyModeHandlers.prove_queue),
    ("queue_cert", _VerifyModeHandlers.queue_cert),
    ("ps01", _VerifyModeHandlers.ps01),
    ("ps01_cert", _VerifyModeHandlers.ps01_cert),
    ("goaml_xml", _VerifyModeHandlers.goaml_xml),
    ("agent_trace_cert", _VerifyModeHandlers.agent_trace_cert),
    ("ctr_only", _VerifyModeHandlers.ctr_only),
    ("prove_settlement", _VerifyModeHandlers.prove_settlement),
    ("approve_bundle", _VerifyModeHandlers.approve_bundle),
    ("canary", _VerifyModeHandlers.canary),
    ("ledger_only", _VerifyModeHandlers.ledger_only),
    ("proposal", _VerifyModeHandlers.proposal),
    ("bundle", _VerifyModeHandlers.bundle),
    ("policy", _VerifyModeHandlers.policy),
    ("fincen", _VerifyModeHandlers.fincen),
    ("disclosure", _VerifyModeHandlers.disclosure),
    ("sql_cert", _VerifyModeHandlers.sql_cert),
    ("settlement_cert", _VerifyModeHandlers.settlement_cert),
    ("fbo_attestation", _VerifyModeHandlers.fbo_attestation),
    ("override_fixture", _VerifyModeHandlers.override_fixture),
    ("travel_rule", _VerifyModeHandlers.travel_rule),
    ("exchange_314b", _VerifyModeHandlers.exchange_314b),
    ("federated_proof", _VerifyModeHandlers.federated_proof),
    ("agent_mandate", _VerifyModeHandlers.agent_mandate),
    ("drift_check", _VerifyModeHandlers.drift_check),
    ("verify_tiles", _VerifyModeHandlers.verify_tiles),
    ("recover_log_tail", _VerifyModeHandlers.recover_log_tail),
    ("verify_shred_cert", _VerifyModeHandlers.verify_shred_cert),
    ("fbo", _VerifyModeHandlers.fbo),
)


def _cmd_verify(args: argparse.Namespace) -> int:

    fmt: str = args.format
    _resolve_positional_verify_target(args)
    prove_settlement_mode = bool(getattr(args, "prove_settlement", None))
    approve_bundle_mode = bool(getattr(args, "approve_out", None))
    agent_mandate_mode = bool(getattr(args, "agent_mandate", None))
    drift_check_mode = bool(getattr(args, "drift_check", False))
    verify_tiles_mode = bool(getattr(args, "verify_tiles", None))
    recover_log_tail_mode = bool(getattr(args, "recover_log_tail", None))
    verify_shred_cert_mode = bool(getattr(args, "verify_shred_cert", None))
    dossier_mode = bool(getattr(args, "dossier", None))
    prove_queue_mode = bool(getattr(args, "prove_queue", None) or getattr(args, "queue_manifest", None))
    queue_cert_mode = bool(getattr(args, "queue_cert", None))
    ps01_mode = bool(getattr(args, "ps01_reserves", None))
    ps01_cert_mode = bool(getattr(args, "ps01_attestation", None))
    goaml_xml_mode = bool(getattr(args, "goaml_xml", None))
    agent_trace_cert_mode = bool(getattr(args, "agent_trace_cert", None))
    auto_clear_mode = bool(getattr(args, "auto_clear_no_sar", False))
    ctr_only_mode = bool(getattr(args, "ctr_check", False)) and not bool(args.proposal or getattr(args, "claim_ir", None) or auto_clear_mode)
    ledger_only_mode = (
        bool(args.ledger)
        and bool(getattr(args, "intake_map", None) or getattr(args, "intake_pub", None))
        and not bool(args.proposal or getattr(args, "claim_ir", None))
        and not bool(args.seal)
        and not auto_clear_mode
        and not prove_settlement_mode
        and not agent_mandate_mode
        and not drift_check_mode
        and not ctr_only_mode
    )
    proposal_mode = (
        bool(args.ledger or args.proposal or getattr(args, "claim_ir", None) or auto_clear_mode)
        and not prove_settlement_mode
        and not agent_mandate_mode
        and not drift_check_mode
        and not ctr_only_mode
        and not ledger_only_mode
    )
    canary_mode = bool(getattr(args, "canary", False))
    bundle_mode = bool(args.bundle) and not approve_bundle_mode
    fincen_mode = bool(args.fincen_xml)
    disclosure_mode = bool(args.disclosure_proof)
    fbo_mode = bool(args.camt053 or args.owners) and not prove_settlement_mode and not ps01_mode
    policy_mode = (
        bool(args.policy_pack)
        and not proposal_mode
        and not bundle_mode
        and not approve_bundle_mode
        and not drift_check_mode
    )
    sql_cert_mode = bool(getattr(args, "sql_cert", None)) and not proposal_mode
    settlement_cert_mode = bool(getattr(args, "settlement_anchor", None)) and not proposal_mode
    fbo_attestation_mode = bool(getattr(args, "fbo_attestation", None))
    override_fixture_mode = bool(getattr(args, "override_fixture", None))
    travel_rule_mode = bool(getattr(args, "travel_rule", None))
    exchange_314b_mode = bool(getattr(args, "exchange_314b", None))
    federated_proof_mode = bool(getattr(args, "federated_proof", None))

    active_count = sum(
        int(x)
        for x in (
            prove_settlement_mode,
            approve_bundle_mode,
            agent_mandate_mode,
            drift_check_mode,
            verify_tiles_mode,
            recover_log_tail_mode,
            verify_shred_cert_mode,
            dossier_mode,
            prove_queue_mode,
            queue_cert_mode,
            ps01_mode,
            ps01_cert_mode,
            goaml_xml_mode,
            agent_trace_cert_mode,
            ctr_only_mode,
            ledger_only_mode,
            proposal_mode,
            canary_mode,
            bundle_mode,
            fincen_mode,
            disclosure_mode,
            fbo_mode,
            policy_mode,
            sql_cert_mode,
            settlement_cert_mode,
            fbo_attestation_mode,
            override_fixture_mode,
            travel_rule_mode,
            exchange_314b_mode,
            federated_proof_mode,
        )
    )
    if active_count != 1:
        msg = (
            "Specify exactly one verification target: <target-file>, (--ledger & --proposal|--claim-ir), "
            "(--ledger & --prove-settlement), (--bundle & --approve-out), "
            "--canary, --bundle, --policy-pack, --fincen-xml, --disclosure-proof, --sql-cert, "
            "--settlement-anchor, --fbo-attestation, --override-fixture, --travel-rule, --314b-exchange, "
            "--federated-proof, --agent-mandate, --drift-check, --verify-tiles, or (--camt053 & --owners)"
        )
        _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
        return 2

    mode_flags: dict[str, bool] = {
        "recover_log_tail": recover_log_tail_mode,
        "verify_shred_cert": verify_shred_cert_mode,
        "dossier": dossier_mode,
        "prove_queue": prove_queue_mode,
        "queue_cert": queue_cert_mode,
        "ps01": ps01_mode,
        "ps01_cert": ps01_cert_mode,
        "goaml_xml": goaml_xml_mode,
        "agent_trace_cert": agent_trace_cert_mode,
        "ctr_only": ctr_only_mode,
        "prove_settlement": prove_settlement_mode,
        "approve_bundle": approve_bundle_mode,
        "canary": canary_mode,
        "ledger_only": ledger_only_mode,
        "proposal": proposal_mode,
        "bundle": bundle_mode,
        "policy": policy_mode,
        "fincen": fincen_mode,
        "disclosure": disclosure_mode,
        "sql_cert": sql_cert_mode,
        "settlement_cert": settlement_cert_mode,
        "fbo_attestation": fbo_attestation_mode,
        "override_fixture": override_fixture_mode,
        "travel_rule": travel_rule_mode,
        "exchange_314b": exchange_314b_mode,
        "federated_proof": federated_proof_mode,
        "agent_mandate": agent_mandate_mode,
        "drift_check": drift_check_mode,
        "verify_tiles": verify_tiles_mode,
        "fbo": fbo_mode,
    }
    for mode_name, handler in _VERIFY_MODE_DISPATCH:
        if mode_flags[mode_name]:
            return handler(args, fmt)
    raise RuntimeError("Unreachable: active_count == 1 did not match any verify mode")


def _cmd_audit_sql(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .sql_proof import (
        EpistemicBaseline,
        SQLAuditConfig,
        audit_sql_query,
        load_csv_tables_to_readonly_sqlite,
    )

    fmt: str = args.format
    if bool(args.sql) == bool(args.sql_file):
        msg = "Provide exactly one of --sql or --sql-file"
        _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
        return 2

    sql_text = (
        _read_text_arg_or_stdin("-")
        if args.sql == "-"
        else (args.sql if args.sql else _read_text_arg_or_stdin(args.sql_file))
    )
    wh_path = Path(args.warehouse)
    if not wh_path.exists():
        msg = f"Warehouse path does not exist: {wh_path}"
        _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
        return 2

    baseline = None
    if args.expected_min_rows is not None or args.max_feed_staleness_seconds is not None:
        baseline = EpistemicBaseline(
            expected_min_rows=args.expected_min_rows or 0,
            max_feed_staleness_seconds=args.max_feed_staleness_seconds,
            reference_now_utc=args.reference_now_utc,
        )

    cfg = SQLAuditConfig(
        base_table=args.base_table,
        pk_column=args.pk_column,
        amount_column=args.amount_column,
        currency_column=args.currency_column,
        default_currency=args.default_currency,
        expected_window_start_utc=args.expected_window_start,
        expected_window_end_utc=args.expected_window_end,
        epistemic_baseline=baseline,
        forbid_any_limit_clause=args.forbid_any_limit,
    )
    signer = _load_signing_key(args.key) if args.key else None

    if wh_path.is_dir():
        csv_tables = {p.stem: p for p in sorted(wh_path.glob("*.csv"))}
        if not csv_tables:
            msg = f"No .csv tables found in directory: {wh_path}"
            _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        conn = load_csv_tables_to_readonly_sqlite(csv_tables)
        try:
            cert = audit_sql_query(sql_text, conn, config=cfg, signer=signer)
        finally:
            conn.close()
    elif wh_path.suffix.lower() == ".csv":
        table_name = args.base_table or wh_path.stem
        conn = load_csv_tables_to_readonly_sqlite({table_name: wh_path})
        try:
            cert = audit_sql_query(sql_text, conn, config=cfg, signer=signer)
        finally:
            conn.close()
    else:
        cert = audit_sql_query(sql_text, wh_path, config=cfg, signer=signer)

    cert_dict = cert.to_dict()
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(cert_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = (
        f"SQL PROOF {cert.status}: returned={cert.returned_row_count}, "
        f"omitted={cert.omitted_row_count}, violations={[v.code for v in cert.violations]}"
    )
    _emit(cert_dict, fmt=fmt, text_summary=summary)
    return 0 if cert.status == "VERIFIED" else 1


def _cmd_replay(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .replay import (
        load_historical_cohort_csv,
        replay_historical_cohort,
        replay_override_fixtures,
    )
    from .smt_policy import SMTUnavailableError

    fmt: str = args.format
    replay_modes = sum(
        int(bool(x)) for x in (args.cohort, args.override_fixtures, getattr(args, "canary", False))
    )
    if replay_modes != 1:
        msg = "Provide exactly one of --cohort (historical shadow audit), --override-fixtures (regression gate), or --canary (zero-FP KYC canary gate)"
        _emit({"error": msg, "passed": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
        return 2

    if getattr(args, "canary", False):
        from .canary import run_canary_evaluation

        rep = run_canary_evaluation()
        rep_dict = rep.to_dict()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(rep_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary = (
            f"CANARY GATE {'PASSED' if rep.gate_passed else 'FAILED'}: "
            f"total={rep.total_cases} (TN={rep.true_negatives}, TP={rep.true_positives}, "
            f"FP={rep.false_rejections}, FN={rep.false_acceptances}, MCC={rep.matthews_corrcoef})"
        )
        _emit(rep_dict, fmt=fmt, text_summary=summary)
        return 0 if rep.gate_passed else 1

    pack = _load_policy_pack(args.policy_pack)

    if args.override_fixtures:
        fx_path = Path(args.override_fixtures)
        fixtures = sorted(fx_path.glob("*.json")) if fx_path.is_dir() else [fx_path]
        mlro_pub = Path(args.mlro_pub).read_bytes() if args.mlro_pub else None
        try:
            reg = replay_override_fixtures(
                fixtures,
                policy_pack=pack,
                mlro_public_key_pem=mlro_pub,
                require_signed=args.require_signed,
            )
        except SMTUnavailableError as exc:
            _emit({"error": str(exc), "passed": False}, fmt=fmt, text_summary=str(exc), err=True)
            return 2
        _emit(
            reg.to_dict(),
            fmt=fmt,
            text_summary=f"OVERRIDE REGRESSION {'PASSED' if reg.passed else 'FAILED'} ({reg.passed_count}/{reg.total_fixtures})",
        )
        return 0 if reg.passed else 1

    intake_map = getattr(args, "intake_map", None)
    cohort_path = Path(args.cohort)
    if intake_map and not args.ledger:
        from .adapters.tms_intake import ingest_external_tms_export

        ingested = ingest_external_tms_export(
            cohort_path, spec_or_preset=intake_map, namespace=args.namespace
        )
        default_ledger = ingested.ledger
        cohort_cases = ingested.cohort_cases
        if not cohort_cases:
            msg = (
                f"TMS export '{cohort_path.name}' yielded 0 cohort cases; ensure case_id and "
                f"legacy_disposition columns are populated or pass --ledger + --cohort separately"
            )
            _emit({"error": msg, "passed": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
    else:
        if not args.ledger:
            msg = "--ledger is required with --cohort (unless using --intake-map on a TMS export with alert columns)"
            _emit({"error": msg, "passed": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        default_ledger = _load_ledger(args.ledger, namespace=args.namespace, intake_map=intake_map)
        cohort_cases = load_historical_cohort_csv(cohort_path)

    baseline_policy_path = getattr(args, "baseline_policy", None)
    export_workpaper_dir = getattr(args, "export_workpaper", None)
    key_path = getattr(args, "key", None)

    if baseline_policy_path:
        if pack is None:
            msg = "--baseline-policy requires --policy-pack (the candidate policy to compare against baseline)"
            _emit({"error": msg, "passed": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        from .replay import compare_cohort_policies_btl

        baseline_pack = _load_policy_pack(baseline_policy_path)
        btl_signer = _load_signing_key_or_kms(
            key_path,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        try:
            btl_report = compare_cohort_policies_btl(
                cohort_cases,
                baseline_policy_pack=baseline_pack,
                candidate_policy_pack=pack,
                default_ledger=default_ledger,
                signer=btl_signer,
            )
        except SMTUnavailableError as exc:
            _emit({"error": str(exc), "passed": False}, fmt=fmt, text_summary=str(exc), err=True)
            return 2

        btl_dict = btl_report.to_dict()
        if btl_signer is not None:
            btl_dict["signer_public_key_pem"] = btl_signer.public_key_pem().decode("utf-8")
        if export_workpaper_dir:
            from .ui import export_replay_workpaper_bundle

            wp_summary = export_replay_workpaper_bundle(
                btl_report,
                Path(export_workpaper_dir),
                signer_public_key_pem=btl_signer.public_key_pem() if btl_signer is not None else None,
            )
            btl_dict["workpaper_export"] = wp_summary
        export_dossier_dir = getattr(args, "export_dossier", None)
        if export_dossier_dir and btl_report.btl_gate_passed:
            from .dossier import compile_mrm_examination_dossier, export_mrm_examination_dossier

            dos_aud: Any = getattr(args, "dossier_audience", "SOVEREIGN_EXAMINER") or "SOVEREIGN_EXAMINER"
            dossier_obj = compile_mrm_examination_dossier(
                institution_id=pack.institution_name,
                policy_pack=pack,
                audience=dos_aud,
                btl_report=btl_report,
                signer=btl_signer,
            )
            btl_dict["dossier_export"] = export_mrm_examination_dossier(dossier_obj, Path(export_dossier_dir))
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps(btl_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary = (
            f"BTL POLICY DIFF {'PASSED' if btl_report.btl_gate_passed else 'FAILED'}: "
            f"cases={btl_report.total_cases}, alerts={btl_report.alert_volume_baseline}->{btl_report.alert_volume_candidate} "
            f"({btl_report.workload_delta_pct}%), newly_cleared_btl={btl_report.newly_auto_cleared_btl_count}, "
            f"historical_sar_suppressed={btl_report.historical_sar_suppressed_count}/{btl_report.historical_sar_total}, "
            f"z3_diff={btl_report.smt_regression_status}"
        )
        _emit(btl_dict, fmt=fmt, text_summary=summary)
        return 0 if (btl_report.btl_gate_passed or args.allow_divergences) else 1

    try:
        report = replay_historical_cohort(
            cohort_cases,
            default_ledger=default_ledger,
            policy_pack=pack,
            allow_exact_policy_fallback=True,
        )
    except SMTUnavailableError as exc:
        _emit({"error": str(exc), "passed": False}, fmt=fmt, text_summary=str(exc), err=True)
        return 2

    rep_dict = report.to_dict()
    if export_workpaper_dir:
        from .ui import export_replay_workpaper_bundle

        rep_dict["workpaper_export"] = export_replay_workpaper_bundle(report, Path(export_workpaper_dir))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(rep_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = (
        f"REPLAY {report.total_cases} case(s): confirmed={report.confirmed_match_count}, "
        f"divergences={report.divergence_count}, buckets={report.counts_by_category}"
    )
    _emit(rep_dict, fmt=fmt, text_summary=summary)
    return 0 if (report.divergence_count == 0 or args.allow_divergences) else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    from pathlib import Path

    if getattr(args, "mcp_stdio", False):
        from .mcp_server import ArgusMCPServer, run_mcp_stdio_server
        from .transparency import JsonlFileLogStore, TransparencyLog

        signer = _load_signing_key_or_kms(
            args.key,
            getattr(args, "kms_uri", None),
            allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
        )
        tlog = None
        if args.log_file and args.log_key:
            log_signer = _load_log_signing_key(args.log_key)
            tlog = TransparencyLog("argus-mcp-scitt-log", log_signer, store=JsonlFileLogStore(Path(args.log_file)))
        srv = ArgusMCPServer(
            signer=signer,
            transparency_log=tlog,
            allow_filesystem_paths=bool(getattr(args, "allow_fs_paths", False)),
        )
        return run_mcp_stdio_server(srv)

    try:
        import uvicorn
    except ImportError:
        msg = "FastAPI/uvicorn sidecar dependencies not installed. Run: pip install 'argus-verify[sidecar]' (or use `argus serve --mcp-stdio` in 4-dep mode)"
        _emit({"error": msg}, fmt=args.format, text_summary=msg, err=True)
        return 2
    from .server import create_sidecar_app
    from .transparency import JsonlFileLogStore, TransparencyLog

    signer = _load_signing_key_or_kms(
        args.key,
        getattr(args, "kms_uri", None),
        allow_insecure_loopback_http=bool(getattr(args, "allow_insecure_loopback_http", False)),
    )
    tlog = None
    if args.log_file and args.log_key:
        log_signer = _load_log_signing_key(args.log_key)
        tlog = TransparencyLog("argus-sidecar-log", log_signer, store=JsonlFileLogStore(Path(args.log_file)))
    app = create_sidecar_app(compiler_signer=signer, transparency_log=tlog)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


# ── 14 Hidden 400-Day Backward-Compatible Legacy Aliases ─────────────────────


def _cmd_keygen(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .canonical import atomic_write_bytes, atomic_write_secret_bytes
    from .crypto import AnySigner, Ed25519Signer, HybridEd25519MLDSA65Signer, is_mldsa65_available

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    signer: AnySigner
    if getattr(args, "hybrid", False):
        if not is_mldsa65_available():
            print("Native OpenSSL ML-DSA-65 (cryptography >= 46 / OpenSSL >= 3.5) is unavailable", file=sys.stderr)
            return 2
        signer = HybridEd25519MLDSA65Signer.generate()
    else:
        signer = Ed25519Signer.generate()
    priv_path = out_dir / f"{args.name}.pem"
    pub_path = out_dir / f"{args.name}.pub.pem"
    refuse_overwrite = not bool(getattr(args, "force", False))
    atomic_write_secret_bytes(priv_path, signer.private_key_pem(), fsync=True, refuse_overwrite=refuse_overwrite)
    atomic_write_bytes(pub_path, signer.public_key_pem(), mode=0o644, fsync=True, refuse_overwrite=refuse_overwrite)
    print(json.dumps({
        "key_id": signer.key_id,
        "algorithm": signer.algorithm,
        "private_key": str(priv_path),
        "public_key": str(pub_path),
    }, indent=2))
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
    import json

    from .smt_policy import (
        SMTConfig,
        SMTUnavailableError,
        check_policy_regression_smt,
        verify_policy_pack_smt,
    )

    pack = _load_policy_pack(args.policy_pack)
    assert pack is not None
    cfg = SMTConfig(rlimit=args.rlimit, timeout_ms=args.timeout_ms)
    try:
        audit = verify_policy_pack_smt(pack, config=cfg)
        out: dict[str, object] = {"static_audit": audit.to_dict()}
        ok = audit.passed
        if args.diff_against:
            baseline = _load_policy_pack(args.diff_against)
            assert baseline is not None
            diff = check_policy_regression_smt(baseline, pack, config=cfg)
            out["regression_diff"] = diff.to_dict()
            ok = ok and not diff.regression_detected
    except SMTUnavailableError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if ok else 1


def _cmd_verify_proposal(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .proposer import ProposedInvestigation
    from .smt_policy import SMTUnavailableError
    from .verifier import VerificationPolicy, verify_investigation

    ledger = _load_ledger(args.ledger, namespace=args.namespace)
    proposal = ProposedInvestigation.model_validate_json(Path(args.proposal).read_text(encoding="utf-8"))
    pack = _load_policy_pack(args.policy_pack)
    pol = VerificationPolicy(bank_policy_pack=pack) if pack is not None else None
    try:
        res = verify_investigation(proposal, ledger, policy=pol)
    except SMTUnavailableError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
    return 0 if res.passed else 1


def _cmd_compile(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .bundle import VerificationFailedError, compile_signed_bundle, write_bundle_zip
    from .proposer import ProposedInvestigation
    from .smt_policy import SMTUnavailableError
    from .transparency import JsonlFileLogStore, TransparencyLog
    from .verifier import VerificationPolicy

    ledger = _load_ledger(
        args.ledger,
        namespace=args.namespace,
        sql_cert_path=getattr(args, "sql_cert", None),
        sql_pub_path=getattr(args, "sql_pub", None),
        settlement_anchor_path=getattr(args, "settlement_anchor", None),
        settlement_pub_path=getattr(args, "settlement_pub", None),
    )
    proposal = ProposedInvestigation.model_validate_json(Path(args.proposal).read_text(encoding="utf-8"))
    signer = _load_signing_key(args.key)
    pack = _load_policy_pack(args.policy_pack)
    pol = VerificationPolicy(bank_policy_pack=pack) if pack is not None else None

    tlog = None
    if args.log_file:
        if not args.log_key:
            print("--log-key is required when --log-file is supplied", file=sys.stderr)
            return 2
        log_signer = _load_log_signing_key(args.log_key)
        tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))

    try:
        bundle = compile_signed_bundle(
            proposal,
            ledger,
            signer,
            policy=pol,
            include_fincen_xml=not args.no_fincen_xml,
            transparency_log=tlog,
        )
    except SMTUnavailableError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except VerificationFailedError as exc:
        print(json.dumps(exc.result.to_dict(), indent=2, sort_keys=True), file=sys.stderr)
        return 1

    out_path = write_bundle_zip(bundle, Path(args.out))
    print(json.dumps({
        "status": "COMPILED_AND_SIGNED",
        "bundle_path": str(out_path),
        "bundle_id": bundle.bundle_id,
        "disposition": bundle.disposition,
        "classification": bundle.classification,
        "payload_digest": bundle.payload_digest,
        "ledger_digest": bundle.ledger_digest,
        "policy_digest": bundle.policy_digest,
        "field_merkle_root": bundle.field_merkle_root,
        "compiler_key_id": signer.key_id,
        "scitt_leaf_index": bundle.scitt_inclusion_proof.leaf_index if bundle.scitt_inclusion_proof else None,
    }, indent=2, sort_keys=True))
    return 0


def _run_prove_settlement(args: argparse.Namespace, *, out_path: str, fmt: str) -> int:
    import json
    import sqlite3
    from pathlib import Path

    from .adapters.iso20022 import (
        parse_iso20022_camt029,
        parse_iso20022_camt053,
        parse_iso20022_camt056,
        parse_iso20022_pacs002,
        parse_iso20022_pacs004,
        parse_iso20022_pacs008,
    )
    from .settlement_anchor import (
        EvmBlockAnchor,
        EvmReceiptInclusionProof,
        FedwireSequenceWindow,
        prove_upstream_settlement_completeness,
    )
    from .sql_proof import load_csv_tables_to_readonly_sqlite

    if not args.ledger:
        msg = "--prove-settlement requires --ledger <ledger.json|csv_dir>"
        _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
        return 2

    camt_arg = getattr(args, "camt053", None)
    pacs008_arg = getattr(args, "pacs008", None)
    pacs004_arg = getattr(args, "pacs004", None)
    camt056_arg = getattr(args, "camt056", None)
    camt029_arg = getattr(args, "camt029", None)
    pacs002_arg = getattr(args, "pacs002", None)
    fw_arg = getattr(args, "fedwire_imads", None)
    evm_arg = getattr(args, "evm_anchors", None)
    if not any((camt_arg, pacs008_arg, pacs004_arg, camt056_arg, camt029_arg, pacs002_arg, fw_arg, evm_arg)):
        msg = (
            "--prove-settlement requires at least one settlement rail input "
            "(--camt053, --pacs008, --pacs004, --camt056, --camt029, --pacs002, --fedwire-imads, or --evm-anchors)"
        )
        _emit({"error": msg, "verified": False}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
        return 2

    ledger = _load_ledger(args.ledger, namespace=args.namespace)
    camt_list = [parse_iso20022_camt053(Path(camt_arg).read_bytes(), filename=Path(camt_arg).name)] if camt_arg else []
    pacs008_list = (
        [parse_iso20022_pacs008(Path(pacs008_arg).read_bytes(), filename=Path(pacs008_arg).name)]
        if pacs008_arg
        else []
    )
    pacs004_list = (
        [parse_iso20022_pacs004(Path(pacs004_arg).read_bytes(), filename=Path(pacs004_arg).name)]
        if pacs004_arg
        else []
    )
    camt056_list = (
        [parse_iso20022_camt056(Path(camt056_arg).read_bytes(), filename=Path(camt056_arg).name)]
        if camt056_arg
        else []
    )
    camt029_list = (
        [parse_iso20022_camt029(Path(camt029_arg).read_bytes(), filename=Path(camt029_arg).name)]
        if camt029_arg
        else []
    )
    pacs002_list = (
        [parse_iso20022_pacs002(Path(pacs002_arg).read_bytes(), filename=Path(pacs002_arg).name)]
        if pacs002_arg
        else []
    )
    fw_imads: list[str] = []
    fw_windows: list[FedwireSequenceWindow] = []
    if fw_arg:
        raw_fw = json.loads(Path(fw_arg).read_text(encoding="utf-8"))
        if isinstance(raw_fw, list):
            fw_imads = [str(x) for x in raw_fw]
        elif isinstance(raw_fw, dict):
            fw_imads = [str(x) for x in (raw_fw.get("imads") or raw_fw.get("fedwire_imads") or [])]
            for w in raw_fw.get("expected_windows") or raw_fw.get("fedwire_expected_windows") or []:
                fw_windows.append(
                    FedwireSequenceWindow(
                        cycle_date_yyyymmdd=str(w["cycle_date_yyyymmdd"]),
                        endpoint_id=str(w["endpoint_id"]),
                        start_seq=int(w["start_seq"]),
                        end_seq=int(w["end_seq"]),
                    )
                )
        else:
            raise ValueError("--fedwire-imads JSON must be a list of IMAD strings or an object with imads/expected_windows")

    evm_pairs: list[tuple[EvmBlockAnchor, EvmReceiptInclusionProof]] = []
    if evm_arg:
        raw_evm = json.loads(Path(evm_arg).read_text(encoding="utf-8"))
        if not isinstance(raw_evm, list):
            raise ValueError("--evm-anchors JSON must be a list of {block_anchor, receipt_proof} objects")
        for item in raw_evm:
            blk = item["block_anchor"]
            prf = item["receipt_proof"]
            raw_li = prf.get("log_index")
            evm_pairs.append((
                EvmBlockAnchor(
                    chain_id=int(blk["chain_id"]),
                    block_number=int(blk["block_number"]),
                    block_hash=str(blk["block_hash"]),
                    receipts_root=str(blk["receipts_root"]),
                    block_timestamp_utc=str(blk["block_timestamp_utc"]),
                ),
                EvmReceiptInclusionProof(
                    ledger_tx_id=str(prf["ledger_tx_id"]),
                    tx_index=int(prf["tx_index"]),
                    raw_receipt_hex=str(prf["raw_receipt_hex"]),
                    mpt_proof_nodes_hex=tuple(str(n) for n in prf["mpt_proof_nodes_hex"]),
                    expected_token_contract=str(prf["expected_token_contract"]),
                    token_decimals=int(prf.get("token_decimals", 6)),
                    currency_symbol=str(prf.get("currency_symbol", "USDC")),
                    log_index=int(raw_li) if raw_li is not None else None,
                    expected_from_address=(
                        str(prf["expected_from_address"]) if prf.get("expected_from_address") else None
                    ),
                    expected_to_address=(
                        str(prf["expected_to_address"]) if prf.get("expected_to_address") else None
                    ),
                ),
            ))

    signer = _load_signing_key(args.key) if args.key else None
    wh_arg = getattr(args, "warehouse", None)
    wh_conn: sqlite3.Connection | None = None
    try:
        if wh_arg:
            wh_path = Path(wh_arg)
            if wh_path.is_dir():
                csv_tables = {p.stem: p for p in sorted(wh_path.glob("*.csv"))}
                if not csv_tables:
                    raise ValueError(f"No .csv tables found in warehouse directory: {wh_path}")
                wh_conn = load_csv_tables_to_readonly_sqlite(csv_tables)
            elif wh_path.suffix.lower() == ".csv":
                wh_conn = load_csv_tables_to_readonly_sqlite({"transactions": wh_path})
            else:
                wh_conn = sqlite3.connect(f"{wh_path.resolve().as_uri()}?mode=ro", uri=True)
                wh_conn.execute("PRAGMA query_only = ON")
        sa_cert = prove_upstream_settlement_completeness(
            ledger,
            camt053_statements=camt_list,
            pacs008_ledgers=pacs008_list,
            pacs004_batches=pacs004_list,
            camt056_batches=camt056_list,
            camt029_batches=camt029_list,
            pacs002_batches=pacs002_list,
            fedwire_imads=fw_imads,
            fedwire_expected_windows=fw_windows,
            evm_anchors=evm_pairs,
            warehouse_conn=wh_conn,
            max_clock_skew_seconds=int(getattr(args, "max_clock_skew_seconds", 86_400)),
            require_no_unanchored_ledger_rows=bool(getattr(args, "require_all_anchored", False)),
            signer=signer,
        )
    finally:
        if wh_conn is not None:
            wh_conn.close()

    sa_cert_dict = sa_cert.to_dict()
    if out_path != "-":
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(sa_cert_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = (
        f"SETTLEMENT ANCHOR {sa_cert.status}: rails={list(sa_cert.rails_verified)}, "
        f"anchored={sa_cert.anchored_event_count}, violations={[v.code for v in sa_cert.violations]}"
    )
    _emit(sa_cert_dict, fmt=fmt, text_summary=summary)
    return 0 if sa_cert.status == "VERIFIED" else 1


def _run_bundle_approval(args: argparse.Namespace, *, out_path: str, fmt: str) -> int:
    from pathlib import Path

    from .bundle import (
        BundleError,
        VerificationFailedError,
        add_approval_to_bundle_zip,
        resolve_typed_holes_and_reseal,
    )
    from .transparency import JsonlFileLogStore, TransparencyLog

    signer = _load_signing_key(args.key)
    raw_resolutions: list[str] = list(getattr(args, "resolve_hole", None) or [])
    comp_pub = Path(args.compiler_pub).read_bytes() if getattr(args, "compiler_pub", None) else None
    if raw_resolutions:
        if args.decision != "APPROVED":
            msg = f"--resolve-hole requires --decision APPROVED (got {args.decision!r})"
            _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        if not getattr(args, "compiler_key", None):
            msg = "--compiler-key is required when resolving TypedHoles with --resolve-hole"
            _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
            return 2
        hole_resolutions: dict[str, str] = {}
        for item in raw_resolutions:
            if "=" not in item:
                msg = f"Invalid --resolve-hole value {item!r}; expected HOLE_ID=RATIONALE"
                _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
                return 2
            hid, rationale = item.split("=", 1)
            hole_resolutions[hid.strip()] = rationale.strip()
        compiler_signer = _load_signing_key(args.compiler_key)
        tlog = None
        log_pub: bytes | None = Path(args.log_pub).read_bytes() if getattr(args, "log_pub", None) else None
        if getattr(args, "log_file", None):
            if not getattr(args, "log_key", None):
                msg = "--log-key is required when --log-file is supplied"
                _emit({"error": msg, "status": "INVALID_ARGS"}, fmt=fmt, text_summary=f"ERROR: {msg}", err=True)
                return 2
            log_signer = _load_log_signing_key(args.log_key)
            if log_pub is None:
                log_pub = log_signer.public_key_pem()
            tlog = TransparencyLog(
                getattr(args, "log_id", "argus-local-log"),
                log_signer,
                store=JsonlFileLogStore(Path(args.log_file)),
            )
        elif log_pub is None and getattr(args, "log_key", None):
            log_pub = _load_log_signing_key(args.log_key).public_key_pem()
        sql_pub = Path(args.sql_pub).read_bytes() if getattr(args, "sql_pub", None) else None
        settle_pub = Path(args.settlement_pub).read_bytes() if getattr(args, "settlement_pub", None) else None
        intake_pub = Path(args.intake_pub).read_bytes() if getattr(args, "intake_pub", None) else None
        trace_pub = Path(args.agent_trace_pub).read_bytes() if getattr(args, "agent_trace_pub", None) else None
        inst_cfg_res = None
        if getattr(args, "filing_config", None):
            from .fincen_xml import load_filing_institution_config

            inst_cfg_res = load_filing_institution_config(Path(args.filing_config))
        try:
            resealed, approval = resolve_typed_holes_and_reseal(
                Path(args.bundle),
                Path(out_path),
                hole_resolutions=hole_resolutions,
                reviewer_id=args.reviewer_id,
                reviewer_signer=signer,
                compiler_signer=compiler_signer,
                compiler_public_key_pem=comp_pub,
                log_public_key_pem=log_pub,
                review_note=args.note or "",
                institution=inst_cfg_res,
                transparency_log=tlog,
                sql_public_key_pem=sql_pub,
                settlement_public_key_pem=settle_pub,
                intake_public_key_pem=intake_pub,
                agent_trace_public_key_pem=trace_pub,
            )
        except (BundleError, VerificationFailedError) as exc:
            _emit(
                {"error": str(exc), "status": "APPROVAL_REJECTED"},
                fmt=fmt,
                text_summary=f"APPROVAL REJECTED: {exc}",
                err=True,
            )
            return 1
        payload_res = {
            "status": "HOLES_RESOLVED_AND_APPROVED",
            "bundle_path": str(out_path),
            "bundle_id": resealed.bundle_id,
            "revision_number": (resealed.manifest.get("case") or {}).get("revision_number"),
            "parent_bundle_digest": (resealed.manifest.get("case") or {}).get("parent_bundle_digest"),
            "fincen_xml_included": resealed.fincen_xml_bytes is not None,
            "scitt_leaf_index": resealed.scitt_inclusion_proof.leaf_index if resealed.scitt_inclusion_proof else None,
            "decision": approval.envelope["decision"],
            "reviewer_id": approval.envelope["reviewer_id"],
            "reviewer_key_id": signer.key_id,
            "envelope_digest": approval.envelope_digest,
        }
        _emit(
            payload_res,
            fmt=fmt,
            text_summary=f"HOLES RESOLVED & APPROVED {out_path} (bundle_id={resealed.bundle_id}, rev={payload_res['revision_number']})",
        )
        return 0

    try:
        approval = add_approval_to_bundle_zip(
            Path(args.bundle),
            Path(out_path),
            args.reviewer_id,
            signer,
            decision=args.decision,
            review_note=args.note or "",
            compiler_public_key_pem=comp_pub,
        )
    except BundleError as exc:
        _emit(
            {"error": str(exc), "status": "APPROVAL_REJECTED"},
            fmt=fmt,
            text_summary=f"APPROVAL REJECTED: {exc}",
            err=True,
        )
        return 1
    payload_ok = {
        "status": "APPROVED_AND_SIGNED",
        "bundle_path": str(out_path),
        "decision": approval.envelope["decision"],
        "reviewer_id": approval.envelope["reviewer_id"],
        "reviewer_key_id": signer.key_id,
        "envelope_digest": approval.envelope_digest,
    }
    _emit(
        payload_ok,
        fmt=fmt,
        text_summary=f"APPROVED {out_path} (reviewer={approval.envelope['reviewer_id']}, decision={approval.envelope['decision']})",
    )
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    return _run_bundle_approval(args, out_path=str(args.out), fmt="json")


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .bundle import verify_bundle_zip
    from .smt_policy import SMTUnavailableError

    comp_pub = Path(args.compiler_pub).read_bytes() if args.compiler_pub else None
    rev_pub = Path(args.reviewer_pub).read_bytes() if args.reviewer_pub else None
    log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
    sql_pub = Path(args.sql_pub).read_bytes() if getattr(args, "sql_pub", None) else None
    settle_pub = Path(args.settlement_pub).read_bytes() if getattr(args, "settlement_pub", None) else None
    src_dir = Path(args.source_dir) if args.source_dir else None
    pack = _load_policy_pack(args.policy_pack)
    try:
        report = verify_bundle_zip(
            Path(args.bundle),
            compiler_public_key_pem=comp_pub,
            reviewer_public_key_pem=rev_pub,
            log_public_key_pem=log_pub,
            sql_public_key_pem=sql_pub,
            settlement_public_key_pem=settle_pub,
            source_dir=src_dir,
            policy_pack=pack,
            require_approval=args.require_approval,
            require_scitt=args.require_scitt,
        )
    except SMTUnavailableError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0 if report.verified else 1


def _cmd_validate_fincen(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .fincen_xml import validate_fincen_sar_xml

    res = validate_fincen_sar_xml(Path(args.xml).read_bytes())
    print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
    return 0 if res.valid else 1


def _cmd_log_append(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .bundle import BundleError, BundleSecurityError, read_hardened_bundle_zip
    from .canonical import loads_strict_json
    from .crypto import load_any_signer_from_private_pem
    from .transparency import JsonlFileLogStore, TransparencyLog

    log_signer = load_any_signer_from_private_pem(Path(args.log_key).read_bytes())
    tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))
    try:
        members = read_hardened_bundle_zip(Path(args.bundle))
    except (BundleSecurityError, BundleError) as exc:
        print(f"Bundle archive rejected: {exc}", file=sys.stderr)
        return 1
    if "audit_receipt.json" not in members:
        print("Bundle archive missing required audit_receipt.json", file=sys.stderr)
        return 1
    receipt = loads_strict_json(members["audit_receipt.json"])
    if not isinstance(receipt, dict):
        print("audit_receipt.json must be a JSON object", file=sys.stderr)
        return 1
    _, proof = tlog.append_digest_leaf(receipt)
    proof_dict = proof.to_dict()
    if args.out_receipt:
        Path(args.out_receipt).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_receipt).write_text(json.dumps(proof_dict, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.out_sth:
        Path(args.out_sth).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_sth).write_text(
            json.dumps(proof.sth.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(json.dumps(proof_dict, indent=2, sort_keys=True))
    return 0


def _cmd_log_verify_consistency(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .canonical import loads_strict_json
    from .transparency import (
        ConsistencyProof,
        JsonlFileLogStore,
        SignedTreeHead,
        TransparencyLog,
        verify_consistency_proof,
    )

    first_sth = SignedTreeHead.from_dict(loads_strict_json(Path(args.first_sth).read_bytes()))
    log_pub = Path(args.log_pub).read_bytes()

    if args.proof and args.second_sth:
        second_sth = SignedTreeHead.from_dict(loads_strict_json(Path(args.second_sth).read_bytes()))
        proof = ConsistencyProof.from_dict(loads_strict_json(Path(args.proof).read_bytes()))
    elif args.log_file and args.log_key:
        log_signer = _load_log_signing_key(args.log_key)
        tlog = TransparencyLog(first_sth.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))
        second_sth = tlog.current_sth()
        proof = tlog.consistency_proof(first_sth.tree_size, second_sth=second_sth)
    else:
        print(
            "Provide either (--proof and --second-sth) or (--log-file and --log-key)",
            file=sys.stderr,
        )
        return 2

    ok, err = verify_consistency_proof(first_sth, second_sth, proof, log_pub)
    print(json.dumps({
        "verified": ok,
        "first_size": first_sth.tree_size,
        "second_size": second_sth.tree_size,
        "error": err,
    }, indent=2, sort_keys=True))
    return 0 if ok else 1


def _cmd_disclose(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .bundle import BundleError, BundleSecurityError, read_hardened_bundle_zip
    from .selective_disclosure import (
        SaltedClaimTree,
        TippingOffViolationError,
        create_selective_disclosure,
    )
    from .transparency import InclusionProof

    try:
        members = read_hardened_bundle_zip(Path(args.bundle))
    except (BundleSecurityError, BundleError) as exc:
        print(f"Bundle archive rejected: {exc}", file=sys.stderr)
        return 1
    if "salts.json" not in members or "signatures.json" not in members:
        print("Bundle archive missing required salts.json or signatures.json", file=sys.stderr)
        return 1
    salts = json.loads(members["salts.json"].decode("utf-8"))
    sigs = json.loads(members["signatures.json"].decode("utf-8"))
    receipt = json.loads(members["audit_receipt.json"].decode("utf-8")) if "audit_receipt.json" in members else None
    scitt_raw = json.loads(members["scitt_receipt.json"].decode("utf-8")) if "scitt_receipt.json" in members else None

    tree = SaltedClaimTree.from_salts_dict(salts)
    fields = [f.strip() for f in args.fields.split(",") if f.strip()]
    aud_arg: Any = getattr(args, "audience", None)
    joint_arg = getattr(args, "joint_sar_digest", None)
    try:
        proof = create_selective_disclosure(
            sigs["bundle_id"],
            tree,
            fields,
            scitt_leaf_payload=receipt,
            scitt_inclusion_proof=InclusionProof.from_dict(scitt_raw) if scitt_raw else None,
            scitt_cose_receipt_bytes=members.get("scitt_receipt.cose"),
            audience=aud_arg,
            joint_sar_agreement_digest=joint_arg,
        )
    except TippingOffViolationError as exc:
        _emit({"error": str(exc), "error_type": "TippingOffViolationError", "verified": False}, fmt="json", err=True)
        return 1
    out_text = json.dumps(proof.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(out_text, encoding="utf-8")
    print(out_text)
    return 0


def _cmd_verify_disclosure(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .selective_disclosure import SelectiveDisclosureProof, verify_selective_disclosure

    proof = SelectiveDisclosureProof.from_dict(json.loads(Path(args.proof).read_text(encoding="utf-8")))
    log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
    exp_aud: Any = getattr(args, "audience", None)
    ok, errors = verify_selective_disclosure(
        proof,
        expected_field_root=args.expected_root,
        log_public_key_pem=log_pub,
        expected_audience=exp_aud,
    )
    print(json.dumps({
        "verified": ok,
        "bundle_id": proof.bundle_id,
        "audience": proof.audience,
        "field_merkle_root": proof.field_merkle_root,
        "disclosed_fields": {d.field_name: d.value for d in proof.disclosed_fields},
        "errors": errors,
    }, indent=2, sort_keys=True))
    return 0 if ok else 1


def _cmd_ingest_iso20022(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .adapters.iso20022 import parse_iso20022_pacs008

    xml_path = Path(args.xml)
    ledger = parse_iso20022_pacs008(
        xml_path.read_bytes(),
        namespace=args.namespace,
        filename=xml_path.name,
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(ledger.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "INGESTED_ISO20022_PACS008",
        "output": str(out_path),
        "namespace": ledger.namespace,
        "ledger_digest": ledger.ledger_digest(),
        "entities": len(ledger.entities),
        "accounts": len(ledger.accounts),
        "transactions": len(ledger.transactions),
    }, indent=2, sort_keys=True))
    return 0


def _cmd_reconcile_fbo(args: argparse.Namespace) -> int:
    import json
    from pathlib import Path

    from .adapters.iso20022 import parse_iso20022_camt053, parse_iso20022_pacs008
    from .reconciliation import reconcile_custodial_fbo
    from .transparency import JsonlFileLogStore, TransparencyLog

    camt_path = Path(args.camt053)
    stmt = parse_iso20022_camt053(camt_path.read_bytes(), filename=camt_path.name)
    owners = json.loads(Path(args.owners).read_text(encoding="utf-8"))
    if isinstance(owners, dict) and "owners" in owners:
        owners = owners["owners"]

    wire_ledger = None
    if args.pacs008:
        p_path = Path(args.pacs008)
        wire_ledger = parse_iso20022_pacs008(p_path.read_bytes(), filename=p_path.name)

    signer = _load_signing_key(args.key) if args.key else None
    tlog = None
    if args.log_file:
        if not args.log_key:
            print("--log-key is required when --log-file is supplied", file=sys.stderr)
            return 2
        log_signer = _load_log_signing_key(args.log_key)
        tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))

    att = reconcile_custodial_fbo(
        stmt,
        owners,
        wire_ledger=wire_ledger,
        regulatory_profile=getattr(args, "regulatory_profile", "PROPOSED_FDIC_12_CFR_PART_375_FBO"),
        signer=signer,
        transparency_log=tlog,
    )
    out_text = json.dumps(att.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(out_text, encoding="utf-8")
    print(out_text)
    return 0 if att.status == "RECONCILED" else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from pathlib import Path

    from benchmarks.amlworld_benchmark import run_benchmark_cli

    seed_list = (
        [int(s.strip()) for s in args.seeds.split(",") if s.strip()]
        if getattr(args, "seeds", None)
        else None
    )
    return run_benchmark_cli(
        output_path=Path(args.output),
        seed=args.seed,
        seeds=seed_list,
        cases_per_typology=args.cases_per_typology,
        amlworld_trans=Path(args.amlworld_trans) if args.amlworld_trans else None,
        amlworld_patterns=Path(args.amlworld_patterns) if args.amlworld_patterns else None,
        benign_controls=args.benign_controls,
        max_bg_txs=args.max_bg_txs,
        ego_hops=args.ego_hops,
        compare_smt_policy=args.compare_smt_policy,
        live_provider=args.live_provider,
        live_model=args.live_model,
        live_limit=args.live_limit,
    )


def _format_top_level_help() -> str:
    verb_list = ",".join(VISIBLE_VERBS)
    lines = [
        f"usage: argus [-h] [-V] [--schema [TOPIC]] {{{verb_list}}} ...",
        "",
        "argus-verify v2.8 - 7-Morphism Proof-Carrying AML Verification, Queue Completeness,",
        "Anti-Rationalization Traces, OCC Form PS-01, goAML 5.0, Z3 Policy & RFC 9942 COSE SCITT CLI",
        "",
        "positional arguments:",
        f"  {{{verb_list}}}",
    ]
    for verb in VISIBLE_VERBS:
        desc = _VERB_HELP.get(verb, "Legacy alias")
        lines.append(f"    {verb:18s}  {desc}")
    lines.extend([
        "",
        "options:",
        "  -h, --help            show this help message and exit",
        "  -V, --version         show argus-verify version and exit",
        "  --schema [TOPIC]      emit JSON schema (topics: presets, claim-ir, policy, mcp, or any verb)",
        "",
        "quick start:",
        "  argus demo --workspace ./pilot               # run 6-Morphism demo & write 9 editable starter files",
        "  argus verify --ledger raw.csv --intake-map auto   # deterministic TMS intake conservation audit",
        "  argus verify case.zip --export-workpaper ./wp     # offline 7-domain HTML/md proof inspector",
    ])
    return "\n".join(lines)


_SCHEMA_TOPICS: tuple[str, ...] = ("presets", "claim-ir", "policy", "mcp", "queue", "ps01", "goaml")


def _build_tms_preset_specs_dict() -> dict[str, Any]:
    """Return concise structured column specs for all 7 built-in TMS/vendor intake presets."""
    from .adapters.tms_intake import TMS_PRESETS

    specs_out: dict[str, Any] = {}
    for preset_name, spec in TMS_PRESETS.items():
        dumped = spec.model_dump(mode="json")
        optional_cols = {
            k: v
            for k, v in dumped.items()
            if k.endswith("_col") and v is not None and v not in spec.required_columns()
        }
        specs_out[preset_name] = {
            "spec_id": spec.spec_id,
            "vendor": spec.vendor,
            "required_columns": list(spec.required_columns()),
            "optional_columns": optional_cols,
            "default_currency": spec.default_currency,
            "timestamp_mode": spec.timestamp_mode,
            "allow_signed_amounts": spec.allow_signed_amounts,
        }
    return specs_out


def _build_cli_schema(verb: str | None = None, *, topic: str | None = None) -> dict[str, Any]:
    """Emit machine-readable JSON introspection contract for the 5 visible MECE verbs or focused topic."""
    import argparse

    from ._version import __version__
    from .proposer import ProposedInvestigation

    if topic is not None:
        if topic == "presets":
            from .adapters.tms_intake import TMS_PRESET_NAMES

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "presets",
                "intake_presets": list(TMS_PRESET_NAMES),
                "intake_preset_specs": _build_tms_preset_specs_dict(),
                "usage": "argus verify --ledger <export.csv|jsonl|json> --intake-map <preset|auto|spec.yaml>",
            }
        if topic == "claim-ir":
            from .claim_ir import build_claim_ir_json_schema

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "claim-ir",
                "claim_ir_submission_json_schema": build_claim_ir_json_schema(),
                "proposed_investigation_json_schema": ProposedInvestigation.model_json_schema(),
                "starter_workspace_command": "argus demo --workspace ./pilot",
            }
        if topic == "policy":
            from .policy import BankPolicyPack

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "policy",
                "supported_formats": [".yaml", ".yml", ".csv", ".json"],
                "bank_policy_pack_json_schema": BankPolicyPack.model_json_schema(),
                "csv_required_columns": ["rule_id", "effect", "description"],
                "starter_workspace_command": "argus demo --workspace ./pilot",
            }
        if topic == "mcp":
            from .mcp_server import compute_mcp_tool_manifest_digest, export_agent_tool_schemas

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "mcp",
                "stdio_command": "argus serve --mcp-stdio",
                "tool_manifest_digest": compute_mcp_tool_manifest_digest(),
                "mcp_tools": export_agent_tool_schemas("mcp"),
            }
        if topic == "queue":
            from .queue_completeness import QUEUE_COMPLETENESS_VERSION

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "queue",
                "certificate_version": QUEUE_COMPLETENESS_VERSION,
                "usage": "argus verify --queue-manifest <manifest.json> --queue-proofs <proofs.json|bundles_dir> --prove-queue <cert.json>",
            }
        if topic == "ps01":
            from .reconciliation import (
                DAILY_LIQUID_PART15_ASSET_CLASSES,
                ELIGIBLE_PART15_ASSET_CLASSES,
                OCC_PS01_CITATION,
                OCC_PS01_VERSION,
            )

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "ps01",
                "attestation_version": OCC_PS01_VERSION,
                "regulatory_citation": OCC_PS01_CITATION,
                "eligible_asset_classes": sorted(ELIGIBLE_PART15_ASSET_CLASSES),
                "daily_liquid_asset_classes": sorted(DAILY_LIQUID_PART15_ASSET_CLASSES),
                "usage": "argus verify --ps01-reserves <holdings.json> --ps01-liabilities <amount> [--ps01-redemptions <redemptions.json>]",
            }
        if topic == "goaml":
            from .goaml_xml import AMLA_OBLIGED_SECTORS, EU_AMLR_CITATION, GOAML_SCHEMA_VERSION

            return {
                "cli_schema_version": "argus-cli-schema-v2.0",
                "package": "argus-verify",
                "version": __version__,
                "topic": "goaml",
                "schema_version": GOAML_SCHEMA_VERSION,
                "regulatory_citation": EU_AMLR_CITATION,
                "amla_sectors": sorted(AMLA_OBLIGED_SECTORS),
                "usage": "argus verify <approved.zip> --goaml-config <goaml_entity.json> --extract-goaml-xml <str.xml>",
            }
        raise ValueError(
            f"Unknown --schema topic {topic!r}; choose from {', '.join((*_SCHEMA_TOPICS, *VISIBLE_VERBS))}"
        )

    parser = build_parser()
    subparsers_map: dict[str, argparse.ArgumentParser] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            subparsers_map = dict(action.choices)
            break

    selected_verbs = (verb,) if verb is not None else VISIBLE_VERBS
    verbs_spec: dict[str, Any] = {}
    for vname in selected_verbs:
        sub_p = subparsers_map.get(vname)
        if sub_p is None:
            continue
        options: list[dict[str, Any]] = []
        for act in sub_p._actions:
            if act.dest == "help":
                continue
            options.append({
                "dest": act.dest,
                "flags": list(act.option_strings),
                "positional": not bool(act.option_strings),
                "required": bool(getattr(act, "required", False)),
                "choices": list(act.choices) if act.choices is not None else None,
                "default": act.default if not callable(act.default) else None,
                "help": act.help or "",
            })
        verbs_spec[vname] = {
            "description": _VERB_HELP.get(vname, ""),
            "options": options,
        }

    schema_doc: dict[str, Any] = {
        "cli_schema_version": "argus-cli-schema-v2.0",
        "package": "argus-verify",
        "version": __version__,
        "visible_verbs": list(VISIBLE_VERBS),
        "schema_topics": list(_SCHEMA_TOPICS) + list(VISIBLE_VERBS),
        "semantic_exit_codes": {
            "0": "VERIFIED_OR_SUCCESS",
            "1": "DOMAIN_VERIFICATION_OR_AUDIT_FAILED",
            "2": "USAGE_INPUT_OR_CONFIG_ERROR",
        },
        "stdin_support": {
            "verify.--proposal": "Pass '-' to read ProposedInvestigation or ClaimIRSubmission JSON from stdin (<= 10 MiB)",
            "verify.--claim-ir": "Pass '-' to read ClaimIRSubmission or ClaimIR JSON from stdin (<= 10 MiB)",
            "audit-sql.--sql": "Pass '-' to read SQL query from stdin (<= 10 MiB)",
        },
        "verbs": verbs_spec,
    }
    if verb in (None, "verify"):
        from .claim_ir import build_claim_ir_json_schema

        schema_doc["proposed_investigation_json_schema"] = ProposedInvestigation.model_json_schema()
        schema_doc["claim_ir_submission_json_schema"] = build_claim_ir_json_schema()
    if verb in (None, "serve", "verify", "replay"):
        from .adapters.tms_intake import TMS_PRESET_NAMES
        from .drift import DRIFT_REPORT_VERSION
        from .federation import FEDERATION_PROTOCOL_VERSION
        from .interbank import AGENT_MANDATE_VERSION
        from .mcp_server import export_agent_tool_schemas
        from .replay import BTL_REPORT_VERSION
        from .selective_disclosure import AUDIENCE_ALLOWED_FIELDS

        schema_doc["intake_presets"] = list(TMS_PRESET_NAMES)
        schema_doc["intake_preset_specs"] = _build_tms_preset_specs_dict()
        schema_doc["btl_report_version"] = BTL_REPORT_VERSION
        schema_doc["federation_protocol_version"] = FEDERATION_PROTOCOL_VERSION
        schema_doc["agent_mandate_version"] = AGENT_MANDATE_VERSION
        schema_doc["drift_report_version"] = DRIFT_REPORT_VERSION
        schema_doc["kms_uri_schemes"] = ["awskms://", "azkv://", "enclave+https://", "split://", "file://"]
        schema_doc["disclosure_audiences"] = sorted(AUDIENCE_ALLOWED_FIELDS.keys())
        schema_doc["travel_rule_profiles"] = ["US_FINCEN_31_CFR_1010_410F_3000", "FATF_REC16_1000"]
        schema_doc["mcp_tools"] = export_agent_tool_schemas("mcp")
    return schema_doc


def _register_verify_subparser(sub: Any, argparse_mod: Any) -> None:
    p_ver = sub.add_parser(
        "verify",
        help=_VERB_HELP["verify"],
        formatter_class=argparse_mod.RawDescriptionHelpFormatter,
        epilog=(
            "common workflows:\n"
            "  1. Audit raw TMS CSV intake:    argus verify --ledger raw.csv --intake-map auto\n"
            "  2. Verify & seal SAR bundle:    argus verify --ledger raw.csv --intake-map unit21 --claim-ir ir.json --filing-config inst.json --seal case.zip --key c.pem\n"
            "  3. MLRO workpaper & sign-off:   argus verify case.zip --export-workpaper ./wp\n"
            "                                  argus verify case.zip --approve-out signed.zip --reviewer-id mlro-1 --key m.pem\n"
            "  4. Safe FinCEN XML & archive:   argus verify signed.zip --extract-fincen-xml sar.xml\n"
            "                                  argus verify signed.zip --export-redacted-bundle external.zip\n"
            "  5. Inspect schemas offline:     argus --schema presets | claim-ir | policy | mcp\n"
        ),
    )
    p_ver.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Optional file to auto-detect (.zip bundle, .xml FinCEN SAR, .yaml/.yml/.csv policy SOP, or .json cert/disclosure/policy)",
    )
    p_ver.add_argument("--format", choices=("json", "text"), default="json", help="Output format")

    g_core = p_ver.add_argument_group("1. Core Investigation, ClaimIR & Bundle Sealing")
    g_core.add_argument("--ledger", default=None, help="Canonical ledger JSON, CSV directory, or external TMS export (with --intake-map)")
    g_core.add_argument("--proposal", default=None, help="Untrusted proposal or ClaimIRSubmission JSON path (or '-' for stdin)")
    g_core.add_argument("--claim-ir", default=None, help="Structural ClaimIRSubmission or ClaimIR JSON path (or '-' for stdin)")
    g_core.add_argument(
        "--require-claim-ir",
        action="store_true",
        help="Reject free-form proposals lacking a verified ClaimIR AST and ClaimIRCompilationProof",
    )
    g_core.add_argument(
        "--canary",
        action="store_true",
        help="Run the 80-case Benign Messy KYC & Paired Adversarial zero-FP/zero-FN CI canary gate",
    )
    g_core.add_argument(
        "--auto-clear-no-sar",
        action="store_true",
        help="Compile & verify a zero-token FinCEN Oct 2025 FAQ-4 AUTO_DISPOSITION_NO_SAR clearance (requires --ledger, --case-id, --subject-id)",
    )
    g_core.add_argument("--case-id", default=None, help="Case ID for --auto-clear-no-sar")
    g_core.add_argument("--agent-trace", default=None, help="Hash-chained pi_TRACE AgentInvestigationTrace JSON for anti-rationalization enforcement")
    g_core.add_argument("--agent-trace-pub", default=None, help="Public key PEM for verifying signed AgentInvestigationTrace")
    g_core.add_argument("--agent-trace-cert", default=None, help="Standalone AgentInvestigationTrace JSON to verify hash chain & signature")
    g_core.add_argument("--namespace", default="cli_ledger")
    g_core.add_argument("--seal", default=None, help="Compile & sign hardened .zip bundle if proposal verifies")
    g_core.add_argument("--ephemeral-key", action="store_true", help="Generate ephemeral key when using --seal")
    g_core.add_argument("--hybrid", action="store_true", help="Use Hybrid Ed25519 + ML-DSA-65 with --ephemeral-key")
    g_core.add_argument("--no-fincen-xml", action="store_true", help="Omit FinCEN SAR XML 2.0 when using --seal")
    g_core.add_argument(
        "--filing-config",
        default=None,
        help="Optional FilingInstitutionConfig JSON (Party 35/37/30/34 names, 9-digit TINs, continuing-SAR & IP/cyber metadata) for --seal / --resolve-hole",
    )

    g_bundle = p_ver.add_argument_group("2. Bundle Audit, MLRO Sign-Off & Fail-Closed Export")
    g_bundle.add_argument("--bundle", default=None, help="Hardened .zip Evidence Bundle for offline verification")
    g_bundle.add_argument("--source-dir", default=None, help="Optional original CSV source directory")
    g_bundle.add_argument("--require-approval", action="store_true")
    g_bundle.add_argument("--require-scitt", action="store_true")
    g_bundle.add_argument(
        "--require-witness-quorum",
        action="store_true",
        help="Require sealed scitt_quorum.json k-of-n witness cosignatures when verifying a .zip bundle",
    )
    g_bundle.add_argument(
        "--export-workpaper",
        default=None,
        help="Export air-gapped 4-dep Swiss-Ledger HTML + CaMeL /md Proof Inspector workpaper directory for a verified .zip bundle",
    )
    g_bundle.add_argument(
        "--extract-fincen-xml",
        default=None,
        help="Fail-closed extraction of verified FinCEN SAR XML 2.0 from a .zip bundle (requires MLRO approval & non-placeholder TINs by default)",
    )
    g_bundle.add_argument(
        "--extract-goaml-xml",
        default=None,
        help="Fail-closed on-demand UNODC goAML 5.0 / EU AMLR Art. 69 STR XML compilation & extraction from a verified MLRO-approved .zip bundle",
    )
    g_bundle.add_argument(
        "--goaml-config",
        default=None,
        help="GoAMLReportingEntityConfig JSON (non-placeholder rentity_id, EU AMLA sector, FIU country) for --extract-goaml-xml",
    )
    g_bundle.add_argument(
        "--allow-draft-goaml",
        action="store_true",
        help="Allow --extract-goaml-xml with placeholder rentity_id (non-filing review only)",
    )
    g_bundle.add_argument("--goaml-xml", default=None, help="UNODC goAML 5.0 / EU AMLR STR XML document to validate")
    g_bundle.add_argument(
        "--allow-draft-tin",
        action="store_true",
        help="Allow --extract-fincen-xml on draft bundles carrying 000000000 placeholder TINs (non-filing review only)",
    )
    g_bundle.add_argument(
        "--allow-unapproved-draft",
        action="store_true",
        help="Allow --extract-fincen-xml without an independent MLRO approval envelope (non-filing review only)",
    )
    g_bundle.add_argument(
        "--export-redacted-bundle",
        default=None,
        help="Export a verified 31 U.S.C. 5318(g)(2) salt-redacted .zip archive (strips salts.json) for external audit or archival",
    )
    g_bundle.add_argument(
        "--approve-out",
        default=None,
        help="Write independently signed (or TypedHole-resolved rev+1) bundle .zip (requires --bundle, --reviewer-id, --key)",
    )
    g_bundle.add_argument("--reviewer-id", default=None, help="Independent MLRO/BSA reviewer ID (for --approve-out)")
    g_bundle.add_argument(
        "--decision",
        default="APPROVED",
        choices=("APPROVED", "CHANGES_REQUESTED"),
        help="Independent MLRO review decision (for --approve-out)",
    )
    g_bundle.add_argument("--note", default="", help="Independent MLRO review rationale note (for --approve-out)")
    g_bundle.add_argument(
        "--resolve-hole",
        action="append",
        default=None,
        help="Resolve open MLRO TypedHole as HOLE_ID=RATIONALE (repeatable; requires --approve-out and --compiler-key)",
    )
    g_bundle.add_argument(
        "--compiler-key",
        default=None,
        help="Compiler Ed25519 or Hybrid private key PEM (required with --resolve-hole to re-seal rev+1)",
    )
    g_bundle.add_argument("--fincen-xml", default=None, help="FinCEN SAR XML Schema 2.0 document to validate")
    g_bundle.add_argument("--disclosure-proof", default=None, help="Salted Merkle SelectiveDisclosureProof JSON")
    g_bundle.add_argument("--expected-root", default=None, help="Expected field_merkle_root hex")
    g_bundle.add_argument(
        "--audience",
        default=None,
        choices=(
            "PUBLIC_SCITT_VERIFIER",
            "SECTION_314B_PARTNER",
            "JOINT_SAR_COFILER",
            "INTERNAL_MRM_VALIDATOR",
            "SOVEREIGN_EXAMINER",
        ),
        help="Expected 31 U.S.C. 5318(g)(2) statutory audience when verifying --disclosure-proof or --dossier",
    )

    g_intake = p_ver.add_argument_group("3. Upstream TMS Intake, SQL Proofs, Settlement Rails & FBO Reserves")
    g_intake.add_argument(
        "--intake-map",
        default=None,
        help=(
            "External TMS/vendor intake preset ('auto', 'unit21', 'sardine', 'hummingbird', 'actimize', "
            "'ppsi_stablecoin', 'chainalysis', 'stripe_treasury') or custom JSON/YAML mapping spec"
        ),
    )
    g_intake.add_argument("--sql-cert", default=None, help="SQLCompletenessCertificate JSON (verify standalone or bind to --ledger)")
    g_intake.add_argument("--settlement-anchor", default=None, help="SettlementAnchorCertificate JSON (verify standalone or bind to --ledger)")
    g_intake.add_argument("--fbo-attestation", default=None, help="Standalone FboReconciliationAttestation JSON to verify")
    g_intake.add_argument("--camt053", default=None, help="ISO 20022 camt.053 bank statement XML")
    g_intake.add_argument("--owners", default=None, help="Beneficial owner / token holder balances JSON")
    g_intake.add_argument("--pacs008", default=None, help="Optional ISO 20022 pacs.008 settled wire XML")
    g_intake.add_argument("--pacs004", default=None, help="Optional ISO 20022 pacs.004 payment return XML (for --prove-settlement)")
    g_intake.add_argument("--camt056", default=None, help="Optional ISO 20022 camt.056 instant-rail recall request XML (for --prove-settlement)")
    g_intake.add_argument("--camt029", default=None, help="Optional ISO 20022 camt.029 recall resolution XML (for --prove-settlement)")
    g_intake.add_argument("--pacs002", default=None, help="Optional ISO 20022 pacs.002 payment status report XML (for --prove-settlement)")
    g_intake.add_argument(
        "--fedwire-imads",
        default=None,
        help="Optional JSON file of Fedwire 22-char IMAD strings or expected windows (for --prove-settlement)",
    )
    g_intake.add_argument(
        "--evm-anchors",
        default=None,
        help="Optional JSON file of EVM block anchors and EIP-2718 receipt MPT proofs (for --prove-settlement)",
    )
    g_intake.add_argument(
        "--warehouse",
        default=None,
        help="Optional SQLite DB, CSV file, or CSV directory for 4-way ETL warehouse reconciliation (for --prove-settlement)",
    )
    g_intake.add_argument(
        "--prove-settlement",
        default=None,
        help="Prove upstream multi-rail settlement completeness and write signed SettlementAnchorCertificate JSON (or '-' for stdout)",
    )
    g_intake.add_argument(
        "--require-all-anchored",
        action="store_true",
        help="Reject unanchored phantom ledger rows during --prove-settlement",
    )
    g_intake.add_argument(
        "--max-clock-skew-seconds",
        type=int,
        default=86_400,
        help="Max allowed clock skew in seconds between settlement rails and ledger during --prove-settlement",
    )
    g_intake.add_argument(
        "--regulatory-profile",
        default="PROPOSED_FDIC_12_CFR_PART_375_FBO",
        choices=("PROPOSED_FDIC_12_CFR_PART_375_FBO", "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE"),
    )
    g_intake.add_argument("--ps01-reserves", default=None, help="OCC 12 CFR Part 15 Form PS-01 reserve holdings JSON")
    g_intake.add_argument("--ps01-redemptions", default=None, help="Optional OCC Part 15 par-redemption execution records JSON")
    g_intake.add_argument("--ps01-liabilities", default=None, help="Exact decimal string of total outstanding payment stablecoin liabilities")
    g_intake.add_argument("--ps01-issuer-id", default=None, help="PPSI issuer identifier for OCC Form PS-01")
    g_intake.add_argument("--ps01-attestation", default=None, help="Standalone OCCFormPS01Attestation JSON to verify offline")
    g_intake.add_argument("--queue-manifest", default=None, help="7th-morphism pi_QUEUE AlertQueueManifest JSON")
    g_intake.add_argument("--queue-proofs", default=None, help="QueueCaseProofEntry JSON list or directory of verified .zip bundles")
    g_intake.add_argument("--prove-queue", default=None, help="Write signed QueueCompletenessCertificate JSON (or '-' for stdout)")
    g_intake.add_argument("--queue-cert", default=None, help="Standalone QueueCompletenessCertificate JSON to verify offline")
    g_intake.add_argument("--authorized-policy-digest", action="append", default=None, help="Authorized BankPolicyPack digest for --prove-queue (repeatable)")
    g_intake.add_argument("--max-decision-latency-hours", type=int, default=720, help="BSA statutory decision SLA in hours (default 720h = 30 days)")

    g_gov = p_ver.add_argument_group("4. Policy SMT Audit, Longitudinal Continuity, CTR, Dossiers & Drift")
    g_gov.add_argument("--policy-pack", default=None, help="BankPolicyPack JSON/YAML/CSV SOP file")
    g_gov.add_argument(
        "--require-smt",
        action="store_true",
        help="Require Z3 SMT solver (fail closed with rc=2 if argus-verify[smt] is absent instead of pure-Python exact policy fallback)",
    )
    g_gov.add_argument("--diff-against", default=None, help="Baseline BankPolicyPack for Z3 regression diff")
    g_gov.add_argument("--rlimit", type=int, default=2_000_000, help="Deterministic Z3 resource limit")
    g_gov.add_argument("--timeout-ms", type=int, default=2_000, help="Wall-clock Z3 solver timeout in ms")
    g_gov.add_argument("--override-fixture", default=None, help="Standalone MLROOverrideFixture JSON to verify")
    g_gov.add_argument("--dossier", default=None, help="MRM Examination Dossier directory or dossier_manifest.json to verify offline")
    g_gov.add_argument("--prior-cases", default=None, help="JSON list of PriorCaseAnchor records for longitudinal continuity & anti-splitting proof")
    g_gov.add_argument("--ctr-check", action="store_true", help="Audit 31 CFR 1010.311/1010.313 DST-aware local business-day CTR cash aggregation")
    g_gov.add_argument("--ctr-tz", default="America/New_York", help="IANA timezone for statutory CTR business-day aggregation (default America/New_York)")
    g_gov.add_argument("--subject-id", default=None, help="Target subject_id for standalone --ctr-check")
    g_gov.add_argument(
        "--drift-check",
        action="store_true",
        help="Evaluate deterministic FX de-peg, adversarial near-miss PSI clustering, and FORECASTS.md horizon audit",
    )
    g_gov.add_argument("--baseline-ledger", default=None, help="Baseline CanonicalLedger JSON for PSI/JSD drift comparison")
    g_gov.add_argument("--drift-threshold-usd", default="10000", help="Exact USD statutory threshold for near-miss drift binning")
    g_gov.add_argument("--forecast-registry", default=None, help="Path to FORECASTS.md horizon registry to audit")
    g_gov.add_argument("--reference-utc", default=None, help="Explicit ISO-8601 UTC timestamp for deterministic audit")

    g_fed = p_ver.add_argument_group("5. Interbank 314(b), Travel Rule, KYA Mandates & Federated SCITT")
    g_fed.add_argument("--travel-rule", default=None, help="IVMS101 transmittals JSON or TravelRuleComplianceCertificate JSON")
    g_fed.add_argument(
        "--travel-rule-profile",
        default="US_FINCEN_31_CFR_1010_410F_3000",
        choices=("US_FINCEN_31_CFR_1010_410F_3000", "FATF_REC16_1000"),
        help="Travel Rule statutory profile (31 CFR 1010.410(f) $3k or FATF Rec. 16 $1k)",
    )
    g_fed.add_argument("--314b-exchange", dest="exchange_314b", default=None, help="Signed Section 314(b) interbank exchange JSON")
    g_fed.add_argument(
        "--federated-proof",
        default=None,
        help="FederatedDirectoryProof, federated 314(b) bundle, statutory-floor bundle, or EquivocationProof JSON (or '-' for stdin)",
    )
    g_fed.add_argument(
        "--quorum-policy",
        default=None,
        help="Pinned WitnessQuorumPolicy JSON for offline federated verification",
    )
    g_fed.add_argument(
        "--min-tree-size",
        type=int,
        default=0,
        help="Minimum persisted transparency-log tree_size watermark for anti-rollback federated verification",
    )
    g_fed.add_argument(
        "--agent-mandate",
        default=None,
        help="Signed KYA AgentPaymentMandate JSON (with --ledger & --delegator-pub) or AgentMandateAuditCertificate JSON",
    )
    g_fed.add_argument("--verify-tiles", default=None, help="Static C2SP tlog-tiles directory to audit offline in O(log N) reads")
    g_fed.add_argument("--tile-leaf", default=None, help="JSON leaf file to verify against --verify-tiles")
    g_fed.add_argument("--tile-leaf-index", type=int, default=None, help="Zero-based leaf index for --verify-tiles")

    g_keys = p_ver.add_argument_group("6. Cryptographic Keys, Sovereign KMS, Transparency Log & Output")
    g_keys.add_argument("--key", default=None, help="Ed25519 or Hybrid private key PEM (for --seal, --approve-out, --prove-settlement, --travel-rule, or FBO)")
    g_keys.add_argument(
        "--intake-key",
        default=None,
        help="Optional separate Ed25519 or Hybrid private key PEM to sign IntakeMappingCertificate (defaults to --key/--kms-uri when using --seal)",
    )
    g_keys.add_argument("--compiler-pub", default=None, help="Compiler Ed25519 or Hybrid public key PEM")
    g_keys.add_argument("--reviewer-pub", default=None, help="Independent reviewer Ed25519 or Hybrid public key PEM")
    g_keys.add_argument("--log-pub", default=None, help="SCITT transparency log Ed25519 or Hybrid public key PEM")
    g_keys.add_argument("--sql-pub", default=None, help="SQL completeness certificate public key PEM")
    g_keys.add_argument("--settlement-pub", default=None, help="Settlement anchor certificate public key PEM")
    g_keys.add_argument("--intake-pub", default=None, help="Signed IntakeMappingCertificate public key PEM")
    g_keys.add_argument("--fbo-pub", default=None, help="Public key PEM for standalone FBO attestation verification")
    g_keys.add_argument("--mlro-pub", default=None, help="MLRO public key PEM for standalone override fixture verification")
    g_keys.add_argument("--delegator-pub", default=None, help="Human/institutional delegator public key PEM for --agent-mandate")
    g_keys.add_argument(
        "--trust-root",
        default=None,
        help="Signed InstitutionalTrustRoot JSON file enforcing offline key roles, validity windows, revocations, and 1st/2nd-line SoD",
    )
    g_keys.add_argument(
        "--trust-eval-time",
        default=None,
        help="Optional ISO-8601 UTC evaluation timestamp override when verifying keys against --trust-root",
    )
    g_keys.add_argument(
        "--governance-root-pub",
        default=None,
        help="Optional governance root public key PEM pinning --trust-root / dossier trust root signature",
    )
    g_keys.add_argument(
        "--kms-uri",
        default=None,
        help="Sovereign KMS/HSM/Split-Custody URI (awskms://, azkv://, enclave+https://, split://, file://)",
    )
    g_keys.add_argument(
        "--allow-insecure-loopback-http",
        action="store_true",
        help="Allow plaintext HTTP strictly on 127.0.0.1/::1/localhost KMS/enclave emulators (non-production testing only)",
    )
    g_keys.add_argument("--log-file", default=None, help="Optional SCITT JSONL transparency log path")
    g_keys.add_argument(
        "--recover-log-tail",
        default=None,
        help="Quarantine and recover an uncommitted torn crash tail on a JsonlFileLogStore verified against --expected-sth and --log-pub",
    )
    g_keys.add_argument(
        "--expected-sth",
        default=None,
        help="SignedTreeHead JSON file pinning the verified intact prefix for --recover-log-tail",
    )
    g_keys.add_argument(
        "--supersession-index",
        default=None,
        help="Optional signed VerifiableSupersessionIndex JSON file to reject superseded bundle revisions offline",
    )
    g_keys.add_argument(
        "--verify-shred-cert",
        default=None,
        help="Verify a zero-PII CryptoShreddingCertificate JSON file offline against --pub / --log-pub / --trust-root",
    )
    g_keys.add_argument("--log-key", default=None, help="Ed25519 or Hybrid private key PEM for SCITT log")
    g_keys.add_argument("--log-id", default="argus-local-log")
    g_keys.add_argument("--out", default=None, help="Optional output path for ledger, canary, or reconciliation JSON")
    p_ver.set_defaults(func=_cmd_verify)


def _register_audit_replay_serve_subparsers(sub: Any) -> None:
    p_sql = sub.add_parser(
        "audit-sql",
        help="Prove SQL-to-ledger completeness (anti-LIMIT, join chasm/fan-out, float drift, Clean Too Good)",
    )
    p_sql.add_argument("--format", choices=("json", "text"), default="json", help="Output format")
    p_sql.add_argument("--sql", default=None, help="SQL SELECT query string to audit (or '-' for stdin)")
    p_sql.add_argument("--sql-file", default=None, help="Path to .sql file containing SELECT query (or '-' for stdin)")
    p_sql.add_argument("--warehouse", required=True, help="SQLite DB path, single CSV file, or directory of CSV tables")
    p_sql.add_argument("--base-table", default=None, help="Optional explicit base transaction table name")
    p_sql.add_argument("--pk-column", default="id")
    p_sql.add_argument("--amount-column", default="amount")
    p_sql.add_argument("--currency-column", default="currency")
    p_sql.add_argument("--default-currency", default="USD")
    p_sql.add_argument("--expected-window-start", default=None)
    p_sql.add_argument("--expected-window-end", default=None)
    p_sql.add_argument("--expected-min-rows", type=int, default=None)
    p_sql.add_argument("--max-feed-staleness-seconds", type=int, default=None)
    p_sql.add_argument("--reference-now-utc", default=None)
    p_sql.add_argument("--forbid-any-limit", action="store_true")
    p_sql.add_argument("--key", default=None, help="Optional Ed25519 private key PEM to sign certificate")
    p_sql.add_argument("--out", default=None, help="Optional output path for SQLCompletenessCertificate JSON")
    p_sql.set_defaults(func=_cmd_audit_sql)

    p_rep = sub.add_parser(
        "replay",
        help="Shadow-audit historical bank disposition cohorts or run signed MLRO override regression fixtures",
    )
    p_rep.add_argument("--format", choices=("json", "text"), default="json", help="Output format")
    p_rep.add_argument("--cohort", default=None, help="Historical cohort disposition CSV or flat vendor TMS export (with --intake-map)")
    p_rep.add_argument("--ledger", default=None, help="Canonical ledger JSON, CSV directory, or external TMS export")
    p_rep.add_argument(
        "--intake-map",
        default=None,
        help=(
            "External TMS/vendor intake preset ('auto', 'unit21', 'sardine', 'hummingbird', 'actimize', "
            "'ppsi_stablecoin', 'chainalysis', 'stripe_treasury') or custom JSON/YAML mapping spec"
        ),
    )
    p_rep.add_argument("--namespace", default="cli_replay")
    p_rep.add_argument("--policy-pack", default=None, help="Candidate BankPolicyPack JSON/YAML/CSV SOP")
    p_rep.add_argument(
        "--baseline-policy",
        default=None,
        help="Baseline BankPolicyPack JSON/YAML/CSV SOP for Below-the-Line (BTL) counterfactual policy diff against --policy-pack",
    )
    p_rep.add_argument("--key", default=None, help="Optional Ed25519 or Hybrid private key PEM to sign BTL governance report")
    p_rep.add_argument("--kms-uri", default=None, help="Optional sovereign KMS/HSM/Split-Custody URI to sign BTL governance report")
    p_rep.add_argument("--allow-insecure-loopback-http", action="store_true", help="Allow loopback HTTP KMS emulator")
    p_rep.add_argument(
        "--export-workpaper",
        default=None,
        help="Optional output directory to export air-gapped Swiss-Ledger HTML + Spotlighting /md + JSON replay/BTL workpaper",
    )
    p_rep.add_argument(
        "--export-dossier",
        default=None,
        help="Optional output directory to export a self-contained SR 11-7/SR 26-2 MRM Examination Dossier (with --baseline-policy)",
    )
    p_rep.add_argument(
        "--dossier-audience",
        default="SOVEREIGN_EXAMINER",
        choices=("SOVEREIGN_EXAMINER", "INTERNAL_MRM_VALIDATOR", "SECTION_314B_PARTNER", "PUBLIC_SCITT_VERIFIER"),
        help="Confidentiality audience scope for --export-dossier (default SOVEREIGN_EXAMINER)",
    )
    p_rep.add_argument("--out", default=None, help="Optional output path for CohortReplayReport JSON")
    p_rep.add_argument(
        "--allow-divergences",
        action="store_true",
        help="Exit 0 even when historical shadow audit discovers divergences",
    )
    p_rep.add_argument("--override-fixtures", default=None, help="Saved MLROOverrideFixture JSON file or directory")
    p_rep.add_argument("--mlro-pub", default=None, help="MLRO Ed25519 public key PEM for signed override fixtures")
    p_rep.add_argument("--require-signed", action="store_true", help="Reject unsigned MLRO override fixtures")
    p_rep.add_argument(
        "--canary",
        action="store_true",
        help="Run the 80-case Benign Messy KYC & Paired Adversarial zero-FP/zero-FN CI canary gate",
    )
    p_rep.set_defaults(func=_cmd_replay)

    p_srv = sub.add_parser(
        "serve",
        help="Start the hardened FastAPI verification sidecar or zero-dep MCP stdio server (--mcp-stdio)",
    )
    p_srv.add_argument("--format", choices=("json", "text"), default="json")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--mcp-stdio", action="store_true", help="Run zero-extra-dep JSON-RPC 2.0 MCP verification firewall over stdin/stdout")
    p_srv.add_argument(
        "--allow-fs-paths",
        action="store_true",
        help="Allow local SQLite file paths inside argus_audit_sql over --mcp-stdio (disabled by default)",
    )
    p_srv.add_argument("--key", default=None, help="Optional persistent Ed25519 or Hybrid private key PEM")
    p_srv.add_argument("--kms-uri", default=None, help="Optional persistent sovereign KMS/HSM/Split-Custody URI")
    p_srv.add_argument("--allow-insecure-loopback-http", action="store_true", help="Allow loopback HTTP KMS emulator")
    p_srv.add_argument("--log-file", default=None, help="Optional persistent SCITT JSONL log path")
    p_srv.add_argument("--log-key", default=None, help="Optional persistent SCITT Ed25519 or Hybrid private key PEM")
    p_srv.set_defaults(func=_cmd_serve)


def _register_legacy_alias_subparsers(sub: Any) -> None:
    # ── 14 Hidden 400-Day Backward-Compatible Legacy Aliases (omitted from --help) ─
    p_key = sub.add_parser("keygen")
    p_key.add_argument("--out-dir", required=True)
    p_key.add_argument("--name", default="compiler")
    p_key.add_argument("--hybrid", action="store_true", help="Generate Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 keypair")
    p_key.add_argument("--force", action="store_true", help="Allow overwriting an existing keypair file atomically")
    p_key.set_defaults(func=_cmd_keygen)

    p_pc = sub.add_parser("policy-check")
    p_pc.add_argument("--policy-pack", required=True)
    p_pc.add_argument("--diff-against", default=None)
    p_pc.add_argument("--rlimit", type=int, default=2_000_000)
    p_pc.add_argument("--timeout-ms", type=int, default=2_000)
    p_pc.set_defaults(func=_cmd_policy_check)

    p_vp = sub.add_parser("verify-proposal")
    p_vp.add_argument("--ledger", required=True)
    p_vp.add_argument("--proposal", required=True)
    p_vp.add_argument("--policy-pack", default=None)
    p_vp.add_argument("--namespace", default="cli_ledger")
    p_vp.set_defaults(func=_cmd_verify_proposal)

    p_cmp = sub.add_parser("compile")
    p_cmp.add_argument("--ledger", required=True)
    p_cmp.add_argument("--proposal", required=True)
    p_cmp.add_argument("--key", required=True)
    p_cmp.add_argument("--out", required=True)
    p_cmp.add_argument("--policy-pack", default=None)
    p_cmp.add_argument("--namespace", default="cli_ledger")
    p_cmp.add_argument("--sql-cert", default=None)
    p_cmp.add_argument("--sql-pub", default=None)
    p_cmp.add_argument("--settlement-anchor", default=None)
    p_cmp.add_argument("--settlement-pub", default=None)
    p_cmp.add_argument("--no-fincen-xml", action="store_true")
    p_cmp.add_argument("--log-file", default=None)
    p_cmp.add_argument("--log-key", default=None)
    p_cmp.add_argument("--log-id", default="argus-local-log")
    p_cmp.set_defaults(func=_cmd_compile)

    p_app = sub.add_parser("approve")
    p_app.add_argument("--bundle", required=True)
    p_app.add_argument("--reviewer-id", required=True)
    p_app.add_argument("--key", required=True)
    p_app.add_argument("--out", required=True)
    p_app.add_argument("--decision", default="APPROVED", choices=("APPROVED", "CHANGES_REQUESTED"))
    p_app.add_argument("--note", default="")
    p_app.add_argument("--resolve-hole", action="append", default=None)
    p_app.add_argument("--compiler-key", default=None)
    p_app.add_argument("--log-file", default=None)
    p_app.add_argument("--log-key", default=None)
    p_app.add_argument("--log-id", default="argus-local-log")
    p_app.add_argument("--sql-pub", default=None)
    p_app.add_argument("--settlement-pub", default=None)
    p_app.set_defaults(func=_cmd_approve)

    p_vb = sub.add_parser("verify-bundle")
    p_vb.add_argument("--bundle", required=True)
    p_vb.add_argument("--compiler-pub", required=True)
    p_vb.add_argument("--reviewer-pub", default=None)
    p_vb.add_argument("--log-pub", default=None)
    p_vb.add_argument("--sql-pub", default=None)
    p_vb.add_argument("--settlement-pub", default=None)
    p_vb.add_argument("--source-dir", default=None)
    p_vb.add_argument("--policy-pack", default=None)
    p_vb.add_argument("--require-approval", action="store_true")
    p_vb.add_argument("--require-scitt", action="store_true")
    p_vb.set_defaults(func=_cmd_verify_bundle)

    p_fx = sub.add_parser("validate-fincen")
    p_fx.add_argument("--xml", required=True)
    p_fx.set_defaults(func=_cmd_validate_fincen)

    p_la = sub.add_parser("log-append")
    p_la.add_argument("--bundle", required=True)
    p_la.add_argument("--log-file", required=True)
    p_la.add_argument("--log-key", required=True)
    p_la.add_argument("--log-id", default="argus-local-log")
    p_la.add_argument("--out-receipt", default=None)
    p_la.add_argument("--out-sth", default=None)
    p_la.set_defaults(func=_cmd_log_append)

    p_lc = sub.add_parser("log-verify-consistency")
    p_lc.add_argument("--first-sth", required=True)
    p_lc.add_argument("--log-pub", required=True)
    p_lc.add_argument("--second-sth", default=None)
    p_lc.add_argument("--proof", default=None)
    p_lc.add_argument("--log-file", default=None)
    p_lc.add_argument("--log-key", default=None)
    p_lc.set_defaults(func=_cmd_log_verify_consistency)

    p_sd = sub.add_parser("disclose")
    p_sd.add_argument("--bundle", required=True)
    p_sd.add_argument("--fields", required=True)
    p_sd.add_argument(
        "--audience",
        default=None,
        choices=(
            "PUBLIC_SCITT_VERIFIER",
            "SECTION_314B_PARTNER",
            "JOINT_SAR_COFILER",
            "INTERNAL_MRM_VALIDATOR",
            "SOVEREIGN_EXAMINER",
        ),
    )
    p_sd.add_argument("--joint-sar-digest", default=None)
    p_sd.add_argument("--out", default=None)
    p_sd.set_defaults(func=_cmd_disclose)

    p_vsd = sub.add_parser("verify-disclosure")
    p_vsd.add_argument("--proof", required=True)
    p_vsd.add_argument("--expected-root", default=None)
    p_vsd.add_argument("--log-pub", default=None)
    p_vsd.add_argument(
        "--audience",
        default=None,
        choices=(
            "PUBLIC_SCITT_VERIFIER",
            "SECTION_314B_PARTNER",
            "JOINT_SAR_COFILER",
            "INTERNAL_MRM_VALIDATOR",
            "SOVEREIGN_EXAMINER",
        ),
    )
    p_vsd.set_defaults(func=_cmd_verify_disclosure)

    p_iso = sub.add_parser("ingest-iso20022")
    p_iso.add_argument("--xml", required=True)
    p_iso.add_argument("--out", required=True)
    p_iso.add_argument("--namespace", default="iso20022_pacs008")
    p_iso.set_defaults(func=_cmd_ingest_iso20022)

    p_fbo = sub.add_parser("reconcile-fbo")
    p_fbo.add_argument("--camt053", required=True)
    p_fbo.add_argument("--owners", required=True)
    p_fbo.add_argument("--pacs008", default=None)
    p_fbo.add_argument(
        "--regulatory-profile",
        default="PROPOSED_FDIC_12_CFR_PART_375_FBO",
        choices=("PROPOSED_FDIC_12_CFR_PART_375_FBO", "GENIUS_ACT_PUB_L_119_27_1_TO_1_RESERVE"),
    )
    p_fbo.add_argument("--key", default=None)
    p_fbo.add_argument("--log-file", default=None)
    p_fbo.add_argument("--log-key", default=None)
    p_fbo.add_argument("--log-id", default="argus-fbo-log")
    p_fbo.add_argument("--out", default=None)
    p_fbo.set_defaults(func=_cmd_reconcile_fbo)

    p_bm = sub.add_parser("benchmark")
    p_bm.add_argument("--output", required=True)
    p_bm.add_argument("--seed", type=int, default=42)
    p_bm.add_argument("--seeds", default=None)
    p_bm.add_argument("--cases-per-typology", type=int, default=4)
    p_bm.add_argument("--amlworld-trans", default=None)
    p_bm.add_argument("--amlworld-patterns", default=None)
    p_bm.add_argument("--benign-controls", type=int, default=50)
    p_bm.add_argument("--max-bg-txs", type=int, default=250)
    p_bm.add_argument("--ego-hops", type=int, default=2)
    p_bm.add_argument("--compare-smt-policy", action="store_true")
    p_bm.add_argument("--live-provider", default=None, choices=("openai", "anthropic", "gemini", "ollama"))
    p_bm.add_argument("--live-model", default=None)
    p_bm.add_argument("--live-limit", type=int, default=10)
    p_bm.set_defaults(func=_cmd_benchmark)


def build_parser() -> argparse.ArgumentParser:
    import argparse

    parser = argparse.ArgumentParser(
        prog="argus",
        description=(
            "argus-verify v2.9 - 7-Morphism Proof-Carrying AML Verification, Signed TMS Intake, "
            "Settlement Anchors, Anti-LIMIT SQL Proofs, Bidirectional Z3 Policy & RFC 9942 COSE SCITT CLI"
        ),
    )
    sub = parser.add_subparsers(
        dest="command",
        required=True,
        metavar="{" + ",".join(VISIBLE_VERBS) + "}",
    )

    # ── 5 Visible MECE Verbs ─────────────────────────────────────────────────
    p_demo = sub.add_parser("demo", help=_VERB_HELP["demo"])
    p_demo.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    p_demo.add_argument("--out-bundle", default=None, help="Optional destination path to save demo .zip bundle")
    p_demo.add_argument(
        "--export-ui",
        default=None,
        help="Optional directory to export zero-build static Dual-Surface Glass Proof Inspector showcase",
    )
    p_demo.add_argument(
        "--workspace",
        default=None,
        help="Optional directory to materialize 9 editable starter files (CSV, SOP YAML, ClaimIR, FilingConfig, bundle, QUICKSTART.txt; 0 private keys)",
    )
    p_demo.set_defaults(func=_cmd_demo)

    _register_verify_subparser(sub, argparse)
    _register_audit_replay_serve_subparsers(sub)
    _register_legacy_alias_subparsers(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    if not raw_argv:
        print(_format_top_level_help(), file=sys.stderr)
        return 2
    if raw_argv in (["-h"], ["--help"]):
        print(_format_top_level_help())
        return 0
    if raw_argv in (["-V"], ["--version"]):
        from ._version import __version__

        print(f"argus-verify {__version__}")
        return 0
    if raw_argv == ["--schema"]:
        _emit(_build_cli_schema(None), fmt="json")
        return 0
    if len(raw_argv) == 2 and raw_argv[0] == "--schema":
        schema_arg = raw_argv[1].strip().lower()
        if schema_arg in VISIBLE_VERBS:
            _emit(_build_cli_schema(schema_arg), fmt="json")
            return 0
        if schema_arg in _SCHEMA_TOPICS:
            _emit(_build_cli_schema(None, topic=schema_arg), fmt="json")
            return 0
        allowed_topics = list(_SCHEMA_TOPICS) + list(VISIBLE_VERBS)
        msg = f"Unknown --schema topic {raw_argv[1]!r}; choose from {{{','.join(allowed_topics)}}}"
        _emit(
            {"error": msg, "error_type": "UnknownSchemaTopicError", "exit_code": 2, "allowed_topics": allowed_topics},
            fmt="json",
            text_summary=f"argus: error: {msg}",
            err=True,
        )
        return 2
    if len(raw_argv) == 2 and raw_argv[0] in VISIBLE_VERBS and raw_argv[1] == "--schema":
        _emit(_build_cli_schema(raw_argv[0]), fmt="json")
        return 0

    first = raw_argv[0]
    if not first.startswith("-") and first not in VISIBLE_VERBS and first not in LEGACY_ALIASES:
        allowed = ",".join(VISIBLE_VERBS)
        msg = f"invalid command {first!r} (choose from {{{allowed}}}; run `argus --help`)"
        want_json = "--format" in raw_argv and "json" in raw_argv
        _emit(
            {
                "error": msg,
                "error_type": "UnknownCommandError",
                "exit_code": 2,
                "visible_verbs": list(VISIBLE_VERBS),
            },
            fmt="json" if want_json else "text",
            text_summary=f"argus: error: {msg}",
            err=True,
        )
        return 2

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, KeyError, UnicodeDecodeError) as exc:
        err_fmt = str(getattr(args, "format", "json"))
        clean_msg = _clean_cli_error(str(exc))
        if clean_msg != str(exc):
            err_type = type(exc).__name__
            _emit(
                {
                    "error": clean_msg,
                    "error_type": err_type,
                    "exit_code": 2,
                    "verified": False,
                },
                fmt=err_fmt,
                text_summary=f"ERROR ({err_type}): {clean_msg}",
                err=True,
            )
            return 2
        _emit(
            {
                "error": str(exc),
                "error_type": type(exc).__name__,
                "exit_code": 2,
                "verified": False,
            },
            fmt=err_fmt,
            text_summary=f"ERROR ({type(exc).__name__}): {exc}",
            err=True,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
