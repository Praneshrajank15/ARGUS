"""Production CLI for `argus-verify` v1.1.

Commands:
  argus-verify keygen                  Generate Ed25519 signing keypair (PKCS#8 + SPKI PEM)
  argus-verify policy-check            Formally audit a BankPolicyPack via Z3 SMT (+ optional regression diff)
  argus-verify verify-proposal         Verify an untrusted AI/analyst proposal JSON against a ledger
  argus-verify compile                 Verify & compile an Ed25519-signed RFC-8785 Evidence Bundle (.zip)
  argus-verify approve                 Sign an independent reviewer approval envelope over a bundle (.zip)
  argus-verify verify-bundle           Offline cryptographic + mathematical auditor verification of a bundle
  argus-verify validate-fincen         Validate a FinCEN SAR XML Schema 2.0 (EFilingBatchXML) document
  argus-verify log-append              Append a bundle's zero-PII audit receipt to a SCITT Merkle log
  argus-verify log-verify-consistency  Verify RFC 9162 append-only consistency between two SignedTreeHeads
  argus-verify disclose                Create a salted Merkle SelectiveDisclosureProof from a bundle (.zip)
  argus-verify verify-disclosure       Independently verify a SelectiveDisclosureProof (+ optional SCITT)
  argus-verify ingest-iso20022         Parse ISO 20022 pacs.008 XML into a pinned CanonicalLedger JSON
  argus-verify reconcile-fbo           Run FDIC 12 CFR Part 375 3-way custodial FBO reconciliation
  argus-verify benchmark               Run IBM AMLworld (synthetic or real Kaggle) + Adversarial, SMT, SCITT & FBO Benchmark
  argus-verify serve                   Start the optional stateless FastAPI verification sidecar
"""
from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path

from .adapters.csv_intake import load_canonical_csv_dir
from .adapters.iso20022 import parse_iso20022_camt053, parse_iso20022_pacs008
from .bundle import (
    VerificationFailedError,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    verify_bundle_zip,
    write_bundle_zip,
)
from .crypto import Ed25519Signer
from .fincen_xml import validate_fincen_sar_xml
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
from .policy_compiler import compile_sop_policy
from .proposer import ProposedInvestigation
from .reconciliation import reconcile_custodial_fbo
from .selective_disclosure import (
    SaltedClaimTree,
    SelectiveDisclosureProof,
    create_selective_disclosure,
    verify_selective_disclosure,
)
from .smt_policy import (
    SMTConfig,
    SMTUnavailableError,
    check_policy_regression_smt,
    verify_policy_pack_smt,
)
from .transparency import (
    ConsistencyProof,
    InclusionProof,
    JsonlFileLogStore,
    SignedTreeHead,
    TransparencyLog,
    verify_consistency_proof,
)
from .verifier import VerificationPolicy, verify_investigation


def _load_ledger(ledger_path: Path, namespace: str = "cli_ledger") -> CanonicalLedger:
    if ledger_path.is_dir():
        return load_canonical_csv_dir(ledger_path, namespace)
    data = json.loads(ledger_path.read_text(encoding="utf-8"))
    return CanonicalLedger.from_dict(data)


def _load_policy_pack(pack_path: str | None) -> BankPolicyPack | None:
    if not pack_path:
        return None
    p = Path(pack_path)
    if p.suffix.lower() in (".yaml", ".yml", ".csv"):
        return compile_sop_policy(p, require_smt_audit=False).pack
    return BankPolicyPack.model_validate_json(p.read_text(encoding="utf-8"))


def _cmd_keygen(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    signer = Ed25519Signer.generate()
    priv_path = out_dir / f"{args.name}.pem"
    pub_path = out_dir / f"{args.name}.pub.pem"
    priv_path.write_bytes(signer.private_key_pem())
    pub_path.write_bytes(signer.public_key_pem())
    print(json.dumps({
        "key_id": signer.key_id,
        "algorithm": signer.algorithm,
        "private_key": str(priv_path),
        "public_key": str(pub_path),
    }, indent=2))
    return 0


def _cmd_policy_check(args: argparse.Namespace) -> int:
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
    ledger = _load_ledger(Path(args.ledger), namespace=args.namespace)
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
    ledger = _load_ledger(Path(args.ledger), namespace=args.namespace)
    proposal = ProposedInvestigation.model_validate_json(Path(args.proposal).read_text(encoding="utf-8"))
    signer = Ed25519Signer.from_private_pem(Path(args.key).read_bytes())
    pack = _load_policy_pack(args.policy_pack)
    pol = VerificationPolicy(bank_policy_pack=pack) if pack is not None else None

    tlog: TransparencyLog | None = None
    if args.log_file:
        if not args.log_key:
            print("--log-key is required when --log-file is supplied", file=sys.stderr)
            return 2
        log_signer = Ed25519Signer.from_private_pem(Path(args.log_key).read_bytes())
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


def _cmd_approve(args: argparse.Namespace) -> int:
    signer = Ed25519Signer.from_private_pem(Path(args.key).read_bytes())
    approval = add_approval_to_bundle_zip(
        Path(args.bundle),
        Path(args.out),
        args.reviewer_id,
        signer,
        decision=args.decision,
        review_note=args.note or "",
    )
    print(json.dumps({
        "status": "APPROVED_AND_SIGNED",
        "bundle_path": str(args.out),
        "decision": approval.envelope["decision"],
        "reviewer_id": approval.envelope["reviewer_id"],
        "reviewer_key_id": signer.key_id,
        "envelope_digest": approval.envelope_digest,
    }, indent=2, sort_keys=True))
    return 0


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    comp_pub = Path(args.compiler_pub).read_bytes() if args.compiler_pub else None
    rev_pub = Path(args.reviewer_pub).read_bytes() if args.reviewer_pub else None
    log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
    src_dir = Path(args.source_dir) if args.source_dir else None
    pack = _load_policy_pack(args.policy_pack)
    try:
        report = verify_bundle_zip(
            Path(args.bundle),
            compiler_public_key_pem=comp_pub,
            reviewer_public_key_pem=rev_pub,
            log_public_key_pem=log_pub,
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
    xml_bytes = Path(args.xml).read_bytes()
    res = validate_fincen_sar_xml(xml_bytes)
    print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
    return 0 if res.valid else 1


def _cmd_log_append(args: argparse.Namespace) -> int:
    log_signer = Ed25519Signer.from_private_pem(Path(args.log_key).read_bytes())
    tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))
    with zipfile.ZipFile(Path(args.bundle), "r") as zf:
        receipt = json.loads(zf.read("audit_receipt.json").decode("utf-8"))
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
    first_sth = SignedTreeHead.from_dict(json.loads(Path(args.first_sth).read_text(encoding="utf-8")))
    log_pub = Path(args.log_pub).read_bytes()

    if args.proof and args.second_sth:
        second_sth = SignedTreeHead.from_dict(json.loads(Path(args.second_sth).read_text(encoding="utf-8")))
        proof = ConsistencyProof.from_dict(json.loads(Path(args.proof).read_text(encoding="utf-8")))
    elif args.log_file and args.log_key:
        log_signer = Ed25519Signer.from_private_pem(Path(args.log_key).read_bytes())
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
    with zipfile.ZipFile(Path(args.bundle), "r") as zf:
        names = set(zf.namelist())
        salts = json.loads(zf.read("salts.json").decode("utf-8"))
        sigs = json.loads(zf.read("signatures.json").decode("utf-8"))
        receipt = json.loads(zf.read("audit_receipt.json").decode("utf-8")) if "audit_receipt.json" in names else None
        scitt_raw = json.loads(zf.read("scitt_receipt.json").decode("utf-8")) if "scitt_receipt.json" in names else None

    tree = SaltedClaimTree.from_salts_dict(salts)
    fields = [f.strip() for f in args.fields.split(",") if f.strip()]
    proof = create_selective_disclosure(
        sigs["bundle_id"],
        tree,
        fields,
        scitt_leaf_payload=receipt,
        scitt_inclusion_proof=InclusionProof.from_dict(scitt_raw) if scitt_raw else None,
    )
    out_text = json.dumps(proof.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(out_text, encoding="utf-8")
    print(out_text)
    return 0


def _cmd_verify_disclosure(args: argparse.Namespace) -> int:
    proof = SelectiveDisclosureProof.from_dict(json.loads(Path(args.proof).read_text(encoding="utf-8")))
    log_pub = Path(args.log_pub).read_bytes() if args.log_pub else None
    ok, errors = verify_selective_disclosure(
        proof,
        expected_field_root=args.expected_root,
        log_public_key_pem=log_pub,
    )
    print(json.dumps({
        "verified": ok,
        "bundle_id": proof.bundle_id,
        "field_merkle_root": proof.field_merkle_root,
        "disclosed_fields": {d.field_name: d.value for d in proof.disclosed_fields},
        "errors": errors,
    }, indent=2, sort_keys=True))
    return 0 if ok else 1


def _cmd_ingest_iso20022(args: argparse.Namespace) -> int:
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
    camt_path = Path(args.camt053)
    stmt = parse_iso20022_camt053(camt_path.read_bytes(), filename=camt_path.name)
    owners = json.loads(Path(args.owners).read_text(encoding="utf-8"))
    if isinstance(owners, dict) and "owners" in owners:
        owners = owners["owners"]

    wire_ledger: CanonicalLedger | None = None
    if args.pacs008:
        p_path = Path(args.pacs008)
        wire_ledger = parse_iso20022_pacs008(p_path.read_bytes(), filename=p_path.name)

    signer = Ed25519Signer.from_private_pem(Path(args.key).read_bytes()) if args.key else None
    tlog: TransparencyLog | None = None
    if args.log_file:
        if not args.log_key:
            print("--log-key is required when --log-file is supplied", file=sys.stderr)
            return 2
        log_signer = Ed25519Signer.from_private_pem(Path(args.log_key).read_bytes())
        tlog = TransparencyLog(args.log_id, log_signer, store=JsonlFileLogStore(Path(args.log_file)))

    att = reconcile_custodial_fbo(
        stmt,
        owners,
        wire_ledger=wire_ledger,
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
    from benchmarks.amlworld_benchmark import run_benchmark_cli

    return run_benchmark_cli(
        output_path=Path(args.output),
        seed=args.seed,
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


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("FastAPI/uvicorn sidecar dependencies not installed. Run: pip install 'argus-verify[sidecar]'", file=sys.stderr)
        return 2
    from .server import create_sidecar_app

    signer = Ed25519Signer.from_private_pem(Path(args.key).read_bytes()) if args.key else None
    tlog: TransparencyLog | None = None
    if args.log_file and args.log_key:
        log_signer = Ed25519Signer.from_private_pem(Path(args.log_key).read_bytes())
        tlog = TransparencyLog("argus-sidecar-log", log_signer, store=JsonlFileLogStore(Path(args.log_file)))
    app = create_sidecar_app(compiler_signer=signer, transparency_log=tlog)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus-verify",
        description="Proof-Carrying AML Investigation, Auto-Disposition, SCITT & FDIC Part 375 Verification CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_key = sub.add_parser("keygen", help="Generate an Ed25519 signing keypair")
    p_key.add_argument("--out-dir", required=True, help="Directory to write PEM key files")
    p_key.add_argument("--name", default="compiler", help="Base filename prefix")
    p_key.set_defaults(func=_cmd_keygen)

    p_pc = sub.add_parser("policy-check", help="Formally verify a declarative BankPolicyPack via Z3 SMT")
    p_pc.add_argument("--policy-pack", required=True, help="Path to BankPolicyPack JSON file")
    p_pc.add_argument("--diff-against", default=None, help="Optional baseline BankPolicyPack JSON for regression diff")
    p_pc.add_argument("--rlimit", type=int, default=2_000_000, help="Deterministic Z3 resource limit")
    p_pc.add_argument("--timeout-ms", type=int, default=2_000, help="Wall-clock Z3 solver timeout in ms")
    p_pc.set_defaults(func=_cmd_policy_check)

    p_vp = sub.add_parser("verify-proposal", help="Deterministically verify an untrusted proposal JSON")
    p_vp.add_argument("--ledger", required=True, help="Path to canonical ledger JSON or CSV directory")
    p_vp.add_argument("--proposal", required=True, help="Path to proposal JSON")
    p_vp.add_argument("--policy-pack", default=None, help="Optional BankPolicyPack JSON for Z3 SMT policy enforcement")
    p_vp.add_argument("--namespace", default="cli_ledger")
    p_vp.set_defaults(func=_cmd_verify_proposal)

    p_cmp = sub.add_parser("compile", help="Verify and compile an Ed25519-signed Evidence Bundle (.zip)")
    p_cmp.add_argument("--ledger", required=True, help="Path to canonical ledger JSON or CSV directory")
    p_cmp.add_argument("--proposal", required=True, help="Path to proposal JSON")
    p_cmp.add_argument("--key", required=True, help="Path to Ed25519 compiler private key PEM")
    p_cmp.add_argument("--out", required=True, help="Destination .zip path")
    p_cmp.add_argument("--policy-pack", default=None, help="Optional BankPolicyPack JSON pinned into policy_digest")
    p_cmp.add_argument("--namespace", default="cli_ledger")
    p_cmp.add_argument("--no-fincen-xml", action="store_true", help="Omit FinCEN SAR XML 2.0 artifact")
    p_cmp.add_argument("--log-file", default=None, help="Optional SCITT JSONL transparency log path")
    p_cmp.add_argument("--log-key", default=None, help="Ed25519 private key PEM for the SCITT log")
    p_cmp.add_argument("--log-id", default="argus-local-log", help="Transparency log identifier")
    p_cmp.set_defaults(func=_cmd_compile)

    p_app = sub.add_parser("approve", help="Attach an Ed25519-signed independent reviewer approval")
    p_app.add_argument("--bundle", required=True, help="Input compiled bundle .zip")
    p_app.add_argument("--reviewer-id", required=True, help="Independent reviewer principal ID")
    p_app.add_argument("--key", required=True, help="Path to Ed25519 reviewer private key PEM")
    p_app.add_argument("--out", required=True, help="Destination approved bundle .zip")
    p_app.add_argument("--decision", default="APPROVED", choices=("APPROVED", "CHANGES_REQUESTED"))
    p_app.add_argument("--note", default="")
    p_app.set_defaults(func=_cmd_approve)

    p_vb = sub.add_parser("verify-bundle", help="Offline cryptographic and mathematical audit of a bundle")
    p_vb.add_argument("--bundle", required=True, help="Path to bundle .zip")
    p_vb.add_argument("--compiler-pub", required=True, help="Path to compiler Ed25519 public key PEM")
    p_vb.add_argument("--reviewer-pub", default=None, help="Path to reviewer Ed25519 public key PEM")
    p_vb.add_argument("--log-pub", default=None, help="Path to SCITT transparency log Ed25519 public key PEM")
    p_vb.add_argument("--source-dir", default=None, help="Optional directory containing original source CSVs")
    p_vb.add_argument("--policy-pack", default=None, help="Optional BankPolicyPack JSON to verify pinned policy_digest & re-check")
    p_vb.add_argument("--require-approval", action="store_true")
    p_vb.add_argument("--require-scitt", action="store_true")
    p_vb.set_defaults(func=_cmd_verify_bundle)

    p_fx = sub.add_parser("validate-fincen", help="Validate a FinCEN SAR XML Schema 2.0 document")
    p_fx.add_argument("--xml", required=True, help="Path to FinCEN SAR XML file")
    p_fx.set_defaults(func=_cmd_validate_fincen)

    p_la = sub.add_parser("log-append", help="Append a bundle's zero-PII audit receipt to a SCITT Transparency Log")
    p_la.add_argument("--bundle", required=True, help="Path to bundle .zip")
    p_la.add_argument("--log-file", required=True, help="Path to JSONL append-only transparency log")
    p_la.add_argument("--log-key", required=True, help="Path to SCITT log Ed25519 private key PEM")
    p_la.add_argument("--log-id", default="argus-local-log")
    p_la.add_argument("--out-receipt", default=None, help="Optional destination path for InclusionProof JSON")
    p_la.add_argument("--out-sth", default=None, help="Optional destination path for SignedTreeHead JSON")
    p_la.set_defaults(func=_cmd_log_append)

    p_lc = sub.add_parser("log-verify-consistency", help="Verify RFC 9162 consistency between two STH checkpoints")
    p_lc.add_argument("--first-sth", required=True, help="Path to earlier SignedTreeHead JSON")
    p_lc.add_argument("--log-pub", required=True, help="Path to SCITT log Ed25519 public key PEM")
    p_lc.add_argument("--second-sth", default=None, help="Path to newer SignedTreeHead JSON")
    p_lc.add_argument("--proof", default=None, help="Path to exported ConsistencyProof JSON")
    p_lc.add_argument("--log-file", default=None, help="Path to local JSONL transparency log")
    p_lc.add_argument("--log-key", default=None, help="Path to SCITT log Ed25519 private key PEM")
    p_lc.set_defaults(func=_cmd_log_verify_consistency)

    p_sd = sub.add_parser("disclose", help="Create a salted Merkle selective disclosure proof from a bundle .zip")
    p_sd.add_argument("--bundle", required=True, help="Path to privileged bundle .zip")
    p_sd.add_argument("--fields", required=True, help="Comma-separated field names to disclose")
    p_sd.add_argument("--out", default=None, help="Optional output JSON path")
    p_sd.set_defaults(func=_cmd_disclose)

    p_vsd = sub.add_parser("verify-disclosure", help="Verify a salted Merkle selective disclosure proof")
    p_vsd.add_argument("--proof", required=True, help="Path to SelectiveDisclosureProof JSON")
    p_vsd.add_argument("--expected-root", default=None, help="Expected field_merkle_root hex")
    p_vsd.add_argument("--log-pub", default=None, help="Optional SCITT log Ed25519 public key PEM")
    p_vsd.set_defaults(func=_cmd_verify_disclosure)

    p_iso = sub.add_parser("ingest-iso20022", help="Parse an ISO 20022 pacs.008 XML into CanonicalLedger JSON")
    p_iso.add_argument("--xml", required=True, help="Path to ISO 20022 pacs.008 XML file")
    p_iso.add_argument("--out", required=True, help="Destination CanonicalLedger JSON path")
    p_iso.add_argument("--namespace", default="iso20022_pacs008")
    p_iso.set_defaults(func=_cmd_ingest_iso20022)

    p_fbo = sub.add_parser("reconcile-fbo", help="Run FDIC 12 CFR Part 375 3-way custodial FBO reconciliation")
    p_fbo.add_argument("--camt053", required=True, help="Path to ISO 20022 camt.053 bank statement XML")
    p_fbo.add_argument("--owners", required=True, help="Path to beneficial owner balances JSON")
    p_fbo.add_argument("--pacs008", default=None, help="Optional ISO 20022 pacs.008 settled wire XML")
    p_fbo.add_argument("--key", default=None, help="Optional Ed25519 private key PEM to sign attestation")
    p_fbo.add_argument("--log-file", default=None, help="Optional SCITT JSONL transparency log path")
    p_fbo.add_argument("--log-key", default=None, help="Optional SCITT log Ed25519 private key PEM")
    p_fbo.add_argument("--log-id", default="argus-fbo-log")
    p_fbo.add_argument("--out", default=None, help="Optional output attestation JSON path")
    p_fbo.set_defaults(func=_cmd_reconcile_fbo)

    p_bm = sub.add_parser("benchmark", help="Run IBM AMLworld + Adversarial, SMT, SCITT & FBO Benchmark")
    p_bm.add_argument("--output", required=True, help="Output JSON report path")
    p_bm.add_argument("--seed", type=int, default=42)
    p_bm.add_argument("--cases-per-typology", type=int, default=4)
    p_bm.add_argument("--amlworld-trans", default=None, help="Optional real IBM AMLworld *_Trans.csv path")
    p_bm.add_argument("--amlworld-patterns", default=None, help="Optional real IBM AMLworld *_Patterns.txt path")
    p_bm.add_argument("--benign-controls", type=int, default=50, help="Hard benign controls to slice symmetrically from real Kaggle CSV")
    p_bm.add_argument("--max-bg-txs", type=int, default=250, help="Max background transactions per sliced ego-graph case")
    p_bm.add_argument("--ego-hops", type=int, default=2, help="Symmetric k-hop temporal neighborhood depth for real Kaggle slicing")
    p_bm.add_argument("--compare-smt-policy", action="store_true", help="Include Z3 SMT custom policy pack Pareto evaluation")
    p_bm.add_argument("--live-provider", default=None, choices=("openai", "anthropic", "gemini"))
    p_bm.add_argument("--live-model", default=None)
    p_bm.add_argument("--live-limit", type=int, default=10)
    p_bm.set_defaults(func=_cmd_benchmark)

    p_srv = sub.add_parser("serve", help="Run optional stateless FastAPI verification sidecar")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--key", default=None, help="Optional persistent Ed25519 private key PEM")
    p_srv.add_argument("--log-file", default=None, help="Optional persistent SCITT JSONL log path")
    p_srv.add_argument("--log-key", default=None, help="Optional persistent SCITT Ed25519 private key PEM")
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
