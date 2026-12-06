"""Live-Computed 3-Case Contrastive Showcase & Static Azure Static Web Apps Exporter (`argus_verify/ui/showcase.py`).

Zero canned strings — every showcase bundle is compiled and cryptographically audited live by the
`argus-verify` kernel (operating cleanly in both `[smt]` Z3 and 4-dep pure-Python modes):
  1. `demo` (`VERIFIED_MLRO_APPROVED`): 5-wire $29,500.00 structuring SAR with verified SQLite
     `SQLCompletenessCertificate`, `BSA-FLOOR-STRUCTURING` (`31 U.S.C. § 5324`), resolved MLRO
     `TypedHole`, `AgentDelegation`, validated FinCEN SAR XML 2.0, binary RFC 9942 `COSE_Sign1` +
     RFC 9943 Transparent Statement, and independent MLRO `SignedApproval`.
  2. `demo-hole-open` (`MLRO_HOLE_OPEN`): Sub-threshold wire + 6-decimal `GENIUS Act` `USDC`
     transfer escalated via off-ledger FinCEN Section `314(a)` referral (`TypedHole` unresolved),
     withholding `fincen_sar.xml` pending independent MLRO resolution.
  3. `demo-tampered` (`TAMPERED_OR_FAILED`): Post-seal corrupted narrative & tampered manifest
     ledger wire + tampered SQL completeness proof caught red-handed by `OfflineAuditReport`.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..canary import run_canary_evaluation
from ..canonical import sha256_hex
from ..confidentiality import assert_zero_privileged_text
from .html_renderer import (
    load_inspector_asset_text,
    render_canary_workpaper_html,
    render_inspector_html,
    render_inspector_overview_html,
    render_replay_workpaper_html,
)
from .markdown_renderer import (
    render_canary_workpaper_markdown,
    render_inspector_markdown,
    render_llms_txt,
    render_replay_workpaper_markdown,
)
from .security import SIDECAR_STRICT_CSP
from .view_model import (
    build_inspector_view_model,
    build_inspector_view_model_from_zip,
)
from .view_model import (
    build_showcase_artifacts as build_showcase_artifacts,
)


def _write_lf_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    path.write_bytes(normalized.encode("utf-8"))


def export_static_inspector_bundle(out_dir: Path) -> dict[str, Any]:
    """Export a zero-build, air-gapped static Glass Proof Inspector directory ready for Azure Static Web Apps."""
    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    artifacts = build_showcase_artifacts()
    slugs = ("demo", "demo-hole-open", "demo-tampered")
    vms = {slug: build_inspector_view_model(artifacts[slug]) for slug in slugs}

    if vms["demo"].verdict != "VERIFIED_MLRO_APPROVED":
        raise RuntimeError(f"Expected demo=VERIFIED_MLRO_APPROVED, got {vms['demo'].verdict}")
    if vms["demo-hole-open"].verdict != "MLRO_HOLE_OPEN":
        raise RuntimeError(f"Expected demo-hole-open=MLRO_HOLE_OPEN, got {vms['demo-hole-open'].verdict}")
    if vms["demo-tampered"].verdict != "TAMPERED_OR_FAILED":
        raise RuntimeError(f"Expected demo-tampered=TAMPERED_OR_FAILED, got {vms['demo-tampered'].verdict}")

    css_text = load_inspector_asset_text("inspector.css")
    js_text = load_inspector_asset_text("inspector.js")
    _write_lf_text(out_root / "inspector" / "assets" / "inspector.css", css_text)
    _write_lf_text(out_root / "inspector" / "assets" / "inspector.js", js_text)

    entries: list[dict[str, Any]] = []
    files_written: list[str] = [
        "inspector/assets/inspector.css",
        "inspector/assets/inspector.js",
    ]

    for slug in slugs:
        vm = vms[slug]
        art = artifacts[slug]
        entries.append({
            "target_id": slug,
            "bundle_id": vm.panel_crypto_cose.bundle_id,
            "case_id": vm.panel_crypto_cose.case_id,
            "label": art.showcase_label or slug,
            "verdict": vm.verdict,
            "verdict_token": vm.verdict_token,
            "disposition": vm.panel_crypto_cose.disposition,
            "is_showcase": True,
        })
        rel_links: list[tuple[str, str, bool]] = [
            ("demo [APPROVED]", "../demo/index.html", slug == "demo"),
            ("demo-hole-open [MLRO HOLE]", "../demo-hole-open/index.html", slug == "demo-hole-open"),
            ("demo-tampered [CAUGHT BREAK]", "../demo-tampered/index.html", slug == "demo-tampered"),
            ("canary [FP=0 GATE]", "../canary/index.html", False),
        ]
        html_doc = render_inspector_html(
            vm,
            asset_prefix="../assets",
            case_links=rel_links,
            md_href=f"../{slug}/index.md",
            home_href="../../index.html",
        )
        md_doc = render_inspector_markdown(vm)
        _write_lf_text(out_root / "inspector" / slug / "index.html", html_doc)
        _write_lf_text(out_root / "inspector" / slug / "index.md", md_doc)
        files_written.extend([
            f"inspector/{slug}/index.html",
            f"inspector/{slug}/index.md",
        ])

    canary_report = run_canary_evaluation()
    canary_links: list[tuple[str, str, bool]] = [
        ("demo [APPROVED]", "../demo/index.html", False),
        ("demo-hole-open [MLRO HOLE]", "../demo-hole-open/index.html", False),
        ("demo-tampered [CAUGHT BREAK]", "../demo-tampered/index.html", False),
        ("canary [FP=0 GATE]", "../canary/index.html", True),
    ]
    _write_lf_text(
        out_root / "inspector" / "canary" / "index.html",
        render_canary_workpaper_html(
            canary_report,
            asset_prefix="../assets",
            case_links=canary_links,
            md_href="../canary/index.md",
            home_href="../../index.html",
        ),
    )
    _write_lf_text(
        out_root / "inspector" / "canary" / "index.md",
        render_canary_workpaper_markdown(canary_report),
    )
    files_written.extend([
        "inspector/canary/index.html",
        "inspector/canary/index.md",
    ])

    root_overview = render_inspector_overview_html(
        entries,
        asset_prefix="./inspector/assets",
        inspector_base_path="./inspector",
        static_mode=True,
    )
    nested_overview = render_inspector_overview_html(
        entries,
        asset_prefix="./assets",
        inspector_base_path=".",
        static_mode=True,
    )
    _write_lf_text(out_root / "index.html", root_overview)
    _write_lf_text(out_root / "inspector" / "index.html", nested_overview)
    _write_lf_text(out_root / "llms.txt", render_llms_txt())
    files_written.extend(["index.html", "inspector/index.html", "llms.txt"])

    # Azure Static Web Apps Free Tier configuration (globalHeaders + MIME + RFC 3986 /assets/* & /md rewrites)
    swa_config: dict[str, Any] = {
        "globalHeaders": {
            "Content-Security-Policy": SIDECAR_STRICT_CSP,
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Permissions-Policy": (
                "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                "magnetometer=(), microphone=(), payment=(), usb=()"
            ),
            "Cache-Control": "no-store",
        },
        "mimeTypes": {
            ".md": "text/markdown; charset=utf-8",
            ".txt": "text/markdown; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
        },
        "routes": [
            {
                "route": "/llms.txt",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/assets/inspector.css",
                "rewrite": "/inspector/assets/inspector.css",
                "headers": {"Content-Type": "text/css; charset=utf-8"},
            },
            {
                "route": "/assets/inspector.js",
                "rewrite": "/inspector/assets/inspector.js",
                "headers": {"Content-Type": "text/javascript; charset=utf-8"},
            },
            {
                "route": "/inspector/demo/md",
                "rewrite": "/inspector/demo/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/inspector/demo-hole-open/md",
                "rewrite": "/inspector/demo-hole-open/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/inspector/demo-tampered/md",
                "rewrite": "/inspector/demo-tampered/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/demo/index.md",
                "rewrite": "/inspector/demo/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/demo-hole-open/index.md",
                "rewrite": "/inspector/demo-hole-open/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/demo-tampered/index.md",
                "rewrite": "/inspector/demo-tampered/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {
                "route": "/canary/index.md",
                "rewrite": "/inspector/canary/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {"route": "/demo/index.html", "rewrite": "/inspector/demo/index.html"},
            {"route": "/demo-hole-open/index.html", "rewrite": "/inspector/demo-hole-open/index.html"},
            {"route": "/demo-tampered/index.html", "rewrite": "/inspector/demo-tampered/index.html"},
            {"route": "/canary/index.html", "rewrite": "/inspector/canary/index.html"},
            {"route": "/inspector", "rewrite": "/inspector/index.html"},
            {"route": "/inspector/canary", "rewrite": "/inspector/canary/index.html"},
            {
                "route": "/inspector/canary/md",
                "rewrite": "/inspector/canary/index.md",
                "headers": {
                    "Content-Type": "text/markdown; charset=utf-8",
                    "Content-Signal": "ai-train=no, search=no, ai-input=yes",
                },
            },
            {"route": "/inspector/demo", "rewrite": "/inspector/demo/index.html"},
            {"route": "/inspector/demo-hole-open", "rewrite": "/inspector/demo-hole-open/index.html"},
            {"route": "/inspector/demo-tampered", "rewrite": "/inspector/demo-tampered/index.html"},
        ],
    }
    swa_json = json.dumps(swa_config, indent=2, sort_keys=True) + "\n"
    _write_lf_text(out_root / "staticwebapp.config.json", swa_json)
    files_written.append("staticwebapp.config.json")

    file_hashes = {
        rel: sha256_hex((out_root / rel).read_bytes()) for rel in sorted(files_written)
    }
    manifest_summary: dict[str, Any] = {
        "export_version": "argus-static-inspector-v1",
        "zero_salts_verified": True,
        "cases": entries,
        "canary_telemetry": {
            "gate_passed": canary_report.gate_passed,
            "total_cases": canary_report.total_cases,
            "true_negatives": canary_report.true_negatives,
            "true_positives": canary_report.true_positives,
            "false_rejections": canary_report.false_rejections,
            "false_acceptances": canary_report.false_acceptances,
            "matthews_corrcoef": canary_report.matthews_corrcoef,
            "report_digest": canary_report.report_digest,
        },
        "files": file_hashes,
    }
    _write_lf_text(out_root / "manifest.json", json.dumps(manifest_summary, indent=2, sort_keys=True) + "\n")
    manifest_summary["out_dir"] = str(out_root)
    return manifest_summary


def export_replay_workpaper_bundle(
    report: Any,
    out_dir: Path,
    *,
    signer_public_key_pem: bytes | str | None = None,
) -> dict[str, Any]:
    """Export an air-gapped self-verifying Cohort Replay or BTL Governance Workpaper directory."""
    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    assets_dir = out_root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    css_text = load_inspector_asset_text("inspector.css")
    js_text = load_inspector_asset_text("inspector.js")
    _write_lf_text(assets_dir / "inspector.css", css_text)
    _write_lf_text(assets_dir / "inspector.js", js_text)

    html_doc = render_replay_workpaper_html(
        report,
        signer_public_key_pem=signer_public_key_pem,
        asset_prefix="./assets",
        md_href="./index.md",
        home_href="./index.html",
    )
    md_doc = render_replay_workpaper_markdown(report)
    rep_json = json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"

    _write_lf_text(out_root / "index.html", html_doc)
    _write_lf_text(out_root / "index.md", md_doc)
    _write_lf_text(out_root / "report.json", rep_json)

    written = ("assets/inspector.css", "assets/inspector.js", "index.html", "index.md", "report.json")
    return {
        "out_dir": str(out_root),
        "report_version": report.report_version,
        "report_digest": report.report_digest,
        "zero_salts_verified": True,
        "files": {rel: sha256_hex((out_root / rel).read_bytes()) for rel in written},
    }


def export_bundle_workpaper(
    bundle_zip_path: Path,
    out_dir: Path,
    *,
    compiler_public_key_pem: bytes | None = None,
    reviewer_public_key_pem: bytes | None = None,
    log_public_key_pem: bytes | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    witness_quorum_policy: Any | None = None,
    require_approval: bool = False,
    require_scitt: bool = False,
    require_witness_quorum: bool = False,
) -> dict[str, Any]:
    """Export an air-gapped 4-dep Swiss-Ledger HTML + CaMeL `/md` Proof Inspector workpaper for any `.zip` bundle."""
    vm = build_inspector_view_model_from_zip(
        Path(bundle_zip_path),
        compiler_public_key_pem=compiler_public_key_pem,
        reviewer_public_key_pem=reviewer_public_key_pem,
        log_public_key_pem=log_public_key_pem,
        sql_public_key_pem=sql_public_key_pem,
        settlement_public_key_pem=settlement_public_key_pem,
        intake_public_key_pem=intake_public_key_pem,
        agent_trace_public_key_pem=agent_trace_public_key_pem,
        witness_quorum_policy=witness_quorum_policy,
        require_approval=require_approval,
        require_scitt=require_scitt,
        require_witness_quorum=require_witness_quorum,
    )
    html_doc = render_inspector_html(
        vm,
        asset_prefix="./assets",
        md_href="./index.md",
        home_href="./index.html",
    )
    md_doc = render_inspector_markdown(vm)
    audit_payload = {
        "verdict": vm.verdict,
        "verdict_token": vm.verdict_token,
        "trusted_verdict_commitment_sha256": vm.trusted_verdict_commitment_sha256,
        "bundle_id": vm.panel_crypto_cose.bundle_id,
        "case_id": vm.panel_crypto_cose.case_id,
        "audit_report": vm.audit_report.to_dict(),
    }
    audit_json = json.dumps(audit_payload, indent=2, sort_keys=True) + "\n"

    # 31 U.S.C. § 5318(g)(2) defense-in-depth zero-salt & zero-private-key boundary guard
    for label, content in (("index.html", html_doc), ("index.md", md_doc), ("audit_report.json", audit_json)):
        assert_zero_privileged_text(content, label=label)

    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    assets_dir = out_root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    _write_lf_text(assets_dir / "inspector.css", load_inspector_asset_text("inspector.css"))
    _write_lf_text(assets_dir / "inspector.js", load_inspector_asset_text("inspector.js"))
    _write_lf_text(out_root / "index.html", html_doc)
    _write_lf_text(out_root / "index.md", md_doc)
    _write_lf_text(out_root / "audit_report.json", audit_json)

    written = ("assets/inspector.css", "assets/inspector.js", "index.html", "index.md", "audit_report.json")
    return {
        "out_dir": str(out_root),
        "bundle_id": vm.panel_crypto_cose.bundle_id,
        "case_id": vm.panel_crypto_cose.case_id,
        "verdict": vm.verdict,
        "trusted_verdict_commitment_sha256": vm.trusted_verdict_commitment_sha256,
        "zero_salts_verified": True,
        "files": {rel: sha256_hex((out_root / rel).read_bytes()) for rel in written},
    }
