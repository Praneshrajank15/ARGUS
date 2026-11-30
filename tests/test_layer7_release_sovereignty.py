"""Layer-7 Sovereign Release, Zero-Burn Azure FinOps, SLSA/CBOM & Live Loopback Verification Suite.

Zero `unittest.mock` usage: executes real isolated-temp `SOURCE_DATE_EPOCH` wheel builds,
real CycloneDX 1.6 SBOM+CBOM generation & validation, real Bicep AST compilation (`az bicep build`
when available), real `ThreadingHTTPServer` / `uvicorn.Server` loopback HTTP servers, real Ed25519
keys, and real adversarial falsifiers killing compliance mutants `M141`–`M152`.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import shutil
import socket
import subprocess
import threading
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from argus_verify.crypto import Ed25519Signer
from argus_verify.server import create_sidecar_app
from argus_verify.ui.showcase import export_static_inspector_bundle
from scripts.generate_sbom import (
    DEFAULT_SOURCE_DATE_EPOCH,
    EXPECTED_CORE_DEP_NAMES,
    EXPECTED_CRYPTO_QUANTUM_LEVELS,
    build_reproducible_wheel,
    generate_cyclonedx_sbom,
    serialize_sbom_json,
    validate_cyclonedx_sbom,
    verify_wheel_sovereignty,
)
from scripts.generate_sbom import main as sbom_cli_main
from scripts.pre_commit_guard import check_files_hygiene
from scripts.verify_deployment import (
    audit_bicep_zero_burn_policy,
    audit_dockerfile_hardening_policy,
    verify_live_or_local_target,
)
from scripts.verify_deployment import main as verify_deploy_cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


@contextmanager
def _run_uvicorn_loopback(app: Any) -> Iterator[str]:
    """Run an actual Uvicorn HTTP/1.1 server on an ephemeral 127.0.0.1 port in a daemon thread."""
    import uvicorn

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = int(sock.getsockname()[1])

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    assert server.started, "Loopback Uvicorn server failed to start within 10s"

    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


@contextmanager
def _run_swa_emulator(
    dist_dir: Path,
    *,
    drop_trusted_types: bool = False,
    drop_no_store: bool = False,
    corrupt_js_asset: bool = False,
    leak_salt_marker: bool = False,
    bypass_401_403: bool = False,
) -> Iterator[str]:
    """Serve an exported Azure Static Web Apps directory honoring staticwebapp.config.json (or deliberate defects)."""
    swa_cfg = json.loads((dist_dir / "staticwebapp.config.json").read_text(encoding="utf-8"))
    global_headers: dict[str, str] = dict(swa_cfg["globalHeaders"])
    mime_types: dict[str, str] = dict(swa_cfg["mimeTypes"])
    route_map: dict[str, dict[str, Any]] = {
        str(rt["route"]): dict(rt) for rt in swa_cfg.get("routes", ())
    }

    if drop_trusted_types:
        global_headers["Content-Security-Policy"] = "default-src 'self'"
    if drop_no_store:
        global_headers["Cache-Control"] = "public, max-age=3600"

    class _SwaHandler(http.server.BaseHTTPRequestHandler):
        def _dispatch(self, method: str) -> None:
            path = self.path.split("?", 1)[0]
            if bypass_401_403 and method == "POST":
                body = b'{"valid":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                for hk, hv in global_headers.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            extra_headers: dict[str, str] = {}
            target_rel = path
            if path in route_map:
                rule = route_map[path]
                if "rewrite" in rule:
                    target_rel = str(rule["rewrite"])
                if isinstance(rule.get("headers"), dict):
                    extra_headers.update({str(k): str(v) for k, v in rule["headers"].items()})

            if target_rel == "/":
                target_rel = "/index.html"
            fs_path = (dist_dir / target_rel.lstrip("/")).resolve()
            if not fs_path.is_relative_to(dist_dir.resolve()) or not fs_path.is_file():
                self.send_response(404)
                self.end_headers()
                return

            raw = fs_path.read_bytes()
            if corrupt_js_asset and fs_path.name == "inspector.js":
                raw = raw + b"\n/* tampered_1_byte */\n"
            if leak_salt_marker and fs_path.name == "index.html":
                raw = raw + b"\n<!-- salt_hex=deadbeef -->\n"

            ctype = extra_headers.pop("Content-Type", None) or mime_types.get(
                fs_path.suffix.lower(), "text/html; charset=utf-8"
            )
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            for hk, hv in global_headers.items():
                self.send_header(hk, hv)
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SwaHandler)
    port = int(httpd.server_address[1])
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_azure_bicep_zero_burn_finops_and_arm_schema_audit(tmp_path: Path) -> None:
    """Verify $0.00/mo Azure Bicep policy, argv-clean deploy.ps1, falsifiers (M144/M145), and live Bicep AST build."""
    bicep_path = REPO_ROOT / "infra" / "azure" / "main.bicep"
    bicepparam_example = REPO_ROOT / "infra" / "azure" / "main.bicepparam.example"
    deploy_ps1 = REPO_ROOT / "infra" / "azure" / "deploy.ps1"

    assert bicep_path.is_file() and bicepparam_example.is_file() and deploy_ps1.is_file()
    bicep_text = bicep_path.read_text(encoding="utf-8")
    assert audit_bicep_zero_burn_policy(bicep_text) == []
    assert verify_deploy_cli_main(["--audit-iac"]) == 0

    # Falsifier 1 (kills M144): sneaking minReplicas: 1 or Multiple active revisions MUST fail
    bad_replicas = bicep_text.replace("minReplicas: 0", "minReplicas: 1")
    assert any("BICEP_COMPUTE_BURN_RISK" in e for e in audit_bicep_zero_burn_policy(bad_replicas))
    bad_revisions = bicep_text.replace("activeRevisionsMode: 'Single'", "activeRevisionsMode: 'Multiple'")
    assert any("BICEP_COMPUTE_BURN_RISK" in e for e in audit_bicep_zero_burn_policy(bad_revisions))

    # Falsifier 2 (kills M145): sneaking billable ACR, Log Analytics, or ARM-invalid appLogsConfiguration MUST fail
    bad_acr = bicep_text + "\nresource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {}\n"
    assert any("BICEP_FORBIDDEN_BILLABLE_RESOURCE" in e for e in audit_bicep_zero_burn_policy(bad_acr))
    bad_logs = bicep_text.replace("zoneRedundant: false", "appLogsConfiguration: { destination: 'log-analytics', logAnalyticsConfiguration: {} }\n    zoneRedundant: false", 1)
    assert any("BICEP_FORBIDDEN_BILLABLE_RESOURCE" in e for e in audit_bicep_zero_burn_policy(bad_logs))
    bad_none_logs = bicep_text.replace("zoneRedundant: false", "appLogsConfiguration: { destination: 'none' }\n    zoneRedundant: false", 1)
    assert any("BICEP_LOGS_MISCONFIGURED" in e for e in audit_bicep_zero_burn_policy(bad_none_logs))

    # Falsifier 3: insecure ingress, Cosmos enabled by default, or stripped @secure() MUST fail
    assert audit_bicep_zero_burn_policy(bicep_text.replace("allowInsecure: false", "allowInsecure: true", 1))
    assert audit_bicep_zero_burn_policy(bicep_text.replace("enableCosmosFreeTier bool = false", "enableCosmosFreeTier bool = true", 1))
    assert audit_bicep_zero_burn_policy(bicep_text.replace("@secure()\n@description('Optional bearer", "@description('Optional bearer", 1))

    # Audit deploy.ps1 for zero argv secret exposure, finally cleanup, and zero local Node/swa dependency
    ps1_text = deploy_ps1.read_text(encoding="utf-8")
    assert "finally" in ps1_text and "Remove-Item" in ps1_text
    assert "icacls.exe" in ps1_text
    assert "npm install" not in ps1_text.lower() and "@azure/static-web-apps-cli" not in ps1_text.lower()
    assert "--parameters argusApiToken=" not in ps1_text and "--parameters argusSigningKeyPem=" not in ps1_text

    # When Azure Bicep CLI is installed on the host/runner, compile main.bicep to ARM JSON and inspect AST!
    az_bin = shutil.which("az")
    if az_bin is not None:
        bicep_probe = subprocess.run([az_bin, "bicep", "version"], capture_output=True, text=True, check=False)
        if bicep_probe.returncode == 0:
            built = subprocess.run(
                [az_bin, "bicep", "build", "--file", str(bicep_path), "--stdout"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            assert built.returncode == 0, f"az bicep build failed: {built.stderr}"
            assert "Warning " not in built.stderr, f"Unexpected Bicep warnings: {built.stderr}"
            arm = json.loads(built.stdout)
            res_types = [r["type"] for r in arm["resources"]]
            assert "Microsoft.ContainerRegistry/registries" not in res_types
            assert "Microsoft.OperationalInsights/workspaces" not in res_types
            assert "Microsoft.Web/staticSites" in res_types
            assert "Microsoft.App/managedEnvironments" in res_types
            env_res = next(r for r in arm["resources"] if r["type"] == "Microsoft.App/managedEnvironments")
            assert "appLogsConfiguration" not in env_res["properties"]
            assert "Microsoft.App/containerApps" in res_types
            assert "Microsoft.Consumption/budgets" in res_types
            assert arm["parameters"]["argusApiToken"]["type"] == "securestring"
            assert arm["parameters"]["argusSigningKeyPem"]["type"] == "securestring"

            # Also verify main.bicepparam.example compiles cleanly as a real .bicepparam
            shutil.copy2(bicep_path, tmp_path / "main.bicep")
            param_copy = tmp_path / "main.bicepparam"
            shutil.copy2(bicepparam_example, param_copy)
            p_built = subprocess.run(
                [az_bin, "bicep", "build-params", "--file", str(param_copy), "--stdout"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            assert p_built.returncode == 0, f"az bicep build-params failed: {p_built.stderr}"


def test_dockerfile_and_dockerignore_hardening_and_render_retirement() -> None:
    """Verify @sha256 Dockerfile pin, loopback proxy trust, RO rootfs, .dockerignore, and retired render.yaml (M146)."""
    dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerignore_text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert not (REPO_ROOT / "render.yaml").exists()
    assert audit_dockerfile_hardening_policy(dockerfile_text, dockerignore_text, repo_root=REPO_ROOT) == []

    # Falsifier 1 (kills M146): wildcard --forwarded-allow-ips='*' MUST fail
    bad_proxy = dockerfile_text.replace(
        '--forwarded-allow-ips=\\"${ARGUS_FORWARDED_ALLOW_IPS:-127.0.0.1}\\"',
        "--forwarded-allow-ips='*'",
    )
    assert "--forwarded-allow-ips='*'" in bad_proxy
    assert any("DOCKERFILE_WILDCARD_FORWARDED_IPS" in e for e in audit_dockerfile_hardening_policy(bad_proxy, dockerignore_text))

    # Falsifier 2: floating FROM tag MUST fail
    bad_from = dockerfile_text.replace(
        "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
        "python:3.12-slim",
        1,
    )
    assert any("DOCKERFILE_UNPINNED_BASE_IMAGE" in e for e in audit_dockerfile_hardening_policy(bad_from, dockerignore_text))

    # Falsifier 3: missing !DESIGN.md or benchmarks/harbor/ in .dockerignore MUST fail
    bad_ignore = dockerignore_text.replace("!DESIGN.md\n", "", 1)
    assert any("DOCKERIGNORE_MISSING_RULE: !DESIGN.md" in e for e in audit_dockerfile_hardening_policy(dockerfile_text, bad_ignore))


def test_source_date_epoch_reproducible_wheel_and_zero_harbor_bloat(tmp_path: Path) -> None:
    """Verify identical SHA-256 across two SOURCE_DATE_EPOCH wheel builds and 0 Harbor task bloat (M143)."""
    whl_a = build_reproducible_wheel(tmp_path / "build_a", repo_root=REPO_ROOT, source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH)
    whl_b = build_reproducible_wheel(tmp_path / "build_b", repo_root=REPO_ROOT, source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH)

    sha_a = hashlib.sha256(whl_a.read_bytes()).hexdigest()
    sha_b = hashlib.sha256(whl_b.read_bytes()).hexdigest()
    assert sha_a == sha_b, f"Non-reproducible wheel bytes: {sha_a} != {sha_b}"
    assert verify_wheel_sovereignty(whl_a) == []

    # Verify Harbor-polluted synthetic wheel is rejected fail-closed (kills M143)
    polluted_whl = tmp_path / "argus_verify-1.1.0-py3-none-any.whl"
    with zipfile.ZipFile(whl_a, "r") as zin, zipfile.ZipFile(polluted_whl, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("benchmarks/harbor/tasks/leaked/task.toml", b'version = "1.0"\n')
    polluted_errs = verify_wheel_sovereignty(polluted_whl)
    assert any("HARBOR_BLOAT_IN_WHEEL" in e for e in polluted_errs)


def test_cyclonedx_16_sbom_and_cbom_schema_determinism_and_pqc_levels(tmp_path: Path) -> None:
    """Verify CycloneDX 1.6 SBOM + CBOM determinism, 4 core PURLs, 5 crypto primitives & PQC falsifiers (M141/M142)."""
    bom = generate_cyclonedx_sbom(include_extras=False)
    assert validate_cyclonedx_sbom(bom) == []

    # Committed root sbom.cdx.json MUST match deterministic generation byte-for-byte
    committed_path = REPO_ROOT / "sbom.cdx.json"
    assert committed_path.is_file()
    assert committed_path.read_bytes() == serialize_sbom_json(bom).encode("utf-8")
    assert sbom_cli_main(["--check"]) == 0

    # Verify --include-extras adds optional libraries without disturbing 4-dep required purity
    bom_ext = generate_cyclonedx_sbom(include_extras=True)
    assert validate_cyclonedx_sbom(bom_ext) == []
    opt_names = {
        c["name"] for c in bom_ext["components"] if c.get("type") == "library" and c.get("scope") == "optional"
    }
    assert {"z3-solver", "fastapi", "uvicorn"}.issubset(opt_names)

    # Confirm exact 4 core deps and exact 5 CBOM quantum levels
    req_names = [
        c["name"] for c in bom["components"] if c.get("type") == "library" and c.get("scope") == "required"
    ]
    assert sorted(req_names) == sorted(EXPECTED_CORE_DEP_NAMES)
    cbom_map = {
        c["bom-ref"]: c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]
        for c in bom["components"]
        if c.get("type") == "cryptographic-asset"
    }
    assert cbom_map == dict(EXPECTED_CRYPTO_QUANTUM_LEVELS)

    # Falsifier 1 (kills M141): inflating Ed25519 nistQuantumSecurityLevel to 1 MUST fail
    bad_pqc = json.loads(json.dumps(bom))
    for comp in bad_pqc["components"]:
        if comp.get("bom-ref") == "crypto/ed25519-rfc8032":
            comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] = 1
    assert any("nistQuantumSecurityLevel" in e for e in validate_cyclonedx_sbom(bad_pqc))

    # Falsifier 2 (kills M142): sneaking a 5th required core library MUST fail
    bad_deps = json.loads(json.dumps(bom))
    bad_deps["components"].append({
        "type": "library",
        "bom-ref": "pkg:pypi/requests",
        "name": "requests",
        "version": ">=2.32.0",
        "scope": "required",
        "purl": "pkg:pypi/requests",
    })
    assert any("Core 4-dep purity mismatch" in e for e in validate_cyclonedx_sbom(bad_deps))

    # CLI write + check round-trip to temp file
    out_tmp = tmp_path / "test_sbom.cdx.json"
    assert sbom_cli_main(["--output", str(out_tmp)]) == 0
    assert sbom_cli_main(["--output", str(out_tmp), "--check"]) == 0


def test_verify_deployment_loopback_sidecar_and_swa_pass_and_tamper_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify scripts/verify_deployment.py against real loopback sidecar + SWA export + 5 tamper modes (M147-M151)."""
    # 1. Scale-to-zero Ed25519 identity continuity (P-6): two cold starts with ARGUS_SIGNING_KEY_PEM match!
    persistent_signer = Ed25519Signer.generate()
    pem_str = persistent_signer.private_key_pem().decode("utf-8")
    monkeypatch.setenv("ARGUS_SIGNING_KEY_PEM", pem_str)
    monkeypatch.delenv("ARGUS_LOG_KEY_PEM", raising=False)

    app_cold_1 = create_sidecar_app(api_token="argus-layer7-test-token")
    app_cold_2 = create_sidecar_app(api_token="argus-layer7-test-token")
    assert app_cold_1.state.compiler_signer.key_id == persistent_signer.key_id
    assert app_cold_2.state.compiler_signer.key_id == persistent_signer.key_id
    assert app_cold_1.state.transparency_log.signer.key_id == app_cold_2.state.transparency_log.signer.key_id

    # 2. Real loopback Uvicorn sidecar pass (including 401, 403, 413, CSP3/TT, live SHA-384 SRI, CaMeL, 0-salt)
    with _run_uvicorn_loopback(app_cold_1) as sidecar_url:
        rep_ok = verify_live_or_local_target(sidecar_url, mode="sidecar", api_token="argus-layer7-test-token")
        assert rep_ok.passed, f"Clean sidecar failed verification: {rep_ok.failures}"
        assert rep_ok.compiler_key_id == persistent_signer.key_id
        assert rep_ok.observed_version == "1.1.0"
        assert "sidecar:401:bearer+wrong-token" in rep_ok.checks_passed
        assert "sidecar:403:sec-fetch-site" in rep_ok.checks_passed
        assert "sidecar:413:body-cap" in rep_ok.checks_passed
        assert "sri:sha384:css+js" in rep_ok.checks_passed

    # 3. Export static Azure SWA bundle, verify <= 20,480-byte staticwebapp.config.json, and verify live pass!
    swa_dist = tmp_path / "swa_dist"
    export_static_inspector_bundle(swa_dist)
    swa_cfg_path = swa_dist / "staticwebapp.config.json"
    assert swa_cfg_path.is_file()
    assert swa_cfg_path.stat().st_size <= 20_480
    swa_cfg = json.loads(swa_cfg_path.read_text(encoding="utf-8"))
    routes = {rt["route"] for rt in swa_cfg["routes"]}
    assert {"/llms.txt", "/inspector", "/inspector/demo/md", "/inspector/demo"}.issubset(routes)

    with _run_swa_emulator(swa_dist) as swa_url:
        rep_swa = verify_live_or_local_target(swa_url, mode="swa")
        assert rep_swa.passed, f"Clean SWA bundle failed verification: {rep_swa.failures}"
        assert "sri:sha384:css+js" in rep_swa.checks_passed

    # 4. Deliberate Security Defect Falsifiers (kill M147, M148, M149, M150, M151)
    with _run_swa_emulator(swa_dist, drop_trusted_types=True) as bad_csp_url:
        r_csp = verify_live_or_local_target(bad_csp_url, mode="swa")
        assert not r_csp.passed and any("CSP_VIOLATION" in f for f in r_csp.failures)

    with _run_swa_emulator(swa_dist, drop_no_store=True) as bad_cache_url:
        r_cache = verify_live_or_local_target(bad_cache_url, mode="swa")
        assert not r_cache.passed and any("CACHE_CONTROL_NO_STORE_MISSING" in f for f in r_cache.failures)

    with _run_swa_emulator(swa_dist, corrupt_js_asset=True) as bad_sri_url:
        r_sri = verify_live_or_local_target(bad_sri_url, mode="swa")
        assert not r_sri.passed and any("SRI_DIGEST_MISMATCH" in f for f in r_sri.failures)

    with _run_swa_emulator(swa_dist, leak_salt_marker=True) as bad_salt_url:
        r_salt = verify_live_or_local_target(bad_salt_url, mode="swa")
        assert not r_salt.passed and any("SECRET_OR_SALT_LEAK" in f for f in r_salt.failures)

    with _run_swa_emulator(swa_dist, bypass_401_403=True) as bad_perm_url:
        r_perm = verify_live_or_local_target(bad_perm_url, mode="sidecar", api_token="expected-secret-token")
        assert not r_perm.passed
        assert any("AUTH_401_BYPASS" in f for f in r_perm.failures)
        assert any("FETCH_METADATA_403_BYPASS" in f for f in r_perm.failures)


def test_pre_commit_guard_bicep_bicepparam_and_ps1_crlf_and_secret_block(tmp_path: Path) -> None:
    """Verify scripts/pre_commit_guard.py enforces strict LF and zero secrets on .bicep/.bicepparam/.ps1/.example (M152)."""
    bicep_crlf = tmp_path / "bad.bicep"
    bicep_crlf.write_bytes(b"param location string = 'eastus2'\r\n")
    ps1_cr = tmp_path / "bad.ps1"
    ps1_cr.write_bytes(b"Write-Host 'hi'\r")
    param_ex_secret = tmp_path / "main.bicepparam.example"
    param_ex_secret.write_bytes(
        b"using './main.bicep'\nparam tok = 'AccountKey=" + (b"A" * 64) + b"'\n"
    )
    bicepparam_pem = tmp_path / "secret.bicepparam"
    pem_marker = b"-----BEGIN " + b"PRIVATE KEY-----"
    bicepparam_pem.write_bytes(b"using './main.bicep'\n// " + pem_marker + b"\n")

    violations = check_files_hygiene([bicep_crlf, ps1_cr, param_ex_secret, bicepparam_pem])
    assert any("CRLF_LINE_ENDINGS" in v and "bad.bicep" in v for v in violations)
    assert any("LONE_CR_LINE_ENDINGS" in v and "bad.ps1" in v for v in violations)
    assert any("SECRET_LEAK_AZURE_STORAGE_KEY" in v and "main.bicepparam.example" in v for v in violations)
    assert any("SECRET_LEAK_PRIVATE_KEY_PEM" in v and "secret.bicepparam" in v for v in violations)


def test_pass2_red_team_finops_wheel_sri_wrong_token_and_slsa_workflow(tmp_path: Path) -> None:
    """Pass-2 Adversarial Self-Attack: paid Azure SKUs, forbidden wheel leaks, wrong-token auth, and SLSA CD policy (M153-M154)."""
    bicep_text = (REPO_ROOT / "infra" / "azure" / "main.bicep").read_text(encoding="utf-8")

    # EXPLOIT_L7_1 (kills M153): sneaking paid Log Analytics workspace, NAT Gateway, or Standard SWA tier MUST fail
    with_law = bicep_text + "\nresource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {}\n"
    assert any("BICEP_FORBIDDEN_PAID_SERVICE" in e for e in audit_bicep_zero_burn_policy(with_law))
    with_nat = bicep_text + "\nresource nat 'Microsoft.Network/natGateways@2024-01-01' = {}\n"
    assert any("BICEP_FORBIDDEN_PAID_SERVICE" in e for e in audit_bicep_zero_burn_policy(with_nat))
    with_std_swa = bicep_text.replace("tier: 'Free'", "tier: 'Standard'")
    assert any("BICEP_SWA_PAID_STANDARD_SKU" in e for e in audit_bicep_zero_burn_policy(with_std_swa))

    # EXPLOIT_L7_2 (kills M154): server rejecting missing auth with 401 BUT accepting any arbitrary Bearer token MUST fail!
    swa_dist = tmp_path / "swa_auth_dist"
    export_static_inspector_bundle(swa_dist)

    class _WeakBearerHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if not self.headers.get("Authorization"):
                self.send_response(401)
                self.send_header("WWW-Authenticate", "Bearer")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html>VERIFIED_MLRO_APPROVED</html>")

        def do_POST(self) -> None:  # noqa: N802
            self.send_response(403)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WeakBearerHandler)
    port = int(httpd.server_address[1])
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        rep = verify_live_or_local_target(
            f"http://127.0.0.1:{port}",
            mode="sidecar",
            api_token="real-secret-token",
        )
        assert not rep.passed
        assert any("AUTH_401_WRONG_TOKEN_BYPASS" in f for f in rep.failures)
    finally:
        httpd.shutdown()
        httpd.server_close()

    # EXPLOIT_L7_3: wheel smuggling salts.json or tests/ MUST fail verify_wheel_sovereignty
    whl_clean = build_reproducible_wheel(tmp_path / "clean_whl", repo_root=REPO_ROOT)
    smuggled_whl = tmp_path / "argus_verify-1.1.0-py3-none-any.whl"
    with zipfile.ZipFile(whl_clean, "r") as zin, zipfile.ZipFile(smuggled_whl, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info.filename))
        zout.writestr("tests/test_leaked.py", b"assert True\n")
        zout.writestr("salts.json", b"{}\n")
    smuggled_errs = verify_wheel_sovereignty(smuggled_whl)
    assert any("FORBIDDEN_WHEEL_MEMBER: tests/test_leaked.py" in e for e in smuggled_errs)
    assert any("FORBIDDEN_WHEEL_MEMBER: salts.json" in e for e in smuggled_errs)

    # EXPLOIT_L7_4: pre_commit_guard blocks Azure SAS tokens in .ps1
    sas_ps1 = tmp_path / "leak.ps1"
    sas_prefix = b"SharedAccess" + b"Signature sr="
    sas_ps1.write_bytes(b"$sas = '" + sas_prefix + b"https%3A%2F%2Fdemo.blob.core.windows.net'\n")
    assert any("SECRET_LEAK_AZURE_SAS_TOKEN" in v for v in check_files_hygiene([sas_ps1]))

    # EXPLOIT_L7_5: SLSA L3 release-and-deploy.yml pins Sigstore attestations + skip_app_build + least privilege
    wf_text = (REPO_ROOT / ".github" / "workflows" / "release-and-deploy.yml").read_text(encoding="utf-8")
    assert "actions/attest-build-provenance@v4" in wf_text
    assert "actions/attest-sbom@v4" in wf_text
    assert "Azure/static-web-apps-deploy@v1" in wf_text
    assert "skip_app_build: true" in wf_text
    assert "id-token: write" in wf_text
    assert "attestations: write" in wf_text

