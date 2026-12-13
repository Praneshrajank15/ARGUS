"""Pure-Stdlib Dual-Surface Deployment & Sovereign IaC Verifier (`scripts/verify_deployment.py`).

Zero third-party dependencies (`urllib`, `http.client`, `ssl`, `hashlib`, `re`, `json`).
Verifies:
  1. Static IaC & Container Sovereignty (`--audit-iac`):
     - `infra/azure/main.bicep` mathematical `$0.00/mo` post-trial FinOps guarantees
       (`minReplicas: 0`, `maxReplicas: 1`, `activeRevisionsMode: 'Single'`, `destination: 'none'`
       with zero `logAnalyticsConfiguration`, zero `Microsoft.ContainerRegistry/registries`,
       SWA `'Free'`, `allowInsecure: false`, `@secure()` secrets, conditional `$1.00` budget,
       `enableCosmosFreeTier = false`).
     - `Dockerfile` & `.dockerignore` hardening (`@sha256:` pinned base, non-root `USER appuser`,
       `HOME=/tmp` & `TMPDIR=/tmp`, loopback-default `--forwarded-allow-ips` closing wildcard `'*'`,
       `!DESIGN.md` & `!LICENSE`, `benchmarks/harbor` excluded, legacy `render.yaml` retired).
  2. Live or Loopback HTTP/HTTPS Security Verification (`--url <https://...> --mode sidecar|swa`):
     - Uniform W3C CSP3 (`require-trusted-types-for 'script'`, `trusted-types 'none'`,
       `frame-ancestors 'none'`, zero `unsafe-inline`), `X-Content-Type-Options: nosniff`,
       `X-Frame-Options: DENY`, and `Cache-Control: no-store`.
     - Live `sha384-...` Subresource Integrity check matching HTML `<link>`/`<script>` attributes
       against the actual served bytes of `inspector.css` and `inspector.js`.
     - All 3 contrastive Glass Proof Inspector workpapers (`demo`, `demo-hole-open`, `demo-tampered`),
       OWASP LLM01 `/inspector/demo/md` Spotlighting + 64-hex `CaMeL` commitment, and `/llms.txt`
       with `Content-Signal: ai-train=no, search=no, ai-input=yes`.
     - Sidecar active perimeter probes: `/health`, RFC 9110 `Accept` negotiation on `/` (`*/*` JSON
       `version == "1.1.0"` vs `text/html` vs `text/markdown`), `/v1/public-key`, `401` bearer auth
       (when `api_token` is active), `403` `Sec-Fetch-Site: cross-origin`, `413` oversized
       `Content-Length`, and `31 U.S.C. 5318(g)(2)` zero-salt/zero-private-key leakage scan.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

REPO_ROOT = Path(__file__).resolve().parent.parent

_BICEP_LINE_COMMENT_RE = re.compile(r"(?m)//.*$")
_BICEP_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_DOCKER_FROM_RE = re.compile(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)")
_PYTHON_C_START_RE = re.compile(r"\bpython(?:3(?:\.\d+)?)?\s+(?:-[A-Za-z]+\s+)*-c\s+")
_SHA256_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_WILDCARD_FORWARDED_RE = re.compile(r"--forwarded-allow-ips(?:=|\s+)['\"]?\*['\"]?")
_HTML_LINK_CSS_RE = re.compile(r"<link\b[^>]*rel=[\"']stylesheet[\"'][^>]*>", re.IGNORECASE)
_HTML_SCRIPT_SRC_RE = re.compile(r"<script\b[^>]*\bsrc=[\"'][^\"']+[\"'][^>]*>", re.IGNORECASE)
_ATTR_HREF_RE = re.compile(r"\bhref=[\"']([^\"']+)[\"']", re.IGNORECASE)
_ATTR_SRC_RE = re.compile(r"\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE)
_ATTR_INTEGRITY_RE = re.compile(r"\bintegrity=[\"'](sha384-[A-Za-z0-9+/=]+)[\"']", re.IGNORECASE)
_CAMEL_HEX_RE = re.compile(r"trusted_verdict_commitment_sha256[^\n]*?([0-9a-f]{64})")
_SPOTLIGHT_NONCE_RE = re.compile(r"<<<UNTRUSTED_LEDGER_TEXT_NONCE_([0-9a-f]{32})>>>")
_SECRET_LEAK_MARKERS: tuple[str, ...] = (
    "salt_hex",
    "salts_bytes",
    "BEGIN PRIVATE KEY",
    "BEGIN ED25519 PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
)


@dataclass(frozen=True)
class HttpProbeResponse:
    """Normalized pure-stdlib HTTP response snapshot."""

    status: int
    headers: Mapping[str, str]
    body: bytes

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class DeploymentVerificationReport:
    """Structured result emitted by `verify_live_or_local_target`."""

    target_url: str
    mode: str
    passed: bool
    checks_passed: tuple[str, ...]
    failures: tuple[str, ...]
    compiler_key_id: str | None = None
    observed_version: str | None = None
    observed_revision: str | None = None
    observed_build_sha: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "mode": self.mode,
            "passed": self.passed,
            "checks_passed": list(self.checks_passed),
            "failures": list(self.failures),
            "compiler_key_id": self.compiler_key_id,
            "observed_version": self.observed_version,
            "observed_revision": self.observed_revision,
            "observed_build_sha": self.observed_build_sha,
        }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses directly without following redirects (prevents auth header leakage)."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _strip_bicep_comments(text: str) -> str:
    without_block = _BICEP_BLOCK_COMMENT_RE.sub("", text)
    return _BICEP_LINE_COMMENT_RE.sub("", without_block)


_FORBIDDEN_PAID_AZURE_RESOURCES: tuple[str, ...] = (
    "Microsoft.OperationalInsights/workspaces",
    "Microsoft.Network/natGateways",
    "Microsoft.Cache/redis",
    "Microsoft.Sql/servers",
    "Microsoft.ContainerService/managedClusters",
)


def audit_bicep_zero_burn_policy(bicep_text: str) -> list[str]:
    """Audit Azure Bicep IaC for mathematical `$0.00/mo` post-trial Always Free invariants."""
    errors: list[str] = []
    code = _strip_bicep_comments(bicep_text)

    if "Microsoft.ContainerRegistry/registries" in code or "logAnalyticsConfiguration" in code:
        errors.append("BICEP_FORBIDDEN_BILLABLE_RESOURCE: ACR or logAnalyticsConfiguration detected")

    for paid_type in _FORBIDDEN_PAID_AZURE_RESOURCES:
        if paid_type in code:
            errors.append(f"BICEP_FORBIDDEN_PAID_SERVICE: {paid_type} breaks $0.00/mo Always Free envelope")

    if re.search(r"appLogsConfiguration\s*:", code) or re.search(r"destination\s*:\s*'(?:log-analytics|azure-monitor|none)'", code):
        errors.append(
            "BICEP_LOGS_MISCONFIGURED: omit appLogsConfiguration completely on managedEnvironments@2024-03-01 "
            "(live ARM rejects literal 'none' and paid 'log-analytics'/'azure-monitor' breaks $0.00/mo)"
        )

    has_single_zero = bool(
        re.search(r"activeRevisionsMode\s*:\s*'Single'", code)
        and re.search(r"minReplicas\s*:\s*0\b", code)
        and not re.search(r"minReplicas\s*:\s*[1-9]\d*\b", code)
        and not re.search(r"activeRevisionsMode\s*:\s*'Multiple'", code)
    )
    if not has_single_zero:
        errors.append("BICEP_COMPUTE_BURN_RISK: activeRevisionsMode must be 'Single' and minReplicas must be 0")

    if not re.search(r"maxReplicas\s*:\s*1\b", code):
        errors.append("BICEP_MAX_REPLICAS_UNBOUNDED: maxReplicas must be bounded to 1 for Always Free envelope")

    if not re.search(r"workloadProfileName\s*:\s*'Consumption'", code):
        errors.append("BICEP_NOT_CONSUMPTION_PROFILE: Container App must use workloadProfileName: 'Consumption'")

    if not re.search(r"Microsoft\.Web/staticSites@", code) or not re.search(r"name\s*:\s*'Free'", code):
        errors.append("BICEP_SWA_NOT_FREE_SKU: Static Web App must use Free SKU")

    if re.search(r"tier\s*:\s*'Standard'", code):
        errors.append("BICEP_SWA_PAID_STANDARD_SKU: Standard SWA tier bills ~$9/mo and is forbidden")

    if not re.search(r"allowInsecure\s*:\s*false\b", code):
        errors.append("BICEP_INSECURE_INGRESS: ingress.allowInsecure must be false (HTTPS-only)")

    if not re.search(r"@secure\(\)\s*(?:@[^\n]+\s*)*param\s+argusApiToken\b", code):
        errors.append("BICEP_UNSECURED_API_TOKEN_PARAM: argusApiToken must carry @secure()")

    if not re.search(r"@secure\(\)\s*(?:@[^\n]+\s*)*param\s+argusSigningKeyPem\b", code):
        errors.append("BICEP_UNSECURED_SIGNING_KEY_PARAM: argusSigningKeyPem must carry @secure()")

    if not re.search(r"Microsoft\.Consumption/budgets@", code) or not re.search(r"amount\s*:\s*1\b", code):
        errors.append("BICEP_MISSING_1USD_BUDGET: conditional $1.00/mo Microsoft.Consumption/budgets required")

    if not re.search(r"param\s+enableCosmosFreeTier\s+bool\s*=\s*false\b", code):
        errors.append("BICEP_COSMOS_DEFAULT_ENABLED: enableCosmosFreeTier must default to false")

    if not re.search(r"ghcr\.io/", code):
        errors.append("BICEP_MISSING_GHCR_DEFAULT: default containerImage must pull from ghcr.io (zero ACR)")

    return errors


def audit_dockerfile_hardening_policy(
    dockerfile_text: str,
    dockerignore_text: str,
    *,
    repo_root: Path | None = None,
) -> list[str]:
    """Audit Dockerfile & .dockerignore for digest pinning, non-root execution, proxy safety, and packaging hygiene."""
    errors: list[str] = []

    logical_dockerfile = re.sub(r"\\\r?\n", " ", dockerfile_text)
    from_images = _DOCKER_FROM_RE.findall(logical_dockerfile)
    if not from_images or any(_SHA256_PIN_RE.search(img) is None for img in from_images):
        errors.append("DOCKERFILE_UNPINNED_BASE_IMAGE: every FROM must pin an immutable @sha256:<64-hex> digest")

    if _WILDCARD_FORWARDED_RE.search(dockerfile_text):
        errors.append("DOCKERFILE_WILDCARD_FORWARDED_IPS: --forwarded-allow-ips='*' spoofing vector is forbidden")

    if "ARGUS_FORWARDED_ALLOW_IPS:-127.0.0.1" not in dockerfile_text:
        errors.append("DOCKERFILE_MISSING_LOOPBACK_PROXY_DEFAULT: --forwarded-allow-ips must default to 127.0.0.1")

    if not re.search(r"(?m)^\s*USER\s+appuser\b", dockerfile_text):
        errors.append("DOCKERFILE_MISSING_NONROOT_USER: must drop privileges to USER appuser")

    if "HOME=/tmp" not in dockerfile_text or "TMPDIR=/tmp" not in dockerfile_text:
        errors.append("DOCKERFILE_MISSING_RO_ROOTFS_TMP: set HOME=/tmp and TMPDIR=/tmp for --read-only rootfs")

    if "--timeout-keep-alive" not in dockerfile_text or "--limit-max-requests" not in dockerfile_text:
        errors.append("DOCKERFILE_MISSING_UVICORN_BOUNDS: set --timeout-keep-alive and --limit-max-requests")

    if "--no-server-header" not in dockerfile_text:
        errors.append("DOCKERFILE_MISSING_NO_SERVER_HEADER: pass --no-server-header to Uvicorn to suppress banner")

    if "org.opencontainers.image.source" not in dockerfile_text or "org.opencontainers.image.licenses" not in dockerfile_text:
        errors.append("DOCKERFILE_MISSING_OCI_LABELS: org.opencontainers.image.* provenance labels required")

    if not re.search(r"(?m)^\s*ARG\s+ARGUS_BUILD_SHA=", dockerfile_text) or not re.search(
        r"(?m)^\s*ENV\s+ARGUS_BUILD_SHA=", dockerfile_text
    ):
        errors.append(
            "DOCKERFILE_MISSING_BUILD_SHA_STAMP: declare ARG ARGUS_BUILD_SHA and ENV ARGUS_BUILD_SHA for data-plane revision verification"
        )

    if "EXPECTED_WHEEL_SHA256" not in dockerfile_text or "sha256sum" not in dockerfile_text:
        errors.append(
            "DOCKERFILE_MISSING_WHEEL_PROMOTION_VERIFY: Dockerfile must support EXPECTED_WHEEL_SHA256 verification for promoted CI wheels"
        )

    ignore_lines = {ln.strip() for ln in dockerignore_text.splitlines() if ln.strip() and not ln.strip().startswith("#")}
    for required_line in (
        "!README.md",
        "!LICENSE",
        "!COMMERCIAL-LICENSE.md",
        "!DESIGN.md",
        "benchmarks/harbor/",
        "knowledge_base/",
    ):
        if required_line not in ignore_lines:
            errors.append(f"DOCKERIGNORE_MISSING_RULE: {required_line}")

    if repo_root is not None and (repo_root / "render.yaml").exists():
        errors.append("LEGACY_RENDER_YAML_PRESENT: render.yaml must be retired")

    errors.extend(_audit_embedded_python_in_dockerfile(dockerfile_text, repo_root=repo_root))

    return errors


def audit_release_workflow_policy(workflow_text: str) -> list[str]:
    """Audit `.github/workflows/release-and-deploy.yml` for tag-safe OIDC, wheel promotion, exposure separation & rollback."""
    errors: list[str] = []
    if not re.search(r"(?m)^\s*deploy-azure-aca:\s*$(?:[\s\S]*?)^\s+environment:\s*production\b", workflow_text):
        errors.append(
            "RELEASE_WORKFLOW_MISSING_PROD_ENV: deploy-azure-aca must target `environment: production` for tag+main OIDC parity"
        )
    if "latestReadyRevisionName" not in workflow_text or "latestRevisionName" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_REVISION_BARRIER: deploy-azure-aca must wait for latestReadyRevisionName == latestRevisionName"
        )
    if "--expected-revision" not in workflow_text or "--expected-build-sha" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_DATA_PLANE_IDENTITY_CHECK: verify_deployment.py must assert --expected-revision and --expected-build-sha"
        )
    if "ARGUS_BUILD_SHA=" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_LOOPBACK_BUILD_SHA: Docker builds must stamp ARGUS_BUILD_SHA build-arg"
        )
    if "wheel-builder=" not in workflow_text or "EXPECTED_WHEEL_SHA256=" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_WHEEL_PROMOTION: publish-hardened-image must promote the attested wheel via wheel-builder build-context and EXPECTED_WHEEL_SHA256"
        )
    if "docker push" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_SINGLE_BUILD_PUSH: publish-hardened-image must push the exact loopback-verified image without rebuilding"
        )
    if "expose_production" not in workflow_text or "rollback_to_image" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_EXPOSURE_ROLLBACK_CONTROLS: expose_production and rollback_to_image dispatch controls are required"
        )
    if "PRIOR_IMAGE" not in workflow_text:
        errors.append(
            "RELEASE_WORKFLOW_MISSING_AUTO_ROLLBACK: deploy-azure-aca must snapshot PRIOR_IMAGE and automatically roll back on probe failure"
        )
    return errors


def _discover_tuple_bool_verifiers(repo_root: Path | None) -> frozenset[str]:
    """Discover `argus_verify` functions returning `tuple[bool, ...]` whose bare truthiness is always True."""
    root = repo_root if repo_root is not None else REPO_ROOT
    pkg_dir = root / "argus_verify"
    if not pkg_dir.is_dir():
        return frozenset({"verify_hybrid_ed25519_mldsa65_signature", "verify_ed25519_signature"})
    names: set[str] = set()
    for py_path in sorted(pkg_dir.rglob("*.py")):
        try:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.returns is None:
                continue
            ret = node.returns
            if (
                isinstance(ret, ast.Subscript)
                and isinstance(ret.value, ast.Name)
                and ret.value.id in ("tuple", "Tuple")
                and isinstance(ret.slice, ast.Tuple)
                and ret.slice.elts
                and isinstance(ret.slice.elts[0], ast.Name)
                and ret.slice.elts[0].id == "bool"
            ):
                names.add(node.name)
    return frozenset(names)


def _extract_python_c_snippets(text: str) -> list[str]:
    """Extract shell-quoted `python -c '...'` / `python -c \"...\"` scripts after collapsing line continuations."""
    collapsed = re.sub(r"\\\r?\n", "", text)
    snippets: list[str] = []
    for match in _PYTHON_C_START_RE.finditer(collapsed):
        pos = match.end()
        if pos >= len(collapsed):
            continue
        quote = collapsed[pos]
        if quote not in ('"', "'"):
            continue
        pos += 1
        buf: list[str] = []
        while pos < len(collapsed):
            ch = collapsed[pos]
            if quote == '"' and ch == "\\" and pos + 1 < len(collapsed):
                nxt = collapsed[pos + 1]
                if nxt in ('"', "\\", "$", "`"):
                    buf.append(nxt)
                else:
                    buf.append("\\")
                    buf.append(nxt)
                pos += 2
                continue
            if ch == quote:
                snippets.append("".join(buf))
                break
            buf.append(ch)
            pos += 1
    return snippets


def _call_target_name(node: ast.AST) -> str | None:
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def _find_vacuous_tuple_bool_calls(expr: ast.AST, tuple_bool_fns: frozenset[str]) -> list[str]:
    hits: list[str] = []
    name = _call_target_name(expr)
    if name is not None and name in tuple_bool_fns:
        hits.append(name)
    elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        hits.extend(_find_vacuous_tuple_bool_calls(expr.operand, tuple_bool_fns))
    elif isinstance(expr, ast.BoolOp):
        for val in expr.values:
            hits.extend(_find_vacuous_tuple_bool_calls(val, tuple_bool_fns))
    elif (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "bool"
        and len(expr.args) == 1
    ):
        hits.extend(_find_vacuous_tuple_bool_calls(expr.args[0], tuple_bool_fns))
    return hits


def _audit_embedded_python_in_dockerfile(
    dockerfile_text: str,
    *,
    repo_root: Path | None = None,
) -> list[str]:
    """Parse every `python -c` block in Dockerfile and reject vacuous tuple-truthiness checks."""
    errors: list[str] = []
    tuple_bool_fns = _discover_tuple_bool_verifiers(repo_root)
    for idx, snippet in enumerate(_extract_python_c_snippets(dockerfile_text), start=1):
        try:
            tree = ast.parse(snippet, filename=f"Dockerfile:python-c#{idx}")
        except SyntaxError as exc:
            errors.append(f"DOCKERFILE_EMBEDDED_PYTHON_SYNTAX_ERROR(#{idx}): {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assert, ast.If, ast.IfExp)):
                for fn_name in _find_vacuous_tuple_bool_calls(node.test, tuple_bool_fns):
                    errors.append(
                        f"DOCKERFILE_VACUOUS_TUPLE_ASSERT(#{idx}): bare truthiness check on "
                        f"tuple[bool, ...] function {fn_name}() is always True; unpack `(ok, err)` explicitly"
                    )
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "bool"
                and len(node.args) == 1
            ):
                for fn_name in _find_vacuous_tuple_bool_calls(node.args[0], tuple_bool_fns):
                    errors.append(
                        f"DOCKERFILE_VACUOUS_TUPLE_ASSERT(#{idx}): bool({fn_name}(...)) on tuple[bool, ...] is always True"
                    )
    return errors


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout_s: float = 15.0,
) -> HttpProbeResponse:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme {parsed.scheme!r} (only http/https permitted)")

    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)

    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if parsed.scheme == "https":
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read()
            norm_headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpProbeResponse(status=int(resp.status), headers=norm_headers, body=raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        norm_headers = {k.lower(): v for k, v in exc.headers.items()}
        return HttpProbeResponse(status=int(exc.code), headers=norm_headers, body=raw)
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, http.client.HTTPException, OSError) as exc:
        return HttpProbeResponse(
            status=0,
            headers={"x-argus-probe-error": f"{type(exc).__name__}: {exc}"},
            body=b"",
        )


def _probe_oversized_content_length(
    base_url: str,
    *,
    api_token: str | None,
    timeout_s: float,
) -> int:
    """Send an oversized Content-Length header (10 MiB + 1 B) without allocating/transmitting 10 MiB."""
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname
    if not host:
        raise ValueError(f"Invalid base_url: {base_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    try:
        conn.putrequest("POST", "/v1/fincen-xml/validate")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "10485761")
        if api_token:
            conn.putheader("Authorization", f"Bearer {api_token}")
        conn.endheaders()
        resp = conn.getresponse()
        resp.read()
        return int(resp.status)
    finally:
        conn.close()


def _probe_sidecar_mcp_manifest(
    root: str,
    *,
    auth_headers: Mapping[str, str],
    timeout_s: float,
    checks_passed: list[str],
    failures: list[str],
) -> None:
    """Pure-stdlib active POST /mcp JSON-RPC 2.0 + OWASP MCP03:2025 tool-manifest integrity probe."""
    mcp_headers = {
        **auth_headers,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
    }
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "deploy-init",
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    init_resp = _http_request(
        f"{root}/mcp",
        method="POST",
        headers=mcp_headers,
        body=init_body,
        timeout_s=timeout_s,
    )
    if init_resp.status != 200:
        failures.append(f"MCP_INIT_STATUS: expected 200, got {init_resp.status}")
        return
    _check_security_headers(init_resp, "/mcp(initialize)", failures)
    _check_zero_secret_leaks(init_resp, "/mcp(initialize)", failures)
    try:
        init_json = json.loads(init_resp.text())
        sinfo = init_json.get("result", {}).get("serverInfo", {})
        init_digest = str(sinfo.get("toolManifestDigest") or "")
    except (json.JSONDecodeError, AttributeError) as exc:
        failures.append(f"MCP_INIT_JSON_ERROR: {exc}")
        return
    if not re.fullmatch(r"[0-9a-f]{64}", init_digest):
        failures.append(f"MCP_INIT_MANIFEST_DIGEST_MISSING: observed={init_digest!r}")
        return

    res_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "deploy-manifest",
            "method": "resources/read",
            "params": {"uri": "argus://manifest/tools"},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    res_resp = _http_request(
        f"{root}/mcp",
        method="POST",
        headers=mcp_headers,
        body=res_body,
        timeout_s=timeout_s,
    )
    if res_resp.status != 200:
        failures.append(f"MCP_MANIFEST_RESOURCE_STATUS: expected 200, got {res_resp.status}")
        return
    _check_security_headers(res_resp, "/mcp(manifest)", failures)
    _check_zero_secret_leaks(res_resp, "/mcp(manifest)", failures)
    try:
        res_json = json.loads(res_resp.text())
        contents = res_json.get("result", {}).get("contents", [])
        manifest_obj = json.loads(str(contents[0]["text"])) if contents else {}
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        failures.append(f"MCP_MANIFEST_PARSE_ERROR: {exc}")
        return

    if manifest_obj.get("tool_manifest_digest") != init_digest:
        failures.append(
            f"MCP_MANIFEST_DIGEST_DRIFT: init={init_digest!r} resource={manifest_obj.get('tool_manifest_digest')!r}"
        )
        return
    tools = manifest_obj.get("tools")
    if not isinstance(tools, list) or len(tools) != 10:
        failures.append(f"MCP_MANIFEST_TOOL_COUNT_INVALID: expected 10, got {len(tools) if isinstance(tools, list) else type(tools).__name__}")
        return
    for t in tools:
        schema = t.get("inputSchema") if isinstance(t, dict) else None
        ann = t.get("annotations") if isinstance(t, dict) else None
        if not isinstance(schema, dict) or schema.get("additionalProperties") is not False:
            failures.append(f"MCP_TOOL_SCHEMA_UNPINNED: {t.get('name') if isinstance(t, dict) else t!r}")
            return
        if not isinstance(ann, dict) or ann.get("openWorldHint") is not False:
            failures.append(f"MCP_TOOL_OPEN_WORLD_UNPINNED: {t.get('name') if isinstance(t, dict) else t!r}")
            return
    if not isinstance(manifest_obj.get("signature"), dict) or not manifest_obj.get("signer_public_key_pem"):
        failures.append("MCP_MANIFEST_SIGNATURE_MISSING")
        return

    # Optional full offline cryptographic verification when argus_verify is installed in the probe env
    try:
        from argus_verify.mcp_server import verify_mcp_tool_manifest

        ok_m, errs_m = verify_mcp_tool_manifest(
            manifest_obj,
            expected_digest=init_digest,
            public_key_pem=str(manifest_obj["signer_public_key_pem"]).encode("utf-8"),
        )
        if not ok_m:
            failures.append(f"MCP_MANIFEST_CRYPTO_VERIFY_FAILED: {errs_m}")
            return
    except ImportError:
        pass

    # Active DNS-rebinding Origin defense check on POST /mcp (expected 403)
    bad_origin = _http_request(
        f"{root}/mcp",
        method="POST",
        headers={**mcp_headers, "Origin": "https://evil-rugpull.example"},
        body=init_body,
        timeout_s=timeout_s,
    )
    if bad_origin.status != 403:
        failures.append(f"MCP_DNS_REBIND_403_BYPASS: expected 403 on untrusted Origin, got {bad_origin.status}")
        return

    checks_passed.append("sidecar:mcp:mcp03-manifest+403-origin")


def _compute_sri_sha384(raw: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")


def _check_security_headers(resp: HttpProbeResponse, label: str, failures: list[str]) -> None:
    csp = resp.header("content-security-policy")
    required_csp_tokens = (
        "default-src 'none'",
        "frame-ancestors 'none'",
        "require-trusted-types-for 'script'",
        "trusted-types 'none'",
    )
    if any(tok not in csp for tok in required_csp_tokens) or "unsafe-inline" in csp:
        failures.append(f"CSP_VIOLATION({label}): observed={csp!r}")

    cache_ctrl = resp.header("cache-control").lower()
    if "no-store" not in cache_ctrl:
        failures.append(f"CACHE_CONTROL_NO_STORE_MISSING({label}): observed={cache_ctrl!r}")

    hsts = resp.header("strict-transport-security").lower()
    if "max-age=" not in hsts:
        failures.append(f"HSTS_MISSING({label}): observed={hsts!r}")

    if resp.header("x-content-type-options").lower() != "nosniff":
        failures.append(f"NOSNIFF_MISSING({label})")
    if resp.header("x-frame-options").upper() != "DENY":
        failures.append(f"X_FRAME_OPTIONS_MISSING({label})")


def _check_zero_secret_leaks(resp: HttpProbeResponse, label: str, failures: list[str]) -> None:
    body_text = resp.text()
    for marker in _SECRET_LEAK_MARKERS:
        if marker in body_text:
            failures.append(f"SECRET_OR_SALT_LEAK({label}): forbidden marker {marker!r} present in response")


def _verify_html_sri_assets(
    page_url: str,
    html_text: str,
    *,
    auth_headers: Mapping[str, str],
    timeout_s: float,
    failures: list[str],
) -> bool:
    """Extract stylesheet/script SRI hashes from HTML, fetch served bytes, and verify SHA-384 match."""
    asset_checks: list[tuple[str, str]] = []
    for tag in _HTML_LINK_CSS_RE.findall(html_text):
        href_m = _ATTR_HREF_RE.search(tag)
        sri_m = _ATTR_INTEGRITY_RE.search(tag)
        if href_m and sri_m:
            asset_checks.append((href_m.group(1), sri_m.group(1)))
    for tag in _HTML_SCRIPT_SRC_RE.findall(html_text):
        src_m = _ATTR_SRC_RE.search(tag)
        sri_m = _ATTR_INTEGRITY_RE.search(tag)
        if src_m and sri_m:
            asset_checks.append((src_m.group(1), sri_m.group(1)))

    if len(asset_checks) < 2:
        failures.append(f"SRI_TAGS_MISSING({page_url}): expected CSS + JS sha384 integrity attributes")
        return False

    all_ok = True
    for rel_ref, expected_sri in asset_checks:
        asset_url = urllib.parse.urljoin(page_url, rel_ref)
        aresp = _http_request(asset_url, headers=auth_headers, timeout_s=timeout_s)
        if aresp.status != 200:
            failures.append(f"SRI_ASSET_FETCH_FAILED({asset_url}): status={aresp.status}")
            all_ok = False
            continue
        _check_security_headers(aresp, f"asset:{rel_ref}", failures)
        _check_zero_secret_leaks(aresp, f"asset:{rel_ref}", failures)
        actual_sri = _compute_sri_sha384(aresp.body)
        if actual_sri != expected_sri:
            failures.append(f"SRI_DIGEST_MISMATCH({asset_url}): html={expected_sri} actual={actual_sri}")
            all_ok = False
    return all_ok


def _health_matches_expected(
    resp: HttpProbeResponse,
    *,
    expected_revision: str | None,
    expected_build_sha: str | None,
) -> bool:
    """Return True iff `/health` is HTTP 200 and matches requested revision/build-SHA data-plane identity."""
    if resp.status != 200:
        return False
    if not expected_revision and not expected_build_sha:
        return True
    try:
        payload = json.loads(resp.text())
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, Mapping) or payload.get("status") != "ok":
        return False
    if expected_revision and str(payload.get("revision") or "") != expected_revision:
        return False
    if expected_build_sha and str(payload.get("build_sha") or "") != expected_build_sha:
        return False
    return True


def verify_live_or_local_target(
    base_url: str,
    *,
    mode: Literal["sidecar", "swa"] = "sidecar",
    api_token: str | None = None,
    timeout_s: float = 15.0,
    cold_start_wait_s: float = 45.0,
    expected_revision: str | None = None,
    expected_build_sha: str | None = None,
) -> DeploymentVerificationReport:
    """Run end-to-end dual-surface security, CSP/SRI, CaMeL, auth, revision-identity, and zero-salt verification."""
    root = base_url.rstrip("/")
    checks_passed: list[str] = []
    failures: list[str] = []
    compiler_key_id: str | None = None
    observed_version: str | None = None
    observed_revision: str | None = None
    observed_build_sha: str | None = None
    exp_rev = expected_revision.strip() if expected_revision and expected_revision.strip() else None
    exp_sha = expected_build_sha.strip() if expected_build_sha and expected_build_sha.strip() else None

    auth_headers: dict[str, str] = {"Authorization": f"Bearer {api_token}"} if api_token else {}

    # 0. Bounded scale-to-zero warm-up AND Envoy rolling-revision cutover convergence on /health
    warmed_health_resp: HttpProbeResponse | None = None
    if mode == "sidecar":
        deadline = time.monotonic() + max(0.0, float(cold_start_wait_s))
        while True:
            rem = deadline - time.monotonic()
            attempt_timeout = min(timeout_s, max(1.0, rem)) if cold_start_wait_s > 0 else timeout_s
            warmed_health_resp = _http_request(f"{root}/health", timeout_s=attempt_timeout)
            transient = warmed_health_resp.status in (0, 502, 503, 504)
            stale_identity = (
                warmed_health_resp.status == 200
                and not _health_matches_expected(
                    warmed_health_resp,
                    expected_revision=exp_rev,
                    expected_build_sha=exp_sha,
                )
            )
            if not transient and not stale_identity:
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(min(2.0, max(0.05, deadline - time.monotonic())))

    # 1. Contrastive Dual-Surface Inspector workpapers (HTML + Live SHA-384 SRI)
    expected_cases: tuple[tuple[str, str], ...] = (
        ("/inspector/demo", "VERIFIED_MLRO_APPROVED"),
        ("/inspector/demo-hole-open", "MLRO_HOLE_OPEN"),
        ("/inspector/demo-tampered", "TAMPERED_OR_FAILED"),
    )
    sri_verified = False
    for rel_path, expected_verdict in expected_cases:
        url = f"{root}{rel_path}"
        resp = _http_request(url, headers={**auth_headers, "Accept": "text/html"}, timeout_s=timeout_s)
        if resp.status != 200:
            failures.append(f"INSPECTOR_STATUS({rel_path}): expected 200, got {resp.status}")
            continue
        _check_security_headers(resp, rel_path, failures)
        _check_zero_secret_leaks(resp, rel_path, failures)
        body_text = resp.text()
        if expected_verdict not in body_text:
            failures.append(f"INSPECTOR_VERDICT_MISSING({rel_path}): expected {expected_verdict}")
        else:
            checks_passed.append(f"inspector:{rel_path}:{expected_verdict}")
        if rel_path == "/inspector/demo":
            if _verify_html_sri_assets(
                url,
                body_text,
                auth_headers=auth_headers,
                timeout_s=timeout_s,
                failures=failures,
            ):
                sri_verified = True
                checks_passed.append("sri:sha384:css+js")
    if not sri_verified and not any(f.startswith("SRI_") for f in failures):
        failures.append("SRI_NOT_VERIFIED")

    # 2. OWASP LLM01 CaMeL + 128-bit Spotlighting Markdown Surface (/inspector/demo/md)
    md_resp = _http_request(
        f"{root}/inspector/demo/md",
        headers={**auth_headers, "Accept": "text/markdown"},
        timeout_s=timeout_s,
    )
    if md_resp.status != 200:
        failures.append(f"MARKDOWN_STATUS: expected 200, got {md_resp.status}")
    else:
        _check_security_headers(md_resp, "/inspector/demo/md", failures)
        _check_zero_secret_leaks(md_resp, "/inspector/demo/md", failures)
        md_text = md_resp.text()
        if "PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS" not in md_text:
            failures.append("MARKDOWN_CAMEL_CAPABILITY_MISSING")
        if _CAMEL_HEX_RE.search(md_text) is None:
            failures.append("MARKDOWN_CAMEL_COMMITMENT_HEX_MISSING")
        if _SPOTLIGHT_NONCE_RE.search(md_text) is None:
            failures.append("MARKDOWN_SPOTLIGHTING_NONCE_MISSING")
        if "ai-train=no" not in md_resp.header("content-signal"):
            failures.append("MARKDOWN_CONTENT_SIGNAL_MISSING")
        if not any(f.startswith("MARKDOWN_") for f in failures):
            checks_passed.append("surface:markdown:camel+spotlighting")

    # 2b. Operational Canary Workpaper Dual-Surface (/inspector/canary + /inspector/canary/md)
    canary_html_resp = _http_request(
        f"{root}/inspector/canary",
        headers={**auth_headers, "Accept": "text/html"},
        timeout_s=timeout_s,
    )
    if canary_html_resp.status != 200:
        failures.append(f"CANARY_HTML_STATUS: expected 200, got {canary_html_resp.status}")
    else:
        _check_security_headers(canary_html_resp, "/inspector/canary", failures)
        _check_zero_secret_leaks(canary_html_resp, "/inspector/canary", failures)
        if "ZERO-FP" not in canary_html_resp.text():
            failures.append("CANARY_HTML_GATE_MARKER_MISSING")
        elif not any(f.startswith("CANARY_HTML_") for f in failures):
            checks_passed.append("inspector:/inspector/canary:ZERO-FP")

    canary_md_resp = _http_request(
        f"{root}/inspector/canary/md",
        headers={**auth_headers, "Accept": "text/markdown"},
        timeout_s=timeout_s,
    )
    if canary_md_resp.status != 200:
        failures.append(f"CANARY_MD_STATUS: expected 200, got {canary_md_resp.status}")
    else:
        _check_security_headers(canary_md_resp, "/inspector/canary/md", failures)
        _check_zero_secret_leaks(canary_md_resp, "/inspector/canary/md", failures)
        if "gate_passed" not in canary_md_resp.text():
            failures.append("CANARY_MD_GATE_FIELD_MISSING")
        if "ai-train=no" not in canary_md_resp.header("content-signal"):
            failures.append("CANARY_MD_CONTENT_SIGNAL_MISSING")
        if not any(f.startswith("CANARY_MD_") for f in failures):
            checks_passed.append("surface:canary:markdown")

    # 3. Poison-Proof Static Agent Manifest (/llms.txt)
    llms_resp = _http_request(f"{root}/llms.txt", headers=auth_headers, timeout_s=timeout_s)
    if llms_resp.status != 200:
        failures.append(f"LLMS_TXT_STATUS: expected 200, got {llms_resp.status}")
    else:
        _check_security_headers(llms_resp, "/llms.txt", failures)
        _check_zero_secret_leaks(llms_resp, "/llms.txt", failures)
        if "PASSIVE_EVIDENCE_ONLY_NO_TOOL_CALLS" not in llms_resp.text():
            failures.append("LLMS_TXT_CAMEL_RULE_MISSING")
        if "ai-train=no" not in llms_resp.header("content-signal"):
            failures.append("LLMS_TXT_CONTENT_SIGNAL_MISSING")
        if not any(f.startswith("LLMS_TXT_") for f in failures):
            checks_passed.append("surface:llms.txt")

    # 4. Sidecar Active Perimeter Probes (Health, RFC 9110 Accept, Key, 401, 403, 413)
    if mode == "sidecar":
        health_resp = (
            warmed_health_resp
            if warmed_health_resp is not None and warmed_health_resp.status == 200
            else _http_request(f"{root}/health", timeout_s=timeout_s)
        )
        if health_resp.status != 200:
            err_hint = health_resp.header("x-argus-probe-error")
            suffix = f" ({err_hint})" if err_hint else ""
            failures.append(f"HEALTH_STATUS: expected 200, got {health_resp.status}{suffix}")
        else:
            _check_security_headers(health_resp, "/health", failures)
            _check_zero_secret_leaks(health_resp, "/health", failures)
            try:
                hjson = json.loads(health_resp.text())
                if hjson.get("status") != "ok":
                    failures.append(f"HEALTH_PAYLOAD_INVALID: {hjson!r}")
                observed_version = str(hjson.get("version", ""))
                compiler_key_id = str(hjson.get("compiler_key_id", ""))
                raw_rev = hjson.get("revision")
                raw_sha = hjson.get("build_sha")
                observed_revision = str(raw_rev) if raw_rev is not None else None
                observed_build_sha = str(raw_sha) if raw_sha is not None else None
                if not compiler_key_id.startswith(("ed25519:", "hybrid-ed25519-mldsa65:")):
                    failures.append(f"HEALTH_KEY_ID_INVALID: {compiler_key_id!r}")
                else:
                    checks_passed.append("sidecar:health")
                if exp_rev is not None:
                    if observed_revision != exp_rev:
                        failures.append(
                            f"HEALTH_REVISION_MISMATCH: expected={exp_rev!r} observed={observed_revision!r}"
                        )
                    else:
                        checks_passed.append("sidecar:revision-converged")
                if exp_sha is not None:
                    if observed_build_sha != exp_sha:
                        failures.append(
                            f"HEALTH_BUILD_SHA_MISMATCH: expected={exp_sha!r} observed={observed_build_sha!r}"
                        )
                    else:
                        checks_passed.append("sidecar:build-sha-verified")
            except json.JSONDecodeError as exc:
                failures.append(f"HEALTH_JSON_ERROR: {exc}")

        root_json = _http_request(f"{root}/", headers={**auth_headers, "Accept": "*/*"}, timeout_s=timeout_s)
        if root_json.status != 200 or "application/json" not in root_json.header("content-type"):
            failures.append(f"ROOT_JSON_NEGOTIATION_FAILED: status={root_json.status} ct={root_json.header('content-type')!r}")
        else:
            _check_zero_secret_leaks(root_json, "/(json)", failures)
            try:
                rj = json.loads(root_json.text())
                if rj.get("version") != "1.1.0" or rj.get("health_url") != "/health":
                    failures.append(f"ROOT_JSON_CONTRACT_DRIFT: {rj!r}")
                else:
                    checks_passed.append("sidecar:negotiate:json")
            except json.JSONDecodeError as exc:
                failures.append(f"ROOT_JSON_PARSE_ERROR: {exc}")

        root_html = _http_request(f"{root}/", headers={**auth_headers, "Accept": "text/html"}, timeout_s=timeout_s)
        if root_html.status != 200 or "text/html" not in root_html.header("content-type"):
            failures.append(f"ROOT_HTML_NEGOTIATION_FAILED: status={root_html.status}")
        else:
            checks_passed.append("sidecar:negotiate:html")

        root_md = _http_request(f"{root}/", headers={**auth_headers, "Accept": "text/markdown"}, timeout_s=timeout_s)
        if root_md.status != 200 or "text/markdown" not in root_md.header("content-type"):
            failures.append(f"ROOT_MD_NEGOTIATION_FAILED: status={root_md.status}")
        else:
            checks_passed.append("sidecar:negotiate:markdown")

        pub_resp = _http_request(f"{root}/v1/public-key", headers=auth_headers, timeout_s=timeout_s)
        if pub_resp.status != 200:
            failures.append(f"PUBLIC_KEY_STATUS: expected 200, got {pub_resp.status}")
        else:
            _check_zero_secret_leaks(pub_resp, "/v1/public-key", failures)
            try:
                pk = json.loads(pub_resp.text())
                if pk.get("algorithm") not in ("Ed25519", "Hybrid-Ed25519-ML-DSA-65") or "BEGIN PUBLIC KEY" not in str(pk.get("public_key_pem", "")):
                    failures.append("PUBLIC_KEY_PAYLOAD_INVALID")
                else:
                    checks_passed.append("sidecar:public-key")
            except json.JSONDecodeError as exc:
                failures.append(f"PUBLIC_KEY_JSON_ERROR: {exc}")

        # Active 401 Bearer Auth probes (missing token AND forged wrong token when api_token is configured)
        if api_token:
            unauth = _http_request(f"{root}/inspector/demo", timeout_s=timeout_s)
            if unauth.status != 401 or "bearer" not in unauth.header("www-authenticate").lower():
                failures.append(f"AUTH_401_BYPASS: expected 401 Bearer without token, got {unauth.status}")
            wrong_tok = _http_request(
                f"{root}/inspector/demo",
                headers={"Authorization": "Bearer argus-invalid-redteam-token-0000"},
                timeout_s=timeout_s,
            )
            if wrong_tok.status != 401 or "bearer" not in wrong_tok.header("www-authenticate").lower():
                failures.append(f"AUTH_401_WRONG_TOKEN_BYPASS: expected 401 on wrong token, got {wrong_tok.status}")
            if not any(f.startswith("AUTH_401") for f in failures):
                checks_passed.append("sidecar:401:bearer+wrong-token")

        # Active 403 Fetch-Metadata Cross-Origin Write Guard (empty body avoids early-403 TCP RST race)
        xorigin = _http_request(
            f"{root}/v1/fincen-xml/validate",
            method="POST",
            headers={**auth_headers, "Content-Type": "application/json", "Sec-Fetch-Site": "cross-origin"},
            body=b"",
            timeout_s=timeout_s,
        )
        if xorigin.status != 403:
            failures.append(f"FETCH_METADATA_403_BYPASS: expected 403 on Sec-Fetch-Site: cross-origin, got {xorigin.status}")
        else:
            checks_passed.append("sidecar:403:sec-fetch-site")

        # Active 413 Oversized Content-Length Guard
        try:
            st_413 = _probe_oversized_content_length(root, api_token=api_token, timeout_s=timeout_s)
            if st_413 != 413:
                failures.append(f"BODY_CAP_413_BYPASS: expected 413 on 10MiB+1 Content-Length, got {st_413}")
            else:
                checks_passed.append("sidecar:413:body-cap")
        except (http.client.HTTPException, ssl.SSLError, TimeoutError, OSError) as exc:
            failures.append(f"BODY_CAP_413_PROBE_ERROR: {exc}")

        # Active Pure-Stdlib POST /mcp OWASP MCP03:2025 Tool-Manifest Pinning Probe
        _probe_sidecar_mcp_manifest(
            root,
            auth_headers=auth_headers,
            timeout_s=timeout_s,
            checks_passed=checks_passed,
            failures=failures,
        )

    return DeploymentVerificationReport(
        target_url=root,
        mode=mode,
        passed=len(failures) == 0,
        checks_passed=tuple(checks_passed),
        failures=tuple(failures),
        compiler_key_id=compiler_key_id,
        observed_version=observed_version,
        observed_revision=observed_revision,
        observed_build_sha=observed_build_sha,
    )


@dataclass(frozen=True)
class RollbackDrillResult:
    """Structured outcome of `execute_verified_rollout_with_rollback` (release-vs-exposure + rollback state machine)."""

    candidate_image: str
    prior_image: str | None
    active_image: str | None
    candidate_promoted: bool
    rollback_triggered: bool
    rollback_verified: bool
    candidate_report: DeploymentVerificationReport
    rollback_report: DeploymentVerificationReport | None = None
    error: str | None = None


def execute_verified_rollout_with_rollback(
    *,
    prior_image: str | None,
    candidate_image: str,
    switch_active_image: Callable[[str], str],
    probe_target: Callable[[str], DeploymentVerificationReport],
) -> RollbackDrillResult:
    """Execute fail-closed rollout: deploy candidate -> probe -> auto-rollback to prior_image & re-probe on failure."""
    candidate_url = switch_active_image(candidate_image)
    cand_report = probe_target(candidate_url)
    if cand_report.passed:
        return RollbackDrillResult(
            candidate_image=candidate_image,
            prior_image=prior_image,
            active_image=candidate_image,
            candidate_promoted=True,
            rollback_triggered=False,
            rollback_verified=False,
            candidate_report=cand_report,
        )

    if not prior_image or prior_image == candidate_image:
        return RollbackDrillResult(
            candidate_image=candidate_image,
            prior_image=prior_image,
            active_image=candidate_image,
            candidate_promoted=False,
            rollback_triggered=False,
            rollback_verified=False,
            candidate_report=cand_report,
            error="Candidate verification failed and no distinct prior_image is available for rollback",
        )

    rollback_url = switch_active_image(prior_image)
    rb_report = probe_target(rollback_url)
    return RollbackDrillResult(
        candidate_image=candidate_image,
        prior_image=prior_image,
        active_image=prior_image if rb_report.passed else None,
        candidate_promoted=False,
        rollback_triggered=True,
        rollback_verified=rb_report.passed,
        candidate_report=cand_report,
        rollback_report=rb_report,
        error=None if rb_report.passed else f"Rollback verification failed: {rb_report.failures}",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify argus-verify Zero-Burn Azure IaC, Dockerfile hardening, and live/loopback endpoints."
    )
    parser.add_argument(
        "--audit-iac",
        action="store_true",
        help="Audit infra/azure/main.bicep, Dockerfile, and .dockerignore against Layer-7 FinOps & AppSec policy.",
    )
    parser.add_argument(
        "--url",
        default=None,
        help="Base HTTP/HTTPS URL of a live or loopback argus-verify sidecar or Azure Static Web App.",
    )
    parser.add_argument(
        "--mode",
        choices=("sidecar", "swa"),
        default="sidecar",
        help="Target verification profile: 'sidecar' (Container App / FastAPI) or 'swa' (Azure Static Web App).",
    )
    parser.add_argument(
        "--api-token-env",
        default=None,
        help="Environment variable name holding ARGUS_API_TOKEN (keeps bearer tokens off process argv).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request HTTP/HTTPS timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--cold-start-wait-seconds",
        type=float,
        default=45.0,
        help="Bounded warm-up & revision-convergence window polling /health for sidecar targets (default: 45.0).",
    )
    parser.add_argument(
        "--expected-revision",
        default=None,
        help="Optional expected runtime revision (e.g. Azure Container Apps latestRevisionName) verified on /health.",
    )
    parser.add_argument(
        "--expected-build-sha",
        default=None,
        help="Optional expected immutable git commit SHA (ARGUS_BUILD_SHA) verified on /health.",
    )
    args = parser.parse_args(argv)

    if not args.audit_iac and not args.url:
        parser.error("Provide --audit-iac and/or --url <https://...>")

    exit_code = 0

    if args.audit_iac:
        bicep_path = REPO_ROOT / "infra" / "azure" / "main.bicep"
        docker_path = REPO_ROOT / "Dockerfile"
        ignore_path = REPO_ROOT / ".dockerignore"
        workflow_path = REPO_ROOT / ".github" / "workflows" / "release-and-deploy.yml"
        iac_errors: list[str] = []
        if not bicep_path.is_file():
            iac_errors.append(f"Missing {bicep_path}")
        else:
            iac_errors.extend(audit_bicep_zero_burn_policy(bicep_path.read_text(encoding="utf-8")))
        if not docker_path.is_file() or not ignore_path.is_file():
            iac_errors.append("Missing Dockerfile or .dockerignore")
        else:
            iac_errors.extend(
                audit_dockerfile_hardening_policy(
                    docker_path.read_text(encoding="utf-8"),
                    ignore_path.read_text(encoding="utf-8"),
                    repo_root=REPO_ROOT,
                )
            )
        if workflow_path.is_file():
            iac_errors.extend(audit_release_workflow_policy(workflow_path.read_text(encoding="utf-8")))
        if iac_errors:
            print(json.dumps({"iac_audit": "FAILED", "errors": iac_errors}, indent=2), file=sys.stderr)
            exit_code = 1
        else:
            print(
                json.dumps(
                    {
                        "iac_audit": "PASSED",
                        "bicep": str(bicep_path.name),
                        "dockerfile": "Dockerfile",
                        "release_workflow": "release-and-deploy.yml",
                    }
                )
            )

    if args.url:
        api_token = os.environ.get(args.api_token_env, "").strip() or None if args.api_token_env else None
        report = verify_live_or_local_target(
            args.url,
            mode=args.mode,
            api_token=api_token,
            timeout_s=float(args.timeout),
            cold_start_wait_s=float(args.cold_start_wait_seconds),
            expected_revision=args.expected_revision,
            expected_build_sha=args.expected_build_sha,
        )
        print(json.dumps(report.to_dict(), indent=2))
        if not report.passed:
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
