"""Optional Hardened FastAPI Verification Sidecar & Dual-Surface Proof Inspector (`argus serve`).

Drops cleanly alongside any existing AML / LLM / agentic pipeline (Hummingbird,
Sardine, Unit21, Verafin export, BaaS sponsor bank FBO batch jobs, or internal bank
VPC LLM agents) without requiring a database migration or workflow rewrite.

Layer-6 Hardening Guarantees:
  1. Pure-ASGI streaming 10 MiB (10,485,760 B) request body-size guard aborting oversized
     `Content-Length` AND mid-stream `Transfer-Encoding: chunked` floods with HTTP 413 in O(1) RAM
     (zero `BaseHTTPMiddleware` full-body buffering).
  2. Optional `ARGUS_API_TOKEN` length-hiding constant-time (`SHA-256` + `hmac.compare_digest`)
     bearer authentication (`401` + `WWW-Authenticate: Bearer`; `/health` and `/api/health` open).
  3. Uniform strict W3C CSP Level 3 (zero `unsafe-inline`, zero CDNs, air-gapped `/docs`),
     `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
     `Cross-Origin-Opener-Policy: same-origin`, and `Cache-Control: no-store` on every response.
  4. RFC 9110 `Accept` content negotiation on `/` (preserving default JSON on `*/*`) and
     `/inspector/{id}` (`HTML` + CSPRNG 128-bit Spotlighting `/md`), backed by a bounded,
     zero-salt `InspectorBundleStore` (`31 U.S.C. § 5318(g)(2)`).
"""
from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ._version import __version__
from .adapters.iso20022 import (
    parse_iso20022_camt029,
    parse_iso20022_camt053,
    parse_iso20022_camt056,
    parse_iso20022_pacs002,
    parse_iso20022_pacs004,
    parse_iso20022_pacs008,
)
from .adapters.tms_intake import ingest_external_tms_export
from .bundle import (
    APPROVAL_DIGEST_DOMAIN,
    RECEIPT_DIGEST_DOMAIN,
    BundleError,
    ReviewerIndependenceError,
    VerificationFailedError,
    _pem_spki_components,
    _sig_dict_key_ids,
    _write_deterministic_zip_member,
    add_approval_to_bundle_zip,
    compile_signed_bundle,
    read_hardened_bundle_zip,
    resolve_typed_holes_and_reseal,
    verify_bundle_files,
)
from .canary import run_canary_evaluation
from .canonical import (
    AtomicWriteConflictError,
    StrictJsonError,
    atomic_write_secret_bytes,
    canonical_digest,
    canonical_json,
    cross_process_file_lock,
    domain_sha256,
    loads_strict_json,
)
from .claim_ir import build_claim_ir_json_schema
from .confidentiality import assert_zero_privileged_material
from .crypto import (
    APPROVAL_SIG_DOMAIN,
    RECEIPT_SIG_DOMAIN,
    AnySigner,
    Ed25519Signer,
    load_any_signer_from_private_pem,
    parse_public_key_pem_bundle,
    verify_any_signature_envelope,
)
from .drift import (
    audit_forecast_registry,
    evaluate_operational_drift,
    verify_operational_drift_report,
)
from .federation import (
    SCITTWitness,
    WitnessQuorumPolicy,
    dispatch_witness_http_add_checkpoint,
    verify_equivocation_proof,
    verify_federated_314b_exchange,
    verify_federated_directory_proof,
    verify_federated_statutory_floors,
)
from .fincen_xml import FilingInstitutionConfig, validate_fincen_sar_xml
from .interbank import (
    TravelRuleProfile,
    audit_agent_payment_mandate,
    audit_travel_rule_ivms101,
    verify_314b_exchange,
    verify_agent_mandate_certificate,
    verify_travel_rule_certificate,
)
from .kernel import coerce_policy_pack, coerce_surface_proposal, load_optional_trust_root
from .kms import KMSError, resolve_signer_from_uri
from .ledger import CanonicalLedger
from .mcp_server import (
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    ArgusMCPServer,
    MCPProtocolError,
    parse_mcp_json_strict,
)
from .policy import BankPolicyPack
from .reconciliation import reconcile_custodial_fbo
from .repair import build_repair_feedback
from .replay import (
    HistoricalCohortCase,
    compare_cohort_policies_btl,
    load_historical_cohort_csv,
    normalize_legacy_disposition,
    replay_historical_cohort,
)
from .selective_disclosure import (
    CryptoShreddingCertificate,
    CustodianVaultManager,
    DisclosureAudience,
    LegalHoldRecord,
    PrematureCryptoShredError,
    SaltedClaimTree,
    TippingOffViolationError,
    create_selective_disclosure,
    derive_enclave_idempotency_salt_seed,
    verify_crypto_shredding_certificate,
)
from .selective_disclosure import (
    CustodianSaltConflictError as CustodianSaltConflictError,
)
from .settlement_anchor import (
    EvmBlockAnchor,
    EvmReceiptInclusionProof,
    FedwireSequenceWindow,
    prove_upstream_settlement_completeness,
)
from .smt_policy import (
    SMTConfig,
    SMTUnavailableError,
    check_policy_regression_smt,
    is_smt_available,
    verify_policy_pack_smt,
)
from .sql_proof import SQLAuditConfig, audit_sql_query
from .transparency import (
    InclusionProof,
    JsonlFileLogStore,
    LogStore,
    MemoryLogStore,
    TransparencyError,
    TransparencyLog,
)
from .trust_root import InstitutionalTrustRoot, verify_institutional_trust_root
from .ui import (
    SECURITY_RESPONSE_HEADERS,
    BundleStoreSecurityError,
    InspectorBundleStore,
    SealedInspectorArtifact,
    estimate_markdown_tokens,
    load_inspector_asset_text,
    negotiate_representation,
    render_canary_workpaper_html,
    render_canary_workpaper_markdown,
    render_inspector_html,
    render_inspector_markdown,
    render_inspector_overview_html,
    render_inspector_overview_markdown,
    render_llms_txt,
    render_openapi_docs_html,
    render_replay_workpaper_html,
    render_replay_workpaper_markdown,
    validate_inspector_id,
)
from .verifier import VERIFIER_VERSION, VerificationPolicy, verify_investigation

DEFAULT_MAX_REQUEST_BODY_BYTES: int = 10 * 1024 * 1024  # 10 MiB = 10,485,760 bytes
DEFAULT_MAX_CONCURRENT_COMPUTE: int = 16
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]{1,20}$")
_RUNTIME_TAG_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_OPEN_HEALTH_PATHS: frozenset[str] = frozenset({"/health", "/api/health"})
_COMPUTE_BACKPRESSURE_PREFIXES: tuple[str, ...] = ("/v1/", "/mcp")
_AGENT_CONTENT_SIGNAL = "ai-train=no, search=no, ai-input=yes"
_KNOWN_STATIC_TELEMETRY_PATHS: frozenset[str] = frozenset({
    "/",
    "/health",
    "/api/health",
    "/docs",
    "/openapi.json",
    "/llms.txt",
    "/mcp",
    "/inspector",
    "/inspector/canary",
    "/inspector/canary/md",
    "/v1/public-key",
    "/v1/telemetry/runtime",
    "/v1/telemetry/canary",
    "/v1/telemetry/drift",
})


def _sanitize_route_bucket(path: str, allowed_static_paths: frozenset[str] = _KNOWN_STATIC_TELEMETRY_PATHS) -> str:
    """Collapse dynamic or unknown path segments into fixed zero-PII route buckets (31 U.S.C. § 5318(g)(2))."""
    if path in allowed_static_paths:
        return path
    if path.startswith("/v1/"):
        return "/v1/{unknown}"
    if path.startswith("/inspector/assets/"):
        return "/inspector/assets/{asset}"
    if path.startswith("/inspector/replay/"):
        return "/inspector/replay/{report_id}/md" if path.endswith("/md") else "/inspector/replay/{report_id}"
    if path.startswith("/inspector/"):
        return "/inspector/{target_id}/md" if path.endswith("/md") else "/inspector/{target_id}"
    return "/other"


class _RuntimeTelemetry:
    """Thread-safe bounded zero-PII 3 a.m. flight recorder for sidecar operational diagnostics."""

    def __init__(self, *, max_latency_samples: int = 1024, max_recent_errors: int = 64) -> None:
        self._lock = threading.Lock()
        self._allowed_static_paths: frozenset[str] = _KNOWN_STATIC_TELEMETRY_PATHS
        self._started_monotonic: float = time.monotonic()
        self._started_at_utc: str = datetime.now(UTC).isoformat()
        self._requests_total: int = 0
        self._errors_total: int = 0
        self._status_counts: dict[str, int] = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
        self._errors_by_code: dict[str, int] = {}
        self._latency_samples_ms: deque[float] = deque(maxlen=max_latency_samples)
        self._recent_errors: deque[dict[str, Any]] = deque(maxlen=max_recent_errors)
        self._last_error_code: str | None = None
        self._last_error_at_utc: str | None = None
        self._last_request_id: str | None = None
        self._strict_json_rejections: int = 0
        self._backpressure_rejections: int = 0
        self._idempotent_replays: int = 0
        self._idempotency_conflicts: int = 0
        self._idempotent_crash_recoveries: int = 0
        self._vault_legal_holds_applied: int = 0
        self._vault_shredded_bundles: int = 0
        self._vault_premature_shred_blocked: int = 0

    def record_strict_json_rejection(self) -> None:
        with self._lock:
            self._strict_json_rejections += 1

    def record_backpressure_rejection(self) -> None:
        with self._lock:
            self._backpressure_rejections += 1

    def record_idempotent_replay(self) -> None:
        with self._lock:
            self._idempotent_replays += 1

    def record_idempotency_conflict(self) -> None:
        with self._lock:
            self._idempotency_conflicts += 1

    def record_idempotent_crash_recovery(self) -> None:
        with self._lock:
            self._idempotent_crash_recoveries += 1

    def record_vault_legal_hold(self) -> None:
        with self._lock:
            self._vault_legal_holds_applied += 1

    def record_vault_shred(self) -> None:
        with self._lock:
            self._vault_shredded_bundles += 1

    def record_vault_premature_shred_blocked(self) -> None:
        with self._lock:
            self._vault_premature_shred_blocked += 1

    def register_static_paths(self, paths: Sequence[str]) -> None:
        with self._lock:
            self._allowed_static_paths = _KNOWN_STATIC_TELEMETRY_PATHS | frozenset(
                p for p in paths if isinstance(p, str) and p.startswith("/") and "{" not in p
            )

    def record_request(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        latency_ms: float,
        request_id: str,
        error_code: str | None = None,
    ) -> None:
        bucket = f"{status_code // 100}xx"
        rounded_ms = round(max(0.0, float(latency_ms)), 3)
        with self._lock:
            route_bucket = _sanitize_route_bucket(path, self._allowed_static_paths)
            self._requests_total += 1
            self._last_request_id = request_id
            self._status_counts[bucket] = self._status_counts.get(bucket, 0) + 1
            self._latency_samples_ms.append(rounded_ms)
            if status_code >= 400:
                self._errors_total += 1
                code = (error_code or f"HTTP_{status_code}").strip()[:64]
                if code in self._errors_by_code or len(self._errors_by_code) < 64:
                    self._errors_by_code[code] = self._errors_by_code.get(code, 0) + 1
                now_iso = datetime.now(UTC).isoformat()
                self._last_error_code = code
                self._last_error_at_utc = now_iso
                self._recent_errors.append(
                    {
                        "timestamp_utc": now_iso,
                        "request_id": request_id,
                        "method": method,
                        "route_bucket": route_bucket,
                        "status_code": int(status_code),
                        "error_code": code,
                        "latency_ms": rounded_ms,
                    }
                )

    @staticmethod
    def _percentile(samples: list[float], pct: float) -> float:
        if not samples:
            return 0.0
        ordered = sorted(samples)
        idx = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * pct)))
        return round(ordered[idx], 3)

    def health_summary(self) -> dict[str, Any]:
        with self._lock:
            samples = list(self._latency_samples_ms)
            return {
                "requests_total": self._requests_total,
                "errors_total": self._errors_total,
                "p95_latency_ms": self._percentile(samples, 0.95),
                "last_error_code": self._last_error_code,
                "last_error_at_utc": self._last_error_at_utc,
                "strict_json_rejections": self._strict_json_rejections,
                "backpressure_rejections": self._backpressure_rejections,
                "idempotent_replays": self._idempotent_replays,
                "idempotency_conflicts": self._idempotency_conflicts,
                "idempotent_crash_recoveries": self._idempotent_crash_recoveries,
                "vault_legal_holds_applied": self._vault_legal_holds_applied,
                "vault_shredded_bundles": self._vault_shredded_bundles,
                "vault_premature_shred_blocked": self._vault_premature_shred_blocked,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            samples = list(self._latency_samples_ms)
            return {
                "schema_version": "argus-runtime-telemetry-v1",
                "bsa_tipping_off_redacted": True,
                "started_at_utc": self._started_at_utc,
                "uptime_seconds": round(max(0.0, time.monotonic() - self._started_monotonic), 2),
                "requests_total": self._requests_total,
                "errors_total": self._errors_total,
                "status_counts": dict(self._status_counts),
                "errors_by_code": dict(sorted(self._errors_by_code.items())),
                "p50_latency_ms": self._percentile(samples, 0.50),
                "p95_latency_ms": self._percentile(samples, 0.95),
                "last_error_code": self._last_error_code,
                "last_error_at_utc": self._last_error_at_utc,
                "last_request_id": self._last_request_id,
                "strict_json_rejections": self._strict_json_rejections,
                "backpressure_rejections": self._backpressure_rejections,
                "idempotent_replays": self._idempotent_replays,
                "idempotency_conflicts": self._idempotency_conflicts,
                "idempotent_crash_recoveries": self._idempotent_crash_recoveries,
                "vault_legal_holds_applied": self._vault_legal_holds_applied,
                "vault_shredded_bundles": self._vault_shredded_bundles,
                "vault_premature_shred_blocked": self._vault_premature_shred_blocked,
                "recent_errors": list(self._recent_errors),
            }


def _sanitize_runtime_tag(raw: str | None) -> str | None:
    """Normalize a non-secret runtime deployment identifier (Azure revision or immutable git SHA)."""
    if not raw:
        return None
    cleaned = raw.strip()
    if not _RUNTIME_TAG_RE.fullmatch(cleaned):
        return None
    return cleaned


class _RequestBodyTooLargeError(Exception):
    """Internal signal raised mid-stream by bounded ASGI receive() when payload crosses 10 MiB."""


def _verify_bearer_token_constant_time(auth_header: str | None, expected_token: str) -> bool:
    """Verify `Authorization: Bearer <token>` using length-hiding SHA-256 + `hmac.compare_digest`."""
    if not auth_header or not expected_token:
        return False
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    supplied = parts[1]
    if not supplied or supplied != supplied.strip():
        return False
    supplied_digest = hashlib.sha256(supplied.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected_token.encode("utf-8")).digest()
    return hmac.compare_digest(supplied_digest, expected_digest)


_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "testserver"})


def _is_origin_allowed(origin_value: str, allowed_origins: frozenset[str]) -> bool:
    """Validate HTTP Origin header against loopback defaults and explicit allowlist (MCP 2025-06-18)."""
    raw = origin_value.strip()
    if not raw or raw.lower() == "null":
        return False
    if raw in allowed_origins or raw.rstrip("/") in allowed_origins:
        return True
    try:
        parsed = urlparse(raw)
        host = parsed.hostname
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not host:
        return False
    return host.lower() in _LOOPBACK_HOSTS


def _extract_host_hostname(host_value: str) -> str:
    raw = host_value.strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(f"http://{raw}")
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


class _HardenedSidecarASGIMiddleware:
    """Pure ASGI middleware enforcing streaming 10 MiB body limit, constant-time bearer auth, DNS-rebinding & security headers."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
        api_token: str | None = None,
        allowed_origins: Sequence[str] = (),
        allowed_mcp_hosts: Sequence[str] = (),
        telemetry: _RuntimeTelemetry | None = None,
        max_concurrent_compute: int = DEFAULT_MAX_CONCURRENT_COMPUTE,
    ) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be >= 1")
        if max_concurrent_compute < 1:
            raise ValueError("max_concurrent_compute must be >= 1")
        self.app = app
        self.max_body_bytes = int(max_body_bytes)
        self.api_token = api_token if api_token else None
        self.allowed_origins = frozenset(o.strip().rstrip("/") for o in allowed_origins if o and o.strip())
        self.allowed_mcp_hosts = frozenset(h.strip().lower() for h in allowed_mcp_hosts if h and h.strip())
        self.telemetry = telemetry
        self.max_concurrent_compute = int(max_concurrent_compute)
        self._compute_sem = threading.BoundedSemaphore(self.max_concurrent_compute)

    async def _buffer_and_validate_strict_json_body(
        self,
        receive: Receive,
    ) -> tuple[bytes, bool, str | None]:
        """Read streaming body through `bounded_receive` and validate via Stratum-S0 `loads_strict_json`."""
        chunks: list[bytes] = []
        while True:
            try:
                message = await receive()
            except _RequestBodyTooLargeError:
                return b"", True, None
            if message.get("type") == "http.disconnect":
                break
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                if isinstance(chunk, (bytes, bytearray)) and chunk:
                    chunks.append(bytes(chunk))
                if not message.get("more_body", False):
                    break
        raw = b"".join(chunks)
        if raw.strip():
            try:
                loads_strict_json(raw, max_bytes=self.max_body_bytes)
            except StrictJsonError as exc:
                return b"", False, str(exc)
        return raw, False, None

    async def _send_json_error(
        self,
        send: Send,
        *,
        status_code: int,
        detail: str,
        error_code: str,
        request_id: str,
        method: str,
        path: str,
        started_monotonic: float,
        extra_headers: Sequence[tuple[str, str]] = (),
    ) -> None:
        body = json.dumps(
            {"detail": detail, "error_code": error_code, "request_id": request_id},
            separators=(",", ":"),
        ).encode("utf-8")
        headers: list[tuple[bytes, bytes]] = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-request-id", request_id.encode("ascii")),
        ]
        for k, v in SECURITY_RESPONSE_HEADERS:
            headers.append((k.encode("latin-1"), v.encode("latin-1")))
        for k, v in extra_headers:
            headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})
        if self.telemetry is not None:
            self.telemetry.record_request(
                method=method,
                path=path,
                status_code=status_code,
                latency_ms=(time.monotonic() - started_monotonic) * 1000.0,
                request_id=request_id,
                error_code=error_code,
            )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        started_monotonic = time.monotonic()
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_headers: Sequence[tuple[bytes, bytes]] = scope.get("headers") or ()

        auth_headers: list[str] = []
        content_lengths: list[str] = []
        content_types: list[str] = []
        has_transfer_encoding = False
        sec_fetch_sites: list[str] = []
        origin_headers: list[str] = []
        host_headers: list[str] = []
        request_id_headers: list[str] = []
        for raw_k, raw_v in raw_headers:
            k_lower = raw_k.decode("latin-1").lower()
            if k_lower == "authorization":
                auth_headers.append(raw_v.decode("latin-1"))
            elif k_lower == "content-length":
                content_lengths.append(raw_v.decode("latin-1").strip())
            elif k_lower == "content-type":
                content_types.append(raw_v.decode("latin-1").strip().lower())
            elif k_lower == "transfer-encoding":
                has_transfer_encoding = True
            elif k_lower == "sec-fetch-site":
                sec_fetch_sites.append(raw_v.decode("latin-1").strip().lower())
            elif k_lower == "origin":
                origin_headers.append(raw_v.decode("latin-1").strip())
            elif k_lower == "host":
                host_headers.append(raw_v.decode("latin-1").strip())
            elif k_lower == "x-request-id":
                request_id_headers.append(raw_v.decode("latin-1").strip())

        if len(request_id_headers) == 1 and _REQUEST_ID_RE.fullmatch(request_id_headers[0]):
            request_id = request_id_headers[0]
        else:
            request_id = uuid.uuid4().hex
        scope_state = scope.setdefault("state", {})
        if isinstance(scope_state, dict):
            scope_state["request_id"] = request_id

        # 1. Optional ARGUS_API_TOKEN bearer auth (keep GET/HEAD /health & /api/health open for probes;
        # reject duplicate Authorization headers to prevent multi-proxy auth confusion).
        if self.api_token is not None:
            is_open_probe = method in ("GET", "HEAD") and path in _OPEN_HEALTH_PATHS
            if not is_open_probe:
                if len(auth_headers) != 1:
                    await self._send_json_error(
                        send,
                        status_code=401,
                        detail="Unauthorized: single valid Bearer Authorization header required",
                        error_code="AUTH_MISSING_OR_DUPLICATE_HEADER",
                        request_id=request_id,
                        method=method,
                        path=path,
                        started_monotonic=started_monotonic,
                        extra_headers=(("www-authenticate", "Bearer"),),
                    )
                    return
                auth_header = auth_headers[0]
                if not _verify_bearer_token_constant_time(auth_header, self.api_token):
                    await self._send_json_error(
                        send,
                        status_code=401,
                        detail="Unauthorized: valid Bearer token required",
                        error_code="AUTH_INVALID_BEARER_TOKEN",
                        request_id=request_id,
                        method=method,
                        path=path,
                        started_monotonic=started_monotonic,
                        extra_headers=(("www-authenticate", "Bearer"),),
                    )
                    return

        # 1b. W3C Fetch Metadata + Loopback & MCP 2025-06-18 Origin/Host DNS-Rebinding Defense
        if method not in ("GET", "HEAD", "OPTIONS") and (
            "cross-origin" in sec_fetch_sites or len(set(sec_fetch_sites)) > 1
        ):
            await self._send_json_error(
                send,
                status_code=403,
                detail="Cross-origin browser write request blocked by Sec-Fetch-Site policy",
                error_code="CROSS_ORIGIN_WRITE_BLOCKED",
                request_id=request_id,
                method=method,
                path=path,
                started_monotonic=started_monotonic,
            )
            return
        if origin_headers and (path == "/mcp" or method not in ("GET", "HEAD", "OPTIONS")):
            if len(origin_headers) > 1 or not _is_origin_allowed(origin_headers[0], self.allowed_origins):
                await self._send_json_error(
                    send,
                    status_code=403,
                    detail="Untrusted Origin header blocked by MCP 2025-06-18 DNS-rebinding defense",
                    error_code="UNTRUSTED_ORIGIN_HEADER",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return
        if len(host_headers) > 1:
            await self._send_json_error(
                send,
                status_code=403,
                detail="Duplicate Host headers blocked by DNS-rebinding defense",
                error_code="DUPLICATE_HOST_HEADER",
                request_id=request_id,
                method=method,
                path=path,
                started_monotonic=started_monotonic,
            )
            return
        if host_headers and path not in _OPEN_HEALTH_PATHS:
            req_host = _extract_host_hostname(host_headers[0])
            allowed_hosts = _LOOPBACK_HOSTS | self.allowed_mcp_hosts
            server_info = scope.get("server")
            bound_host = (
                str(server_info[0]).lower()
                if isinstance(server_info, (tuple, list)) and server_info
                else ""
            )
            is_loopback_bound = bound_host in _LOOPBACK_HOSTS
            if (self.allowed_mcp_hosts or origin_headers or is_loopback_bound or path == "/mcp") and (
                req_host not in allowed_hosts
            ):
                await self._send_json_error(
                    send,
                    status_code=403,
                    detail="Untrusted Host header blocked by MCP 2025-06-18 DNS-rebinding defense",
                    error_code="UNTRUSTED_HOST_HEADER",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return

        # 2. Strict Content-Length & RFC 9112 §6.3 TE-CL / CL-CL smuggling defense
        if has_transfer_encoding and content_lengths:
            await self._send_json_error(
                send,
                status_code=400,
                detail="Conflicting Transfer-Encoding and Content-Length headers rejected (RFC 9112)",
                error_code="CONFLICTING_TE_CL_HEADERS",
                request_id=request_id,
                method=method,
                path=path,
                started_monotonic=started_monotonic,
            )
            return
        if content_lengths:
            unique_cls = set(content_lengths)
            if len(unique_cls) != 1:
                await self._send_json_error(
                    send,
                    status_code=400,
                    detail="Conflicting Content-Length headers rejected",
                    error_code="CONFLICTING_CONTENT_LENGTH",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return
            cl_str = content_lengths[0]
            if not _CONTENT_LENGTH_RE.fullmatch(cl_str):
                await self._send_json_error(
                    send,
                    status_code=400,
                    detail="Malformed or negative Content-Length header rejected",
                    error_code="MALFORMED_CONTENT_LENGTH",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return
            if int(cl_str) > self.max_body_bytes:
                await self._send_json_error(
                    send,
                    status_code=413,
                    detail=f"Request body exceeds maximum allowed size of {self.max_body_bytes} bytes",
                    error_code="PAYLOAD_TOO_LARGE",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return

        # 2b. Bounded compute backpressure admission gate (HTTP 503 + Retry-After)
        is_compute_write = method in ("POST", "PUT", "PATCH") and path.startswith(_COMPUTE_BACKPRESSURE_PREFIXES)
        acquired_compute_slot = False
        if is_compute_write:
            acquired_compute_slot = self._compute_sem.acquire(blocking=False)
            if not acquired_compute_slot:
                if self.telemetry is not None:
                    self.telemetry.record_backpressure_rejection()
                await self._send_json_error(
                    send,
                    status_code=503,
                    detail="Sidecar compute capacity saturated; retry with exponential backoff",
                    error_code="COMPUTE_BACKPRESSURE",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                    extra_headers=(("retry-after", "1"),),
                )
                return

        # 3. Pure-ASGI streaming receive() cap (single source of truth for all routes; M124 target)
        raw_receive = receive
        bytes_received = 0
        response_started = False
        too_large_triggered = False
        sent_too_large = False
        observed_status_code = 500
        buffered_strict_body: bytes | None = None
        replayed_buffered_body = False
        sec_header_names = frozenset(k.lower().encode("latin-1") for k, _ in SECURITY_RESPONSE_HEADERS) | {
            b"x-request-id"
        }

        async def bounded_receive() -> Message:
            nonlocal bytes_received, too_large_triggered, replayed_buffered_body
            if buffered_strict_body is not None:
                if not replayed_buffered_body:
                    replayed_buffered_body = True
                    return {"type": "http.request", "body": buffered_strict_body, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}
            if too_large_triggered:
                raise _RequestBodyTooLargeError()
            message = await raw_receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                if isinstance(chunk, (bytes, bytearray)):
                    bytes_received += len(chunk)
                    if bytes_received > self.max_body_bytes:
                        too_large_triggered = True
                        raise _RequestBodyTooLargeError()
            return message

        # 2c. Stratum-S0 strict JSON boundary enforcement across HTTP JSON routes (duplicate keys, binary floats, NaN/Inf, NULs)
        is_strict_json_route = (
            method in ("POST", "PUT", "PATCH")
            and path != "/mcp"
            and (not content_types or any("json" in ct for ct in content_types))
        )
        receive = bounded_receive
        if is_strict_json_route:
            raw_body, exceeded_cap, strict_err = await self._buffer_and_validate_strict_json_body(receive)
            if exceeded_cap:
                if acquired_compute_slot:
                    self._compute_sem.release()
                await self._send_json_error(
                    send,
                    status_code=413,
                    detail=f"Request body exceeds maximum allowed size of {self.max_body_bytes} bytes",
                    error_code="PAYLOAD_TOO_LARGE",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return
            if strict_err is not None:
                if acquired_compute_slot:
                    self._compute_sem.release()
                if self.telemetry is not None:
                    self.telemetry.record_strict_json_rejection()
                await self._send_json_error(
                    send,
                    status_code=400,
                    detail=f"Strict JSON boundary violation: {strict_err}",
                    error_code="STRICT_JSON_VIOLATION",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
                return
            buffered_strict_body = raw_body

        async def hardened_send(message: Message) -> None:
            nonlocal response_started, sent_too_large, observed_status_code
            # Even if FastAPI's request parser wraps _RequestBodyTooLargeError into HTTP 400,
            # deterministically replace that response with HTTP 413 + full security headers.
            if too_large_triggered:
                if not sent_too_large and not response_started:
                    sent_too_large = True
                    response_started = True
                    observed_status_code = 413
                    await self._send_json_error(
                        send,
                        status_code=413,
                        detail=f"Request body exceeds maximum allowed size of {self.max_body_bytes} bytes",
                        error_code="PAYLOAD_TOO_LARGE",
                        request_id=request_id,
                        method=method,
                        path=path,
                        started_monotonic=started_monotonic,
                    )
                return
            if message.get("type") == "http.response.start":
                response_started = True
                observed_status_code = int(message.get("status", 200))
                existing: list[tuple[bytes, bytes]] = [
                    (k, v)
                    for k, v in (message.get("headers") or ())
                    if k.lower() not in sec_header_names
                ]
                existing.append((b"x-request-id", request_id.encode("ascii")))
                for sk, sv in SECURITY_RESPONSE_HEADERS:
                    existing.append((sk.encode("latin-1"), sv.encode("latin-1")))
                message = {**message, "headers": existing}
            await send(message)

        try:
            await self.app(scope, bounded_receive, hardened_send)
        except _RequestBodyTooLargeError:
            if not response_started and not sent_too_large:
                sent_too_large = True
                response_started = True
                observed_status_code = 413
                await self._send_json_error(
                    send,
                    status_code=413,
                    detail=f"Request body exceeds maximum allowed size of {self.max_body_bytes} bytes",
                    error_code="PAYLOAD_TOO_LARGE",
                    request_id=request_id,
                    method=method,
                    path=path,
                    started_monotonic=started_monotonic,
                )
        finally:
            if acquired_compute_slot:
                self._compute_sem.release()
            is_ok_health_probe = (
                method in ("GET", "HEAD") and path in _OPEN_HEALTH_PATHS and observed_status_code < 400
            )
            if not sent_too_large and not is_ok_health_probe and self.telemetry is not None:
                err_code_val: str | None = None
                if observed_status_code >= 400 and isinstance(scope_state, dict):
                    raw_ec = scope_state.get("error_code")
                    if isinstance(raw_ec, str) and raw_ec.strip():
                        err_code_val = raw_ec.strip()
                self.telemetry.record_request(
                    method=method,
                    path=path,
                    status_code=observed_status_code,
                    latency_ms=(time.monotonic() - started_monotonic) * 1000.0,
                    request_id=request_id,
                    error_code=err_code_val,
                )


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any]
    proposal: dict[str, Any] | None = None
    claim_ir: dict[str, Any] | None = None
    strict_narrative_audit: bool = True
    strict_geography_audit: bool = True
    require_structural_claim_ir: bool = False
    policy_pack: dict[str, Any] | None = None
    knowledge_cutoff_utc: str | None = None
    sql_public_key_pem: str | None = None
    settlement_public_key_pem: str | None = None
    intake_public_key_pem: str | None = None
    require_verified_sql_proof: bool = False
    require_verified_settlement_anchor: bool = False
    require_verified_intake_mapping: bool = False
    agent_trace: dict[str, Any] | None = None
    agent_trace_public_key_pem: str | None = None
    auto_clear_no_sar: bool = False
    case_id: str | None = None
    subject_id: str | None = None
    smt_rlimit: int = Field(default=2_000_000, ge=1, le=10_000_000)
    smt_timeout_ms: int = Field(default=2_000, ge=1, le=10_000)
    allow_exact_policy_fallback: bool = False
    trust_root: dict[str, Any] | None = None
    trust_evaluation_time_utc: str | None = None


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
    proposal: dict[str, Any] | None = None
    claim_ir: dict[str, Any] | None = None
    require_structural_claim_ir: bool = False
    include_fincen_xml: bool = True
    log_to_scitt: bool = True
    institution: dict[str, Any] | None = None
    policy_pack: dict[str, Any] | None = None
    knowledge_cutoff_utc: str | None = None
    sql_public_key_pem: str | None = None
    settlement_public_key_pem: str | None = None
    intake_public_key_pem: str | None = None
    require_verified_sql_proof: bool = False
    require_verified_settlement_anchor: bool = False
    require_verified_intake_mapping: bool = False
    agent_trace: dict[str, Any] | None = None
    agent_trace_public_key_pem: str | None = None
    auto_clear_no_sar: bool = False
    case_id: str | None = None
    subject_id: str | None = None
    smt_rlimit: int = Field(default=2_000_000, ge=1, le=10_000_000)
    smt_timeout_ms: int = Field(default=2_000, ge=1, le=10_000)
    allow_exact_policy_fallback: bool = False
    compiled_at_utc: str | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)
    trust_root: dict[str, Any] | None = None
    trust_evaluation_time_utc: str | None = None


class ApproveBundleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle_id: str | None = None
    narrative_b64: str | None = None
    manifest_b64: str | None = None
    signatures_b64: str | None = None
    fincen_xml_b64: str | None = None
    audit_receipt_b64: str | None = None
    scitt_receipt_b64: str | None = None
    scitt_cose_receipt_b64: str | None = None
    scitt_statement_b64: str | None = None
    scitt_quorum_b64: str | None = None
    policy_pack_b64: str | None = None
    reviewer_id: str = Field(min_length=1, max_length=256)
    decision: Literal["APPROVED", "CHANGES_REQUESTED"] = "APPROVED"
    review_note: str = Field(default="", max_length=4_096)
    hole_resolutions: dict[str, str] | None = None
    approval_envelope: dict[str, Any] | None = None
    approval_signature: dict[str, Any] | None = None
    reviewer_public_key_pem: str | None = None
    reviewer_private_key_pem: str | None = None
    compiler_public_key_pem: str | None = None
    sql_public_key_pem: str | None = None
    settlement_public_key_pem: str | None = None
    intake_public_key_pem: str | None = None
    agent_trace_public_key_pem: str | None = None
    log_to_scitt: bool = True
    include_fincen_xml: bool = True
    institution: dict[str, Any] | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)
    trust_root: dict[str, Any] | None = None
    trust_evaluation_time_utc: str | None = None


class ClaimIRCompileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any]
    claim_ir: dict[str, Any]
    include_schema: bool = False


class SettlementProveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any]
    camt053_xml: str | None = None
    pacs008_xml: str | None = None
    pacs004_xml: str | None = None
    camt056_xml: str | None = None
    camt029_xml: str | None = None
    pacs002_xml: str | None = None
    fedwire_imads: list[str] = Field(default_factory=list, max_length=10_000)
    fedwire_expected_windows: list[dict[str, Any]] = Field(default_factory=list, max_length=256)
    evm_anchors: list[dict[str, Any]] = Field(default_factory=list, max_length=512)
    max_clock_skew_seconds: int = Field(default=86_400, ge=0, le=31_536_000)
    require_no_unanchored_ledger_rows: bool = False
    check_relationship_valid_from: bool = True
    sign: bool = True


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
    scitt_cose_receipt_b64: str | None = None
    scitt_statement_b64: str | None = None
    scitt_quorum_b64: str | None = None
    policy_pack_b64: str | None = None
    compiler_public_key_pem: str | None = None
    reviewer_public_key_pem: str | None = None
    log_public_key_pem: str | None = None
    sql_public_key_pem: str | None = None
    settlement_public_key_pem: str | None = None
    intake_public_key_pem: str | None = None
    agent_trace_public_key_pem: str | None = None
    expected_log_id: str | None = None
    witness_quorum_policy: dict[str, Any] | None = None
    policy_pack: dict[str, Any] | None = None
    expected_policy_digest: str | None = None
    require_approval: bool = False
    require_scitt: bool = False
    require_witness_quorum: bool = False
    trust_root: dict[str, Any] | None = None
    trust_evaluation_time_utc: str | None = None
    supersession_index: dict[str, Any] | None = None


class ReconcileFboRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    camt053_xml: str
    owner_balances: list[dict[str, Any]]
    pacs008_xml: str | None = None
    sign: bool = True
    log_to_scitt: bool = True
    regulatory_profile: str = "PROPOSED_FDIC_12_CFR_PART_375_FBO"
    allow_overcollateralization: bool | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)


class ProveQueueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    queue_manifest: dict[str, Any]
    case_proofs: list[dict[str, Any]]
    authorized_policy_digests: list[str] = Field(default_factory=list)
    max_decision_latency_hours: int = Field(default=720, ge=1, le=87_600)
    compiler_public_key_pem: str | None = None
    log_public_key_pem: str | None = None
    expected_quorum_policy: dict[str, Any] | None = None
    trust_root: dict[str, Any] | None = None
    trust_evaluation_time_utc: str | None = None
    sign: bool = True


class ReconcilePS01Request(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issuer_id: str = Field(min_length=1, max_length=256)
    total_outstanding_token_liabilities: str = Field(min_length=1, max_length=64)
    reserve_holdings: list[dict[str, Any]]
    redemption_records: list[dict[str, Any]] = Field(default_factory=list)
    camt053_xml: str | None = None
    currency: str = "USD"
    min_daily_liquidity_ratio: str = "0.05"
    max_tbill_maturity_days: int = Field(default=93, ge=1, le=3650)
    max_redemption_business_days: int = Field(default=2, ge=0, le=30)
    business_day_tz: str = "America/New_York"
    reporting_period_end_utc: str | None = None
    sign: bool = True
    log_to_scitt: bool = True
    idempotency_key: str | None = Field(default=None, max_length=128)


class TransparencyAppendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    leaf_payload: dict[str, Any]
    idempotency_key: str | None = Field(default=None, max_length=128)
    trust_root: dict[str, Any] | None = None
    trust_evaluation_time_utc: str | None = None


class SelectiveDiscloseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle_id: str
    salts: dict[str, Any] | None = None
    reveal_fields: list[str]
    scitt_leaf_payload: dict[str, Any] | None = None
    scitt_inclusion_proof: dict[str, Any] | None = None
    scitt_cose_receipt_b64: str | None = None
    audience: DisclosureAudience | None = None
    joint_sar_agreement_digest: str | None = None


class VaultLegalHoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    legal_hold: dict[str, Any]
    public_key_pem: str | None = None
    trust_root: dict[str, Any] | None = None
    evaluation_time_utc: str | None = None
    idempotency_key: str | None = Field(default=None, max_length=128)


class VaultShredRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle_id: str = Field(min_length=1, max_length=128)
    evaluation_time_utc: str | None = None
    log_to_scitt: bool = True
    allow_simulated_clock: bool = False
    idempotency_key: str | None = Field(default=None, max_length=128)


class VaultVerifyShredRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    certificate: dict[str, Any]
    public_key_pem: str | None = None
    log_public_key_pem: str | None = None
    trust_root: dict[str, Any] | None = None
    expected_log_id: str | None = None
    evaluation_time_utc: str | None = None


class TravelRuleVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    records: list[dict[str, Any]] | None = Field(default=None, max_length=10_000)
    ledger: dict[str, Any] | None = None
    regulatory_profile: TravelRuleProfile = "US_FINCEN_31_CFR_1010_410F_3000"
    fx_rates_to_usd: dict[str, str] | None = None
    enforce_fedwire_iso20022_cutover: bool = True
    sign: bool = True
    certificate: dict[str, Any] | None = None
    public_key_pem: str | None = None


class AgentMandateVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mandate: dict[str, Any] | None = None
    ledger: dict[str, Any] | None = None
    delegator_public_key_pem: str | None = Field(default=None, max_length=16_384)
    fx_rates_to_usd: dict[str, str] | None = None
    audited_at_utc: str | None = Field(default=None, max_length=64)
    sign: bool = True
    certificate: dict[str, Any] | None = None
    public_key_pem: str | None = Field(default=None, max_length=16_384)


class OperationalDriftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any] | None = None
    baseline_ledger: dict[str, Any] | None = None
    policy_pack: dict[str, Any] | None = None
    threshold_usd: str = Field(default="10000", max_length=64)
    min_sample_size: int = Field(default=10, ge=1, le=100_000)
    max_near_miss_share: str = Field(default="0.35", max_length=32)
    psi_alert_threshold: str = Field(default="0.25", max_length=32)
    max_fx_divergence_ratio: str = Field(default="0.05", max_length=32)
    max_stablecoin_depeg_ratio: str = Field(default="0.02", max_length=32)
    mlro_override_count: int | None = Field(default=None, ge=0)
    total_reviewed_cases: int | None = Field(default=None, ge=0)
    max_override_rate: str = Field(default="0.15", max_length=32)
    forecast_registry_markdown: str | None = Field(default=None, max_length=262_144)
    evaluated_at_utc: str | None = Field(default=None, max_length=64)
    sign: bool = True
    report: dict[str, Any] | None = None
    public_key_pem: str | None = Field(default=None, max_length=16_384)


class LongitudinalVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ledger: dict[str, Any]
    proposal: dict[str, Any] | None = None
    prior_cases: list[dict[str, Any]] = Field(default_factory=list, max_length=256)
    policy_pack: dict[str, Any] | None = None
    is_continuing_activity: bool | None = None
    check_ctr_aggregation: bool = False
    subject_id: str | None = Field(default=None, max_length=128)
    business_day_tz: str = Field(default="America/New_York", max_length=64)
    declared_ctr_days: list[str] = Field(default_factory=list, max_length=128)
    sign: bool = True


class DossierVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dossier_manifest: dict[str, Any]
    public_key_pem: str | None = Field(default=None, max_length=16_384)
    expected_audience: str | None = Field(default=None, max_length=64)
    trust_root: dict[str, Any] | None = None
    governance_root_public_key_pem: str | None = Field(default=None, max_length=16_384)
    trust_evaluation_time_utc: str | None = Field(default=None, max_length=64)


class Interbank314bVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requester_cert: dict[str, Any]
    responder_cert: dict[str, Any]
    inquiry: dict[str, Any]
    response: dict[str, Any] | None = None
    log_public_key_pem: str | None = None


class SQLAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sql: str = Field(min_length=1, max_length=65_536)
    tables: dict[str, list[dict[str, Any]]]
    base_table: str | None = None
    pk_column: str = "id"
    amount_column: str = "amount"
    currency_column: str = "currency"
    default_currency: str = "USD"
    expected_window_start_utc: str | None = None
    expected_window_end_utc: str | None = None
    forbid_any_limit: bool = False
    sign: bool = True


class TMSIntakeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_text: str | None = Field(default=None, max_length=5_000_000)
    records: list[dict[str, Any]] | None = Field(default=None, max_length=25_000)
    preset_or_spec: str | dict[str, Any] = "auto"
    source_format: Literal["AUTO", "CSV", "JSONL", "JSON"] = "AUTO"
    namespace: str | None = Field(default=None, max_length=128)
    include_ledger: bool = True
    sign: bool = True


class ReplayCohortRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cases: list[dict[str, Any]] | None = None
    cohort_csv: str | None = Field(default=None, max_length=2_000_000)
    tms_source_text: str | None = Field(default=None, max_length=5_000_000)
    tms_preset_or_spec: str | dict[str, Any] = "auto"
    default_ledger: dict[str, Any] | None = None
    policy_pack: dict[str, Any] | None = None
    sop_source: str | None = Field(default=None, max_length=1_048_576)
    sop_format: Literal["JSON", "CSV", "YAML"] | None = None
    baseline_policy_pack: dict[str, Any] | None = None
    baseline_sop_source: str | None = Field(default=None, max_length=1_048_576)
    baseline_sop_format: Literal["JSON", "CSV", "YAML"] | None = None
    sign_btl: bool = True
    smt_rlimit: int = Field(default=2_000_000, ge=1, le=10_000_000)
    smt_timeout_ms: int = Field(default=2_000, ge=1, le=10_000)


class FederationVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    directory_proof: dict[str, Any] | None = None
    federated_314b: dict[str, Any] | None = None
    statutory_floor_check: dict[str, Any] | None = None
    equivocation_proof: dict[str, Any] | None = None
    expected_quorum_policy: dict[str, Any] | None = None
    expected_log_public_key_pem: str | None = Field(default=None, max_length=16_384)
    witness_public_key_pem: str | None = Field(default=None, max_length=16_384)
    min_tree_size: int = Field(default=0, ge=0)
    max_checkpoint_age_seconds: int | None = Field(default=None, ge=0)


class WitnessCosignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    old_size: int = Field(default=0, ge=0)
    sth: dict[str, Any]
    consistency_proof: dict[str, Any] | None = None
    cosigned_at_unix: int | None = Field(default=None, ge=0)


_SAFE_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_MAX_SQL_AUDIT_TABLES = 16
_MAX_SQL_AUDIT_ROWS = 25_000
_MAX_SQL_AUDIT_COLUMNS = 64
_MAX_SQL_AUDIT_CELLS = 250_000
_MAX_SQL_AUDIT_CELL_CHARS = 4_096
_MAX_REPLAY_CASES = 500


def _build_memory_sqlite_warehouse(tables: dict[str, list[dict[str, Any]]]) -> sqlite3.Connection:
    """Materialize bounded JSON table payloads into an isolated in-memory SQLite warehouse."""
    if not tables or len(tables) > _MAX_SQL_AUDIT_TABLES:
        raise ValueError(f"tables must provide between 1 and {_MAX_SQL_AUDIT_TABLES} table(s)")
    conn = sqlite3.connect(":memory:")
    total_rows = 0
    total_cells = 0
    seen_tables_lower: set[str] = set()
    try:
        for table_name, rows in sorted(tables.items()):
            if not _SAFE_SQL_IDENT_RE.fullmatch(table_name):
                raise ValueError(f"Invalid SQL table identifier: {table_name!r}")
            t_low = table_name.lower()
            if t_low in seen_tables_lower:
                raise ValueError(f"Duplicate SQL table identifier (case-insensitive): {table_name!r}")
            seen_tables_lower.add(t_low)
            if not isinstance(rows, list):
                raise ValueError(f"Table '{table_name}' rows must be a list of JSON objects")
            total_rows += len(rows)
            if total_rows > _MAX_SQL_AUDIT_ROWS:
                raise ValueError(f"Total rows across tables exceed maximum ({_MAX_SQL_AUDIT_ROWS})")
            col_order: list[str] = []
            seen_cols: set[str] = set()
            seen_cols_lower: set[str] = set()
            for row in rows:
                if not isinstance(row, dict):
                    raise ValueError(f"Table '{table_name}' contains non-object row")
                for col in row:
                    if not isinstance(col, str) or not _SAFE_SQL_IDENT_RE.fullmatch(col):
                        raise ValueError(f"Invalid SQL column identifier in '{table_name}': {col!r}")
                    if col not in seen_cols:
                        c_low = col.lower()
                        if c_low in seen_cols_lower:
                            raise ValueError(
                                f"Duplicate SQL column identifier in '{table_name}' (case-insensitive): {col!r}"
                            )
                        seen_cols.add(col)
                        seen_cols_lower.add(c_low)
                        col_order.append(col)
                        if len(col_order) > _MAX_SQL_AUDIT_COLUMNS:
                            raise ValueError(
                                f"Table '{table_name}' exceeds maximum column count ({_MAX_SQL_AUDIT_COLUMNS})"
                            )
            if not col_order:
                raise ValueError(f"Table '{table_name}' must contain at least one row with columns")
            total_cells += len(rows) * len(col_order)
            if total_cells > _MAX_SQL_AUDIT_CELLS:
                raise ValueError(f"Total cells across tables exceed maximum ({_MAX_SQL_AUDIT_CELLS})")
            cols_sql = ", ".join(f'"{c}" TEXT' for c in col_order)
            conn.execute(f'CREATE TABLE "{table_name}" ({cols_sql})')
            placeholders = ", ".join("?" for _ in col_order)
            insert_sql = f'INSERT INTO "{table_name}" VALUES ({placeholders})'
            batch: list[tuple[Any, ...]] = []
            for row in rows:
                vals: list[Any] = []
                for col in col_order:
                    v = row.get(col)
                    if v is None or isinstance(v, (int, float, str)):
                        if isinstance(v, str) and len(v) > _MAX_SQL_AUDIT_CELL_CHARS:
                            raise ValueError(
                                f"Cell value in '{table_name}.{col}' exceeds maximum length ({_MAX_SQL_AUDIT_CELL_CHARS})"
                            )
                        vals.append(v)
                    else:
                        sv = str(v)
                        if len(sv) > _MAX_SQL_AUDIT_CELL_CHARS:
                            raise ValueError(
                                f"Cell value in '{table_name}.{col}' exceeds maximum length ({_MAX_SQL_AUDIT_CELL_CHARS})"
                            )
                        vals.append(sv)
                batch.append(tuple(vals))
            conn.executemany(insert_sql, batch)
        conn.commit()
        return conn
    except Exception:
        conn.close()
        raise


_SAFE_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validate_vault_bundle_id(bundle_id: str) -> str:
    """Strictly validate a bundle_id before vault filesystem lookup to block path traversal."""
    if not _SAFE_BUNDLE_ID_RE.fullmatch(bundle_id) or ".." in bundle_id:
        raise ValueError("Invalid bundle_id for custodian salt vault access")
    return bundle_id


def _load_or_create_enclave_salt_secret(salts_sink_dir: Path) -> bytes:
    """Persist or reload the enclave's 256-bit idempotency salt-seed secret (`0o600`, write-once)."""
    salts_sink_dir.mkdir(parents=True, exist_ok=True)
    key_path = salts_sink_dir / "_enclave_salt_seed.key"
    lock_path = salts_sink_dir / "._enclave_salt_seed.lock"
    with cross_process_file_lock(lock_path):
        if key_path.is_file():
            raw = bytes.fromhex(key_path.read_text(encoding="ascii").strip())
            if len(raw) >= 32:
                return raw
        secret_bytes = secrets.token_bytes(32)
        try:
            atomic_write_secret_bytes(
                key_path,
                (secret_bytes.hex() + "\n").encode("ascii"),
                fsync=True,
                refuse_overwrite=True,
            )
            return secret_bytes
        except AtomicWriteConflictError:
            return bytes.fromhex(key_path.read_text(encoding="ascii").strip())


def _recover_matching_vault_salts(
    salts_sink_dir: Path,
    bundle_id: str,
    sd_claims: Mapping[str, Any],
) -> dict[str, str] | None:
    """Recover exact on-disk per-field salts iff existing `<bundle_id>.salts.json` commits identical `sd_claims`."""
    safe_id = _validate_vault_bundle_id(bundle_id)
    final_path = salts_sink_dir / f"{safe_id}.salts.json"
    lock_path = salts_sink_dir / f".{safe_id}.salts.lock"
    if not final_path.is_file():
        return None
    with cross_process_file_lock(lock_path):
        if not final_path.is_file():
            return None
        try:
            existing_obj = loads_strict_json(final_path.read_bytes())
            if not isinstance(existing_obj, dict):
                return None
            tree = SaltedClaimTree.from_salts_dict(existing_obj)
            if tree.verify_matches_claims(sd_claims):
                return tree.deterministic_salt_map()
        except Exception:
            return None
    return None


def _write_custodian_salts_atomic(salts_sink_dir: Path, bundle_id: str, salts_bytes: bytes) -> Path:
    """Atomically write-once seal raw 256-bit salts inside the custodian enclave (`0o600` + fsync + anti-clobber)."""
    safe_id = _validate_vault_bundle_id(bundle_id)
    salts_sink_dir.mkdir(parents=True, exist_ok=True)
    final_path = salts_sink_dir / f"{safe_id}.salts.json"
    lock_path = salts_sink_dir / f".{safe_id}.salts.lock"
    incoming_obj = loads_strict_json(salts_bytes)
    incoming_root = str(incoming_obj.get("field_merkle_root") or "") if isinstance(incoming_obj, dict) else ""
    with cross_process_file_lock(lock_path):
        if final_path.is_file():
            existing_raw = final_path.read_bytes()
            if existing_raw == salts_bytes:
                return final_path
            existing_obj = loads_strict_json(existing_raw)
            existing_root = (
                str(existing_obj.get("field_merkle_root") or "") if isinstance(existing_obj, dict) else ""
            )
            raise CustodianSaltConflictError(
                f"Write-once custodian salt conflict for bundle_id '{safe_id}': refusing to overwrite "
                f"existing field_merkle_root={existing_root[:16]} with divergent {incoming_root[:16]}"
            )
        try:
            return atomic_write_secret_bytes(final_path, salts_bytes, fsync=True, refuse_overwrite=True)
        except AtomicWriteConflictError as exc:
            raise CustodianSaltConflictError(
                f"Concurrent write-once custodian salt collision for bundle_id '{safe_id}'"
            ) from exc


class _IdempotencyJournal:
    """Bounded, cross-process linearizable zero-PII WAL idempotency & per-bundle supersession journal."""

    def __init__(self, *, journal_dir: Path | None = None, max_entries: int = 1024) -> None:
        self._lock = threading.RLock()
        self._key_locks_guard = threading.Lock()
        self._key_locks: dict[str, threading.RLock] = {}
        self._max_entries = max(1, int(max_entries))
        self._entries: OrderedDict[tuple[str, str], tuple[str, dict[str, Any]]] = OrderedDict()
        self._prepared_digests: dict[tuple[str, str], str] = {}
        self._superseded_bundles: dict[str, str] = {}
        self._journal_dir = journal_dir
        self._journal_path = journal_dir / "_idempotency_journal.jsonl" if journal_dir is not None else None
        self._journal_lock_path = (
            journal_dir / "_idempotency_journal.jsonl.lock" if journal_dir is not None else None
        )
        self._journal_offset: int = 0
        self._superseded_path = journal_dir / "_superseded_bundles.jsonl" if journal_dir is not None else None
        self._superseded_lock_path = (
            journal_dir / "_superseded_bundles.jsonl.lock" if journal_dir is not None else None
        )
        self._superseded_offset: int = 0
        if journal_dir is not None:
            journal_dir.mkdir(parents=True, exist_ok=True)
            self._rehydrate_from_disk()

    def _apply_journal_bytes_locked(self, raw: bytes) -> None:
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                rec = loads_strict_json(line, allow_floats=True)
            except Exception:
                continue
            if not isinstance(rec, dict):
                continue
            ep = rec.get("endpoint")
            key = rec.get("key")
            rd = rec.get("request_digest")
            if not (isinstance(ep, str) and isinstance(key, str) and isinstance(rd, str)):
                continue
            k = (ep, key)
            if rec.get("status") == "PREPARED":
                self._prepared_digests.setdefault(k, rd)
            elif isinstance(rec.get("response"), dict):
                self._prepared_digests.pop(k, None)
                self._entries[k] = (rd, rec["response"])
                self._entries.move_to_end(k)
                while len(self._entries) > self._max_entries:
                    self._entries.popitem(last=False)

    def _sync_journal_from_disk_locked(self) -> None:
        """Incrementally read newly appended journal tail bytes in O(delta) under cross-process lock."""
        if self._journal_path is None or self._journal_lock_path is None:
            return
        if not self._journal_path.is_file():
            return
        with cross_process_file_lock(self._journal_lock_path):
            if not self._journal_path.is_file():
                return
            size = self._journal_path.stat().st_size
            if size < self._journal_offset:
                self._journal_offset = 0
                self._entries.clear()
                self._prepared_digests.clear()
            if size == self._journal_offset:
                return
            with self._journal_path.open("rb") as fh:
                fh.seek(self._journal_offset)
                delta = fh.read()
            last_nl = delta.rfind(b"\n")
            if last_nl < 0:
                return
            complete = delta[: last_nl + 1]
            self._apply_journal_bytes_locked(complete)
            self._journal_offset += len(complete)

    def _sync_superseded_from_disk_locked(self) -> None:
        """Incrementally read newly appended supersession edges in O(delta) under cross-process lock."""
        if self._superseded_path is None or self._superseded_lock_path is None:
            return
        if not self._superseded_path.is_file():
            return
        with cross_process_file_lock(self._superseded_lock_path):
            if not self._superseded_path.is_file():
                return
            size = self._superseded_path.stat().st_size
            if size < self._superseded_offset:
                self._superseded_offset = 0
                self._superseded_bundles.clear()
            if size == self._superseded_offset:
                return
            with self._superseded_path.open("rb") as fh:
                fh.seek(self._superseded_offset)
                delta = fh.read()
            last_nl = delta.rfind(b"\n")
            if last_nl < 0:
                return
            complete = delta[: last_nl + 1]
            for line in complete.splitlines():
                if not line.strip():
                    continue
                try:
                    rec = loads_strict_json(line, allow_floats=True)
                except Exception:
                    continue
                if (
                    isinstance(rec, dict)
                    and isinstance(rec.get("source_bundle_id"), str)
                    and isinstance(rec.get("new_bundle_id"), str)
                ):
                    self._superseded_bundles[rec["source_bundle_id"]] = rec["new_bundle_id"]
            self._superseded_offset += len(complete)

    def _rehydrate_from_disk(self) -> None:
        with self._lock:
            self._sync_journal_from_disk_locked()
            self._sync_superseded_from_disk_locked()

    def cross_process_scope_lock(self, scope_key: str) -> contextlib.AbstractContextManager[None]:
        """Acquire a cross-process file lock for `scope_key` when disk-backed, else a no-op context."""
        if self._journal_dir is None:
            return contextlib.nullcontext()
        tag = hashlib.sha256(scope_key.encode("utf-8")).hexdigest()[:24]
        return cross_process_file_lock(self._journal_dir / f".scope_{tag}.lock")

    def key_lock(self, scope_key: str) -> threading.RLock:
        with self._key_locks_guard:
            lk = self._key_locks.get(scope_key)
            if lk is None:
                if len(self._key_locks) >= self._max_entries * 2:
                    self._key_locks.clear()
                lk = threading.RLock()
                self._key_locks[scope_key] = lk
            return lk

    def get_superseded_by(self, source_bundle_id: str) -> str | None:
        with self._lock:
            self._sync_superseded_from_disk_locked()
            return self._superseded_bundles.get(source_bundle_id)

    def mark_superseded(self, source_bundle_id: str, new_bundle_id: str) -> None:
        with self._lock:
            self._sync_superseded_from_disk_locked()
            self._superseded_bundles[source_bundle_id] = new_bundle_id
            if self._superseded_path is not None and self._superseded_lock_path is not None:
                rec_bytes = (
                    canonical_json({"source_bundle_id": source_bundle_id, "new_bundle_id": new_bundle_id}) + b"\n"
                )
                with cross_process_file_lock(self._superseded_lock_path):
                    with self._superseded_path.open("ab") as fh:
                        fh.write(rec_bytes)
                        fh.flush()
                        os.fsync(fh.fileno())
                    self._superseded_offset = self._superseded_path.stat().st_size

    def record_prepare(
        self,
        *,
        endpoint: str,
        key: str,
        req_digest: str,
        telemetry: _RuntimeTelemetry,
    ) -> bool:
        """Persist a write-ahead PREPARED intent before side-effects; returns True if resuming a crashed attempt."""
        k = (endpoint, key)
        with self._lock:
            self._sync_journal_from_disk_locked()
            prev_prep = self._prepared_digests.get(k)
            if prev_prep is not None:
                if prev_prep != req_digest:
                    telemetry.record_idempotency_conflict()
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "error": "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT",
                            "message": (
                                f"Idempotency-Key '{key}' on {endpoint} has an in-flight/prepared intent "
                                "for a different canonical request payload"
                            ),
                        },
                    )
                return True
            self._prepared_digests[k] = req_digest
            if self._journal_path is not None and self._journal_lock_path is not None:
                prep_line = (
                    json.dumps(
                        {
                            "status": "PREPARED",
                            "endpoint": endpoint,
                            "key": key,
                            "request_digest": req_digest,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    + b"\n"
                )
                with cross_process_file_lock(self._journal_lock_path):
                    with self._journal_path.open("ab") as fh:
                        fh.write(prep_line)
                        fh.flush()
                        os.fsync(fh.fileno())
                    self._journal_offset = self._journal_path.stat().st_size
            return False

    def lookup_or_none(
        self,
        *,
        endpoint: str,
        key: str,
        req_digest: str,
        response_obj: Response | None,
        telemetry: _RuntimeTelemetry,
    ) -> dict[str, Any] | None:
        with self._lock:
            self._sync_journal_from_disk_locked()
            existing = self._entries.get((endpoint, key))
        if existing is None:
            return None
        prev_digest, prev_resp = existing
        if prev_digest != req_digest:
            telemetry.record_idempotency_conflict()
            raise HTTPException(
                status_code=409,
                detail={
                    "error": "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT",
                    "message": (
                        f"Idempotency-Key '{key}' on {endpoint} was already committed with a "
                        "different canonical request payload"
                    ),
                },
            )
        telemetry.record_idempotent_replay()
        if response_obj is not None:
            response_obj.headers["X-Idempotent-Replay"] = "true"
        return copy.deepcopy(prev_resp)

    def commit_entry(
        self,
        *,
        endpoint: str,
        key: str,
        req_digest: str,
        result: dict[str, Any],
    ) -> None:
        assert_zero_privileged_material(result, context="idempotency journal")
        stored = copy.deepcopy(result)
        with self._lock:
            self._sync_journal_from_disk_locked()
            self._prepared_digests.pop((endpoint, key), None)
            self._entries[(endpoint, key)] = (req_digest, stored)
            self._entries.move_to_end((endpoint, key))
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            if self._journal_path is not None and self._journal_lock_path is not None:
                entry_line = (
                    json.dumps(
                        {
                            "status": "COMMITTED",
                            "endpoint": endpoint,
                            "key": key,
                            "request_digest": req_digest,
                            "response": stored,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    + b"\n"
                )
                with cross_process_file_lock(self._journal_lock_path):
                    with self._journal_path.open("ab") as fh:
                        fh.write(entry_line)
                        fh.flush()
                        os.fsync(fh.fileno())
                    self._journal_offset = self._journal_path.stat().st_size

    def execute_idempotent(
        self,
        *,
        endpoint: str,
        raw_key: str | None,
        request_payload: Mapping[str, Any],
        response_obj: Response | None,
        telemetry: _RuntimeTelemetry,
        work: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        if raw_key is None or not raw_key.strip():
            return work()
        key = raw_key.strip()
        if not _IDEMPOTENCY_KEY_RE.fullmatch(key):
            raise HTTPException(
                status_code=400,
                detail="Invalid Idempotency-Key format (must match ^[A-Za-z0-9._:-]{1,128}$)",
            )
        req_digest = canonical_digest({"endpoint": endpoint, "payload": dict(request_payload)})
        scope = f"idem:{endpoint}:{key}"
        with self.key_lock(scope), self.cross_process_scope_lock(scope):
            cached = self.lookup_or_none(
                endpoint=endpoint,
                key=key,
                req_digest=req_digest,
                response_obj=response_obj,
                telemetry=telemetry,
            )
            if cached is not None:
                return cached
            was_recovery = self.record_prepare(
                endpoint=endpoint,
                key=key,
                req_digest=req_digest,
                telemetry=telemetry,
            )
            result = work()
            self.commit_entry(endpoint=endpoint, key=key, req_digest=req_digest, result=result)
            if was_recovery:
                telemetry.record_idempotent_crash_recovery()
            return result


def _extract_idempotency_key(request: Request, body_key: str | None) -> str | None:
    hdr = request.headers.get("idempotency-key")
    if hdr is not None and hdr.strip():
        if body_key is not None and body_key.strip() and body_key.strip() != hdr.strip():
            raise HTTPException(
                status_code=400,
                detail="Conflicting Idempotency-Key header and body idempotency_key",
            )
        return hdr.strip()
    return body_key.strip() if body_key is not None and body_key.strip() else None


def _load_signer_from_env(env_var: str) -> AnySigner | None:
    """Load an Ed25519 or Hybrid Ed25519 + ML-DSA-65 signer from an inline PEM or PEM file path."""
    raw = os.environ.get(env_var)
    if not raw or not raw.strip():
        return None
    stripped = raw.strip()
    if "BEGIN" in stripped:
        pem_bytes = stripped.replace("\\n", "\n").encode("utf-8")
        try:
            return load_any_signer_from_private_pem(pem_bytes)
        except Exception:
            raise ValueError(f"Environment variable {env_var} contains malformed private PEM key material") from None
    pem_path = Path(stripped)
    if pem_path.is_file():
        try:
            return load_any_signer_from_private_pem(pem_path.read_bytes())
        except Exception:
            raise ValueError(f"Private PEM file referenced by {env_var} is unreadable or malformed") from None
    raise ValueError(f"Environment variable {env_var} is neither valid inline PEM nor an existing file path")


def _load_public_key_pem_from_env(env_var: str) -> bytes | None:
    """Load an Ed25519 or Hybrid Ed25519 + ML-DSA-65 public key PEM from inline env or file path."""
    raw = os.environ.get(env_var)
    if not raw or not raw.strip():
        return None
    stripped = raw.strip()
    if "BEGIN" in stripped:
        pem_bytes = stripped.replace("\\n", "\n").encode("utf-8")
    else:
        pem_path = Path(stripped)
        if not pem_path.is_file():
            raise ValueError(f"Environment variable {env_var} is neither valid inline PEM nor an existing file path")
        pem_bytes = pem_path.read_bytes()
    try:
        parse_public_key_pem_bundle(pem_bytes)
    except Exception:
        raise ValueError(f"Environment variable {env_var} contains malformed or forbidden public PEM key material") from None
    return pem_bytes


def _load_kms_signer_from_env(env_var: str) -> AnySigner | None:
    """Resolve a sovereign KMS/Enclave/Split-Custody signer from a URI environment variable."""
    raw = os.environ.get(env_var)
    if not raw or not raw.strip():
        return None
    allow_loopback = os.environ.get("ARGUS_KMS_ALLOW_LOOPBACK_HTTP", "").strip().lower() in ("1", "true", "yes")
    return resolve_signer_from_uri(
        raw.strip(),
        allow_insecure_loopback_http=allow_loopback,
    )


def _markdown_response(markdown_text: str) -> Response:
    return Response(
        content=markdown_text,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Vary": "Accept",
            "X-Markdown-Tokens": str(estimate_markdown_tokens(markdown_text)),
            "Content-Signal": _AGENT_CONTENT_SIGNAL,
        },
    )


@dataclass
class _SidecarRuntime:
    """Explicit runtime dependency container shared across modular sidecar route registrars."""

    app: FastAPI
    signer: AnySigner
    default_reviewer_signer: AnySigner | None
    tlog: TransparencyLog
    salts_sink_dir: Path | None
    default_sql_pub: bytes | None
    default_settle_pub: bytes | None
    default_intake_pub: bytes | None
    default_trace_pub: bytes | None
    inspector_store: InspectorBundleStore
    active_witness: SCITTWitness
    witness_log_keys: dict[str, bytes]
    mcp_firewall: ArgusMCPServer
    default_trust_root: InstitutionalTrustRoot | None = None
    governance_root_public_key_pem: bytes | None = None
    vault_manager: CustodianVaultManager | None = None
    telemetry: _RuntimeTelemetry = field(default_factory=_RuntimeTelemetry)
    idempotency: _IdempotencyJournal = field(default_factory=_IdempotencyJournal)
    replay_workpapers: OrderedDict[str, tuple[Any, bytes | None]] = field(default_factory=OrderedDict)
    replay_lock: threading.RLock = field(default_factory=threading.RLock)
    max_replay_workpapers: int = 64
    canary_lock: threading.Lock = field(default_factory=threading.Lock)
    canary_cache: tuple[tuple[str, bool], Any] | None = None

    def get_canary_evaluation(self) -> Any:
        cache_key = (VERIFIER_VERSION, is_smt_available())
        with self.canary_lock:
            if self.canary_cache is not None and self.canary_cache[0] == cache_key:
                return self.canary_cache[1]
        rep = run_canary_evaluation()
        with self.canary_lock:
            self.canary_cache = (cache_key, rep)
        return rep

    def put_replay_workpaper(self, rep_id: str, rep_obj: Any, pub_pem: bytes | None) -> None:
        with self.replay_lock:
            self.replay_workpapers[rep_id] = (rep_obj, pub_pem)
            self.replay_workpapers.move_to_end(rep_id)
            while len(self.replay_workpapers) > self.max_replay_workpapers:
                self.replay_workpapers.popitem(last=False)

    def get_replay_workpaper(self, rep_id: str) -> tuple[Any, bytes | None] | None:
        validate_inspector_id(rep_id)
        with self.replay_lock:
            return self.replay_workpapers.get(rep_id)

    def health_payload(self) -> dict[str, Any]:
        runtime_revision = _sanitize_runtime_tag(
            os.environ.get("CONTAINER_APP_REVISION") or os.environ.get("ARGUS_RUNTIME_REVISION")
        )
        build_sha = _sanitize_runtime_tag(os.environ.get("ARGUS_BUILD_SHA"))
        log_store_healthy = True
        log_tree_size = 0
        try:
            if isinstance(self.tlog.store, JsonlFileLogStore):
                log_store_healthy, _ = self.tlog.store.verify_disk_integrity()
            log_tree_size = self.tlog.tree_size
        except Exception:
            log_store_healthy = False
        return {
            "status": "ok" if log_store_healthy else "degraded",
            "version": __version__,
            "verifier_version": VERIFIER_VERSION,
            "smt_available": is_smt_available(),
            "compiler_key_id": self.signer.key_id,
            "signer_custody_mode": str(getattr(self.signer, "custody_mode", "LOCAL_MEMORY")),
            "log_id": self.tlog.log_id,
            "log_key_id": self.tlog.signer.key_id,
            "scitt_tree_size": log_tree_size,
            "log_store_healthy": log_store_healthy,
            "revision": runtime_revision,
            "build_sha": build_sha,
            "runtime_telemetry": self.telemetry.health_summary(),
        }

    def discover_live_endpoints(self) -> list[str]:
        discovered: set[str] = set()
        for route in self.app.routes:
            path = getattr(route, "path", None)
            methods = getattr(route, "methods", None)
            if not isinstance(path, str) or not methods or path in ("/", "/openapi.json"):
                continue
            for method in methods:
                if method in ("GET", "POST"):
                    discovered.add(f"{method} {path}")
        return sorted(discovered)

    def root_json_payload(self) -> dict[str, Any]:
        return {
            "service": "argus-verify Verification Sidecar",
            "protocol": "ARGUS-PC-SAR",
            "version": __version__,
            "verifier_version": VERIFIER_VERSION,
            "smt_available": is_smt_available(),
            "docs_url": "/docs",
            "openapi_url": "/openapi.json",
            "health_url": "/health",
            "inspector_url": "/inspector/demo",
            "endpoints": self.discover_live_endpoints(),
        }

    def parse_ledger(
        self,
        raw_ledger: dict[str, Any],
        *,
        sql_public_key_pem_str: str | None = None,
        settlement_public_key_pem_str: str | None = None,
        intake_public_key_pem_str: str | None = None,
        require_verified_sql_proof: bool = False,
        require_verified_settlement_anchor: bool = False,
        require_verified_intake_mapping: bool = False,
    ) -> tuple[CanonicalLedger, bytes | None, bytes | None, bytes | None]:
        signer = self.signer
        default_sql_pub = self.default_sql_pub
        default_settle_pub = self.default_settle_pub
        default_intake_pub = self.default_intake_pub
        raw_recon = raw_ledger.get("reconciliation")
        recon: dict[str, Any] = raw_recon if isinstance(raw_recon, dict) else {}

        explicit_sql_pub: bytes | None = None
        if sql_public_key_pem_str is not None and sql_public_key_pem_str.strip():
            explicit_sql_pub = sql_public_key_pem_str.encode("utf-8")
            parse_public_key_pem_bundle(explicit_sql_pub)

        explicit_sa_pub: bytes | None = None
        if settlement_public_key_pem_str is not None and settlement_public_key_pem_str.strip():
            explicit_sa_pub = settlement_public_key_pem_str.encode("utf-8")
            parse_public_key_pem_bundle(explicit_sa_pub)

        explicit_im_pub: bytes | None = None
        if intake_public_key_pem_str is not None and intake_public_key_pem_str.strip():
            explicit_im_pub = intake_public_key_pem_str.encode("utf-8")
            parse_public_key_pem_bundle(explicit_im_pub)

        sp_pub: bytes | None = None
        raw_sp = recon.get("sql_proof")
        sp_sig: Any = None
        if isinstance(raw_sp, dict):
            sp_cert = raw_sp.get("certificate") if isinstance(raw_sp.get("certificate"), dict) else raw_sp
            sp_sig = sp_cert.get("signature") if isinstance(sp_cert, dict) else None
            if explicit_sql_pub is not None:
                sp_pub = explicit_sql_pub
            elif isinstance(sp_sig, dict) and sp_sig.get("key_id") == signer.key_id:
                sp_pub = signer.public_key_pem()
            elif default_sql_pub is not None and isinstance(sp_sig, dict):
                sp_pub = default_sql_pub
        elif explicit_sql_pub is not None:
            raise ValueError("sql_public_key_pem was supplied but ledger carries no embedded sql_proof")
        if require_verified_sql_proof:
            if not isinstance(raw_sp, dict) or not isinstance(sp_sig, dict) or sp_pub is None:
                raise ValueError(
                    "require_verified_sql_proof=True requires a signed ledger sql_proof and pinned sql_public_key_pem"
                )

        sa_pub: bytes | None = None
        raw_sa = recon.get("settlement_anchor")
        sa_sig: Any = None
        if isinstance(raw_sa, dict):
            sa_sig = raw_sa.get("signature")
            if explicit_sa_pub is not None:
                sa_pub = explicit_sa_pub
            elif isinstance(sa_sig, dict) and sa_sig.get("key_id") == signer.key_id:
                sa_pub = signer.public_key_pem()
            elif default_settle_pub is not None and isinstance(sa_sig, dict):
                sa_pub = default_settle_pub
        elif explicit_sa_pub is not None:
            raise ValueError("settlement_public_key_pem was supplied but ledger carries no embedded settlement_anchor")
        if require_verified_settlement_anchor:
            if not isinstance(raw_sa, dict) or not isinstance(sa_sig, dict) or sa_pub is None:
                raise ValueError(
                    "require_verified_settlement_anchor=True requires a signed ledger settlement_anchor "
                    "and pinned settlement_public_key_pem"
                )

        im_pub: bytes | None = None
        raw_im = recon.get("intake_mapping")
        im_sig: Any = None
        if isinstance(raw_im, dict):
            im_sig = raw_im.get("signature")
            if explicit_im_pub is not None:
                im_pub = explicit_im_pub
            elif isinstance(im_sig, dict) and im_sig.get("key_id") == signer.key_id:
                im_pub = signer.public_key_pem()
            elif default_intake_pub is not None and isinstance(im_sig, dict):
                im_pub = default_intake_pub
        elif explicit_im_pub is not None:
            raise ValueError("intake_public_key_pem was supplied but ledger carries no embedded intake_mapping")
        if require_verified_intake_mapping:
            if not isinstance(raw_im, dict) or not isinstance(im_sig, dict) or im_pub is None:
                raise ValueError(
                    "require_verified_intake_mapping=True requires a signed ledger intake_mapping "
                    "and pinned intake_public_key_pem"
                )

        parsed = CanonicalLedger.from_dict(
            raw_ledger,
            sql_public_key_pem=sp_pub,
            settlement_public_key_pem=sa_pub,
            intake_public_key_pem=im_pub,
        )
        return parsed, sp_pub, sa_pub, im_pub


def create_sidecar_app(
    *,
    compiler_signer: AnySigner | None = None,
    reviewer_signer: AnySigner | None = None,
    transparency_log: TransparencyLog | None = None,
    custodian_salts_dir: Path | None = None,
    sql_public_key_pem: bytes | None = None,
    settlement_public_key_pem: bytes | None = None,
    intake_public_key_pem: bytes | None = None,
    agent_trace_public_key_pem: bytes | None = None,
    api_token: str | None = None,
    max_request_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
    max_inspector_entries: int = 128,
    bundle_store_dir: Path | None = None,
    allowed_origins: Sequence[str] | None = None,
    allowed_mcp_hosts: Sequence[str] | None = None,
    witness: SCITTWitness | None = None,
    trusted_witness_log_keys: Mapping[str, bytes] | None = None,
    max_concurrent_compute: int | None = None,
    trust_root: InstitutionalTrustRoot | Mapping[str, Any] | Path | None = None,
    governance_root_public_key_pem: bytes | None = None,
) -> FastAPI:
    """Create the hardened argus-verify HTTP sidecar with Dual-Surface Inspector & zero-salt boundary."""
    signer: AnySigner = (
        compiler_signer
        or _load_kms_signer_from_env("ARGUS_SIGNING_KMS_URI")
        or _load_signer_from_env("ARGUS_SIGNING_KEY_PEM")
        or Ed25519Signer.generate()
    )
    default_reviewer_signer: AnySigner | None = reviewer_signer or _load_signer_from_env("ARGUS_REVIEWER_KEY_PEM")
    default_sql_pub: bytes | None = sql_public_key_pem or _load_public_key_pem_from_env("ARGUS_SQL_PUBLIC_KEY_PEM")
    default_settle_pub: bytes | None = settlement_public_key_pem or _load_public_key_pem_from_env(
        "ARGUS_SETTLEMENT_PUBLIC_KEY_PEM"
    )
    default_intake_pub: bytes | None = intake_public_key_pem or _load_public_key_pem_from_env(
        "ARGUS_INTAKE_PUBLIC_KEY_PEM"
    )
    default_trace_pub: bytes | None = agent_trace_public_key_pem or _load_public_key_pem_from_env(
        "ARGUS_AGENT_TRACE_PUBLIC_KEY_PEM"
    )
    default_gov_root_pub: bytes | None = governance_root_public_key_pem or _load_public_key_pem_from_env(
        "ARGUS_GOVERNANCE_ROOT_PUBLIC_KEY_PEM"
    )
    env_tr_path = os.environ.get("ARGUS_TRUST_ROOT_PATH", "").strip()
    raw_default_tr: Any = trust_root if trust_root is not None else (Path(env_tr_path) if env_tr_path else None)
    default_trust_root_obj: InstitutionalTrustRoot | None = load_optional_trust_root(
        raw_default_tr,
        verify=True,
    )
    if default_trust_root_obj is not None and default_gov_root_pub is not None:
        ok_dtr, dtr_errs = verify_institutional_trust_root(
            default_trust_root_obj,
            governance_root_public_key_pem=default_gov_root_pub,
            require_root_key_if_signed=True,
        )
        if not ok_dtr:
            raise ValueError(f"Configured InstitutionalTrustRoot failed governance signature check: {'; '.join(dtr_errs)}")
    if default_sql_pub is not None:
        parse_public_key_pem_bundle(default_sql_pub)
    if default_settle_pub is not None:
        parse_public_key_pem_bundle(default_settle_pub)
    if default_intake_pub is not None:
        parse_public_key_pem_bundle(default_intake_pub)
    if default_trace_pub is not None:
        parse_public_key_pem_bundle(default_trace_pub)
    if transparency_log is not None:
        tlog = transparency_log
    else:
        log_signer: AnySigner = (
            _load_kms_signer_from_env("ARGUS_LOG_KMS_URI")
            or _load_signer_from_env("ARGUS_LOG_KEY_PEM")
            or (compiler_signer if compiler_signer is not None else None)
            or _load_kms_signer_from_env("ARGUS_SIGNING_KMS_URI")
            or _load_signer_from_env("ARGUS_SIGNING_KEY_PEM")
            or Ed25519Signer.generate()
        )
        log_store_path = os.environ.get("ARGUS_LOG_STORE_PATH", "").strip()
        store: LogStore = JsonlFileLogStore(Path(log_store_path)) if log_store_path else MemoryLogStore()
        log_id = os.environ.get("ARGUS_LOG_ID", "").strip() or "argus-sidecar-log"
        tlog = TransparencyLog(log_id, log_signer, store=store)

    env_salts_dir = os.environ.get("ARGUS_CUSTODIAN_SALTS_DIR", "").strip()
    salts_sink_dir: Path | None = custodian_salts_dir or (Path(env_salts_dir) if env_salts_dir else None)

    effective_token: str | None
    if api_token is not None:
        effective_token = api_token.strip() or None
    else:
        env_tok = os.environ.get("ARGUS_API_TOKEN", "").strip()
        effective_token = env_tok or None

    env_bundle_dir = os.environ.get("ARGUS_BUNDLE_STORE_DIR", "").strip()
    effective_bundle_dir: Path | None = bundle_store_dir or (Path(env_bundle_dir) if env_bundle_dir else None)

    env_max_entries = os.environ.get("ARGUS_INSPECTOR_MAX_ENTRIES", "").strip()
    effective_max_entries = max_inspector_entries
    if env_max_entries.isdigit() and int(env_max_entries) >= 1:
        effective_max_entries = int(env_max_entries)

    inspector_store = InspectorBundleStore(
        max_entries=effective_max_entries,
        bundle_store_dir=effective_bundle_dir,
        compiler_public_key_pem=signer.public_key_pem(),
        reviewer_public_key_pem=(
            default_reviewer_signer.public_key_pem() if default_reviewer_signer is not None else None
        ),
        log_public_key_pem=tlog.signer.public_key_pem(),
        sql_public_key_pem=default_sql_pub or signer.public_key_pem(),
        settlement_public_key_pem=default_settle_pub or signer.public_key_pem(),
        intake_public_key_pem=default_intake_pub or signer.public_key_pem(),
        agent_trace_public_key_pem=default_trace_pub,
    )

    env_max_compute = os.environ.get("ARGUS_MAX_CONCURRENT_COMPUTE", "").strip()
    eff_max_compute = (
        int(max_concurrent_compute)
        if max_concurrent_compute is not None
        else (int(env_max_compute) if env_max_compute.isdigit() and int(env_max_compute) >= 1 else DEFAULT_MAX_CONCURRENT_COMPUTE)
    )

    app = FastAPI(
        title="argus-verify Verification Sidecar",
        description=(
            "Stateless Proof-Carrying AML Investigation, Counterfactual Auto-Disposition, "
            "Z3 Formal Bank Policy SMT Verification, IETF SCITT Transparency, "
            "FDIC Part 375 FBO Reconciliation, FinCEN SAR XML 2.0 & Dual-Surface Glass Proof Inspector API"
        ),
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json",
    )
    telemetry = _RuntimeTelemetry()
    env_origins = [x.strip() for x in os.environ.get("ARGUS_ALLOWED_ORIGINS", "").split(",") if x.strip()]
    env_hosts = [x.strip() for x in os.environ.get("ARGUS_ALLOWED_HOSTS", "").split(",") if x.strip()]
    app.add_middleware(
        _HardenedSidecarASGIMiddleware,
        max_body_bytes=max_request_body_bytes,
        api_token=effective_token,
        allowed_origins=list(allowed_origins) if allowed_origins is not None else env_origins,
        allowed_mcp_hosts=list(allowed_mcp_hosts) if allowed_mcp_hosts is not None else env_hosts,
        telemetry=telemetry,
        max_concurrent_compute=eff_max_compute,
    )

    @app.exception_handler(HTTPException)
    async def _structured_http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        req_id = str(getattr(request.state, "request_id", "") or uuid.uuid4().hex)
        if isinstance(exc.detail, Mapping) and exc.detail.get("error"):
            err_code = str(exc.detail["error"])
        else:
            err_code = f"HTTP_{exc.status_code}"
        request.state.error_code = err_code
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "error_code": err_code, "request_id": req_id},
            headers=exc.headers,
        )

    @app.exception_handler(Exception)
    async def _structured_unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = str(getattr(request.state, "request_id", "") or uuid.uuid4().hex)
        if isinstance(exc, KMSError):
            status_code = 503
            err_code = "KMS_DEPENDENCY_ERROR"
            detail = "External KMS/HSM signing dependency failed (details scrubbed for 31 U.S.C. 5318(g)(2) safety)"
        elif isinstance(exc, TransparencyError):
            status_code = 503
            err_code = "TRANSPARENCY_LOG_ERROR"
            detail = "SCITT transparency log persistence or integrity error (inspect /health and log store)"
        else:
            status_code = 500
            err_code = "INTERNAL_SERVER_ERROR"
            detail = "Internal verification error (scrubbed for 31 U.S.C. 5318(g)(2) safety)"
        request.state.error_code = err_code
        err_headers = {k: v for k, v in SECURITY_RESPONSE_HEADERS}
        err_headers["X-Request-ID"] = req_id
        return JSONResponse(
            status_code=status_code,
            content={"detail": detail, "error_code": err_code, "request_id": req_id},
            headers=err_headers,
        )

    app.state.compiler_signer = signer
    app.state.reviewer_signer = default_reviewer_signer
    app.state.transparency_log = tlog
    app.state.inspector_store = inspector_store
    app.state.telemetry = telemetry

    if witness is not None:
        active_witness = witness
    else:
        witness_signer: AnySigner = (
            _load_kms_signer_from_env("ARGUS_WITNESS_KMS_URI")
            or _load_signer_from_env("ARGUS_WITNESS_KEY_PEM")
            or Ed25519Signer.generate()
        )
        forbidden_witness_spki = _pem_spki_components(signer.public_key_pem()) | _pem_spki_components(
            tlog.signer.public_key_pem()
        )
        if _pem_spki_components(witness_signer.public_key_pem()) & forbidden_witness_spki:
            witness_signer = Ed25519Signer.generate()
        active_witness = SCITTWitness(f"sidecar-witness-{witness_signer.key_id}", witness_signer)
    witness_log_keys: dict[str, bytes] = {tlog.log_id: tlog.signer.public_key_pem()}
    if trusted_witness_log_keys is not None:
        for lid, lpub in trusted_witness_log_keys.items():
            witness_log_keys[str(lid)] = bytes(lpub)
    app.state.witness = active_witness
    app.state.trusted_witness_log_keys = witness_log_keys

    mcp_firewall = ArgusMCPServer(signer=signer, transparency_log=tlog, allow_filesystem_paths=False)
    idempotency_journal = _IdempotencyJournal(journal_dir=effective_bundle_dir)
    vault_manager_obj = CustodianVaultManager(salts_sink_dir) if salts_sink_dir is not None else None
    rt = _SidecarRuntime(
        app=app,
        signer=signer,
        default_reviewer_signer=default_reviewer_signer,
        tlog=tlog,
        salts_sink_dir=salts_sink_dir,
        default_sql_pub=default_sql_pub,
        default_settle_pub=default_settle_pub,
        default_intake_pub=default_intake_pub,
        default_trace_pub=default_trace_pub,
        inspector_store=inspector_store,
        active_witness=active_witness,
        witness_log_keys=witness_log_keys,
        mcp_firewall=mcp_firewall,
        default_trust_root=default_trust_root_obj,
        governance_root_public_key_pem=default_gov_root_pub,
        vault_manager=vault_manager_obj,
        telemetry=telemetry,
        idempotency=idempotency_journal,
    )
    _register_discovery_and_inspector_routes(rt)
    _register_core_verify_and_compile_routes(rt)
    _register_approval_and_bundle_routes(rt)
    _register_federation_and_interbank_routes(rt)
    _register_cohort_and_governance_routes(rt)
    telemetry.register_static_paths(
        [
            str(getattr(route, "path", ""))
            for route in app.routes
            if isinstance(getattr(route, "path", None), str)
        ]
    )
    return app


def _register_discovery_and_inspector_routes(rt: _SidecarRuntime) -> None:
    app = rt.app
    signer = rt.signer
    tlog = rt.tlog
    inspector_store = rt.inspector_store

    @app.get("/", response_model=None)
    def index(request: Request) -> Response:
        chosen = negotiate_representation(
            request.headers.get("accept"),
            supported=("application/json", "text/html", "text/markdown"),
            default="application/json",
        )
        if chosen == "text/html":
            entries = inspector_store.list_index_entries()
            html_body = render_inspector_overview_html(entries)
            return HTMLResponse(content=html_body, headers={"Vary": "Accept"})
        if chosen == "text/markdown":
            entries = inspector_store.list_index_entries()
            return _markdown_response(render_inspector_overview_markdown(entries))
        return JSONResponse(content=rt.root_json_payload(), headers={"Vary": "Accept"})

    @app.get("/docs", response_class=HTMLResponse, include_in_schema=False)
    def airgapped_docs() -> HTMLResponse:
        return HTMLResponse(content=render_openapi_docs_html(app.openapi()))

    @app.get("/llms.txt", response_model=None, include_in_schema=False)
    def llms_txt_endpoint() -> Response:
        return _markdown_response(render_llms_txt())

    @app.get("/health")
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return rt.health_payload()

    @app.get("/v1/telemetry/runtime")
    def runtime_telemetry_endpoint() -> dict[str, Any]:
        """Return bounded zero-PII 3 a.m. operational runtime telemetry (31 U.S.C. § 5318(g)(2) safe)."""
        return rt.telemetry.snapshot()

    @app.get("/inspector/assets/inspector.css", include_in_schema=False)
    def inspector_css_asset() -> Response:
        return Response(content=load_inspector_asset_text("inspector.css"), media_type="text/css; charset=utf-8")

    @app.get("/inspector/assets/inspector.js", include_in_schema=False)
    def inspector_js_asset() -> Response:
        return Response(content=load_inspector_asset_text("inspector.js"), media_type="text/javascript; charset=utf-8")

    @app.get("/inspector", response_model=None)
    def inspector_overview(request: Request) -> Response:
        entries = inspector_store.list_index_entries()
        chosen = negotiate_representation(
            request.headers.get("accept"),
            supported=("text/html", "text/markdown", "application/json"),
            default="text/html",
        )
        if chosen == "text/markdown":
            return _markdown_response(render_inspector_overview_markdown(entries))
        if chosen == "application/json":
            return JSONResponse(content={"entries": entries}, headers={"Vary": "Accept"})
        return HTMLResponse(content=render_inspector_overview_html(entries), headers={"Vary": "Accept"})

    @app.get("/inspector/canary/md", response_model=None)
    def inspector_canary_markdown_endpoint() -> Response:
        rep = rt.get_canary_evaluation()
        return _markdown_response(render_canary_workpaper_markdown(rep))

    @app.get("/inspector/canary", response_model=None)
    def inspector_canary_endpoint(request: Request) -> Response:
        rep = rt.get_canary_evaluation()
        chosen = negotiate_representation(
            request.headers.get("accept"),
            supported=("text/html", "text/markdown", "application/json"),
            default="text/html",
        )
        if chosen == "text/markdown":
            return _markdown_response(render_canary_workpaper_markdown(rep))
        if chosen == "application/json":
            return JSONResponse(content=rep.to_dict(), headers={"Vary": "Accept"})
        return HTMLResponse(
            content=render_canary_workpaper_html(rep, md_href="/inspector/canary/md"),
            headers={"Vary": "Accept"},
        )

    @app.get("/inspector/replay/{report_id}/md", response_model=None)
    def inspector_replay_markdown_endpoint(report_id: str) -> Response:
        try:
            entry = rt.get_replay_workpaper(report_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if entry is None:
            raise HTTPException(status_code=404, detail=f"Replay/BTL workpaper not found: {report_id}")
        rep_obj, _ = entry
        return _markdown_response(render_replay_workpaper_markdown(rep_obj))

    @app.get("/inspector/replay/{report_id}", response_model=None)
    def inspector_replay_html_endpoint(report_id: str, request: Request) -> Response:
        try:
            entry = rt.get_replay_workpaper(report_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if entry is None:
            raise HTTPException(status_code=404, detail=f"Replay/BTL workpaper not found: {report_id}")
        rep_obj, pub_pem = entry
        chosen = negotiate_representation(
            request.headers.get("accept"),
            supported=("text/html", "text/markdown", "application/json"),
            default="text/html",
        )
        if chosen == "text/markdown":
            return _markdown_response(render_replay_workpaper_markdown(rep_obj))
        if chosen == "application/json":
            return JSONResponse(content=rep_obj.to_dict(), headers={"Vary": "Accept"})
        html_doc = render_replay_workpaper_html(
            rep_obj,
            signer_public_key_pem=pub_pem,
            md_href=f"/inspector/replay/{report_id}/md",
        )
        return HTMLResponse(content=html_doc, headers={"Vary": "Accept"})

    @app.get("/inspector/{target_id}/md", response_model=None)
    def inspector_markdown_endpoint(target_id: str) -> Response:
        try:
            vm = inspector_store.resolve_view_model(target_id)
        except (BundleStoreSecurityError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if vm is None:
            raise HTTPException(status_code=404, detail=f"Proof bundle not found: {target_id}")
        return _markdown_response(render_inspector_markdown(vm))

    @app.get("/inspector/{target_id}", response_model=None)
    def inspector_html_or_negotiated_endpoint(target_id: str, request: Request) -> Response:
        try:
            vm = inspector_store.resolve_view_model(target_id)
        except (BundleStoreSecurityError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if vm is None:
            raise HTTPException(status_code=404, detail=f"Proof bundle not found: {target_id}")

        chosen = negotiate_representation(
            request.headers.get("accept"),
            supported=("text/html", "text/markdown", "application/json"),
            default="text/html",
        )
        if chosen == "text/markdown":
            return _markdown_response(render_inspector_markdown(vm))
        if chosen == "application/json":
            return JSONResponse(content=vm.to_public_dict(), headers={"Vary": "Accept"})
        html_doc = render_inspector_html(vm, md_href=f"/inspector/{target_id}/md")
        return HTMLResponse(content=html_doc, headers={"Vary": "Accept"})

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


def _register_core_verify_and_compile_routes(rt: _SidecarRuntime) -> None:
    app = rt.app
    signer = rt.signer
    default_trace_pub = rt.default_trace_pub

    @app.post("/v1/policy/check")
    def policy_check_endpoint(req: PolicyCheckRequest) -> dict[str, Any]:
        """Formally audit a BankPolicyPack or raw JSON/YAML/CSV SOP via Z3 SMT (+ optional baseline diff)."""
        try:
            pack = coerce_policy_pack(
                policy_pack=req.policy_pack,
                sop_source=req.sop_source,
                sop_format=req.sop_format,
                require_smt_audit=False,
            )
            if pack is None:
                raise ValueError("Provide either 'policy_pack' or 'sop_source'")
            baseline = coerce_policy_pack(
                policy_pack=req.baseline_policy_pack,
                sop_source=req.baseline_sop_source,
                sop_format=req.baseline_sop_format,
                require_smt_audit=False,
            )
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

    @app.post("/v1/claim-ir/compile")
    def claim_ir_compile_endpoint(req: ClaimIRCompileRequest) -> dict[str, Any]:
        """Compile a structural ClaimIRSubmission or ClaimIR deterministically against a pinned ledger."""
        try:
            ledger = CanonicalLedger.from_dict(req.ledger)
            proposal = coerce_surface_proposal(ledger, claim_ir_input=req.claim_ir)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ClaimIR compilation payload: {exc}") from None
        out: dict[str, Any] = {
            "ingestion_contract": proposal.ingestion_contract,
            "proposal": proposal.model_dump(mode="json"),
            "claim_ir_proof": proposal.claim_ir_proof.model_dump(mode="json") if proposal.claim_ir_proof else None,
            "span_proofs": list(proposal.span_proofs),
        }
        if req.include_schema:
            out["json_schema"] = build_claim_ir_json_schema()
        return out

    @app.post("/v1/settlement/prove")
    def settlement_prove_endpoint(req: SettlementProveRequest) -> dict[str, Any]:
        """Prove upstream 4-way settlement completeness (ISO 20022 camt.053/pacs.008/pacs.004/camt.056/camt.029/pacs.002, Fedwire IMAD, EVM MPT)."""
        try:
            ledger, _, _, _ = rt.parse_ledger(req.ledger)
            camt_list = [parse_iso20022_camt053(req.camt053_xml.encode("utf-8"))] if req.camt053_xml else []
            pacs008_list = [parse_iso20022_pacs008(req.pacs008_xml.encode("utf-8"))] if req.pacs008_xml else []
            pacs004_list = [parse_iso20022_pacs004(req.pacs004_xml.encode("utf-8"))] if req.pacs004_xml else []
            camt056_list = [parse_iso20022_camt056(req.camt056_xml.encode("utf-8"))] if req.camt056_xml else []
            camt029_list = [parse_iso20022_camt029(req.camt029_xml.encode("utf-8"))] if req.camt029_xml else []
            pacs002_list = [parse_iso20022_pacs002(req.pacs002_xml.encode("utf-8"))] if req.pacs002_xml else []
            fw_windows = [
                FedwireSequenceWindow(
                    cycle_date_yyyymmdd=str(w["cycle_date_yyyymmdd"]),
                    endpoint_id=str(w["endpoint_id"]),
                    start_seq=int(w["start_seq"]),
                    end_seq=int(w["end_seq"]),
                )
                for w in req.fedwire_expected_windows
            ]
            evm_pairs: list[tuple[EvmBlockAnchor, EvmReceiptInclusionProof]] = []
            for item in req.evm_anchors:
                blk = item["block_anchor"]
                prf = item["receipt_proof"]
                raw_log_idx = prf.get("log_index")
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
                        log_index=int(raw_log_idx) if raw_log_idx is not None else None,
                        expected_from_address=(
                            str(prf["expected_from_address"]) if prf.get("expected_from_address") else None
                        ),
                        expected_to_address=(
                            str(prf["expected_to_address"]) if prf.get("expected_to_address") else None
                        ),
                    ),
                ))
            cert = prove_upstream_settlement_completeness(
                ledger,
                camt053_statements=camt_list,
                pacs008_ledgers=pacs008_list,
                pacs004_batches=pacs004_list,
                camt056_batches=camt056_list,
                camt029_batches=camt029_list,
                pacs002_batches=pacs002_list,
                fedwire_imads=req.fedwire_imads,
                fedwire_expected_windows=fw_windows,
                evm_anchors=evm_pairs,
                max_clock_skew_seconds=req.max_clock_skew_seconds,
                require_no_unanchored_ledger_rows=req.require_no_unanchored_ledger_rows,
                check_relationship_valid_from=req.check_relationship_valid_from,
                signer=signer if req.sign else None,
            )
            return cert.to_dict()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid settlement anchor payload: {exc}") from None

    @app.get("/v1/telemetry/canary")
    def canary_telemetry_endpoint() -> dict[str, Any]:
        """Execute the deterministic 80-case Benign Messy KYC + Paired Adversarial Canary Gate."""
        return dict(rt.get_canary_evaluation().to_dict())

    @app.post("/v1/verify")
    def verify_endpoint(req: VerifyRequest) -> dict[str, Any]:
        from .claim_ir import ClearanceRefutedError, compile_faq4_no_sar_clearance

        try:
            load_optional_trust_root(req.trust_root, verify=True)
            ledger, _, _, _ = rt.parse_ledger(
                req.ledger,
                sql_public_key_pem_str=req.sql_public_key_pem,
                settlement_public_key_pem_str=req.settlement_public_key_pem,
                intake_public_key_pem_str=req.intake_public_key_pem,
                require_verified_sql_proof=req.require_verified_sql_proof,
                require_verified_settlement_anchor=req.require_verified_settlement_anchor,
                require_verified_intake_mapping=req.require_verified_intake_mapping,
            )
            pack = coerce_policy_pack(policy_pack=req.policy_pack)
            smt_cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms) if pack is not None else None
            trace_pub = req.agent_trace_public_key_pem.encode("utf-8") if req.agent_trace_public_key_pem else default_trace_pub
            if req.auto_clear_no_sar:
                if not req.case_id or not req.subject_id:
                    raise ValueError("auto_clear_no_sar=True requires case_id and subject_id")
                try:
                    prop_c, res = compile_faq4_no_sar_clearance(
                        req.case_id,
                        req.subject_id,
                        ledger,
                        policy_pack=pack,
                        smt_config=smt_cfg,
                        allow_exact_policy_fallback=True,
                        agent_trace=req.agent_trace,
                        agent_trace_public_key_pem=trace_pub,
                        knowledge_cutoff_utc=req.knowledge_cutoff_utc,
                    )
                    out_c = res.to_dict()
                    out_c["faq4_auto_cleared"] = True
                    out_c["compiled_proposal"] = prop_c.model_dump(mode="json")
                    return out_c
                except ClearanceRefutedError as exc:
                    out_ref = exc.verification_result.to_dict()
                    out_ref["faq4_auto_cleared"] = False
                    return out_ref
            proposal = coerce_surface_proposal(ledger, proposal_input=req.proposal, claim_ir_input=req.claim_ir)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ledger, proposal, ClaimIR, or policy pack schema: {exc}") from None
        pol = VerificationPolicy(
            strict_narrative_audit=req.strict_narrative_audit,
            strict_geography_audit=req.strict_geography_audit,
            require_structural_claim_ir=req.require_structural_claim_ir,
            bank_policy_pack=pack,
            smt_config=smt_cfg,
            allow_exact_policy_fallback=req.allow_exact_policy_fallback,
            knowledge_cutoff_utc=req.knowledge_cutoff_utc,
            agent_trace=req.agent_trace,
            agent_trace_public_key_pem=trace_pub,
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
            load_optional_trust_root(req.trust_root, verify=True)
            ledger, _, _, _ = rt.parse_ledger(
                req.ledger,
                sql_public_key_pem_str=req.sql_public_key_pem,
                settlement_public_key_pem_str=req.settlement_public_key_pem,
                intake_public_key_pem_str=req.intake_public_key_pem,
                require_verified_sql_proof=req.require_verified_sql_proof,
                require_verified_settlement_anchor=req.require_verified_settlement_anchor,
                require_verified_intake_mapping=req.require_verified_intake_mapping,
            )
            proposal = coerce_surface_proposal(ledger, proposal_input=req.proposal, claim_ir_input=req.claim_ir)
            pack = coerce_policy_pack(policy_pack=req.policy_pack)
            smt_cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms) if pack is not None else None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ledger, proposal, ClaimIR, or policy pack schema: {exc}") from None
        trace_pub_disp = req.agent_trace_public_key_pem.encode("utf-8") if req.agent_trace_public_key_pem else default_trace_pub
        pol = VerificationPolicy(
            strict_narrative_audit=req.strict_narrative_audit,
            strict_geography_audit=req.strict_geography_audit,
            require_structural_claim_ir=req.require_structural_claim_ir,
            bank_policy_pack=pack,
            smt_config=smt_cfg,
            allow_exact_policy_fallback=req.allow_exact_policy_fallback,
            knowledge_cutoff_utc=req.knowledge_cutoff_utc,
            agent_trace=req.agent_trace,
            agent_trace_public_key_pem=trace_pub_disp,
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
    def compile_endpoint(req: CompileRequest, request: Request, response: Response) -> dict[str, Any]:
        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key"})
        if idem_key is not None and not _IDEMPOTENCY_KEY_RE.fullmatch(idem_key):
            raise HTTPException(
                status_code=400,
                detail="Invalid Idempotency-Key format (must match ^[A-Za-z0-9._:-]{1,128}$)",
            )
        req_digest_idem = (
            canonical_digest({"endpoint": "POST /v1/compile", "payload": req_dict_for_idem})
            if idem_key is not None
            else None
        )
        scope = f"idem:POST /v1/compile:{idem_key}" if idem_key is not None else None
        with (
            rt.idempotency.key_lock(scope) if scope is not None else contextlib.nullcontext(),
            rt.idempotency.cross_process_scope_lock(scope) if scope is not None else contextlib.nullcontext(),
        ):
            was_recovery = False
            if idem_key is not None and req_digest_idem is not None:
                cached = rt.idempotency.lookup_or_none(
                    endpoint="POST /v1/compile",
                    key=idem_key,
                    req_digest=req_digest_idem,
                    response_obj=response,
                    telemetry=rt.telemetry,
                )
                if cached is not None:
                    return cached
                was_recovery = rt.idempotency.record_prepare(
                    endpoint="POST /v1/compile",
                    key=idem_key,
                    req_digest=req_digest_idem,
                    telemetry=rt.telemetry,
                )
            bundle, recovered_vault = _compile_sidecar_bundle(
                rt,
                req,
                idempotency_key=idem_key,
                request_digest=req_digest_idem,
            )
            result = _build_compile_http_response(bundle, signer.key_id)
            if idem_key is not None and req_digest_idem is not None:
                rt.idempotency.commit_entry(
                    endpoint="POST /v1/compile",
                    key=idem_key,
                    req_digest=req_digest_idem,
                    result=result,
                )
                if was_recovery or recovered_vault:
                    rt.telemetry.record_idempotent_crash_recovery()
            return result


def _compile_sidecar_bundle(
    rt: _SidecarRuntime,
    req: CompileRequest,
    *,
    idempotency_key: str | None = None,
    request_digest: str | None = None,
) -> tuple[Any, bool]:
    signer = rt.signer
    tlog = rt.tlog
    salts_sink_dir = rt.salts_sink_dir
    inspector_store = rt.inspector_store
    default_trace_pub = rt.default_trace_pub
    try:
        load_optional_trust_root(req.trust_root, verify=True)
        ledger, verified_sql_pub, verified_settle_pub, verified_intake_pub = rt.parse_ledger(
            req.ledger,
            sql_public_key_pem_str=req.sql_public_key_pem,
            settlement_public_key_pem_str=req.settlement_public_key_pem,
            intake_public_key_pem_str=req.intake_public_key_pem,
            require_verified_sql_proof=req.require_verified_sql_proof,
            require_verified_settlement_anchor=req.require_verified_settlement_anchor,
            require_verified_intake_mapping=req.require_verified_intake_mapping,
        )
        inst = FilingInstitutionConfig(**req.institution) if req.institution else None
        pack = coerce_policy_pack(policy_pack=req.policy_pack)
        smt_cfg = SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms) if pack is not None else None
        trace_pub_comp = req.agent_trace_public_key_pem.encode("utf-8") if req.agent_trace_public_key_pem else default_trace_pub
        if req.auto_clear_no_sar:
            from .claim_ir import ClearanceRefutedError, compile_faq4_no_sar_clearance

            if not req.case_id or not req.subject_id:
                raise ValueError("auto_clear_no_sar=True requires case_id and subject_id")
            try:
                proposal, _ = compile_faq4_no_sar_clearance(
                    req.case_id,
                    req.subject_id,
                    ledger,
                    policy_pack=pack,
                    smt_config=smt_cfg,
                    allow_exact_policy_fallback=True,
                    agent_trace=req.agent_trace,
                    agent_trace_public_key_pem=trace_pub_comp,
                    knowledge_cutoff_utc=req.knowledge_cutoff_utc,
                )
            except ClearanceRefutedError as exc:
                raise VerificationFailedError(exc.verification_result) from None
        else:
            proposal = coerce_surface_proposal(ledger, proposal_input=req.proposal, claim_ir_input=req.claim_ir)
    except VerificationFailedError as exc:
        raise HTTPException(
            status_code=422,
            detail={
                "error": "VERIFICATION_FAILED",
                "verification": exc.result.to_dict(),
            },
        ) from None
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid compile input: {exc}") from None

    pol = (
        VerificationPolicy(
            require_structural_claim_ir=req.require_structural_claim_ir,
            bank_policy_pack=pack,
            smt_config=smt_cfg,
            allow_exact_policy_fallback=(req.allow_exact_policy_fallback or req.auto_clear_no_sar),
            knowledge_cutoff_utc=req.knowledge_cutoff_utc,
            agent_trace=req.agent_trace,
            agent_trace_public_key_pem=trace_pub_comp,
        )
        if (
            pack is not None
            or req.knowledge_cutoff_utc is not None
            or req.require_structural_claim_ir
            or req.agent_trace is not None
        )
        else None
    )
    recovered_existing_vault_salts = False
    try:
        def _persist_enclave_salts(bid: str, sb: bytes) -> None:
            assert salts_sink_dir is not None
            _write_custodian_salts_atomic(salts_sink_dir, bid, sb)
            if rt.vault_manager is not None:
                rt.vault_manager.seal_salts(bid, sb, sealed_at_utc=req.compiled_at_utc)

        idem_salt_seed: bytes | None = None
        if idempotency_key is not None and request_digest is not None and salts_sink_dir is not None:
            enclave_secret = _load_or_create_enclave_salt_secret(salts_sink_dir)
            idem_salt_seed = derive_enclave_idempotency_salt_seed(
                enclave_secret,
                endpoint="POST /v1/compile",
                idempotency_key=idempotency_key,
                request_digest=request_digest,
            )

        def _recover_enclave_salts(bid: str, sd_claims: Mapping[str, Any]) -> dict[str, str] | None:
            nonlocal recovered_existing_vault_salts
            assert salts_sink_dir is not None
            found = _recover_matching_vault_salts(salts_sink_dir, bid, sd_claims)
            if found is not None:
                recovered_existing_vault_salts = True
            return found

        is_idempotent_req = idempotency_key is not None and request_digest is not None
        bundle = compile_signed_bundle(
            proposal,
            ledger,
            signer,
            policy=pol,
            include_fincen_xml=req.include_fincen_xml,
            institution=inst,
            transparency_log=tlog if req.log_to_scitt else None,
            compiled_at_utc=req.compiled_at_utc,
            on_salts_sealed=_persist_enclave_salts if salts_sink_dir is not None else None,
            salt_seed=idem_salt_seed,
            salt_recovery_provider=(
                _recover_enclave_salts if (is_idempotent_req and salts_sink_dir is not None) else None
            ),
            deduplicate_scitt_leaf=is_idempotent_req,
        )
    except CustodianSaltConflictError as exc:
        raise HTTPException(
            status_code=409,
            detail={"error": "CUSTODIAN_SALT_CONFLICT", "message": str(exc)},
        ) from None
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

    inspector_store.put_compiled_bundle(
        bundle,
        compiler_public_key_pem=signer.public_key_pem(),
        log_public_key_pem=tlog.signer.public_key_pem() if req.log_to_scitt else None,
        sql_public_key_pem=verified_sql_pub,
        settlement_public_key_pem=verified_settle_pub,
        intake_public_key_pem=verified_intake_pub,
        agent_trace_public_key_pem=trace_pub_comp if req.agent_trace is not None else None,
    )
    return bundle, recovered_existing_vault_salts


def _build_compile_http_response(bundle: Any, compiler_key_id: str) -> dict[str, Any]:
    if True:
        # 31 U.S.C. § 5318(g)(2) tipping-off boundary: NEVER return raw 256-bit salts over HTTP.
        return {
            "bundle_id": bundle.bundle_id,
            "inspector_url": f"/inspector/{bundle.bundle_id}",
            "inspector_md_url": f"/inspector/{bundle.bundle_id}/md",
            "disposition": bundle.disposition,
            "classification": bundle.classification,
            "payload_digest": bundle.payload_digest,
            "ledger_digest": bundle.ledger_digest,
            "policy_digest": bundle.policy_digest,
            "field_merkle_root": bundle.field_merkle_root,
            "compiler_key_id": compiler_key_id,
            "verification": bundle.verification.to_dict(),
            "audit_receipt": bundle.audit_receipt,
            "signatures": bundle.signatures,
            "scitt_inclusion_proof": bundle.scitt_inclusion_proof.to_dict() if bundle.scitt_inclusion_proof else None,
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
            "policy_pack_b64": (
                base64.b64encode(bundle.policy_pack_bytes).decode("ascii")
                if bundle.policy_pack_bytes is not None
                else None
            ),
            "narrative_b64": base64.b64encode(bundle.narrative_bytes).decode("ascii"),
            "manifest_b64": base64.b64encode(bundle.manifest_bytes).decode("ascii"),
            "signatures_b64": base64.b64encode(bundle.signatures_bytes).decode("ascii"),
            "audit_receipt_b64": base64.b64encode(bundle.audit_receipt_bytes).decode("ascii"),
            "fincen_xml_b64": base64.b64encode(bundle.fincen_xml_bytes).decode("ascii") if bundle.fincen_xml_bytes else None,
        }

@dataclass(frozen=True)
class _LoadedApprovalSource:
    src_artifact: SealedInspectorArtifact | None
    narrative_bytes: bytes
    manifest_bytes: bytes
    signatures_bytes: bytes
    fincen_xml_bytes: bytes | None
    audit_receipt_bytes: bytes | None
    scitt_receipt_bytes: bytes | None
    scitt_cose_bytes: bytes | None
    scitt_statement_bytes: bytes | None
    scitt_quorum_bytes: bytes | None
    policy_pack_bytes: bytes | None
    src_bundle_id: str
    src_case_id: str
    src_rev: int
    case_hdr: dict[str, Any]
    sigs_obj: dict[str, Any]
    eff_comp_pub: bytes
    eff_log_pub: bytes | None
    eff_sql_pub: bytes | None
    eff_settle_pub: bytes | None
    eff_intake_pub: bytes | None
    eff_trace_pub: bytes | None
    trust_root_obj: InstitutionalTrustRoot | None


def _load_approval_source(rt: _SidecarRuntime, req: ApproveBundleRequest) -> _LoadedApprovalSource:
    has_raw_bundle = any(
        x is not None for x in (req.narrative_b64, req.manifest_b64, req.signatures_b64)
    )
    if bool(req.bundle_id) == has_raw_bundle:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'bundle_id' (indexed in sidecar) or raw ('narrative_b64', 'manifest_b64', 'signatures_b64'), not both",
        )

    src_artifact: SealedInspectorArtifact | None = None
    if req.bundle_id is not None:
        try:
            src_artifact = rt.inspector_store.get_artifact(req.bundle_id)
        except (BundleStoreSecurityError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if src_artifact is None:
            raise HTTPException(status_code=404, detail=f"Proof bundle not found: {req.bundle_id}")
        narrative_bytes = src_artifact.narrative_bytes
        manifest_bytes = src_artifact.manifest_bytes
        signatures_bytes = src_artifact.signatures_bytes
        fincen_xml_bytes = src_artifact.fincen_xml_bytes
        audit_receipt_bytes = src_artifact.audit_receipt_bytes
        scitt_receipt_bytes = src_artifact.scitt_receipt_bytes
        scitt_cose_bytes = src_artifact.scitt_cose_bytes
        scitt_statement_bytes = src_artifact.scitt_statement_bytes
        scitt_quorum_bytes = (
            base64.b64decode(req.scitt_quorum_b64)
            if req.scitt_quorum_b64
            else src_artifact.scitt_quorum_bytes
        )
        policy_pack_bytes = src_artifact.policy_pack_bytes
        eff_comp_pub = (
            req.compiler_public_key_pem.encode("utf-8")
            if req.compiler_public_key_pem
            else (src_artifact.compiler_public_key_pem or rt.signer.public_key_pem())
        )
        eff_log_pub = src_artifact.log_public_key_pem or (
            rt.tlog.signer.public_key_pem()
            if (scitt_receipt_bytes or scitt_cose_bytes or scitt_statement_bytes)
            else None
        )
        eff_sql_pub = (
            req.sql_public_key_pem.encode("utf-8")
            if req.sql_public_key_pem
            else src_artifact.sql_public_key_pem
        )
        eff_settle_pub = (
            req.settlement_public_key_pem.encode("utf-8")
            if req.settlement_public_key_pem
            else src_artifact.settlement_public_key_pem
        )
        eff_intake_pub = (
            req.intake_public_key_pem.encode("utf-8")
            if req.intake_public_key_pem
            else src_artifact.intake_public_key_pem
        )
        eff_trace_pub = (
            req.agent_trace_public_key_pem.encode("utf-8")
            if req.agent_trace_public_key_pem
            else src_artifact.agent_trace_public_key_pem
        )
    else:
        if not (req.narrative_b64 and req.manifest_b64 and req.signatures_b64):
            raise HTTPException(
                status_code=400,
                detail="Raw bundle approval requires narrative_b64, manifest_b64, and signatures_b64",
            )
        try:
            narrative_bytes = base64.b64decode(req.narrative_b64)
            manifest_bytes = base64.b64decode(req.manifest_b64)
            signatures_bytes = base64.b64decode(req.signatures_b64)
            fincen_xml_bytes = base64.b64decode(req.fincen_xml_b64) if req.fincen_xml_b64 else None
            audit_receipt_bytes = base64.b64decode(req.audit_receipt_b64) if req.audit_receipt_b64 else None
            scitt_receipt_bytes = base64.b64decode(req.scitt_receipt_b64) if req.scitt_receipt_b64 else None
            scitt_cose_bytes = base64.b64decode(req.scitt_cose_receipt_b64) if req.scitt_cose_receipt_b64 else None
            scitt_statement_bytes = base64.b64decode(req.scitt_statement_b64) if req.scitt_statement_b64 else None
            scitt_quorum_bytes = base64.b64decode(req.scitt_quorum_b64) if req.scitt_quorum_b64 else None
            policy_pack_bytes = base64.b64decode(req.policy_pack_b64) if req.policy_pack_b64 else None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Malformed base64 bundle member: {exc}") from None
        eff_comp_pub = (
            req.compiler_public_key_pem.encode("utf-8")
            if req.compiler_public_key_pem
            else rt.signer.public_key_pem()
        )
        eff_log_pub = (
            rt.tlog.signer.public_key_pem()
            if (scitt_receipt_bytes or scitt_cose_bytes or scitt_statement_bytes)
            else None
        )
        eff_sql_pub = req.sql_public_key_pem.encode("utf-8") if req.sql_public_key_pem else rt.default_sql_pub
        eff_settle_pub = (
            req.settlement_public_key_pem.encode("utf-8")
            if req.settlement_public_key_pem
            else rt.default_settle_pub
        )
        eff_intake_pub = req.intake_public_key_pem.encode("utf-8") if req.intake_public_key_pem else rt.default_intake_pub
        eff_trace_pub = req.agent_trace_public_key_pem.encode("utf-8") if req.agent_trace_public_key_pem else rt.default_trace_pub

    try:
        trust_root_obj = load_optional_trust_root(req.trust_root)
        manifest_obj = loads_strict_json(manifest_bytes)
        sigs_obj = loads_strict_json(signatures_bytes)
        if not isinstance(manifest_obj, dict) or not isinstance(sigs_obj, dict):
            raise ValueError("manifest.json and signatures.json must be JSON objects")
        src_bundle_id = str(sigs_obj["bundle_id"])
        raw_case_hdr = manifest_obj.get("case")
        case_hdr: dict[str, Any] = raw_case_hdr if isinstance(raw_case_hdr, dict) else {}
        src_case_id = str(case_hdr.get("case_id") or src_bundle_id)
        rev_raw = case_hdr.get("revision_number", 1)
        src_rev = int(rev_raw) if isinstance(rev_raw, int) and not isinstance(rev_raw, bool) and rev_raw >= 1 else 1
        if eff_sql_pub is not None:
            parse_public_key_pem_bundle(eff_sql_pub)
        if eff_settle_pub is not None:
            parse_public_key_pem_bundle(eff_settle_pub)
        if eff_intake_pub is not None:
            parse_public_key_pem_bundle(eff_intake_pub)
        if eff_trace_pub is not None:
            parse_public_key_pem_bundle(eff_trace_pub)
        parse_public_key_pem_bundle(eff_comp_pub)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid source bundle metadata or public key PEM: {exc}") from None

    return _LoadedApprovalSource(
        src_artifact=src_artifact,
        narrative_bytes=narrative_bytes,
        manifest_bytes=manifest_bytes,
        signatures_bytes=signatures_bytes,
        fincen_xml_bytes=fincen_xml_bytes,
        audit_receipt_bytes=audit_receipt_bytes,
        scitt_receipt_bytes=scitt_receipt_bytes,
        scitt_cose_bytes=scitt_cose_bytes,
        scitt_statement_bytes=scitt_statement_bytes,
        scitt_quorum_bytes=scitt_quorum_bytes,
        policy_pack_bytes=policy_pack_bytes,
        src_bundle_id=src_bundle_id,
        src_case_id=src_case_id,
        src_rev=src_rev,
        case_hdr=case_hdr,
        sigs_obj=sigs_obj,
        eff_comp_pub=eff_comp_pub,
        eff_log_pub=eff_log_pub,
        eff_sql_pub=eff_sql_pub,
        eff_settle_pub=eff_settle_pub,
        eff_intake_pub=eff_intake_pub,
        eff_trace_pub=eff_trace_pub,
        trust_root_obj=trust_root_obj,
    )


def _approve_bundle_detached(
    rt: _SidecarRuntime,
    req: ApproveBundleRequest,
    src: _LoadedApprovalSource,
) -> dict[str, Any]:
    if not (req.approval_envelope and req.approval_signature and req.reviewer_public_key_pem):
        raise HTTPException(
            status_code=400,
            detail="Detached pre-signed approval requires approval_envelope, approval_signature, and reviewer_public_key_pem",
        )
    if req.hole_resolutions:
        raise HTTPException(
            status_code=400,
            detail="TypedHole hole_resolutions reseal a new rev+1 bundle payload_digest and require enclave reviewer signing",
        )
    try:
        rev_pub_bytes = req.reviewer_public_key_pem.encode("utf-8")
        parse_public_key_pem_bundle(rev_pub_bytes)
        env = dict(req.approval_envelope)
        env_sig = dict(req.approval_signature)
        env_rev_id = str(env.get("reviewer_id") or "").strip()
        if env_rev_id != req.reviewer_id.strip():
            raise ValueError("approval_envelope.reviewer_id does not match request reviewer_id")
        if env.get("decision") != req.decision:
            raise ValueError("approval_envelope.decision does not match request decision")
        if env.get("payload_digest") != src.sigs_obj.get("payload_digest"):
            raise ValueError("approval_envelope.payload_digest does not match bundle payload_digest")
        env_bytes = canonical_json(env)
        env_digest = domain_sha256(APPROVAL_DIGEST_DOMAIN, env_bytes)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Malformed detached approval envelope: {exc}") from None

    # Enforce EU AI Act Art. 14 contributor & signing-key independence -> HTTP 403
    contribs = {
        str(c).strip()
        for c in (list(src.case_hdr.get("material_contributors") or []) + list(env.get("material_contributors") or []))
        if isinstance(c, str) and c.strip()
    }
    if env_rev_id in contribs:
        raise HTTPException(
            status_code=403,
            detail=f"Independent review denied: reviewer '{env_rev_id}' is listed in material_contributors",
        )
    comp_sig_obj = src.sigs_obj.get("compiler_signature")
    if (
        (_sig_dict_key_ids(env_sig) & _sig_dict_key_ids(comp_sig_obj))
        or (_pem_spki_components(src.eff_comp_pub) & _pem_spki_components(rev_pub_bytes))
    ):
        raise HTTPException(
            status_code=403,
            detail="Independent review denied: reviewer signing key must be distinct from compiler signing key",
        )

    ok_sig, sig_err = verify_any_signature_envelope(
        rev_pub_bytes,
        APPROVAL_SIG_DOMAIN,
        env_digest,
        env_sig,
    )
    if not ok_sig or env_sig.get("signed_digest") != env_digest:
        raise HTTPException(
            status_code=400,
            detail=f"Detached reviewer approval signature invalid: {sig_err or 'signed_digest mismatch'}",
        )

    approval_doc = {
        "envelope": env,
        "envelope_digest": env_digest,
        "signature": env_sig,
    }
    approval_bytes = canonical_json(approval_doc)

    if req.decision == "APPROVED":
        open_holes = [
            str(h.get("hole_id") or "UNKNOWN")
            for h in (src.case_hdr.get("typed_holes") or [])
            if isinstance(h, dict) and not h.get("resolved_by")
        ]
        raw_open_cnt = src.case_hdr.get("unresolved_typed_hole_count")
        if open_holes or (isinstance(raw_open_cnt, int) and not isinstance(raw_open_cnt, bool) and raw_open_cnt > 0):
            raise HTTPException(
                status_code=400,
                detail=f"Cannot attach plain APPROVED signature while unresolved TypedHole(s) remain: {sorted(open_holes)}",
            )
        try:
            audit_rep = verify_bundle_files(
                narrative_bytes=src.narrative_bytes,
                manifest_bytes=src.manifest_bytes,
                signatures_bytes=src.signatures_bytes,
                fincen_xml_bytes=src.fincen_xml_bytes,
                approval_bytes=approval_bytes,
                audit_receipt_bytes=src.audit_receipt_bytes,
                scitt_receipt_bytes=src.scitt_receipt_bytes,
                scitt_cose_bytes=src.scitt_cose_bytes,
                scitt_statement_bytes=src.scitt_statement_bytes,
                scitt_quorum_bytes=src.scitt_quorum_bytes,
                policy_pack_bytes=src.policy_pack_bytes,
                compiler_public_key_pem=src.eff_comp_pub,
                reviewer_public_key_pem=rev_pub_bytes,
                log_public_key_pem=src.eff_log_pub,
                sql_public_key_pem=src.eff_sql_pub,
                settlement_public_key_pem=src.eff_settle_pub,
                intake_public_key_pem=src.eff_intake_pub,
                agent_trace_public_key_pem=src.eff_trace_pub,
                trust_root=src.trust_root_obj,
                trust_evaluation_time_utc=req.trust_evaluation_time_utc,
                require_approval=True,
            )
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        if not audit_rep.verified:
            raise HTTPException(
                status_code=400,
                detail={"error": "APPROVAL_VERIFICATION_FAILED", "errors": audit_rep.errors},
            )

    updated_art = (
        replace(
            src.src_artifact,
            approval_bytes=approval_bytes,
            reviewer_public_key_pem=rev_pub_bytes,
            scitt_quorum_bytes=src.scitt_quorum_bytes or src.src_artifact.scitt_quorum_bytes,
        )
        if src.src_artifact is not None
        else SealedInspectorArtifact(
            bundle_id=src.src_bundle_id,
            case_id=src.src_case_id,
            revision_number=src.src_rev,
            narrative_bytes=src.narrative_bytes,
            manifest_bytes=src.manifest_bytes,
            signatures_bytes=src.signatures_bytes,
            audit_receipt_bytes=src.audit_receipt_bytes,
            fincen_xml_bytes=src.fincen_xml_bytes,
            approval_bytes=approval_bytes,
            scitt_receipt_bytes=src.scitt_receipt_bytes,
            scitt_cose_bytes=src.scitt_cose_bytes,
            scitt_statement_bytes=src.scitt_statement_bytes,
            scitt_quorum_bytes=src.scitt_quorum_bytes,
            policy_pack_bytes=src.policy_pack_bytes,
            compiler_public_key_pem=src.eff_comp_pub,
            reviewer_public_key_pem=rev_pub_bytes,
            log_public_key_pem=src.eff_log_pub,
            sql_public_key_pem=src.eff_sql_pub,
            settlement_public_key_pem=src.eff_settle_pub,
            intake_public_key_pem=src.eff_intake_pub,
            agent_trace_public_key_pem=src.eff_trace_pub,
        )
    )
    rt.inspector_store.put_artifact(updated_art)
    return {
        "status": "APPROVED_AND_SIGNED",
        "bundle_id": src.src_bundle_id,
        "case_id": src.src_case_id,
        "revision_number": src.src_rev,
        "inspector_url": f"/inspector/{src.src_bundle_id}",
        "inspector_md_url": f"/inspector/{src.src_bundle_id}/md",
        "decision": req.decision,
        "reviewer_id": env_rev_id,
        "reviewer_key_id": str(env_sig.get("key_id") or ""),
        "reviewer_public_key_pem": rev_pub_bytes.decode("utf-8"),
        "envelope_digest": env_digest,
        "approval_b64": base64.b64encode(approval_bytes).decode("ascii"),
    }


def _approve_bundle_enclave(
    rt: _SidecarRuntime,
    req: ApproveBundleRequest,
    src: _LoadedApprovalSource,
    *,
    idempotency_key: str | None = None,
    request_digest: str | None = None,
) -> dict[str, Any]:
    signer = rt.signer
    tlog = rt.tlog
    salts_sink_dir = rt.salts_sink_dir
    try:
        if req.reviewer_private_key_pem is not None:
            rev_signer: AnySigner = load_any_signer_from_private_pem(
                req.reviewer_private_key_pem.encode("utf-8")
            )
        elif rt.default_reviewer_signer is not None:
            rev_signer = rt.default_reviewer_signer
        else:
            raise ValueError(
                "No reviewer signing material available: provide detached (approval_envelope, approval_signature, "
                "reviewer_public_key_pem), request reviewer_private_key_pem, or configure ARGUS_REVIEWER_KEY_PEM"
            )
        inst = FilingInstitutionConfig(**req.institution) if req.institution else None
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid reviewer signer or institution config: {exc}") from None

    zip_members: dict[str, bytes] = {
        "narrative.txt": src.narrative_bytes,
        "manifest.json": src.manifest_bytes,
        "signatures.json": src.signatures_bytes,
    }
    if src.audit_receipt_bytes is not None:
        zip_members["audit_receipt.json"] = src.audit_receipt_bytes
    if src.fincen_xml_bytes is not None:
        zip_members["fincen_sar.xml"] = src.fincen_xml_bytes
    if src.scitt_receipt_bytes is not None:
        zip_members["scitt_receipt.json"] = src.scitt_receipt_bytes
    if src.scitt_cose_bytes is not None:
        zip_members["scitt_receipt.cose"] = src.scitt_cose_bytes
    if src.scitt_statement_bytes is not None:
        zip_members["scitt_statement.cose"] = src.scitt_statement_bytes
    if src.scitt_quorum_bytes is not None:
        zip_members["scitt_quorum.json"] = src.scitt_quorum_bytes
    if src.policy_pack_bytes is not None:
        zip_members["policy_pack.json"] = src.policy_pack_bytes
    if salts_sink_dir is not None:
        try:
            safe_bid = _validate_vault_bundle_id(src.src_bundle_id)
            vault_salts_file = salts_sink_dir / f"{safe_bid}.salts.json"
            if vault_salts_file.is_file():
                zip_members["salts.json"] = vault_salts_file.read_bytes()
        except ValueError:
            pass

    with tempfile.TemporaryDirectory(prefix="argus_approve_") as tmp_dir:
        src_zip = Path(tmp_dir) / "source.zip"
        dst_zip = Path(tmp_dir) / "approved.zip"
        with zipfile.ZipFile(src_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arcname in sorted(zip_members):
                _write_deterministic_zip_member(zf, arcname, zip_members[arcname])

        if req.hole_resolutions:
            if req.decision != "APPROVED":
                raise HTTPException(
                    status_code=400,
                    detail=f"hole_resolutions requires decision='APPROVED' (got {req.decision!r})",
                )
            supersede_scope = f"supersede:{src.src_bundle_id}"
            with rt.idempotency.key_lock(supersede_scope), rt.idempotency.cross_process_scope_lock(supersede_scope):
                prior_successor = rt.idempotency.get_superseded_by(src.src_bundle_id)
                if prior_successor is not None:
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "error": "BUNDLE_ALREADY_SUPERSEDED",
                            "source_bundle_id": src.src_bundle_id,
                            "superseded_by": prior_successor,
                            "message": (
                                f"Bundle '{src.src_bundle_id}' was already resolved and superseded by "
                                f"rev+1 bundle '{prior_successor}'"
                            ),
                        },
                    )
                try:
                    eff_intake_pub = src.eff_intake_pub
                    eff_trace_pub = src.eff_trace_pub

                    def _persist_rev2_salts(bid: str, sb: bytes) -> None:
                        assert salts_sink_dir is not None
                        _write_custodian_salts_atomic(salts_sink_dir, bid, sb)
                        if rt.vault_manager is not None:
                            rt.vault_manager.seal_salts(bid, sb)

                    rev2_salt_seed: bytes | None = None
                    is_idem_approve = idempotency_key is not None and request_digest is not None
                    if is_idem_approve and salts_sink_dir is not None:
                        assert idempotency_key is not None and request_digest is not None
                        rev2_salt_seed = derive_enclave_idempotency_salt_seed(
                            _load_or_create_enclave_salt_secret(salts_sink_dir),
                            endpoint="POST /v1/approve",
                            idempotency_key=idempotency_key,
                            request_digest=request_digest,
                        )

                    def _recover_rev2_salts(bid: str, sd_claims: Mapping[str, Any]) -> dict[str, str] | None:
                        assert salts_sink_dir is not None
                        return _recover_matching_vault_salts(salts_sink_dir, bid, sd_claims)

                    resealed, approval = resolve_typed_holes_and_reseal(
                        src_zip,
                        dst_zip,
                        hole_resolutions=req.hole_resolutions,
                        reviewer_id=req.reviewer_id,
                        reviewer_signer=rev_signer,
                        compiler_signer=signer,
                        compiler_public_key_pem=src.eff_comp_pub,
                        log_public_key_pem=src.eff_log_pub,
                        sql_public_key_pem=src.eff_sql_pub,
                        settlement_public_key_pem=src.eff_settle_pub,
                        intake_public_key_pem=eff_intake_pub,
                        agent_trace_public_key_pem=eff_trace_pub,
                        review_note=req.review_note,
                        transparency_log=tlog if req.log_to_scitt else None,
                        institution=inst,
                        include_fincen_xml=req.include_fincen_xml,
                        on_salts_sealed=_persist_rev2_salts if salts_sink_dir is not None else None,
                        salt_seed=rev2_salt_seed,
                        salt_recovery_provider=(
                            _recover_rev2_salts if (is_idem_approve and salts_sink_dir is not None) else None
                        ),
                        deduplicate_scitt_leaf=is_idem_approve,
                        trust_root=src.trust_root_obj,
                        trust_evaluation_time_utc=req.trust_evaluation_time_utc,
                    )
                except CustodianSaltConflictError as exc:
                    raise HTTPException(
                        status_code=409,
                        detail={"error": "CUSTODIAN_SALT_CONFLICT", "message": str(exc)},
                    ) from None
                except ReviewerIndependenceError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from None
                except SMTUnavailableError as exc:
                    raise HTTPException(status_code=503, detail=str(exc)) from None
                except VerificationFailedError as exc:
                    raise HTTPException(
                        status_code=422,
                        detail={"error": "VERIFICATION_FAILED", "verification": exc.result.to_dict()},
                    ) from None
                except (BundleError, ValueError) as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from None

                resealed_approval_bytes = canonical_json({
                    "envelope": approval.envelope,
                    "envelope_digest": approval.envelope_digest,
                    "signature": approval.signature,
                })
                rt.inspector_store.put_compiled_bundle(
                    resealed,
                    compiler_public_key_pem=signer.public_key_pem(),
                    log_public_key_pem=tlog.signer.public_key_pem() if req.log_to_scitt else None,
                    sql_public_key_pem=src.eff_sql_pub,
                    settlement_public_key_pem=src.eff_settle_pub,
                    intake_public_key_pem=eff_intake_pub,
                    agent_trace_public_key_pem=eff_trace_pub,
                    approval_bytes=resealed_approval_bytes,
                    reviewer_public_key_pem=rev_signer.public_key_pem(),
                )
                rt.idempotency.mark_superseded(src.src_bundle_id, resealed.bundle_id)
                raw_resealed_case = resealed.manifest.get("case")
                resealed_case: dict[str, Any] = raw_resealed_case if isinstance(raw_resealed_case, dict) else {}
                # 31 U.S.C. § 5318(g)(2) tipping-off boundary: NEVER return raw 256-bit salts over HTTP.
                return {
                    "status": "HOLES_RESOLVED_AND_APPROVED",
                    "bundle_id": resealed.bundle_id,
                    "case_id": str(resealed_case.get("case_id") or src.src_case_id),
                    "revision_number": resealed_case.get("revision_number"),
                    "parent_bundle_digest": resealed_case.get("parent_bundle_digest"),
                    "inspector_url": f"/inspector/{resealed.bundle_id}",
                    "inspector_md_url": f"/inspector/{resealed.bundle_id}/md",
                    "disposition": resealed.disposition,
                    "classification": resealed.classification,
                    "payload_digest": resealed.payload_digest,
                    "ledger_digest": resealed.ledger_digest,
                    "policy_digest": resealed.policy_digest,
                    "field_merkle_root": resealed.field_merkle_root,
                    "compiler_key_id": signer.key_id,
                    "decision": approval.envelope["decision"],
                    "reviewer_id": approval.envelope["reviewer_id"],
                    "reviewer_key_id": rev_signer.key_id,
                    "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
                    "envelope_digest": approval.envelope_digest,
                    "approval_b64": base64.b64encode(resealed_approval_bytes).decode("ascii"),
                    "audit_receipt": resealed.audit_receipt,
                    "signatures": resealed.signatures,
                    "scitt_inclusion_proof": (
                        resealed.scitt_inclusion_proof.to_dict() if resealed.scitt_inclusion_proof else None
                    ),
                    "scitt_cose_receipt_b64": (
                        base64.b64encode(resealed.scitt_cose_bytes).decode("ascii")
                        if resealed.scitt_cose_bytes is not None
                        else None
                    ),
                    "scitt_statement_b64": (
                        base64.b64encode(resealed.scitt_statement_bytes).decode("ascii")
                        if resealed.scitt_statement_bytes is not None
                        else None
                    ),
                    "policy_pack_b64": (
                        base64.b64encode(resealed.policy_pack_bytes).decode("ascii")
                        if resealed.policy_pack_bytes is not None
                        else None
                    ),
                    "narrative_b64": base64.b64encode(resealed.narrative_bytes).decode("ascii"),
                    "manifest_b64": base64.b64encode(resealed.manifest_bytes).decode("ascii"),
                    "signatures_b64": base64.b64encode(resealed.signatures_bytes).decode("ascii"),
                    "audit_receipt_b64": base64.b64encode(resealed.audit_receipt_bytes).decode("ascii"),
                    "fincen_xml_b64": (
                        base64.b64encode(resealed.fincen_xml_bytes).decode("ascii")
                        if resealed.fincen_xml_bytes is not None
                        else None
                    ),
                }

        try:
            approval = add_approval_to_bundle_zip(
                src_zip,
                dst_zip,
                req.reviewer_id,
                rev_signer,
                decision=req.decision,
                review_note=req.review_note,
                compiler_public_key_pem=src.eff_comp_pub,
            )
        except ReviewerIndependenceError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except (BundleError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        dst_members = read_hardened_bundle_zip(dst_zip)
        approval_bytes = dst_members["approval.json"]

    updated_art = (
        replace(
            src.src_artifact,
            approval_bytes=approval_bytes,
            reviewer_public_key_pem=rev_signer.public_key_pem(),
            scitt_quorum_bytes=src.scitt_quorum_bytes or src.src_artifact.scitt_quorum_bytes,
        )
        if src.src_artifact is not None
        else SealedInspectorArtifact(
            bundle_id=src.src_bundle_id,
            case_id=src.src_case_id,
            revision_number=src.src_rev,
            narrative_bytes=src.narrative_bytes,
            manifest_bytes=src.manifest_bytes,
            signatures_bytes=src.signatures_bytes,
            audit_receipt_bytes=src.audit_receipt_bytes,
            fincen_xml_bytes=src.fincen_xml_bytes,
            approval_bytes=approval_bytes,
            scitt_receipt_bytes=src.scitt_receipt_bytes,
            scitt_cose_bytes=src.scitt_cose_bytes,
            scitt_statement_bytes=src.scitt_statement_bytes,
            scitt_quorum_bytes=src.scitt_quorum_bytes,
            policy_pack_bytes=src.policy_pack_bytes,
            compiler_public_key_pem=src.eff_comp_pub,
            reviewer_public_key_pem=rev_signer.public_key_pem(),
            log_public_key_pem=src.eff_log_pub,
            sql_public_key_pem=src.eff_sql_pub,
            settlement_public_key_pem=src.eff_settle_pub,
            intake_public_key_pem=src.eff_intake_pub,
            agent_trace_public_key_pem=src.eff_trace_pub,
        )
    )
    rt.inspector_store.put_artifact(updated_art)
    return {
        "status": "APPROVED_AND_SIGNED",
        "bundle_id": src.src_bundle_id,
        "case_id": src.src_case_id,
        "revision_number": src.src_rev,
        "inspector_url": f"/inspector/{src.src_bundle_id}",
        "inspector_md_url": f"/inspector/{src.src_bundle_id}/md",
        "decision": approval.envelope["decision"],
        "reviewer_id": approval.envelope["reviewer_id"],
        "reviewer_key_id": rev_signer.key_id,
        "reviewer_public_key_pem": rev_signer.public_key_pem().decode("utf-8"),
        "envelope_digest": approval.envelope_digest,
        "approval_b64": base64.b64encode(approval_bytes).decode("ascii"),
    }


def _register_approval_and_bundle_routes(rt: _SidecarRuntime) -> None:
    app = rt.app
    signer = rt.signer
    tlog = rt.tlog
    salts_sink_dir = rt.salts_sink_dir

    @app.post("/v1/approve")
    def approve_bundle_endpoint(
        req: ApproveBundleRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """Independent MLRO sign-off & TypedHole resolution (`rev + 1` reseal), strictly zero-salt over HTTP."""
        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key", "reviewer_private_key_pem"})

        def _do_approve() -> dict[str, Any]:
            src = _load_approval_source(rt, req)
            has_presigned = any(
                x is not None for x in (req.approval_envelope, req.approval_signature, req.reviewer_public_key_pem)
            )
            if has_presigned and req.reviewer_private_key_pem is not None:
                raise HTTPException(
                    status_code=400,
                    detail="Supply either detached pre-signed (approval_envelope, approval_signature, reviewer_public_key_pem) "
                    "or enclave reviewer_private_key_pem, not both",
                )
            if has_presigned:
                return _approve_bundle_detached(rt, req, src)
            approve_req_digest = (
                canonical_digest({"endpoint": "POST /v1/approve", "payload": req_dict_for_idem})
                if idem_key is not None
                else None
            )
            return _approve_bundle_enclave(
                rt,
                req,
                src,
                idempotency_key=idem_key,
                request_digest=approve_req_digest,
            )

        return rt.idempotency.execute_idempotent(
            endpoint="POST /v1/approve",
            raw_key=idem_key,
            request_payload=req_dict_for_idem,
            response_obj=response,
            telemetry=rt.telemetry,
            work=_do_approve,
        )

    @app.post("/v1/verify-bundle")
    def verify_bundle_endpoint(req: VerifyBundleRequest) -> dict[str, Any]:
        try:
            trust_root_obj = load_optional_trust_root(req.trust_root)
            pub_pem = (
                req.compiler_public_key_pem.encode("utf-8")
                if req.compiler_public_key_pem
                else (None if trust_root_obj is not None else signer.public_key_pem())
            )
            rev_pem = req.reviewer_public_key_pem.encode("utf-8") if req.reviewer_public_key_pem else None
            sql_pem = req.sql_public_key_pem.encode("utf-8") if req.sql_public_key_pem else None
            settle_pem = req.settlement_public_key_pem.encode("utf-8") if req.settlement_public_key_pem else None
            intake_pem = req.intake_public_key_pem.encode("utf-8") if req.intake_public_key_pem else None
            trace_pem = req.agent_trace_public_key_pem.encode("utf-8") if req.agent_trace_public_key_pem else None
            quorum_pol = (
                WitnessQuorumPolicy.from_dict(req.witness_quorum_policy)
                if req.witness_quorum_policy is not None
                else None
            )
            log_pem = (
                req.log_public_key_pem.encode("utf-8")
                if req.log_public_key_pem
                else (
                    None
                    if trust_root_obj is not None
                    else (
                        tlog.signer.public_key_pem()
                        if (req.scitt_receipt_b64 or req.scitt_cose_receipt_b64 or req.scitt_statement_b64)
                        else None
                    )
                )
            )
            pack = coerce_policy_pack(policy_pack=req.policy_pack)
            report = verify_bundle_files(
                narrative_bytes=base64.b64decode(req.narrative_b64),
                manifest_bytes=base64.b64decode(req.manifest_b64),
                signatures_bytes=base64.b64decode(req.signatures_b64),
                fincen_xml_bytes=base64.b64decode(req.fincen_xml_b64) if req.fincen_xml_b64 else None,
                approval_bytes=base64.b64decode(req.approval_b64) if req.approval_b64 else None,
                audit_receipt_bytes=base64.b64decode(req.audit_receipt_b64) if req.audit_receipt_b64 else None,
                scitt_receipt_bytes=base64.b64decode(req.scitt_receipt_b64) if req.scitt_receipt_b64 else None,
                scitt_cose_bytes=base64.b64decode(req.scitt_cose_receipt_b64) if req.scitt_cose_receipt_b64 else None,
                scitt_statement_bytes=base64.b64decode(req.scitt_statement_b64) if req.scitt_statement_b64 else None,
                scitt_quorum_bytes=base64.b64decode(req.scitt_quorum_b64) if req.scitt_quorum_b64 else None,
                policy_pack_bytes=base64.b64decode(req.policy_pack_b64) if req.policy_pack_b64 else None,
                compiler_public_key_pem=pub_pem,
                reviewer_public_key_pem=rev_pem,
                log_public_key_pem=log_pem,
                sql_public_key_pem=sql_pem,
                settlement_public_key_pem=settle_pem,
                intake_public_key_pem=intake_pem,
                agent_trace_public_key_pem=trace_pem,
                expected_log_id=req.expected_log_id,
                witness_quorum_policy=quorum_pol,
                policy_pack=pack,
                expected_policy_digest=req.expected_policy_digest,
                require_approval=req.require_approval,
                require_scitt=req.require_scitt,
                require_witness_quorum=req.require_witness_quorum,
                trust_root=trust_root_obj,
                trust_evaluation_time_utc=req.trust_evaluation_time_utc,
                supersession_index=req.supersession_index,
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
    def reconcile_fbo_endpoint(
        req: ReconcileFboRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key"})

        def _do_reconcile_fbo() -> dict[str, Any]:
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

        return rt.idempotency.execute_idempotent(
            endpoint="POST /v1/reconcile/fbo",
            raw_key=idem_key,
            request_payload=req_dict_for_idem,
            response_obj=response,
            telemetry=rt.telemetry,
            work=_do_reconcile_fbo,
        )

    @app.post("/v1/transparency/append")
    def transparency_append_endpoint(
        req: TransparencyAppendRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key"})

        def _do_append() -> dict[str, Any]:
            payload = req.leaf_payload
            if str(payload.get("receipt_version") or "").startswith("argus-audit-receipt-"):
                rec_body = {k: v for k, v in payload.items() if k not in ("receipt_digest", "receipt_signature")}
                rec_sig = payload.get("receipt_signature")
                try:
                    rec_digest = canonical_digest(rec_body, domain=RECEIPT_DIGEST_DOMAIN)
                except Exception:
                    rec_digest = ""
                if (
                    not rec_digest
                    or payload.get("receipt_digest") != rec_digest
                    or not isinstance(rec_sig, Mapping)
                ):
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error": "FORGED_AUDIT_RECEIPT_REJECTED",
                            "message": "Audit receipt leaf rejected: missing or invalid receipt_digest/receipt_signature",
                        },
                    )
                sig_dict = {str(k): str(v) for k, v in rec_sig.items()}
                ok_rs, err_rs = verify_any_signature_envelope(
                    signer.public_key_pem(),
                    RECEIPT_SIG_DOMAIN,
                    rec_digest,
                    sig_dict,
                )
                if not ok_rs:
                    auth_tr: InstitutionalTrustRoot | None = None
                    if rt.default_trust_root is not None:
                        auth_tr = rt.default_trust_root
                    elif req.trust_root is not None and rt.governance_root_public_key_pem is not None:
                        try:
                            cand_tr = load_optional_trust_root(req.trust_root, verify=True)
                            if cand_tr is not None:
                                ok_ctr, _ = verify_institutional_trust_root(
                                    cand_tr,
                                    governance_root_public_key_pem=rt.governance_root_public_key_pem,
                                    require_root_key_if_signed=True,
                                )
                                if ok_ctr and cand_tr.signature is not None:
                                    auth_tr = cand_tr
                        except Exception:
                            auth_tr = None
                    if auth_tr is not None:
                        tv = auth_tr.verify_role_signature(
                            sig_dict,
                            required_role="COMPILER",
                            domain=RECEIPT_SIG_DOMAIN,
                            signed_digest=rec_digest,
                            self_asserted_timestamp_utc=(
                                str(payload.get("compiled_at_utc"))
                                if isinstance(payload.get("compiled_at_utc"), str)
                                else None
                            ),
                            evaluation_time_utc=req.trust_evaluation_time_utc,
                        )
                        if tv.verified:
                            ok_rs = True
                            err_rs = None
                        else:
                            err_rs = f"TrustRoot COMPILER check failed [{tv.code}]: {tv.detail}"
                if not ok_rs:
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error": "FORGED_AUDIT_RECEIPT_REJECTED",
                            "message": f"Audit receipt leaf compiler signature invalid: {err_rs}",
                        },
                    )
            try:
                _, proof = tlog.append_digest_leaf(payload)
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid transparency leaf payload: {exc}") from None
            return proof.to_dict()

        return rt.idempotency.execute_idempotent(
            endpoint="POST /v1/transparency/append",
            raw_key=idem_key,
            request_payload=req_dict_for_idem,
            response_obj=response,
            telemetry=rt.telemetry,
            work=_do_append,
        )

    @app.get("/v1/transparency/sth")
    def transparency_sth_endpoint() -> dict[str, Any]:
        return tlog.current_sth().to_dict()

    @app.post("/v1/disclose")
    def disclose_endpoint(req: SelectiveDiscloseRequest) -> dict[str, Any]:
        try:
            if req.salts is not None:
                salts_payload = req.salts
            else:
                if salts_sink_dir is None:
                    raise ValueError("salts omitted and no custodian salts vault configured")
                safe_id = _validate_vault_bundle_id(req.bundle_id)
                vault_file = salts_sink_dir / f"{safe_id}.salts.json"
                if not vault_file.is_file():
                    if rt.vault_manager is not None:
                        shred_cert = rt.vault_manager.load_shred_certificate(safe_id)
                        if shred_cert is not None:
                            raise HTTPException(
                                status_code=410,
                                detail={
                                    "error": "CUSTODIAN_SALTS_CRYPTO_SHREDDED",
                                    "bundle_id": safe_id,
                                    "certificate_id": shred_cert.certificate_id,
                                    "shredded_at_utc": shred_cert.shredded_at_utc,
                                    "message": (
                                        f"Custodian salts for bundle_id '{safe_id}' were lawfully crypto-shredded "
                                        f"on {shred_cert.shredded_at_utc} (certificate_id={shred_cert.certificate_id})"
                                    ),
                                },
                            )
                    raise ValueError(f"Custodian salts vault entry not found for bundle_id '{safe_id}'")
                salts_payload = loads_strict_json(vault_file.read_bytes())
            tree = SaltedClaimTree.from_salts_dict(salts_payload)
            scitt_proof = InclusionProof.from_dict(req.scitt_inclusion_proof) if req.scitt_inclusion_proof else None
            cose_raw = base64.b64decode(req.scitt_cose_receipt_b64) if req.scitt_cose_receipt_b64 else None
            proof = create_selective_disclosure(
                req.bundle_id,
                tree,
                req.reveal_fields,
                scitt_leaf_payload=req.scitt_leaf_payload,
                scitt_inclusion_proof=scitt_proof,
                scitt_cose_receipt_bytes=cose_raw,
                audience=req.audience,
                joint_sar_agreement_digest=req.joint_sar_agreement_digest,
            )
        except HTTPException:
            raise
        except TippingOffViolationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid selective disclosure request: {exc}") from None
        return proof.to_dict()

    @app.post("/v1/vault/legal-hold")
    def vault_legal_hold_endpoint(
        req: VaultLegalHoldRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """Apply or release a signed `LegalHoldRecord` on a custodian salt vault entry (zero salts over HTTP)."""
        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key"})

        def _do_hold() -> dict[str, Any]:
            if rt.vault_manager is None:
                raise HTTPException(status_code=400, detail="No custodian salts vault configured on this sidecar")
            try:
                hold_obj = LegalHoldRecord.from_dict(req.legal_hold)
                pub_pem = req.public_key_pem.encode("utf-8") if req.public_key_pem else None
                tr_obj = load_optional_trust_root(req.trust_root, verify=True) or rt.default_trust_root
                if pub_pem is None and tr_obj is None and rt.default_reviewer_signer is not None:
                    pub_pem = rt.default_reviewer_signer.public_key_pem()
                status = rt.vault_manager.apply_legal_hold(
                    hold_obj,
                    public_key_pem=pub_pem,
                    trust_root=tr_obj,
                    evaluation_time_utc=req.evaluation_time_utc,
                )
            except PrematureCryptoShredError as exc:
                raise HTTPException(
                    status_code=409,
                    detail={"error": "VAULT_ALREADY_CRYPTO_SHREDDED", "message": str(exc)},
                ) from None
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from None
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Invalid legal hold request: {exc}") from None
            rt.telemetry.record_vault_legal_hold()
            return status.to_dict()

        return rt.idempotency.execute_idempotent(
            endpoint="POST /v1/vault/legal-hold",
            raw_key=idem_key,
            request_payload=req_dict_for_idem,
            response_obj=response,
            telemetry=rt.telemetry,
            work=_do_hold,
        )

    @app.post("/v1/vault/shred")
    def vault_shred_endpoint(
        req: VaultShredRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """Fail-closed statutory post-retention crypto-shredding emitting a SCITT-anchored zero-PII certificate."""
        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key"})

        def _do_shred() -> dict[str, Any]:
            if rt.vault_manager is None:
                raise HTTPException(status_code=400, detail="No custodian salts vault configured on this sidecar")
            try:
                cert = rt.vault_manager.shred_expired_salts(
                    req.bundle_id,
                    signer=signer,
                    evaluation_time_utc=req.evaluation_time_utc,
                    transparency_log=tlog if req.log_to_scitt else None,
                    enforce_wall_clock_floor=True,
                    allow_simulated_clock=req.allow_simulated_clock,
                )
            except PrematureCryptoShredError as exc:
                rt.telemetry.record_vault_premature_shred_blocked()
                raise HTTPException(
                    status_code=409,
                    detail={"error": "PREMATURE_CRYPTO_SHRED_DENIED", "message": str(exc)},
                ) from None
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from None
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"Vault crypto-shredding failed: {exc}") from None
            rt.telemetry.record_vault_shred()
            out = cert.to_dict()
            out["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
            return out

        return rt.idempotency.execute_idempotent(
            endpoint="POST /v1/vault/shred",
            raw_key=idem_key,
            request_payload=req_dict_for_idem,
            response_obj=response,
            telemetry=rt.telemetry,
            work=_do_shred,
        )

    @app.post("/v1/vault/verify-shred")
    def vault_verify_shred_endpoint(req: VaultVerifyShredRequest) -> dict[str, Any]:
        """Verify a zero-PII `CryptoShreddingCertificate` offline (retention horizon, signature, SCITT)."""
        try:
            pub_pem = (
                req.public_key_pem.encode("utf-8")
                if req.public_key_pem
                else (None if req.trust_root is not None else signer.public_key_pem())
            )
            log_pem = (
                req.log_public_key_pem.encode("utf-8")
                if req.log_public_key_pem
                else (
                    None
                    if req.trust_root is not None
                    else (
                        tlog.signer.public_key_pem()
                        if isinstance(req.certificate.get("scitt_inclusion_proof"), Mapping)
                        else None
                    )
                )
            )
            tr_obj = load_optional_trust_root(req.trust_root, verify=True)
            cert_obj = CryptoShreddingCertificate.from_dict(req.certificate)
            ok_c, errs_c = verify_crypto_shredding_certificate(
                cert_obj,
                public_key_pem=pub_pem,
                log_public_key_pem=log_pem,
                trust_root=tr_obj,
                expected_log_id=req.expected_log_id,
                evaluation_time_utc=req.evaluation_time_utc,
            )
            return {
                "verified": ok_c,
                "certificate_id": cert_obj.certificate_id,
                "bundle_id": cert_obj.bundle_id,
                "field_merkle_root": cert_obj.field_merkle_root,
                "shredded_at_utc": cert_obj.shredded_at_utc,
                "errors": errs_c,
            }
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Malformed CryptoShreddingCertificate: {exc}") from None

def _register_federation_and_interbank_routes(rt: _SidecarRuntime) -> None:
    app = rt.app
    signer = rt.signer
    active_witness = rt.active_witness
    witness_log_keys = rt.witness_log_keys
    mcp_firewall = rt.mcp_firewall

    @app.post("/v1/travel-rule/verify")
    def travel_rule_verify_endpoint(req: TravelRuleVerifyRequest) -> dict[str, Any]:
        """Audit IVMS101 / 31 CFR § 1010.410(f) & GENIUS Act Travel Rule transmittals or verify a signed cert."""
        if (req.records is None) == (req.certificate is None):
            raise HTTPException(status_code=400, detail="Provide exactly one of 'records' or 'certificate'")
        try:
            if req.certificate is not None:
                pub_pem = req.public_key_pem.encode("utf-8") if req.public_key_pem else None
                ok_tr, errs_tr = verify_travel_rule_certificate(req.certificate, public_key_pem=pub_pem)
                return {
                    "verified": ok_tr,
                    "status": str(req.certificate.get("status", "UNKNOWN")),
                    "certificate_digest": req.certificate.get("certificate_digest"),
                    "errors": errs_tr,
                }
            assert req.records is not None
            led = CanonicalLedger.from_dict(req.ledger) if req.ledger is not None else None
            cert = audit_travel_rule_ivms101(
                req.records,
                ledger=led,
                regulatory_profile=req.regulatory_profile,
                fx_rates_to_usd=req.fx_rates_to_usd,
                enforce_fedwire_iso20022_cutover=req.enforce_fedwire_iso20022_cutover,
                signer=signer if req.sign else None,
            )
            out_tr: dict[str, Any] = cert.to_dict()
            if req.sign:
                out_tr["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
            return out_tr
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Travel Rule verification failed: {exc}") from None

    @app.post("/v1/interbank/314b/verify")
    def interbank_314b_verify_endpoint(req: Interbank314bVerifyRequest) -> dict[str, Any]:
        """Verify a post-quantum bilateral FinCEN Section 314(b) collaborative risk exchange."""
        try:
            log_pem = req.log_public_key_pem.encode("utf-8") if req.log_public_key_pem else None
            ok_ex, errs_ex = verify_314b_exchange(
                req.inquiry,
                req.response,
                requester_cert=req.requester_cert,
                responder_cert=req.responder_cert,
                log_public_key_pem=log_pem,
            )
            return {
                "verified": ok_ex,
                "errors": errs_ex,
            }
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Section 314(b) verification failed: {exc}") from None

    @app.post("/v1/federation/verify")
    def federation_verify_endpoint(req: FederationVerifyRequest) -> dict[str, Any]:
        """Verify federated witness-quorum directory proofs, 314(b) revocations, statutory floors, or equivocation proofs."""
        modes = sum(
            int(x is not None)
            for x in (
                req.directory_proof,
                req.federated_314b,
                req.statutory_floor_check,
                req.equivocation_proof,
            )
        )
        if modes != 1:
            raise HTTPException(
                status_code=400,
                detail="Provide exactly one of 'directory_proof', 'federated_314b', 'statutory_floor_check', or 'equivocation_proof'",
            )
        try:
            exp_pol = (
                WitnessQuorumPolicy.from_dict(req.expected_quorum_policy)
                if req.expected_quorum_policy is not None
                else None
            )
            exp_log_pub = req.expected_log_public_key_pem.encode("utf-8") if req.expected_log_public_key_pem else None
            wit_pub = req.witness_public_key_pem.encode("utf-8") if req.witness_public_key_pem else None

            if req.equivocation_proof is not None:
                if exp_log_pub is None:
                    raise ValueError("expected_log_public_key_pem is required to verify equivocation_proof")
                ok_eq, errs_eq = verify_equivocation_proof(
                    req.equivocation_proof,
                    log_public_key_pem=exp_log_pub,
                    witness_public_key_pem=wit_pub,
                )
                return {"mode": "EQUIVOCATION_PROOF", "verified": ok_eq, "errors": errs_eq}

            if req.federated_314b is not None:
                if exp_pol is None or exp_log_pub is None:
                    raise ValueError(
                        "expected_quorum_policy and expected_log_public_key_pem are required for federated_314b"
                    )
                f314 = req.federated_314b
                ok_f, errs_f = verify_federated_314b_exchange(
                    inquiry=f314["inquiry"],
                    response=f314.get("response"),
                    requester_cert=f314["requester_cert"],
                    responder_cert=f314["responder_cert"],
                    requester_directory_proof=f314["requester_directory_proof"],
                    responder_directory_proof=f314["responder_directory_proof"],
                    expected_quorum_policy=exp_pol,
                    expected_log_public_key_pem=exp_log_pub,
                    min_tree_size=req.min_tree_size,
                    max_checkpoint_age_seconds=req.max_checkpoint_age_seconds,
                )
                return {"mode": "FEDERATED_314B_EXCHANGE", "verified": ok_f, "errors": errs_f}

            if req.statutory_floor_check is not None:
                if exp_pol is None or exp_log_pub is None:
                    raise ValueError(
                        "expected_quorum_policy and expected_log_public_key_pem are required for statutory_floor_check"
                    )
                sfc = req.statutory_floor_check
                cand_pack = BankPolicyPack.model_validate(sfc["candidate_policy_pack"])
                ok_sf, errs_sf = verify_federated_statutory_floors(
                    cand_pack,
                    institution_id=str(sfc["institution_id"]),
                    floor_directory_proof=sfc["floor_directory_proof"],
                    expected_quorum_policy=exp_pol,
                    expected_log_public_key_pem=exp_log_pub,
                    min_tree_size=req.min_tree_size,
                )
                return {"mode": "FEDERATED_STATUTORY_FLOORS", "verified": ok_sf, "errors": errs_sf}

            assert req.directory_proof is not None
            ok_dp, errs_dp = verify_federated_directory_proof(
                req.directory_proof,
                expected_quorum_policy=exp_pol,
                expected_log_public_key_pem=exp_log_pub,
                min_tree_size=req.min_tree_size,
                max_checkpoint_age_seconds=req.max_checkpoint_age_seconds,
            )
            return {"mode": "FEDERATED_DIRECTORY_PROOF", "verified": ok_dp, "errors": errs_dp}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Federation verification failed: {exc}") from None

    @app.post("/v1/witness/cosign", response_model=None)
    def witness_cosign_endpoint(req: WitnessCosignRequest) -> Response:
        """C2SP `tlog-witness` HTTP checkpoint counter-signing (200 / 409 / 403 EquivocationProof / 400)."""
        status_code, resp_headers, resp_body = dispatch_witness_http_add_checkpoint(
            active_witness,
            req.model_dump(exclude_none=True),
            trusted_log_keys=witness_log_keys,
            cosigned_at_unix=req.cosigned_at_unix,
        )
        return JSONResponse(status_code=status_code, content=resp_body, headers=resp_headers)

    @app.post("/v1/agent-mandate/verify")
    def agent_mandate_verify_endpoint(req: AgentMandateVerifyRequest) -> dict[str, Any]:
        """Audit a signed KYA `AgentPaymentMandate` against ledger flows or verify a signed audit certificate."""
        if (req.mandate is None) == (req.certificate is None):
            raise HTTPException(status_code=400, detail="Provide exactly one of 'mandate' or 'certificate'")
        if req.certificate is not None:
            pub_pem = req.public_key_pem.encode("utf-8") if req.public_key_pem else None
            ok, errs = verify_agent_mandate_certificate(req.certificate, public_key_pem=pub_pem)
            return {
                "mode": "VERIFY_CERTIFICATE",
                "verified": ok,
                "status": str(req.certificate.get("status", "UNKNOWN")),
                "certificate_digest": req.certificate.get("certificate_digest"),
                "errors": errs,
            }
        if req.ledger is None or not req.delegator_public_key_pem:
            raise HTTPException(
                status_code=400,
                detail="Auditing an AgentPaymentMandate requires both 'ledger' and 'delegator_public_key_pem'",
            )
        assert req.mandate is not None
        try:
            led = CanonicalLedger.from_dict(req.ledger)
            cert = audit_agent_payment_mandate(
                req.mandate,
                led,
                delegator_public_key_pem=req.delegator_public_key_pem.encode("utf-8"),
                fx_rates_to_usd=req.fx_rates_to_usd,
                auditor_signer=signer if req.sign else None,
                audited_at_utc=req.audited_at_utc,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"AgentPaymentMandate audit failed: {exc}") from None
        out: dict[str, Any] = {
            "mode": "AUDIT_AGENT_MANDATE",
            "verified": cert.status == "VERIFIED",
            "certificate": cert.to_dict(),
        }
        if req.sign:
            out["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
        return out

    @app.post("/v1/telemetry/drift")
    def operational_drift_endpoint(req: OperationalDriftRequest) -> dict[str, Any]:
        """Evaluate deterministic FX de-peg / near-miss PSI / forecast-horizon drift or verify a signed report."""
        if req.report is not None:
            pub_pem = req.public_key_pem.encode("utf-8") if req.public_key_pem else None
            ok_r, errs_r = verify_operational_drift_report(req.report, public_key_pem=pub_pem)
            return {
                "mode": "VERIFY_DRIFT_REPORT",
                "verified": ok_r,
                "status": str(req.report.get("status", "UNKNOWN")),
                "report_digest": req.report.get("report_digest"),
                "errors": errs_r,
            }
        if req.ledger is None:
            if req.forecast_registry_markdown is not None:
                fc = audit_forecast_registry(
                    req.forecast_registry_markdown,
                    as_of_utc=req.evaluated_at_utc,
                )
                return {
                    "mode": "FORECAST_REGISTRY_AUDIT",
                    "verified": fc.valid and len(fc.due_forecast_ids) == 0,
                    "forecast_audit": fc.to_dict(),
                }
            raise HTTPException(
                status_code=400,
                detail="Provide 'ledger' (for drift check), 'report' (to verify), or 'forecast_registry_markdown'",
            )
        try:
            from decimal import Decimal

            led = CanonicalLedger.from_dict(req.ledger)
            base_led = CanonicalLedger.from_dict(req.baseline_ledger) if req.baseline_ledger is not None else None
            pack = BankPolicyPack.model_validate(req.policy_pack) if req.policy_pack is not None else None
            rep = evaluate_operational_drift(
                led,
                policy_pack=pack,
                baseline_ledger=base_led,
                threshold_usd=Decimal(req.threshold_usd),
                min_sample_size=req.min_sample_size,
                max_near_miss_share=Decimal(req.max_near_miss_share),
                psi_alert_threshold=Decimal(req.psi_alert_threshold),
                max_fx_divergence_ratio=Decimal(req.max_fx_divergence_ratio),
                max_stablecoin_depeg_ratio=Decimal(req.max_stablecoin_depeg_ratio),
                mlro_override_count=req.mlro_override_count,
                total_reviewed_cases=req.total_reviewed_cases,
                max_override_rate=Decimal(req.max_override_rate),
                forecasts_source=req.forecast_registry_markdown,
                evaluated_at_utc=req.evaluated_at_utc,
                signer=signer if req.sign else None,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Operational drift evaluation failed: {exc}") from None
        out_dr: dict[str, Any] = {
            "mode": "EVALUATE_DRIFT",
            "verified": rep.status == "NOMINAL",
            "report": rep.to_dict(),
        }
        if req.sign:
            out_dr["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
        return out_dr

    @app.post("/v1/sql/audit")
    def sql_audit_endpoint(req: SQLAuditRequest) -> dict[str, Any]:
        """Execute 5-layer read-only SQL warehouse completeness audit (pi_SQL) and emit signed certificate."""
        try:
            conn = _build_memory_sqlite_warehouse(req.tables)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid SQL warehouse table payload: {exc}") from None
        try:
            cfg = SQLAuditConfig(
                base_table=req.base_table,
                pk_column=req.pk_column,
                amount_column=req.amount_column,
                currency_column=req.currency_column,
                default_currency=req.default_currency,
                expected_window_start_utc=req.expected_window_start_utc,
                expected_window_end_utc=req.expected_window_end_utc,
                forbid_any_limit_clause=req.forbid_any_limit,
            )
            cert = audit_sql_query(
                req.sql,
                conn,
                config=cfg,
                signer=signer if req.sign else None,
            )
            return cert.to_dict()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"SQL completeness audit failed: {exc}") from None
        finally:
            conn.close()

    @app.post("/mcp", response_model=None)
    async def mcp_jsonrpc_endpoint(request: Request) -> Response:
        """Stateless JSON-RPC 2.0 Model Context Protocol (MCP) verification firewall endpoint."""
        mcp_ver_hdr = request.headers.get("mcp-protocol-version")
        if mcp_ver_hdr is not None and mcp_ver_hdr.strip() not in SUPPORTED_MCP_PROTOCOL_VERSIONS:
            return JSONResponse(
                status_code=400,
                content={
                    "detail": f"Unsupported MCP-Protocol-Version {mcp_ver_hdr!r}; supported={list(SUPPORTED_MCP_PROTOCOL_VERSIONS)}"
                },
            )
        raw_body = await request.body()
        try:
            parsed = parse_mcp_json_strict(raw_body)
        except MCPProtocolError as exc:
            return JSONResponse(
                status_code=200,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": exc.code, "message": exc.message}},
            )
        resp = await run_in_threadpool(mcp_firewall.handle_jsonrpc_message, parsed)
        if resp is None:
            return Response(status_code=204)
        return JSONResponse(status_code=200, content=resp)

def _register_cohort_and_governance_routes(rt: _SidecarRuntime) -> None:
    app = rt.app
    signer = rt.signer
    tlog = rt.tlog

    @app.post("/v1/intake/tms")
    def intake_tms_endpoint(req: TMSIntakeRequest) -> dict[str, Any]:
        """Deterministically ingest flat external TMS/vendor exports into a provenance-pinned CanonicalLedger."""
        if (req.source_text is None) == (req.records is None):
            raise HTTPException(status_code=400, detail="Provide either 'source_text' or 'records', not both")
        try:
            if req.records is not None:
                raw_bytes = json.dumps(req.records, separators=(",", ":")).encode("utf-8")
                fmt_eff: Literal["AUTO", "CSV", "JSONL", "JSON"] = "JSON"
                fname = "sidecar_tms_records.json"
            else:
                raw_bytes = str(req.source_text).encode("utf-8")
                fmt_eff = req.source_format
                fname = "sidecar_tms_export.csv" if fmt_eff == "CSV" else "sidecar_tms_export.txt"
            res = ingest_external_tms_export(
                raw_bytes,
                spec_or_preset=req.preset_or_spec,
                namespace=req.namespace,
                source_format=fmt_eff,
                source_filename=fname,
                signer=signer if req.sign else None,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"TMS intake failed: {exc}") from None
        out: dict[str, Any] = {
            "ledger_digest": res.ledger.ledger_digest(),
            "namespace": res.ledger.namespace,
            "certificate": res.certificate.to_dict(),
            "signer_public_key_pem": (
                signer.public_key_pem().decode("utf-8") if req.sign else None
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
        if req.include_ledger:
            out["ledger"] = res.ledger.to_dict()
        return out

    @app.post("/v1/replay")
    def replay_endpoint(req: ReplayCohortRequest) -> dict[str, Any]:
        """Execute read-only historical cohort shadow-audit or signed Below-the-Line (BTL) policy diff."""
        try:
            default_ledger = (
                CanonicalLedger.from_dict(req.default_ledger) if req.default_ledger is not None else None
            )
            pack = coerce_policy_pack(
                policy_pack=req.policy_pack,
                sop_source=req.sop_source,
                sop_format=req.sop_format,
                require_smt_audit=False,
            )
            baseline_pack = coerce_policy_pack(
                policy_pack=req.baseline_policy_pack,
                sop_source=req.baseline_sop_source,
                sop_format=req.baseline_sop_format,
                require_smt_audit=False,
            )

            smt_cfg = (
                SMTConfig(rlimit=req.smt_rlimit, timeout_ms=req.smt_timeout_ms)
                if (pack is not None or baseline_pack is not None)
                else None
            )
            cohort_cases: list[HistoricalCohortCase] = []
            intake_cert_dict: dict[str, Any] | None = None
            if req.tms_source_text is not None:
                ingested = ingest_external_tms_export(
                    req.tms_source_text.encode("utf-8"),
                    spec_or_preset=req.tms_preset_or_spec,
                )
                if default_ledger is None:
                    default_ledger = ingested.ledger
                cohort_cases.extend(ingested.cohort_cases)
                intake_cert_dict = ingested.certificate.to_dict()
                if len(cohort_cases) > _MAX_REPLAY_CASES:
                    raise ValueError(f"Cohort case count exceeds maximum ({_MAX_REPLAY_CASES})")
            if req.cohort_csv is not None:
                cohort_cases.extend(load_historical_cohort_csv(req.cohort_csv))
                if len(cohort_cases) > _MAX_REPLAY_CASES:
                    raise ValueError(f"Cohort case count exceeds maximum ({_MAX_REPLAY_CASES})")
            if req.cases is not None:
                if len(cohort_cases) + len(req.cases) > _MAX_REPLAY_CASES:
                    raise ValueError(f"Cohort case count exceeds maximum ({_MAX_REPLAY_CASES})")
                for item in req.cases:
                    if not isinstance(item, dict):
                        raise ValueError("Each cohort case entry must be a JSON object")
                    raw_cited = item.get("cited_event_ids")
                    if raw_cited is not None and not isinstance(raw_cited, list):
                        raise ValueError("cited_event_ids must be a JSON array of event ID strings")
                    raw_holes = item.get("typed_holes")
                    if raw_holes is not None and not isinstance(raw_holes, list):
                        raise ValueError("typed_holes must be a JSON array")
                    cohort_cases.append(
                        HistoricalCohortCase(
                            case_id=str(item["case_id"]),
                            subject_id=str(item["subject_id"]),
                            legacy_disposition=normalize_legacy_disposition(str(item["legacy_disposition"])),
                            ledger=item.get("ledger"),
                            proposal=item.get("proposal"),
                            sql_certificate=item.get("sql_certificate"),
                            window_start_utc=item.get("window_start_utc"),
                            window_end_utc=item.get("window_end_utc"),
                            cited_event_ids=tuple(str(x) for x in (raw_cited or ())),
                            legacy_analyst_id=item.get("legacy_analyst_id"),
                            legacy_notes=str(item.get("legacy_notes") or ""),
                            typed_holes=tuple(raw_holes or ()),
                        )
                    )
            if not cohort_cases:
                raise ValueError("Provide non-empty 'cases', 'cohort_csv', or 'tms_source_text'")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid cohort replay payload: {exc}") from None

        if baseline_pack is not None:
            if pack is None:
                raise HTTPException(
                    status_code=400,
                    detail="Below-the-Line diff requires both baseline policy and candidate policy_pack/sop_source",
                )
            try:
                btl = compare_cohort_policies_btl(
                    cohort_cases,
                    baseline_policy_pack=baseline_pack,
                    candidate_policy_pack=pack,
                    default_ledger=default_ledger,
                    smt_config=smt_cfg,
                    signer=signer if req.sign_btl else None,
                )
            except SMTUnavailableError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from None
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"BTL policy comparison failed: {exc}") from None
            pub_pem = signer.public_key_pem() if btl.signature is not None else None
            rt.put_replay_workpaper(btl.report_id, btl, pub_pem)
            out_btl = btl.to_dict()
            out_btl["workpaper_url"] = f"/inspector/replay/{btl.report_id}"
            out_btl["workpaper_md_url"] = f"/inspector/replay/{btl.report_id}/md"
            if pub_pem is not None:
                out_btl["signer_public_key_pem"] = pub_pem.decode("utf-8")
            if intake_cert_dict is not None:
                out_btl["intake_certificate"] = intake_cert_dict
            return out_btl

        try:
            report = replay_historical_cohort(
                cohort_cases,
                default_ledger=default_ledger,
                policy_pack=pack,
                smt_config=smt_cfg,
                allow_exact_policy_fallback=True,
            )
            rt.put_replay_workpaper(report.cohort_id, report, None)
            out_rep = report.to_dict()
            out_rep["workpaper_url"] = f"/inspector/replay/{report.cohort_id}"
            out_rep["workpaper_md_url"] = f"/inspector/replay/{report.cohort_id}/md"
            if intake_cert_dict is not None:
                out_rep["intake_certificate"] = intake_cert_dict
            return out_rep
        except SMTUnavailableError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Cohort replay failed: {exc}") from None

    @app.post("/v1/longitudinal/verify")
    def longitudinal_verify_endpoint(req: LongitudinalVerifyRequest) -> dict[str, Any]:
        """Prove continuing-SAR continuity, anti-alert-splitting, and DST-aware 31 CFR 1010.311/313 CTR aggregation."""
        from .longitudinal import audit_ctr_cash_aggregation, prove_longitudinal_case_continuity

        try:
            led = CanonicalLedger.from_dict(req.ledger)
            pack = coerce_policy_pack(policy_pack=req.policy_pack)
            out: dict[str, Any] = {}
            ok_all = True
            if req.proposal is not None:
                prop = coerce_surface_proposal(led, proposal_input=req.proposal)
                lc = prove_longitudinal_case_continuity(
                    prop,
                    led,
                    req.prior_cases,
                    is_continuing_activity=req.is_continuing_activity,
                    bank_policy_pack=pack,
                    signer=signer if req.sign else None,
                )
                out["longitudinal_certificate"] = lc.to_dict()
                if lc.status != "VERIFIED":
                    ok_all = False
                subj = prop.subject_id
            else:
                subj = (req.subject_id or "").strip()
            if req.check_ctr_aggregation:
                if not subj:
                    raise ValueError("subject_id or proposal is required when check_ctr_aggregation=True")
                ctr = audit_ctr_cash_aggregation(
                    led,
                    subj,
                    business_day_tz=req.business_day_tz,
                    declared_ctr_days=req.declared_ctr_days,
                    signer=signer if req.sign else None,
                )
                out["ctr_certificate"] = ctr.to_dict()
                if ctr.status != "VERIFIED":
                    ok_all = False
            if not out:
                raise ValueError("Provide 'proposal' and/or set 'check_ctr_aggregation=True'")
            out["verified"] = ok_all
            if req.sign:
                out["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
            return out
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Longitudinal/CTR verification failed: {exc}") from None

    @app.post("/v1/dossier/verify")
    def dossier_verify_endpoint(req: DossierVerifyRequest) -> dict[str, Any]:
        """Verify an MRM Examination Dossier manifest digest, signature, and tipping-off audience scope."""
        from .dossier import verify_mrm_examination_dossier

        try:
            pub_pem = req.public_key_pem.encode("utf-8") if req.public_key_pem else None
            gov_pub_pem = (
                req.governance_root_public_key_pem.encode("utf-8")
                if req.governance_root_public_key_pem
                else None
            )
            trust_root_obj = load_optional_trust_root(req.trust_root)
            exp_aud: Any = req.expected_audience
            ok_d, errs_d, summary = verify_mrm_examination_dossier(
                req.dossier_manifest,
                public_key_pem=pub_pem,
                expected_audience=exp_aud,
                trust_root=trust_root_obj,
                governance_root_public_key_pem=gov_pub_pem,
                trust_evaluation_time_utc=req.trust_evaluation_time_utc,
            )
            summary["verified"] = ok_d
            summary["errors"] = errs_d
            return summary
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"MRM dossier verification failed: {exc}") from None

    @app.post("/v1/queue/prove")
    def queue_prove_endpoint(req: ProveQueueRequest) -> dict[str, Any]:
        """7th-morphism pi_QUEUE population alert queue completeness prover (zero tipping-off leak)."""
        from .federation import WitnessQuorumPolicy
        from .queue_completeness import (
            QueueCaseProofEntry,
            load_alert_queue_manifest,
            prove_alert_queue_completeness,
        )

        try:
            manifest = load_alert_queue_manifest(req.queue_manifest)
            proofs = [QueueCaseProofEntry.from_dict(p) for p in req.case_proofs]
            trust_root_obj = load_optional_trust_root(req.trust_root)
            qpol = (
                WitnessQuorumPolicy.from_dict(req.expected_quorum_policy)
                if req.expected_quorum_policy is not None
                else None
            )
            eff_log_pub = (
                req.log_public_key_pem.encode("utf-8")
                if req.log_public_key_pem
                else (None if trust_root_obj is not None else tlog.signer.public_key_pem())
            )
            cert = prove_alert_queue_completeness(
                manifest,
                proofs,
                log_public_key_pem=eff_log_pub,
                authorized_policy_digests=tuple(req.authorized_policy_digests) if req.authorized_policy_digests else None,
                max_decision_latency_hours=req.max_decision_latency_hours,
                compiler_public_key_pem=(
                    req.compiler_public_key_pem.encode("utf-8")
                    if req.compiler_public_key_pem
                    else (None if trust_root_obj is not None else signer.public_key_pem())
                ),
                witness_quorum_policy=qpol,
                signer=signer if req.sign else None,
                trust_root=trust_root_obj,
                evaluation_time_utc=req.trust_evaluation_time_utc,
            )
            out = cert.to_dict()
            out["verified"] = cert.status == "VERIFIED"
            if req.sign:
                out["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
            return out
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Alert queue completeness audit failed: {exc}") from None

    @app.post("/v1/reconcile/ps01")
    def reconcile_ps01_endpoint(
        req: ReconcilePS01Request,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """Enacted OCC Final Rule 12 CFR Part 15 weekly Form PS-01 prudential reserve & par-redemption prover."""
        from .reconciliation import audit_occ_part15_ps01_reserves

        idem_key = _extract_idempotency_key(request, req.idempotency_key)
        req_dict_for_idem = req.model_dump(mode="json", exclude={"idempotency_key"})

        def _do_ps01() -> dict[str, Any]:
            try:
                stmt = parse_iso20022_camt053(req.camt053_xml.encode("utf-8")) if req.camt053_xml else None
                att = audit_occ_part15_ps01_reserves(
                    req.issuer_id,
                    req.total_outstanding_token_liabilities,
                    req.reserve_holdings,
                    redemption_records=req.redemption_records,
                    camt053_statement=stmt,
                    currency=req.currency,
                    min_daily_liquidity_ratio=req.min_daily_liquidity_ratio,
                    max_tbill_maturity_days=req.max_tbill_maturity_days,
                    max_redemption_business_days=req.max_redemption_business_days,
                    business_day_tz=req.business_day_tz,
                    reporting_period_end_utc=req.reporting_period_end_utc,
                    signer=signer if req.sign else None,
                    transparency_log=tlog if req.log_to_scitt else None,
                )
                out = att.to_dict()
                out["verified"] = att.status == "COMPLIANT"
                if req.sign:
                    out["signer_public_key_pem"] = signer.public_key_pem().decode("utf-8")
                return out
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"OCC Form PS-01 prudential audit failed: {exc}") from None

        return rt.idempotency.execute_idempotent(
            endpoint="POST /v1/reconcile/ps01",
            raw_key=idem_key,
            request_payload=req_dict_for_idem,
            response_obj=response,
            telemetry=rt.telemetry,
            work=_do_ps01,
        )

    @app.post("/v1/goaml-xml/validate")
    def validate_goaml_xml_endpoint(req: VerifyXMLRequest) -> dict[str, Any]:
        """Fail-closed UNODC goAML 5.0 / EU AMLR Art. 69 STR XML validator (forbids XXE/DTD & truncated wallets)."""
        from .goaml_xml import validate_goaml_str_xml

        res = validate_goaml_str_xml(req.xml_text.encode("utf-8"))
        return res.to_dict()
