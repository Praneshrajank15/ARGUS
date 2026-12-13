"""24-Hour Swappable Zero-Extra-Dep Stdlib Proposer Adapter (`argus_verify/llm_adapter.py`).

Wraps untrusted external or local LLM endpoints (OpenAI-compatible, Anthropic, Gemini,
local Ollama, or deterministic in-memory callables) strictly with Python standard library
(`urllib.request` + `http.client` + `socket` + `ipaddress` + `json` — zero extra PyPI
dependencies) and enforces fail-closed security & schema invariants before proposals
reach the verification kernel:

  1. Socket-Pinned Anti-SSRF & DNS-Rebinding Isolation: explicit OpenerDirector with
     custom HTTP/HTTPS handlers only (zero FileHandler, FTPHandler, DataHandler, or
     ambient ProxyHandler), static + connect-time peer-IP validation blocking cloud
     metadata IMDS (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal` — always
     blocked even with `allow_private_network=True`), unspecified/multicast/reserved IPs,
     IPv4-mapped IPv6 (`::ffff:...`), 6to4/Teredo embedded IPs, RFC 1918/CGNAT/ULA private
     ranges (unless `allow_private_network=True`), and loopback (unless `allow_loopback_http=True`
     or `allow_private_network=True`).
  2. Zero-Redirect Credential Protection: HTTP `301`/`302`/`303`/`307`/`308` redirects
     are rejected fail-closed so `Authorization`, `x-api-key`, and `x-goog-api-key`
     headers can never be exfiltrated across origins.
  3. True Monotonic Wall-Clock Deadline & 256 KiB Cap: chunked reads enforce a total
     monotonic deadline (defeating Slowloris trickle-read hangs) and `<= 256 KiB` ceiling.
  4. Header CTL-Injection Defense & Secret Scrubbing: rejects CR/LF/CTL bytes in keys,
     headers, and models; scrubs secrets from `__repr__` and error strings.
  5. Strict Untrusted JSON Validation: rejects duplicate JSON keys (`object_pairs_hook`),
     conflicting multi-fence markdown smuggling, binary JSON floats & `NaN`/`Infinity`
     (on both JSON strings and `Mapping` inputs), strict `ProposedInvestigation.model_validate`
     (`extra="forbid"`), and `(expected_case_id, expected_subject_id)` binding.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal, Protocol, runtime_checkable

from .canonical import decimal_string, sha256_hex
from .claim_ir import (
    ClaimIR,
    ClaimIRError,
    build_claim_ir_json_schema,
    compile_claim_ir_submission_to_proposal,
)
from .ledger import CanonicalLedger
from .policy import BankPolicyPack
from .proposer import ClaimIRSubmission, ProposedInvestigation
from .repair import RepairFeedback, RepairRunResult, verify_and_repair
from .verifier import VerificationPolicy

MAX_LLM_RESPONSE_BYTES: int = 256 * 1024  # 256 KiB hard response cap
_READ_CHUNK_BYTES: int = 16 * 1024  # 16 KiB bounded chunk size for deadline checks
DEFAULT_TIMEOUT_SECONDS: float = 30.0
MAX_TIMEOUT_SECONDS: float = 300.0
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_FORBIDDEN_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_FENCED_BLOCK_RE = re.compile(
    r"```(?:[a-zA-Z0-9_+-]+)?\s*\r?\n(.*?)\r?\n?```",
    re.DOTALL,
)


class LLMAdapterError(ValueError):
    """Base fail-closed exception raised by swappable LLM proposer adapters."""


class LLMAdapterConfigError(LLMAdapterError):
    """Raised on invalid adapter configuration, insecure/SSRF URL, CTL header, or missing API key."""


class LLMAdapterTransportError(LLMAdapterError):
    """Raised on HTTP status errors, timeouts/deadlines, blocked redirects, or >256 KiB payloads."""


class LLMAdapterValidationError(LLMAdapterError):
    """Raised when untrusted LLM output violates JSON, duplicate-key, float, schema, or target-binding rules."""


def _validate_timeout(timeout_seconds: float) -> float:
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise LLMAdapterConfigError("timeout_seconds must be a finite number")
    val = float(timeout_seconds)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_SECONDS:
        raise LLMAdapterConfigError(
            f"timeout_seconds must satisfy 0 < timeout <= {MAX_TIMEOUT_SECONDS} (got {timeout_seconds!r})"
        )
    return val


def _validate_max_bytes(max_response_bytes: int) -> int:
    if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int):
        raise LLMAdapterConfigError("max_response_bytes must be an integer")
    if max_response_bytes <= 0 or max_response_bytes > MAX_LLM_RESPONSE_BYTES:
        raise LLMAdapterConfigError(
            f"max_response_bytes must satisfy 0 < cap <= {MAX_LLM_RESPONSE_BYTES} (got {max_response_bytes!r})"
        )
    return max_response_bytes


def _validate_no_ctl_chars(label: str, value: str) -> str:
    for ch in value:
        code = ord(ch)
        if code < 32 or code == 127:
            raise LLMAdapterConfigError(
                f"{label} contains forbidden ASCII control character (0x{code:02x})"
            )
    return value


_NAT64_WELL_KNOWN_V6 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_V6 = ipaddress.ip_network("64:ff9b:1::/48")
_AWS_IMDS_V6 = ipaddress.ip_network("fd00:ec2::/32")


def _validate_single_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
    allow_private_network: bool,
) -> None:
    """Enforce fail-closed SSRF IP policy on a normalized IPv4/IPv6 address."""
    # Unwrap IPv4-mapped IPv6, 6to4, Teredo, RFC 6052 NAT64, and unconditionally block AWS IPv6 IMDS
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _AWS_IMDS_V6:
            raise LLMAdapterConfigError(f"Forbidden IPv6 cloud metadata endpoint IP: {ip}")
        if ip.ipv4_mapped is not None:
            _validate_single_ip(
                ip.ipv4_mapped,
                allow_loopback=allow_loopback,
                allow_private_network=allow_private_network,
            )
            return
        if ip in _NAT64_WELL_KNOWN_V6:
            embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            _validate_single_ip(
                embedded_v4,
                allow_loopback=allow_loopback,
                allow_private_network=allow_private_network,
            )
            if not allow_private_network:
                raise LLMAdapterConfigError(f"RFC 6052 NAT64 endpoint IP {ip} is forbidden")
            return
        if ip in _NAT64_LOCAL_V6:
            raise LLMAdapterConfigError(f"RFC 8215 local-use NAT64 endpoint IP {ip} is unconditionally forbidden")
        if ip.sixtofour is not None:
            _validate_single_ip(
                ip.sixtofour,
                allow_loopback=allow_loopback,
                allow_private_network=allow_private_network,
            )
            if not allow_private_network:
                raise LLMAdapterConfigError(f"IPv6 6to4 transition endpoint IP {ip} is forbidden")
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            _validate_single_ip(
                server_ip,
                allow_loopback=allow_loopback,
                allow_private_network=allow_private_network,
            )
            _validate_single_ip(
                client_ip,
                allow_loopback=allow_loopback,
                allow_private_network=allow_private_network,
            )
            if not allow_private_network:
                raise LLMAdapterConfigError(f"IPv6 Teredo tunnel endpoint IP {ip} is forbidden")

    # Link-local / Cloud IMDS (169.254.0.0/16, fe80::/10), unspecified (0.0.0.0, ::),
    # reserved (incl. deprecated ::169.254.169.254 & SIIT ::ffff:0:169.254.169.254),
    # and multicast are ALWAYS blocked even when allow_private_network=True.
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        raise LLMAdapterConfigError(
            f"Forbidden link-local/IMDS, reserved, unspecified, or multicast endpoint IP: {ip}"
        )

    if ip.is_loopback:
        if allow_loopback or allow_private_network:
            return
        raise LLMAdapterConfigError(
            f"Loopback endpoint IP {ip} is forbidden unless allow_loopback_http=True or allow_private_network=True"
        )

    if ip.is_private or not ip.is_global:
        if allow_private_network:
            return
        raise LLMAdapterConfigError(
            f"Private or non-global endpoint IP {ip} is forbidden unless allow_private_network=True"
        )


def _validate_ip_address(
    ip_str: str,
    *,
    allow_loopback: bool = False,
    allow_private_network: bool = False,
) -> None:
    """Validate a resolved or literal IP address string against SSRF boundaries."""
    cleaned = ip_str.strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise LLMAdapterConfigError(f"Invalid endpoint IP address {ip_str!r}: {exc}") from None
    _validate_single_ip(
        ip,
        allow_loopback=allow_loopback,
        allow_private_network=allow_private_network,
    )


def _validate_endpoint_url(
    url: str,
    *,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
) -> str:
    raw = url.strip()
    if not raw:
        raise LLMAdapterConfigError("Endpoint URL must be non-empty")
    _validate_no_ctl_chars("endpoint URL", raw)
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").lower()
    host = raw_host.rstrip(".")
    if not host:
        raise LLMAdapterConfigError(f"Endpoint URL missing hostname: {raw!r}")
    if parsed.username is not None or parsed.password is not None:
        raise LLMAdapterConfigError("Credentials embedded in endpoint URL are forbidden; use headers")

    if host in _FORBIDDEN_METADATA_HOSTS:
        raise LLMAdapterConfigError(f"Cloud metadata hostname {host!r} is forbidden")

    if scheme == "https":
        pass
    elif scheme == "http" and allow_loopback_http and host in LOOPBACK_HOSTS:
        pass
    else:
        raise LLMAdapterConfigError(
            f"Unsupported or insecure endpoint URL scheme/host ({scheme}://{host}); "
            "HTTPS is required (loopback HTTP allowed only when allow_loopback_http=True)"
        )

    # Static IP literal / localhost SSRF enforcement (connect-time validation also runs on DNS results)
    if host in ("localhost", "localhost.localdomain"):
        if not (allow_loopback_http or allow_private_network):
            raise LLMAdapterConfigError(
                f"Loopback hostname {host!r} is forbidden unless allow_loopback_http=True or allow_private_network=True"
            )
    else:
        try:
            ip = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            ip = None
        if ip is not None:
            _validate_single_ip(
                ip,
                allow_loopback=allow_loopback_http,
                allow_private_network=allow_private_network,
            )

    query_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    for qk, _ in query_params:
        if qk.lower() in ("key", "api_key", "apikey", "access_token", "token"):
            raise LLMAdapterConfigError(
                f"API credentials in URL query parameter '{qk}' are forbidden; pass via HTTP headers"
            )
    return raw


def _scrub_secrets(message: str, secrets: Sequence[str]) -> str:
    out = message
    for sec in secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "***REDACTED***")
    return out


def _open_pinned_validated_socket(
    host: str,
    port: int,
    timeout: float | None,
    *,
    allow_loopback: bool,
    allow_private_network: bool,
    deadline: float | None = None,
) -> socket.socket:
    """Resolve DNS once, validate every candidate peer IP against SSRF rules, and connect directly."""
    eff_deadline = deadline if deadline is not None else (
        time.monotonic() + float(timeout) if timeout is not None else None
    )
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise LLMAdapterTransportError(f"DNS resolution returned no addresses for {host!r}")

    # Fail closed if ANY resolved record points to a forbidden IP (defeats round-robin/DNS-rebinding bypass)
    for _af, _socktype, _proto, _canonname, sockaddr in infos:
        _validate_ip_address(
            str(sockaddr[0]),
            allow_loopback=allow_loopback,
            allow_private_network=allow_private_network,
        )

    last_err: OSError | None = None
    for af, socktype, proto, _canonname, sockaddr in infos:
        if eff_deadline is not None:
            remaining = eff_deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("Proposer socket connect exceeded shared wall-clock deadline")
            step_timeout: float | None = max(0.05, remaining)
        else:
            step_timeout = timeout
        sock = socket.socket(af, socktype, proto)
        try:
            if step_timeout is not None:
                sock.settimeout(step_timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            sock.close()
    assert last_err is not None
    raise last_err


class _PinnedSafeHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinning TCP sockets to SSRF-validated resolved IPs (defeats DNS rebinding)."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: float | None = None,
        *,
        allow_loopback: bool = False,
        allow_private_network: bool = False,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._allow_loopback = allow_loopback
        self._allow_private_network = allow_private_network

    def connect(self) -> None:
        self.sock = _open_pinned_validated_socket(
            self.host,
            self.port,
            self.timeout,
            allow_loopback=self._allow_loopback,
            allow_private_network=self._allow_private_network,
        )


class _PinnedSafeHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinning TLS sockets to SSRF-validated resolved IPs with strict SNI verification."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        timeout: float | None = None,
        context: ssl.SSLContext | None = None,
        allow_loopback: bool = False,
        allow_private_network: bool = False,
    ) -> None:
        tls_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(host, port=port, timeout=timeout, context=tls_ctx)
        self._tls_context = tls_ctx
        self._allow_loopback = allow_loopback
        self._allow_private_network = allow_private_network

    def connect(self) -> None:
        raw_sock = _open_pinned_validated_socket(
            self.host,
            self.port,
            self.timeout,
            allow_loopback=self._allow_loopback,
            allow_private_network=self._allow_private_network,
        )
        try:
            sni_host = self.host.strip("[]")
            self.sock = self._tls_context.wrap_socket(raw_sock, server_hostname=sni_host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedSafeHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, allow_loopback: bool, allow_private_network: bool) -> None:
        super().__init__()
        self._allow_loopback = allow_loopback
        self._allow_private_network = allow_private_network

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        def _factory(host: str, **kwargs: Any) -> _PinnedSafeHTTPConnection:
            return _PinnedSafeHTTPConnection(
                host,
                timeout=kwargs.get("timeout"),
                allow_loopback=self._allow_loopback,
                allow_private_network=self._allow_private_network,
            )

        return self.do_open(_factory, req)


class _PinnedSafeHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        *,
        context: ssl.SSLContext,
        allow_loopback: bool,
        allow_private_network: bool,
    ) -> None:
        super().__init__(context=context)
        self._ssl_context = context
        self._allow_loopback = allow_loopback
        self._allow_private_network = allow_private_network

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        def _factory(host: str, **kwargs: Any) -> _PinnedSafeHTTPSConnection:
            return _PinnedSafeHTTPSConnection(
                host,
                timeout=kwargs.get("timeout"),
                context=self._ssl_context,
                allow_loopback=self._allow_loopback,
                allow_private_network=self._allow_private_network,
            )

        return self.do_open(_factory, req)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker preventing cross-origin x-api-key / x-goog-api-key exfiltration."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise LLMAdapterTransportError(
            f"HTTP {code} redirect to {urllib.parse.urlsplit(newurl).scheme or 'unknown'} endpoint "
            "is forbidden on proposer API requests (protects API keys against redirect exfiltration)"
        )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Fail closed on duplicate JSON object keys (eliminates first-wins vs last-wins split-brain)."""
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise LLMAdapterValidationError(f"Duplicate JSON object key {k!r} is forbidden")
        obj[k] = v
    return obj


def _assert_no_binary_floats(value: Any, path: str = "$") -> None:
    """Recursively reject binary Python float / NaN / Infinity values inside Mapping inputs."""
    if isinstance(value, float):
        raise LLMAdapterValidationError(
            f"Binary JSON float {value!r} at {path} is forbidden in ProposedInvestigation; "
            "serialize monetary values as strings"
        )
    if isinstance(value, Mapping):
        for k, v in value.items():
            _assert_no_binary_floats(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _assert_no_binary_floats(item, f"{path}[{idx}]")


def _read_bounded_with_deadline(
    resp: Any,
    *,
    cap: int,
    deadline: float,
    timeout_seconds: float,
) -> bytes:
    """Read an HTTP response in bounded chunks enforcing both byte ceiling and monotonic wall-clock deadline."""
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise LLMAdapterTransportError(
                f"Proposer HTTP response exceeded wall-clock deadline ({timeout_seconds:.2f}s)"
            )
        # Tighten the underlying socket read timeout to the remaining wall-clock budget
        raw_fp = getattr(resp, "fp", None)
        raw_sock = getattr(getattr(raw_fp, "raw", None), "_sock", None)
        if raw_sock is not None and hasattr(raw_sock, "settimeout"):
            try:
                raw_sock.settimeout(max(0.001, remaining))
            except OSError:
                pass
        to_read = min(_READ_CHUNK_BYTES, (cap + 1) - total)
        chunk: bytes = resp.read(to_read)
        if time.monotonic() > deadline:
            raise LLMAdapterTransportError(
                f"Proposer HTTP response exceeded wall-clock deadline ({timeout_seconds:.2f}s)"
            )
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > cap:
            raise LLMAdapterTransportError(
                f"Proposer HTTP response exceeded maximum allowed size cap ({cap} bytes)"
            )
    return b"".join(chunks)


def _build_strict_opener(
    *,
    allow_loopback_http: bool,
    allow_private_network: bool,
) -> urllib.request.OpenerDirector:
    """Build an isolated OpenerDirector containing ONLY pinned HTTP/HTTPS + no-redirect handlers."""
    ssl_ctx = ssl.create_default_context()
    opener = urllib.request.OpenerDirector()
    opener.add_handler(
        _PinnedSafeHTTPHandler(
            allow_loopback=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
    )
    opener.add_handler(
        _PinnedSafeHTTPSHandler(
            context=ssl_ctx,
            allow_loopback=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
    )
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


def _post_json_bounded(
    url: str,
    *,
    headers: Mapping[str, str],
    payload: Mapping[str, Any],
    timeout_seconds: float,
    max_response_bytes: int,
    allow_loopback_http: bool = False,
    allow_private_network: bool = False,
    secret_tokens: Sequence[str] = (),
) -> dict[str, Any]:
    """Execute a bounded, SSRF-pinned, redirect-free stdlib HTTP(S) JSON POST."""
    safe_url = _validate_endpoint_url(
        url,
        allow_loopback_http=allow_loopback_http,
        allow_private_network=allow_private_network,
    )
    timeout = _validate_timeout(timeout_seconds)
    cap = _validate_max_bytes(max_response_bytes)

    body_bytes = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    req_headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "User-Agent": "argus-verify-proposer-adapter/1.1",
    }
    for hk, hv in headers.items():
        sk = _validate_no_ctl_chars("HTTP header name", str(hk))
        sv = _validate_no_ctl_chars(f"HTTP header value ({sk})", str(hv))
        req_headers[sk] = sv

    req = urllib.request.Request(safe_url, data=body_bytes, headers=req_headers, method="POST")
    opener = _build_strict_opener(
        allow_loopback_http=allow_loopback_http,
        allow_private_network=allow_private_network,
    )

    deadline = time.monotonic() + timeout
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = _read_bounded_with_deadline(
                resp,
                cap=cap,
                deadline=deadline,
                timeout_seconds=timeout,
            )
    except LLMAdapterError:
        raise
    except urllib.error.HTTPError as exc:
        err_preview = ""
        try:
            err_preview = exc.read(512).decode("utf-8", errors="replace")
        except Exception:
            err_preview = ""
        msg = _scrub_secrets(
            f"HTTP {exc.code} from proposer endpoint: {err_preview.strip() or exc.reason}",
            secret_tokens,
        )
        raise LLMAdapterTransportError(msg) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        msg = _scrub_secrets(f"Proposer transport failure: {type(exc).__name__}: {exc}", secret_tokens)
        raise LLMAdapterTransportError(msg) from None

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LLMAdapterValidationError(f"Proposer HTTP response was not valid UTF-8: {exc}") from None

    try:
        parsed = json.loads(decoded, object_pairs_hook=_reject_duplicate_json_keys)
    except LLMAdapterValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise LLMAdapterValidationError(f"Proposer HTTP response envelope was not valid JSON: {exc}") from None

    if not isinstance(parsed, dict):
        raise LLMAdapterValidationError("Proposer HTTP response envelope must be a JSON object")
    return parsed


def strip_markdown_fences(raw_text: str) -> str:
    """Strip a single markdown code fence (```json ... ```) and fail closed on conflicting multi-fence blocks."""
    text = raw_text.strip()
    if not text:
        return ""
    matches = _FENCED_BLOCK_RE.findall(text)
    if len(matches) > 1:
        raise LLMAdapterValidationError(
            f"Ambiguous untrusted proposer output: expected at most 1 markdown code fence, found {len(matches)}"
        )
    if len(matches) == 1:
        return str(matches[0]).strip()
    return text


def _reject_json_float(val: str) -> Any:
    raise LLMAdapterValidationError(
        f"Binary JSON float {val!r} is forbidden in ProposedInvestigation; serialize monetary values as strings"
    )


def _reject_json_constant(val: str) -> Any:
    raise LLMAdapterValidationError(f"Non-standard JSON constant {val!r} is forbidden in ProposedInvestigation")


def parse_and_validate_proposal(
    raw_output: str | bytes | Mapping[str, Any] | ProposedInvestigation,
    *,
    expected_case_id: str,
    expected_subject_id: str,
    proposer_model: str,
    prompt_digest: str,
    max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
) -> ProposedInvestigation:
    """Fail-closed parser & validator turning untrusted model output into ProposedInvestigation.

    Enforces size cap, single-fence stripping, duplicate JSON key rejection, binary float
    and NaN/Infinity rejection (for both raw text and Mapping inputs), strict Pydantic v2
    `extra="forbid"` validation, authoritative `(proposer_model, proposer_prompt_digest)`
    stamping, and exact `(expected_case_id, expected_subject_id)` binding.
    """
    cap = _validate_max_bytes(max_response_bytes)
    payload: Mapping[str, Any]

    if isinstance(raw_output, ProposedInvestigation):
        payload = raw_output.model_dump(mode="json")
    elif isinstance(raw_output, Mapping):
        _assert_no_binary_floats(raw_output)
        try:
            encoded = json.dumps(dict(raw_output), separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise LLMAdapterValidationError(f"Proposer mapping is not valid strict JSON: {exc}") from None
        if len(encoded) > cap:
            raise LLMAdapterValidationError(f"Proposer payload exceeded {cap}-byte cap")
        payload = raw_output
    else:
        if isinstance(raw_output, bytes):
            if len(raw_output) > cap:
                raise LLMAdapterValidationError(f"Proposer output exceeded {cap}-byte cap")
            try:
                text = raw_output.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise LLMAdapterValidationError(f"Proposer output is not valid UTF-8: {exc}") from None
        elif isinstance(raw_output, str):
            raw_utf8 = raw_output.encode("utf-8")
            if len(raw_utf8) > cap:
                raise LLMAdapterValidationError(f"Proposer output exceeded {cap}-byte cap")
            text = raw_output
        else:
            raise LLMAdapterValidationError(f"Unsupported proposer output type: {type(raw_output).__name__}")

        cleaned = strip_markdown_fences(text)
        if not cleaned:
            raise LLMAdapterValidationError("Untrusted proposer returned empty output")
        try:
            loaded = json.loads(
                cleaned,
                parse_float=_reject_json_float,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except LLMAdapterValidationError:
            raise
        except json.JSONDecodeError as exc:
            raise LLMAdapterValidationError(f"Untrusted proposer output is not valid JSON: {exc}") from None
        if not isinstance(loaded, dict):
            raise LLMAdapterValidationError("Untrusted proposer JSON root must be an object")
        payload = loaded

    try:
        proposal = ProposedInvestigation.model_validate(payload)
    except Exception as exc:
        raise LLMAdapterValidationError(f"ProposedInvestigation schema validation failed: {exc}") from None

    # Fail closed on proposer case/subject substitution attacks
    if proposal.case_id != expected_case_id or proposal.subject_id != expected_subject_id:
        raise LLMAdapterValidationError(
            f"Untrusted proposer target mismatch: expected (case_id={expected_case_id!r}, "
            f"subject_id={expected_subject_id!r}), got (case_id={proposal.case_id!r}, "
            f"subject_id={proposal.subject_id!r})"
        )

    return proposal.model_copy(
        update={
            "proposer_model": proposer_model,
            "proposer_prompt_digest": prompt_digest,
        }
    )


def parse_and_validate_claim_ir(
    raw_output: str | bytes | Mapping[str, Any] | ClaimIRSubmission | ClaimIR,
    ledger: CanonicalLedger,
    *,
    expected_case_id: str,
    expected_subject_id: str,
    proposer_model: str,
    prompt_digest: str,
    max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
) -> ProposedInvestigation:
    """Fail-closed primary ClaimIR ingestion parser compiling untrusted model bindings into ProposedInvestigation.

    Eliminates free-form prose hallucination & arithmetic ambiguity by construction: untrusted proposers
    submit ONLY typed `ClaimIRSubmission` (or bare `ClaimIR`) JSON bindings, and this boundary validates
    strict JSON hygiene, rejects floats/duplicate keys, enforces `(expected_case_id, expected_subject_id)`
    binding, and deterministically compiles `sections`, `factual_claims`, `span_proofs`, and
    `ClaimIRCompilationProof` directly from `ledger`.
    """
    cap = _validate_max_bytes(max_response_bytes)
    submission: ClaimIRSubmission

    if isinstance(raw_output, ClaimIRSubmission):
        submission = raw_output
    elif isinstance(raw_output, ClaimIR):
        submission = ClaimIRSubmission(claim_ir=raw_output)
    else:
        payload: Mapping[str, Any]
        if isinstance(raw_output, Mapping):
            _assert_no_binary_floats(raw_output)
            try:
                encoded = json.dumps(dict(raw_output), separators=(",", ":"), allow_nan=False).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise LLMAdapterValidationError(f"ClaimIR mapping is not valid strict JSON: {exc}") from None
            if len(encoded) > cap:
                raise LLMAdapterValidationError(f"ClaimIR payload exceeded {cap}-byte cap")
            payload = raw_output
        else:
            if isinstance(raw_output, bytes):
                if len(raw_output) > cap:
                    raise LLMAdapterValidationError(f"ClaimIR output exceeded {cap}-byte cap")
                try:
                    text = raw_output.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise LLMAdapterValidationError(f"ClaimIR output is not valid UTF-8: {exc}") from None
            elif isinstance(raw_output, str):
                raw_utf8 = raw_output.encode("utf-8")
                if len(raw_utf8) > cap:
                    raise LLMAdapterValidationError(f"ClaimIR output exceeded {cap}-byte cap")
                text = raw_output
            else:
                raise LLMAdapterValidationError(f"Unsupported ClaimIR output type: {type(raw_output).__name__}")

            cleaned = strip_markdown_fences(text)
            if not cleaned:
                raise LLMAdapterValidationError("Untrusted ClaimIR proposer returned empty output")
            try:
                loaded = json.loads(
                    cleaned,
                    parse_float=_reject_json_float,
                    parse_constant=_reject_json_constant,
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            except LLMAdapterValidationError:
                raise
            except json.JSONDecodeError as exc:
                raise LLMAdapterValidationError(f"Untrusted ClaimIR output is not valid JSON: {exc}") from None
            if not isinstance(loaded, dict):
                raise LLMAdapterValidationError("Untrusted ClaimIR JSON root must be an object")
            payload = loaded

        try:
            if "claim_ir" in payload:
                submission = ClaimIRSubmission.model_validate(payload)
            else:
                ir_only = ClaimIR.model_validate(payload)
                submission = ClaimIRSubmission(claim_ir=ir_only)
        except Exception as exc:
            raise LLMAdapterValidationError(f"ClaimIRSubmission schema validation failed: {exc}") from None

    if submission.claim_ir.case_id != expected_case_id or submission.claim_ir.subject_id != expected_subject_id:
        raise LLMAdapterValidationError(
            f"Untrusted ClaimIR target mismatch: expected (case_id={expected_case_id!r}, "
            f"subject_id={expected_subject_id!r}), got (case_id={submission.claim_ir.case_id!r}, "
            f"subject_id={submission.claim_ir.subject_id!r})"
        )

    try:
        proposal, _ = compile_claim_ir_submission_to_proposal(
            submission,
            ledger,
            proposer_model_override=proposer_model,
            proposer_prompt_digest=prompt_digest,
        )
    except (ClaimIRError, ValueError) as exc:
        raise LLMAdapterValidationError(f"ClaimIR compilation failed against pinned ledger: {exc}") from None
    return proposal


def build_claim_ir_prompt(
    *,
    case_id: str,
    subject_id: str,
    ledger: CanonicalLedger,
    attempt: int = 1,
    feedback: RepairFeedback | None = None,
    policy_pack: BankPolicyPack | None = None,
    extra_context: str = "",
) -> tuple[str, str]:
    """Deterministically serialize pinned ledger context into a structural ClaimIRSubmission prompt & SHA-256."""
    eligible_txs: list[dict[str, Any]] = []
    reversed_tx_ids: list[str] = []
    for tx_id in sorted(ledger.transactions):
        ok, reason = ledger.eligibility(tx_id)
        if not ok:
            if reason == "REVERSED_ORIGINAL_EVENT":
                reversed_tx_ids.append(tx_id)
            continue
        tx = ledger.transactions[tx_id]
        item: dict[str, Any] = {
            "id": tx.id,
            "event_type": tx.event_type,
            "source_account_id": tx.source_account_id,
            "target_account_id": tx.target_account_id,
            "net_amount": decimal_string(ledger.net_amount(tx.id)),
            "currency": tx.currency,
            "event_at": tx.event_at,
        }
        if tx.fx_counter_currency and tx.fx_counter_amount:
            c_amt = ledger.net_counter_amount(tx.id)
            item["fx_counter_currency"] = tx.fx_counter_currency
            item["fx_counter_amount"] = decimal_string(c_amt) if c_amt is not None else tx.fx_counter_amount
        eligible_txs.append(item)

    entities_summary = [
        {"id": e.id, "name": e.name, "entity_type": e.entity_type, "country": e.country}
        for e in (ledger.entities[eid] for eid in sorted(ledger.entities))
    ]
    rels_summary = [
        {
            "id": r.id,
            "entity_id": r.entity_id,
            "account_id": r.account_id,
            "role": r.role,
            "valid_from": r.valid_from,
            "valid_to": r.valid_to,
        }
        for r in sorted(ledger.relationships, key=lambda x: x.id)
    ]

    parts = [
        "Return ONLY one valid JSON object matching the argus-verify ClaimIRSubmission schema (STRUCTURAL_CLAIM_IR_V1).",
        "DO NOT write free-form prose sections or calculate monetary totals yourself: select ONLY typed bindings "
        "(event_legs, aggregates, flow_chains, ownerships, no_threshold_breaches, reversal_clearances, exclusions, "
        "typed_holes) referencing exact IDs from the pinned ledger. The deterministic ClaimIR compiler will synthesize "
        "exact conserved totals, dates, directions, and grounded SAR sections automatically.",
        f"case_id: {case_id}",
        f"subject_id: {subject_id}",
        f"ledger_digest: {ledger.ledger_digest()}",
        f"attempt: {attempt}",
        f"entities: {json.dumps(entities_summary, sort_keys=True)}",
        f"relationships: {json.dumps(rels_summary, sort_keys=True)}",
        f"eligible_transactions: {json.dumps(eligible_txs, sort_keys=True)}",
        f"reversed_original_event_ids: {json.dumps(reversed_tx_ids)}",
    ]
    if policy_pack is not None:
        parts.append(
            f"policy_pack: id={policy_pack.policy_id} version={policy_pack.policy_version} "
            f"digest={policy_pack.policy_digest()} rules={[r.rule_id for r in policy_pack.rules]}"
        )
    if extra_context.strip():
        parts.append(f"additional_context: {extra_context.strip()}")
    if feedback is not None:
        parts.append("REPAIR_DIRECTIVES:\n" + feedback.to_prompt_text())

    prompt = "\n".join(parts)
    return prompt, sha256_hex(prompt.encode("utf-8"))


def build_proposer_prompt(
    *,
    case_id: str,
    subject_id: str,
    ledger: CanonicalLedger,
    attempt: int = 1,
    feedback: RepairFeedback | None = None,
    policy_pack: BankPolicyPack | None = None,
    extra_context: str = "",
) -> tuple[str, str]:
    """Deterministically serialize pinned ledger context + repair directives into a prompt & SHA-256."""
    eligible_txs: list[dict[str, Any]] = []
    for tx_id in sorted(ledger.transactions):
        ok, _ = ledger.eligibility(tx_id)
        if not ok:
            continue
        tx = ledger.transactions[tx_id]
        item: dict[str, Any] = {
            "id": tx.id,
            "event_type": tx.event_type,
            "source_account_id": tx.source_account_id,
            "target_account_id": tx.target_account_id,
            "net_amount": decimal_string(ledger.net_amount(tx.id)),
            "currency": tx.currency,
            "event_at": tx.event_at,
            "posted_at": tx.posted_at,
        }
        if tx.fx_counter_currency and tx.fx_counter_amount:
            c_amt = ledger.net_counter_amount(tx.id)
            item["fx_counter_currency"] = tx.fx_counter_currency
            item["fx_counter_amount"] = decimal_string(c_amt) if c_amt is not None else tx.fx_counter_amount
        eligible_txs.append(item)

    entities_summary = [
        {"id": e.id, "name": e.name, "entity_type": e.entity_type, "country": e.country}
        for e in (ledger.entities[eid] for eid in sorted(ledger.entities))
    ]
    rels_summary = [
        {
            "id": r.id,
            "entity_id": r.entity_id,
            "account_id": r.account_id,
            "role": r.role,
            "valid_from": r.valid_from,
            "valid_to": r.valid_to,
        }
        for r in sorted(ledger.relationships, key=lambda x: x.id)
    ]

    parts = [
        "Return ONLY one valid JSON object matching the argus-verify ProposedInvestigation schema.",
        "Rules: serialize all monetary amounts as plain decimal strings (never JSON floats); "
        "do not repeat JSON keys; do not include extra keys; do not claim a SAR was filed; "
        "preserve exact case_id and subject_id.",
        f"case_id: {case_id}",
        f"subject_id: {subject_id}",
        f"ledger_digest: {ledger.ledger_digest()}",
        f"attempt: {attempt}",
        f"entities: {json.dumps(entities_summary, sort_keys=True)}",
        f"relationships: {json.dumps(rels_summary, sort_keys=True)}",
        f"eligible_transactions: {json.dumps(eligible_txs, sort_keys=True)}",
    ]
    if policy_pack is not None:
        parts.append(
            f"policy_pack: id={policy_pack.policy_id} version={policy_pack.policy_version} "
            f"digest={policy_pack.policy_digest()} rules={[r.rule_id for r in policy_pack.rules]}"
        )
    if extra_context.strip():
        parts.append(f"additional_context: {extra_context.strip()}")
    if feedback is not None:
        parts.append("REPAIR_DIRECTIVES:\n" + feedback.to_prompt_text())

    prompt = "\n".join(parts)
    return prompt, sha256_hex(prompt.encode("utf-8"))


@runtime_checkable
class ProposerAdapter(Protocol):
    """24-hour swappable protocol for any untrusted AI/LLM investigation proposer."""

    @property
    def provider_name(self) -> str: ...

    @property
    def model_name(self) -> str: ...

    def propose(
        self,
        *,
        case_id: str,
        subject_id: str,
        ledger: CanonicalLedger,
        attempt: int = 1,
        feedback: RepairFeedback | None = None,
        policy_pack: BankPolicyPack | None = None,
        extra_context: str = "",
    ) -> ProposedInvestigation: ...

    def as_proposer_fn(
        self,
        *,
        case_id: str,
        subject_id: str,
        ledger: CanonicalLedger,
        policy_pack: BankPolicyPack | None = None,
        extra_context: str = "",
    ) -> Callable[[int, RepairFeedback | None], ProposedInvestigation]: ...


class _BaseProposerAdapter:
    """Shared prompt construction, validation, and repair-loop binding for all adapters."""

    def __init__(
        self,
        *,
        provider_name: str,
        model_name: str,
        max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
    ) -> None:
        if not provider_name.strip():
            raise LLMAdapterConfigError("provider_name must be non-empty")
        if not model_name.strip():
            raise LLMAdapterConfigError("model_name must be non-empty")
        self._provider_name = _validate_no_ctl_chars("provider_name", provider_name.strip())
        self._model_name = _validate_no_ctl_chars("model_name", model_name.strip())
        self._max_response_bytes = _validate_max_bytes(max_response_bytes)

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def model_name(self) -> str:
        return self._model_name

    def _invoke_raw(
        self,
        prompt: str,
        *,
        attempt: int,
        feedback: RepairFeedback | None,
    ) -> str | bytes | Mapping[str, Any] | ProposedInvestigation | ClaimIRSubmission | ClaimIR:
        raise NotImplementedError

    def propose(
        self,
        *,
        case_id: str,
        subject_id: str,
        ledger: CanonicalLedger,
        attempt: int = 1,
        feedback: RepairFeedback | None = None,
        policy_pack: BankPolicyPack | None = None,
        extra_context: str = "",
    ) -> ProposedInvestigation:
        prompt, prompt_digest = build_proposer_prompt(
            case_id=case_id,
            subject_id=subject_id,
            ledger=ledger,
            attempt=attempt,
            feedback=feedback,
            policy_pack=policy_pack,
            extra_context=extra_context,
        )
        raw_output = self._invoke_raw(prompt, attempt=attempt, feedback=feedback)
        if isinstance(raw_output, (ClaimIRSubmission, ClaimIR)):
            return parse_and_validate_claim_ir(
                raw_output,
                ledger,
                expected_case_id=case_id,
                expected_subject_id=subject_id,
                proposer_model=f"{self._provider_name}:{self._model_name}",
                prompt_digest=prompt_digest,
                max_response_bytes=self._max_response_bytes,
            )
        return parse_and_validate_proposal(
            raw_output,
            expected_case_id=case_id,
            expected_subject_id=subject_id,
            proposer_model=f"{self._provider_name}:{self._model_name}",
            prompt_digest=prompt_digest,
            max_response_bytes=self._max_response_bytes,
        )

    def propose_claim_ir(
        self,
        *,
        case_id: str,
        subject_id: str,
        ledger: CanonicalLedger,
        attempt: int = 1,
        feedback: RepairFeedback | None = None,
        policy_pack: BankPolicyPack | None = None,
        extra_context: str = "",
    ) -> ProposedInvestigation:
        """Primary production ClaimIR-first proposer path: parses untrusted ClaimIR bindings and compiles deterministically."""
        prompt, prompt_digest = build_claim_ir_prompt(
            case_id=case_id,
            subject_id=subject_id,
            ledger=ledger,
            attempt=attempt,
            feedback=feedback,
            policy_pack=policy_pack,
            extra_context=extra_context,
        )
        raw_output = self._invoke_raw(prompt, attempt=attempt, feedback=feedback)
        if isinstance(raw_output, ProposedInvestigation):
            raise LLMAdapterValidationError(
                "ClaimIR-first proposer path requires ClaimIRSubmission/ClaimIR JSON, not free-form ProposedInvestigation"
            )
        return parse_and_validate_claim_ir(
            raw_output,
            ledger,
            expected_case_id=case_id,
            expected_subject_id=subject_id,
            proposer_model=f"{self._provider_name}:{self._model_name}",
            prompt_digest=prompt_digest,
            max_response_bytes=self._max_response_bytes,
        )

    def as_proposer_fn(
        self,
        *,
        case_id: str,
        subject_id: str,
        ledger: CanonicalLedger,
        policy_pack: BankPolicyPack | None = None,
        extra_context: str = "",
    ) -> Callable[[int, RepairFeedback | None], ProposedInvestigation]:
        def _call(attempt: int, feedback: RepairFeedback | None) -> ProposedInvestigation:
            return self.propose(
                case_id=case_id,
                subject_id=subject_id,
                ledger=ledger,
                attempt=attempt,
                feedback=feedback,
                policy_pack=policy_pack,
                extra_context=extra_context,
            )

        return _call

    def as_claim_ir_proposer_fn(
        self,
        *,
        case_id: str,
        subject_id: str,
        ledger: CanonicalLedger,
        policy_pack: BankPolicyPack | None = None,
        extra_context: str = "",
    ) -> Callable[[int, RepairFeedback | None], ProposedInvestigation]:
        def _call(attempt: int, feedback: RepairFeedback | None) -> ProposedInvestigation:
            return self.propose_claim_ir(
                case_id=case_id,
                subject_id=subject_id,
                ledger=ledger,
                attempt=attempt,
                feedback=feedback,
                policy_pack=policy_pack,
                extra_context=extra_context,
            )

        return _call


class OpenAICompatibleAdapter(_BaseProposerAdapter):
    """Stdlib adapter for OpenAI, Azure OpenAI, vLLM, Groq, or Together `/chat/completions`."""

    def __init__(
        self,
        *,
        model: str = "gpt-4.1-mini",
        api_key: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        base_url: str = "https://api.openai.com/v1/chat/completions",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
        allow_loopback_http: bool = False,
        allow_private_network: bool = False,
        temperature: int = 0,
        provider_name: str = "openai",
        use_claim_ir_json_schema: bool = False,
    ) -> None:
        super().__init__(
            provider_name=provider_name,
            model_name=model,
            max_response_bytes=max_response_bytes,
        )
        self._base_url = _validate_endpoint_url(
            base_url,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        self._allow_loopback_http = allow_loopback_http
        self._allow_private_network = allow_private_network
        self._api_key = _validate_no_ctl_chars("api_key", api_key) if api_key is not None else None
        self._api_key_env = api_key_env
        self._temperature = int(temperature)
        self._use_claim_ir_json_schema = bool(use_claim_ir_json_schema)

    def _resolve_api_key(self) -> str:
        key = self._api_key if self._api_key is not None else os.environ.get(self._api_key_env, "")
        cleaned = _validate_no_ctl_chars("api_key", key).strip()
        if not cleaned:
            raise LLMAdapterConfigError(
                f"Missing API key for {self._provider_name} adapter (set {self._api_key_env} or pass api_key=)"
            )
        return cleaned

    def __repr__(self) -> str:
        return (
            f"OpenAICompatibleAdapter(provider={self._provider_name!r}, model={self._model_name!r}, "
            f"base_url={self._base_url!r}, api_key='***')"
        )

    def _invoke_raw(
        self,
        prompt: str,
        *,
        attempt: int,
        feedback: RepairFeedback | None,
    ) -> str:
        api_key = self._resolve_api_key()
        response_format: dict[str, Any] = (
            {
                "type": "json_schema",
                "json_schema": {
                    "name": "argus_claim_ir_submission",
                    "strict": True,
                    "schema": build_claim_ir_json_schema(),
                },
            }
            if self._use_claim_ir_json_schema
            else {"type": "json_object"}
        )
        body = _post_json_bounded(
            self._base_url,
            headers={"Authorization": f"Bearer {api_key}"},
            payload={
                "model": self._model_name,
                "temperature": self._temperature,
                "response_format": response_format,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            allow_loopback_http=self._allow_loopback_http,
            allow_private_network=self._allow_private_network,
            secret_tokens=(api_key,),
        )
        try:
            choices = body["choices"]
            if not isinstance(choices, list) or not choices:
                raise KeyError("choices")
            content = choices[0]["message"]["content"]
            if not isinstance(content, str):
                raise TypeError("message.content must be str")
            return content
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMAdapterValidationError(f"Malformed OpenAI-compatible response envelope: {exc}") from None


class AnthropicAdapter(_BaseProposerAdapter):
    """Stdlib adapter for Anthropic Messages API (`POST /v1/messages`)."""

    def __init__(
        self,
        *,
        model: str = "claude-sonnet-4-5",
        api_key: str | None = None,
        api_key_env: str = "ANTHROPIC_API_KEY",
        base_url: str = "https://api.anthropic.com/v1/messages",
        anthropic_version: str = "2023-06-01",
        max_tokens: int = 4096,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
        allow_loopback_http: bool = False,
        allow_private_network: bool = False,
    ) -> None:
        super().__init__(
            provider_name="anthropic",
            model_name=model,
            max_response_bytes=max_response_bytes,
        )
        if max_tokens <= 0 or max_tokens > 32768:
            raise LLMAdapterConfigError("max_tokens must be between 1 and 32768")
        self._base_url = _validate_endpoint_url(
            base_url,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        self._allow_loopback_http = allow_loopback_http
        self._allow_private_network = allow_private_network
        self._api_key = _validate_no_ctl_chars("api_key", api_key) if api_key is not None else None
        self._api_key_env = api_key_env
        self._anthropic_version = _validate_no_ctl_chars("anthropic_version", anthropic_version)
        self._max_tokens = int(max_tokens)

    def _resolve_api_key(self) -> str:
        key = self._api_key if self._api_key is not None else os.environ.get(self._api_key_env, "")
        cleaned = _validate_no_ctl_chars("api_key", key).strip()
        if not cleaned:
            raise LLMAdapterConfigError(
                f"Missing API key for anthropic adapter (set {self._api_key_env} or pass api_key=)"
            )
        return cleaned

    def __repr__(self) -> str:
        return (
            f"AnthropicAdapter(model={self._model_name!r}, base_url={self._base_url!r}, api_key='***')"
        )

    def _invoke_raw(
        self,
        prompt: str,
        *,
        attempt: int,
        feedback: RepairFeedback | None,
    ) -> str:
        api_key = self._resolve_api_key()
        body = _post_json_bounded(
            self._base_url,
            headers={
                "x-api-key": api_key,
                "anthropic-version": self._anthropic_version,
            },
            payload={
                "model": self._model_name,
                "max_tokens": self._max_tokens,
                "temperature": 0,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            allow_loopback_http=self._allow_loopback_http,
            allow_private_network=self._allow_private_network,
            secret_tokens=(api_key,),
        )
        blocks = body.get("content")
        if not isinstance(blocks, list) or not blocks:
            raise LLMAdapterValidationError("Malformed Anthropic response envelope: missing content blocks")
        texts = [
            b["text"]
            for b in blocks
            if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
        ]
        if not texts:
            raise LLMAdapterValidationError("Malformed Anthropic response envelope: no text content blocks")
        return "\n".join(texts)


class GeminiAdapter(_BaseProposerAdapter):
    """Stdlib adapter for Google Gemini `generateContent` using `x-goog-api-key` header."""

    def __init__(
        self,
        *,
        model: str = "gemini-2.5-flash",
        api_key: str | None = None,
        api_key_env: str = "GEMINI_API_KEY",
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
        allow_loopback_http: bool = False,
        allow_private_network: bool = False,
    ) -> None:
        super().__init__(
            provider_name="gemini",
            model_name=model,
            max_response_bytes=max_response_bytes,
        )
        endpoint = f"{base_url.rstrip('/')}/models/{urllib.parse.quote(model, safe='')}:generateContent"
        self._endpoint_url = _validate_endpoint_url(
            endpoint,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        self._allow_loopback_http = allow_loopback_http
        self._allow_private_network = allow_private_network
        self._api_key = _validate_no_ctl_chars("api_key", api_key) if api_key is not None else None
        self._api_key_env = api_key_env

    def _resolve_api_key(self) -> str:
        key = self._api_key if self._api_key is not None else os.environ.get(self._api_key_env, "")
        cleaned = _validate_no_ctl_chars("api_key", key).strip()
        if not cleaned:
            raise LLMAdapterConfigError(
                f"Missing API key for gemini adapter (set {self._api_key_env} or pass api_key=)"
            )
        return cleaned

    def __repr__(self) -> str:
        return (
            f"GeminiAdapter(model={self._model_name!r}, endpoint={self._endpoint_url!r}, api_key='***')"
        )

    def _invoke_raw(
        self,
        prompt: str,
        *,
        attempt: int,
        feedback: RepairFeedback | None,
    ) -> str:
        api_key = self._resolve_api_key()
        body = _post_json_bounded(
            self._endpoint_url,
            headers={"x-goog-api-key": api_key},
            payload={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "responseMimeType": "application/json",
                    "temperature": 0,
                },
            },
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            allow_loopback_http=self._allow_loopback_http,
            allow_private_network=self._allow_private_network,
            secret_tokens=(api_key,),
        )
        try:
            candidates = body["candidates"]
            if not isinstance(candidates, list) or not candidates:
                raise KeyError("candidates")
            parts = candidates[0]["content"]["parts"]
            if not isinstance(parts, list) or not parts:
                raise KeyError("parts")
            text = parts[0]["text"]
            if not isinstance(text, str):
                raise TypeError("part.text must be str")
            return text
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMAdapterValidationError(f"Malformed Gemini response envelope: {exc}") from None


class OllamaAdapter(_BaseProposerAdapter):
    """Stdlib adapter for air-gapped local Ollama (`POST http://127.0.0.1:11434/api/chat`)."""

    def __init__(
        self,
        *,
        model: str = "llama3.1:8b",
        base_url: str = "http://127.0.0.1:11434/api/chat",
        timeout_seconds: float = 60.0,
        max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
        allow_loopback_http: bool = True,
        allow_private_network: bool = False,
    ) -> None:
        super().__init__(
            provider_name="ollama",
            model_name=model,
            max_response_bytes=max_response_bytes,
        )
        self._base_url = _validate_endpoint_url(
            base_url,
            allow_loopback_http=allow_loopback_http,
            allow_private_network=allow_private_network,
        )
        self._timeout_seconds = _validate_timeout(timeout_seconds)
        self._allow_loopback_http = allow_loopback_http
        self._allow_private_network = allow_private_network

    def __repr__(self) -> str:
        return f"OllamaAdapter(model={self._model_name!r}, base_url={self._base_url!r})"

    def _invoke_raw(
        self,
        prompt: str,
        *,
        attempt: int,
        feedback: RepairFeedback | None,
    ) -> str:
        body = _post_json_bounded(
            self._base_url,
            headers={},
            payload={
                "model": self._model_name,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0},
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            allow_loopback_http=self._allow_loopback_http,
            allow_private_network=self._allow_private_network,
        )
        try:
            msg = body["message"]
            content = msg["content"]
            if not isinstance(content, str):
                raise TypeError("message.content must be str")
            return content
        except (KeyError, TypeError) as exc:
            raise LLMAdapterValidationError(f"Malformed Ollama response envelope: {exc}") from None


class CallableProposerAdapter(_BaseProposerAdapter):
    """Deterministic zero-network proposer adapter enforcing identical untrusted-output validation."""

    def __init__(
        self,
        proposer_callable: Callable[
            [str, int, RepairFeedback | None],
            str | bytes | Mapping[str, Any] | ProposedInvestigation | ClaimIRSubmission | ClaimIR,
        ],
        *,
        model: str = "deterministic-local",
        provider_name: str = "callable",
        max_response_bytes: int = MAX_LLM_RESPONSE_BYTES,
    ) -> None:
        super().__init__(
            provider_name=provider_name,
            model_name=model,
            max_response_bytes=max_response_bytes,
        )
        self._callable = proposer_callable

    def _invoke_raw(
        self,
        prompt: str,
        *,
        attempt: int,
        feedback: RepairFeedback | None,
    ) -> str | bytes | Mapping[str, Any] | ProposedInvestigation | ClaimIRSubmission | ClaimIR:
        return self._callable(prompt, attempt, feedback)


def propose_claim_ir_with_repair(
    adapter: _BaseProposerAdapter,
    ledger: CanonicalLedger,
    *,
    case_id: str,
    subject_id: str,
    max_retries: int = 3,
    policy: VerificationPolicy | None = None,
    extra_context: str = "",
) -> RepairRunResult:
    """Primary production ClaimIR-first repair loop: untrusted models emit ClaimIR bindings only."""
    pack = policy.bank_policy_pack if policy is not None else None
    fn = adapter.as_claim_ir_proposer_fn(
        case_id=case_id,
        subject_id=subject_id,
        ledger=ledger,
        policy_pack=pack,
        extra_context=extra_context,
    )
    return verify_and_repair(fn, ledger, max_retries=max_retries, policy=policy)


def propose_with_repair(
    adapter: ProposerAdapter,
    ledger: CanonicalLedger,
    *,
    case_id: str,
    subject_id: str,
    max_retries: int = 3,
    policy: VerificationPolicy | None = None,
    extra_context: str = "",
    ingestion_mode: Literal["proposal", "claim_ir"] = "proposal",
) -> RepairRunResult:
    """Wire any swappable `ProposerAdapter` directly into the bounded `verify_and_repair` loop."""
    if ingestion_mode == "claim_ir":
        if not isinstance(adapter, _BaseProposerAdapter):
            raise LLMAdapterConfigError(
                "ingestion_mode='claim_ir' requires an adapter inheriting _BaseProposerAdapter"
            )
        return propose_claim_ir_with_repair(
            adapter,
            ledger,
            case_id=case_id,
            subject_id=subject_id,
            max_retries=max_retries,
            policy=policy,
            extra_context=extra_context,
        )
    pack = policy.bank_policy_pack if policy is not None else None
    fn = adapter.as_proposer_fn(
        case_id=case_id,
        subject_id=subject_id,
        ledger=ledger,
        policy_pack=pack,
        extra_context=extra_context,
    )
    return verify_and_repair(fn, ledger, max_retries=max_retries, policy=policy)


def export_agent_tool_schemas(
    provider: Literal["mcp", "openai", "anthropic", "gemini"] = "openai",
) -> list[dict[str, Any]]:
    """Export deterministic argus-verify tool schemas for OpenAI, Anthropic, Gemini, or MCP agents."""
    from .mcp_server import export_agent_tool_schemas as _export

    return _export(provider=provider)


def dispatch_agent_tool_call(
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    allow_filesystem_paths: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Execute an agent tool call deterministically with zero LLM calls and zero salt leakage."""
    from .mcp_server import dispatch_agent_tool_call as _dispatch

    return _dispatch(tool_name, arguments, allow_filesystem_paths=allow_filesystem_paths)
