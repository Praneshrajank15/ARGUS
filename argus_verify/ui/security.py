"""Dual-surface HTML, JSON-in-HTML, Unicode BiDi, and Agent `/md` Spotlighting security guards.

Zero external dependencies (stdlib + `argus_verify.canonical` only). Enforces:
  1. W3C CSP Level 3 strict header & `<meta>` policies (zero `unsafe-inline`, zero `unsafe-eval`, zero CDNs).
  2. Context-aware HTML escaping + visible `[U+XXXX]` neutralization of Unicode `Cf` (BiDi/Tag),
     Variation Selectors, invisible fillers, `Zl`/`Zp`, and disallowed `Cc`/`Cs`/`Co` controls so even
     tampered bundles cannot visually spoof an MLRO.
  3. WHATWG-safe `<script type="application/json">` serialization escaping `&`, `<`, `>`, `U+2028`, `U+2029`.
  4. Per-render CSPRNG 128-bit hex Spotlighting delimiters (`Hines et al.`) with internal delimiter stripping,
     Markdown image/link/table/HTML escaping, and dangerous URI scheme defanging (`hxxps://`, `javascript-blocked:`).
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import secrets
import unicodedata
from typing import Any

from ..canonical import sha256_hex

SIDECAR_STRICT_CSP: str = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "require-trusted-types-for 'script'; "
    "trusted-types 'none'"
)

# Per W3C CSP Level 3 §6.2, `frame-ancestors` is only enforced via HTTP response headers
# (delivered by `server.py` and `staticwebapp.config.json`), so `<meta>` omits `frame-ancestors`.
HTML_META_CSP: str = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "require-trusted-types-for 'script'; "
    "trusted-types 'none'"
)

SECURITY_RESPONSE_HEADERS: tuple[tuple[str, str], ...] = (
    ("content-security-policy", SIDECAR_STRICT_CSP),
    ("strict-transport-security", "max-age=63072000; includeSubDomains"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    (
        "permissions-policy",
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
    ),
    ("cache-control", "no-store"),
)

SPOTLIGHTING_NONCE_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{32}$")
SAFE_INSPECTOR_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

_WINDOWS_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})

_INVISIBLE_FILLER_CODEPOINTS: frozenset[int] = frozenset({0x034F, 0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0})

_DANGEROUS_SCHEME_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"https://", re.IGNORECASE), "hxxps://"),
    (re.compile(r"http://", re.IGNORECASE), "hxxp://"),
    (re.compile(r"ftp://", re.IGNORECASE), "fxxp://"),
    (re.compile(r"file://", re.IGNORECASE), "file-blocked://"),
    (re.compile(r"javascript\s*:", re.IGNORECASE), "javascript-blocked:"),
    (re.compile(r"vbscript\s*:", re.IGNORECASE), "vbscript-blocked:"),
    (re.compile(r"data\s*:", re.IGNORECASE), "data-blocked:"),
)


def validate_inspector_id(raw_id: str) -> str:
    """Strictly validate an inspector bundle/case identifier to prevent path traversal & device-name abuse."""
    if not isinstance(raw_id, str) or not raw_id:
        raise ValueError("Inspector identifier must be a non-empty string")
    if ".." in raw_id or not SAFE_INSPECTOR_ID_RE.fullmatch(raw_id):
        raise ValueError(f"Invalid inspector identifier {raw_id!r}")
    stem_upper = raw_id.split(".", 1)[0].upper()
    if stem_upper in _WINDOWS_RESERVED_DEVICE_NAMES:
        raise ValueError(f"Reserved filesystem device identifier rejected: {raw_id!r}")
    return raw_id


def make_safe_dom_id(prefix: str, raw_id: str) -> str:
    """Map any arbitrary ledger/claim/hole identifier to a collision-free ASCII HTML id token."""
    clean_prefix = re.sub(r"[^A-Za-z0-9_-]", "", prefix) or "ref"
    digest = sha256_hex(raw_id.encode("utf-8"))[:16]
    return f"{clean_prefix}-{digest}"


def neutralize_invisible_and_bidi_controls(text: str, *, allow_newlines: bool = False) -> str:
    """Replace Unicode Cf/BiDi/Tag, Variation Selectors, invisible fillers, and Cc/Cs/Co/Zl/Zp with visible tokens."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        cp = ord(ch)
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 1
            out.append("\n" if allow_newlines else " ")
            i += 1
            continue
        if ch == "\n":
            out.append("\n" if allow_newlines else " ")
            i += 1
            continue
        if ch == "\t":
            out.append(" ")
            i += 1
            continue
        cat = unicodedata.category(ch)
        is_vs = (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)
        if cat in ("Cf", "Cc", "Cs", "Co", "Zl", "Zp") or is_vs or cp in _INVISIBLE_FILLER_CODEPOINTS:
            out.append(f"[U+{cp:04X}]")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def escape_html_text(text: str, *, allow_newlines: bool = False) -> str:
    """Escape text for safe HTML body and quoted attribute rendering with BiDi spoofing neutralization."""
    safe_unicode = neutralize_invisible_and_bidi_controls(text, allow_newlines=allow_newlines)
    return html.escape(safe_unicode, quote=True)


def dumps_html_safe_json(data: Any) -> str:
    """Serialize JSON safe for embedding inside HTML `<script type="application/json">` without breakout."""
    raw = json.dumps(
        data,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def compute_sri_sha384(asset_text: str) -> str:
    """Compute W3C Subresource Integrity `sha384-<base64>` digest over UTF-8 asset content."""
    digest = hashlib.sha384(asset_text.encode("utf-8")).digest()
    return "sha384-" + base64.b64encode(digest).decode("ascii")


def generate_spotlighting_nonce() -> str:
    """Generate a fresh 128-bit CSPRNG lowercase hex nonce for per-render `/md` Spotlighting fences."""
    return secrets.token_hex(16)


_PROTOCOL_RELATIVE_RE: re.Pattern[str] = re.compile(r"(?<![A-Za-z0-9+.-]:)//")


def sanitize_untrusted_markdown_text(raw: str) -> str:
    """Neutralize prompt-injection fences, CommonMark backslash bypasses, entities, images, URIs, and BiDi."""
    cleaned = neutralize_invisible_and_bidi_controls(raw, allow_newlines=False)
    # Escape backslashes FIRST so every run of k backslashes becomes 2k (even), guaranteeing
    # every subsequent escaped Markdown token (\[, \(, \|, \!, \#) has an odd backslash prefix.
    cleaned = cleaned.replace("\\", "\\\\")
    cleaned = cleaned.replace("<<<", "[LT3]").replace(">>>", "[GT3]")
    for pat, repl in _DANGEROUS_SCHEME_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    cleaned = _PROTOCOL_RELATIVE_RE.sub("[SLASH2]", cleaned)
    cleaned = cleaned.replace("![", "[IMG-BLOCKED:")
    # Escape ampersands before HTML angle brackets to defeat numeric/named entity smuggling (e.g., &#58;)
    cleaned = (
        cleaned.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "'")
        .replace("|", "\\|")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("!", "\\!")
        .replace("#", "\\#")
        .replace("$", "\\$")
        .replace("~", "\\~")
    )
    return cleaned


def sanitize_inline_markdown_code(raw: str) -> str:
    """Sanitize structured metadata embedded inside Markdown inline code spans against backtick/newline breakout."""
    cleaned = neutralize_invisible_and_bidi_controls(raw, allow_newlines=False)
    cleaned = cleaned.replace("<<<", "[LT3]").replace(">>>", "[GT3]")
    for pat, repl in _DANGEROUS_SCHEME_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    cleaned = _PROTOCOL_RELATIVE_RE.sub("[SLASH2]", cleaned)
    cleaned = cleaned.replace("![", "[IMG-BLOCKED:")
    cleaned = cleaned.replace("`", "'").replace("|", "/")
    return cleaned


def spotlight_open_fence(nonce: str) -> str:
    if not SPOTLIGHTING_NONCE_RE.fullmatch(nonce):
        raise ValueError("Spotlighting nonce must be a 32-character lowercase hex string (128 bits)")
    return f"<<<UNTRUSTED_LEDGER_TEXT_NONCE_{nonce}>>>"


def spotlight_close_fence(nonce: str) -> str:
    if not SPOTLIGHTING_NONCE_RE.fullmatch(nonce):
        raise ValueError("Spotlighting nonce must be a 32-character lowercase hex string (128 bits)")
    return f"<<<END_UNTRUSTED_LEDGER_TEXT_NONCE_{nonce}>>>"


def spotlight_untrusted_text(raw: str, *, nonce: str) -> str:
    """Wrap sanitized untrusted external/proposer text inside per-render CSPRNG 128-bit Spotlighting fences."""
    open_tag = spotlight_open_fence(nonce)
    close_tag = spotlight_close_fence(nonce)
    sanitized = sanitize_untrusted_markdown_text(raw)
    return f"{open_tag} {sanitized} {close_tag}"
