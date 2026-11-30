"""RFC 9110 §12.5.1 `Accept` Content Negotiation & Markdown Token Estimation.

Guarantees deterministic content negotiation across `GET /`, `GET /inspector`, and
`GET /inspector/{id}` with zero external dependencies:
  - Missing `Accept` or `Accept: */*` selects the route's explicit `default` (`application/json` on `/`,
    preserving locked TestClient compatibility; `text/html` on `/inspector/{id}`).
  - Explicit media types outrank wildcards at equal quality; higher `q` weights win strictly.
  - Invalid or out-of-range `q` parameters fail safe to `0.0` (ignored).
"""
from __future__ import annotations

import re
from collections.abc import Sequence

_MEDIA_RANGE_RE = re.compile(r"^\s*([A-Za-z0-9!#$&^_.+-]+|\*)\s*/\s*([A-Za-z0-9!#$&^_.+-]+|\*)\s*$")
_QVALUE_RE = re.compile(r"^(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?)$")


def _parse_accept_ranges(accept_header: str) -> list[tuple[str, str, float, int]]:
    """Parse an RFC 9110 Accept header into `(type, subtype, q, specificity)` tuples."""
    parsed: list[tuple[str, str, float, int]] = []
    for raw_item in accept_header.split(","):
        item = raw_item.strip()
        if not item:
            continue
        parts = [p.strip() for p in item.split(";")]
        m = _MEDIA_RANGE_RE.fullmatch(parts[0])
        if m is None:
            continue
        m_type = m.group(1).lower()
        m_sub = m.group(2).lower()
        if m_type == "*" and m_sub != "*":
            continue
        q = 1.0
        for param in parts[1:]:
            if "=" not in param:
                continue
            k, v = param.split("=", 1)
            if k.strip().lower() == "q":
                v_clean = v.strip()
                if _QVALUE_RE.fullmatch(v_clean):
                    q = float(v_clean)
                else:
                    q = 0.0
                break
        if m_type == "*" and m_sub == "*":
            spec = 1
        elif m_sub == "*":
            spec = 2
        else:
            spec = 3
        parsed.append((m_type, m_sub, q, spec))
    return parsed


def negotiate_representation(
    accept_header: str | None,
    *,
    supported: Sequence[str],
    default: str,
) -> str:
    """Select the highest-ranked representation from `supported` under RFC 9110 Accept rules."""
    if not supported:
        raise ValueError("supported media types must be non-empty")
    if default not in supported:
        raise ValueError(f"default media type {default!r} must appear in supported={list(supported)!r}")
    if not accept_header or not accept_header.strip():
        return default

    ranges = _parse_accept_ranges(accept_header)
    if not ranges:
        return default

    best_media: str | None = None
    best_score: tuple[float, int, int] = (0.0, -1, -1)

    for idx, candidate in enumerate(supported):
        c_type, c_sub = candidate.lower().split("/", 1)
        # RFC 9110 §12.5.1: the most specific matching media range governs the candidate's q-value.
        matched_spec = -1
        matched_q = 0.0
        for r_type, r_sub, r_q, r_spec in ranges:
            if (r_type == "*" or r_type == c_type) and (r_sub == "*" or r_sub == c_sub):
                if r_spec > matched_spec or (r_spec == matched_spec and r_q > matched_q):
                    matched_spec = r_spec
                    matched_q = r_q
        if matched_spec < 0 or matched_q <= 0.0:
            continue
        # Tie-breaker: explicit default wins ties at identical (q, specificity); else earlier supported order.
        default_tie = 1 if candidate == default else 0
        score = (matched_q, matched_spec, default_tie * 10_000 - idx)
        if score > best_score:
            best_score = score
            best_media = candidate

    return best_media if best_media is not None else default


def estimate_markdown_tokens(markdown_text: str) -> int:
    """Deterministic token-count estimate for `X-Markdown-Tokens` (Cloudflare Markdown for Agents convention)."""
    byte_len = len(markdown_text.encode("utf-8"))
    return max(1, (byte_len + 3) // 4)
