"""RFC-8785 canonical JSON serialization, domain-separated SHA-256, and exact Decimal math.

Never uses binary floating-point arithmetic for monetary quantities.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation, localcontext
from typing import Any

import rfc8785

_PLAIN_DECIMAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]{1,10})?$")
_SIGNED_DECIMAL_RE = re.compile(r"^-?[0-9]+(?:\.[0-9]{1,10})?$")


class CanonicalError(ValueError):
    """Raised when authoritative data violates canonical serialization or exact math rules."""


def canonical_json(payload: Any) -> bytes:
    """Serialize payload into deterministic RFC-8785 (JCS) UTF-8 bytes.

    Rejects raw Python float and Decimal values so authoritative monetary
    values are always explicitly encoded as normalized decimal strings.
    """
    def _reject_ambiguous_numbers(value: Any) -> None:
        if isinstance(value, (float, Decimal)):
            raise CanonicalError(
                "Authoritative decimal values must be serialized as plain strings, never float or raw Decimal"
            )
        if isinstance(value, dict):
            for k, v in value.items():
                if not isinstance(k, str):
                    raise CanonicalError("Canonical JSON object keys must be strings")
                _reject_ambiguous_numbers(v)
        elif isinstance(value, (list, tuple)):
            for item in value:
                _reject_ambiguous_numbers(item)

    _reject_ambiguous_numbers(payload)
    return rfc8785.dumps(payload)


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def domain_sha256(domain: bytes, *parts: bytes) -> str:
    """Compute a domain-separated SHA-256 digest preventing cross-context collisions."""
    if not domain or b"\x00" in domain:
        raise CanonicalError("Domain separator must be non-empty and contain no NUL bytes")
    buf = bytearray(domain)
    for part in parts:
        buf.append(0)
        buf.extend(part)
    return hashlib.sha256(bytes(buf)).hexdigest()


def canonical_digest(payload: Any, *, domain: bytes | None = None) -> str:
    """Hash a payload via RFC-8785 canonical JSON, optionally domain-separated."""
    raw = canonical_json(payload)
    return domain_sha256(domain, raw) if domain else sha256_hex(raw)


def decimal_string(value: Decimal) -> str:
    """Format a finite Decimal as a normalized plain string without scientific notation."""
    if not isinstance(value, Decimal) or not value.is_finite():
        raise CanonicalError("Value must be a finite Decimal")
    if value == 0:
        return "0"
    text = format(value, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def parse_positive_money(text: str) -> Decimal:
    """Parse a strictly positive monetary amount string with <=10 fractional and <=30 total digits."""
    if not isinstance(text, str) or len(text) > 64 or not _PLAIN_DECIMAL_RE.fullmatch(text):
        raise CanonicalError(
            f"Amount {text!r} must be a plain positive decimal string with at most 10 fractional digits"
        )
    significant = text.replace(".", "").lstrip("0")
    if len(significant) > 30:
        raise CanonicalError("Amount exceeds 30 significant digits")
    try:
        value = Decimal(text)
    except InvalidOperation as exc:
        raise CanonicalError(f"Invalid decimal amount: {text!r}") from exc
    if not value.is_finite() or value <= 0:
        raise CanonicalError("Amount must be finite and strictly positive")
    return value


def parse_non_negative_money(text: str) -> Decimal:
    """Parse a non-negative monetary amount string."""
    if not isinstance(text, str) or len(text) > 64 or not _PLAIN_DECIMAL_RE.fullmatch(text):
        raise CanonicalError(f"Amount {text!r} must be a plain non-negative decimal string")
    significant = text.replace(".", "").lstrip("0")
    if len(significant) > 30:
        raise CanonicalError("Amount exceeds 30 significant digits")
    value = Decimal(text)
    if not value.is_finite() or value < 0:
        raise CanonicalError("Amount must be finite and non-negative")
    return value


def parse_signed_decimal(text: str) -> Decimal:
    """Parse a signed finite decimal string."""
    if not isinstance(text, str) or len(text) > 65 or not _SIGNED_DECIMAL_RE.fullmatch(text):
        raise CanonicalError(f"Invalid decimal string: {text!r}")
    value = Decimal(text)
    if not value.is_finite():
        raise CanonicalError("Decimal must be finite")
    return value


def exact_sum(values: Iterable[Decimal]) -> Decimal:
    """Compute exact Decimal sum with dynamically sized precision (zero silent rounding)."""
    items = list(values)
    if not items:
        return Decimal("0")
    for item in items:
        if not isinstance(item, Decimal) or not item.is_finite():
            raise CanonicalError("All summed values must be finite Decimals")
    lowest_exp = min(v.as_tuple().exponent for v in items)
    highest_digit = max(v.adjusted() for v in items)
    with localcontext() as ctx:
        ctx.prec = max(48, highest_digit - lowest_exp + len(str(len(items))) + 8)
        return sum(items, Decimal("0"))


def exact_sum_strings(amount_strings: Iterable[str]) -> str:
    """Sum exact decimal strings and return normalized plain decimal string."""
    return decimal_string(exact_sum(Decimal(s) for s in amount_strings))


def parse_utc_timestamp(text: str) -> datetime:
    """Parse an ISO-8601 timestamp with mandatory explicit timezone and normalize to UTC."""
    if not isinstance(text, str) or "T" not in text:
        raise CanonicalError(f"Timestamp {text!r} must be ISO-8601 with time and explicit timezone")
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CanonicalError(f"Invalid ISO-8601 timestamp: {text!r}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise CanonicalError(f"Timestamp {text!r} is missing explicit timezone offset")
    return dt.astimezone(UTC)
