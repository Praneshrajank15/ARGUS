"""RFC-8785 canonical JSON serialization, domain-separated SHA-256, and exact Decimal math.

Never uses binary floating-point arithmetic for monetary quantities.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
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
    exponents: list[int] = []
    for item in items:
        if not isinstance(item, Decimal) or not item.is_finite():
            raise CanonicalError("All summed values must be finite Decimals")
        exp = item.as_tuple().exponent
        if not isinstance(exp, int):
            raise CanonicalError("All summed values must have integer Decimal exponents")
        exponents.append(exp)
    lowest_exp = min(exponents)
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


_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_UUID7_TS_MS = (1 << 48) - 1


def _pack_uuid7(ts_ms: int, rand_10_bytes: bytes) -> str:
    if not isinstance(ts_ms, int) or isinstance(ts_ms, bool) or not (0 <= ts_ms <= _MAX_UUID7_TS_MS):
        raise CanonicalError(f"UUIDv7 timestamp_ms {ts_ms!r} must be an integer in [0, {_MAX_UUID7_TS_MS}]")
    if len(rand_10_bytes) != 10:
        raise CanonicalError("UUIDv7 requires exactly 10 bytes of randomness/seed material")
    rand_a = int.from_bytes(rand_10_bytes[:2], "big") & 0x0FFF
    rand_b = int.from_bytes(rand_10_bytes[2:], "big") & ((1 << 62) - 1)
    uuid_int = (
        (ts_ms << 80)
        | (0x7 << 76)
        | (rand_a << 64)
        | (0b10 << 62)
        | rand_b
    )
    return str(uuid.UUID(int=uuid_int))


def _datetime_to_epoch_ms(dt: datetime) -> int:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise CanonicalError(f"Datetime {dt!r} is missing explicit timezone offset")
    delta: timedelta = dt.astimezone(UTC) - _UNIX_EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000 + (delta.microseconds // 1_000)


_UUID7_LOCK = threading.Lock()
_uuid7_last_ts_ms: int = -1
_uuid7_last_rand_a: int = -1


def uuid7(*, timestamp_ms: int | None = None) -> str:
    """Generate a monotonic RFC 9562 Section 5.7 / Section 6.2 Method 3 UUIDv7 string using pure stdlib."""
    global _uuid7_last_ts_ms, _uuid7_last_rand_a
    if timestamp_ms is not None:
        return _pack_uuid7(timestamp_ms, os.urandom(10))
    rand_b_bytes = os.urandom(8)
    with _UUID7_LOCK:
        ns = time.time_ns()
        ts_ms = ns // 1_000_000
        rand_a = ((ns % 1_000_000) * 4096) // 1_000_000
        if (ts_ms, rand_a) <= (_uuid7_last_ts_ms, _uuid7_last_rand_a):
            ts_ms = _uuid7_last_ts_ms
            rand_a = _uuid7_last_rand_a + 1
            if rand_a > 0x0FFF:
                ts_ms += 1
                rand_a = 0
        _uuid7_last_ts_ms = ts_ms
        _uuid7_last_rand_a = rand_a
    seed_10 = rand_a.to_bytes(2, "big") + rand_b_bytes
    return _pack_uuid7(ts_ms, seed_10)


def uuid7_from_digest(timestamp: str | datetime | int, digest_hex: str) -> str:
    """Derive a deterministic RFC 9562 UUIDv7 from a UTC timestamp and SHA-256 hex digest."""
    if isinstance(timestamp, int) and not isinstance(timestamp, bool):
        ts_ms = timestamp
    elif isinstance(timestamp, datetime):
        ts_ms = _datetime_to_epoch_ms(timestamp)
    elif isinstance(timestamp, str):
        ts_ms = _datetime_to_epoch_ms(parse_utc_timestamp(timestamp))
    else:
        raise CanonicalError(f"Unsupported timestamp for uuid7_from_digest: {timestamp!r}")
    if not isinstance(digest_hex, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest_hex):
        raise CanonicalError("digest_hex must be a 64-character hexadecimal SHA-256 digest")
    seed_bytes = bytes.fromhex(digest_hex)[:10]
    return _pack_uuid7(ts_ms, seed_bytes)
