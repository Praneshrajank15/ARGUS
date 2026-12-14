"""RFC-8785 canonical JSON serialization, domain-separated SHA-256, and exact Decimal math.

Never uses binary floating-point arithmetic for monetary quantities.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import sys
import threading
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation, localcontext
from pathlib import Path
from typing import Any, Literal

import rfc8785

_PLAIN_DECIMAL_RE = re.compile(r"^[0-9]+(?:\.[0-9]{1,10})?$")
_SIGNED_DECIMAL_RE = re.compile(r"^-?[0-9]+(?:\.[0-9]{1,10})?$")


class CanonicalError(ValueError):
    """Raised when authoritative data violates canonical serialization or exact math rules."""


class StrictJsonError(CanonicalError):
    """Raised when untrusted JSON contains duplicate keys, IEEE-754 floats, NULs, or NaN/Infinity."""


class AtomicWriteConflictError(CanonicalError):
    """Raised when write-once atomic persistence refuses to overwrite an existing immutable file."""


class FileLockTimeoutError(CanonicalError):
    """Raised when a cross-process advisory file lock cannot be acquired within its bounded timeout."""


def _strict_json_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise StrictJsonError(f"Duplicate JSON object key rejected: {k!r}")
        out[k] = v
    return out


def _reject_json_float(token: str) -> Any:
    raise StrictJsonError(
        f"Forbidden IEEE-754 JSON float literal {token!r}; encode authoritative decimals as strings"
    )


def _reject_json_constant(token: str) -> Any:
    raise StrictJsonError(f"Forbidden non-finite JSON constant rejected: {token!r}")


def loads_strict_json(
    raw: str | bytes | bytearray,
    *,
    allow_floats: bool = False,
    max_bytes: int | None = None,
) -> Any:
    """Single-authority Stratum-S0 strict JSON parser forbidding duplicate keys, NaN/Inf, NULs, and floats."""
    if isinstance(raw, (bytes, bytearray)):
        raw_bytes = bytes(raw)
        if max_bytes is not None and len(raw_bytes) > max_bytes:
            raise StrictJsonError(f"JSON payload exceeds max_bytes limit ({len(raw_bytes)} > {max_bytes})")
        if b"\x00" in raw_bytes:
            raise StrictJsonError("NUL byte rejected in strict JSON payload")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJsonError(f"Invalid UTF-8 in strict JSON payload: {exc}") from exc
    elif isinstance(raw, str):
        if "\x00" in raw:
            raise StrictJsonError("NUL character rejected in strict JSON payload")
        if max_bytes is not None and len(raw.encode("utf-8")) > max_bytes:
            raise StrictJsonError(f"JSON payload exceeds max_bytes limit ({max_bytes})")
        text = raw
    else:
        raise StrictJsonError(f"Expected str or bytes for strict JSON decoding, got {type(raw).__name__}")
    try:
        return json.loads(
            text,
            object_pairs_hook=_strict_json_object_pairs_hook,
            parse_float=float if allow_floats else _reject_json_float,
            parse_constant=_reject_json_constant,
        )
    except StrictJsonError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise StrictJsonError(f"Malformed strict JSON payload: {exc}") from exc


_XML_FORBIDDEN_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def decode_safe_xml_text(xml_bytes: bytes | bytearray) -> str:
    """Decode XML bytes (UTF-8/UTF-16/UTF-32) and reject any DOCTYPE/ENTITY XXE declaration fail-closed."""
    raw = bytes(xml_bytes)
    if not raw or not raw.strip():
        raise CanonicalError("XML payload is empty")
    decoded: str | None = None
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            decoded = raw.decode("utf-32")
        except UnicodeDecodeError as exc:
            raise CanonicalError(f"Invalid UTF-32 XML payload: {exc}") from exc
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            decoded = raw.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise CanonicalError(f"Invalid UTF-16 XML payload: {exc}") from exc
    elif b"\x00" in raw:
        # Handle BOM-less UTF-16LE/BE or UTF-32LE/BE / NUL-interleaved smuggling fail-closed
        for enc in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            try:
                cand = raw.decode(enc)
                if _XML_FORBIDDEN_DTD_RE.search(cand):
                    raise CanonicalError(
                        "XML security violation: XXE/DTD declarations (<!DOCTYPE / <!ENTITY) are forbidden"
                    )
            except UnicodeDecodeError:
                continue
        stripped = raw.replace(b"\x00", b"").decode("latin-1", errors="ignore")
        if _XML_FORBIDDEN_DTD_RE.search(stripped):
            raise CanonicalError(
                "XML security violation: XXE/DTD declarations (<!DOCTYPE / <!ENTITY) are forbidden"
            )
        raise CanonicalError("NUL byte or non-UTF-8 encoding rejected in XML payload")
    else:
        try:
            decoded = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise CanonicalError(f"Invalid UTF-8 XML payload: {exc}") from exc

    if _XML_FORBIDDEN_DTD_RE.search(decoded):
        raise CanonicalError(
            "XML security violation: XXE/DTD declarations (<!DOCTYPE / <!ENTITY) are forbidden"
        )
    return decoded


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


# ── Exact Binomial Wilson Confidence Intervals & SQL Result-Set Multiset Digests ──

Z_95: float = 1.959963984540054
Z_99: float = 2.5758293035489004

SQL_RESULTSET_DIGEST_DOMAIN: bytes = b"argus.sql.resultset.v1"
ResultSetMode = Literal["ROW_MULTISET_V1", "AGGREGATE_SUMMARY_V1", "EMPTY_ERROR_V1"]


def _fmt_4dp(value: float) -> str:
    clamped = min(1.0, max(0.0, value))
    return str(Decimal(str(clamped)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP))


def wilson_score_interval(
    successes: int,
    total: int,
    *,
    z: float = Z_95,
) -> tuple[str, str]:
    """Compute exact closed-form Wilson score binomial confidence interval `(lower, upper)`."""
    if total <= 0:
        return "0.0000", "1.0000"
    if successes < 0 or successes > total:
        raise ValueError(f"Invalid binomial count successes={successes} for total={total}")
    n = float(total)
    p = float(successes) / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    rad = (z * math.sqrt((p * (1.0 - p)) / n + z2 / (4.0 * n * n))) / denom
    return _fmt_4dp(center - rad), _fmt_4dp(center + rad)


def compute_result_set_digest(
    *,
    row_count: int,
    totals_by_currency: Mapping[str, str],
    row_tuples: Sequence[tuple[str, str, str]] | None = None,
) -> tuple[ResultSetMode, str]:
    """Compute RFC-8785 domain-separated digest over SQL result row multisets or currency totals.

    When `row_tuples` (`(pk, currency, exact_decimal_amount)`) is provided, hashes the canonically
    sorted row multiset (`ROW_MULTISET_V1`) under `b"argus.sql.resultset.v1"` with zero PII so
    `CanonicalLedger.build` blocks post-SQL truncation, mutation, or cross-case certificate replay.
    """
    norm_totals = dict(sorted((str(k).strip().upper(), str(v)) for k, v in totals_by_currency.items()))
    if row_tuples is not None:
        sorted_rows = sorted(
            (str(pk).strip(), str(ccy).strip().upper(), str(amt))
            for pk, ccy, amt in row_tuples
        )
        payload: dict[str, Any] = {
            "mode": "ROW_MULTISET_V1",
            "row_count": int(row_count),
            "totals_by_currency": norm_totals,
            "rows": [{"pk": r[0], "currency": r[1], "amount": r[2]} for r in sorted_rows],
        }
        return "ROW_MULTISET_V1", canonical_digest(payload, domain=SQL_RESULTSET_DIGEST_DOMAIN)
    agg_payload: dict[str, Any] = {
        "mode": "AGGREGATE_SUMMARY_V1",
        "row_count": int(row_count),
        "totals_by_currency": norm_totals,
    }
    return "AGGREGATE_SUMMARY_V1", canonical_digest(agg_payload, domain=SQL_RESULTSET_DIGEST_DOMAIN)


# ── Stratum-S0 Cross-OS Polymorphic Path-vs-Payload Boundary Probes (ADR-008) ──

_MAX_OS_PATH_CHARS: int = 1024
_POSIX_NAME_MAX_BYTES: int = 255
_WINDOWS_INVALID_PATH_CHARS: frozenset[str] = frozenset('<>"|?*')


def is_plausible_os_path_str(source: str) -> bool:
    """Return True iff `source` can safely be probed as an OS path across POSIX and Windows.

    Rejects NUL/CR/LF bytes, inline payloads (`> 1024` chars), POSIX `NAME_MAX` (`> 255` UTF-8
    bytes per path segment, preventing Linux CPython 3.11-3.13 `ENAMETOOLONG` discrepancies),
    and Windows reserved path characters (`<>\"|?*` or `:` outside a drive-letter prefix).
    """
    if not source or len(source) > _MAX_OS_PATH_CHARS:
        return False
    if "\x00" in source or "\n" in source or "\r" in source:
        return False
    if any(ch in _WINDOWS_INVALID_PATH_CHARS for ch in source):
        return False
    colon_idx = source.find(":")
    if colon_idx != -1:
        # Only permit a single Windows drive letter prefix (`C:\...` or `C:/...`).
        if colon_idx != 1 or not source[0].isascii() or not source[0].isalpha() or ":" in source[2:]:
            return False
    for segment in source.replace("\\", "/").split("/"):
        if len(segment.encode("utf-8")) > _POSIX_NAME_MAX_BYTES:
            return False
    return True


def safe_existing_file(source: Path | str) -> Path | None:
    """Safely check if `source` points to an existing regular file without WinError 123/ENAMETOOLONG."""
    if isinstance(source, Path):
        try:
            return source if source.is_file() else None
        except OSError:
            return None
    if not is_plausible_os_path_str(source):
        return None
    candidate = Path(source)
    try:
        return candidate if candidate.is_file() else None
    except OSError:
        return None


def safe_existing_dir(source: Path | str) -> Path | None:
    """Safely check if `source` points to an existing directory without WinError 123/ENAMETOOLONG."""
    if isinstance(source, Path):
        try:
            return source if source.is_dir() else None
        except OSError:
            return None
    if not is_plausible_os_path_str(source):
        return None
    candidate = Path(source)
    try:
        return candidate if candidate.is_dir() else None
    except OSError:
        return None


# ── Stratum-S0 Crash-Consistent Atomic File Persistence & Cross-Process Locking ──

_FILE_LOCKS_GUARD = threading.Lock()
_FILE_LOCKS: dict[Path, threading.RLock] = {}
_FILE_LOCK_DEPTH: dict[Path, int] = {}


def _get_file_rlock(resolved: Path) -> threading.RLock:
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _FILE_LOCKS[resolved] = lock
        return lock


def _fsync_parent_directory(parent: Path) -> None:
    """Best-effort POSIX parent-directory fsync so atomic rename/link survives power loss."""
    if os.name == "nt" or not hasattr(os, "O_RDONLY"):
        return
    dir_fd: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        dir_fd = os.open(str(parent), flags)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd is not None:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        chunk = os.write(fd, view[written:])
        if chunk <= 0:
            raise OSError("Short write: os.write returned 0 bytes")
        written += chunk


def _atomic_write_excl_fallback(
    dest: Path,
    data: bytes,
    *,
    mode: int | None,
    eff_mode: int,
    fsync: bool,
) -> Path:
    """Write-once `O_CREAT | O_EXCL` fallback for filesystems without hard-link (`os.link`) support."""
    o_binary = getattr(os, "O_BINARY", 0)
    try:
        excl_fd = os.open(
            str(dest),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_binary,
            eff_mode,
        )
    except FileExistsError as exc:
        raise AtomicWriteConflictError(
            f"Refusing to overwrite existing immutable file: {dest}"
        ) from exc
    try:
        _write_all_fd(excl_fd, data)
        if fsync:
            os.fsync(excl_fd)
    finally:
        os.close(excl_fd)
    if os.name != "nt" and mode is not None:
        with contextlib.suppress(OSError):
            os.chmod(dest, mode)
    if fsync:
        _fsync_parent_directory(dest.parent)
    return dest


def atomic_write_bytes(
    path: Path | str,
    data: bytes,
    *,
    mode: int | None = None,
    fsync: bool = True,
    refuse_overwrite: bool = False,
) -> Path:
    """Write `data` to `path` via sibling temp file + fsync + atomic replace/link (Pillai OSDI '14).

    When `refuse_overwrite=True`, uses atomic hard-link (`os.link`) or `O_CREAT | O_EXCL` so an
    existing immutable artifact can never be silently clobbered under concurrent writers.
    """
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    eff_mode = mode if mode is not None else 0o600
    o_binary = getattr(os, "O_BINARY", 0)
    tmp_path = dest.parent / f".tmp.{dest.name}.{os.getpid()}.{secrets.token_hex(6)}"
    fd: int | None = None
    try:
        fd = os.open(
            str(tmp_path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_binary,
            eff_mode,
        )
        _write_all_fd(fd, data)
        if fsync:
            os.fsync(fd)
        os.close(fd)
        fd = None
        if os.name != "nt" and mode is not None:
            with contextlib.suppress(OSError):
                os.chmod(tmp_path, mode)
        if refuse_overwrite:
            try:
                os.link(str(tmp_path), str(dest))
            except FileExistsError as exc:
                raise AtomicWriteConflictError(
                    f"Refusing to overwrite existing immutable file: {dest}"
                ) from exc
            except OSError:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
                return _atomic_write_excl_fallback(
                    dest,
                    data,
                    mode=mode,
                    eff_mode=eff_mode,
                    fsync=fsync,
                )
            else:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
        else:
            os.replace(str(tmp_path), str(dest))
        if fsync:
            _fsync_parent_directory(dest.parent)
        return dest
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_secret_bytes(
    path: Path | str,
    data: bytes,
    *,
    fsync: bool = True,
    refuse_overwrite: bool = False,
) -> Path:
    """Write sensitive key/salt material atomically with owner-only `0o600` permissions."""
    return atomic_write_bytes(
        path,
        data,
        mode=0o600,
        fsync=fsync,
        refuse_overwrite=refuse_overwrite,
    )


@contextlib.contextmanager
def cross_process_file_lock(
    lock_path: Path | str,
    *,
    timeout_s: float = 10.0,
) -> Iterator[None]:
    """Bounded, reentrant, cross-thread and cross-process advisory file lock (POSIX + Windows).

    Uses non-blocking polling (`fcntl.flock(LOCK_EX|LOCK_NB)` on POSIX, `msvcrt.locking(LK_NBLCK, 1)`
    on Windows) on a companion `.lock` file opened with `O_CREAT | O_RDWR` (never `a+b`), avoiding
    both indefinite hangs and Windows `LK_LOCK` 10s `EDEADLK` contention failures.
    """
    if timeout_s <= 0:
        raise CanonicalError(f"cross_process_file_lock timeout_s must be > 0, got {timeout_s!r}")
    lp = Path(lock_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    resolved = lp.resolve()
    rlock = _get_file_rlock(resolved)
    deadline = time.monotonic() + float(timeout_s)

    acquired_rlock = rlock.acquire(timeout=max(0.001, deadline - time.monotonic()))
    if not acquired_rlock:
        raise FileLockTimeoutError(f"Timed out after {timeout_s:.2f}s waiting for thread lock on {lp}")

    try:
        depth = _FILE_LOCK_DEPTH.get(resolved, 0)
        if depth > 0:
            _FILE_LOCK_DEPTH[resolved] = depth + 1
            try:
                yield
            finally:
                _FILE_LOCK_DEPTH[resolved] -= 1
            return

        o_binary = getattr(os, "O_BINARY", 0)
        fd = os.open(str(lp), os.O_CREAT | os.O_RDWR | o_binary, 0o600)
        locked = False
        try:
            backoff_s = 0.002
            while True:
                try:
                    if sys.platform == "win32":  # pragma: no cover - Windows-only advisory lock branch
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise FileLockTimeoutError(
                            f"Timed out after {timeout_s:.2f}s acquiring cross-process lock: {lp}"
                        ) from None
                    jitter = (secrets.randbelow(1000) / 1000.0) * min(0.005, backoff_s)
                    time.sleep(min(remaining, backoff_s + jitter))
                    backoff_s = min(0.025, backoff_s * 1.5)

            _FILE_LOCK_DEPTH[resolved] = 1
            try:
                yield
            finally:
                _FILE_LOCK_DEPTH[resolved] = 0
        finally:
            if locked:
                with contextlib.suppress(OSError):
                    if sys.platform == "win32":  # pragma: no cover - Windows-only advisory lock branch
                        import msvcrt

                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)
    finally:
        rlock.release()
