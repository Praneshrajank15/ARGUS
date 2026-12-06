"""Single-Authority `31 U.S.C. § 5318(g)(2)` Anti-Tipping-Off & Secret-Material Firewall.

Unifies all salt-leak, private-key PEM, and restricted-audience SAR-existence checks
across Dual-Surface UI (`view_model`, `html_renderer`, `showcase`), MCP (`mcp_server`),
Sidecar (`server`), and MRM Examination Dossiers (`dossier`) into one Stratum-S0 authority.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# Complete union of privileged selective-disclosure salt and private-key field names
# forbidden in any public/agent/HTTP/MCP/UI/workpaper payload.
FORBIDDEN_PRIVILEGED_FIELD_KEYS: frozenset[str] = frozenset({
    "salts",
    "salts_bytes",
    "salts_json",
    "salts_b64",
    "salt_b64",
    "salt_hex",
    "claim_tree",
    "private_key",
    "private_key_pem",
    "reviewer_private_key_pem",
    "signing_key_pem",
})

FORBIDDEN_WORKPAPER_TEXT_MARKERS: tuple[str, ...] = (
    "salts_bytes",
    "salts_json",
    "salts_b64",
    "salt_b64",
    "salt_hex",
    "PRIVATE KEY-----",
    "BEGIN PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
)

FORBIDDEN_PRIVATE_KEY_BYTE_MARKERS: tuple[bytes, ...] = (
    b"BEGIN PRIVATE KEY",
    b"BEGIN EC PRIVATE KEY",
    b"BEGIN RSA PRIVATE KEY",
    b"BEGIN OPENSSH PRIVATE KEY",
)

FORBIDDEN_RESTRICTED_SAR_TOKENS: tuple[bytes, ...] = (
    b"salts.json",
    b"fincen_sar.xml",
    b"narrative.txt",
    b"SAR_ESCALATION_DRAFT",
    b"EFilingBatchXML",
    b"SuspiciousActivity",
)


class ConfidentialityViolationError(ValueError):
    """Raised fail-closed when privileged salt, private-key, or SAR-tipping-off data crosses a public boundary."""


def assert_zero_privileged_material(
    obj: Any,
    *,
    path: str = "$",
    context: str = "public output",
) -> None:
    """Recursively enforce `31 U.S.C. § 5318(g)(2)` zero-salt & zero-private-key boundary on structured data."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            k_norm = str(k).strip().lower()
            if k_norm in FORBIDDEN_PRIVILEGED_FIELD_KEYS:
                raise ConfidentialityViolationError(
                    f"31 U.S.C. 5318(g)(2) confidentiality guard blocked privileged key {k!r} at {path} in {context}"
                )
            assert_zero_privileged_material(v, path=f"{path}.{k}", context=context)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            assert_zero_privileged_material(item, path=f"{path}[{idx}]", context=context)
    elif isinstance(obj, str):
        if "PRIVATE KEY" in obj:
            raise ConfidentialityViolationError(
                f"Cryptographic secret leak violation: PRIVATE KEY material forbidden at {path} in {context}"
            )
    elif isinstance(obj, (bytes, bytearray)):
        raw_bytes = bytes(obj)
        if b"PRIVATE KEY" in raw_bytes:
            raise ConfidentialityViolationError(
                f"Cryptographic secret leak violation: PRIVATE KEY bytes forbidden at {path} in {context}"
            )


def assert_zero_privileged_text(
    content: str,
    *,
    label: str = "workpaper",
) -> None:
    """Verify rendered HTML/Markdown/JSON text contains zero salt markers or private-key PEM blocks."""
    for forbidden in FORBIDDEN_WORKPAPER_TEXT_MARKERS:
        if forbidden in content:
            raise ConfidentialityViolationError(
                f"31 U.S.C. 5318(g)(2) confidentiality guard blocked forbidden marker {forbidden!r} in {label}"
            )


def assert_public_pem_has_no_private_key(pem_text: str, *, context: str = "public PEM") -> None:
    """Reject any PEM string containing private-key headers where only public SPKI material is permitted."""
    if "PRIVATE KEY" in pem_text:
        raise ConfidentialityViolationError(
            f"PRIVATE KEY material is strictly forbidden in {context}"
        )


def find_restricted_audience_token_violations(raw: bytes, *, label: str) -> list[str]:
    """Scan artifact bytes for `31 U.S.C. § 5318(g)(2)` SAR-existence markers prohibited for restricted audiences."""
    errs: list[str] = []
    for token in FORBIDDEN_RESTRICTED_SAR_TOKENS:
        if token in raw:
            errs.append(
                f"31 U.S.C. 5318(g)(2) tipping-off violation in restricted dossier artifact '{label}': "
                f"forbidden token {token.decode('ascii', errors='replace')!r} detected"
            )
    return errs
