"""Pure-Stdlib CycloneDX 1.6 Unified SBOM + CBOM Generator, Reproducible Wheel Builder & SCITT+PQC Release Attester.

Zero extra third-party top-level dependencies (stdlib only on import). Emits bit-deterministic
CycloneDX 1.6 JSON (`sbom.cdx.json`) cataloging:
  1. All 4 core runtime Python libraries (`cryptography`, `pydantic`, `rfc8785`, `tzdata`)
     parsed directly from `pyproject.toml`, plus optional extras via `--include-extras`;
  2. A complete 6-primitive Cryptographic Bill of Materials (`cryptoProperties`) covering
     `Ed25519` (RFC 8032), `ML-DSA-65` (NIST FIPS 204, Q=3 hybrid post-quantum signatures),
     `SHA-256` (FIPS 180-4 + live AST-discovered NUL-delimited `argus.*` domains),
     `SHA-384` (W3C SRI), `HMAC-SHA256` (SaltedClaimTree / bearer digest / KernelGuard), and
     `COSE_Sign1` (RFC 8949/9052/9942/9943 EdDSA -8) with explicit NIST post-quantum
     `nistQuantumSecurityLevel` ratings.

Also provides:
  - `discover_live_argus_domains`: AST bijection over `argus_verify/**/*.py` eliminating CBOM drift;
  - `build_reproducible_wheel` & `verify_wheel_sovereignty` (PEP 639, zero Harbor bloat, 4 core deps);
  - `seal_release_provenance` & `verify_release_provenance`: self-referential IETF `RFC 9943` SCITT
    Transparent Statement (`.scitt.cose` + `RFC 9942` Merkle receipt) and Strongly Non-Separable
    NIST `FIPS 204` Hybrid `Ed25519 + ML-DSA-65` provenance (`.pqc.json`) over the release artifacts.
"""
from __future__ import annotations

import argparse
import ast
import base64
import csv
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
import tomllib
import uuid
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SBOM_PATH = REPO_ROOT / "sbom.cdx.json"
DEFAULT_PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

CYCLONEDX_BOM_FORMAT = "CycloneDX"
CYCLONEDX_SPEC_VERSION = "1.6"
CYCLONEDX_SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
DEFAULT_SOURCE_DATE_EPOCH = 1795996800  # 2026-11-30T00:00:00Z
RELEASE_SCITT_LOG_ID = "argus-release-scitt-log"

EXPECTED_CORE_DEPS: tuple[str, ...] = (
    "cryptography>=43.0.0",
    "pydantic>=2.9.0",
    "rfc8785>=0.1.4",
    "tzdata>=2024.1",
)
EXPECTED_CORE_DEP_NAMES: tuple[str, ...] = (
    "cryptography",
    "pydantic",
    "rfc8785",
    "tzdata",
)

_DEP_NAME_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")
_ARGUS_DOMAIN_RE = re.compile(r"^argus\.[a-z0-9._-]+\.v[0-9]+$")

_LIBRARY_SPDX: Mapping[str, str] = {
    "cryptography": "Apache-2.0 OR BSD-3-Clause",
    "pydantic": "MIT",
    "rfc8785": "Apache-2.0",
    "tzdata": "Apache-2.0",
    "z3-solver": "MIT",
    "fastapi": "MIT",
    "uvicorn": "BSD-3-Clause",
    "httpx": "BSD-3-Clause",
}

EXPECTED_CRYPTO_QUANTUM_LEVELS: Mapping[str, int] = {
    "crypto/ed25519-rfc8032": 0,
    "crypto/mldsa65-fips204": 3,
    "crypto/sha256-fips180-4": 2,
    "crypto/sha384-w3c-sri": 4,
    "crypto/hmac-sha256-rfc2104": 2,
    "crypto/cose-sign1-rfc9052-scitt": 0,
}

_UUID5_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")


def discover_live_argus_domains(repo_root: Path = REPO_ROOT) -> tuple[str, ...]:
    """Walk `argus_verify/**/*.py` via `ast.parse` to discover every live `b'argus.*.vN'` domain constant."""
    pkg_dir = repo_root / "argus_verify"
    if not pkg_dir.is_dir():
        raise FileNotFoundError(f"Package directory missing for AST domain audit: {pkg_dir}")
    discovered: set[str] = set()
    for py_path in sorted(pkg_dir.rglob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
                try:
                    text = node.value.decode("ascii")
                except UnicodeDecodeError:
                    continue
                if _ARGUS_DOMAIN_RE.fullmatch(text):
                    discovered.add(text)
    return tuple(sorted(discovered))


def _parse_requirement(spec: str) -> tuple[str, str]:
    match = _DEP_NAME_RE.fullmatch(spec.strip())
    if match is None:
        raise ValueError(f"Unparseable PEP 508 requirement string: {spec!r}")
    return match.group(1).lower(), match.group(2).strip()


def _build_library_component(
    spec: str,
    *,
    scope: str,
    extra_group: str | None = None,
) -> dict[str, Any]:
    pkg_name, constraint = _parse_requirement(spec)
    bom_ref = f"pkg:pypi/{pkg_name}"
    spdx = _LIBRARY_SPDX.get(pkg_name, "NOASSERTION")
    props: list[dict[str, str]] = [
        {"name": "argus:version-constraint", "value": constraint or "*"},
        {"name": "argus:dependency-tier", "value": "core-4dep" if scope == "required" else f"extra:{extra_group}"},
    ]
    return {
        "type": "library",
        "bom-ref": bom_ref,
        "name": pkg_name,
        "version": constraint or "unspecified",
        "scope": scope,
        "purl": bom_ref,
        "licenses": [{"license": {"id": spdx}}] if spdx != "NOASSERTION" else [],
        "properties": props,
    }


def _build_cbom_components(argus_domains: tuple[str, ...]) -> list[dict[str, Any]]:
    """Build the canonical 6-primitive CycloneDX 1.6 Cryptographic Bill of Materials."""
    return [
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/ed25519-rfc8032",
            "name": "Ed25519 (RFC 8032)",
            "description": (
                "Domain-separated asymmetric signatures (`argus.ed25519.v1`) for compiler seals, "
                "MLRO approvals, SQL completeness certificates, SCITT STHs, FBO attestations, "
                "and client-side W3C SubtleCrypto browser re-verification."
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": "1.3.101.112",
                "algorithmProperties": {
                    "primitive": "signature",
                    "parameterSetIdentifier": "Ed25519",
                    "curve": "edwards25519",
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": ["keygen", "sign", "verify"],
                    "classicalSecurityLevel": 128,
                    "nistQuantumSecurityLevel": 0,
                },
            },
            "properties": [
                {"name": "argus:rfc", "value": "RFC 8032"},
                {"name": "argus:domain-prefix", "value": "argus.ed25519.v1"},
                {"name": "argus:modules", "value": "argus_verify/crypto.py, argus_verify/ui/assets/inspector.js"},
                {
                    "name": "argus:pqc-transition-target",
                    "value": "Active Strongly Non-Separable Hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204, Q=3) in argus_verify/crypto.py",
                },
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/mldsa65-fips204",
            "name": "ML-DSA-65 (NIST FIPS 204 / Hybrid Ed25519 + ML-DSA-65)",
            "description": (
                "Strongly Non-Separable Hybrid `Ed25519 + ML-DSA-65` (`argus.hybrid.ed25519_mldsa65.v1`) "
                "post-quantum digital signatures committing both SPKI DER keys and FIPS 204 context separation "
                "for release provenance and post-quantum transition with zero extra package dependencies."
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": "2.16.840.1.101.3.4.3.18",
                "algorithmProperties": {
                    "primitive": "signature",
                    "parameterSetIdentifier": "ML-DSA-65",
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": ["keygen", "sign", "verify"],
                    "classicalSecurityLevel": 192,
                    "nistQuantumSecurityLevel": 3,
                },
            },
            "properties": [
                {"name": "argus:rfc", "value": "NIST FIPS 204, NIST IR 8547, RFC 9964 (COSE alg=-49)"},
                {"name": "argus:domain-prefix", "value": "argus.hybrid.ed25519_mldsa65.v1"},
                {"name": "argus:combiner", "value": "Strongly Non-Separable (SNS) AND-combiner committing both SPKI DER keys + RFC 9964 pure ML-DSA-65 COSE"},
                {"name": "argus:modules", "value": "argus_verify/crypto.py, argus_verify/cose_scitt.py, argus_verify/kms.py, scripts/generate_sbom.py"},
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/sha256-fips180-4",
            "name": "SHA-256 (FIPS 180-4 / RFC 9162)",
            "description": (
                "NUL-delimited domain-separated content digests over RFC 8785 JCS JSON, "
                "RFC 9162 0x00/0x01 Merkle trees, bundle payload digests, and CaMeL verdict commitments."
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": "2.16.840.1.101.3.4.2.1",
                "algorithmProperties": {
                    "primitive": "hash",
                    "parameterSetIdentifier": "256",
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": ["digest"],
                    "classicalSecurityLevel": 128,
                    "nistQuantumSecurityLevel": 2,
                },
            },
            "properties": [
                {"name": "argus:rfc", "value": "FIPS 180-4, RFC 8785, RFC 9162"},
                {"name": "argus:domain-count", "value": str(len(argus_domains))},
                {"name": "argus:domains", "value": ",".join(argus_domains)},
                {"name": "argus:merkle-framing", "value": "0x00 leaf / 0x01 internal node (RFC 9162)"},
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/sha384-w3c-sri",
            "name": "SHA-384 (FIPS 180-4 / W3C SRI)",
            "description": (
                "Subresource Integrity pinning (`integrity=\"sha384-...\"`) over zero-CDN "
                "inspector.css and inspector.js assets delivered by the sidecar and Azure SWA."
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": "2.16.840.1.101.3.4.2.2",
                "algorithmProperties": {
                    "primitive": "hash",
                    "parameterSetIdentifier": "384",
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": ["digest"],
                    "classicalSecurityLevel": 192,
                    "nistQuantumSecurityLevel": 4,
                },
            },
            "properties": [
                {"name": "argus:rfc", "value": "FIPS 180-4, W3C Subresource Integrity"},
                {"name": "argus:modules", "value": "argus_verify/ui/security.py, argus_verify/ui/html_renderer.py"},
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/hmac-sha256-rfc2104",
            "name": "HMAC-SHA256 (RFC 2104 / FIPS 198-1)",
            "description": (
                "256-bit salted field-level Merkle selective disclosure commitments (`SaltedClaimTree`, "
                "31 U.S.C. 5318(g)(2) tipping-off protection), length-hiding constant-time bearer auth, "
                "and KernelGuard deterministic RLVR seed derivation."
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": "1.2.840.113549.2.9",
                "algorithmProperties": {
                    "primitive": "mac",
                    "parameterSetIdentifier": "256",
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": ["tag", "verify"],
                    "classicalSecurityLevel": 256,
                    "nistQuantumSecurityLevel": 2,
                },
            },
            "properties": [
                {"name": "argus:rfc", "value": "RFC 2104, FIPS 198-1"},
                {"name": "argus:domain-prefix", "value": "argus.sd.field.v1, argus.kernelguard.v1"},
                {
                    "name": "argus:modules",
                    "value": "argus_verify/selective_disclosure.py, argus_verify/server.py, benchmarks/finbench_rlvr.py",
                },
            ],
        },
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto/cose-sign1-rfc9052-scitt",
            "name": "COSE_Sign1 EdDSA (-8) / IETF SCITT (RFC 9942 & 9943)",
            "description": (
                "Pure-stdlib RFC 8949 Core Deterministic CBOR + RFC 9052 COSE_Sign1 (`alg=-8`, `crit`, `bstr kid`) "
                "carrying RFC 9942 VDS=1 (`RFC9162_SHA256`) inclusion/consistency receipts and RFC 9943 "
                "header 394 Transparent Statements."
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "oid": "1.3.101.112",
                "algorithmProperties": {
                    "primitive": "signature",
                    "parameterSetIdentifier": "COSE-Alg-EdDSA(-8)",
                    "curve": "edwards25519",
                    "executionEnvironment": "software-plain-ram",
                    "implementationPlatform": "generic",
                    "cryptoFunctions": ["sign", "verify"],
                    "classicalSecurityLevel": 128,
                    "nistQuantumSecurityLevel": 0,
                },
            },
            "properties": [
                {"name": "argus:rfc", "value": "RFC 8949, RFC 9052, RFC 9942, RFC 9943, RFC 9964"},
                {"name": "argus:cose-headers", "value": "alg=1(-8 EdDSA, -49 ML-DSA-65), crit=2, kid=4, cwt=15, receipts=394, vds=395(1), vdp=396"},
                {"name": "argus:modules", "value": "argus_verify/cose_scitt.py, argus_verify/transparency.py"},
                {
                    "name": "argus:pqc-transition-target",
                    "value": "Active IETF RFC 9964 ML-DSA-65 (COSE alg=-49, Q=3, ctx=b'') with fail-closed PQC anti-downgrade",
                },
            ],
        },
    ]


def generate_cyclonedx_sbom(
    *,
    pyproject_path: Path = DEFAULT_PYPROJECT_PATH,
    repo_root: Path | None = None,
    include_extras: bool = False,
    source_date_epoch: int | None = None,
) -> dict[str, Any]:
    """Generate a deterministic CycloneDX 1.6 unified SBOM + CBOM dictionary."""
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project", {})
    pkg_name = str(project.get("name", "argus-verify"))
    pkg_version = str(project.get("version", "1.1.0"))
    raw_deps = list(project.get("dependencies", []))
    optional_deps = dict(project.get("optional-dependencies", {}))
    resolved_root = repo_root if repo_root is not None else pyproject_path.resolve().parent
    live_domains = discover_live_argus_domains(resolved_root)

    epoch = (
        int(source_date_epoch)
        if source_date_epoch is not None
        else int(os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH)))
    )
    timestamp = datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    app_bom_ref = f"pkg:pypi/{pkg_name}@{pkg_version}"
    components: list[dict[str, Any]] = []
    seen_refs: set[str] = set()
    depends_on: list[str] = []

    for spec in raw_deps:
        comp = _build_library_component(str(spec), scope="required")
        ref = str(comp["bom-ref"])
        components.append(comp)
        seen_refs.add(ref)
        depends_on.append(ref)

    if include_extras:
        for extra_name in ("smt", "sidecar", "live-eval"):
            for spec in optional_deps.get(extra_name, ()):
                comp = _build_library_component(str(spec), scope="optional", extra_group=extra_name)
                ref = str(comp["bom-ref"])
                if ref not in seen_refs:
                    components.append(comp)
                    seen_refs.add(ref)
                    depends_on.append(ref)

    cbom_components = _build_cbom_components(live_domains)
    for comp in cbom_components:
        ref = str(comp["bom-ref"])
        components.append(comp)
        depends_on.append(ref)

    payload_for_uuid = json.dumps(
        {"app": app_bom_ref, "components": components},
        sort_keys=True,
        separators=(",", ":"),
    )
    serial_uuid = uuid.uuid5(_UUID5_NAMESPACE, payload_for_uuid)

    return {
        "$schema": CYCLONEDX_SCHEMA_URL,
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "argus-verify-sbom-cbom-generator",
                        "version": pkg_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": app_bom_ref,
                "name": pkg_name,
                "version": pkg_version,
                "purl": app_bom_ref,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [
                    {"name": "argus:architecture-release", "value": "v2.9"},
                    {"name": "argus:wire-protocol", "value": "argus-pc-sar-v1.1"},
                    {"name": "argus:core-dependency-count", "value": str(len(raw_deps))},
                    {"name": "argus:cbom-asset-count", "value": str(len(cbom_components))},
                ],
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": app_bom_ref,
                "dependsOn": depends_on,
            }
        ],
    }


def _validate_cbom_ast_domain_bijection(
    sha256_asset: Mapping[str, Any] | None,
    repo_root: Path,
) -> list[str]:
    """Enforce exact bijection between live AST-discovered `argus.*` domains and CBOM `argus:domains`."""
    errors: list[str] = []
    if sha256_asset is None:
        return ["CBOM_AST_BIJECTION_ERROR: missing crypto/sha256-fips180-4 component"]
    props_raw = sha256_asset.get("properties")
    prop_map: dict[str, str] = {}
    if isinstance(props_raw, list):
        for entry in props_raw:
            if isinstance(entry, Mapping) and isinstance(entry.get("name"), str) and isinstance(entry.get("value"), str):
                prop_map[entry["name"]] = entry["value"]
    declared_raw = prop_map.get("argus:domains", "")
    declared = tuple(sorted(d.strip() for d in declared_raw.split(",") if d.strip()))
    live = discover_live_argus_domains(repo_root)
    if declared != live:
        missing = sorted(set(live) - set(declared))
        extra = sorted(set(declared) - set(live))
        errors.append(f"CBOM_AST_DOMAIN_DRIFT: missing={missing} extra={extra}")
    if prop_map.get("argus:domain-count") != str(len(live)):
        errors.append(
            f"CBOM_AST_DOMAIN_COUNT_DRIFT: declared={prop_map.get('argus:domain-count')!r} expected={len(live)}"
        )
    return errors


def _validate_security_md_parity(repo_root: Path) -> list[str]:
    """Ensure SECURITY.md AST-domain count stays synchronized with live code (eliminates silent doc drift)."""
    sec_path = repo_root / "SECURITY.md"
    if not sec_path.is_file():
        return []
    live_count = len(discover_live_argus_domains(repo_root))
    text = sec_path.read_text(encoding="utf-8")
    expected_token = f"`{live_count}` AST-locked"
    if expected_token not in text:
        return [
            f"SECURITY_MD_DOMAIN_COUNT_DRIFT: SECURITY.md missing {expected_token!r} matching live AST domain count"
        ]
    return []


def validate_cyclonedx_sbom(
    bom: Mapping[str, Any],
    *,
    repo_root: Path | None = REPO_ROOT,
) -> list[str]:
    """Fail-closed validation of CycloneDX 1.6 SBOM + CBOM structure, 4-dep purity, PQC ratings, and AST domains."""
    errors: list[str] = []

    if bom.get("bomFormat") != CYCLONEDX_BOM_FORMAT:
        errors.append(f"Invalid bomFormat: {bom.get('bomFormat')!r}")
    if bom.get("specVersion") != CYCLONEDX_SPEC_VERSION:
        errors.append(f"Invalid specVersion: {bom.get('specVersion')!r} (expected '1.6')")
    if bom.get("$schema") != CYCLONEDX_SCHEMA_URL:
        errors.append(f"Invalid $schema: {bom.get('$schema')!r}")
    serial = str(bom.get("serialNumber", ""))
    if not serial.startswith("urn:uuid:"):
        errors.append(f"Invalid serialNumber: {serial!r}")

    raw_components = bom.get("components")
    if not isinstance(raw_components, list):
        errors.append("Missing or non-list 'components'")
        return errors

    required_libs: list[str] = []
    crypto_by_ref: dict[str, Mapping[str, Any]] = {}
    all_refs: set[str] = set()

    for item in raw_components:
        if not isinstance(item, Mapping):
            errors.append("Non-object component entry")
            continue
        bom_ref = str(item.get("bom-ref", ""))
        all_refs.add(bom_ref)
        ctype = item.get("type")
        if ctype == "library":
            purl = str(item.get("purl", ""))
            if not purl.startswith("pkg:pypi/"):
                errors.append(f"Library component {bom_ref!r} missing valid pkg:pypi/ PURL")
            if item.get("scope") == "required":
                required_libs.append(str(item.get("name", "")).lower())
        elif ctype == "cryptographic-asset":
            crypto_by_ref[bom_ref] = item

    if tuple(sorted(required_libs)) != tuple(sorted(EXPECTED_CORE_DEP_NAMES)):
        errors.append(
            f"Core 4-dep purity mismatch in SBOM: expected {list(EXPECTED_CORE_DEP_NAMES)}, got {required_libs}"
        )

    for ref, expected_q in EXPECTED_CRYPTO_QUANTUM_LEVELS.items():
        asset = crypto_by_ref.get(ref)
        if asset is None:
            errors.append(f"Missing required CBOM cryptographic-asset: {ref}")
            continue
        cprops = asset.get("cryptoProperties")
        if not isinstance(cprops, Mapping):
            errors.append(f"CBOM asset {ref} missing cryptoProperties")
            continue
        aprops = cprops.get("algorithmProperties")
        if not isinstance(aprops, Mapping):
            errors.append(f"CBOM asset {ref} missing algorithmProperties")
            continue
        obs_q = aprops.get("nistQuantumSecurityLevel")
        if obs_q != expected_q:
            errors.append(
                f"CBOM asset {ref} nistQuantumSecurityLevel mismatch: expected {expected_q}, got {obs_q!r}"
            )
        classical = aprops.get("classicalSecurityLevel")
        if not isinstance(classical, int) or classical < 128:
            errors.append(f"CBOM asset {ref} invalid classicalSecurityLevel: {classical!r}")

    if repo_root is not None:
        errors.extend(_validate_cbom_ast_domain_bijection(crypto_by_ref.get("crypto/sha256-fips180-4"), repo_root))
        errors.extend(_validate_security_md_parity(repo_root))

    deps_list = bom.get("dependencies")
    if not isinstance(deps_list, list) or not deps_list:
        errors.append("Missing top-level 'dependencies' graph")
    else:
        depends_on = set(str(x) for x in deps_list[0].get("dependsOn", ()))
        for expected_lib in EXPECTED_CORE_DEP_NAMES:
            if f"pkg:pypi/{expected_lib}" not in depends_on:
                errors.append(f"Dependency graph missing core library pkg:pypi/{expected_lib}")
        for expected_crypto in EXPECTED_CRYPTO_QUANTUM_LEVELS:
            if expected_crypto not in depends_on:
                errors.append(f"Dependency graph missing CBOM asset {expected_crypto}")

    return errors


def _copy_clean_package_tree(repo_root: Path, stage_dir: Path) -> None:
    """Copy strictly packaged sources into an isolated directory outside OneDrive."""
    for fname in ("pyproject.toml", "README.md", "LICENSE", "COMMERCIAL-LICENSE.md", "DESIGN.md"):
        src = repo_root / fname
        if src.is_file():
            shutil.copy2(src, stage_dir / fname)

    shutil.copytree(
        repo_root / "argus_verify",
        stage_dir / "argus_verify",
        ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]", ".mypy_cache"),
    )

    bench_dst = stage_dir / "benchmarks"
    bench_dst.mkdir(parents=True, exist_ok=True)
    for fname in ("__init__.py", "amlworld_benchmark.py", "finbench_rlvr.py"):
        src = repo_root / "benchmarks" / fname
        if src.is_file():
            shutil.copy2(src, bench_dst / fname)


def _canonicalize_wheel_bytes(raw_wheel_path: Path, out_wheel_path: Path, *, source_date_epoch: int) -> None:
    """Normalize ZipInfo timestamps, POSIX permissions, member ordering, and PEP 427 RECORD."""
    fixed_dt = time.gmtime(max(int(source_date_epoch), 315532800))[:6]
    fixed_attr = (0o644 | stat.S_IFREG) << 16

    regular_members: list[tuple[str, bytes]] = []
    distinfo_members: list[tuple[str, bytes]] = []
    record_name: str | None = None

    with zipfile.ZipFile(raw_wheel_path, "r") as zin:
        for info in zin.infolist():
            if info.is_dir():
                continue
            name = info.filename
            data = zin.read(name)
            if name.endswith(".dist-info/RECORD"):
                record_name = name
                continue
            if ".dist-info/" in name:
                distinfo_members.append((name, data))
            else:
                regular_members.append((name, data))

    if record_name is None:
        raise ValueError(f"Built wheel missing .dist-info/RECORD: {raw_wheel_path}")

    regular_members.sort(key=lambda item: item[0])
    distinfo_members.sort(key=lambda item: item[0])
    ordered_members = [*regular_members, *distinfo_members]

    out_wheel_path.parent.mkdir(parents=True, exist_ok=True)
    record_rows: list[tuple[str, str, str]] = []

    with zipfile.ZipFile(out_wheel_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        for name, data in ordered_members:
            zi = zipfile.ZipInfo(filename=name, date_time=fixed_dt)
            zi.create_system = 3  # Unix/POSIX canonical creator for Windows/Linux byte parity
            zi.external_attr = fixed_attr
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, data)
            digest_b64 = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            record_rows.append((name, f"sha256={digest_b64}", str(len(data))))

        record_rows.append((record_name, "", ""))
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=",", quotechar='"', lineterminator="\n")
        writer.writerows(record_rows)
        rec_bytes = buf.getvalue().encode("utf-8")

        rec_zi = zipfile.ZipInfo(filename=record_name, date_time=fixed_dt)
        rec_zi.create_system = 3
        rec_zi.external_attr = fixed_attr
        rec_zi.compress_type = zipfile.ZIP_DEFLATED
        zout.writestr(rec_zi, rec_bytes)


def build_reproducible_wheel(
    out_dir: Path,
    *,
    repo_root: Path = REPO_ROOT,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
) -> Path:
    """Build a cross-OS bit-reproducible `.whl` in an isolated temp directory outside OneDrive."""
    build_meta = importlib.import_module("setuptools.build_meta")
    out_dir.mkdir(parents=True, exist_ok=True)

    prev_cwd = Path.cwd()
    prev_sde = os.environ.get("SOURCE_DATE_EPOCH")
    os.environ["SOURCE_DATE_EPOCH"] = str(int(source_date_epoch))

    try:
        with tempfile.TemporaryDirectory(prefix="argus_repro_whl_") as tmp_str:
            tmp_root = Path(tmp_str)
            stage_dir = tmp_root / "src"
            raw_out = tmp_root / "raw_wheels"
            stage_dir.mkdir()
            raw_out.mkdir()
            _copy_clean_package_tree(repo_root, stage_dir)

            os.chdir(stage_dir)
            try:
                wheel_name = str(build_meta.build_wheel(str(raw_out)))
                raw_whl = raw_out / wheel_name
                final_whl = out_dir / wheel_name
                _canonicalize_wheel_bytes(raw_whl, final_whl, source_date_epoch=source_date_epoch)
            finally:
                # Restore CWD BEFORE TemporaryDirectory exits (required on Windows to release directory lock)
                os.chdir(prev_cwd)
            return final_whl
    finally:
        os.chdir(prev_cwd)
        if prev_sde is None:
            os.environ.pop("SOURCE_DATE_EPOCH", None)
        else:
            os.environ["SOURCE_DATE_EPOCH"] = prev_sde


def verify_wheel_sovereignty(wheel_path: Path) -> list[str]:
    """Audit a built `.whl` for 0 Harbor bloat, 4 core deps, UI assets, py.typed, and RECORD hashes."""
    errors: list[str] = []
    if not wheel_path.is_file() or wheel_path.suffix != ".whl":
        return [f"Missing or invalid wheel file: {wheel_path}"]

    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = set(zf.namelist())
        harbor_entries = sorted(n for n in names if "benchmarks/harbor" in n)
        if harbor_entries:
            errors.append(f"HARBOR_BLOAT_IN_WHEEL: found {len(harbor_entries)} entries ({harbor_entries[0]})")

        forbidden_prefixes = ("tests/", "archive/", "knowledge_base/", "infra/")
        for member in sorted(names):
            lower_m = member.lower()
            if lower_m.startswith(forbidden_prefixes) or lower_m.endswith((".pem", ".key", "/salts.json")) or lower_m == "salts.json":
                errors.append(f"FORBIDDEN_WHEEL_MEMBER: {member}")

        for required_member in (
            "argus_verify/py.typed",
            "argus_verify/ui/assets/inspector.css",
            "argus_verify/ui/assets/inspector.js",
            "benchmarks/amlworld_benchmark.py",
            "benchmarks/finbench_rlvr.py",
        ):
            if required_member not in names:
                errors.append(f"MISSING_WHEEL_MEMBER: {required_member}")

        meta_names = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(meta_names) != 1:
            errors.append(f"Expected 1 METADATA file in wheel, found {len(meta_names)}")
            return errors

        metadata_text = zf.read(meta_names[0]).decode("utf-8")
        if "License-Expression: Apache-2.0" not in metadata_text:
            errors.append("MISSING_PEP639_LICENSE_EXPRESSION: expected 'License-Expression: Apache-2.0' in METADATA")
        for lic_name in ("LICENSE", "COMMERCIAL-LICENSE.md"):
            if not any(n.endswith(f".dist-info/licenses/{lic_name}") for n in names):
                errors.append(f"MISSING_PEP639_LICENSE_FILE: .dist-info/licenses/{lic_name}")
        unconditional_reqs = tuple(
            sorted(
                line.split(":", 1)[1].strip()
                for line in metadata_text.splitlines()
                if line.startswith("Requires-Dist:") and "; extra ==" not in line
            )
        )
        if unconditional_reqs != tuple(sorted(EXPECTED_CORE_DEPS)):
            errors.append(
                f"WHEEL_4DEP_DRIFT: expected {list(EXPECTED_CORE_DEPS)}, got {list(unconditional_reqs)}"
            )

        record_names = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(record_names) != 1:
            errors.append("MISSING_WHEEL_RECORD")
        else:
            rec_text = zf.read(record_names[0]).decode("utf-8")
            for row in csv.reader(io.StringIO(rec_text)):
                if len(row) != 3 or not row[1]:
                    continue
                member_name, hash_spec, size_str = row
                if not hash_spec.startswith("sha256="):
                    errors.append(f"NON_SHA256_RECORD_ENTRY: {member_name}")
                    continue
                actual = zf.read(member_name)
                expected_b64 = hash_spec.split("=", 1)[1]
                actual_b64 = base64.urlsafe_b64encode(hashlib.sha256(actual).digest()).rstrip(b"=").decode("ascii")
                if actual_b64 != expected_b64 or str(len(actual)) != size_str:
                    errors.append(f"RECORD_HASH_MISMATCH: {member_name}")

    return errors


def serialize_sbom_json(bom: Mapping[str, Any]) -> str:
    """Serialize CycloneDX JSON deterministically with strict LF line endings."""
    return json.dumps(bom, indent=2, sort_keys=False) + "\n"


def _resolve_release_subjects(
    release_dir: Path,
    *,
    repo_root: Path,
    sbom_path: Path | None = None,
) -> tuple[Path, list[tuple[str, Path]]]:
    wheels = sorted(release_dir.glob("*.whl"))
    if len(wheels) != 1:
        raise FileNotFoundError(f"Expected exactly 1 .whl in {release_dir}, found {len(wheels)}")
    whl_path = wheels[0]
    effective_sbom = sbom_path if sbom_path is not None else repo_root / "sbom.cdx.json"
    subjects: list[tuple[str, Path]] = [
        (whl_path.name, whl_path),
        ("sbom.cdx.json", effective_sbom),
        ("Dockerfile", repo_root / "Dockerfile"),
        ("infra/azure/main.bicep", repo_root / "infra" / "azure" / "main.bicep"),
    ]
    for label, path in subjects:
        if not path.is_file():
            raise FileNotFoundError(f"Missing required release provenance subject '{label}': {path}")
    return whl_path, subjects


def seal_release_provenance(
    release_dir: Path,
    *,
    repo_root: Path = REPO_ROOT,
    sbom_path: Path | None = None,
    repository: str = "Praneshrajank15/ARGUS",
    git_ref: str = "refs/heads/main",
    git_sha: str = "local",
    invocation_id: str = "local",
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    hybrid_signer: Any | None = None,
    log_signer: Any | None = None,
) -> dict[str, Any]:
    """Seal the release into an IETF RFC 9943 SCITT Transparent Statement + NIST FIPS 204 Hybrid PQC envelope."""
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    from argus_verify.canonical import canonical_json, sha256_hex
    from argus_verify.cose_scitt import encode_scitt_transparent_statement
    from argus_verify.crypto import (
        RELEASE_PROVENANCE_SIG_DOMAIN,
        Ed25519Signer,
        HybridEd25519MLDSA65Signer,
        is_mldsa65_available,
    )
    from argus_verify.transparency import TransparencyLog

    whl_path, subjects = _resolve_release_subjects(release_dir, repo_root=repo_root, sbom_path=sbom_path)
    timestamp = datetime.fromtimestamp(int(source_date_epoch), tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    subject_entries: list[dict[str, Any]] = []
    sha256sum_lines: list[str] = []
    for label, path in subjects:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        subject_entries.append({"name": label, "digest": {"sha256": digest}})
        sha256sum_lines.append(f"{digest}  {label}")

    statement: dict[str, Any] = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subject_entries,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://argus-verify.dev/buildtypes/reproducible-release/v2",
                "externalParameters": {
                    "repository": repository,
                    "ref": git_ref,
                    "source_date_epoch": int(source_date_epoch),
                },
                "resolvedDependencies": [
                    {
                        "uri": f"git+https://github.com/{repository}@{git_sha}",
                        "digest": {"gitCommit": git_sha},
                    }
                ],
            },
            "runDetails": {
                "builder": {"id": f"https://github.com/{repository}/actions"},
                "metadata": {"invocationId": invocation_id, "finishedOn": timestamp},
            },
        },
    }

    eff_hybrid = hybrid_signer if hybrid_signer is not None else HybridEd25519MLDSA65Signer.generate()
    eff_log = (
        log_signer
        if log_signer is not None
        else (HybridEd25519MLDSA65Signer.generate() if is_mldsa65_available() else Ed25519Signer.generate())
    )

    tlog = TransparencyLog(RELEASE_SCITT_LOG_ID, eff_log)
    leaf_bytes, inc_proof = tlog.append_digest_leaf(statement, timestamp_utc=timestamp)
    if inc_proof.cose_receipt_bytes is None:
        raise RuntimeError("TransparencyLog failed to emit binary RFC 9942 COSE inclusion receipt")
    stmt_bytes = canonical_json(statement)
    if leaf_bytes != stmt_bytes:
        raise RuntimeError("SCITT leaf bytes diverged from canonical SLSA v1.0 statement")
    stmt_digest = sha256_hex(stmt_bytes)

    scitt_cose_bytes = encode_scitt_transparent_statement(
        eff_hybrid,
        stmt_bytes,
        issuer=f"https://github.com/{repository}",
        subject=whl_path.name,
        cose_receipts=[inc_proof.cose_receipt_bytes],
        content_type="application/vnd.in-toto+json",
        timestamp_utc=timestamp,
    )
    scitt_cose_sha256 = sha256_hex(scitt_cose_bytes)
    pqc_envelope = eff_hybrid.sign_digest(RELEASE_PROVENANCE_SIG_DOMAIN, stmt_digest)

    pqc_bundle: dict[str, Any] = {
        "schema_version": "argus-release-provenance-pqc-v1",
        "subject_wheel": whl_path.name,
        "statement_sha256": stmt_digest,
        "scitt_cose_file": "argus-verify.release.scitt.cose",
        "scitt_cose_sha256": scitt_cose_sha256,
        "scitt_log_id": RELEASE_SCITT_LOG_ID,
        "scitt_merkle_root": inc_proof.sth.root_hash,
        "hybrid_signature": pqc_envelope.to_dict(),
        "public_keys": {
            "ed25519_public_key_pem": eff_hybrid.ed25519_public_key_pem().decode("ascii"),
            "mldsa65_public_key_pem": eff_hybrid.mldsa65_public_key_pem().decode("ascii"),
            "scitt_log_public_key_pem": eff_log.public_key_pem().decode("ascii"),
        },
    }

    intoto_path = release_dir / "argus-verify.slsa-v1.intoto.json"
    scitt_path = release_dir / "argus-verify.release.scitt.cose"
    pqc_path = release_dir / "argus-verify.release.pqc.json"
    sums_path = release_dir / "SHA256SUMS.txt"

    intoto_path.write_bytes((json.dumps(statement, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    scitt_path.write_bytes(scitt_cose_bytes)
    pqc_path.write_bytes((json.dumps(pqc_bundle, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    sums_path.write_bytes(("\n".join(sha256sum_lines) + "\n").encode("utf-8"))

    return {
        "wheel": whl_path.name,
        "statement_sha256": stmt_digest,
        "scitt_cose_sha256": scitt_cose_sha256,
        "hybrid_key_id": eff_hybrid.key_id,
        "scitt_cose_bytes": len(scitt_cose_bytes),
        "files": {
            "intoto": str(intoto_path),
            "scitt_cose": str(scitt_path),
            "pqc_json": str(pqc_path),
            "sha256sums": str(sums_path),
        },
    }


def _verify_release_cryptographic_bindings(
    *,
    stmt_bytes: bytes,
    stmt_digest: str,
    scitt_bytes: bytes,
    pqc_bundle: Mapping[str, Any],
    wheel_name: str,
    ed_pub_pem: bytes,
    ml_pub_pem: bytes,
    log_pub_pem: bytes,
) -> list[str]:
    """Verify binary RFC 9943 SCITT Transparent Statement (with RFC 9942 receipt) and FIPS 204 Hybrid signature."""
    from argus_verify.canonical import sha256_hex
    from argus_verify.cose_scitt import verify_scitt_transparent_statement
    from argus_verify.crypto import (
        RELEASE_PROVENANCE_SIG_DOMAIN,
        verify_hybrid_ed25519_mldsa65_signature,
    )

    errors: list[str] = []
    if pqc_bundle.get("statement_sha256") != stmt_digest:
        errors.append("PQC_STATEMENT_DIGEST_MISMATCH")
    if pqc_bundle.get("scitt_cose_sha256") != sha256_hex(scitt_bytes):
        errors.append("SCITT_COSE_DIGEST_MISMATCH")

    issuer_pub_bundle = ed_pub_pem.rstrip() + b"\n" + ml_pub_pem.strip() + b"\n"
    scitt_ok, scitt_payload, scitt_err = verify_scitt_transparent_statement(
        scitt_bytes,
        issuer_pub_bundle,
        log_pub_pem,
        expected_subject=wheel_name,
        expected_log_id=RELEASE_SCITT_LOG_ID,
    )
    if not scitt_ok or scitt_payload is None:
        errors.append(f"SCITT_RFC9943_VERIFY_FAILED: {scitt_err}")
    elif scitt_payload != stmt_bytes:
        errors.append("SCITT_PAYLOAD_STATEMENT_MISMATCH")

    hybrid_sig = pqc_bundle.get("hybrid_signature")
    if not isinstance(hybrid_sig, Mapping):
        errors.append("PQC_ENVELOPE_MISSING_HYBRID_SIGNATURE")
    else:
        pqc_ok, pqc_err = verify_hybrid_ed25519_mldsa65_signature(
            hybrid_sig,
            RELEASE_PROVENANCE_SIG_DOMAIN,
            stmt_digest,
            ed25519_public_key_pem=ed_pub_pem,
            mldsa65_public_key_pem=ml_pub_pem,
        )
        if not pqc_ok:
            errors.append(f"HYBRID_FIPS204_VERIFY_FAILED: {pqc_err}")
    return errors


def verify_release_provenance(
    release_dir: Path,
    *,
    repo_root: Path = REPO_ROOT,
    sbom_path: Path | None = None,
    expected_ed25519_public_key_pem: bytes | None = None,
    expected_mldsa65_public_key_pem: bytes | None = None,
    expected_log_public_key_pem: bytes | None = None,
) -> list[str]:
    """Fail-closed offline verification of SLSA subjects, RFC 9943 SCITT Transparent Statement & FIPS 204 PQC envelope."""
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    from argus_verify.canonical import canonical_json, sha256_hex

    errors: list[str] = []
    intoto_path = release_dir / "argus-verify.slsa-v1.intoto.json"
    scitt_path = release_dir / "argus-verify.release.scitt.cose"
    pqc_path = release_dir / "argus-verify.release.pqc.json"
    for req in (intoto_path, scitt_path, pqc_path):
        if not req.is_file():
            errors.append(f"MISSING_RELEASE_PROVENANCE_FILE: {req.name}")
    if errors:
        return errors

    try:
        whl_path, subjects = _resolve_release_subjects(release_dir, repo_root=repo_root, sbom_path=sbom_path)
    except FileNotFoundError as exc:
        return [str(exc)]

    try:
        statement = json.loads(intoto_path.read_text(encoding="utf-8"))
        pqc_bundle = json.loads(pqc_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"MALFORMED_PROVENANCE_JSON: {type(exc).__name__}: {exc}"]

    if not isinstance(statement, Mapping) or not isinstance(pqc_bundle, Mapping):
        return ["INVALID_PROVENANCE_ROOT_OBJECT"]

    # 1. Verify exact SHA-256 subject binding for wheel, SBOM+CBOM, Dockerfile, and main.bicep
    declared_subjects = statement.get("subject")
    if not isinstance(declared_subjects, list):
        return ["MISSING_SLSA_SUBJECT_LIST"]
    declared_map: dict[str, str] = {}
    for item in declared_subjects:
        if isinstance(item, Mapping) and isinstance(item.get("name"), str) and isinstance(item.get("digest"), Mapping):
            sha_val = item["digest"].get("sha256")
            if isinstance(sha_val, str):
                declared_map[item["name"]] = sha_val

    for label, path in subjects:
        actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        expected_sha = declared_map.get(label)
        if expected_sha is None:
            errors.append(f"MISSING_SLSA_SUBJECT: {label}")
        elif actual_sha != expected_sha:
            errors.append(f"SLSA_SUBJECT_DIGEST_MISMATCH: {label} expected={expected_sha[:16]} actual={actual_sha[:16]}")

    # 2. Extract and optionally pin public verification keys
    pub_keys = pqc_bundle.get("public_keys")
    if not isinstance(pub_keys, Mapping):
        errors.append("MISSING_PQC_PUBLIC_KEYS")
        return errors
    try:
        ed_pub_pem = str(pub_keys["ed25519_public_key_pem"]).encode("ascii")
        ml_pub_pem = str(pub_keys["mldsa65_public_key_pem"]).encode("ascii")
        log_pub_pem = str(pub_keys["scitt_log_public_key_pem"]).encode("ascii")
    except Exception as exc:
        errors.append(f"INVALID_PQC_PUBLIC_KEY_ENCODING: {exc}")
        return errors

    if expected_ed25519_public_key_pem is not None and ed_pub_pem != expected_ed25519_public_key_pem:
        errors.append("PINNED_ED25519_KEY_MISMATCH")
    if expected_mldsa65_public_key_pem is not None and ml_pub_pem != expected_mldsa65_public_key_pem:
        errors.append("PINNED_MLDSA65_KEY_MISMATCH")
    if expected_log_public_key_pem is not None and log_pub_pem != expected_log_public_key_pem:
        errors.append("PINNED_SCITT_LOG_KEY_MISMATCH")

    # 3. Verify RFC 9943 SCITT Transparent Statement (with RFC 9942 receipt) + FIPS 204 Hybrid PQC signature
    stmt_bytes = canonical_json(statement)
    stmt_digest = sha256_hex(stmt_bytes)
    scitt_bytes = scitt_path.read_bytes()
    errors.extend(
        _verify_release_cryptographic_bindings(
            stmt_bytes=stmt_bytes,
            stmt_digest=stmt_digest,
            scitt_bytes=scitt_bytes,
            pqc_bundle=pqc_bundle,
            wheel_name=whl_path.name,
            ed_pub_pem=ed_pub_pem,
            ml_pub_pem=ml_pub_pem,
            log_pub_pem=log_pub_pem,
        )
    )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate/verify deterministic CycloneDX 1.6 SBOM+CBOM, reproducible wheels & SCITT+PQC provenance."
    )
    parser.add_argument(
        "--pyproject",
        default=str(DEFAULT_PYPROJECT_PATH),
        help="Path to pyproject.toml (defaults to repository root).",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_SBOM_PATH),
        help="Output path for CycloneDX 1.6 SBOM+CBOM JSON (default: sbom.cdx.json).",
    )
    parser.add_argument(
        "--include-extras",
        action="store_true",
        help="Include optional [smt], [sidecar], and [live-eval] library components as scope=optional.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that --output exists, matches deterministic generation byte-for-byte, and passes CBOM audit.",
    )
    parser.add_argument(
        "--build-reproducible-wheel",
        default=None,
        help="Optional directory in which to build and audit a SOURCE_DATE_EPOCH reproducible .whl.",
    )
    parser.add_argument(
        "--attest-release-dir",
        default=None,
        help="Seal a release directory containing a built .whl into RFC 9943 SCITT (.scitt.cose) + FIPS 204 PQC (.pqc.json).",
    )
    parser.add_argument(
        "--verify-release-dir",
        default=None,
        help="Verify a sealed release directory (SLSA subjects + RFC 9943 SCITT + FIPS 204 Hybrid ML-DSA-65).",
    )
    args = parser.parse_args(argv)

    pyproject_path = Path(args.pyproject)
    repo_root = pyproject_path.resolve().parent
    out_path = Path(args.output)
    bom = generate_cyclonedx_sbom(
        pyproject_path=pyproject_path,
        repo_root=repo_root,
        include_extras=bool(args.include_extras),
    )
    val_errors = validate_cyclonedx_sbom(bom, repo_root=repo_root)
    if val_errors:
        for err in val_errors:
            print(f"SBOM_CBOM_ERROR: {err}", file=sys.stderr)
        return 1

    rendered = serialize_sbom_json(bom)
    rendered_bytes = rendered.encode("utf-8")

    if args.check:
        if not out_path.is_file():
            print(f"SBOM_CHECK_FAILED: missing {out_path}", file=sys.stderr)
            return 1
        existing_bytes = out_path.read_bytes()
        if existing_bytes != rendered_bytes:
            print(
                f"SBOM_CHECK_FAILED: {out_path} differs from deterministic CycloneDX 1.6 output; "
                "regenerate with `python -B scripts/generate_sbom.py`",
                file=sys.stderr,
            )
            return 1
        print(
            f"SBOM_CBOM_OK: {out_path} verified (CycloneDX 1.6, 4 core deps, 6 CBOM primitives incl. FIPS 204 ML-DSA-65, "
            f"sha256={hashlib.sha256(existing_bytes).hexdigest()[:16]}...)"
        )
    elif not args.attest_release_dir and not args.verify_release_dir:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(rendered_bytes)
        print(
            f"SBOM_CBOM_WRITTEN: {out_path} ({len(rendered_bytes)} bytes, "
            f"sha256={hashlib.sha256(rendered_bytes).hexdigest()[:16]}...)"
        )

    if args.build_reproducible_wheel:
        whl_dir = Path(args.build_reproducible_wheel)
        whl_path = build_reproducible_wheel(whl_dir, repo_root=repo_root)
        whl_errors = verify_wheel_sovereignty(whl_path)
        if whl_errors:
            for err in whl_errors:
                print(f"WHEEL_ERROR: {err}", file=sys.stderr)
            return 1
        whl_sha = hashlib.sha256(whl_path.read_bytes()).hexdigest()
        print(f"WHEEL_REPRODUCIBLE_OK: {whl_path.name} (sha256={whl_sha})")

    if args.attest_release_dir:
        rel_dir = Path(args.attest_release_dir)
        summary = seal_release_provenance(
            rel_dir,
            repo_root=repo_root,
            sbom_path=out_path,
            repository=os.environ.get("GITHUB_REPOSITORY", "Praneshrajank15/ARGUS"),
            git_ref=os.environ.get("GITHUB_REF", "refs/heads/main"),
            git_sha=os.environ.get("GITHUB_SHA", "local"),
            invocation_id=os.environ.get("GITHUB_RUN_ID", "local"),
            source_date_epoch=int(os.environ.get("SOURCE_DATE_EPOCH", str(DEFAULT_SOURCE_DATE_EPOCH))),
        )
        print(
            f"RELEASE_PROVENANCE_SEALED: wheel={summary['wheel']} "
            f"hybrid_kid={summary['hybrid_key_id']} scitt_bytes={summary['scitt_cose_bytes']}"
        )

    if args.verify_release_dir:
        rel_dir = Path(args.verify_release_dir)
        prov_errors = verify_release_provenance(rel_dir, repo_root=repo_root, sbom_path=out_path)
        if prov_errors:
            for err in prov_errors:
                print(f"RELEASE_PROVENANCE_ERROR: {err}", file=sys.stderr)
            return 1
        print(f"RELEASE_PROVENANCE_VERIFIED: {rel_dir} (SLSA v1.0 + RFC 9943 SCITT + FIPS 204 Hybrid ML-DSA-65)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
