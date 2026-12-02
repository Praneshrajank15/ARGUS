"""Layer-6 Dual-Surface (`HTML` + `/md`) Glass Proof Inspector Package (`argus_verify.ui`).

Strictly 4-dependency pure-Python compatible: zero `fastapi` or `starlette` imports.
"""
from __future__ import annotations

from .html_renderer import (
    load_inspector_asset_text,
    render_canary_workpaper_html,
    render_inspector_html,
    render_inspector_overview_html,
    render_openapi_docs_html,
)
from .markdown_renderer import (
    render_canary_workpaper_markdown,
    render_inspector_markdown,
    render_inspector_overview_markdown,
    render_llms_txt,
)
from .negotiation import estimate_markdown_tokens, negotiate_representation
from .security import (
    HTML_META_CSP,
    SAFE_INSPECTOR_ID_RE,
    SECURITY_RESPONSE_HEADERS,
    SIDECAR_STRICT_CSP,
    SPOTLIGHTING_NONCE_RE,
    compute_sri_sha384,
    dumps_html_safe_json,
    escape_html_text,
    generate_spotlighting_nonce,
    make_safe_dom_id,
    neutralize_invisible_and_bidi_controls,
    sanitize_inline_markdown_code,
    sanitize_untrusted_markdown_text,
    spotlight_close_fence,
    spotlight_open_fence,
    spotlight_untrusted_text,
    validate_inspector_id,
)
from .showcase import build_showcase_artifacts, export_static_inspector_bundle
from .spans import ResolvedProofSpan, SectionSegment, resolve_section_proof_spans
from .view_model import (
    VERDICT_METADATA,
    BundleStoreSecurityError,
    InspectorBundleStore,
    InspectorVerdict,
    InspectorViewModel,
    MorphismStepVM,
    SealedInspectorArtifact,
    WebCryptoEnvelopeVM,
    build_inspector_view_model,
    build_inspector_view_model_from_zip,
    derive_verdict_lattice,
)

__all__ = [
    "BundleStoreSecurityError",
    "HTML_META_CSP",
    "InspectorBundleStore",
    "InspectorVerdict",
    "InspectorViewModel",
    "MorphismStepVM",
    "ResolvedProofSpan",
    "SAFE_INSPECTOR_ID_RE",
    "SECURITY_RESPONSE_HEADERS",
    "SIDECAR_STRICT_CSP",
    "SPOTLIGHTING_NONCE_RE",
    "SealedInspectorArtifact",
    "SectionSegment",
    "VERDICT_METADATA",
    "WebCryptoEnvelopeVM",
    "build_inspector_view_model",
    "build_inspector_view_model_from_zip",
    "build_showcase_artifacts",
    "compute_sri_sha384",
    "derive_verdict_lattice",
    "dumps_html_safe_json",
    "escape_html_text",
    "estimate_markdown_tokens",
    "export_static_inspector_bundle",
    "generate_spotlighting_nonce",
    "load_inspector_asset_text",
    "make_safe_dom_id",
    "negotiate_representation",
    "neutralize_invisible_and_bidi_controls",
    "render_canary_workpaper_html",
    "render_canary_workpaper_markdown",
    "render_inspector_html",
    "render_inspector_markdown",
    "render_inspector_overview_html",
    "render_inspector_overview_markdown",
    "render_llms_txt",
    "render_openapi_docs_html",
    "resolve_section_proof_spans",
    "sanitize_inline_markdown_code",
    "sanitize_untrusted_markdown_text",
    "spotlight_close_fence",
    "spotlight_open_fence",
    "spotlight_untrusted_text",
    "validate_inspector_id",
]
