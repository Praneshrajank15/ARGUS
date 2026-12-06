"""De-Slopped Archival Swiss-Ledger HTML Renderer (`argus_verify/ui/html_renderer.py`).

Renders the 5-Panel Bento `MVQP` Proof Inspector, Landing Overview, and Air-Gapped OpenAPI `/docs`
exclusively from verified `InspectorViewModel` / OpenAPI objects with:
  - Zero external CDNs, zero webfonts, zero inline executable `<script>`, zero `onclick`/`style` attrs.
  - Strictly `<= 3` font sizes and `400`/`500` weights via external `inspector.css`.
  - Full No-JS semantic readability (`<a href="#...">` + CSS `:target` row illumination).
  - WHATWG-safe JSON embedding via `dumps_html_safe_json`.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from importlib import resources
from typing import TYPE_CHECKING, Any

from ..confidentiality import assert_public_pem_has_no_private_key
from .security import HTML_META_CSP, compute_sri_sha384, dumps_html_safe_json, escape_html_text
from .view_model import InspectorViewModel

if TYPE_CHECKING:
    from ..canary import CanaryEvaluationReport
    from ..replay import BelowTheLineGovernanceReport, CohortReplayReport

_ASSET_PACKAGE = "argus_verify.ui"


def load_inspector_asset_text(filename: str) -> str:
    """Load packaged static UI asset (`inspector.css` or `inspector.js`) with strict LF normalization."""
    if filename not in ("inspector.css", "inspector.js"):
        raise ValueError(f"Unsupported inspector static asset: {filename!r}")
    raw = resources.files(_ASSET_PACKAGE).joinpath("assets", filename).read_text(encoding="utf-8")
    return raw.replace("\r\n", "\n").replace("\r", "\n")


def _asset_sri(filename: str) -> str:
    return compute_sri_sha384(load_inspector_asset_text(filename))


def _safe_relative_href(href: str) -> str:
    stripped = href.strip()
    if stripped.startswith("//") or stripped.startswith("/\\"):
        return "#"
    if stripped.startswith(("/", "./", "../", "#")):
        return escape_html_text(stripped)
    return "#"


def _status_token_class(status: str) -> str:
    upper = status.upper()
    if upper in ("VERIFIED", "RECONCILED", "PASSED", "ELIGIBLE", "RESOLVED", "TRUE"):
        return "state-token state-ok"
    if upper in ("FAILED", "INVALID", "MISSING", "MISMATCH", "FALSE", "INELIGIBLE"):
        return "state-token state-fail"
    if upper in ("OPEN", "UNRESOLVED", "UNVERIFIED", "NOT_SUPPLIED", "PINNED_NOT_RECHECKED"):
        return "state-token state-warn"
    return "state-token state-neutral"


def _render_state_badge(status: str, *, prefix: str = "") -> str:
    cls = _status_token_class(status)
    label = f"{prefix}{status}" if prefix else status
    return f'<span class="{cls}">{escape_html_text(label)}</span>'


def _short_digest(digest: str | None) -> str:
    if not digest:
        return "NONE"
    return digest if len(digest) <= 24 else f"{digest[:16]}...{digest[-8:]}"


def _classify_span_group(source_kind: str, hole_id: str | None) -> str:
    if hole_id is not None or "hole" in source_kind.lower():
        return "TYPED_HOLE"
    sk = source_kind.lower()
    if any(k in sk for k in ("sum", "count", "window", "no_breach", "flow", "aggregate")):
        return "AGGREGATE"
    if any(k in sk for k in ("event_leg", "transaction", "reversal")):
        return "EVENT_LEG"
    if any(k in sk for k in ("owner", "entity", "geo")):
        return "OWNERSHIP"
    return "OTHER"


def render_inspector_html(
    vm: InspectorViewModel,
    *,
    asset_prefix: str = "/inspector/assets",
    case_links: Sequence[tuple[str, str, bool]] | None = None,
    md_href: str | None = None,
    home_href: str = "/",
) -> str:
    """Render the full 5-Panel Bento MVQP Proof Inspector HTML workpaper from a verified `InspectorViewModel`."""
    p1 = vm.panel_sql_ledger
    p2 = vm.panel_policy_matrix
    p3 = vm.panel_governance
    p4 = vm.panel_narrative_tour
    p5 = vm.panel_crypto_cose

    esc = escape_html_text
    css_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.css")
    js_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.js")
    safe_home = _safe_relative_href(home_href)

    # Contrastive 3-Case Switcher + Canary Telemetry Workpaper link
    if case_links is None:
        slug = vm.showcase_slug
        default_links: list[tuple[str, str, bool]] = [
            ("demo [APPROVED]", "/inspector/demo", slug == "demo"),
            ("demo-hole-open [MLRO HOLE]", "/inspector/demo-hole-open", slug == "demo-hole-open"),
            ("demo-tampered [CAUGHT BREAK]", "/inspector/demo-tampered", slug == "demo-tampered"),
            ("canary [FP=0 GATE]", "/inspector/canary", False),
        ]
        effective_links: Sequence[tuple[str, str, bool]] = default_links
    else:
        effective_links = case_links

    switcher_items: list[str] = [
        f'<a class="case-tab" href="{safe_home}">INDEX</a>',
    ]
    for label, href, is_current in effective_links:
        cur_attr = ' aria-current="page"' if is_current else ""
        switcher_items.append(
            f'<a class="case-tab" href="{_safe_relative_href(href)}"{cur_attr}>{esc(label)}</a>'
        )
    if md_href:
        switcher_items.append(
            f'<a class="case-tab case-tab-md" href="{_safe_relative_href(md_href)}">AGENT /MD SURFACE</a>'
        )

    # Top Verdict Banner
    verdict_role = "alert" if vm.verdict == "TAMPERED_OR_FAILED" else "status"
    errors_html = ""
    if p5.audit_errors:
        err_items = "".join(f"<li>{esc(err)}</li>" for err in p5.audit_errors)
        errors_html = f'<ul class="error-list" aria-label="Cryptographic verification findings">{err_items}</ul>'

    # ── Panel 1: pi_SQL -> Bi-Temporal Ledger Lineage ────────────────────────
    omitted_amt_str = (
        ", ".join(f"{k} {v}" for k, v in sorted(p1.omitted_amount_by_currency.items()))
        if p1.omitted_amount_by_currency
        else "0"
    )
    sql_viol_str = ", ".join(p1.sql_violation_codes) if p1.sql_violation_codes else "NONE"
    entity_lookup = {e.entity_id: e for e in p1.entities}

    tx_rows_html_parts: list[str] = []
    for tx in p1.transactions:
        src_owner_txt = ", ".join(tx.source_owners) if tx.source_owners else "-"
        dst_owner_txt = ", ".join(tx.target_owners) if tx.target_owners else "-"
        elig_badge = (
            _render_state_badge("ELIGIBLE")
            if tx.eligible
            else _render_state_badge(f"INELIGIBLE:{tx.ineligible_reason or 'EXCLUDED'}")
        )
        cited_txt = "CITED" if tx.cited else "CONTEXT"
        rail_txt = tx.payment_format or "-"
        if tx.fx_counter_currency and tx.fx_counter_amount:
            rail_txt = f"{rail_txt} / FX->{tx.fx_counter_currency} {tx.fx_counter_amount}"
        tx_rows_html_parts.append(
            f'<tr id="{esc(tx.dom_id)}" class="reverse-link-target" tabindex="0" data-tx-id="{esc(tx.tx_id)}" '
            f'data-tx-scope="{esc(cited_txt)}" data-tx-elig="{"ELIGIBLE" if tx.eligible else "INELIGIBLE"}">'
            f'<td class="mono">{esc(tx.tx_id)}</td>'
            f'<td class="timestamp">{esc(tx.event_at)}</td>'
            f'<td class="mono">{esc(tx.source_account_id or "EXT")} -&gt; {esc(tx.target_account_id or "EXT")}'
            f'<br><span class="panel-kicker">owners: {esc(src_owner_txt)} -&gt; {esc(dst_owner_txt)}</span></td>'
            f'<td class="num amount">{esc(tx.currency)} {esc(tx.gross_amount)}</td>'
            f'<td class="num amount">{esc(tx.currency)} {esc(tx.net_amount)}</td>'
            f'<td class="mono">{esc(rail_txt)}</td>'
            f"<td>{elig_badge}</td>"
            f'<td class="mono">{esc(cited_txt)}</td>'
            f'<td class="digest" title="{esc(tx.record_digest)}">{esc(_short_digest(tx.record_digest))}</td>'
            "</tr>"
        )
    if not tx_rows_html_parts:
        tx_rows_html_parts.append(
            '<tr><td colspan="9" class="mono">No ledger transactions available (archive rejected or empty snapshot).</td></tr>'
        )

    ent_summary_items = [
        f"{esc(e.name)} ({esc(e.entity_id)}, {esc(e.entity_type)}, {esc(e.country or 'N/A')})"
        for e in p1.entities
    ]
    ent_summary_html = "; ".join(ent_summary_items) if ent_summary_items else "None parsed."

    # ── Panel 2: Clause-to-Proof Statutory & Policy Matrix ───────────────────
    rule_rows_html_parts: list[str] = []
    for rule in p2.rules:
        trig_badge = (
            _render_state_badge("TRIGGERED", prefix="")
            if rule.triggered
            else _render_state_badge("NOT_TRIGGERED", prefix="")
        )
        rule_rows_html_parts.append(
            f'<tr id="{esc(rule.dom_id)}" class="reverse-link-target" tabindex="0" data-rule-id="{esc(rule.rule_id)}">'
            f'<td class="mono">{esc(rule.rule_id)}</td>'
            f'<td class="mono">{esc(rule.effect)}</td>'
            f'<td class="mono">{esc(rule.citation)}</td>'
            f"<td>{esc(rule.description)}</td>"
            f'<td class="mono">{esc(rule.currency or "ALL/FX")}</td>'
            f"<td>{trig_badge}</td>"
            "</tr>"
        )
    if not rule_rows_html_parts:
        rule_rows_html_parts.append(
            '<tr><td colspan="6" class="mono">No BankPolicyPack rules embedded (4-dep CounterfactualPolicy mode or unpinned bundle).</td></tr>'
        )

    anchor_rows_html = "".join(
        "<tr>"
        f'<td class="mono">{esc(a.clause)}</td>'
        f"<td>{esc(a.mandate)}</td>"
        f'<td class="mono">{esc(a.mapped_controls)}</td>'
        "</tr>"
        for a in p2.statutory_anchors
    )

    # ── Panel 3: Bidirectional pi_Z3 MUS & Cyrus Omar TypedHole Governance ───
    mus_text = ", ".join(p3.smt_unsat_core) if p3.smt_unsat_core else "NONE (SAT / Exact Lattice)"
    witness_text = ", ".join(p3.smt_witness_event_ids) if p3.smt_witness_event_ids else "NONE"
    trig_text = ", ".join(p3.smt_triggered_rule_ids) if p3.smt_triggered_rule_ids else "NONE"
    contrib_text = ", ".join(p3.material_contributors) if p3.material_contributors else "NONE"

    hole_cards_parts: list[str] = []
    for hole in p3.typed_holes:
        h_cls = "hole-card hole-card-resolved" if hole.is_resolved else "hole-card hole-card-open"
        h_badge = (
            _render_state_badge(f"RESOLVED:{hole.resolved_by}")
            if hole.is_resolved
            else _render_state_badge(f"OPEN:{hole.required_approver_role}")
        )
        basis_html = (
            f'<p class="mono">Statutory Basis: {esc(hole.statutory_basis)}</p>'
            if hole.statutory_basis
            else ""
        )
        res_html = (
            f'<p class="mono">Resolution Rationale: {esc(hole.resolution_rationale)}</p>'
            if hole.resolution_rationale
            else ""
        )
        hole_cards_parts.append(
            f'<article id="{esc(hole.dom_id)}" class="{h_cls} reverse-link-target" tabindex="0" data-hole-id="{esc(hole.hole_id)}">'
            f'<div class="hole-head">'
            f'<span>{esc(hole.hole_id)} | {esc(hole.hole_kind)} | Section {esc(hole.section)}</span>'
            f"{h_badge}"
            "</div>"
            f"<p>{esc(hole.summary)}</p>"
            f"{basis_html}"
            f"{res_html}"
            "</article>"
        )
    if not hole_cards_parts:
        hole_cards_parts.append('<p class="mono">Zero TypedHoles attached to this investigation.</p>')

    claim_rows_parts: list[str] = []
    for claim in p3.claims:
        ev_list = ", ".join(claim.cited_event_ids) if claim.cited_event_ids else "-"
        claim_rows_parts.append(
            f'<tr id="{esc(claim.dom_id)}" class="reverse-link-target" tabindex="0" data-claim-id="{esc(claim.claim_id)}">'
            f'<td class="mono">{esc(claim.claim_id)}</td>'
            f'<td class="mono">{esc(claim.operation)}</td>'
            f'<td class="mono">{esc(claim.section)}</td>'
            f'<td class="mono">{esc(claim.summary_value)}</td>'
            f'<td class="mono">{esc(ev_list)}</td>'
            "</tr>"
        )
    if not claim_rows_parts:
        claim_rows_parts.append('<tr><td colspan="5" class="mono">No structured FactualClaims parsed.</td></tr>')

    excl_html = ""
    if p3.structured_exclusions:
        excl_rows = "".join(
            f'<li><span class="mono">{esc(ex.event_id)}</span> '
            f'[{esc(ex.reason_code or "UNPREFIXED")}]: {esc(ex.rationale)}</li>'
            for ex in p3.structured_exclusions
        )
        excl_html = f'<h3>Structured Omission Exclusions</h3><ul class="error-list">{excl_rows}</ul>'

    interp_html = ""
    if p3.analyst_interpretations:
        interp_rows = "".join(
            f'<li><span class="mono">{esc(it.interpretation_id)} ({esc(it.author_id)})</span>: {esc(it.text)}</li>'
            for it in p3.analyst_interpretations
        )
        interp_html = (
            '<h3>Analyst Interpretations (Quarantined Human Judgment — Not Machine-Verified Fact)</h3>'
            f'<ul class="error-list">{interp_rows}</ul>'
        )

    # ── Panel 4: Defractor 6-Section Narrative Proof Tour ────────────────────
    section_cards_parts: list[str] = []
    for sec in p4.sections:
        seg_html_parts: list[str] = []
        if sec.segments:
            for seg in sec.segments:
                if seg.span is None:
                    seg_html_parts.append(esc(seg.text, allow_newlines=True))
                else:
                    sp = seg.span
                    if not sp.verified_binding:
                        sp_cls = "proof-span proof-span-untrusted"
                    elif sp.hole_id is not None:
                        sp_cls = "proof-span proof-span-hole"
                    else:
                        sp_cls = "proof-span"
                    sp_group = _classify_span_group(sp.source_kind, sp.hole_id)
                    seg_html_parts.append(
                        f'<a href="#{esc(sp.primary_anchor_id)}" class="{sp_cls}" role="button" '
                        f'aria-pressed="false" aria-describedby="defractor-drawer" '
                        f'data-span-id="{esc(sp.span_id)}" data-span-class="{esc(sp_group)}" '
                        f'title="{esc(sp.summary_label)} [{sp.span_start}..{sp.span_end})">'
                        f"{esc(seg.text)}</a>"
                    )
        else:
            seg_html_parts.append(esc(sec.raw_text or "Not present.", allow_newlines=True))
        section_cards_parts.append(
            '<section class="narrative-section">'
            f'<h3>{esc(sec.section)} ({len(sec.spans)} bound span(s))</h3>'
            f'<p class="narrative-body">{"".join(seg_html_parts)}</p>'
            "</section>"
        )

    totals_str = (
        ", ".join(f"{k} {v}" for k, v in sorted(p4.computed_totals_by_currency.items()))
        if p4.computed_totals_by_currency
        else "None"
    )

    # ── Panel 5: pi_COSE Sovereign Non-Repudiation & 5318(g)(2) ──────────────
    deleg_summary = "NONE (Direct / Non-Delegated)"
    if p5.agent_delegation is not None:
        ad = p5.agent_delegation
        deleg_summary = (
            f"agent={ad.agent_id} | delegator={ad.delegator_principal_id} | "
            f"scopes={','.join(ad.allowed_scopes)}"
            + (f" | expires={ad.expires_at_utc}" if ad.expires_at_utc else "")
        )

    fincen_detail = (
        f"whole_dollar=${p5.fincen_whole_dollar_total} (exact=${p5.fincen_exact_usd_total}, ROUND_CEILING)"
        if p5.fincen_whole_dollar_total is not None
        else (p5.fincen_xml_withheld_reason or p5.fincen_xml_status)
    )
    scitt_detail = (
        f"log={p5.scitt_log_id or 'embedded'} | leaf={p5.scitt_leaf_index} | tree={p5.scitt_tree_size} | "
        f"COSE_Sign1={'YES' if p5.has_cose_receipt else 'NO'} | RFC9943_Stmt={'YES' if p5.has_scitt_statement else 'NO'} | "
        f"WitnessQuorum={p5.witness_quorum_status} ({p5.witness_cosignature_count})"
    )
    reviewer_detail = (
        f"{p5.reviewer_id} ({p5.reviewer_decision}, key={p5.reviewer_key_id or 'N/A'}, at={p5.reviewer_reviewed_at_utc or 'N/A'})"
        if p5.reviewer_id
        else "No independent reviewer approval.json attached"
    )
    if p5.reviewer_note:
        reviewer_detail += f" | note: {p5.reviewer_note}"

    subject_display = p5.subject_id
    if p5.subject_id in entity_lookup:
        subject_display = f"{entity_lookup[p5.subject_id].name} ({p5.subject_id})"

    embedded_json = dumps_html_safe_json(vm.to_public_dict())
    css_sri = _asset_sri("inspector.css")
    js_sri = _asset_sri("inspector.js")

    morphism_cards_parts: list[str] = []
    for idx, step in enumerate(vm.morphism_chain, 1):
        morphism_cards_parts.append(
            f'<a class="morphism-card {esc(step.css_class)}" href="#{esc(step.target_panel_id)}">'
            '<div class="morphism-head">'
            f'<span>[{idx}] {esc(step.morphism_id)} ({esc(step.symbol)})</span>'
            f'<span>{esc(step.status)}</span>'
            "</div>"
            f'<p class="morphism-title">{esc(step.title)}</p>'
            f'<p class="morphism-detail">{esc(step.detail)}</p>'
            "</a>"
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        f"  <title>argus-verify Proof Workpaper | {esc(p5.case_id)} | {esc(vm.verdict)}</title>\n"
        f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
        "</head>\n"
        "<body>\n"
        '<a class="skip-link" href="#main-workpaper">Skip to proof workpaper</a>\n'
        '<div class="page-shell">\n'
        '  <header class="masthead">\n'
        '    <div class="masthead-top">\n'
        "      <div>\n"
        "        <h1>ARGUS-VERIFY GLASS PROOF INSPECTOR (5-MORPHISM WORKPAPER)</h1>\n"
        f'        <p class="masthead-subtitle mono">Case: {esc(p5.case_id)} | Bundle UUIDv7: {esc(p5.bundle_id)} | Subject: {esc(subject_display)} | Rev {p5.revision_number}</p>\n'
        "      </div>\n"
        f'      <div class="mono panel-kicker">Filing Status: {esc(p5.filing_status)} | Zero-LLM Deterministic Verifier</div>\n'
        "    </div>\n"
        '    <nav class="case-switcher" aria-label="Contrastive proof cases">\n'
        '      <span class="switcher-label">Showcase / Surface:</span>\n'
        f"      {''.join(switcher_items)}\n"
        "    </nav>\n"
        "  </header>\n"
        f'  <section id="verdict-banner" class="verdict-banner {esc(vm.verdict_css_class)}" role="{verdict_role}" aria-label="Authoritative cryptographic verdict">\n'
        '    <div class="verdict-header">\n'
        f'      <span id="verdict-token" class="verdict-token">{esc(vm.verdict_token)}</span>\n'
        f'      <span class="verdict-meta">Disposition: {esc(p5.disposition)} | Classification: {esc(p5.classification)} | Unresolved Holes: {p3.unresolved_typed_hole_count}</span>\n'
        "    </div>\n"
        f'    <p class="verdict-guidance">{esc(vm.verdict_guidance)}</p>\n'
        f"    {errors_html}\n"
        "  </section>\n"
        '  <nav class="morphism-strip" aria-label="Compositional 5-Morphism proof chain">\n'
        f"    {''.join(morphism_cards_parts)}\n"
        "  </nav>\n"
        '  <main id="main-workpaper" class="bento-grid">\n'
        # Panel 4 first in visual reading order for rapid MLRO triage, paired with Panels 1, 2, 3, 5
        '    <section id="panel-4-defractor" class="panel panel-span-12" aria-labelledby="h-panel-4">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-panel-4">Panel 4 — Defractor Click-to-Source Narrative Proof Tour (pi_IR)</h2>\n'
        f'        <span class="panel-kicker">Verified Totals: {esc(totals_str)} | Bound Spans: {len(p4.all_spans)}</span>\n'
        "      </div>\n"
        '      <div class="provenance-bar" aria-label="ClaimIR structural provenance">\n'
        f'        <span>Ingestion Contract: {_render_state_badge("VERIFIED" if p3.ingestion_contract == "STRUCTURAL_CLAIM_IR_V1" else "UNVERIFIED", prefix=f"{p3.ingestion_contract}:")} {_render_state_badge(p3.claim_ir_status, prefix="CLAIM_IR_PROOF:")}</span>\n'
        f'        <span title="{esc(p3.claim_ir_digest or "")}">ClaimIR Digest: {esc(_short_digest(p3.claim_ir_digest))} | Bindings: {esc(", ".join(f"{k}={v}" for k, v in p3.claim_ir_binding_counts) if p3.claim_ir_binding_counts else "LEGACY_PROSE")}</span>\n'
        "      </div>\n"
        '      <div class="filter-bar" role="group" aria-label="Filter narrative proof spans by ClaimIR binding class">\n'
        '        <span class="switcher-label">Span Filter:</span>\n'
        '        <button type="button" class="filter-btn" data-filter-group="spans" data-filter-value="ALL" aria-pressed="true">ALL</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="spans" data-filter-value="AGGREGATE" aria-pressed="false">AGGREGATE</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="spans" data-filter-value="EVENT_LEG" aria-pressed="false">EVENT_LEG</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="spans" data-filter-value="OWNERSHIP" aria-pressed="false">OWNERSHIP</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="spans" data-filter-value="TYPED_HOLE" aria-pressed="false">TYPED_HOLE</button>\n'
        f'        <span id="span-filter-count" class="panel-kicker">{len(p4.all_spans)}/{len(p4.all_spans)} shown</span>\n'
        "      </div>\n"
        '      <div class="defractor-toolbar">\n'
        '        <span class="mono">Click or press Enter on any underlined span to illuminate backing ledger rows, claims, and statutory rules (works without JS via fragment anchors).</span>\n'
        '        <div class="defractor-controls">\n'
        '          <button type="button" id="defractor-prev" class="tour-btn">Prev Span</button>\n'
        '          <button type="button" id="defractor-next" class="tour-btn">Next Span</button>\n'
        '          <button type="button" id="defractor-clear" class="tour-btn">Clear [Esc]</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="defractor-drawer" class="defractor-drawer mono" aria-live="polite">'
        f"Defractor ready ({len(p4.all_spans)} bound span(s)). Select any underlined span to inspect [span_start..span_end) offsets and source digest."
        "</div>\n"
        '      <div class="narrative-sections">\n'
        f"        {''.join(section_cards_parts)}\n"
        "      </div>\n"
        "    </section>\n"
        # Panel 1: pi_SETTLE + pi_SQL -> Ledger
        '    <section id="panel-1-ledger" class="panel panel-span-12" aria-labelledby="h-panel-1">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-panel-1">Panel 1 — pi_SETTLE Multi-Rail Anchor, pi_SQL Warehouse Completeness &amp; Bi-Temporal Ledger</h2>\n'
        f'        <span>{_render_state_badge(p1.settlement_anchor_status, prefix="SETTLE:")} {_render_state_badge(p1.sql_proof_status, prefix="SQL:")} {_render_state_badge(p1.reconciliation_status, prefix="RECON:")}</span>\n'
        "      </div>\n"
        '      <div class="conservation-strip" aria-label="pi_SETTLE upstream multi-rail settlement conservation waterfall">\n'
        f'        <span>pi_SETTLE Rails: {esc(", ".join(p1.settlement_rails) if p1.settlement_rails else "NOT_PINNED")} | Anchor: {esc(_short_digest(p1.settlement_anchor_digest))}</span>\n'
        f'        <span>camt.053 Conservation: {esc(p1.camt053_conservation or "N/A")}</span>\n'
        f'        <span>Fedwire IMAD: {esc(p1.fedwire_imad_range or "N/A")} (gaps={p1.fedwire_gap_count if p1.fedwire_gap_count is not None else "N/A"}) | EVM EIP-2718 MPT Receipts: {p1.evm_verified_receipts} | Breaks: {esc(", ".join(p1.settlement_violation_codes) if p1.settlement_violation_codes else "NONE")}</span>\n'
        "      </div>\n"
        '      <dl class="kv-grid">\n'
        f'        <div class="kv-item"><dt>SQL Certificate Digest</dt><dd title="{esc(p1.sql_proof_digest or "")}">{esc(_short_digest(p1.sql_proof_digest))}</dd></div>\n'
        f'        <div class="kv-item"><dt>Result-Set Parity Digest</dt><dd title="{esc(p1.result_set_digest or "")}">{esc(_short_digest(p1.result_set_digest))} ({esc(p1.result_set_mode or "N/A")})</dd></div>\n'
        f'        <div class="kv-item"><dt>Row Counts (Returned / Untruncated / Omitted)</dt><dd>{p1.returned_row_count if p1.returned_row_count is not None else "-"} / {p1.untruncated_row_count if p1.untruncated_row_count is not None else "-"} / {p1.omitted_row_count if p1.omitted_row_count is not None else "-"} (omitted amt: {esc(omitted_amt_str)})</dd></div>\n'
        f'        <div class="kv-item"><dt>SQL Violation Codes</dt><dd>{esc(sql_viol_str)}</dd></div>\n'
        f'        <div class="kv-item"><dt>Pinned Ledger Digest ({esc(p1.ledger_namespace)})</dt><dd title="{esc(p1.ledger_digest)}">{esc(_short_digest(p1.ledger_digest))}</dd></div>\n'
        "      </dl>\n"
        '      <div class="filter-bar" role="group" aria-label="Filter ledger transactions">\n'
        '        <span class="switcher-label">Ledger Filter:</span>\n'
        '        <button type="button" class="filter-btn" data-filter-group="ledger" data-filter-value="ALL" aria-pressed="true">ALL</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="ledger" data-filter-value="CITED" aria-pressed="false">CITED</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="ledger" data-filter-value="INELIGIBLE" aria-pressed="false">INELIGIBLE</button>\n'
        f'        <span id="ledger-filter-count" class="panel-kicker">{len(p1.transactions)}/{len(p1.transactions)} rows</span>\n'
        "      </div>\n"
        f'      <p class="mono panel-kicker">Entities in Snapshot: {ent_summary_html}</p>\n'
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead>\n"
        "            <tr>"
        "<th>TX ID</th><th>Event At (UTC)</th><th>Source -&gt; Target (owners_at)</th>"
        '<th class="num">Gross</th><th class="num">Conserved Net</th><th>Rail / FX</th>'
        "<th>Eligibility</th><th>Scope</th><th>Record SHA-256</th>"
        "</tr>\n"
        "          </thead>\n"
        f"          <tbody>{''.join(tx_rows_html_parts)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        # Panel 2: Statutory Policy Matrix
        '    <section id="panel-2-policy" class="panel panel-span-7" aria-labelledby="h-panel-2">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-panel-2">Panel 2 — Clause-to-Proof Statutory &amp; 3-Tier Policy Matrix</h2>\n'
        f'        <span>{_render_state_badge(p2.policy_status, prefix="POLICY:")}</span>\n'
        "      </div>\n"
        '      <dl class="kv-grid">\n'
        f'        <div class="kv-item"><dt>Policy Pack</dt><dd>{esc(p2.policy_id or "NOT_PINNED")} (v{esc(p2.policy_version or "-")})</dd></div>\n'
        f'        <div class="kv-item"><dt>Policy Digest</dt><dd title="{esc(p2.policy_digest or "")}">{esc(_short_digest(p2.policy_digest))}</dd></div>\n'
        '        <div class="kv-item"><dt>Deontic Precedence Lattice</dt><dd>STATUTORY_FLOOR &gt; AUTO_EXEMPT &gt; MANDATORY_ESCALATE</dd></div>\n'
        "      </dl>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead>\n"
        "            <tr><th>Rule ID</th><th>Tier</th><th>Statutory Citation</th><th>Rule Predicate</th><th>CCY</th><th>State</th></tr>\n"
        "          </thead>\n"
        f"          <tbody>{''.join(rule_rows_html_parts)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        '      <h3>Statutory &amp; Supervisory Traceability Anchors (SPEC.md §9)</h3>\n'
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead><tr><th>Clause</th><th>Regulatory Mandate</th><th>Kernel Control</th></tr></thead>\n"
        f"          <tbody>{anchor_rows_html}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        # Panel 3: Z3 MUS & TypedHole Governance
        '    <section id="panel-3-governance" class="panel panel-span-5" aria-labelledby="h-panel-3">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-panel-3">Panel 3 — Bidirectional pi_Z3 MUS &amp; TypedHole (MLRO) Governance</h2>\n'
        f'        <span>{_render_state_badge("OPEN" if p3.unresolved_typed_hole_count > 0 else "RESOLVED", prefix="HOLES:")}</span>\n'
        "      </div>\n"
        '      <dl class="kv-grid">\n'
        f'        <div class="kv-item"><dt>Z3 SMT Status</dt><dd>{esc(p3.smt_status or "CORE_4DEP_EXACT_LATTICE")}</dd></div>\n'
        f'        <div class="kv-item"><dt>Triggered Rules</dt><dd>{esc(trig_text)}</dd></div>\n'
        f'        <div class="kv-item"><dt>Irreducible MUS Core</dt><dd>{esc(mus_text)}</dd></div>\n'
        f'        <div class="kv-item"><dt>0-1 UBO Witness Events</dt><dd>{esc(witness_text)}</dd></div>\n'
        f'        <div class="kv-item"><dt>Anti-Self-Approval Exclusion List (material_contributors)</dt><dd>{esc(contrib_text)}</dd></div>\n'
        "      </dl>\n"
        "      <h3>Cyrus Omar Typed Verification Holes (MLRO Sign-Off Boundary)</h3>\n"
        f"      {''.join(hole_cards_parts)}\n"
        "      <h3>Independent MLRO Ed25519 Offline Sign-Off Command (Zero Key-Less Browser Approval)</h3>\n"
        f'      <pre class="cli-box">{esc(p3.mlro_signoff_cli_template)}</pre>\n'
        f"      {excl_html}\n"
        f"      {interp_html}\n"
        "      <h3>Structured FactualClaims</h3>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead><tr><th>Claim ID</th><th>Operation</th><th>Sec</th><th>Verified Value</th><th>Events</th></tr></thead>\n"
        f"          <tbody>{''.join(claim_rows_parts)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        # Panel 5: pi_COSE Sovereign Non-Repudiation & 5318(g)(2)
        '    <section id="panel-5-cose" class="panel panel-span-12" aria-labelledby="h-panel-5">\n'
        '      <div class="panel-head">\n'
        '        <h2 id="h-panel-5">Panel 5 — pi_COSE Sovereign Non-Repudiation, FinCEN XML 2.0 &amp; 31 U.S.C. § 5318(g)(2) Confidentiality</h2>\n'
        f'        <span>{_render_state_badge(p5.compiler_signature_status, prefix="COMPILER:")} {_render_state_badge(p5.reviewer_signature_status, prefix="MLRO:")} {_render_state_badge(p5.scitt_log_status, prefix="SCITT:")} {_render_state_badge(p5.witness_quorum_status, prefix="QUORUM:")} {_render_state_badge(p5.fincen_xml_status, prefix="FINCEN_XML:")}</span>\n'
        "      </div>\n"
        '      <dl class="kv-grid">\n'
        f'        <div class="kv-item"><dt>Bundle ID (RFC 9562 UUID v7)</dt><dd>{esc(p5.bundle_id)}</dd></div>\n'
        f'        <div class="kv-item"><dt>Compiled At (UTC) / Proposer Model</dt><dd>{esc(p5.compiled_at_utc or "N/A")} | {esc(p5.proposer_model)}</dd></div>\n'
        f'        <div class="kv-item"><dt>Payload Digest (argus.bundle.payload.v1)</dt><dd title="{esc(p5.payload_digest)}">{esc(p5.payload_digest or "UNAVAILABLE")}</dd></div>\n'
        f'        <div class="kv-item"><dt>Compiler Ed25519 Key ID</dt><dd>{esc(p5.compiler_key_id or "MISSING")} ({esc(p5.compiler_signature_status)})</dd></div>\n'
        f'        <div class="kv-item"><dt>Independent MLRO Reviewer</dt><dd>{esc(reviewer_detail)}</dd></div>\n'
        f'        <div class="kv-item"><dt>RFC 9942 COSE_Sign1 / RFC 9943 SCITT</dt><dd>{esc(scitt_detail)}</dd></div>\n'
        f'        <div class="kv-item"><dt>FinCEN SAR XML 2.0 (SARX)</dt><dd>{esc(fincen_detail)}</dd></div>\n'
        f'        <div class="kv-item"><dt>AgentDelegation (AI-Agent-ID)</dt><dd>{esc(deleg_summary)}</dd></div>\n'
        f'        <div class="kv-item"><dt>31 U.S.C. § 5318(g)(2) Tipping-Off Isolation</dt><dd>bsa_tipping_off_redacted={str(p5.bsa_tipping_off_redacted)} | salts_in_view=0 | committed_fields={p5.total_committed_fields if p5.total_committed_fields is not None else "N/A"} | merkle_root={esc(_short_digest(p5.field_merkle_root))}</dd></div>\n'
        f'        <div class="kv-item"><dt>CaMeL Verdict Commitment (argus.inspector.verdict.v1)</dt><dd title="{esc(vm.trusted_verdict_commitment_sha256)}">{esc(_short_digest(vm.trusted_verdict_commitment_sha256))}</dd></div>\n'
        '        <div class="kv-item"><dt>Browser Zero-Trust 6-Domain WebCrypto Ed25519 Re-Audit</dt><dd><span id="webcrypto-audit-status" class="state-token state-neutral" data-webcrypto-state="SERVER_VERIFIED_NO_JS">WEBCRYPTO_CLIENT_AUDIT: SERVER_VERIFIED_NO_JS</span></dd></div>\n'
        "      </dl>\n"
        "    </section>\n"
        "  </main>\n"
        '  <footer class="workpaper-footer">\n'
        f'    <p><strong>Verification Limits:</strong> {esc(p5.verification_limits)}</p>\n'
        "  </footer>\n"
        "</div>\n"
        f'<script id="argus-inspector-data" type="application/json">{embedded_json}</script>\n'
        f'<script src="{js_href}" integrity="{esc(js_sri)}" defer></script>\n'
        "</body>\n"
        "</html>\n"
    )


def render_inspector_overview_html(
    entries: Sequence[Mapping[str, Any]],
    *,
    asset_prefix: str = "/inspector/assets",
    inspector_base_path: str = "/inspector",
    static_mode: bool = False,
) -> str:
    """Render the Swiss-Ledger landing overview indexing the 3 contrastive showcase cases + compiled bundles."""
    esc = escape_html_text
    css_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.css")
    css_sri = _asset_sri("inspector.css")
    base = inspector_base_path.rstrip("/")

    rows: list[str] = []
    for item in entries:
        tid = str(item.get("target_id") or "")
        verdict = str(item.get("verdict") or "TAMPERED_OR_FAILED")
        token = str(item.get("verdict_token") or verdict)
        if static_mode:
            html_href = f"{base}/{tid}/index.html"
            md_href = f"{base}/{tid}/index.md"
        else:
            html_href = f"{base}/{tid}"
            md_href = f"{base}/{tid}/md"
        v_cls = (
            "state-token state-ok"
            if verdict == "VERIFIED_MLRO_APPROVED"
            else (
                "state-token state-fail"
                if verdict == "TAMPERED_OR_FAILED"
                else ("state-token state-warn" if verdict == "MLRO_HOLE_OPEN" else "state-token state-neutral")
            )
        )
        rows.append(
            "<tr>"
            f'<td class="mono">{esc(tid)}</td>'
            f"<td>{esc(str(item.get('label') or tid))}</td>"
            f'<td class="mono">{esc(str(item.get("case_id") or ""))}</td>'
            f'<td class="mono">{esc(str(item.get("disposition") or ""))}</td>'
            f'<td><span class="{v_cls}">{esc(token)}</span></td>'
            f'<td class="mono"><a href="{_safe_relative_href(html_href)}">HTML Workpaper</a> | '
            f'<a href="{_safe_relative_href(md_href)}">/md Agent Surface</a></td>'
            "</tr>"
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        "  <title>argus-verify v2.0 — Glass Proof Inspector Index</title>\n"
        f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
        "</head>\n"
        "<body>\n"
        '<div class="page-shell">\n'
        '  <header class="masthead">\n'
        '    <div class="masthead-top">\n'
        "      <div>\n"
        "        <h1>ARGUS-VERIFY v2.0 / v2.1 — HUMAN &amp; AGENT GLASS PROOF INSPECTOR</h1>\n"
        '        <p class="masthead-subtitle mono">Zero-LLM Compositional 5-Morphism Verification Firewall (pi_SETTLE -&gt; pi_SQL -&gt; pi_Z3 -&gt; pi_IR -&gt; pi_COSE) | Zero CDNs | Zero Salts</p>\n'
        "      </div>\n"
        '      <div class="mono panel-kicker">31 U.S.C. § 5318(g)(2) · SR 26-2 Fn. 3 · RFC 9942 COSE SCITT</div>\n'
        "    </div>\n"
        "  </header>\n"
        '  <main class="bento-grid">\n'
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        "        <h2>Live-Audited Proof Bundles &amp; Contrastive Showcase</h2>\n"
        '        <span class="panel-kicker">Toggle Clean Approved vs. Open MLRO TypedHole vs. Caught Tampered Bundle</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead><tr><th>Target ID</th><th>Case Profile</th><th>Case ID</th><th>Disposition</th><th>Authoritative Verdict Lattice</th><th>Surfaces</th></tr></thead>\n"
        f"          <tbody>{''.join(rows)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        "        <h2>Operational Precision Counterweight — False-Rejection &amp; Adversarial Canary Gate</h2>\n"
        '        <span class="panel-kicker">64 Live Cases · 10 Slices · 95%/99% Wilson Score CIs · FP == 0 &amp; FN == 0 CI Gate</span>\n'
        "      </div>\n"
        '      <p class="mono">Inspect benign messy KYC names (diacritics, multi-script, US postal homonyms, FinCEN Form 111 citations) paired with adversarial &amp; pi_SETTLE attacks: '
        f'<a href="{_safe_relative_href(f"{base}/canary/index.html" if static_mode else f"{base}/canary")}">HTML Canary Workpaper</a> | '
        f'<a href="{_safe_relative_href(f"{base}/canary/index.md" if static_mode else f"{base}/canary/md")}">/md Agent Surface</a></p>\n'
        "    </section>\n"
        "  </main>\n"
        '  <footer class="workpaper-footer">\n'
        '    <p class="mono">Dual-Surface Protocol: Send Accept: text/markdown on any /inspector/{id} route (or request /inspector/{id}/md) for CSPRNG 128-bit Spotlighting agent output. Send Accept: application/json on / for sidecar metadata.</p>\n'
        "  </footer>\n"
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )


def render_openapi_docs_html(
    openapi_schema: Mapping[str, Any],
    *,
    asset_prefix: str = "/inspector/assets",
) -> str:
    """Render an air-gapped, zero-CDN, strict-CSP OpenAPI reference at `GET /docs`."""
    esc = escape_html_text
    css_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.css")
    css_sri = _asset_sri("inspector.css")
    raw_info = openapi_schema.get("info")
    info: dict[str, Any] = dict(raw_info) if isinstance(raw_info, Mapping) else {}
    title = str(info.get("title") or "argus-verify Verification Sidecar")
    version = str(info.get("version") or "1.1.0")
    desc = str(info.get("description") or "")
    raw_paths = openapi_schema.get("paths")
    paths: dict[str, Any] = dict(raw_paths) if isinstance(raw_paths, Mapping) else {}

    route_rows: list[str] = []
    for path_str in sorted(paths):
        path_item = paths[path_str]
        if not isinstance(path_item, Mapping):
            continue
        for method in sorted(path_item):
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            op = path_item[method]
            summary = str(op.get("summary") or op.get("operationId") or "") if isinstance(op, Mapping) else ""
            op_desc = str(op.get("description") or "") if isinstance(op, Mapping) else ""
            route_rows.append(
                "<tr>"
                f'<td class="mono">{esc(method.upper())}</td>'
                f'<td class="mono">{esc(str(path_str))}</td>'
                f"<td>{esc(summary)}</td>"
                f"<td>{esc(op_desc)}</td>"
                "</tr>"
            )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        f"  <title>{esc(title)} — Offline API Reference</title>\n"
        f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
        "</head>\n"
        "<body>\n"
        '<div class="page-shell">\n'
        '  <header class="masthead">\n'
        '    <div class="masthead-top">\n'
        "      <div>\n"
        f"        <h1>{esc(title)} (v{esc(version)}) — Air-Gapped OpenAPI Reference</h1>\n"
        f'        <p class="masthead-subtitle">{esc(desc)}</p>\n'
        "      </div>\n"
        '      <div class="mono panel-kicker"><a href="/openapi.json">/openapi.json</a> | <a href="/inspector/demo">Proof Inspector</a></div>\n'
        "    </div>\n"
        "  </header>\n"
        '  <main class="bento-grid">\n'
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        "        <h2>HTTP Endpoints (Zero CDN · Uniform Strict CSP)</h2>\n"
        '        <span class="panel-kicker">10 MiB Streaming Cap · Optional Bearer Auth · Cache-Control: no-store</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead><tr><th>Method</th><th>Path</th><th>Operation</th><th>Description</th></tr></thead>\n"
        f"          <tbody>{''.join(route_rows)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        "  </main>\n"
        "</div>\n"
        "</body>\n"
        "</html>\n"
    )


def render_canary_workpaper_html(
    report: CanaryEvaluationReport,
    *,
    asset_prefix: str = "/inspector/assets",
    case_links: Sequence[tuple[str, str, bool]] | None = None,
    md_href: str = "/inspector/canary/md",
    home_href: str = "/",
) -> str:
    """Render the Dual-Surface Canary & Confusion-Matrix Workpaper HTML (zero slop, strict CSP + SRI)."""
    esc = escape_html_text
    css_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.css")
    js_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.js")
    css_sri = _asset_sri("inspector.css")
    js_sri = _asset_sri("inspector.js")
    safe_home = _safe_relative_href(home_href)

    if case_links is None:
        effective_links: Sequence[tuple[str, str, bool]] = (
            ("demo [APPROVED]", "/inspector/demo", False),
            ("demo-hole-open [MLRO HOLE]", "/inspector/demo-hole-open", False),
            ("demo-tampered [CAUGHT BREAK]", "/inspector/demo-tampered", False),
            ("canary [FP=0 GATE]", "/inspector/canary", True),
        )
    else:
        effective_links = case_links

    switcher_items: list[str] = [f'<a class="case-tab" href="{safe_home}">INDEX</a>']
    for label, href, is_current in effective_links:
        cur_attr = ' aria-current="page"' if is_current else ""
        switcher_items.append(
            f'<a class="case-tab" href="{_safe_relative_href(href)}"{cur_attr}>{esc(label)}</a>'
        )
    if md_href:
        switcher_items.append(
            f'<a class="case-tab case-tab-md" href="{_safe_relative_href(md_href)}">AGENT /MD SURFACE</a>'
        )

    banner_cls = "verdict-approved" if report.gate_passed else "verdict-tampered"
    banner_token = (
        "[ZERO-FP & ZERO-FN GATE PASSED // CANARY_TELEMETRY_VERIFIED]"
        if report.gate_passed
        else "[PRECISION OR RECALL REGRESSION // CANARY_GATE_FAILED]"
    )
    banner_role = "status" if report.gate_passed else "alert"

    contract_rows = "".join(
        "<tr>"
        f'<td class="mono">{esc(c.slice_name)}</td>'
        f'<td class="num">{c.total_cases}</td>'
        f'<td class="num">{c.true_negatives}/{c.benign_cases}</td>'
        f'<td class="num">{c.true_positives}/{c.adversarial_cases}</td>'
        f'<td class="num">{c.false_rejections}</td>'
        f'<td class="num">{c.false_acceptances}</td>'
        f'<td class="mono">[{esc(c.frr_wilson_95[0])}, {esc(c.frr_wilson_95[1])}]</td>'
        f'<td class="mono">[{esc(c.far_wilson_95[0])}, {esc(c.far_wilson_95[1])}]</td>'
        "</tr>"
        for c in report.contract_summaries
    )

    slice_rows = "".join(
        "<tr>"
        f'<td class="mono">{esc(s.slice_name)}</td>'
        f'<td class="num">{s.total_cases}</td>'
        f'<td class="num">{s.benign_cases}</td>'
        f'<td class="num">{s.adversarial_cases}</td>'
        f'<td class="num">{s.true_negatives}</td>'
        f'<td class="num">{s.true_positives}</td>'
        f'<td class="num">{s.false_rejections}</td>'
        f'<td class="num">{s.false_acceptances}</td>'
        f'<td class="mono">[{esc(s.frr_wilson_95[0])}, {esc(s.frr_wilson_95[1])}]</td>'
        f'<td class="mono">[{esc(s.far_wilson_95[0])}, {esc(s.far_wilson_95[1])}]</td>'
        "</tr>"
        for s in report.slice_summaries
    )

    case_rows: list[str] = []
    for item in report.case_results:
        cls_badge = (
            _render_state_badge(item.classification)
            if item.correct
            else _render_state_badge(f"FAIL:{item.classification}")
        )
        viols_txt = ", ".join(item.violation_codes) if item.violation_codes else "NONE"
        case_rows.append(
            f'<tr data-canary-class="{esc(item.classification)}" data-canary-contract="{esc(item.ingestion_contract)}">'
            f'<td class="mono">{esc(item.case_id)}</td>'
            f'<td class="mono">{esc(item.slice_name)}</td>'
            f'<td class="mono">{esc(item.ingestion_contract)}</td>'
            f'<td class="mono">{esc(item.expected)}</td>'
            f"<td>{cls_badge}</td>"
            f"<td>{esc(item.description)}</td>"
            f'<td class="mono">{esc(viols_txt)}</td>'
            "</tr>"
        )

    embedded_json = dumps_html_safe_json(report.to_dict())

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        f"  <title>argus-verify Operational Canary Gate | {report.total_cases} Cases | FP={report.false_rejections} FN={report.false_acceptances}</title>\n"
        f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
        "</head>\n"
        "<body>\n"
        '<a class="skip-link" href="#canary-workpaper">Skip to canary telemetry workpaper</a>\n'
        '<div class="page-shell">\n'
        '  <header class="masthead">\n'
        '    <div class="masthead-top">\n'
        "      <div>\n"
        "        <h1>ARGUS-VERIFY OPERATIONAL CANARY &amp; CONFUSION-MATRIX WORKPAPER</h1>\n"
        f'        <p class="masthead-subtitle mono">Suite: {esc(report.report_version)} | Digest (argus.canary.telemetry.v1): {esc(_short_digest(report.report_digest))} | Runtime: {report.elapsed_ms:.1f} ms</p>\n'
        "      </div>\n"
        '      <div class="mono panel-kicker">Benign Messy KYC + Paired Adversarial Gate · Zero LLM</div>\n'
        "    </div>\n"
        '    <nav class="case-switcher" aria-label="Contrastive proof cases and canary workpaper">\n'
        '      <span class="switcher-label">Showcase / Surface:</span>\n'
        f"      {''.join(switcher_items)}\n"
        "    </nav>\n"
        "  </header>\n"
        f'  <section id="verdict-banner" class="verdict-banner {banner_cls}" role="{banner_role}" aria-label="Canary gate status">\n'
        '    <div class="verdict-header">\n'
        f'      <span id="verdict-token" class="verdict-token">{esc(banner_token)}</span>\n'
        f'      <span class="verdict-meta">Total: {report.total_cases} | MCC: {esc(report.matthews_corrcoef)} | FRR 95% Wilson: [{esc(report.frr_wilson_95[0])}, {esc(report.frr_wilson_95[1])}] | FAR 95% Wilson: [{esc(report.far_wilson_95[0])}, {esc(report.far_wilson_95[1])}]</span>\n'
        "    </div>\n"
        '    <p class="verdict-guidance">Operational counterweight to scripts/mutation_gate.py: proves every new security tightening passes honest compliance officers, messy multi-script KYC names, US postal homonyms, FinCEN Form 111 citations, and ClaimIR compilations with zero false rejections while rejecting paired adversaries fail-closed.</p>\n'
        "  </section>\n"
        '  <section class="confusion-grid" aria-label="2x2 operational confusion matrix">\n'
        '    <article class="confusion-cell verdict-approved">\n'
        "      <h3>TRUE NEGATIVES (TN — HONEST ACCEPTED)</h3>\n"
        f'      <p class="confusion-value">{report.true_negatives} / {report.benign_total}</p>\n'
        '      <p class="confusion-meta">Benign messy KYC, analyst notes &amp; ClaimIR</p>\n'
        "    </article>\n"
        '    <article class="confusion-cell verdict-approved">\n'
        "      <h3>TRUE POSITIVES (TP — ATTACKS CAUGHT)</h3>\n"
        f'      <p class="confusion-value">{report.true_positives} / {report.adversarial_total}</p>\n'
        '      <p class="confusion-meta">Paired adversarial &amp; pi_SETTLE attacks</p>\n'
        "    </article>\n"
        f'    <article class="confusion-cell {"verdict-approved" if report.false_rejections == 0 else "verdict-tampered"}">\n'
        "      <h3>FALSE REJECTIONS (FP — MUST BE 0)</h3>\n"
        f'      <p class="confusion-value">{report.false_rejections} (FRR={esc(report.false_rejection_rate)})</p>\n'
        f'      <p class="confusion-meta">95% CI [{esc(report.frr_wilson_95[0])}, {esc(report.frr_wilson_95[1])}] · 99% [{esc(report.frr_wilson_99[0])}, {esc(report.frr_wilson_99[1])}]</p>\n'
        "    </article>\n"
        f'    <article class="confusion-cell {"verdict-approved" if report.false_acceptances == 0 else "verdict-tampered"}">\n'
        "      <h3>FALSE ACCEPTANCES (FN — MUST BE 0)</h3>\n"
        f'      <p class="confusion-value">{report.false_acceptances} (FAR={esc(report.false_acceptance_rate)})</p>\n'
        f'      <p class="confusion-meta">95% CI [{esc(report.far_wilson_95[0])}, {esc(report.far_wilson_95[1])}] · 99% [{esc(report.far_wilson_99[0])}, {esc(report.far_wilson_99[1])}]</p>\n'
        "    </article>\n"
        "  </section>\n"
        '  <main id="canary-workpaper" class="bento-grid">\n'
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        "        <h2>Ingestion Contract Stratification (ClaimIR vs. Legacy Prose vs. pi_SETTLE)</h2>\n"
        '        <span class="panel-kicker">Closed-Form Binomial Wilson Score Intervals</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        '          <thead><tr><th>Contract</th><th class="num">Total</th><th class="num">TN / Benign</th><th class="num">TP / Adv</th><th class="num">FP</th><th class="num">FN</th><th>FRR 95% Wilson</th><th>FAR 95% Wilson</th></tr></thead>\n'
        f"          <tbody>{contract_rows}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        "        <h2>10-Slice Operational Corpus Breakdown</h2>\n"
        '        <span class="panel-kicker">Benign Precision + Adversarial Recall Across All 10 Slices</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        '          <thead><tr><th>Slice</th><th class="num">Total</th><th class="num">Benign</th><th class="num">Adv</th><th class="num">TN</th><th class="num">TP</th><th class="num">FP</th><th class="num">FN</th><th>FRR 95% Wilson</th><th>FAR 95% Wilson</th></tr></thead>\n'
        f"          <tbody>{slice_rows}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        f"        <h2>Forensic Canary Case Ledger ({report.total_cases} Deterministic Cases)</h2>\n"
        '        <span class="panel-kicker">Filterable Zero-Eval Matrix · Works Without JS</span>\n'
        "      </div>\n"
        '      <div class="filter-bar" role="group" aria-label="Filter canary evaluation cases">\n'
        '        <span class="switcher-label">Case Filter:</span>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="ALL" aria-pressed="true">ALL</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="TN" aria-pressed="false">BENIGN (TN)</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="TP" aria-pressed="false">ADVERSARIAL (TP)</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="FAILURES" aria-pressed="false">FAILURES (FP/FN)</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="STRUCTURAL_CLAIM_IR_V1" aria-pressed="false">CLAIM_IR</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="LEGACY_UNTRUSTED_PROSE_V1" aria-pressed="false">LEGACY_PROSE</button>\n'
        '        <button type="button" class="filter-btn" data-filter-group="canary" data-filter-value="SETTLEMENT_ANCHOR_PI_SETTLE" aria-pressed="false">PI_SETTLE</button>\n'
        f'        <span id="canary-filter-count" class="panel-kicker">{report.total_cases}/{report.total_cases} cases</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead><tr><th>Case ID</th><th>Slice</th><th>Contract</th><th>Expected</th><th>Class</th><th>Scenario Description</th><th>Observed Violation Codes</th></tr></thead>\n"
        f"          <tbody>{''.join(case_rows)}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        "  </main>\n"
        '  <footer class="workpaper-footer">\n'
        f'    <p class="mono">Sealed Digest: {esc(report.report_digest)} | CLI: argus verify --canary --format json | API: GET /v1/telemetry/canary</p>\n'
        "  </footer>\n"
        "</div>\n"
        f'<script id="argus-canary-data" type="application/json">{embedded_json}</script>\n'
        f'<script src="{js_href}" integrity="{esc(js_sri)}" defer></script>\n'
        "</body>\n"
        "</html>\n"
    )


def render_replay_workpaper_html(
    report: CohortReplayReport | BelowTheLineGovernanceReport,
    *,
    signer_public_key_pem: bytes | str | None = None,
    asset_prefix: str = "/inspector/assets",
    md_href: str | None = None,
    home_href: str = "/",
) -> str:
    """Render an Archival Swiss-Ledger HTML workpaper for Cohort Shadow Replay or Below-the-Line (BTL) Policy Diff."""
    from ..replay import BelowTheLineGovernanceReport

    esc = escape_html_text
    css_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.css")
    js_href = _safe_relative_href(f"{asset_prefix.rstrip('/')}/inspector.js")
    css_sri = _asset_sri("inspector.css")
    js_sri = _asset_sri("inspector.js")
    safe_home = _safe_relative_href(home_href)

    switcher_items: list[str] = [f'<a class="case-tab" href="{safe_home}">INDEX</a>']
    switcher_items.append('<a class="case-tab" href="/inspector/demo">DEMO</a>')
    switcher_items.append('<a class="case-tab" href="/inspector/canary">CANARY</a>')
    if md_href:
        switcher_items.append(
            f'<a class="case-tab case-tab-md" href="{_safe_relative_href(md_href)}">AGENT /MD SURFACE</a>'
        )

    if isinstance(report, BelowTheLineGovernanceReport):
        pub_pem_str: str | None = None
        if signer_public_key_pem is not None:
            pub_pem_str = (
                signer_public_key_pem.decode("utf-8")
                if isinstance(signer_public_key_pem, bytes)
                else str(signer_public_key_pem)
            )
            assert_public_pem_has_no_private_key(pub_pem_str, context="public BTL HTML workpapers")

        gate_ok = report.btl_gate_passed
        banner_cls = "verdict-approved" if gate_ok else "verdict-tampered"
        banner_token = (
            "[BTL GOVERNANCE GATE PASSED // ZERO HISTORICAL SAR SUPPRESSION]"
            if gate_ok
            else "[CRITICAL GOVERNANCE BREAK // HISTORICAL_SAR_SUPPRESSED_CRITICAL]"
        )
        banner_role = "status" if gate_ok else "alert"

        actions = ("ESCALATE_OR_SAR", "AUTO_CLEAR_NO_SAR", "HUMAN_TYPED_HOLE")
        matrix_rows = "".join(
            "<tr>"
            f'<td class="mono">{esc(b_act)}</td>'
            + "".join(
                f'<td class="num">{int(report.transition_matrix.get(b_act, {}).get(c_act, 0))}</td>'
                for c_act in actions
            )
            + "</tr>"
            for b_act in actions
        )

        case_rows: list[str] = []
        for item in report.case_transitions:
            risk_badge = _render_state_badge(item.risk_flag)
            rules_delta = (
                f"+{','.join(item.added_rules) or 'none'} / -{','.join(item.dropped_rules) or 'none'}"
            )
            case_rows.append(
                f'<tr data-btl-transition="{esc(item.transition_kind)}" data-btl-risk="{esc(item.risk_flag)}">'
                f'<td class="mono">{esc(item.case_id)}</td>'
                f'<td class="mono">{esc(item.subject_id)}</td>'
                f'<td class="mono">{esc(item.legacy_disposition)}</td>'
                f'<td class="mono">{esc(item.baseline_action)}</td>'
                f'<td class="mono">{esc(item.candidate_action)}</td>'
                f'<td class="mono">{esc(item.transition_kind)}</td>'
                f"<td>{risk_badge}</td>"
                f'<td class="mono">{esc(rules_delta)}</td>'
                "</tr>"
            )

        loosening_html = (
            "".join(f'<li class="mono">{esc(f)}</li>' for f in report.smt_loosening_findings)
            if report.smt_loosening_findings
            else '<li class="mono">NONE — Z3 / exact policy diff reported zero relaxation counterexamples.</li>'
        )
        synth_rows_html = (
            "".join(
                "<tr>"
                f'<td class="mono">{esc(w.witness_id)}</td>'
                f"<td>{_render_state_badge(w.source)}</td>"
                f'<td class="mono num">{esc(w.currency)} {esc(w.total_amount)} ({w.tx_count} tx)</td>'
                f'<td class="mono">{esc(w.baseline_action)} -> {esc(w.candidate_action)}</td>'
                f"<td>{esc(w.examiner_summary)}</td>"
                "</tr>"
                for w in report.synthetic_stress_cases
            )
            if report.synthetic_stress_cases
            else '<tr><td colspan="5" class="mono">NONE — No Z3 symbolic relaxation witnesses synthesized.</td></tr>'
        )
        near_miss_rows_html = (
            "".join(
                "<tr>"
                f'<td class="mono">{esc(n.case_id)}</td>'
                f'<td class="mono">{esc(n.subject_id)}</td>'
                f'<td class="mono">{esc(n.rule_id)}</td>'
                f'<td class="mono num">{esc(n.currency)} {esc(n.observed_volume)} / {esc(n.threshold_amount)}</td>'
                f'<td class="mono num">{esc(n.utilization_pct)}% (-{esc(n.distance_below_threshold)})</td>'
                "</tr>"
                for n in report.near_miss_btl_cases
            )
            if report.near_miss_btl_cases
            else '<tr><td colspan="5" class="mono">NONE — Zero auto-cleared cases fell inside the [80%, 100%) BTL margin band.</td></tr>'
        )
        webcrypto_badge = (
            '<span id="btl-webcrypto-status" class="state-badge" data-webcrypto-state="PENDING">'
            "WEBCRYPTO BTL: VERIFYING...</span>"
            if report.signature is not None and pub_pem_str is not None
            else '<span id="btl-webcrypto-status" class="state-badge" data-webcrypto-state="UNSIGNED">'
            "WEBCRYPTO BTL: UNSIGNED_REPORT</span>"
        )
        embedded_payload: dict[str, Any] = {
            "report_version": report.report_version,
            "report_id": report.report_id,
            "report_digest": report.report_digest,
            "btl_gate_passed": report.btl_gate_passed,
            "historical_sar_suppressed_count": report.historical_sar_suppressed_count,
            "signature": dict(report.signature) if report.signature is not None else None,
            "signer_public_key_pem": pub_pem_str,
        }
        embedded_json = dumps_html_safe_json(embedded_payload)

        return (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n'
            "<head>\n"
            '  <meta charset="utf-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
            f"  <title>argus-verify Below-the-Line MRM Governance Workpaper | {esc(report.baseline_policy_id)} -> {esc(report.candidate_policy_id)}</title>\n"
            f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
            "</head>\n"
            "<body>\n"
            '<a class="skip-link" href="#btl-workpaper">Skip to Below-the-Line governance workpaper</a>\n'
            '<div class="page-shell">\n'
            '  <header class="masthead">\n'
            '    <div class="masthead-top">\n'
            "      <div>\n"
            "        <h1>ARGUS-VERIFY BELOW-THE-LINE (BTL) POLICY GOVERNANCE WORKPAPER</h1>\n"
            f'        <p class="masthead-subtitle mono">Report ID: {esc(report.report_id)} | Engine: {esc(report.policy_engine)} | Digest (argus.replay.btl.v1): {esc(_short_digest(report.report_digest))}</p>\n'
            "      </div>\n"
            f'      <div class="mono panel-kicker">SR 26-2 Fn.3 / OCC BTL Validation · {webcrypto_badge}</div>\n'
            "    </div>\n"
            '    <nav class="case-switcher" aria-label="Governance workpaper navigation">\n'
            '      <span class="switcher-label">Surface:</span>\n'
            f"      {''.join(switcher_items)}\n"
            "    </nav>\n"
            "  </header>\n"
            f'  <section id="verdict-banner" class="verdict-banner {banner_cls}" role="{banner_role}" aria-label="Below-the-Line governance gate status">\n'
            '    <div class="verdict-header">\n'
            f'      <span id="verdict-token" class="verdict-token">{esc(banner_token)}</span>\n'
            f'      <span class="verdict-meta">Baseline: {esc(report.baseline_policy_id)} ({esc(_short_digest(report.baseline_policy_digest))}) -> Candidate: {esc(report.candidate_policy_id)} ({esc(_short_digest(report.candidate_policy_digest))}) | Z3 Diff: {esc(report.smt_regression_status)}</span>\n'
            "    </div>\n"
            '    <p class="verdict-guidance">Unites formal Z3 policy regression proofs with empirical historical cohort transitions. Any suppression of a previously filed historical SAR fails closed to protect against undocumented threshold loosening.</p>\n'
            "  </section>\n"
            '  <section class="confusion-grid" aria-label="Below-the-Line executive summary metrics">\n'
            '    <article class="confusion-cell verdict-pending">\n'
            "      <h3>ALERT WORKLOAD DELTA</h3>\n"
            f'      <p class="confusion-value">{report.alert_volume_baseline} -> {report.alert_volume_candidate} ({esc(report.workload_delta_pct)}%)</p>\n'
            f'      <p class="confusion-meta">Across {report.total_cases} cohort cases ({report.unchanged_count} unchanged)</p>\n'
            "    </article>\n"
            '    <article class="confusion-cell verdict-pending">\n'
            "      <h3>NEWLY AUTO-CLEARED (BTL)</h3>\n"
            f'      <p class="confusion-value">{report.newly_auto_cleared_btl_count} / {report.total_cases}</p>\n'
            f'      <p class="confusion-meta">95% Wilson CI [{esc(report.btl_auto_clear_wilson_95[0])}, {esc(report.btl_auto_clear_wilson_95[1])}] · ATL Escalated: {report.newly_escalated_atl_count}</p>\n'
            "    </article>\n"
            f'    <article class="confusion-cell {"verdict-approved" if gate_ok else "verdict-tampered"}">\n'
            "      <h3>HISTORICAL SARs SUPPRESSED (MUST BE 0)</h3>\n"
            f'      <p class="confusion-value">{report.historical_sar_suppressed_count} / {report.historical_sar_total}</p>\n'
            f'      <p class="confusion-meta">95% CI [{esc(report.sar_suppression_wilson_95[0])}, {esc(report.sar_suppression_wilson_95[1])}] · 99% [{esc(report.sar_suppression_wilson_99[0])}, {esc(report.sar_suppression_wilson_99[1])}]</p>\n'
            "    </article>\n"
            '    <article class="confusion-cell verdict-approved">\n'
            "      <h3>NEWLY CAUGHT FALSE DISMISSALS</h3>\n"
            f'      <p class="confusion-value">{report.newly_caught_false_dismissals_count}</p>\n'
            f'      <p class="confusion-meta">Validated BTL false-positive reductions: {report.defensive_sar_reduced_count}</p>\n'
            "    </article>\n"
            "  </section>\n"
            '  <main id="btl-workpaper" class="bento-grid">\n'
            '    <section class="panel panel-span-6">\n'
            '      <div class="panel-head">\n'
            "        <h2>3x3 Counterfactual Disposition Transition Matrix</h2>\n"
            '        <span class="panel-kicker">Rows = Baseline Policy · Columns = Candidate Policy</span>\n'
            "      </div>\n"
            '      <div class="table-scroll">\n'
            '        <table class="forensic-table">\n'
            '          <thead><tr><th>Baseline \\ Candidate</th><th class="num">ESCALATE_OR_SAR</th><th class="num">AUTO_CLEAR_NO_SAR</th><th class="num">HUMAN_TYPED_HOLE</th></tr></thead>\n'
            f"          <tbody>{matrix_rows}</tbody>\n"
            "        </table>\n"
            "      </div>\n"
            "    </section>\n"
            '    <section class="panel panel-span-6">\n'
            '      <div class="panel-head">\n'
            "        <h2>Abstract Z3 Policy Regression Proof</h2>\n"
            f'        <span class="panel-kicker">Status: {esc(report.smt_regression_status)} | Statutory Floor Regressed: {str(report.statutory_floor_regression_detected).upper()}</span>\n'
            "      </div>\n"
            f'      <ul class="audit-list">{loosening_html}</ul>\n'
            "    </section>\n"
            '    <section class="panel panel-span-6">\n'
            '      <div class="panel-head">\n'
            f"        <h2>Z3-Synthesized Concrete Stress Witnesses ({len(report.synthetic_stress_cases)})</h2>\n"
            '        <span class="panel-kicker">Exact Dollar Profiles Slipping Through Candidate Policy</span>\n'
            "      </div>\n"
            '      <div class="table-scroll">\n'
            '        <table class="forensic-table">\n'
            "          <thead><tr><th>Witness ID</th><th>Source</th><th class=\"num\">Exact Amount</th><th>Shift</th><th>Examiner Summary</th></tr></thead>\n"
            f"          <tbody>{synth_rows_html}</tbody>\n"
            "        </table>\n"
            "      </div>\n"
            "    </section>\n"
            '    <section class="panel panel-span-6">\n'
            '      <div class="panel-head">\n'
            f"        <h2>SR 26-2 [80%, 100%) Near-Miss BTL Margin Band ({len(report.near_miss_btl_cases)})</h2>\n"
            '        <span class="panel-kicker">Auto-Cleared Cases Just Below Candidate Threshold</span>\n'
            "      </div>\n"
            '      <div class="table-scroll">\n'
            '        <table class="forensic-table">\n'
            "          <thead><tr><th>Case ID</th><th>Subject</th><th>Rule</th><th class=\"num\">Observed / Threshold</th><th class=\"num\">Utilization</th></tr></thead>\n"
            f"          <tbody>{near_miss_rows_html}</tbody>\n"
            "        </table>\n"
            "      </div>\n"
            "    </section>\n"
            '    <section class="panel panel-span-12">\n'
            '      <div class="panel-head">\n'
            f"        <h2>Case-by-Case Below-the-Line Transition Ledger ({report.total_cases} Cases)</h2>\n"
            '        <span class="panel-kicker">Zero-Eval Filterable Matrix · Full No-JS Readability</span>\n'
            "      </div>\n"
            '      <div class="filter-bar" role="group" aria-label="Filter Below-the-Line case transitions">\n'
            '        <span class="switcher-label">Transition Filter:</span>\n'
            '        <button type="button" class="filter-btn" data-filter-group="btl" data-filter-value="ALL" aria-pressed="true">ALL</button>\n'
            '        <button type="button" class="filter-btn" data-filter-group="btl" data-filter-value="NEWLY_AUTO_CLEARED_BTL" aria-pressed="false">BTL AUTO-CLEARED</button>\n'
            '        <button type="button" class="filter-btn" data-filter-group="btl" data-filter-value="NEWLY_ESCALATED_ATL" aria-pressed="false">ATL ESCALATED</button>\n'
            '        <button type="button" class="filter-btn" data-filter-group="btl" data-filter-value="CRITICAL" aria-pressed="false">CRITICAL SUPPRESSIONS</button>\n'
            '        <button type="button" class="filter-btn" data-filter-group="btl" data-filter-value="UNCHANGED" aria-pressed="false">UNCHANGED</button>\n'
            f'        <span id="btl-filter-count" class="panel-kicker">{report.total_cases}/{report.total_cases} cases</span>\n'
            "      </div>\n"
            '      <div class="table-scroll">\n'
            '        <table class="forensic-table">\n'
            "          <thead><tr><th>Case ID</th><th>Subject ID</th><th>Legacy</th><th>Baseline</th><th>Candidate</th><th>Transition</th><th>MRM Risk Flag</th><th>Rule Delta (+/-)</th></tr></thead>\n"
            f"          <tbody>{''.join(case_rows)}</tbody>\n"
            "        </table>\n"
            "      </div>\n"
            "    </section>\n"
            "  </main>\n"
            '  <footer class="workpaper-footer">\n'
            f'    <p class="mono">Sealed Digest (argus.replay.btl.v1): {esc(report.report_digest)} | Zero Salts (31 U.S.C. 5318(g)(2)) | Generated: {esc(report.generated_at_utc)}</p>\n'
            "  </footer>\n"
            "</div>\n"
            f'<script id="argus-btl-data" type="application/json">{embedded_json}</script>\n'
            f'<script src="{js_href}" integrity="{esc(js_sri)}" defer></script>\n'
            "</body>\n"
            "</html>\n"
        )

    # Single-policy CohortReplayReport workpaper
    fd_count = report.counts_by_category.get("FALSE_DISMISSAL_CAUGHT", 0)
    ds_count = report.counts_by_category.get("DEFENSIVE_SAR_CAUGHT", 0)
    gd_count = report.counts_by_category.get("GROUNDING_DEFECT_CAUGHT", 0)
    mlro_count = report.counts_by_category.get("MLRO_TYPED_HOLE_REQUIRED", 0)
    clean_cohort = fd_count == 0 and gd_count == 0
    banner_cls = "verdict-approved" if clean_cohort else ("verdict-tampered" if fd_count > 0 else "verdict-hole")
    banner_token = (
        "[SHADOW COHORT VERIFIED // ZERO FALSE DISMISSALS]"
        if clean_cohort
        else (
            "[FALSE DISMISSALS DETECTED // REMEDIATION REQUIRED]"
            if fd_count > 0
            else "[SHADOW DIVERGENCES LOGGED // REVIEW RECOMMENDED]"
        )
    )
    outcome_rows = "".join(
        "<tr>"
        f'<td class="mono">{esc(o.case_id)}</td>'
        f'<td class="mono">{esc(o.subject_id)}</td>'
        f'<td class="mono">{esc(o.legacy_disposition)}</td>'
        f"<td>{_render_state_badge(o.category)}</td>"
        f'<td class="mono">{esc(", ".join(o.violation_codes) or "NONE")}</td>'
        f'<td class="mono">{esc(", ".join(o.smt_triggered_rule_ids) or "NONE")}</td>'
        "</tr>"
        for o in report.case_outcomes
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'  <meta http-equiv="Content-Security-Policy" content="{esc(HTML_META_CSP)}">\n'
        f"  <title>argus-verify Historical Cohort Shadow Replay Workpaper | {report.total_cases} Cases</title>\n"
        f'  <link rel="stylesheet" href="{css_href}" integrity="{esc(css_sri)}">\n'
        "</head>\n"
        "<body>\n"
        '<a class="skip-link" href="#replay-workpaper">Skip to shadow replay workpaper</a>\n'
        '<div class="page-shell">\n'
        '  <header class="masthead">\n'
        '    <div class="masthead-top">\n'
        "      <div>\n"
        "        <h1>ARGUS-VERIFY HISTORICAL COHORT SHADOW-AUDIT WORKPAPER</h1>\n"
        f'        <p class="masthead-subtitle mono">Cohort ID: {esc(report.cohort_id)} | Policy Digest: {esc(_short_digest(report.policy_digest))} | Report Digest: {esc(_short_digest(report.report_digest))}</p>\n'
        "      </div>\n"
        '      <div class="mono panel-kicker">Read-Only Shadow Replay · $0 LLM Tokens</div>\n'
        "    </div>\n"
        '    <nav class="case-switcher" aria-label="Shadow replay navigation">\n'
        '      <span class="switcher-label">Surface:</span>\n'
        f"      {''.join(switcher_items)}\n"
        "    </nav>\n"
        "  </header>\n"
        f'  <section id="verdict-banner" class="verdict-banner {banner_cls}" role="status" aria-label="Shadow cohort status">\n'
        '    <div class="verdict-header">\n'
        f'      <span id="verdict-token" class="verdict-token">{esc(banner_token)}</span>\n'
        f'      <span class="verdict-meta">Cases: {report.total_cases} | Confirmed: {report.confirmed_match_count} | Divergences: {report.divergence_count} | False Dismissal 95% Wilson: [{esc(report.false_dismissal_wilson_95[0])}, {esc(report.false_dismissal_wilson_95[1])}]</span>\n'
        "    </div>\n"
        "  </section>\n"
        '  <section class="confusion-grid" aria-label="Shadow cohort 5-bucket summary">\n'
        f'    <article class="confusion-cell {"verdict-approved" if fd_count == 0 else "verdict-tampered"}"><h3>FALSE DISMISSALS CAUGHT</h3><p class="confusion-value">{fd_count} ({esc(report.false_dismissal_rate)})</p><p class="confusion-meta">95% CI [{esc(report.false_dismissal_wilson_95[0])}, {esc(report.false_dismissal_wilson_95[1])}]</p></article>\n'
        f'    <article class="confusion-cell verdict-pending"><h3>DEFENSIVE SARs CAUGHT</h3><p class="confusion-value">{ds_count} ({esc(report.defensive_sar_rate)})</p><p class="confusion-meta">95% CI [{esc(report.defensive_sar_wilson_95[0])}, {esc(report.defensive_sar_wilson_95[1])}]</p></article>\n'
        f'    <article class="confusion-cell verdict-hole"><h3>GROUNDING / MLRO HOLES</h3><p class="confusion-value">{gd_count} / {mlro_count}</p><p class="confusion-meta">Grounding defects / Open MLRO holes</p></article>\n'
        f'    <article class="confusion-cell verdict-approved"><h3>CONFIRMED MATCHES</h3><p class="confusion-value">{report.confirmed_match_count} / {report.total_cases}</p><p class="confusion-meta">Replayed at {esc(report.replayed_at_utc)}</p></article>\n'
        "  </section>\n"
        '  <main id="replay-workpaper" class="bento-grid">\n'
        '    <section class="panel panel-span-12">\n'
        '      <div class="panel-head">\n'
        f"        <h2>Historical Cohort Audit Ledger ({report.total_cases} Cases)</h2>\n"
        '        <span class="panel-kicker">5 MECE Replay Buckets · Zero Salts</span>\n'
        "      </div>\n"
        '      <div class="table-scroll">\n'
        '        <table class="forensic-table">\n'
        "          <thead><tr><th>Case ID</th><th>Subject ID</th><th>Legacy</th><th>Category</th><th>Violations</th><th>Triggered Rules</th></tr></thead>\n"
        f"          <tbody>{outcome_rows}</tbody>\n"
        "        </table>\n"
        "      </div>\n"
        "    </section>\n"
        "  </main>\n"
        '  <footer class="workpaper-footer">\n'
        f'    <p class="mono">Sealed Digest (argus.replay.report.v1): {esc(report.report_digest)} | Zero Salts (31 U.S.C. 5318(g)(2))</p>\n'
        "  </footer>\n"
        "</div>\n"
        f'<script src="{js_href}" integrity="{esc(js_sri)}" defer></script>\n'
        "</body>\n"
        "</html>\n"
    )
