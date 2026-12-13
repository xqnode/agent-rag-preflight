"""Pure XSS-safe HTML section builders for offline preflight reports.

Consumes already-normalized, already-redacted report dictionaries and produces
semantic HTML fragments with tonal surface hierarchy, zero card borders, and
zero horizontal rules. Uses Python standard library only.
"""

from __future__ import annotations

import html
from typing import Any

VERDICT_META: dict[str, tuple[str, str]] = {
    "BLOCK": ("is-block", "BLOCK · DO NOT SHIP"),
    "CONDITIONAL": ("is-conditional", "CONDITIONAL · REVIEW REQUIRED"),
    "PASS": ("is-pass", "PASS · CLEARED FOR LAUNCH"),
}

ZONE_STATUS_PILL: dict[str, tuple[str, str]] = {
    "BLOCK": ("pill-p0", "tone-p0"),
    "WARN": ("pill-p1", "tone-p1"),
    "PASS": ("pill-pass", "tone-pass"),
    "N/A": ("pill-muted", "tone-muted"),
}

SEV_PILL: dict[str, tuple[str, str]] = {
    "P0": ("pill-p0", "P0 Blocker"),
    "P1": ("pill-p1", "P1 Warning"),
    "Info": ("pill-info", "Info"),
}

CHEVRON_SVG = (
    '<svg class="chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true">'
    '<path d="M4 6l4 4 4-4" stroke="currentColor" stroke-width="1.8" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def esc(value: Any) -> str:
    """Escape any value safely for HTML text and attribute interpolation."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _section(hid: str, title: str, body: str, note: str = "", sec_id: str = "") -> str:
    id_attr = f' id="{sec_id}"' if sec_id else ""
    note_html = f'<p class="section-note">{note}</p>' if note else ""
    return (
        f'<section{id_attr} aria-labelledby="{hid}">'
        f'<div class="section-head"><h2 id="{hid}" class="section-title">{title}</h2>'
        f"{note_html}</div>{body}</section>"
    )


def render_hero(report: dict[str, Any]) -> str:
    """Render the top Release Gate Banner and 2x2 telemetry counters."""
    stamp_cls, stamp_label = VERDICT_META[report["verdict"]]
    counts, stats = report["counts"], report["scan_stats"]

    ref_html = (
        f'<span class="repo-ref">{esc(report["repo_ref"])}</span>' if report["repo_ref"] else ""
    )
    meta_parts = [
        f'<span class="meta-tag">Audited {esc(report["audited_at"])}</span>',
        f'<span class="meta-tag">Verifier: {esc(report["auditor"])}</span>',
        *(f'<span class="meta-tag">{esc(t)}</span>' for t in report["tech_stack"][:8]),
    ]
    if stats["parse_error_count"] and stats["truncated"]:
        scan_sub = f"{stats['parse_error_count']} parse err · truncated"
    elif stats["parse_error_count"]:
        scan_sub = f"{stats['parse_error_count']} parse err"
    elif stats["truncated"]:
        scan_sub = "scope truncated"
    else:
        scan_sub = f"{stats['excluded_non_prod_files']} non-prod skipped"

    tiles = [
        (counts["p0"], "tone-p0" if counts["p0"] else "", "P0 Blockers", "Resolve before launch"),
        (counts["p1"], "tone-p1" if counts["p1"] else "", "P1 Warnings", "Fix or track owner"),
        (
            counts["dismissed"],
            "tone-pass" if counts["dismissed"] else "",
            "Dismissed FPs",
            "Stage-2 safe",
        ),
        (stats["scanned_files"], "", "Production Files", scan_sub),
    ]
    tile_html = "".join(
        f'<div class="telemetry-tile"><div class="telemetry-val {tone}">{val}</div>'
        f'<div class="telemetry-lbl">{esc(lbl)}</div>'
        f'<div class="telemetry-sub">{esc(sub)}</div></div>'
        for val, tone, lbl, sub in tiles
    )

    return (
        '<section class="gate-hero" aria-label="Go-Live Verdict">'
        "<div>"
        f'<div class="verdict-row"><span class="verdict-stamp {stamp_cls}">'
        f'<span class="verdict-dot" aria-hidden="true"></span>{esc(stamp_label)}</span>'
        f"{ref_html}</div>"
        f'<h1 class="hero-title">{esc(report["project_name"])}</h1>'
        f'<p class="hero-summary">{esc(report["verdict_summary"])}</p>'
        f'<div class="meta-strip">{"".join(meta_parts)}</div>'
        "</div>"
        f'<div class="telemetry-grid">{tile_html}</div>'
        "</section>"
    )


def render_zones(zones: list[dict[str, Any]]) -> str:
    """Render the interactive 4-Zone Production Readiness Matrix."""
    cards: list[str] = []
    for z in zones:
        pill_cls, bar_tone = ZONE_STATUS_PILL[z["status"]]
        score = z["score"]
        score_html = (
            f'<span class="zone-score">{score}<span class="zone-score-max"> / 100</span></span>'
            if isinstance(score, int)
            else '<span class="zone-score">N/A</span>'
        )
        bar_w = max(0, min(100, score)) if isinstance(score, int) else 0
        bits = [
            f"{z[k]} {lbl}"
            for k, lbl in (("p0_count", "P0"), ("p1_count", "P1"), ("info_count", "Info"))
            if z[k]
        ]
        counts_txt = " · ".join(bits) if bits else "0 open findings"
        cards.append(
            f'<button type="button" class="zone-tile" data-zone="{esc(z["id"])}" '
            f'aria-pressed="false" title="Filter findings by {esc(z["name"])}">'
            f'<div class="zone-top"><span class="zone-code">{esc(z["code"])}</span>'
            f'<span class="pill {pill_cls}">{esc(z["status"])}</span></div>'
            f'<div class="zone-name">{esc(z["name"])}</div>'
            f'<div class="zone-score-row">{score_html}'
            f'<span class="zone-counts">{esc(counts_txt)}</span></div>'
            f'<div class="zone-bar"><div class="zone-bar-fill {bar_tone}" '
            f'style="width:{bar_w}%"></div></div>'
            f'<p class="zone-summary">{esc(z["summary"])}</p>'
            "</button>"
        )

    return _section(
        "zones-heading",
        "4-Zone Production Readiness",
        f'<div class="zone-grid">{"".join(cards)}</div>',
        "Select any zone to filter verified findings below",
    )


def render_top_actions(actions: list[dict[str, Any]]) -> str:
    """Render the prioritized Top 3 Pre-Launch Actions strip."""
    if not actions:
        return _section(
            "actions-heading",
            "Top Pre-Launch Actions",
            '<div class="empty-state">No pre-launch blocking actions queued. '
            "Verify external gateway/runtime controls before rollout.</div>",
        )

    items: list[str] = []
    for act in actions:
        loc_txt = " · ".join(p for p in (act["rule_id"], act["location"]) if p)
        loc_html = f'<div class="action-loc">{esc(loc_txt)}</div>' if loc_txt else ""
        jump_html = (
            f'<button type="button" class="btn action-jump" '
            f'data-jump-finding="{esc(act["finding_id"])}">Inspect finding</button>'
            if act.get("finding_id")
            else ""
        )
        items.append(
            '<article class="action-card">'
            f'<div class="action-top"><span class="action-num">{act["priority"]}</span>'
            f'<h3 class="action-title">{esc(act["title"])}</h3></div>'
            f'{loc_html}<p class="action-desc">{esc(act["action"])}</p>{jump_html}</article>'
        )
    return _section(
        "actions-heading",
        "Top 3 Pre-Launch Actions",
        f'<div class="actions-grid">{"".join(items)}</div>',
        "Ordered by production blast radius and launch gate impact",
    )


def _render_code_evidence(snippet: dict[str, Any] | str | None, loc: str) -> str:
    if not snippet:
        return ""
    if isinstance(snippet, dict):
        start, hit = int(snippet["start_line"]), int(snippet["hit_line"])
        rows = [
            f'<div class="code-line{" is-hit" if idx == hit else ""}">'
            f'<span class="ln">{idx}</span><span>{esc(ln)}</span></div>'
            for idx, ln in enumerate(snippet["lines"], start=start)
        ]
        return (
            '<div class="code-block">'
            '<div class="code-header"><span>Source evidence (read-only · redacted)</span>'
            f'<span class="mono-cell">{esc(loc)}</span></div>'
            f'<pre class="code-pre">{"".join(rows)}</pre></div>'
        )
    return (
        '<div class="code-block">'
        '<div class="code-header"><span>Source evidence</span>'
        f'<span class="mono-cell">{esc(loc)}</span></div>'
        f'<pre class="code-pre code-plain">{esc(snippet)}</pre></div>'
    )


def _render_diff(before_code: str, after_code: str) -> str:
    if not before_code and not after_code:
        return ""
    specs = (
        (before_code, "is-before", "Before (Current pattern)"),
        (after_code, "is-after", "After (Minimal fix)"),
    )
    panes = [
        f'<div class="code-block"><div class="code-header {cls}"><span>{lbl}</span></div>'
        f'<pre class="code-pre code-plain">{esc(code)}</pre></div>'
        for code, cls, lbl in specs
        if code
    ]
    return f'<div class="diff-grid">{"".join(panes)}</div>'


def _render_single_finding(item: dict[str, Any], open_by_default: bool) -> str:
    pill_cls, sev_label = SEV_PILL[item["severity"]]
    loc = item["location"]
    hay = " ".join(
        [
            item["rule_id"],
            item["severity"],
            item["zone_code"],
            item["title"],
            loc,
            item["impact"],
            item["fix_summary"],
        ]
    )
    notes = [
        '<div class="note-box"><div class="note-label">Production impact</div>'
        f'<p class="note-text">{esc(item["impact"])}</p></div>',
        '<div class="note-box"><div class="note-label">Minimal fix</div>'
        f'<p class="note-text">{esc(item["fix_summary"])}</p></div>',
    ]
    if item["verification_note"]:
        notes.append(
            '<div class="note-box"><div class="note-label">Stage-2 cross-file verification</div>'
            f'<p class="note-text">{esc(item["verification_note"])}</p></div>'
        )

    evidence = _render_code_evidence(item.get("code_snippet"), loc)
    diff = _render_diff(item["before_code"], item["after_code"])
    open_attr = " open" if open_by_default else ""
    return (
        f'<details class="finding-item" id="{esc(item["id"])}" '
        f'data-zone="{esc(item["zone"])}" data-sev="{esc(item["severity"])}" '
        f'data-search="{esc(hay)}"{open_attr}>'
        '<summary class="finding-head"><div class="finding-head-main">'
        f'<span class="pill {pill_cls}">{esc(sev_label)}</span>'
        f'<span class="rule-code">{esc(item["rule_id"])} · {esc(item["zone_code"])}</span>'
        f'<span class="finding-title">{esc(item["title"])}</span></div>'
        f'<div class="finding-head-meta"><span class="loc-pill">{esc(loc)}</span>'
        f"{CHEVRON_SVG}</div></summary>"
        f'<div class="finding-body"><div class="finding-notes">{"".join(notes)}</div>'
        f"{evidence}{diff}</div></details>"
    )


def render_findings(findings: list[dict[str, Any]], zones: list[dict[str, Any]]) -> str:
    """Render filter toolbar and expandable Verified Findings Ledger."""
    if not findings:
        return _section(
            "findings-heading",
            "Verified Findings Ledger",
            '<div class="empty-state">No file-level findings listed. Verify all 4 zone statuses, '
            "Dismissed Safeguards, and Unverified Scopes before rollout.</div>",
            sec_id="findings-section",
        )

    zone_chips = [
        '<button type="button" class="chip-btn is-active" data-filter-zone="all" '
        'aria-pressed="true">All zones</button>',
        *(
            f'<button type="button" class="chip-btn" data-filter-zone="{esc(z["id"])}" '
            f'aria-pressed="false">{esc(z["code"])} {esc(z["short_name"])}</button>'
            for z in zones
        ),
    ]
    sev_chips = [
        f'<button type="button" class="chip-btn{" is-active" if key == "all" else ""}" '
        f'data-filter-sev="{key}" aria-pressed="{"true" if key == "all" else "false"}">'
        f"{lbl}</button>"
        for key, lbl in (("all", "All"), ("P0", "P0"), ("P1", "P1"), ("Info", "Info"))
    ]
    cards = [_render_single_finding(it, open_by_default=(i == 0)) for i, it in enumerate(findings)]
    z_group = f'<div class="chip-group" role="group" aria-label="Zones">{"".join(zone_chips)}</div>'
    s_group = (
        f'<div class="chip-group" role="group" aria-label="Severity">{"".join(sev_chips)}</div>'
    )
    return (
        '<section id="findings-section" aria-labelledby="findings-heading">'
        '<div class="section-head"><h2 id="findings-heading" class="section-title">'
        "Verified Findings Ledger</h2>"
        f'<p id="findings-count" class="section-note">{len(findings)} of {len(findings)} shown</p>'
        "</div>"
        f'<div class="filter-bar"><div class="filter-groups">{z_group}{s_group}</div>'
        '<div class="filter-right">'
        '<input id="filter-search" class="search-input" type="search" '
        'placeholder="Filter rule, file, or keyword..." aria-label="Filter findings">'
        '<button type="button" id="btn-toggle-all" class="btn">Expand all</button>'
        "</div></div>"
        f'<div class="findings-list">{"".join(cards)}</div>'
        '<div id="findings-empty" class="empty-state" hidden>'
        "<span>No findings match the current filter combination.</span>"
        '<button type="button" id="btn-reset-filters" class="btn">Reset filters</button>'
        "</div></section>"
    )


def _render_trail_section(
    heading_id: str,
    title: str,
    subtitle: str,
    headers: tuple[str, ...],
    rows: list[str],
    empty_text: str,
) -> str:
    if not rows:
        body = f'<p class="section-note">{esc(empty_text)}</p>'
    else:
        ths = "".join(f"<th>{h}</th>" for h in headers)
        body = (
            '<div class="table-wrap"><table class="ledger-table">'
            f"<thead><tr>{ths}</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
        )
    return _section(heading_id, title, f'<div class="trail-block">{body}</div>', subtitle)


def render_dismissed(dismissed: list[dict[str, Any]]) -> str:
    """Render Stage-2 Dismissed / Verified Safe evidence table."""
    rows = [
        f'<tr><td class="mono-cell">{esc(d["rule_id"])}</td>'
        f'<td class="mono-cell">{esc(d["location"])}</td>'
        f'<td><span class="pill pill-pass">{esc(d["status"])}</span></td>'
        f"<td>{esc(d['reason'])}</td></tr>"
        for d in dismissed
    ]
    return _render_trail_section(
        "dismissed-heading",
        "Dismissed &amp; Verified Safe",
        "False positives excluded via cross-file inspection",
        ("Rule", "Location / Scope", "Disposition", "Stage-2 Verification Reason"),
        rows,
        "No dismissed false positives were recorded in this run.",
    )


def render_unverified(unverified: list[dict[str, Any]], scan_stats: dict[str, Any]) -> str:
    """Render parse errors, truncated scopes, and external boundary blind spots."""
    rows = [
        f'<tr><td class="mono-cell">{esc(u["scope"])}</td>'
        f'<td><span class="pill pill-muted">{esc(u["category"])}</span></td>'
        f"<td>{esc(u['detail'])}</td></tr>"
        for u in unverified
    ]
    empty_note = (
        "0 parse errors and full production file scope covered in Stage 1."
        if not scan_stats["truncated"]
        else "Stage-1 file budget was truncated; re-run with higher --max-files."
    )
    return _render_trail_section(
        "unverified-heading",
        "Unverified Scopes &amp; Parse Diagnostics",
        "Explicit blind-spot disclosure (never silently omitted)",
        ("File / Boundary", "Category", "Details"),
        rows,
        empty_note,
    )


def render_footer(playbooks: list[dict[str, str]]) -> str:
    """Render local-only privacy trust note and up to 2 allowlisted playbook links."""
    links = [
        f'<a href="{esc(pb["url"])}" target="_blank" rel="noopener noreferrer">'
        f"{esc(pb['title'])}</a>"
        for pb in playbooks
    ]
    links_html = f'<div class="playbook-links">{"".join(links)}</div>' if links else ""
    return (
        '<footer class="footer-bar">'
        "<span>Generated locally by rag-agent-preflight · Python stdlib only · "
        "Zero network calls · Redacted output</span>"
        f"{links_html}</footer>"
    )
