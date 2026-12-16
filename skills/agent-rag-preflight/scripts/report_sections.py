"""Pure XSS-safe HTML section builders for offline preflight reports.

Consumes already-normalized, already-redacted report dictionaries and produces
semantic HTML fragments with tonal surface hierarchy, zero card borders, and
zero horizontal rules. Uses Python standard library only.
"""

from __future__ import annotations

import html
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any

_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"
_I18N: dict[str, dict[str, Any]] = json.loads(
    (_ASSETS_DIR / "i18n.json").read_text(encoding="utf-8")
)

VERDICT_CLS = {"BLOCK": "is-block", "CONDITIONAL": "is-conditional", "PASS": "is-pass"}
ZONE_STATUS_PILL = {
    "BLOCK": ("pill-p0", "tone-p0"),
    "WARN": ("pill-p1", "tone-p1"),
    "PASS": ("pill-pass", "tone-pass"),
    "N/A": ("pill-muted", "tone-muted"),
}
SEV_CLS = {"P0": "pill-p0", "P1": "pill-p1", "Info": "pill-info"}
CHEVRON_SVG = (
    '<svg class="chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true">'
    '<path d="M4 6l4 4 4-4" stroke="currentColor" stroke-width="1.8" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


_ZH_LANG_RE = re.compile(r"^zh(?:-(?:hans|hant|cn|tw|hk|sg))?$")


def normalize_lang(raw: Any) -> str:
    """Resolve supported UI language code ('zh' or 'en', defaulting to 'en')."""
    tok = str(raw or "").strip().lower().replace("_", "-")
    return "zh" if _ZH_LANG_RE.match(tok) else "en"


def get_ui(lang: Any = "en") -> dict[str, Any]:
    """Return offline UI label dictionary for the normalized language."""
    return _I18N[normalize_lang(lang)]


def esc(value: Any) -> str:
    """Escape any value safely for HTML text and attribute interpolation."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _section(hid: str, title: str, body: str, note: str = "", sec_id: str = "") -> str:
    id_attr = f' id="{sec_id}"' if sec_id else ""
    note_html = f'<p class="section-note">{esc(note)}</p>' if note else ""
    return (
        f'<section{id_attr} aria-labelledby="{hid}">'
        f'<div class="section-head"><h2 id="{hid}" class="section-title">{esc(title)}</h2>'
        f"{note_html}</div>{body}</section>"
    )


def render_hero(report: dict[str, Any]) -> str:
    """Render the top Release Gate Banner and 2x2 telemetry counters."""
    ui = get_ui(report.get("lang", "en"))
    stamp_cls, stamp_label = VERDICT_CLS[report["verdict"]], ui["verdicts"][report["verdict"]]
    counts, stats = report["counts"], report["scan_stats"]

    ref_html = (
        f'<span class="repo-ref">{esc(report["repo_ref"])}</span>' if report["repo_ref"] else ""
    )
    meta_parts = [
        f'<span class="meta-tag">{esc(ui["audited_prefix"])}{esc(report["audited_at"])}</span>',
        f'<span class="meta-tag">{esc(ui["verifier_prefix"])}{esc(report["auditor"])}</span>',
        *(f'<span class="meta-tag">{esc(t)}</span>' for t in report["tech_stack"][:8]),
    ]
    if stats["parse_error_count"] and stats["truncated"]:
        scan_sub = ui["scan_parse_trunc"].format(n=stats["parse_error_count"])
    elif stats["parse_error_count"]:
        scan_sub = ui["scan_parse"].format(n=stats["parse_error_count"])
    else:
        scan_sub = (
            ui["scan_trunc"]
            if stats["truncated"]
            else ui["scan_skipped"].format(n=stats["excluded_non_prod_files"])
        )

    tiles = [
        (counts["p0"], "tone-p0" if counts["p0"] else "", *ui["tile_p0"]),
        (counts["p1"], "tone-p1" if counts["p1"] else "", *ui["tile_p1"]),
        (counts["dismissed"], "tone-pass" if counts["dismissed"] else "", *ui["tile_dismissed"]),
        (stats["scanned_files"], "", ui["tile_files"], scan_sub),
    ]
    tile_html = "".join(
        f'<div class="telemetry-tile"><div class="telemetry-val {tone}">{val}</div>'
        f'<div class="telemetry-lbl">{esc(lbl)}</div>'
        f'<div class="telemetry-sub">{esc(sub)}</div></div>'
        for val, tone, lbl, sub in tiles
    )
    return (
        f'<section class="gate-hero" aria-label="{esc(ui["aria_verdict"])}"><div>'
        f'<div class="verdict-row"><span class="verdict-stamp {stamp_cls}">'
        f'<span class="verdict-dot" aria-hidden="true"></span>{esc(stamp_label)}</span>'
        f"{ref_html}</div>"
        f'<h1 class="hero-title">{esc(report["project_name"])}</h1>'
        f'<p class="hero-summary">{esc(report["verdict_summary"])}</p>'
        f'<div class="meta-strip">{"".join(meta_parts)}</div></div>'
        f'<div class="telemetry-grid">{tile_html}</div></section>'
    )


def render_zones(zones: list[dict[str, Any]], lang: str = "en") -> str:
    """Render the interactive 4-Zone Production Readiness Matrix."""
    ui = get_ui(lang)
    cards: list[str] = []
    for z in zones:
        pill_cls, bar_tone = ZONE_STATUS_PILL[z["status"]]
        status_lbl = ui["zone_status"].get(z["status"], z["status"])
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
        counts_txt = " · ".join(bits) if bits else ui["zone_open_zero"]
        title_attr = ui["zone_filter_title"].format(name=z["name"])
        cards.append(
            f'<button type="button" class="zone-tile" data-zone="{esc(z["id"])}" '
            f'aria-pressed="false" title="{esc(title_attr)}">'
            f'<div class="zone-top"><span class="zone-code">{esc(z["code"])}</span>'
            f'<span class="pill {pill_cls}">{esc(status_lbl)}</span></div>'
            f'<div class="zone-name">{esc(z["name"])}</div>'
            f'<div class="zone-score-row">{score_html}'
            f'<span class="zone-counts">{esc(counts_txt)}</span></div>'
            f'<div class="zone-bar"><div class="zone-bar-fill {bar_tone}" '
            f'style="width:{bar_w}%"></div></div>'
            f'<p class="zone-summary">{esc(z["summary"])}</p></button>'
        )
    return _section(
        "zones-heading",
        ui["zones_title"],
        f'<div class="zone-grid">{"".join(cards)}</div>',
        ui["zones_note"],
    )


def render_top_actions(actions: list[dict[str, Any]], lang: str = "en") -> str:
    """Render the prioritized Top 3 Pre-Launch Actions strip."""
    ui = get_ui(lang)
    if not actions:
        return _section(
            "actions-heading",
            ui["actions_empty_title"],
            f'<div class="empty-state">{esc(ui["actions_empty"])}</div>',
        )
    items: list[str] = []
    for act in actions:
        loc_txt = " · ".join(p for p in (act["rule_id"], act["location"]) if p)
        loc_html = f'<div class="action-loc">{esc(loc_txt)}</div>' if loc_txt else ""
        jump_html = (
            f'<button type="button" class="btn action-jump" '
            f'data-jump-finding="{esc(act["finding_id"])}">{esc(ui["inspect_finding"])}</button>'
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
        ui["actions_title"],
        f'<div class="actions-grid">{"".join(items)}</div>',
        ui["actions_note"],
    )


def _render_code_evidence(
    snippet: dict[str, Any] | str | None, loc: str, ui: dict[str, Any]
) -> str:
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
            f'<div class="code-header"><span>{esc(ui["src_evidence_redacted"])}</span>'
            f'<span class="mono-cell">{esc(loc)}</span></div>'
            f'<pre class="code-pre">{"".join(rows)}</pre></div>'
        )
    return (
        '<div class="code-block">'
        f'<div class="code-header"><span>{esc(ui["src_evidence"])}</span>'
        f'<span class="mono-cell">{esc(loc)}</span></div>'
        f'<pre class="code-pre code-plain">{esc(snippet)}</pre></div>'
    )


def _render_diff(before_code: str, after_code: str, ui: dict[str, Any]) -> str:
    if not before_code and not after_code:
        return ""
    specs = (
        (before_code, "is-before", ui["diff_before"]),
        (after_code, "is-after", ui["diff_after"]),
    )
    panes = [
        f'<div class="code-block"><div class="code-header {cls}"><span>{esc(lbl)}</span></div>'
        f'<pre class="code-pre code-plain">{esc(code)}</pre></div>'
        for code, cls, lbl in specs
        if code
    ]
    return f'<div class="diff-grid">{"".join(panes)}</div>'


def _render_single_finding(item: dict[str, Any], open_by_default: bool, ui: dict[str, Any]) -> str:
    pill_cls, sev_label = SEV_CLS[item["severity"]], ui["sev_labels"][item["severity"]]
    loc = item["location"]
    hay = " ".join(
        item[k]
        for k in ("rule_id", "severity", "zone_code", "title", "location", "impact", "fix_summary")
    )
    notes = [
        f'<div class="note-box"><div class="note-label">{esc(ui["note_impact"])}</div>'
        f'<p class="note-text">{esc(item["impact"])}</p></div>',
        f'<div class="note-box"><div class="note-label">{esc(ui["note_fix"])}</div>'
        f'<p class="note-text">{esc(item["fix_summary"])}</p></div>',
    ]
    if item["verification_note"]:
        notes.append(
            f'<div class="note-box"><div class="note-label">{esc(ui["note_verify"])}</div>'
            f'<p class="note-text">{esc(item["verification_note"])}</p></div>'
        )
    evidence = _render_code_evidence(item.get("code_snippet"), loc, ui)
    diff = _render_diff(item["before_code"], item["after_code"], ui)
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


def render_findings(
    findings: list[dict[str, Any]], zones: list[dict[str, Any]], lang: str = "en"
) -> str:
    """Render filter toolbar and expandable Verified Findings Ledger."""
    ui = get_ui(lang)
    if not findings:
        return _section(
            "findings-heading",
            ui["findings_title"],
            f'<div class="empty-state">{esc(ui["findings_empty_none"])}</div>',
            sec_id="findings-section",
        )
    zone_chips = [
        '<button type="button" class="chip-btn is-active" data-filter-zone="all" '
        f'aria-pressed="true">{esc(ui["filter_all_zones"])}</button>',
        *(
            f'<button type="button" class="chip-btn" data-filter-zone="{esc(z["id"])}" '
            f'aria-pressed="false">{esc(z["code"])} {esc(z["short_name"])}</button>'
            for z in zones
        ),
    ]
    sev_opts = (("all", ui["filter_all_sev"]), ("P0", "P0"), ("P1", "P1"), ("Info", "Info"))
    sev_chips = [
        f'<button type="button" class="chip-btn{" is-active" if k == "all" else ""}" '
        f'data-filter-sev="{k}" aria-pressed="{"true" if k == "all" else "false"}">'
        f"{esc(lbl)}</button>"
        for k, lbl in sev_opts
    ]
    cards = [_render_single_finding(it, i == 0, ui) for i, it in enumerate(findings)]
    z_grp = (
        f'<div class="chip-group" role="group" aria-label="{esc(ui["aria_zones"])}">'
        f"{''.join(zone_chips)}</div>"
    )
    s_grp = (
        f'<div class="chip-group" role="group" aria-label="{esc(ui["aria_sev"])}">'
        f"{''.join(sev_chips)}</div>"
    )
    shown_txt = ui["shown_tpl"].format(shown=len(findings), total=len(findings))
    return (
        '<section id="findings-section" aria-labelledby="findings-heading">'
        f'<div class="section-head"><h2 id="findings-heading" class="section-title">'
        f"{esc(ui['findings_title'])}</h2>"
        f'<p id="findings-count" class="section-note">{esc(shown_txt)}</p></div>'
        f'<div class="filter-bar"><div class="filter-groups">{z_grp}{s_grp}</div>'
        '<div class="filter-right">'
        f'<input id="filter-search" class="search-input" type="search" '
        f'placeholder="{esc(ui["search_placeholder"])}" aria-label="{esc(ui["aria_search"])}">'
        f'<button type="button" id="btn-toggle-all" class="btn">'
        f"{esc(ui['btn_expand_all'])}</button>"
        f'</div></div><div class="findings-list">{"".join(cards)}</div>'
        f'<div id="findings-empty" class="empty-state" hidden>'
        f"<span>{esc(ui['findings_no_match'])}</span>"
        f'<button type="button" id="btn-reset-filters" class="btn">{esc(ui["btn_reset"])}</button>'
        "</div></section>"
    )


def _render_trail_section(
    hid: str, title: str, sub: str, headers: list[str], rows: list[str], empty_text: str
) -> str:
    if not rows:
        body = f'<p class="section-note">{esc(empty_text)}</p>'
    else:
        ths = "".join(f"<th>{esc(h)}</th>" for h in headers)
        body = (
            '<div class="table-wrap"><table class="ledger-table">'
            f"<thead><tr>{ths}</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
        )
    return _section(hid, title, f'<div class="trail-block">{body}</div>', sub)


def render_dismissed(dismissed: list[dict[str, Any]], lang: str = "en") -> str:
    """Render Stage-2 Dismissed / Verified Safe evidence table."""
    ui = get_ui(lang)
    rows = [
        f'<tr><td class="mono-cell">{esc(d["rule_id"])}</td>'
        f'<td class="mono-cell">{esc(d["location"])}</td>'
        f'<td><span class="pill pill-pass">{esc(d["status"])}</span></td>'
        f"<td>{esc(d['reason'])}</td></tr>"
        for d in dismissed
    ]
    return _render_trail_section(
        "dismissed-heading",
        ui["dismissed_title"],
        ui["dismissed_sub"],
        ui["dismissed_cols"],
        rows,
        ui["dismissed_empty"],
    )


def render_unverified(
    unverified: list[dict[str, Any]], _scan_stats: dict[str, Any], lang: str = "en"
) -> str:
    """Render parse errors, truncated scopes, and external boundary blind spots."""
    ui = get_ui(lang)
    rows = [
        f'<tr><td class="mono-cell">{esc(u["scope"])}</td>'
        f'<td><span class="pill pill-muted">{esc(u["category"])}</span></td>'
        f"<td>{esc(u['detail'])}</td></tr>"
        for u in unverified
    ]
    return _render_trail_section(
        "unverified-heading",
        ui["unverified_title"],
        ui["unverified_sub"],
        ui["unverified_cols"],
        rows,
        ui["unverified_empty"],
    )


def _playbook_title(pb: dict[str, str], ui: dict[str, Any]) -> str:
    titles = ui.get("playbook_titles") or {}
    if not titles:
        return pb["title"]
    parsed = urllib.parse.urlsplit(pb["url"])
    qs = [(k, v) for k, v in urllib.parse.parse_qsl(parsed.query) if not k.startswith("utm_")]
    key = f"{parsed.path}?{urllib.parse.urlencode(qs)}" if qs else parsed.path
    return str(titles.get(key) or pb["title"])


def render_footer(playbooks: list[dict[str, str]], lang: str = "en") -> str:
    """Render local-only privacy trust note and up to 2 allowlisted playbook links."""
    ui = get_ui(lang)
    links = [
        f'<a href="{esc(pb["url"])}" target="_blank" rel="noopener noreferrer">'
        f"{esc(_playbook_title(pb, ui))}</a>"
        for pb in playbooks
    ]
    links_html = f'<div class="playbook-links">{"".join(links)}</div>' if links else ""
    return f'<footer class="footer-bar"><span>{esc(ui["footer_note"])}</span>{links_html}</footer>'
