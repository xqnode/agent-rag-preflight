#!/usr/bin/env python3
"""Stage-3 offline single-file HTML preflight report CLI (Python stdlib only).

Reads Stage-2 verified `report_input.json`, normalizes and scrubs secrets via
`report_model`, renders standalone HTML with `report_sections` + local CSS/JS
assets, and writes atomically to `~/.rag-agent-preflight/<project>/report.html`
(refusing any write inside `--project`).
"""

from __future__ import annotations

import sys

# Prevent writing __pycache__/*.pyc into the target repo if installed in-repo.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import json  # noqa: E402
import webbrowser  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

_SCRIPT_DIR = Path(__file__).resolve().parent
_ASSETS_DIR = _SCRIPT_DIR.parent / "assets"
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from prescan import _atomic_write_text, is_inside_directory, safe_project_slug  # noqa: E402
from report_model import normalize_report_data  # noqa: E402
from report_sections import (  # noqa: E402
    esc,
    render_dismissed,
    render_findings,
    render_footer,
    render_hero,
    render_top_actions,
    render_unverified,
    render_zones,
)
from report_security import scrub_report_secrets  # noqa: E402


def safe_json_for_script(payload: dict[str, Any]) -> str:
    """Serialize JSON safely for inline <script type='application/json'> embedding."""
    raw = json.dumps(payload, ensure_ascii=False)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _md_inline(value: Any) -> str:
    """Flatten newlines and neutralize Markdown image/link injection in clipboard output."""
    flat = " ".join(str(value or "").splitlines())
    return flat.replace("![", r"\![").replace("](", r"\](")


def _md_cell(value: Any) -> str:
    return _md_inline(value).replace("|", "\\|")


def build_markdown_summary(report: dict[str, Any]) -> str:
    """Build a crisp, HR-free Markdown summary for one-click clipboard copy."""
    c = report["counts"]
    lines = [
        f"# Production Preflight Report: {_md_inline(report['project_name'])}",
        "",
        f"**Go-Live Verdict**: `{report['verdict']}` "
        f"(P0 Blockers: {c['p0']}, P1 Warnings: {c['p1']}, Dismissed FPs: {c['dismissed']})",
    ]
    if report["repo_ref"]:
        lines.append(
            f"**Target Ref**: `{_md_inline(report['repo_ref'])}` · "
            f"**Audited**: {_md_inline(report['audited_at'])}"
        )
    lines.extend(["", _md_inline(report["verdict_summary"]), "", "## 4-Zone Readiness", ""])
    lines.append("| Zone | Status | Score | Summary |")
    lines.append("| :--- | :---: | :---: | :--- |")
    for z in report["zones"]:
        sc = f"{z['score']}/100" if isinstance(z["score"], int) else "N/A"
        lines.append(
            f"| {_md_cell(z['code'])} {_md_cell(z['name'])} | "
            f"{_md_cell(z['status'])} | {sc} | {_md_cell(z['summary'])} |"
        )

    if report["findings"]:
        lines += [
            "",
            "## Verified Findings",
            "",
            "| Rule | Severity | Location | Impact | Minimal Fix |",
            "| :---: | :---: | :--- | :--- | :--- |",
        ]
        for f in report["findings"]:
            lines.append(
                f"| {_md_cell(f['rule_id'])} | {_md_cell(f['severity'])} | "
                f"`{_md_cell(f['location'])}` | {_md_cell(f['impact'])} | "
                f"{_md_cell(f['fix_summary'])} |"
            )

    if report["top_actions"]:
        lines += ["", "## Top Pre-Launch Actions", ""]
        for act in report["top_actions"]:
            loc = f" (`{_md_inline(act['location'])}`)" if act["location"] else ""
            title, action = _md_inline(act["title"]), _md_inline(act["action"])
            lines.append(f"{act['priority']}. **{title}**{loc}: {action}")

    if report["dismissed"]:
        lines += ["", "## Dismissed / Verified Safe", ""]
        lines += [
            f"- `{_md_inline(d['rule_id'])}` (`{_md_inline(d['location'])}`): "
            f"{_md_inline(d['reason'])}"
            for d in report["dismissed"]
        ]

    if report["unverified"]:
        lines += ["", "## Unverified / Parse Diagnostics", ""]
        lines += [
            f"- `{_md_inline(u['scope'])}` [{_md_inline(u['category'])}]: {_md_inline(u['detail'])}"
            for u in report["unverified"]
        ]

    return "\n".join(lines) + "\n"


def render_html_from_normalized(report: dict[str, Any]) -> str:
    """Render an already-normalized, redacted report dictionary into standalone HTML."""
    css = (_ASSETS_DIR / "report.css").read_text(encoding="utf-8")
    js = (_ASSETS_DIR / "report.js").read_text(encoding="utf-8")
    md_payload = safe_json_for_script({"markdown": build_markdown_summary(report)})
    title = f"{report['project_name']} · Production Preflight ({report['verdict']})"

    sections = "\n".join(
        [
            render_hero(report),
            render_zones(report["zones"]),
            render_top_actions(report["top_actions"]),
            render_findings(report["findings"], report["zones"]),
            render_dismissed(report["dismissed"]),
            render_unverified(report["unverified"], report["scan_stats"]),
            render_footer(report["playbooks"]),
        ]
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en" data-theme="light">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<link rel="icon" href="data:image/svg+xml,'
        "%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 16 16%27%3E"
        "%3Crect width=%2716%27 height=%2716%27 rx=%274%27 fill=%27%23145369%27/%3E"
        "%3Cpath d=%27M4.5 8.5l2.3 2.3L11.8 5.5%27 stroke=%27%23f7f8f6%27 stroke-width=%272%27 "
        'fill=%27none%27 stroke-linecap=%27round%27/%3E%3C/svg%3E">\n'
        f"<title>{esc(title)}</title>\n"
        f"<style>\n{css}\n</style>\n"
        "</head>\n"
        "<body>\n"
        '<header class="topbar"><div class="topbar-inner">'
        '<div class="brand-group"><span class="brand-mark">rag-agent-preflight</span>'
        '<span class="brand-sep">/</span>'
        f'<span class="brand-project">{esc(report["project_name"])}</span></div>'
        '<div class="topbar-actions">'
        '<button type="button" id="btn-copy-md" class="btn btn-primary">Copy Markdown</button>'
        '<button type="button" id="btn-theme" class="btn" aria-pressed="false">Dark theme</button>'
        "</div></div></header>\n"
        f'<main class="page">\n{sections}\n</main>\n'
        f'<script type="application/json" id="preflight-markdown-data">{md_payload}</script>\n'
        f"<script>\n{js}\n</script>\n"
        "</body>\n"
        "</html>\n"
    )


def render_html_report(raw: dict[str, Any], project_root: Path | None = None) -> str:
    """Normalize, redact, and render a self-contained offline HTML preflight report."""
    return render_html_from_normalized(normalize_report_data(raw, project_root=project_root))


def default_report_path(project_name: str) -> Path:
    """Resolve default report path under ~/.rag-agent-preflight/<slug>/report.html."""
    base = (Path.home() / ".rag-agent-preflight").resolve()
    out = (base / safe_project_slug(project_name) / "report.html").resolve()
    out.relative_to(base)
    return out


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Stage-3 offline HTML preflight report renderer.")
    p.add_argument("input_json", help="Path to Stage-2 verified report_input.json.")
    p.add_argument("--project", help="Optional target repo root (read-only snippet + write guard).")
    p.add_argument("--out", help="Explicit output HTML path (must be outside --project repo).")
    p.add_argument("--open", action="store_true", help="Open rendered HTML in default browser.")
    return p


def _emit_error(message: str, code: int) -> int:
    print(json.dumps(scrub_report_secrets({"error": message}), ensure_ascii=False))
    return code


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for Stage-3 offline HTML report generation."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = _build_arg_parser().parse_args(argv)

    in_path = Path(args.input_json).expanduser().resolve()
    if not in_path.is_file():
        return _emit_error(f"Input JSON not found: {in_path}", 1)
    try:
        raw = json.loads(in_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        return _emit_error(f"Failed to parse input JSON: {exc}", 1)
    if not isinstance(raw, dict):
        return _emit_error("Input JSON root must be an object.", 1)

    project_root: Path | None = None
    if args.project:
        project_root = Path(args.project).expanduser().resolve()
        if not project_root.is_dir():
            return _emit_error(f"Project directory not found: {project_root}", 1)

    try:
        report = normalize_report_data(raw, project_root=project_root)
    except (ValueError, RecursionError, OverflowError) as exc:
        return _emit_error(f"Invalid report input: {exc}", 1)
    out_path = (
        Path(args.out).expanduser().resolve()
        if args.out
        else default_report_path(report["project_name"])
    )
    if project_root is not None and is_inside_directory(out_path, project_root):
        return _emit_error("Refusing to write report inside target repo.", 2)

    try:
        _atomic_write_text(out_path, render_html_from_normalized(report))
    except OSError as exc:
        return _emit_error(f"Failed to write report output: {exc}", 1)
    if args.open:
        webbrowser.open(out_path.as_uri())

    result = scrub_report_secrets(
        {
            "status": "ok",
            "project_name": report["project_name"],
            "verdict": report["verdict"],
            "counts": report["counts"],
            "output": str(out_path),
        }
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
