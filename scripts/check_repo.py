#!/usr/bin/env python3
"""One-click repository quality gate for rag-agent-preflight (stdlib only).

Verifies:
1. Core Stage-1 prescan scripts use stdlib imports only, compile cleanly, stay
   <= 400 LOC per module and <= 1,550 LOC total.
2. Stage-3 renderer scripts use stdlib imports only, compile cleanly, stay
   <= 400 LOC per module and <= 1,550 LOC total; renderer CSS/JS assets are
   strictly offline and follow visual redlines (no border-left/inset accent bars,
   no <hr> tags).
3. SKILL.md stays <= 80 lines; core docs are non-empty, avoid horizontal rules
   outside YAML frontmatter, contain zero forbidden sales copy or leaked local
   paths, and carry valid UTM parameters on ai.codenice.cn URLs.
4. Optional ruff lint/format checks pass when ruff is installed.
5. Stdlib unittest suite passes (prescan recall/anti-FP + report renderer).
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "skills" / "rag-agent-preflight" / "scripts"
ASSETS_DIR = ROOT / "skills" / "rag-agent-preflight" / "assets"
SKILL_MD = ROOT / "skills" / "rag-agent-preflight" / "SKILL.md"

CORE_PRESCAN_SCRIPTS = frozenset(
    {"ast_helpers.py", "prescan.py", "rules_ast.py", "rules_sinks.py", "walker.py"}
)
RENDERER_SCRIPTS = frozenset(
    {
        "render_report.py",
        "report_model.py",
        "report_sections.py",
        "report_security.py",
        "report_snippets.py",
    }
)

MAX_MODULE_LOC = 400
# Expanded from initial 1,200 estimate to 1,550 after Tier-3 Codex P0/P1 security & AST hardening.
MAX_TOTAL_CORE_LOC = 1550
# Expanded to 1,550 after splitting read-only byte-streaming snippets & multiline secret redaction.
MAX_TOTAL_RENDERER_LOC = 1550
MAX_SKILL_MD_LINES = 80
SKIP_MD_DIRS = frozenset(
    {".git", ".venv", "venv", ".pytest_cache", ".ruff_cache", ".tmp", "node_modules"}
)
REQUIRED_DOCS = (
    "README.md",
    "README.zh-CN.md",
    "skills/rag-agent-preflight/SKILL.md",
    "skills/rag-agent-preflight/references/production-rubric.md",
    "skills/rag-agent-preflight/references/playbooks-map.md",
)

FORBIDDEN_PHRASES = (
    "购买源码",
    "立即购买",
    "源码商城",
    "开通VIP",
    "VIP会员",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "CHAT_MODEL",
)
LEAKED_PATH_RE = re.compile(r"(?:[a-z]:[/\\](?:codedemos|users[/\\]))", re.IGNORECASE)
FORBIDDEN_URL_PREFIXES = ("/vip", "/courses/")
URL_RE = re.compile(r"https://ai\.codenice\.cn[^\s)`\"'>]+")
EXT_ASSET_URL_RE = re.compile(r"https?://", re.IGNORECASE)
MD_HR_RE = re.compile(r"^(?:(?:-\s*){3,}|(?:\*\s*){3,}|(?:_\s*){3,})$")


def _check_python_imports(
    tree: ast.AST, sibling_names: set[str], rel: str, errors: list[str]
) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in sys.stdlib_module_names and top not in sibling_names:
                    errors.append(f"Non-stdlib import '{alias.name}' in {rel}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            if (
                top != "__future__"
                and top not in sys.stdlib_module_names
                and top not in sibling_names
            ):
                errors.append(f"Non-stdlib import '{node.module}' in {rel}")


def _check_scripts(errors: list[str]) -> None:
    all_files = sorted(SCRIPTS_DIR.glob("*.py"))
    if not all_files:
        errors.append("No Python scripts found under skills/rag-agent-preflight/scripts/")
        return

    found_names = {p.name for p in all_files}
    expected = CORE_PRESCAN_SCRIPTS | RENDERER_SCRIPTS
    for missing in sorted(expected - found_names):
        errors.append(f"Missing expected skill script: {missing}")
    for extra in sorted(found_names - expected):
        errors.append(f"Unbudgeted script in skills/rag-agent-preflight/scripts/: {extra}")

    sibling_names = {p.stem for p in all_files}
    core_loc, renderer_loc = 0, 0
    for path in all_files:
        rel = path.relative_to(ROOT).as_posix()
        src = path.read_text(encoding="utf-8")
        loc = len(src.splitlines())
        if path.name in CORE_PRESCAN_SCRIPTS:
            core_loc += loc
        elif path.name in RENDERER_SCRIPTS:
            renderer_loc += loc
            if "<hr" in src.lower():
                errors.append(f"Forbidden <hr> tag found in {rel}")
        if loc > MAX_MODULE_LOC:
            errors.append(f"{rel} exceeds single-file ceiling: {loc} > {MAX_MODULE_LOC} LOC")
        try:
            compile(src, rel, "exec")
            tree = ast.parse(src, filename=rel)
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {rel}: {exc}")
            continue
        _check_python_imports(tree, sibling_names, rel, errors)

    if core_loc > MAX_TOTAL_CORE_LOC:
        errors.append(f"Core prescan scripts exceed ceiling: {core_loc} > {MAX_TOTAL_CORE_LOC} LOC")
    if renderer_loc > MAX_TOTAL_RENDERER_LOC:
        errors.append(
            f"Renderer scripts exceed ceiling: {renderer_loc} > {MAX_TOTAL_RENDERER_LOC} LOC"
        )


def _check_renderer_assets(errors: list[str]) -> None:
    for asset_name in ("report.css", "report.js"):
        asset = ASSETS_DIR / asset_name
        if not asset.is_file():
            errors.append(f"Missing renderer asset: {asset.relative_to(ROOT).as_posix()}")
            continue
        content = asset.read_text(encoding="utf-8")
        if len(content.strip()) < 200:
            errors.append(f"Renderer asset too small: {asset_name}")
        if EXT_ASSET_URL_RE.search(content):
            errors.append(f"External URL forbidden in offline asset: {asset_name}")
        if asset_name == "report.css":
            if re.search(r"border-(?:left|inline-start)(?:-[a-z]+)?\s*:", content, re.IGNORECASE):
                errors.append("Forbidden decorative border-left/inline-start rule in report.css")
            if re.search(r"box-shadow\s*:[^;]*inset", content, re.IGNORECASE):
                errors.append("Forbidden inset box-shadow bar in report.css")


def _check_md_urls(text: str, rel: str, errors: list[str]) -> None:
    for url in URL_RE.findall(text):
        parsed = urllib.parse.urlparse(url)
        if any(parsed.path.startswith(pfx) for pfx in FORBIDDEN_URL_PREFIXES):
            errors.append(f"Forbidden URL path '{parsed.path}' in {rel}")
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path not in {"", "/"} and (
            qs.get("utm_source") != ["github"] or qs.get("utm_campaign") != ["rag_agent_preflight"]
        ):
            errors.append(f"Invalid or missing UTM on {url} in {rel}")


def _check_single_markdown(md: Path, errors: list[str]) -> None:
    rel = md.relative_to(ROOT).as_posix()
    text = md.read_text(encoding="utf-8")
    if len(text.encode("utf-8")) < 300:
        errors.append(f"Markdown doc too short (<300 bytes): {rel}")

    for phrase in FORBIDDEN_PHRASES:
        if phrase in text:
            errors.append(f"Forbidden phrase '{phrase}' in {rel}")
    if LEAKED_PATH_RE.search(text):
        errors.append(f"Leaked local filesystem path in {rel}")

    lines = text.splitlines()
    body_start = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                body_start = idx + 1
                break
    for lineno, line in enumerate(lines[body_start:], start=body_start + 1):
        if MD_HR_RE.match(line.strip()) or "<hr" in line.lower():
            errors.append(f"Horizontal rule forbidden in {rel}:{lineno}")

    _check_md_urls(text, rel, errors)


def _check_markdown_docs(errors: list[str]) -> None:
    for req in REQUIRED_DOCS:
        if not (ROOT / req).exists():
            errors.append(f"Missing required documentation file: {req}")
    if SKILL_MD.exists():
        skill_lines = SKILL_MD.read_text(encoding="utf-8").splitlines()
        if len(skill_lines) > MAX_SKILL_MD_LINES:
            errors.append(f"SKILL.md exceeds {MAX_SKILL_MD_LINES} lines ({len(skill_lines)})")

    for md in sorted(ROOT.rglob("*.md")):
        if not (SKIP_MD_DIRS & set(md.parts)):
            _check_single_markdown(md, errors)


def _run_subprocess(cmd: list[str], label: str, errors: list[str]) -> None:
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stdout + "\n" + proc.stderr).strip()
        errors.append(f"{label} failed (rc={proc.returncode}):\n{detail}")


def main() -> int:
    errors: list[str] = []
    _check_scripts(errors)
    _check_renderer_assets(errors)
    _check_markdown_docs(errors)

    ruff_ran = False
    if shutil.which("ruff"):
        ruff_ran = True
        _run_subprocess(["ruff", "check", "."], "ruff check", errors)
        _run_subprocess(["ruff", "format", "--check", "."], "ruff format --check", errors)
    elif os.environ.get("CI"):
        errors.append("ruff is required in CI but was not found in PATH")
    else:
        print("WARNING: ruff not found in PATH — lint/C901/format checks SKIPPED.", file=sys.stderr)

    _run_subprocess(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        "unittest suite",
        errors,
    )

    if errors:
        print("QUALITY GATE FAILED:")
        for err in errors:
            print(f"- {err}")
        return 1

    print("ALL QUALITY GATES PASSED." if ruff_ran else "QUALITY GATES PASSED (ruff skipped).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
