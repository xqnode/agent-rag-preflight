#!/usr/bin/env python3
"""One-click repository quality gate for agent-rag-preflight (stdlib only).

Verifies:
1. Core Stage-1 prescan scripts use stdlib imports only, compile cleanly, stay
   <= 400 LOC per module and <= 1,650 LOC total.
2. Stage-3 renderer scripts use stdlib imports only, compile cleanly, stay
   <= 400 LOC per module and <= 1,650 LOC total; renderer CSS/JS assets are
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
import html
import json
import os
import re
import shutil
import string
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "skills" / "agent-rag-preflight" / "scripts"
ASSETS_DIR = ROOT / "skills" / "agent-rag-preflight" / "assets"
SKILL_MD = ROOT / "skills" / "agent-rag-preflight" / "SKILL.md"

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
# Expanded to 1,650 after adding R15 client HTTP stream lifecycle detection.
MAX_TOTAL_CORE_LOC = 1650
# Expanded to 1,650 after splitting byte-streaming snippets & full multiline secret hardening.
MAX_TOTAL_RENDERER_LOC = 1650
MAX_SKILL_MD_LINES = 80
SKIP_MD_DIRS = frozenset(
    {".git", ".venv", "venv", ".pytest_cache", ".ruff_cache", ".tmp", "node_modules"}
)
REQUIRED_DOCS = (
    "README.md",
    "README.en.md",
    "skills/agent-rag-preflight/SKILL.md",
    "skills/agent-rag-preflight/references/production-rubric.md",
    "skills/agent-rag-preflight/references/playbooks-map.md",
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
FORBIDDEN_URL_PREFIXES = ("/vip",)
ALLOWED_COURSE_PATHS = frozenset(
    {
        "/courses/anchorkb",
        "/courses/ecom-analysis-agent",
        "/courses/supply-chain-agent",
    }
)
ALLOWED_UTM_MEDIUMS = frozenset({"readme", "preflight"})
URL_RE = re.compile(
    r"(?:https?:)?//[^\s)`\"'>]*ai(?:\.|%2e)codenice(?:\.|%2e)cn[^\s)`\"'>]*", re.IGNORECASE
)
_MD_LINK_TARGET_RE = re.compile(r"\]\(([^)\s]+)\)|href=[\"']([^\"'\s]+)[\"']", re.IGNORECASE)
_HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);")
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
        errors.append("No Python scripts found under skills/agent-rag-preflight/scripts/")
        return

    found_names = {p.name for p in all_files}
    expected = CORE_PRESCAN_SCRIPTS | RENDERER_SCRIPTS
    for missing in sorted(expected - found_names):
        errors.append(f"Missing expected skill script: {missing}")
    for extra in sorted(found_names - expected):
        errors.append(f"Unbudgeted script in skills/agent-rag-preflight/scripts/: {extra}")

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


def _walk_json_strings(obj: object) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for item in obj for s in _walk_json_strings(item)]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() for s in (_walk_json_strings(k) + _walk_json_strings(v))]
    return []


def _format_fields(tpl: str, path: str, errors: list[str]) -> set[str] | None:
    try:
        fields = {f for _, f, _, _ in string.Formatter().parse(tpl) if f is not None}
        tpl.format(**{f: 0 for f in fields})
        return fields
    except (KeyError, ValueError, IndexError) as exc:
        errors.append(f"Invalid format template in i18n.json {path}: {exc}")
        return None


def _check_i18n_pair(en_val: object, zh_val: object, path: str, errors: list[str]) -> None:
    if type(en_val) is not type(zh_val):
        errors.append(
            f"i18n.json type mismatch at '{path}': "
            f"{type(en_val).__name__} != {type(zh_val).__name__}"
        )
        return
    if isinstance(en_val, str) and isinstance(zh_val, str):
        en_f = _format_fields(en_val, f"en.{path}", errors)
        zh_f = _format_fields(zh_val, f"zh.{path}", errors)
        if en_f is not None and zh_f is not None and en_f != zh_f:
            errors.append(f"i18n.json placeholder mismatch at '{path}': {en_f} != {zh_f}")
    elif isinstance(en_val, dict) and isinstance(zh_val, dict) and path != "playbook_titles":
        if set(en_val) != set(zh_val):
            errors.append(f"i18n.json '{path}' keys differ between 'en' and 'zh'")
            return
        for k in sorted(en_val):
            _check_i18n_pair(en_val[k], zh_val[k], f"{path}.{k}", errors)
    elif isinstance(en_val, list) and isinstance(zh_val, list) and len(en_val) != len(zh_val):
        errors.append(f"i18n.json '{path}' list lengths differ between 'en' and 'zh'")


def _validate_i18n_data(data: object, errors: list[str]) -> None:
    if any(EXT_ASSET_URL_RE.search(s) for s in _walk_json_strings(data)):
        errors.append("External URL forbidden in decoded offline asset: i18n.json")
    if not isinstance(data, dict) or set(data.keys()) != {"en", "zh"}:
        errors.append("i18n.json must contain exact top-level keys {'en', 'zh'}")
        return
    en, zh = data["en"], data["zh"]
    if not isinstance(en, dict) or not isinstance(zh, dict) or set(en) != set(zh):
        errors.append("i18n.json 'en' and 'zh' top-level keys must match")
        return
    for key in ("verdicts", "zone_status", "zones", "sev_labels", "js", "md", "fb"):
        if not isinstance(en.get(key), dict) or not isinstance(zh.get(key), dict):
            errors.append(f"i18n.json missing required dict section '{key}'")
    for key in sorted(en):
        _check_i18n_pair(en[key], zh[key], key, errors)


def _check_i18n_asset(errors: list[str]) -> None:
    asset = ASSETS_DIR / "i18n.json"
    if not asset.is_file():
        errors.append(f"Missing renderer asset: {asset.relative_to(ROOT).as_posix()}")
        return
    raw = asset.read_text(encoding="utf-8")
    if EXT_ASSET_URL_RE.search(raw):
        errors.append("External URL forbidden in offline asset: i18n.json")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        errors.append(f"Invalid JSON in i18n.json: {exc}")
        return
    _validate_i18n_data(data, errors)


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
    _check_i18n_asset(errors)


def _has_unsafe_path(raw_path: str) -> bool:
    unquoted = urllib.parse.unquote(raw_path)
    if (
        ";" in raw_path
        or "\\" in raw_path
        or "\\" in unquoted
        or "//" in raw_path
        or "//" in unquoted
    ):
        return True
    return any(seg in {".", ".."} for seg in unquoted.split("/"))


def _check_single_site_url(url: str, rel: str, expected_medium: str | None) -> list[str]:
    parsed = urllib.parse.urlsplit(url)
    issues: list[str] = []
    if parsed.scheme != "https" or parsed.netloc != "ai.codenice.cn":
        issues.append(f"Invalid site scheme or host in {url} ({rel})")
    raw_path = parsed.path or "/"
    unquoted_lower = urllib.parse.unquote(raw_path).lower()
    if _has_unsafe_path(raw_path) or any(
        unquoted_lower.startswith(pfx) for pfx in FORBIDDEN_URL_PREFIXES
    ):
        issues.append(f"Forbidden URL path '{parsed.path}' in {rel}")
    if unquoted_lower == "/courses" or unquoted_lower.startswith("/courses/"):
        if raw_path not in ALLOWED_COURSE_PATHS:
            issues.append(f"Unlisted course URL path '{parsed.path}' in {rel}")
        if rel == "README.en.md":
            issues.append(f"Course URL path '{parsed.path}' is forbidden in English {rel}")
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    bad_param = any(len(vs) != 1 or not vs[0] for vs in qs.values())
    medium = qs.get("utm_medium", [""])[0]
    if (
        bad_param
        or qs.get("utm_source") != ["github"]
        or qs.get("utm_campaign") != ["agent_rag_preflight"]
        or medium not in ALLOWED_UTM_MEDIUMS
        or (expected_medium is not None and medium != expected_medium)
    ):
        issues.append(f"Invalid or missing UTM on {url} in {rel}")
    return issues


def _decode_entities(raw: str) -> str:
    return _HTML_ENTITY_RE.sub(lambda m: html.unescape(m.group(0)), raw)


def _is_site_candidate(url: str) -> bool:
    return "ai.codenice.cn" in urllib.parse.unquote(urllib.parse.urlsplit(url).netloc).lower()


def _iter_site_urls(text: str) -> list[str]:
    found: list[tuple[int, str]] = []
    covered: list[tuple[int, int]] = []
    for m in _MD_LINK_TARGET_RE.finditer(text):
        grp = 1 if m.group(1) is not None else 2
        raw = m.group(grp)
        if grp == 1 and raw.startswith("<") and raw.endswith(">"):
            raw = raw[1:-1]
        decoded = _decode_entities(raw)
        if _is_site_candidate(decoded):
            found.append((m.start(grp), decoded))
            covered.append((m.start(grp), m.end(grp)))
    for m in URL_RE.finditer(text):
        if any(s <= m.start() and m.end() <= e for s, e in covered):
            continue
        delimited = (m.start() > 0 and text[m.start() - 1] in "(\"'<") or (
            m.end() < len(text) and text[m.end()] in ")\"'>"
        )
        cleaned = m.group(0) if delimited else m.group(0).rstrip(".,;:!?。，；：")
        decoded = _decode_entities(cleaned)
        if _is_site_candidate(decoded):
            found.append((m.start(), decoded))
    found.sort(key=lambda item: item[0])
    return [url for _, url in found]


def _check_md_urls(text: str, rel: str, errors: list[str]) -> None:
    expected_medium = (
        "readme"
        if rel in {"README.md", "README.en.md"}
        else ("preflight" if rel.endswith("playbooks-map.md") else None)
    )
    seen_urls: set[str] = set()
    for url in _iter_site_urls(text):
        if rel.endswith("playbooks-map.md"):
            if url in seen_urls:
                errors.append(f"Duplicate playbook URL {url} in {rel}")
            seen_urls.add(url)
        errors.extend(_check_single_site_url(url, rel, expected_medium))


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
