#!/usr/bin/env python3
"""One-click repository quality gate for rag-agent-preflight (stdlib only).

Verifies:
1. Core skill scripts use stdlib imports only, compile cleanly, stay <= 400 LOC
   per module and <= 1,550 LOC total.
2. SKILL.md stays <= 80 lines; core docs are non-empty, avoid horizontal rules
   outside YAML frontmatter, contain zero forbidden sales copy or leaked local paths,
   and carry valid UTM parameters on ai.codenice.cn URLs.
3. Optional ruff lint/format checks pass when ruff is installed.
4. Stdlib unittest suite passes with 100% vulnerable recall and 0% safe Tier-A FPs.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "skills" / "rag-agent-preflight" / "scripts"
SKILL_MD = ROOT / "skills" / "rag-agent-preflight" / "SKILL.md"

MAX_MODULE_LOC = 400
# Expanded from initial 1,200 estimate to 1,550 after Tier-3 Codex P0/P1 security & AST hardening.
MAX_TOTAL_CORE_LOC = 1550
MAX_SKILL_MD_LINES = 80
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
    "d:\\CodeDemos",
    "C:\\Users\\",
)
FORBIDDEN_URL_PREFIXES = ("/vip", "/courses/")
URL_RE = re.compile(r"https://ai\.codenice\.cn[^\s)`\"'>]+")


def _check_core_scripts(errors: list[str]) -> None:
    core_files = sorted(SCRIPTS_DIR.glob("*.py"))
    if not core_files:
        errors.append("No Python scripts found under skills/rag-agent-preflight/scripts/")
        return

    sibling_names = {p.stem for p in core_files}
    total_loc = 0
    for path in core_files:
        rel = path.relative_to(ROOT).as_posix()
        src = path.read_text(encoding="utf-8")
        loc = len(src.splitlines())
        total_loc += loc
        if loc > MAX_MODULE_LOC:
            errors.append(f"{rel} exceeds single-file ceiling: {loc} > {MAX_MODULE_LOC} LOC")

        try:
            compile(src, rel, "exec")
            tree = ast.parse(src, filename=rel)
        except SyntaxError as exc:
            errors.append(f"SyntaxError in {rel}: {exc}")
            continue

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

    if total_loc > MAX_TOTAL_CORE_LOC:
        errors.append(f"Total core scripts exceed ceiling: {total_loc} > {MAX_TOTAL_CORE_LOC} LOC")


def _check_single_markdown(md: Path, errors: list[str]) -> None:
    rel = md.relative_to(ROOT).as_posix()
    text = md.read_text(encoding="utf-8")
    if len(text.encode("utf-8")) < 300:
        errors.append(f"Markdown doc too short (<300 bytes): {rel}")

    for phrase in FORBIDDEN_PHRASES:
        if phrase in text:
            errors.append(f"Forbidden phrase '{phrase}' in {rel}")

    lines = text.splitlines()
    body_start = 0
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                body_start = idx + 1
                break
    for lineno, line in enumerate(lines[body_start:], start=body_start + 1):
        if line.strip() in {"---", "***", "___"} or "<hr" in line.lower():
            errors.append(f"Horizontal rule forbidden in {rel}:{lineno}")

    for url in URL_RE.findall(text):
        parsed = urllib.parse.urlparse(url)
        if any(parsed.path.startswith(pfx) for pfx in FORBIDDEN_URL_PREFIXES):
            errors.append(f"Forbidden URL path '{parsed.path}' in {rel}")
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path not in {"", "/"} and (
            qs.get("utm_source") != ["github"] or qs.get("utm_campaign") != ["rag_agent_preflight"]
        ):
            errors.append(f"Invalid or missing UTM on {url} in {rel}")


def _check_markdown_docs(errors: list[str]) -> None:
    for req in REQUIRED_DOCS:
        if not (ROOT / req).exists():
            errors.append(f"Missing required documentation file: {req}")
    if SKILL_MD.exists():
        skill_lines = SKILL_MD.read_text(encoding="utf-8").splitlines()
        if len(skill_lines) > MAX_SKILL_MD_LINES:
            errors.append(f"SKILL.md exceeds {MAX_SKILL_MD_LINES} lines ({len(skill_lines)})")

    for md in sorted(ROOT.rglob("*.md")):
        if ".git" not in md.parts:
            _check_single_markdown(md, errors)


def _run_subprocess(cmd: list[str], label: str, errors: list[str]) -> None:
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stdout + "\n" + proc.stderr).strip()
        errors.append(f"{label} failed (rc={proc.returncode}):\n{detail}")


def main() -> int:
    errors: list[str] = []
    _check_core_scripts(errors)
    _check_markdown_docs(errors)

    if shutil.which("ruff"):
        _run_subprocess(["ruff", "check", "."], "ruff check", errors)
        _run_subprocess(["ruff", "format", "--check", "."], "ruff format --check", errors)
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

    print("ALL QUALITY GATES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
