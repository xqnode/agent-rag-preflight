"""Security & privacy boundary helpers for Stage-3 offline HTML reports.

Provides:
1. Recursive defense-in-depth secret redaction (Stage-1 provider tokens,
   extended token families, multiline PEM blocks, URI passwords with optional
   username, and quoted/unquoted secret assignments).
2. Read-only `--project` snippet extraction restricted to Stage-1 scannable
   extensions outside dot-directories/SKIP_DIRS, hardened against Windows
   trailing dot/space aliases, colons/NTFS ADS, traversal, symlinks, and
   R07/credential-bearing context lines.
3. Verbatim URL + canonical title whitelist loaded from references/playbooks-map.md.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from prescan import is_inside_directory
from rules_sinks import _is_ignored_secret, redact_obj, redact_text, scan_secrets_r07
from walker import (
    CODE_EXTENSIONS,
    CONFIG_SCAN_EXTENSIONS,
    SKIP_DIRS,
    _is_link,
    is_sensitive_file,
    read_text_safe,
)

_PLAYBOOKS_MAP = Path(__file__).resolve().parent.parent / "references" / "playbooks-map.md"
_PLAYBOOK_LINK_RE = re.compile(r"\[([^\]]+)\]\((https://ai\.codenice\.cn[^\s)`\"'>]+)\)")
_SNIPPET_ALLOWED_EXTS = CODE_EXTENSIONS | CONFIG_SCAN_EXTENSIONS
_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
URI_PASS_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{1,24}://[^/\s\"'<>@:]*:)([^@\s\"'<>{}]+)(@)")
EXTRA_TOKEN_RE = re.compile(
    r"(?:gh[opsu]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
BEARER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{12,})", re.IGNORECASE)
_SECRET_KEY_STEM = (
    r"[A-Za-z0-9_]{0,40}(?:api[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret|"
    r"webhook[_-]?secret|app[_-]?secret|db[_-]?password|jwt[_-]?secret|private[_-]?key|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|stripe[_-]?key|secret|token|"
    r"password|passwd|credential)"
)
QUOTED_ASSIGN_RE = re.compile(
    rf"""((?<![A-Za-z0-9_])["']?{_SECRET_KEY_STEM}["']?"""
    r"""(?:\s*:\s*[A-Za-z0-9_\[\]| .]{1,32})?\s*[:=]\s*["'])([^\r\n"']{4,})(["'])""",
    re.IGNORECASE,
)
UNQUOTED_ASSIGN_RE = re.compile(
    rf"""((?:^|[\s;])(?:export\s+)?{_SECRET_KEY_STEM}\s*[:=]\s*)([^\s"'#,;{{}}()\[\]]{{4,}})""",
    re.IGNORECASE | re.MULTILINE,
)
UPPER_HEX_SECRET_RE = re.compile(r"^[0-9A-F]{16,}$")


def _load_allowed_playbooks() -> dict[str, str]:
    if not _PLAYBOOKS_MAP.is_file():
        return {}
    text = _PLAYBOOKS_MAP.read_text(encoding="utf-8")
    return {url: title.strip() for title, url in _PLAYBOOK_LINK_RE.findall(text)}


ALLOWED_PLAYBOOKS: dict[str, str] = _load_allowed_playbooks()


def sanitize_playbook_entry(url: str) -> dict[str, str] | None:
    """Return canonical {title, url} only when url matches playbooks-map.md verbatim."""
    cleaned = str(url or "").strip()
    title = ALLOWED_PLAYBOOKS.get(cleaned)
    return {"title": title, "url": cleaned} if title else None


def _is_safe_placeholder(secret_val: str) -> bool:
    if secret_val == "[REDACTED]" or secret_val.startswith("$"):
        return True
    if UPPER_HEX_SECRET_RE.match(secret_val):
        return False
    return _is_ignored_secret("hardcoded_secret_assign", secret_val)


def _scrub_pem_blocks(value: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        line_breaks = len(_LINE_SPLIT_RE.findall(match.group(0)))
        if line_breaks == 0:
            return "[REDACTED PRIVATE KEY]"
        return "\n".join(["# [REDACTED PRIVATE KEY]"] * (line_breaks + 1))

    return PEM_BLOCK_RE.sub(_replace, value)


def scrub_secret_text(value: str) -> str:
    """Scrub PEM blocks, tokens, URI passwords, and quoted/unquoted secret assignments."""
    cleaned = _scrub_pem_blocks(value)
    cleaned = redact_text(cleaned)
    cleaned = EXTRA_TOKEN_RE.sub("[REDACTED]", cleaned)
    cleaned = BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = URI_PASS_RE.sub(r"\1[REDACTED]\3", cleaned)

    def _sub_quoted(m: re.Match[str]) -> str:
        return (
            m.group(0)
            if _is_safe_placeholder(m.group(2))
            else f"{m.group(1)}[REDACTED]{m.group(3)}"
        )

    def _sub_unquoted(m: re.Match[str]) -> str:
        return m.group(0) if _is_safe_placeholder(m.group(2)) else f"{m.group(1)}[REDACTED]"

    cleaned = QUOTED_ASSIGN_RE.sub(_sub_quoted, cleaned)
    return UNQUOTED_ASSIGN_RE.sub(_sub_unquoted, cleaned)


def scrub_report_secrets(obj: Any) -> Any:
    """Recursively scrub secrets across strings, lists, and dicts."""
    if isinstance(obj, str):
        return scrub_secret_text(obj)
    if isinstance(obj, list):
        return [scrub_report_secrets(item) for item in obj]
    if isinstance(obj, dict):
        return {scrub_secret_text(str(k)): scrub_report_secrets(v) for k, v in obj.items()}
    return redact_obj(obj)


def _is_disallowed_file(path: Path) -> bool:
    low_name = path.name.lower()
    if is_sensitive_file(path) or low_name.endswith(".env"):
        return True
    return path.suffix.lower() not in _SNIPPET_ALLOWED_EXTS


def _safe_rel_path(project_root: Path, rel_file: str) -> Path | None:
    raw = str(rel_file or "").strip().replace("\\", "/")
    if not raw or raw.startswith("/") or ":" in raw or "\x00" in raw:
        return None
    parts = [p for p in raw.split("/") if p]
    if not parts:
        return None
    for part in parts:
        if part in {".", ".."} or part.startswith(".") or part.endswith((".", " ")):
            return None
        if part in SKIP_DIRS:
            return None

    root_resolved = project_root.resolve()
    cur = root_resolved
    for part in parts:
        cur = cur / part
        if _is_link(cur):
            return None
    try:
        resolved = cur.resolve()
        resolved.relative_to(root_resolved)
    except (OSError, ValueError):
        return None
    if not is_inside_directory(resolved, root_resolved):
        return None
    if _is_disallowed_file(cur) or _is_disallowed_file(resolved):
        return None
    return resolved


def safe_nonneg_int(value: Any, default: int = 0) -> int:
    """Convert any JSON scalar to a finite non-negative integer."""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, float):
        return max(0, int(value)) if math.isfinite(value) else default
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default


def normalize_snippet(raw_snippet: Any, rule_id: str, line_num: int) -> dict[str, Any] | str | None:
    """Validate supplied snippet shape and suppress raw R07 credential evidence."""
    if rule_id == "R07":
        return r07_redacted_snippet(line_num)
    if isinstance(raw_snippet, dict):
        raw_lines = raw_snippet.get("lines")
        if isinstance(raw_lines, list) and raw_lines:
            start = max(1, safe_nonneg_int(raw_snippet.get("start_line"), 1))
            hit = safe_nonneg_int(raw_snippet.get("hit_line"), 0)
            return {
                "start_line": start,
                "hit_line": hit or -1,
                "lines": [str(x) for x in raw_lines],
            }
        return None
    return raw_snippet.strip("\n") if isinstance(raw_snippet, str) and raw_snippet.strip() else None


def r07_redacted_snippet(line: int) -> dict[str, Any]:
    """Return a non-echoing placeholder snippet for R07 credential findings."""
    ln = max(1, line)
    return {
        "start_line": ln,
        "hit_line": ln,
        "lines": [f"# [Line {ln} redacted: R07 credential hit — inspect locally]"],
    }


def extract_safe_snippet(
    project_root: Path, rel_file: str, line: int, rule_id: str, context: int = 3
) -> dict[str, Any] | None:
    """Read bounded, redacted source context safely without echoing any credential lines."""
    if line <= 0:
        return None
    if rule_id.upper() == "R07":
        return r07_redacted_snippet(line)
    target = _safe_rel_path(project_root, rel_file)
    if target is None:
        return None
    text = read_text_safe(target)
    if text is None:
        return None

    secret_lines = {hit["line"] for hit in scan_secrets_r07(text, rel_file)}
    all_lines = _LINE_SPLIT_RE.split(_scrub_pem_blocks(text))
    if not all_lines or line > len(all_lines):
        return None

    start = max(1, line - context)
    end = min(len(all_lines), line + context)
    out_lines = [
        f"# [Line {idx} redacted: suspected credential]"
        if idx in secret_lines
        else scrub_secret_text(all_lines[idx - 1])
        for idx in range(start, end + 1)
    ]
    return {"start_line": start, "hit_line": line, "lines": out_lines}
