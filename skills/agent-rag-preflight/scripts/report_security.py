"""Secret redaction and playbook whitelist helpers for Stage-3 offline HTML reports.

Provides:
1. Recursive defense-in-depth secret redaction (Stage-1 provider tokens,
   extended token families, multiline PEM/PGP blocks, triple-quoted and YAML
   block-scalar secrets, env-default fallbacks, URI passwords, and assignments).
2. Stateful line-by-line multiline secret scrubber shared with `report_snippets`.
3. Verbatim URL + canonical title whitelist loaded from references/playbooks-map.md.
"""

from __future__ import annotations

import math
import re
import urllib.parse
from pathlib import Path
from typing import Any

from rules_sinks import _is_ignored_secret, redact_text

_PLAYBOOKS_MAP = Path(__file__).resolve().parent.parent / "references" / "playbooks-map.md"
_PLAYBOOK_LINK_RE = re.compile(r"\[([^\]]+)\]\((https://ai\.codenice\.cn/[^\s)`\"'>]*)\)")
_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")

_PEM_HDR = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
_PEM_FTR = r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
PEM_BLOCK_RE = re.compile(rf"{_PEM_HDR}[\s\S]*?(?:{_PEM_FTR}|$)")
_PEM_BEGIN_RE = re.compile(_PEM_HDR)
_PEM_END_RE = re.compile(_PEM_FTR)

URI_PASS_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{1,24}://[^/\s\"'<>@:]*:)([^@\s\"'<>{}]+)(@)")
EXTRA_TOKEN_RE = re.compile(
    r"(?:gh[opsu]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
BEARER_RE = re.compile(r"\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{12,})", re.IGNORECASE)
_SECRET_KEY_STEM = (
    r"(?:[A-Za-z0-9_]{0,36}_(?:pass|pwd|pw)|pass|pwd|pw|"
    r"[A-Za-z0-9_]{0,40}(?:api[_-]?key|secret[_-]?key|access[_-]?key|client[_-]?secret|"
    r"webhook[_-]?secret|app[_-]?secret|db[_-]?password|jwt[_-]?secret|private[_-]?key|"
    r"auth[_-]?token|access[_-]?token|refresh[_-]?token|stripe[_-]?key|secret|token|"
    r"password|passwd|credential))"
)
_SECRET_STEM_RE = re.compile(rf"(?<![A-Za-z0-9_]){_SECRET_KEY_STEM}(?![A-Za-z0-9_])", re.IGNORECASE)
_OPT_TYPE = (
    r"(?:[ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_\[\]|.]{0,31}"
    r"(?:[ \t]*\|[ \t]*[A-Za-z_][A-Za-z0-9_\[\]|.]{0,31})?)?"
)
_HWS_NL = r"[ \t]*(?:\r?\n[ \t]*)?"
TRIPLE_ASSIGN_RE = re.compile(
    rf"""((?<![A-Za-z0-9_])["']?{_SECRET_KEY_STEM}["']?{_OPT_TYPE}[ \t]*[:=]{_HWS_NL}"""
    r'''("""|\'\'\'))([\s\S]*?)(\2|$)''',
    re.IGNORECASE,
)
_TRIPLE_OPEN_RE = re.compile(
    rf"""(?<![A-Za-z0-9_])["']?{_SECRET_KEY_STEM}["']?{_OPT_TYPE}[ \t]*[:=][ \t]*("""
    r'''"""|\'\'\')''',
    re.IGNORECASE,
)
ENV_DEFAULT_RE = re.compile(
    rf"""((?:(?<![A-Za-z0-9_]){_SECRET_KEY_STEM}{_OPT_TYPE}[ \t]*=[ \t]*)?"""
    rf"""(?:os\.getenv|os\.environ\.get)\({_HWS_NL}["'][^"'\r\n]{{1,64}}["'][ \t]*,{_HWS_NL}"""
    r"""(?:default[ \t]*=[ \t]*)?)(["'])((?:\\.|(?!\2)[^\\\r\n])+)\2""",
    re.IGNORECASE,
)
ENV_FALLBACK_RE = re.compile(
    rf"(\$\{{{_SECRET_KEY_STEM}:-)([^}}\r\n]+)(\}})",
    re.IGNORECASE,
)
QUOTED_ASSIGN_RE = re.compile(
    rf"""((?<![A-Za-z0-9_])["']?{_SECRET_KEY_STEM}["']?{_OPT_TYPE}[ \t]*[:=]{_HWS_NL})"""
    r"""(["'])((?:\\.|(?!\2)[^\\\r\n]){4,})\2""",
    re.IGNORECASE,
)
UNQUOTED_ASSIGN_RE = re.compile(
    rf"""((?:^|[ \t;])(?:export[ \t]+)?{_SECRET_KEY_STEM}{_OPT_TYPE}[ \t]*[:=][ \t]*)"""
    r"""([^\s"'#,;{}()\[\]]{4,})""",
    re.IGNORECASE | re.MULTILINE,
)
YAML_BLOCK_SECRET_RE = re.compile(
    rf"""(?im)^([ \t]*{_SECRET_KEY_STEM}[ \t]*:[ \t]*[|>][+-]?[ \t]*(?:#[^\r\n]*)?\r?\n)"""
    r"""((?:(?:[ \t]*\r?\n)*[ \t]+[^\s\r\n][^\r\n]*(?:\r?\n|$))+)"""
)
_YAML_BLOCK_HDR_RE = re.compile(
    rf"""^[ \t]*{_SECRET_KEY_STEM}[ \t]*:[ \t]*[|>][+-]?[ \t]*(?:#[^\r\n]*)?$""", re.IGNORECASE
)
_PENDING_ASSIGN_RE = re.compile(
    rf"""^[ \t]*(?:\{{[ \t]*)?["']?{_SECRET_KEY_STEM}["']?{_OPT_TYPE}[ \t]*[:=][ \t]*$""",
    re.IGNORECASE,
)
_LEADING_QUOTED_RE = re.compile(
    r"""^([ \t]*(?:default[ \t]*=[ \t]*)?)(["'])((?:\\.|(?!\2)[^\\\r\n])+)\2"""
)
_ENV_OPEN_RE = re.compile(r"""\b(?:os\.getenv|os\.environ\.get)\([ \t]*$""", re.IGNORECASE)
REQUIREPASS_RE = re.compile(
    r"""\b(requirepass[ \t]+)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s#]+))""", re.IGNORECASE
)
UPPER_HEX_SECRET_RE = re.compile(r"^[0-9A-F]{16,}$")
_ENV_VAR_REF_RE = re.compile(r"^\$\$?(?:\{[A-Z][A-Z0-9_]{1,63}(?::-)?\}|[A-Z][A-Z0-9_]{1,63})$")
_ANGLE_PLACEHOLDER_RE = re.compile(r"^<[A-Za-z0-9._ -]{2,48}>$")
_SAFE_UNQUOTED_RHS = frozenset(
    {"none", "null", "true", "false", "os.environ", "os.getenv", "os.environ.get", "field"}
)
_PROC_ENV_RE = re.compile(r"^process\.env\.[A-Z][A-Z0-9_]{1,63}$")


def new_stream_state() -> dict[str, Any]:
    """Create a fresh multiline redaction state dictionary for streamed or array lines."""
    return {
        "in_pem": False,
        "yaml_indent": None,
        "triple_q": "",
        "pending_assign": False,
        "env_stage": 0,
    }


def _is_valid_playbook_url(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    return (
        parts.scheme == "https"
        and parts.netloc == "ai.codenice.cn"
        and parts.username is None
        and parts.password is None
        and parts.port is None
    )


def _load_allowed_playbooks() -> dict[str, str]:
    if not _PLAYBOOKS_MAP.is_file():
        return {}
    text = _PLAYBOOKS_MAP.read_text(encoding="utf-8")
    loaded: dict[str, str] = {}
    for title, url in _PLAYBOOK_LINK_RE.findall(text):
        if _is_valid_playbook_url(url) and url not in loaded:
            loaded[url] = title.strip()
    return loaded


ALLOWED_PLAYBOOKS: dict[str, str] = _load_allowed_playbooks()


def sanitize_playbook_entry(url: str) -> dict[str, str] | None:
    """Return canonical {title, url} only when url matches playbooks-map.md verbatim."""
    cleaned = str(url or "").strip()
    title = ALLOWED_PLAYBOOKS.get(cleaned)
    return {"title": title, "url": cleaned} if title else None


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


def _is_safe_placeholder(secret_val: str, *, unquoted: bool = False) -> bool:
    if secret_val == "[REDACTED]" or _ANGLE_PLACEHOLDER_RE.match(secret_val):
        return True
    if secret_val.startswith("$"):
        return bool(_ENV_VAR_REF_RE.match(secret_val))
    if unquoted and (secret_val.lower() in _SAFE_UNQUOTED_RHS or _PROC_ENV_RE.match(secret_val)):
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


def _scrub_multiline_blocks(value: str) -> str:
    def _sub_triple(m: re.Match[str]) -> str:
        if _is_safe_placeholder(m.group(3).strip()):
            return m.group(0)
        br = len(_LINE_SPLIT_RE.findall(m.group(3)))
        body = "\n".join(["[REDACTED]"] * (br + 1)) if br else "[REDACTED]"
        return f"{m.group(1)}{body}{m.group(4)}"

    def _sub_yaml(m: re.Match[str]) -> str:
        lines = _LINE_SPLIT_RE.split(m.group(2))
        redacted = "\n".join("# [REDACTED]" if ln.strip() else "" for ln in lines)
        return f"{m.group(1)}{redacted}"

    return YAML_BLOCK_SECRET_RE.sub(_sub_yaml, TRIPLE_ASSIGN_RE.sub(_sub_triple, value))


def scrub_secret_text(value: str) -> str:
    """Scrub PEM/PGP blocks, tokens, URI passwords, env fallbacks, and secret assignments."""
    cleaned = _scrub_multiline_blocks(_scrub_pem_blocks(value))
    cleaned = redact_text(cleaned)
    cleaned = EXTRA_TOKEN_RE.sub("[REDACTED]", cleaned)
    cleaned = BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = URI_PASS_RE.sub(r"\1[REDACTED]\3", cleaned)

    def _sub_env(m: re.Match[str]) -> str:
        if not _SECRET_STEM_RE.search(m.group(1)) or _is_safe_placeholder(m.group(3)):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}"

    def _sub_fallback(m: re.Match[str]) -> str:
        return (
            m.group(0)
            if _is_safe_placeholder(m.group(2))
            else f"{m.group(1)}[REDACTED]{m.group(3)}"
        )

    def _sub_req(m: re.Match[str]) -> str:
        val = m.group(2) or m.group(3) or m.group(4) or ""
        return m.group(0) if _is_safe_placeholder(val) else f"{m.group(1)}[REDACTED]"

    def _sub_quoted(m: re.Match[str]) -> str:
        if _is_safe_placeholder(m.group(3)):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}"

    def _sub_unquoted(m: re.Match[str]) -> str:
        return (
            m.group(0)
            if _is_safe_placeholder(m.group(2), unquoted=True)
            else f"{m.group(1)}[REDACTED]"
        )

    cleaned = ENV_DEFAULT_RE.sub(_sub_env, cleaned)
    cleaned = ENV_FALLBACK_RE.sub(_sub_fallback, cleaned)
    cleaned = REQUIREPASS_RE.sub(_sub_req, cleaned)
    cleaned = QUOTED_ASSIGN_RE.sub(_sub_quoted, cleaned)
    return UNQUOTED_ASSIGN_RE.sub(_sub_unquoted, cleaned)


def _scrub_line_pem(line: str, in_pem: bool) -> tuple[str, bool]:
    """Track multiline PEM/PGP state across streamed lines so mid-block windows never leak."""
    if in_pem:
        end_m = _PEM_END_RE.search(line)
        if end_m is None:
            return "# [REDACTED PRIVATE KEY]", True
        tail, in_pem = _scrub_line_pem(line[end_m.end() :], False)
        return f"# [REDACTED PRIVATE KEY]{tail}", in_pem
    if not _PEM_BEGIN_RE.search(line):
        return line, False
    last_begin = list(_PEM_BEGIN_RE.finditer(line))[-1]
    closed = _PEM_END_RE.search(line, last_begin.end()) is not None
    return PEM_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", line), not closed


def _scrub_pending_rhs(line: str) -> str:
    m = _LEADING_QUOTED_RE.match(line)
    if m and not _is_safe_placeholder(m.group(3)):
        return f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}{line[m.end() :]}"
    return line


def _advance_env_call_state(line: str, state: dict[str, Any], is_long: bool) -> str | None:
    stage = state["env_stage"]
    if not stage:
        return None
    if ")" in line:
        state["env_stage"] = 0
    if stage == 1 and not is_long:
        if "," in line and _SECRET_STEM_RE.search(line):
            state["env_stage"] = 2 if ")" not in line else 0
        return line
    if stage == 2:
        state["env_stage"] = 0 if ")" in line else 2
        return "# [REDACTED]" if is_long else _scrub_pending_rhs(line)
    return line


def _open_multiline_block(line: str, state: dict[str, Any], is_long: bool) -> str:
    if _YAML_BLOCK_HDR_RE.match(line):
        state["yaml_indent"] = len(line) - len(line.lstrip(" \t"))
        return line
    if '"""' in line or "'''" in line:
        open_m = _TRIPLE_OPEN_RE.search(line)
        if open_m and open_m.group(1) not in line[open_m.end() :]:
            state["triple_q"] = open_m.group(1)
            return "# [REDACTED]" if is_long else scrub_secret_text(line)
    if not is_long and _ENV_OPEN_RE.search(line) and _SECRET_STEM_RE.search(line):
        state["env_stage"] = 1
    elif not is_long and _PENDING_ASSIGN_RE.match(line):
        state["pending_assign"] = True
    return line


def _scrub_stream_line(line: str, state: dict[str, Any], *, is_long: bool = False) -> str:
    """Advance multiline PEM, triple-quote, YAML block, env-call, and assign state across 1 line."""
    if state["in_pem"] or _PEM_BEGIN_RE.search(line):
        pem_line, state["in_pem"] = _scrub_line_pem(line, state["in_pem"])
        state["pending_assign"], state["env_stage"] = False, 0
        return pem_line
    if state["triple_q"]:
        if state["triple_q"] in line:
            state["triple_q"] = ""
        return "# [REDACTED]"
    if state["yaml_indent"] is not None:
        stripped = line.lstrip(" \t")
        if not stripped:
            return ""
        if len(line) - len(stripped) > state["yaml_indent"]:
            return "# [REDACTED]"
        state["yaml_indent"] = None
    if (env_res := _advance_env_call_state(line, state, is_long)) is not None:
        return env_res
    if state["pending_assign"] and line.strip():
        state["pending_assign"] = False
        if not is_long and not _PENDING_ASSIGN_RE.match(line):
            return _scrub_pending_rhs(line)
    return _open_multiline_block(line, state, is_long)


def _scrub_list_with_state(items: list[Any]) -> list[Any]:
    state = new_stream_state()
    out: list[Any] = []
    for item in items:
        if isinstance(item, str):
            out.append(scrub_secret_text(_scrub_stream_line(item, state)))
        else:
            state = new_stream_state()
            out.append(scrub_report_secrets(item))
    return out


def scrub_report_secrets(obj: Any) -> Any:
    """Recursively scrub secrets across strings, stateful string lists, and dicts."""
    if isinstance(obj, str):
        return scrub_secret_text(obj)
    if isinstance(obj, list):
        return _scrub_list_with_state(obj)
    if isinstance(obj, dict):
        return {scrub_secret_text(str(k)): scrub_report_secrets(v) for k, v in obj.items()}
    return obj
