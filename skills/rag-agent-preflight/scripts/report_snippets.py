"""Read-only `--project` path shield and bounded byte-streaming snippet extractor.

Enforces:
1. Extension allowlist, dot-dir/SKIP_DIRS blocking (case-insensitive on Windows),
   trailing-dot/space/colon/NTFS-ADS rejection, and symlink/junction traversal
   denial before opening any file.
2. Regular-file `lstat` + `O_NOFOLLOW` + `fstat` + `os.path.samestat` identity
   check and strict raw-byte ceiling (`MAX_SNIPPET_FILE_BYTES`) independent of
   Stage-1 `walker.MAX_FILE_BYTES`.
3. Per-line length cap (`MAX_SNIPPET_LINE_CHARS`), stateful multiline PEM/PGP,
   triple-quote, and YAML block-scalar redaction, plus R07 credential suppression.
"""

from __future__ import annotations

import codecs
import io
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from prescan import is_inside_directory
from report_security import (
    _LINE_SPLIT_RE,
    _PEM_BEGIN_RE,
    _scrub_line_pem,
    _scrub_list_with_state,
    _scrub_stream_line,
    safe_nonneg_int,
    scrub_secret_text,
)
from rules_sinks import scan_secrets_r07
from walker import CODE_EXTENSIONS, CONFIG_SCAN_EXTENSIONS, SKIP_DIRS, _is_link, is_sensitive_file

_SNIPPET_ALLOWED_EXTS = CODE_EXTENSIONS | CONFIG_SCAN_EXTENSIONS
_SKIP_DIRS_LOWER = frozenset(d.lower() for d in SKIP_DIRS)
MAX_SNIPPET_FILE_BYTES = 8 * 1024 * 1024
MAX_SNIPPET_LINE_CHARS = 2048
_STREAM_CHUNK_BYTES = 65536


class _StreamCapExceeded(Exception):
    """Internal signal raised when raw streamed bytes exceed MAX_SNIPPET_FILE_BYTES."""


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
        if (part.lower() in _SKIP_DIRS_LOWER) if os.name == "nt" else (part in SKIP_DIRS):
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


def r07_redacted_snippet(line: int) -> dict[str, Any]:
    """Return a non-echoing placeholder snippet for R07 credential findings."""
    ln = max(1, line)
    return {
        "start_line": ln,
        "hit_line": ln,
        "lines": [f"# [Line {ln} redacted: R07 credential hit — inspect locally]"],
    }


def normalize_snippet(raw_snippet: Any, rule_id: str, line_num: int) -> dict[str, Any] | str | None:
    """Validate supplied snippet shape, scrub multiline secrets, and suppress R07 evidence."""
    if rule_id == "R07":
        return r07_redacted_snippet(line_num)
    if isinstance(raw_snippet, dict):
        raw_lines = raw_snippet.get("lines")
        if isinstance(raw_lines, list) and raw_lines:
            start = max(1, safe_nonneg_int(raw_snippet.get("start_line"), 1))
            hit = safe_nonneg_int(raw_snippet.get("hit_line"), 0)
            scrubbed = _scrub_list_with_state([str(x) for x in raw_lines])
            return {"start_line": start, "hit_line": hit or -1, "lines": scrubbed}
        return None
    if isinstance(raw_snippet, str) and raw_snippet.strip():
        return scrub_secret_text(raw_snippet.strip("\n"))
    return None


def _open_bounded_file(target: Path) -> io.BufferedReader | None:
    """Open regular file without symlinks, verify samestat identity, and cap file size."""
    try:
        st = os.lstat(target)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SNIPPET_FILE_BYTES:
            return None
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags)
    except OSError:
        return None
    try:
        fst = os.fstat(fd)
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_size > MAX_SNIPPET_FILE_BYTES
            or not os.path.samestat(st, fst)
        ):
            os.close(fd)
            return None
        return os.fdopen(fd, "rb")
    except OSError:
        os.close(fd)
        return None


def _iter_bounded_lines(raw_fh: io.BufferedReader, max_bytes: int) -> Iterator[str]:
    """Stream universal-newline lines while enforcing a strict raw byte ceiling."""
    decoder = codecs.getincrementaldecoder("utf-8-sig")("ignore")
    bytes_read, buf, pending_cr = 0, "", False
    while True:
        chunk = raw_fh.read(min(_STREAM_CHUNK_BYTES, max_bytes - bytes_read + 1))
        if not chunk:
            break
        bytes_read += len(chunk)
        if bytes_read > max_bytes:
            raise _StreamCapExceeded
        text = decoder.decode(chunk, False)
        if pending_cr:
            pending_cr = False
            text = text[1:] if text.startswith("\n") else text
        yield_cr = text.endswith("\r")
        if yield_cr:
            pending_cr, text = True, text[:-1]
        parts = _LINE_SPLIT_RE.split(buf + text)
        buf = parts.pop()
        yield from parts
        if yield_cr:
            yield buf
            buf = ""
    tail = decoder.decode(b"", True)
    if pending_cr and tail.startswith("\n"):
        tail = tail[1:]
    if buf + tail:
        yield from _LINE_SPLIT_RE.split(buf + tail)


def _stream_snippet_window(
    raw_fh: io.BufferedReader, rel_file: str, line: int, context: int
) -> dict[str, Any] | None:
    ctx = max(0, context)
    start, end = max(1, line - ctx), line + ctx
    out_lines: list[str] = []
    state: dict[str, Any] = {"in_pem": False, "yaml_indent": None, "triple_q": ""}
    last_idx = 0
    try:
        for idx, raw_line in enumerate(_iter_bounded_lines(raw_fh, MAX_SNIPPET_FILE_BYTES), 1):
            last_idx = idx
            if len(raw_line) > MAX_SNIPPET_LINE_CHARS:
                if _PEM_BEGIN_RE.search(raw_line) or state["in_pem"]:
                    _, state["in_pem"] = _scrub_line_pem(raw_line, state["in_pem"])
                if idx >= start:
                    out_lines.append(f"# [Line {idx} omitted: exceeds snippet length limit]")
            else:
                staged = _scrub_stream_line(raw_line, state)
                if idx >= start:
                    out_lines.append(
                        f"# [Line {idx} redacted: suspected credential]"
                        if scan_secrets_r07(raw_line, rel_file)
                        else scrub_secret_text(staged)
                    )
            if idx >= end:
                break
    except (OSError, _StreamCapExceeded):
        return None
    return {"start_line": start, "hit_line": line, "lines": out_lines} if last_idx >= line else None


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
    raw_fh = _open_bounded_file(target)
    if raw_fh is None:
        return None
    with raw_fh:
        return _stream_snippet_window(raw_fh, rel_file, line, context)
