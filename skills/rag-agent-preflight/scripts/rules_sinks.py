"""Tier A secret scanner (R07) and Tier B candidate sink locators (stdlib only).

Tier B rules NEVER auto-convict: they emit exact `file:line` candidate locations
plus local hints so the host coding agent can inspect cross-file callers,
middleware, RLS policies, and gateway guards to eliminate false positives.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from rules_ast import VECTOR_OBJ_TOKENS, call_name

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("api_key_literal", re.compile(r"""["'](sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,})["']""")),
    (
        "cloud_ak_literal",
        re.compile(
            r"""["']((?:LTAI[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|"""
            r"""ghp_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,}))["']"""
        ),
    ),
    (
        "db_uri_password",
        re.compile(
            r"""(?:postgres(?:ql)?|mysql|mongodb|redis)(?:\+[A-Za-z0-9_-]+)?://"""
            r"""[^:\s"'<>]*:([^@\s"'<>{}$]{4,})@""",
            re.IGNORECASE,
        ),
    ),
    (
        "hardcoded_secret_assign",
        re.compile(
            r"""["']?[A-Za-z0-9_]*(?:api_key|secret_key|access_key|app_secret|db_password|"""
            r"""jwt_secret|private_key|auth_token|password)["']?\s*[:=]\s*"""
            r"""["']([\x21\x23\x25\x26\x28-\x7a\x7c\x7e]{10,})["']""",
            re.IGNORECASE,
        ),
    ),
]

ALL_CAPS_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
PLACEHOLDER_WORDS: tuple[str, ...] = tuple(
    "your- your_ example placeholder changeme replace-me dummy xxxxxx 00000000 test-only".split()
)
VECTOR_QUERY_METHODS: frozenset[str] = frozenset(
    "query search similarity_search similarity_search_with_score "
    "asimilarity_search hybrid_search".split()
)
ACL_FILTER_KWARGS: frozenset[str] = frozenset(
    "where filter expr query_filter metadata_filter namespace tenant".split()
)
RAG_CONTEXT_TOKENS: frozenset[str] = frozenset(
    "documents chunks context retrieved snippets passages".split()
)
WRITE_SQL_RE = re.compile(
    r"\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE)\b",
    re.IGNORECASE,
)
HITL_GUARD_TOKENS: tuple[str, ...] = tuple(
    "interrupt confirm approve approval human_in_the_loop idempotency".split()
)
LLM_CALL_SUFFIXES: tuple[str, ...] = tuple(
    "completions.create responses.create messages.create "
    "litellm.completion litellm.acompletion".split()
)
LLM_CTOR_NAMES: frozenset[str] = frozenset(
    {"ChatOpenAI", "ChatAnthropic", "ChatGoogleGenerativeAI"}
)
MAX_TOKEN_KWARGS: frozenset[str] = frozenset(
    {"max_tokens", "max_completion_tokens", "max_output_tokens"}
)
RAW_HTTP_CALLS: frozenset[str] = frozenset(
    "requests.get requests.post requests.put requests.delete requests.patch requests.request "
    "httpx.get httpx.post httpx.put httpx.delete httpx.patch httpx.request "
    "httpx.Client httpx.AsyncClient".split()
)
SSE_GUARD_TOKENS: tuple[str, ...] = ("is_disconnected", "CancelledError", "GeneratorExit")


def _lc_secrets_lines(text: str) -> set[int]:
    lines: set[int] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return lines
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "lc_secrets":
            end = getattr(node, "end_lineno", node.lineno) or node.lineno
            lines.update(range(node.lineno, end + 1))
    return lines


def _is_ignored_secret(kind: str, captured: str) -> bool:
    lowered = captured.lower()
    if kind == "hardcoded_secret_assign":
        if ALL_CAPS_ENV_RE.match(captured) and not captured.startswith(("AKIA", "LTAI")):
            return True
        return any(word in lowered for word in PLACEHOLDER_WORDS)
    return kind == "db_uri_password" and lowered in {
        "password",
        "pass",
        "pwd",
        "secret",
        "changeme",
    }


def scan_secrets_r07(text: str, rel_path: str, is_python: bool) -> list[dict[str, Any]]:
    """Detect hardcoded credentials (R07) while NEVER echoing raw secret text."""
    excluded = _lc_secrets_lines(text) if is_python else set()
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")) or lineno in excluded:
            continue
        for kind, pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            captured = match.group(1) if match.lastindex else ""
            if _is_ignored_secret(kind, captured):
                continue
            hits.append(
                {
                    "file": rel_path,
                    "line": lineno,
                    "kind": kind,
                    "note": "Suspected hardcoded credential (redacted; raw value never echoed)",
                }
            )
            break
    return hits


def _full_attr_chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_tool_decorator(dec: ast.AST) -> bool:
    if isinstance(dec, ast.Name):
        return dec.id in {"tool", "function_tool"}
    if isinstance(dec, ast.Attribute):
        return dec.attr in {"tool", "function_tool"}
    return isinstance(dec, ast.Call) and _is_tool_decorator(dec.func)


def _inspect_fn_sinks(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, rel: str, sinks: dict[str, list[dict[str, Any]]]
) -> None:
    names = {n.id.lower() for n in ast.walk(fn) if isinstance(n, ast.Name)}
    strings = [
        n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
    chains = [_full_attr_chain(c.func) for c in calls]

    has_llm = any(
        ch.endswith(LLM_CALL_SUFFIXES) or call_name(c) in LLM_CTOR_NAMES
        for c, ch in zip(calls, chains, strict=False)
    )
    if has_llm and bool(names & RAG_CONTEXT_TOKENS):
        sinks["R02"].append(
            {
                "file": rel,
                "line": fn.lineno,
                "symbol": fn.name,
                "note": "RAG prompt assembly + LLM call (verify refusal gate & citations)",
            }
        )

    if any(_is_tool_decorator(dec) for dec in fn.decorator_list):
        has_write = any(WRITE_SQL_RE.search(s) for s in strings) or any(
            ch.endswith((".post", ".put", ".patch", ".delete", ".unlink", ".write_text"))
            for ch in chains
        )
        has_hitl = any(tok in nm for nm in names for tok in HITL_GUARD_TOKENS)
        sinks["R06"].append(
            {
                "file": rel,
                "line": fn.lineno,
                "symbol": fn.name,
                "has_write_hint": has_write,
                "has_local_hitl_hint": has_hitl,
                "note": "Agent tool entrypoint (verify HITL approval & idempotency)",
            }
        )


def _inspect_call_sinks(
    node: ast.Call, rel: str, fn_snippet: str, sinks: dict[str, list[dict[str, Any]]]
) -> None:
    cname = call_name(node)
    chain = _full_attr_chain(node.func)

    if isinstance(node.func, ast.Attribute) and node.func.attr in VECTOR_QUERY_METHODS:
        recv = _full_attr_chain(node.func.value).lower()
        if any(tok in recv for tok in VECTOR_OBJ_TOKENS) or "retriever" in recv:
            has_filter = any(kw.arg in ACL_FILTER_KWARGS for kw in node.keywords)
            sinks["R01"].append(
                {
                    "file": rel,
                    "line": node.lineno,
                    "call": chain,
                    "has_local_filter_kwarg": has_filter,
                    "note": "Vector query site (trace upstream tenant/ACL filter or RLS)",
                }
            )

    if cname in {"StructuredTool", "FunctionTool"} or cname.endswith(".bind_tools"):
        sinks["R06"].append(
            {
                "file": rel,
                "line": node.lineno,
                "symbol": cname,
                "has_write_hint": False,
                "has_local_hitl_hint": False,
                "note": "Tool binding/registration site (audit write governance)",
            }
        )

    if chain.endswith(LLM_CALL_SUFFIXES) or cname in LLM_CTOR_NAMES:
        sinks["R11"].append(
            {
                "file": rel,
                "line": node.lineno,
                "call": chain or cname,
                "has_max_tokens_arg": any(kw.arg in MAX_TOKEN_KWARGS for kw in node.keywords),
                "note": "LLM call site (verify app/gateway budget circuit breaker)",
            }
        )

    _check_stream_and_http_sinks(node, cname, rel, fn_snippet, sinks)


def _check_stream_and_http_sinks(
    node: ast.Call, cname: str, rel: str, fn_snippet: str, sinks: dict[str, list[dict[str, Any]]]
) -> None:
    if cname in {"StreamingResponse", "EventSourceResponse"} or cname.endswith(
        (".astream_events", ".astream")
    ):
        has_guard = any(t in fn_snippet for t in SSE_GUARD_TOKENS) or "finally:" in fn_snippet
        sinks["R15"].append(
            {
                "file": rel,
                "line": node.lineno,
                "call": cname,
                "has_local_disconnect_guard": has_guard,
                "note": "Streaming/SSE endpoint (verify upstream cancel & mid-stream revoke)",
            }
        )

    if cname in RAW_HTTP_CALLS and not any(
        kw.arg in {"timeout", "request_timeout", None} for kw in node.keywords
    ):
        sinks["R16"].append(
            {"file": rel, "line": node.lineno, "call": cname, "note": f"{cname}() missing timeout"}
        )


def analyze_python_tier_b_sinks(text: str, rel_path: str) -> dict[str, list[dict[str, Any]]]:
    """Locate Tier B candidate sinks in a Python file for host-agent verification."""
    sinks: dict[str, list[dict[str, Any]]] = {
        k: [] for k in ("R01", "R02", "R06", "R11", "R15", "R16")
    }
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return sinks

    lines = text.splitlines()
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    # Visit innermost (shortest-span) functions first so nested calls are inspected once.
    funcs.sort(key=lambda fn: (getattr(fn, "end_lineno", fn.lineno) or fn.lineno) - fn.lineno)
    seen_calls: set[int] = set()
    for fn in funcs:
        _inspect_fn_sinks(fn, rel_path, sinks)
        start = max(0, fn.lineno - 1)
        end = min(len(lines), getattr(fn, "end_lineno", fn.lineno) or fn.lineno)
        snippet = "\n".join(lines[start:end])
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Call) and id(sub) not in seen_calls:
                seen_calls.add(id(sub))
                _inspect_call_sinks(sub, rel_path, snippet, sinks)

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call) and id(sub) not in seen_calls:
                seen_calls.add(id(sub))
                _inspect_call_sinks(sub, rel_path, "", sinks)
    return sinks


def scan_js_ts_candidates(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Lightweight regex-only candidate locator for JS/TS AI files (no AST parser)."""
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "text/event-stream" in line or "EventSource" in line:
            hits.append({"file": rel_path, "line": lineno, "kind": "sse_stream"})
        elif "streamText(" in line or "generateText(" in line:
            hits.append({"file": rel_path, "line": lineno, "kind": "vercel_ai_sdk_call"})
        if len(hits) >= 6:
            break
    return hits
