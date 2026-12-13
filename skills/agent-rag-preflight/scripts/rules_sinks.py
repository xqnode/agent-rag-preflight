"""Tier A secret scanner (R07), redaction scrubber, and Tier B sink locators (stdlib only).

R07 runs in linear O(N) time with anchored key boundaries and supports AnnAssign,
multiple credentials per line, and safe ALL_CAPS env-var exemption. Tier B rules
NEVER auto-convict; they emit exact `file:line` candidates with AST-verified hints.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from ast_helpers import (
    call_name,
    compiled_regex_names,
    full_attr_chain,
    has_finally_close_guard,
    is_vector_receiver,
    walk_local,
    with_managed_call_ids,
)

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
            r"""[^:\s"'<>]*:([^@\s"'<>{}]{4,})@""",
            re.IGNORECASE,
        ),
    ),
    (
        "hardcoded_secret_assign",
        re.compile(
            r"""(?<![A-Za-z0-9_])["']?[A-Za-z0-9_]{0,40}(?:api_key|secret_key|access_key|"""
            r"""app_secret|db_password|jwt_secret|private_key|auth_token|password)["']?"""
            r"""(?:[ \t]*:[ \t]*[A-Za-z_][A-Za-z0-9_\[\]|.]{0,31}"""
            r"""(?:[ \t]*\|[ \t]*[A-Za-z_][A-Za-z0-9_\[\]|.]{0,31})?)?[ \t]*[:=][ \t]*"""
            r"""["']([\x21\x23-\x7e]{10,})["']""",
            re.IGNORECASE,
        ),
    ),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
]
REDACT_TOKEN_RE = re.compile(
    r"(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|LTAI[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|"
    r"ghp_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,}|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
)
REDACT_DB_PASS_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mongodb|redis)(?:\+[A-Za-z0-9_-]+)?://[^:\s\"'<>]*:)([^@\s\"'<>{}]{4,})(@)",
    re.IGNORECASE,
)

ALL_CAPS_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
ENV_INTERP_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")
PLACEHOLDER_WORDS = (
    "your- your_ example placeholder changeme replace-me dummy xxxxxx 00000000 test-only".split()
)
HIGH_SIGNAL_VECTOR_METHODS = frozenset(
    "similarity_search similarity_search_with_score asimilarity_search "
    "hybrid_search query_points".split()
)
GENERIC_VECTOR_METHODS = frozenset({"query", "search"})
ACL_FILTER_KWARGS = frozenset(
    "where filter expr query_filter metadata_filter namespace tenant".split()
)
RAG_CONTEXT_TOKENS = frozenset("documents docs chunks context retrieved snippets passages".split())
WRITE_SQL_RE = re.compile(
    r"\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE)\b",
    re.IGNORECASE,
)
HITL_GUARD_TOKENS = "interrupt confirm approve approval human_in_the_loop idempotency".split()
LLM_CALL_SUFFIXES = tuple(
    "completions.create responses.create messages.create "
    "litellm.completion litellm.acompletion".split()
)
LLM_CTOR_NAMES = frozenset({"ChatOpenAI", "ChatAnthropic", "ChatGoogleGenerativeAI"})
MAX_TOKEN_KWARGS = frozenset({"max_tokens", "max_completion_tokens", "max_output_tokens"})
RAW_HTTP_CALLS = frozenset(
    "requests.get requests.post requests.put requests.delete requests.patch requests.request "
    "httpx.get httpx.post httpx.put httpx.delete httpx.patch httpx.request "
    "httpx.Client httpx.AsyncClient".split()
)
HTTP_STREAM_METHODS = frozenset("get post put delete patch request send".split())
HTTP_CLIENT_HINTS = ("requests", "httpx", "session", "client", "http")
SERVER_STREAM_SUFFIXES = tuple(
    "StreamingResponse EventSourceResponse StreamResponse .astream_events .astream".split()
)


def redact_text(value: str) -> str:
    """Scrub provider secret patterns and DB URI passwords from any output string."""
    cleaned = REDACT_TOKEN_RE.sub("[REDACTED]", value)
    return REDACT_DB_PASS_RE.sub(r"\1[REDACTED]\3", cleaned)


def redact_obj(obj: Any) -> Any:
    """Recursively redact secret-like tokens in all strings of a JSON-ready structure."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    return obj


def _is_ignored_secret(kind: str, captured: str) -> bool:
    if ENV_INTERP_RE.match(captured):
        return True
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


def scan_secrets_r07(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Detect hardcoded credentials (R07) in O(N) time while NEVER echoing raw values."""
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for kind, pattern in SECRET_PATTERNS:
            matched = False
            for m in pattern.finditer(line):
                if _is_ignored_secret(kind, m.group(1) if m.lastindex else ""):
                    continue
                hits.append(
                    {
                        "file": rel_path,
                        "line": lineno,
                        "kind": kind,
                        "note": "Suspected credential (redacted)",
                    }
                )
                matched = True
                break
            if matched:
                break
    return hits


def _is_tool_decorator(dec: ast.AST) -> bool:
    if isinstance(dec, ast.Name):
        return dec.id in {"tool", "function_tool"}
    if isinstance(dec, ast.Attribute):
        return dec.attr in {"tool", "function_tool"}
    return isinstance(dec, ast.Call) and _is_tool_decorator(dec.func)


def _has_ast_disconnect_guard(fn: ast.AST) -> bool:
    """Inspect AST (excluding docstrings/comments) for real SSE disconnect/cancel handling."""
    for sub in ast.walk(fn):
        if isinstance(sub, ast.Attribute) and sub.attr == "is_disconnected":
            return True
        if isinstance(sub, ast.ExceptHandler) and sub.type is not None:
            ht = ast.unparse(sub.type)
            if "CancelledError" in ht or "GeneratorExit" in ht:
                return True
    return False


def _is_client_http_stream(node: ast.Call, cname: str, attr: str) -> bool:
    """Detect raw client HTTP streaming calls (requests/httpx stream=True or .stream())."""
    recv = full_attr_chain(node.func.value).lower() if isinstance(node.func, ast.Attribute) else ""
    if cname not in RAW_HTTP_CALLS and not any(tok in recv for tok in HTTP_CLIENT_HINTS):
        return False
    if attr == "stream":
        return True
    if attr not in HTTP_STREAM_METHODS:
        return False
    kw = next((k for k in node.keywords if k.arg == "stream"), None)
    if kw is None:
        return False
    return not (isinstance(kw.value, ast.Constant) and kw.value.value in (False, None))


def _emit(sinks: dict[str, list[dict[str, Any]]], rid: str, **item: Any) -> None:
    sinks[rid].append(item)


def _inspect_fn_sinks(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, rel: str, sinks: dict[str, list[dict[str, Any]]]
) -> None:
    local_nodes = list(walk_local(fn))
    names = {n.id.lower() for n in local_nodes if isinstance(n, ast.Name)}
    strings = [
        n.value for n in local_nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]
    calls = [n for n in local_nodes if isinstance(n, ast.Call)]
    chains = [full_attr_chain(c.func) for c in calls]
    if bool(names & RAG_CONTEXT_TOKENS) and any(
        ch.endswith(LLM_CALL_SUFFIXES) or call_name(c) in LLM_CTOR_NAMES
        for c, ch in zip(calls, chains, strict=False)
    ):
        _emit(
            sinks,
            "R02",
            file=rel,
            line=fn.lineno,
            symbol=fn.name,
            note="RAG prompt assembly + LLM call (verify refusal gate & citations)",
        )
    if any(_is_tool_decorator(dec) for dec in fn.decorator_list):
        has_write = any(WRITE_SQL_RE.search(s) for s in strings) or any(
            ch.endswith((".post", ".put", ".patch", ".delete", ".unlink", ".write_text"))
            for ch in chains
        )
        has_hitl = any(tok in nm for nm in names for tok in HITL_GUARD_TOKENS)
        _emit(
            sinks,
            "R06",
            file=rel,
            line=fn.lineno,
            symbol=fn.name,
            has_write_hint=has_write,
            has_local_hitl_hint=has_hitl,
            note="Agent tool entrypoint (verify HITL approval & idempotency)",
        )


def _inspect_stream_and_http_sinks(
    node: ast.Call,
    rel: str,
    sig: tuple[str, str, str],
    guards: tuple[bool, bool, set[int]],
    sinks: dict[str, list[dict[str, Any]]],
) -> None:
    cname, chain, attr = sig
    has_disc, has_close, with_ids = guards
    if chain.endswith(SERVER_STREAM_SUFFIXES):
        _emit(
            sinks,
            "R15",
            file=rel,
            line=node.lineno,
            call=chain or cname,
            has_local_disconnect_guard=has_disc,
            note="Streaming/SSE endpoint (verify upstream cancel & mid-stream revoke)",
        )
    elif id(node) not in with_ids and _is_client_http_stream(node, cname, attr):
        _emit(
            sinks,
            "R15",
            file=rel,
            line=node.lineno,
            call=chain or cname,
            has_local_disconnect_guard=has_close or has_disc,
            note="Client HTTP stream outside 'with' (verify finally close() on all exits)",
        )
    if cname in RAW_HTTP_CALLS:
        tm_kw = next((kw for kw in node.keywords if kw.arg in {"timeout", "request_timeout"}), None)
        has_star = any(kw.arg is None for kw in node.keywords)
        is_none = (
            tm_kw is not None
            and isinstance(tm_kw.value, ast.Constant)
            and tm_kw.value.value is None
        )
        if (tm_kw is None and not has_star) or is_none:
            _emit(
                sinks,
                "R16",
                file=rel,
                line=node.lineno,
                call=cname,
                note=f"{cname}() missing timeout",
            )


def _inspect_call_sinks(
    node: ast.Call,
    rel: str,
    guards: tuple[bool, bool, set[int]],
    sinks: dict[str, list[dict[str, Any]]],
    regex_names: set[str],
) -> None:
    cname, chain = call_name(node), full_attr_chain(node.func)
    attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    recv = full_attr_chain(node.func.value) if isinstance(node.func, ast.Attribute) else ""
    if attr in HIGH_SIGNAL_VECTOR_METHODS or (
        attr in GENERIC_VECTOR_METHODS and is_vector_receiver(recv, regex_names)
    ):
        _emit(
            sinks,
            "R01",
            file=rel,
            line=node.lineno,
            call=chain or cname,
            has_local_filter_kwarg=any(kw.arg in ACL_FILTER_KWARGS for kw in node.keywords),
            note="Vector query site (trace upstream tenant/ACL filter or RLS)",
        )
    if cname in {"StructuredTool", "FunctionTool"} or chain.endswith(
        (".bind_tools", "StructuredTool.from_function", "FunctionTool.from_defaults")
    ):
        _emit(
            sinks,
            "R06",
            file=rel,
            line=node.lineno,
            symbol=chain or cname,
            has_write_hint=False,
            has_local_hitl_hint=False,
            note="Tool binding/registration site (audit write governance)",
        )
    if chain.endswith(LLM_CALL_SUFFIXES) or cname in LLM_CTOR_NAMES:
        _emit(
            sinks,
            "R11",
            file=rel,
            line=node.lineno,
            call=chain or cname,
            has_max_tokens_arg=any(kw.arg in MAX_TOKEN_KWARGS for kw in node.keywords),
            note="LLM call site (verify app/gateway budget circuit breaker)",
        )
    _inspect_stream_and_http_sinks(node, rel, (cname, chain, attr), guards, sinks)


def analyze_python_tier_b_sinks(tree: ast.Module, rel_path: str) -> dict[str, list[dict[str, Any]]]:
    """Locate Tier B candidate sinks in a pre-parsed Python AST."""
    sinks: dict[str, list[dict[str, Any]]] = {k: [] for k in "R01 R02 R06 R11 R15 R16".split()}
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    funcs.sort(key=lambda fn: (getattr(fn, "end_lineno", fn.lineno) or fn.lineno) - fn.lineno)

    seen_calls: set[int] = set()
    regex_names = compiled_regex_names(tree)
    for fn in funcs:
        _inspect_fn_sinks(fn, rel_path, sinks)
        guards = (
            _has_ast_disconnect_guard(fn),
            has_finally_close_guard(fn),
            with_managed_call_ids(fn),
        )
        for sub in walk_local(fn):
            if isinstance(sub, ast.Call) and id(sub) not in seen_calls:
                seen_calls.add(id(sub))
                _inspect_call_sinks(sub, rel_path, guards, sinks, regex_names)

    # Catch module-level and class-body executable calls not inside any function.
    mod_guards = (False, has_finally_close_guard(tree), with_managed_call_ids(tree))
    for sub in ast.walk(tree):
        if isinstance(sub, ast.Call) and id(sub) not in seen_calls:
            seen_calls.add(id(sub))
            _inspect_call_sinks(sub, rel_path, mod_guards, sinks, regex_names)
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
