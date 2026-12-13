"""Tier A high-confidence Python AST rules for rag-agent-preflight (stdlib only)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, replace
from typing import Any

from ast_helpers import (
    VECTOR_OBJ_TOKENS,
    call_name,
    collect_imports,
    full_attr_chain,
    has_volatile,
    is_dynamic_sql,
    is_empty_mutable,
    is_interpolated,
    is_placeholder_builder,
    joined_all_placeholders,
    resolve_alias,
    walk_local,
)

SYSTEM_PROMPT_NAME_RE = re.compile(
    r"system.*(?:prompt|msg|message|instruction|prefix)|"
    r"(?:prompt|msg|message|instruction|prefix).*system",
    re.IGNORECASE,
)
AI_AGENT_TOKENS = (
    "openai anthropic langchain langgraph llama_index agentscope pydantic_ai "
    "google.genai fastmcp mcp litellm agents"
).split()
WEB_FRAMEWORK_TOKENS = "fastapi flask starlette aiohttp tornado quart sanic".split()
VECTOR_IMPORT_TOKENS = (
    "chromadb faiss milvus pymilvus qdrant pinecone pgvector weaviate vectorstore".split()
)
SPLITTER_CALL_TOKENS = (
    "textsplitter split_text split_documents markdownheadertextsplitter "
    "sentencesplitter tokentextsplitter chunk_text chunk_documents chunker"
).split()
LLM_TOOL_LOOP_METHODS = frozenset(
    "create acreate invoke ainvoke stream astream astream_events generate agenerate "
    "complete acomplete call_tool execute_tool run_agent completion acompletion "
    "post request".split()
)
HTTP_LOOP_CALLS = frozenset(
    "requests.get requests.post requests.put requests.delete requests.request "
    "httpx.get httpx.post httpx.put httpx.delete httpx.request".split()
)
STEP_GUARD_TOKENS = (
    "step steps turn turns iter iters retries retry recursion_limit loop "
    "budget token_limit max_calls attempts limit count"
).split()
STATE_VAR_TOKENS = (
    "session sessions chat_history conversations user_memory agent_memory user_cache".split()
)
GRAPH_RECEIVER_TOKENS = ("graph", "workflow", "agent", "compiled")
JSON_SAFE_EXCS = frozenset({"Exception", "BaseException", "ValueError", "JSONDecodeError"})


@dataclass
class _ModuleCtx:
    rel_path: str
    has_ai: bool
    has_langgraph: bool
    has_web: bool
    has_vector_lib: bool
    aliases: dict[str, str] = field(default_factory=dict)
    findings: dict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: {k: [] for k in "R03 R04 R05 R08 R09 R10 R12 R13 R14".split()}
    )


@dataclass
class _Scope:
    json_try_depth: int = 0
    has_cancelled: bool = False
    tainted_sql: set[str] = field(default_factory=set)
    safe_sql_vars: set[str] = field(default_factory=set)
    placeholders: set[str] = field(default_factory=set)
    volatiles: set[str] = field(default_factory=set)
    whole_reads: set[str] = field(default_factory=set)
    graph_vars: set[str] = field(default_factory=set)
    compiled_graphs: set[str] = field(default_factory=set)
    mem_savers: set[str] = field(default_factory=set)
    has_splitter: bool = False
    in_sys_fn: bool = False


def _add(ctx: _ModuleCtx, rule: str, line: int, note: str) -> None:
    ctx.findings[rule].append({"file": ctx.rel_path, "line": line, "note": note})


def _loop_has_real_guard(node: ast.While) -> bool:
    for sub in walk_local(node):
        if not isinstance(sub, ast.If):
            continue
        if not any(isinstance(n, (ast.Break, ast.Return, ast.Raise)) for n in walk_local(sub)):
            continue
        tokens = {
            (n.id if isinstance(n, ast.Name) else n.attr).lower()
            for n in ast.walk(sub.test)
            if isinstance(n, (ast.Name, ast.Attribute))
        }
        if any(tok in nm for nm in tokens for tok in STEP_GUARD_TOKENS):
            return True
    return False


def _check_while_true(node: ast.While, scope: _Scope, ctx: _ModuleCtx) -> None:
    if not (
        isinstance(node.test, ast.Constant) and node.test.value is True
    ) or _loop_has_real_guard(node):
        return
    has_ai_http = False
    has_sleep = False
    for c in (n for n in walk_local(node) if isinstance(n, ast.Call)):
        res = resolve_alias(call_name(c), ctx.aliases).lower()
        attr = c.func.attr.lower() if isinstance(c.func, ast.Attribute) else res
        has_sleep = has_sleep or res in {"asyncio.sleep", "time.sleep", "sleep"}
        has_ai_http = has_ai_http or attr in LLM_TOOL_LOOP_METHODS or res in HTTP_LOOP_CALLS
    if has_ai_http and not (has_sleep and scope.has_cancelled):
        _add(ctx, "R09", node.lineno, "while True calls LLM/Tool/HTTP without step or budget guard")


def _check_unsafe_exec(node: ast.Call, resolved: str, ctx: _ModuleCtx) -> None:
    if not ctx.has_ai:
        return
    if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
        _add(ctx, "R05", node.lineno, f"Unsandboxed {node.func.id}() inside AI/tool module")
    elif resolved == "os.system":
        _add(ctx, "R05", node.lineno, "os.system() inside AI/tool module")
    elif resolved.startswith("subprocess.") and any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    ):
        _add(ctx, "R05", node.lineno, f"{resolved}(..., shell=True) inside AI/tool module")


def _check_graph_compile(node: ast.Call, scope: _Scope, ctx: _ModuleCtx) -> None:
    if not (
        isinstance(node.func, ast.Attribute) and node.func.attr == "compile" and ctx.has_langgraph
    ):
        return
    val = node.func.value
    is_g = (
        isinstance(val, ast.Call)
        and resolve_alias(call_name(val), ctx.aliases).endswith("StateGraph")
    ) or (isinstance(val, ast.Name) and (val.id in scope.graph_vars or "graph" in val.id.lower()))
    if not is_g or any(kw.arg is None for kw in node.keywords):
        return
    cp = next((kw for kw in node.keywords if kw.arg == "checkpointer"), None)
    if cp is None or (isinstance(cp.value, ast.Constant) and cp.value.value is None):
        _add(ctx, "R13", node.lineno, "StateGraph.compile() missing persistent checkpointer")
    elif (
        isinstance(cp.value, ast.Call)
        and resolve_alias(call_name(cp.value), ctx.aliases).endswith("MemorySaver")
    ) or (isinstance(cp.value, ast.Name) and cp.value.id in scope.mem_savers):
        _add(ctx, "R13", node.lineno, "StateGraph.compile() uses MemorySaver in production module")


def _check_graph_limits(node: ast.Call, resolved: str, scope: _Scope, ctx: _ModuleCtx) -> None:
    if resolved.endswith("AgentExecutor"):
        mi = next((kw for kw in node.keywords if kw.arg == "max_iterations"), None)
        if mi is not None and isinstance(mi.value, ast.Constant) and mi.value.value is None:
            _add(ctx, "R10", node.lineno, "AgentExecutor explicitly disables max_iterations=None")
        return
    if not (
        isinstance(node.func, ast.Attribute) and node.func.attr in {"invoke", "ainvoke", "astream"}
    ):
        return
    recv = full_attr_chain(node.func.value).rsplit(".", 1)[-1]
    if not (recv in scope.compiled_graphs or any(t in recv.lower() for t in GRAPH_RECEIVER_TOKENS)):
        return
    if any(kw.arg is None for kw in node.keywords):
        return
    cfg_kw = next((kw for kw in node.keywords if kw.arg == "config"), None)
    cfg = cfg_kw.value if cfg_kw is not None else (node.args[1] if len(node.args) >= 2 else None)
    lacks = cfg is None or (
        isinstance(cfg, ast.Dict)
        and None not in cfg.keys
        and "recursion_limit" not in {k.value for k in cfg.keys if isinstance(k, ast.Constant)}
    )
    if lacks:
        _add(ctx, "R10", node.lineno, f"{call_name(node)}() invoked without config recursion_limit")


def _check_r03_vector_add(
    node: ast.Call, cname: str, attr: str, scope: _Scope, ctx: _ModuleCtx
) -> None:
    if scope.has_splitter:
        return
    is_vec = (
        attr in {"upsert", "from_documents", "add_documents"}
        and (ctx.has_vector_lib or any(t in cname.lower() for t in VECTOR_OBJ_TOKENS))
    ) or (
        attr == "add"
        and (
            any(kw.arg in {"documents", "embeddings", "metadatas"} for kw in node.keywords)
            or (ctx.has_vector_lib and any(t in cname.lower() for t in VECTOR_OBJ_TOKENS))
        )
    )
    if not is_vec:
        return
    args = [*node.args, *(kw.value for kw in node.keywords)]
    uses_whole = any(
        (isinstance(s, ast.Name) and s.id in scope.whole_reads)
        or (
            isinstance(s, ast.Call)
            and isinstance(s.func, ast.Attribute)
            and s.func.attr in {"read_text", "read"}
        )
        for arg in args
        for s in ast.walk(arg)
    )
    if uses_whole:
        _add(ctx, "R03", node.lineno, "Whole-file read upserted into vector store without chunker")


def _inspect_call(node: ast.Call, scope: _Scope, ctx: _ModuleCtx) -> None:
    cname = call_name(node)
    resolved = resolve_alias(cname, ctx.aliases)
    attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if any(tok in cname.lower() for tok in SPLITTER_CALL_TOKENS):
        scope.has_splitter = True
    if resolved == "json.loads" and scope.json_try_depth == 0:
        _add(ctx, "R12", node.lineno, "Bare json.loads() outside try/except")
    if (
        attr in {"execute", "executemany"} or resolved.endswith(".text") or cname == "text"
    ) and node.args:
        sql_arg = node.args[0]
        has_p = len(node.args) >= 2 or any(kw.arg == "params" for kw in node.keywords)
        safe_ph = has_p and (
            (
                isinstance(sql_arg, ast.JoinedStr)
                and joined_all_placeholders(sql_arg, scope.placeholders)
            )
            or (isinstance(sql_arg, ast.Name) and sql_arg.id in scope.safe_sql_vars)
        )
        if is_dynamic_sql(sql_arg, scope.tainted_sql) and not safe_ph:
            _add(ctx, "R04", node.lineno, "Unparameterized dynamic SQL interpolation")
    _check_unsafe_exec(node, resolved, ctx)
    _check_graph_limits(node, resolved, scope, ctx)
    _check_graph_compile(node, scope, ctx)
    _check_r03_vector_add(node, cname, attr, scope, ctx)


def _track_call_binding(var: str, value: ast.Call, scope: _Scope, ctx: _ModuleCtx) -> None:
    res = resolve_alias(call_name(value), ctx.aliases)
    attr = value.func.attr if isinstance(value.func, ast.Attribute) else ""
    if attr in {"read_text", "read"}:
        scope.whole_reads.add(var)
    if res.endswith("StateGraph"):
        scope.graph_vars.add(var)
    elif attr == "compile" and ctx.has_langgraph:
        scope.compiled_graphs.add(var)
    elif res.endswith("MemorySaver"):
        scope.mem_savers.add(var)


def _track_assignment(
    var: str, value: ast.AST, lineno: int, scope: _Scope, ctx: _ModuleCtx
) -> None:
    for s in (
        scope.tainted_sql,
        scope.safe_sql_vars,
        scope.placeholders,
        scope.volatiles,
        scope.whole_reads,
        scope.graph_vars,
        scope.compiled_graphs,
        scope.mem_savers,
    ):
        s.discard(var)
    if is_placeholder_builder(value):
        scope.placeholders.add(var)
    if is_dynamic_sql(value, scope.tainted_sql):
        if isinstance(value, ast.JoinedStr) and joined_all_placeholders(value, scope.placeholders):
            scope.safe_sql_vars.add(var)
        else:
            scope.tainted_sql.add(var)
    if has_volatile(value, scope.volatiles, ctx.aliases):
        scope.volatiles.add(var)
    if isinstance(value, ast.Call):
        _track_call_binding(var, value, scope, ctx)
    if (
        SYSTEM_PROMPT_NAME_RE.search(var)
        and is_interpolated(value)
        and has_volatile(value, scope.volatiles, ctx.aliases)
    ):
        _add(ctx, "R08", lineno, f"Volatile value in `{var}` breaks prompt prefix caching")


def _visit_node(node: ast.AST, scope: _Scope, ctx: _ModuleCtx) -> None:
    if (
        isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
    ):
        _track_assignment(node.targets[0].id, node.value, node.lineno, scope, ctx)
    elif (
        isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.value is not None
    ):
        _track_assignment(node.target.id, node.value, node.lineno, scope, ctx)
    elif isinstance(node, ast.Return) and scope.in_sys_fn and node.value is not None:
        if is_interpolated(node.value) and has_volatile(node.value, scope.volatiles, ctx.aliases):
            _add(ctx, "R08", node.lineno, "Volatile expression returned from system prompt builder")
    elif isinstance(node, ast.Dict):
        kv = {
            k.value: v
            for k, v in zip(node.keys, node.values, strict=False)
            if isinstance(k, ast.Constant)
        }
        r, c = kv.get("role"), kv.get("content")
        if (
            isinstance(r, ast.Constant)
            and r.value == "system"
            and c
            and is_interpolated(c)
            and has_volatile(c, scope.volatiles, ctx.aliases)
        ):
            _add(ctx, "R08", node.lineno, "Volatile value in system message breaks prefix cache")
    elif isinstance(node, ast.ExceptHandler):
        broad = node.type is None or (
            isinstance(node.type, ast.Name) and node.type.id == "Exception"
        )
        if broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            _add(ctx, "R12", node.lineno, "Silent `except: pass` swallows runtime errors")
    elif isinstance(node, ast.While):
        _check_while_true(node, scope, ctx)
    elif isinstance(node, ast.Call):
        _inspect_call(node, scope, ctx)


def _walk_scope(node: ast.AST, scope: _Scope, ctx: _ModuleCtx) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        fn_scope = _Scope(in_sys_fn=bool(SYSTEM_PROMPT_NAME_RE.search(node.name)))
        for child in ast.iter_child_nodes(node):
            _walk_scope(child, fn_scope, ctx)
        return
    if isinstance(node, ast.Try):
        ht = [ast.unparse(h.type) if h.type is not None else "BaseException" for h in node.handlers]
        catches_json = any(any(ex in t for ex in JSON_SAFE_EXCS) for t in ht)
        body_scope = replace(
            scope,
            json_try_depth=scope.json_try_depth + (1 if catches_json else 0),
            has_cancelled=scope.has_cancelled or any("CancelledError" in t for t in ht),
        )
        for child in node.body:
            _walk_scope(child, body_scope, ctx)
        for branch in (*node.handlers, *node.orelse, *node.finalbody):
            _walk_scope(branch, scope, ctx)
        return
    _visit_node(node, scope, ctx)
    for child in ast.iter_child_nodes(node):
        _walk_scope(child, scope, ctx)


def _scan_global_state(tree: ast.Module, ctx: _ModuleCtx) -> None:
    if not ctx.has_web:
        return
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            names, val = [t.id for t in stmt.targets if isinstance(t, ast.Name)], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            names, val = [stmt.target.id], stmt.value
        else:
            continue
        for name in names:
            if any(t in name.lower() for t in STATE_VAR_TOKENS) and is_empty_mutable(val):
                _add(ctx, "R14", stmt.lineno, f"Process-local state `{name}` in web module")


def analyze_python_tier_a(
    tree: ast.Module, text: str, rel_path: str
) -> dict[str, list[dict[str, Any]]]:
    """Run all Tier A high-confidence Python AST rules on a pre-parsed AST."""
    lower = text.lower()
    ctx = _ModuleCtx(
        rel_path=rel_path,
        has_ai=any(t in lower for t in AI_AGENT_TOKENS)
        or "@tool" in text
        or "@function_tool" in text,
        has_langgraph="langgraph" in lower or "stategraph" in lower,
        has_web=any(t in lower for t in WEB_FRAMEWORK_TOKENS),
        has_vector_lib=any(t in lower for t in VECTOR_IMPORT_TOKENS),
        aliases=collect_imports(tree),
    )
    _scan_global_state(tree, ctx)
    _walk_scope(tree, _Scope(), ctx)
    return ctx.findings
