"""Tier A high-confidence Python AST rules for rag-agent-preflight (stdlib only).

Covers deterministic production hazards: R03 (whole-doc ingest), R04 (SQL concat),
R05 (unsafe eval/exec/shell), R08 (prompt cache prefix busting), R09 (unbounded
LLM/Tool while True), R10 (missing recursion_limit), R12 (bare json.loads / silent
except), R13 (unpersisted StateGraph / MemorySaver), R14 (web global mutable state).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, replace
from typing import Any

SQL_CLAUSE_RE = re.compile(
    r"\b(?:SELECT\b.*\bFROM|INSERT\b.*\bINTO|UPDATE\b.*\bSET|"
    r"DELETE\b.*\bFROM|DROP\b.*\bTABLE|ALTER\b.*\bTABLE)\b",
    re.IGNORECASE | re.DOTALL,
)
PLACEHOLDER_VAR_RE = re.compile(
    r"^(?:[a-z0-9_]*placeholder[a-z0-9_]*|qmarks?|binds?|param_slots?|in_clause)$",
    re.IGNORECASE,
)
SYSTEM_PROMPT_NAME_RE = re.compile(
    r"system.*(?:prompt|msg|message|instruction|prefix)|"
    r"(?:prompt|msg|message|instruction|prefix).*system",
    re.IGNORECASE,
)

VOLATILE_CALLS = frozenset(
    "datetime.now datetime.utcnow datetime.today date.today time.time time.strftime "
    "uuid.uuid4 uuid4 random.random random.randint secrets.token_hex".split()
)
AI_AGENT_TOKENS = (
    "openai anthropic langchain langgraph llama_index agentscope pydantic_ai "
    "google.genai fastmcp mcp litellm"
).split()
WEB_FRAMEWORK_TOKENS = "fastapi flask starlette aiohttp tornado quart sanic".split()
VECTOR_IMPORT_TOKENS = (
    "chromadb faiss milvus pymilvus qdrant pinecone pgvector weaviate vectorstore"
).split()
VECTOR_OBJ_TOKENS = (
    "col collection vector chroma faiss milvus qdrant pinecone weaviate store index"
).split()
SPLITTER_TOKENS = (
    "TextSplitter split_text split_documents MarkdownHeaderTextSplitter "
    "SentenceSplitter TokenTextSplitter chunk_text chunk_documents chunker"
).split()
LLM_TOOL_LOOP_METHODS = frozenset(
    "create acreate invoke ainvoke stream astream astream_events generate agenerate "
    "complete acomplete call_tool execute_tool run_agent completion acompletion "
    "post request".split()
)
STEP_GUARD_TOKENS = (
    "max_step max_steps max_turn max_turns max_iter max_iters max_retries "
    "recursion_limit max_loop budget token_limit max_calls max_attempts"
).split()
STATE_VAR_TOKENS = (
    "session sessions chat_history conversations user_memory agent_memory user_cache"
).split()
GRAPH_RECEIVER_TOKENS = ("graph", "workflow", "agent", "chain", "runnable")


@dataclass
class _ModuleCtx:
    rel_path: str
    has_ai: bool
    has_langgraph: bool
    has_web: bool
    has_vector_lib: bool
    has_splitter: bool
    has_whole_read: bool = False
    vector_add_line: int | None = None
    findings: dict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: {k: [] for k in "R03 R04 R05 R08 R09 R10 R12 R13 R14".split()}
    )


@dataclass
class _Scope:
    try_depth: int = 0
    has_cancelled: bool = False
    tainted_sql: set[str] = field(default_factory=set)
    placeholders: set[str] = field(default_factory=set)
    volatiles: set[str] = field(default_factory=set)
    in_sys_fn: bool = False
    fn_has_rec_limit: bool = False


def call_name(node: ast.Call) -> str:
    """Return dotted name of an AST Call node (e.g. 'client.post' or 'eval')."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    return ""


def _add(ctx: _ModuleCtx, rule: str, line: int, note: str) -> None:
    ctx.findings[rule].append({"file": ctx.rel_path, "line": line, "note": note})


def _is_empty_mutable(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Dict):
        return not node.keys
    if isinstance(node, (ast.List, ast.Set)):
        return not node.elts
    return (
        isinstance(node, ast.Call) and call_name(node) in {"defaultdict", "dict"} and not node.args
    )


def _str_constants(node: ast.AST) -> list[str]:
    return [
        n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def _is_placeholder_builder(node: ast.AST) -> bool:
    is_join = isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    return (
        is_join
        and node.func.attr == "join"
        and any(lit.strip() in {"?", "%s", ","} for lit in _str_constants(node))
    )


def _is_dynamic_sql(expr: ast.AST, tainted: set[str]) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id in tainted
    if isinstance(expr, ast.JoinedStr):
        lits = [
            v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        ]
        return bool(SQL_CLAUSE_RE.search("".join(lits)))
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return any(SQL_CLAUSE_RE.search(lit) for lit in _str_constants(expr))
    is_fmt = isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
    if is_fmt and expr.func.attr == "format":
        val = expr.func.value
        return (
            isinstance(val, ast.Constant)
            and isinstance(val.value, str)
            and bool(SQL_CLAUSE_RE.search(val.value))
        )
    return False


def _is_safe_placeholders(node: ast.Call, placeholders: set[str]) -> bool:
    has_p = len(node.args) >= 2 or any(kw.arg == "params" for kw in node.keywords)
    if not (has_p and isinstance(node.args[0], ast.JoinedStr)):
        return False
    names = [
        n.id
        for v in node.args[0].values
        if isinstance(v, ast.FormattedValue)
        for n in ast.walk(v.value)
        if isinstance(n, ast.Name)
    ]
    return bool(names) and all(nm in placeholders or PLACEHOLDER_VAR_RE.match(nm) for nm in names)


def _has_volatile(expr: ast.AST, volatiles: set[str]) -> bool:
    return any(
        (isinstance(sub, ast.Call) and call_name(sub) in VOLATILE_CALLS)
        or (isinstance(sub, ast.Name) and sub.id in volatiles)
        for sub in ast.walk(expr)
    )


def _is_interpolated(expr: ast.AST) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in expr.values)
    if isinstance(expr, ast.BinOp):
        return isinstance(expr.op, (ast.Add, ast.Mod))
    is_attr = isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
    return is_attr and expr.func.attr == "format"


def _check_system_dict(node: ast.Dict, scope: _Scope, ctx: _ModuleCtx) -> None:
    kv = {
        k.value: v
        for k, v in zip(node.keys, node.values, strict=False)
        if isinstance(k, ast.Constant)
    }
    role, content = kv.get("role"), kv.get("content")
    is_sys = isinstance(role, ast.Constant) and role.value == "system"
    if is_sys and content and _is_interpolated(content) and _has_volatile(content, scope.volatiles):
        _add(ctx, "R08", node.lineno, "Volatile value in system message breaks prefix cache")


def _check_while_true(node: ast.While, scope: _Scope, ctx: _ModuleCtx) -> None:
    if not (isinstance(node.test, ast.Constant) and node.test.value is True):
        return
    names = {n.id.lower() for n in ast.walk(node) if isinstance(n, ast.Name)}
    if any(tok in nm for nm in names for tok in STEP_GUARD_TOKENS):
        return
    calls = [n for n in ast.walk(node) if isinstance(n, ast.Call)]
    methods = {
        c.func.attr.lower() if isinstance(c.func, ast.Attribute) else call_name(c).lower()
        for c in calls
    }
    has_sleep = any(call_name(c).lower() in {"asyncio.sleep", "time.sleep", "sleep"} for c in calls)
    if (methods & LLM_TOOL_LOOP_METHODS) and not (has_sleep and scope.has_cancelled):
        _add(ctx, "R09", node.lineno, "while True calls LLM/Tool/HTTP without step or budget guard")


def _check_unsafe_exec(node: ast.Call, cname: str, ctx: _ModuleCtx) -> None:
    if not ctx.has_ai:
        return
    if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
        _add(ctx, "R05", node.lineno, f"Unsandboxed {node.func.id}() inside AI/tool module")
    elif cname == "os.system":
        _add(ctx, "R05", node.lineno, "os.system() inside AI/tool module")
    elif cname.startswith("subprocess.") and any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    ):
        _add(ctx, "R05", node.lineno, f"{cname}(..., shell=True) inside AI/tool module")


def _check_graph_compile(node: ast.Call, ctx: _ModuleCtx) -> None:
    if not (
        isinstance(node.func, ast.Attribute) and node.func.attr == "compile" and ctx.has_langgraph
    ):
        return
    val = node.func.value
    is_g = (isinstance(val, ast.Call) and call_name(val) == "StateGraph") or (
        isinstance(val, ast.Name) and "graph" in val.id.lower()
    )
    if not is_g or any(kw.arg is None for kw in node.keywords):
        return
    cp = next((kw for kw in node.keywords if kw.arg == "checkpointer"), None)
    if cp is None:
        _add(ctx, "R13", node.lineno, "StateGraph.compile() missing persistent checkpointer")
    elif isinstance(cp.value, ast.Call) and call_name(cp.value) == "MemorySaver":
        _add(ctx, "R13", node.lineno, "StateGraph.compile() uses MemorySaver in production module")


def _check_graph_limits(node: ast.Call, cname: str, scope: _Scope, ctx: _ModuleCtx) -> None:
    if cname == "AgentExecutor":
        if not any(
            kw.arg in {"max_iterations", "max_execution_time", None} for kw in node.keywords
        ):
            _add(ctx, "R10", node.lineno, "AgentExecutor missing max_iterations guard")
        return
    if not (
        isinstance(node.func, ast.Attribute) and node.func.attr in {"invoke", "ainvoke", "astream"}
    ):
        return
    recv = node.func.value.id.lower() if isinstance(node.func.value, ast.Name) else ""
    if (
        ctx.has_langgraph or any(t in recv for t in GRAPH_RECEIVER_TOKENS)
    ) and not scope.fn_has_rec_limit:
        if len(node.args) < 2 and not any(kw.arg in {"config", None} for kw in node.keywords):
            _add(ctx, "R10", node.lineno, f"{cname}() invoked without config recursion_limit")


def _inspect_call(node: ast.Call, scope: _Scope, ctx: _ModuleCtx) -> None:
    cname = call_name(node)
    attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if cname == "json.loads" and scope.try_depth == 0:
        _add(ctx, "R12", node.lineno, "Bare json.loads() outside try/except")
    if (attr in {"execute", "executemany"} or cname == "text") and node.args:
        if _is_dynamic_sql(node.args[0], scope.tainted_sql) and not _is_safe_placeholders(
            node, scope.placeholders
        ):
            _add(ctx, "R04", node.lineno, "Unparameterized dynamic SQL interpolation")
    _check_unsafe_exec(node, cname, ctx)
    _check_graph_limits(node, cname, scope, ctx)
    _check_graph_compile(node, ctx)
    if attr in {"read_text", "read"}:
        ctx.has_whole_read = True
    elif attr in {"upsert", "from_documents", "add_documents"} and (
        ctx.has_vector_lib or any(t in cname.lower() for t in VECTOR_OBJ_TOKENS)
    ):
        ctx.vector_add_line = node.lineno
    elif attr == "add":
        has_kw = any(kw.arg in {"documents", "embeddings", "metadatas"} for kw in node.keywords)
        if has_kw or (ctx.has_vector_lib and any(t in cname.lower() for t in VECTOR_OBJ_TOKENS)):
            ctx.vector_add_line = node.lineno


def _handle_assign(node: ast.Assign, scope: _Scope, ctx: _ModuleCtx) -> None:
    if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
        return
    var = node.targets[0].id
    (
        scope.tainted_sql.add
        if _is_dynamic_sql(node.value, scope.tainted_sql)
        else scope.tainted_sql.discard
    )(var)
    if _is_placeholder_builder(node.value):
        scope.placeholders.add(var)
    if _has_volatile(node.value, scope.volatiles):
        scope.volatiles.add(var)
    is_bust = SYSTEM_PROMPT_NAME_RE.search(var) and _is_interpolated(node.value)
    if is_bust and _has_volatile(node.value, scope.volatiles):
        _add(ctx, "R08", node.lineno, f"Volatile value in `{var}` breaks prompt prefix caching")


def _walk_scope(node: ast.AST, scope: _Scope, ctx: _ModuleCtx) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        has_rec = any(
            isinstance(s, ast.Constant) and s.value == "recursion_limit" for s in ast.walk(node)
        )
        fn_scope = _Scope(
            in_sys_fn=bool(SYSTEM_PROMPT_NAME_RE.search(node.name)), fn_has_rec_limit=has_rec
        )
        for child in ast.iter_child_nodes(node):
            _walk_scope(child, fn_scope, ctx)
        return
    if isinstance(node, ast.Try):
        _walk_try(node, scope, ctx)
        return
    _visit_stmt_or_expr(node, scope, ctx)
    for child in ast.iter_child_nodes(node):
        _walk_scope(child, scope, ctx)


def _visit_stmt_or_expr(node: ast.AST, scope: _Scope, ctx: _ModuleCtx) -> None:
    if isinstance(node, ast.Assign):
        _handle_assign(node, scope, ctx)
    elif isinstance(node, ast.Return) and scope.in_sys_fn and node.value is not None:
        if _is_interpolated(node.value) and _has_volatile(node.value, scope.volatiles):
            _add(ctx, "R08", node.lineno, "Volatile expression returned from system prompt builder")
    elif isinstance(node, ast.Dict):
        _check_system_dict(node, scope, ctx)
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


def _walk_try(node: ast.Try, scope: _Scope, ctx: _ModuleCtx) -> None:
    handlers = " ".join(ast.unparse(h.type) for h in node.handlers if h.type is not None)
    body_scope = replace(
        scope,
        try_depth=scope.try_depth + (1 if node.handlers else 0),
        has_cancelled=scope.has_cancelled or ("CancelledError" in handlers),
    )
    for child in node.body:
        _walk_scope(child, body_scope, ctx)
    for branch in (*node.handlers, *node.orelse, *node.finalbody):
        _walk_scope(branch, scope, ctx)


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
            if not name.isupper() and any(t in name.lower() for t in STATE_VAR_TOKENS):
                if _is_empty_mutable(val):
                    _add(ctx, "R14", stmt.lineno, f"Process-local state `{name}` in web module")


def analyze_python_tier_a(text: str, rel_path: str) -> dict[str, list[dict[str, Any]]]:
    """Run all Tier A high-confidence Python AST rules on a single source file."""
    lower = text.lower()
    ctx = _ModuleCtx(
        rel_path=rel_path,
        has_ai=any(t in lower for t in AI_AGENT_TOKENS) or "@tool" in text,
        has_langgraph="langgraph" in lower or "stategraph" in lower,
        has_web=any(t in lower for t in WEB_FRAMEWORK_TOKENS),
        has_vector_lib=any(t in lower for t in VECTOR_IMPORT_TOKENS),
        has_splitter=any(t in text for t in SPLITTER_TOKENS),
    )
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ctx.findings

    _scan_global_state(tree, ctx)
    _walk_scope(tree, _Scope(), ctx)
    if ctx.has_whole_read and ctx.vector_add_line is not None and not ctx.has_splitter:
        _add(ctx, "R03", ctx.vector_add_line, "Whole-file read upserted without chunker")
    return ctx.findings
