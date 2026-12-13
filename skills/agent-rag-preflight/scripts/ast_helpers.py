"""Shared Python AST helper primitives for agent-rag-preflight (stdlib only)."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

SQL_CLAUSE_RE = re.compile(
    r"\b(?:SELECT\b.*\bFROM|INSERT\b.*\bINTO|UPDATE\b.*\bSET|"
    r"DELETE\b.*\bFROM|DROP\b.*\bTABLE|ALTER\b.*\bTABLE)\b",
    re.IGNORECASE | re.DOTALL,
)
SCOPE_BOUNDARIES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
VECTOR_OBJ_TOKENS = (
    "col collection vector chroma faiss milvus qdrant pinecone weaviate store index".split()
)
_IDENT_WORD_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|[0-9]+")
_REGEX_SUFFIXES = frozenset("re regex regexp pattern".split())
_RE_COMPILE_CALLS = frozenset({"re.compile", "regex.compile"})
_VECTOR_WORD_TOKENS = frozenset("col store index".split())
_VECTOR_SUBSTR_TOKENS = (
    "retriever collection vector chroma faiss milvus qdrant pinecone weaviate".split()
)
VOLATILE_SUFFIXES = tuple(
    "datetime.now datetime.utcnow datetime.today date.today time.time time.strftime "
    "uuid.uuid4 uuid4 random.random random.randint secrets.token_hex".split()
)


def full_attr_chain(node: ast.AST) -> str:
    """Resolve full dotted attribute chain for Name/Attribute expressions."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def call_name(node: ast.Call) -> str:
    """Return dotted call name (e.g. 'client.post', 'datetime.datetime.now', or 'eval')."""
    chain = full_attr_chain(node.func)
    if chain:
        return chain
    return node.func.attr if isinstance(node.func, ast.Attribute) else ""


def walk_local(root: ast.AST) -> Iterator[ast.AST]:
    """Yield AST nodes inside root without descending into nested functions/classes/lambdas."""
    stack = list(reversed(list(ast.iter_child_nodes(root))))
    while stack:
        cur = stack.pop()
        yield cur
        if not isinstance(cur, SCOPE_BOUNDARIES):
            stack.extend(reversed(list(ast.iter_child_nodes(cur))))


def collect_imports(tree: ast.Module) -> dict[str, str]:
    """Map imported local symbols to their canonical module paths."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def resolve_alias(name: str, aliases: dict[str, str]) -> str:
    """Resolve the leading identifier of a dotted call name using collected imports."""
    head, _, tail = name.partition(".")
    mapped = aliases.get(head)
    if not mapped:
        return name
    return f"{mapped}.{tail}" if tail else mapped


def str_constants(node: ast.AST) -> list[str]:
    """Extract all string literal constants under an AST node."""
    return [
        n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def is_empty_mutable(node: ast.AST | None) -> bool:
    """Detect empty mutable containers or defaultdict(...) factories."""
    if isinstance(node, ast.Dict):
        return not node.keys
    if isinstance(node, (ast.List, ast.Set)):
        return not node.elts
    if isinstance(node, ast.Call):
        cname = call_name(node)
        return cname in {"defaultdict", "collections.defaultdict"} or (
            cname == "dict" and not node.args
        )
    return False


def is_placeholder_builder(node: ast.AST) -> bool:
    """Match ONLY join() calls whose joined element is a SQL bind marker ('?' or '%s')."""
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and node.args
    ):
        return False
    arg = node.args[0]
    if isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
        e = arg.elt
        return (
            isinstance(e, ast.Constant)
            and isinstance(e.value, str)
            and e.value.strip() in {"?", "%s"}
        )
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mult):
        lits = str_constants(arg)
        return bool(lits) and all(lit.strip() in {"?", "%s"} for lit in lits)
    if isinstance(arg, (ast.List, ast.Tuple)) and arg.elts:
        return all(
            isinstance(e, ast.Constant)
            and isinstance(e.value, str)
            and e.value.strip() in {"?", "%s"}
            for e in arg.elts
        )
    return False


def joined_all_placeholders(expr: ast.JoinedStr, placeholders: set[str]) -> bool:
    """Return True when every interpolated field in an f-string is a proven placeholder var."""
    fvals = [v for v in expr.values if isinstance(v, ast.FormattedValue)]
    return bool(fvals) and all(
        isinstance(fv.value, ast.Name) and fv.value.id in placeholders for fv in fvals
    )


def is_dynamic_sql(expr: ast.AST, tainted: set[str]) -> bool:
    """Check whether an AST expression dynamically interpolates a SQL statement."""
    if isinstance(expr, ast.Name):
        return expr.id in tainted
    if isinstance(expr, ast.JoinedStr):
        text = "".join(
            v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
        return bool(SQL_CLAUSE_RE.search(text))
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        has_dynamic = any(
            not isinstance(n, (ast.Constant, ast.BinOp, ast.operator)) for n in ast.walk(expr)
        )
        if not has_dynamic:
            return False
        if isinstance(expr.op, ast.Mod) and is_placeholder_builder(expr.right):
            return False
        return any(SQL_CLAUSE_RE.search(lit) for lit in str_constants(expr))
    is_fmt = isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
    if is_fmt and expr.func.attr == "format":
        val = expr.func.value
        return (
            isinstance(val, ast.Constant)
            and isinstance(val.value, str)
            and bool(SQL_CLAUSE_RE.search(val.value))
        )
    return False


def is_interpolated(expr: ast.AST) -> bool:
    """Return True if an expression builds a string dynamically."""
    if isinstance(expr, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in expr.values)
    if isinstance(expr, ast.BinOp):
        return isinstance(expr.op, (ast.Add, ast.Mod))
    is_fmt = isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
    return is_fmt and expr.func.attr == "format"


def has_volatile(expr: ast.AST, volatiles: set[str], aliases: dict[str, str]) -> bool:
    """Check whether an expression calls a volatile runtime function or references one."""
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Call):
            if resolve_alias(call_name(sub), aliases).endswith(VOLATILE_SUFFIXES):
                return True
        elif isinstance(sub, ast.Name) and sub.id in volatiles:
            return True
    return False


def has_finally_close_guard(scope: ast.AST) -> bool:
    """Return True if scope has a try/finally calling close/aclose/release_conn."""
    for sub in walk_local(scope):
        if not (isinstance(sub, ast.Try) and sub.finalbody):
            continue
        for node in (n for s in sub.finalbody for n in ast.walk(s) if isinstance(n, ast.Call)):
            nm = call_name(node).rsplit(".", 1)[-1].lower()
            if "close" in nm or nm == "release_conn":
                return True
    return False


def with_managed_call_ids(scope: ast.AST) -> set[int]:
    """Collect Call node ids directly managed by with/async with (or closing(...))."""
    ids: set[int] = set()
    for sub in walk_local(scope):
        if not isinstance(sub, (ast.With, ast.AsyncWith)):
            continue
        for item in sub.items:
            expr = item.context_expr
            if isinstance(expr, ast.Call):
                ids.add(id(expr))
                if call_name(expr).endswith("closing") and expr.args:
                    if isinstance(expr.args[0], ast.Call):
                        ids.add(id(expr.args[0]))
    return ids


def compiled_regex_names(tree: ast.Module) -> set[str]:
    """Collect lowercase target chains bound to re.compile() / regex.compile()."""
    aliases, names = collect_imports(tree), set()
    for n in ast.walk(tree):
        val = n.value if isinstance(n, (ast.Assign, ast.AnnAssign)) else None
        if (
            isinstance(val, ast.Call)
            and resolve_alias(call_name(val), aliases) in _RE_COMPILE_CALLS
        ):
            tgs = n.targets if isinstance(n, ast.Assign) else [n.target]
            names.update(ch for t in tgs if (ch := full_attr_chain(t).lower()))
    return names


def is_vector_receiver(recv: str, regex_names: set[str] | frozenset[str] = frozenset()) -> bool:
    """Return True when dotted receiver looks like a vector DB (excluding compiled regexes)."""
    low = recv.lower()
    stem = low.split(".", 1)[1] if low.startswith(("self.", "cls.")) else low
    if not low or low in regex_names or stem in regex_names:
        return False
    words = [w.lower() for w in _IDENT_WORD_RE.findall(recv)]
    if not words or words[-1] in _REGEX_SUFFIXES:
        return False
    return any(t in low for t in _VECTOR_SUBSTR_TOKENS) or bool(_VECTOR_WORD_TOKENS & set(words))
