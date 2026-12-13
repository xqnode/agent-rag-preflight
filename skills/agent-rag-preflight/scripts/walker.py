"""Anti-starvation workspace walker and sensitive-file shield (stdlib only).

Uses per-top-level-directory round-robin BFS so large folders (backend/ or
examples/) cannot exhaust discovery budget before sibling folders (frontend/).
Filters sensitive files, non-regular files, and oversized files before queueing.
"""

from __future__ import annotations

import os
import re
import stat
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset(
    ".git .hg .svn node_modules __pycache__ .venv venv env .tox .pytest_cache "
    ".mypy_cache .ruff_cache dist build .next .nuxt coverage htmlcov .idea .vscode "
    ".agents .claude .trae .workbuddy .dsh target vendor uploads tmp temp "
    "site-packages release backups _backups .eggs".split()
)
NON_PROD_DIRS = frozenset(
    "tests test __tests__ examples example reproduce benchmarks benchmark demo demos "
    "docs doc fixtures fixture migrations migration e2e e2e-fixtures evals eval "
    "samples sample notebooks".split()
)
NON_PROD_TOKENS = frozenset("examples fixtures fixture benchmarks demo demos".split())
ENV_TEMPLATE_NAMES = frozenset(".env.example .env.sample .env.template .env.dist".split())
SENSITIVE_EXTENSIONS = frozenset(".pem .key .p12 .pfx .jks .keystore .crt .der".split())
SENSITIVE_NAME_TOKENS = (
    "secret credential credentials private_key private-key service_account "
    "service-account firebase-adminsdk id_rsa id_ed25519 id_ecdsa id_dsa"
).split()
CODE_EXTENSIONS = frozenset(".py .js .ts .jsx .tsx .vue .go .java .rb .php".split())
CONFIG_SCAN_EXTENSIONS = frozenset(".yml .yaml .toml .ini .cfg .conf .json .sh".split())
LOCK_FILENAMES = frozenset("package-lock.json pnpm-lock.yaml yarn.lock uv.lock poetry.lock".split())
MANIFEST_FILENAMES = frozenset(
    "requirements.txt pyproject.toml package.json go.mod cargo.toml pom.xml "
    "docker-compose.yml docker-compose.yaml".split()
)

MAX_FILE_BYTES = 512 * 1024
MAX_WALK_ENTRIES = 15000
EVAL_NAME_RE = re.compile(
    r"(?:^|[._/-])(eval|evals|evaluate|evaluation|benchmark|benchmarks)(?:[._/-]|$)"
)
TEST_EVAL_DATA_EXTENSIONS = CODE_EXTENSIONS | {".json", ".jsonl", ".yaml", ".yml", ".csv"}

TECH_DEP_SIGNATURES: dict[str, tuple[str, ...]] = {
    "LangGraph": ("langgraph",),
    "LangChain": ("langchain", "langchain-core", "langchain-openai"),
    "LlamaIndex": ("llama-index", "llama_index"),
    "AgentScope": ("agentscope",),
    "Pydantic AI": ("pydantic-ai", "pydantic_ai"),
    "OpenAI SDK": ("openai",),
    "Anthropic SDK": ("anthropic",),
    "Google GenAI": ("google-genai", "@google/genai"),
    "MCP": ("fastmcp", '"mcp"', "mcp=="),
    "Chroma": ("chromadb",),
    "Milvus": ("pymilvus",),
    "Qdrant": ("qdrant-client",),
    "FAISS": ("faiss-cpu", "faiss-gpu"),
    "pgvector": ("pgvector",),
    "Weaviate": ("weaviate-client",),
    "FastAPI": ("fastapi",),
    "Flask": ("flask",),
    "Django": ("django",),
    "SQLAlchemy": ("sqlalchemy",),
    "PostgreSQL": ("psycopg", "psycopg2", "asyncpg", "drizzle-orm"),
    "Redis": ("redis", "ioredis"),
    "Next.js": ('"next"',),
    "React": ('"react"',),
    "Vue": ('"vue"',),
    "Vercel AI SDK": ('"ai"', "@ai-sdk/"),
}


@dataclass
class _WalkState:
    root: Path
    include_tests: bool
    buckets: dict[str, deque[Path]] = field(default_factory=dict)
    manifest_files: list[Path] = field(default_factory=list)
    test_files: list[str] = field(default_factory=list)
    eval_files: list[str] = field(default_factory=list)
    lang_counts: Counter[str] = field(default_factory=Counter)
    env_dirs: dict[str, dict[str, bool]] = field(default_factory=dict)
    skipped_sensitive: int = 0
    skipped_large: int = 0
    excluded_non_prod: int = 0
    total_seen: int = 0
    walk_capped: bool = False


def is_sensitive_file(path: Path) -> bool:
    """Return True if a file must NEVER be opened or read based on name/extension."""
    name = path.name.lower()
    if name in ENV_TEMPLATE_NAMES or name.endswith(
        (".env.example", ".env.sample", ".env.template", ".env.dist")
    ):
        return False
    if name.startswith(".env") or path.suffix.lower() in SENSITIVE_EXTENSIONS:
        return True
    return any(tok in name for tok in SENSITIVE_NAME_TOKENS)


def read_text_safe(path: Path) -> str | None:
    """Read regular UTF-8/UTF-8-BOM text safely with bounded size and sensitive guard."""
    if is_sensitive_file(path):
        return None
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return None
        with path.open("rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
        return None if len(raw) > MAX_FILE_BYTES else raw.decode("utf-8-sig", errors="ignore")
    except OSError:
        return None


def classify_file_role(rel_posix: str) -> tuple[bool, bool, bool]:
    """Classify a relative POSIX path as (is_test, is_eval, is_non_prod)."""
    lower = rel_posix.lower()
    parts = lower.split("/")
    dir_parts, name = set(parts[:-1]), parts[-1]
    is_test_name = (
        name.startswith("test_")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    )
    is_data = Path(lower).suffix in TEST_EVAL_DATA_EXTENSIONS
    is_test = is_data and (bool(dir_parts & {"test", "tests", "__tests__"}) or is_test_name)
    is_eval = is_data and (
        bool(dir_parts & {"eval", "evals", "benchmark", "benchmarks"})
        or bool(EVAL_NAME_RE.search(name))
    )
    dir_tokens = {tok for part in dir_parts for tok in re.split(r"[-_]", part) if tok}
    is_non_prod = (
        bool(dir_parts & NON_PROD_DIRS) or bool(dir_tokens & NON_PROD_TOKENS) or is_test_name
    )
    return is_test, is_eval, is_non_prod


def _is_link(entry: Path) -> bool:
    return entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction())


def _is_skippable_dir(entry: Path, root: Path) -> bool:
    if entry.name in SKIP_DIRS or entry.name.startswith(".") or (entry / "pyvenv.cfg").exists():
        return True
    try:
        entry.resolve().relative_to(root)
    except ValueError:
        return True
    return False


def _is_non_prod_dir_name(name: str) -> bool:
    low = name.lower()
    return low in NON_PROD_DIRS or bool(set(re.split(r"[-_]", low)) & NON_PROD_TOKENS)


def _record_env_status(env_dirs: dict[str, dict[str, bool]], rel_dir: str, name_lower: str) -> None:
    if name_lower in {".env", ".env.local", ".env.production"}:
        env_dirs.setdefault(rel_dir, {"has_env": False, "has_example": False})["has_env"] = True
    elif name_lower in ENV_TEMPLATE_NAMES:
        env_dirs.setdefault(rel_dir, {"has_env": False, "has_example": False})["has_example"] = True


def _is_scannable_regular_file(entry: Path, st: _WalkState) -> bool:
    try:
        lstat = os.lstat(entry)
    except OSError:
        return False
    if not stat.S_ISREG(lstat.st_mode):
        return False
    if lstat.st_size > MAX_FILE_BYTES:
        st.skipped_large += 1
        return False
    return True


def _ingest_entry(entry: Path, st: _WalkState) -> None:
    st.total_seen += 1
    rel = entry.relative_to(st.root).as_posix()
    name_lower = entry.name.lower()
    _record_env_status(st.env_dirs, entry.parent.relative_to(st.root).as_posix(), name_lower)
    if is_sensitive_file(entry):
        st.skipped_sensitive += 1
        return

    is_test, is_eval, is_non_prod = classify_file_role(rel)
    if is_test:
        st.test_files.append(rel)
    if is_eval:
        st.eval_files.append(rel)
    if name_lower in MANIFEST_FILENAMES and (not is_non_prod or st.include_tests):
        st.manifest_files.append(entry)
    ext = entry.suffix.lower()
    scannable = ext in CODE_EXTENSIONS or (
        ext in CONFIG_SCAN_EXTENSIONS and name_lower not in LOCK_FILENAMES
    )
    if not scannable:
        return
    if is_non_prod and not st.include_tests:
        st.excluded_non_prod += 1
        return
    if not _is_scannable_regular_file(entry, st):
        return
    if ext in CODE_EXTENSIONS:
        st.lang_counts[ext.lstrip(".")] += 1
    st.buckets.setdefault(rel.split("/", 1)[0] if "/" in rel else ".", deque()).append(entry)


def _iter_tree_files(start_dir: Path, repo_root: Path) -> Iterator[Path]:
    """Yield files under start_dir in BFS order without following symlinks/junctions."""
    dq: deque[Path] = deque([start_dir])
    while dq:
        current = dq.popleft()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for entry in entries:
            if _is_link(entry):
                continue
            if entry.is_dir():
                if not _is_skippable_dir(entry, repo_root):
                    dq.append(entry)
            else:
                yield entry


def _drain_iter_group(iters: list[Iterator[Path]], st: _WalkState) -> None:
    """Pull one file per top-level tree per round so flat mega-dirs cannot starve siblings."""
    active = list(iters)
    while active and not st.walk_capped:
        nxt: list[Iterator[Path]] = []
        for it in active:
            if st.total_seen >= MAX_WALK_ENTRIES:
                st.walk_capped = True
                return
            try:
                entry = next(it)
            except StopIteration:
                continue
            _ingest_entry(entry, st)
            nxt.append(it)
        active = nxt


def _discover_balanced(root: Path, st: _WalkState) -> None:
    try:
        top_entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return
    prod_iters: list[Iterator[Path]] = []
    non_prod_iters: list[Iterator[Path]] = []
    for entry in top_entries:
        if _is_link(entry):
            continue
        if entry.is_dir():
            if not _is_skippable_dir(entry, root):
                target = (
                    non_prod_iters
                    if (not st.include_tests and _is_non_prod_dir_name(entry.name))
                    else prod_iters
                )
                target.append(_iter_tree_files(entry, root))
        else:
            if st.total_seen >= MAX_WALK_ENTRIES:
                st.walk_capped = True
                return
            _ingest_entry(entry, st)
    _drain_iter_group(prod_iters, st)
    _drain_iter_group(non_prod_iters, st)


def _round_robin_select(
    buckets: dict[str, deque[Path]], max_files: int
) -> tuple[list[Path], dict[str, int], bool]:
    selected: list[Path] = []
    counts: dict[str, int] = {}
    keys = sorted(buckets)
    while len(selected) < max_files:
        progressed = False
        for key in keys:
            if buckets[key]:
                selected.append(buckets[key].popleft())
                counts[key] = counts.get(key, 0) + 1
                progressed = True
                if len(selected) >= max_files:
                    break
        if not progressed:
            break
    return selected, counts, any(bool(q) for q in buckets.values())


def collect_workspace(
    root: Path, max_files: int = 2000, include_tests: bool = False
) -> dict[str, Any]:
    """Walk target repository safely with round-robin discovery and selection."""
    resolved = root.resolve()
    st = _WalkState(root=resolved, include_tests=include_tests)
    _discover_balanced(resolved, st)
    selected, counts, truncated = _round_robin_select(st.buckets, max_files=max_files)
    return {
        "scannable_files": selected,
        "manifest_files": st.manifest_files,
        "test_files": sorted(st.test_files),
        "eval_files": sorted(st.eval_files),
        "lang_counts": dict(st.lang_counts),
        "env_dirs": st.env_dirs,
        "bucket_counts": counts,
        "skipped_sensitive": st.skipped_sensitive,
        "skipped_large": st.skipped_large,
        "excluded_non_prod": st.excluded_non_prod,
        "total_seen": st.total_seen,
        "truncated": truncated or st.walk_capped,
    }


def detect_tech_stack(manifest_files: list[Path]) -> list[str]:
    """Detect AI/RAG/Agent and backend frameworks from production build manifests."""
    corpus = "\n".join(text.lower() for mf in manifest_files if (text := read_text_safe(mf)))
    return [
        label
        for label, toks in TECH_DEP_SIGNATURES.items()
        if any(t.lower() in corpus for t in toks)
    ]
