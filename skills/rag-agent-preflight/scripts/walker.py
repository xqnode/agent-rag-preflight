"""Anti-starvation workspace walker and sensitive-file shield (stdlib only).

Walks a target repository strictly read-only, excludes non-production directories
(tests, examples, benchmarks, docs) from risk scoring by default, and allocates
scan budget across top-level directories via round-robin so a large `backend/`
can never starve `frontend/` or sibling services.
"""

from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS: frozenset[str] = frozenset(
    ".git .hg .svn node_modules __pycache__ .venv venv env .tox .pytest_cache "
    ".mypy_cache .ruff_cache dist build .next .nuxt coverage htmlcov .idea .vscode "
    ".agents .claude .trae .workbuddy .dsh target vendor uploads tmp temp "
    "site-packages release backups _backups .eggs".split()
)

NON_PROD_DIRS: frozenset[str] = frozenset(
    "tests test __tests__ examples example reproduce benchmarks benchmark demo demos "
    "docs doc fixtures fixture migrations migration e2e e2e-fixtures evals eval "
    "samples sample notebooks".split()
)

ENV_TEMPLATE_NAMES = frozenset(".env.example .env.sample .env.template .env.dist".split())
SENSITIVE_EXTENSIONS = frozenset(".pem .key .p12 .pfx .jks .keystore .crt .der".split())
SENSITIVE_NAME_TOKENS = ("secret", "credential", "credentials", "id_rsa", "id_ed25519")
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
    excluded_non_prod: int = 0
    total_seen: int = 0
    walk_capped: bool = False


def read_text_safe(path: Path) -> str | None:
    """Read UTF-8 text safely while enforcing the max-file-size ceiling."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def is_sensitive_file(path: Path) -> bool:
    """Return True if a file must NEVER be opened or read."""
    name = path.name.lower()
    if name in ENV_TEMPLATE_NAMES or name.endswith(
        (".env.example", ".env.sample", ".env.template", ".env.dist")
    ):
        return False
    if name.startswith(".env") or path.suffix.lower() in SENSITIVE_EXTENSIONS:
        return True
    return any(tok in name for tok in SENSITIVE_NAME_TOKENS)


def classify_file_role(rel_posix: str) -> tuple[bool, bool, bool]:
    """Classify a relative POSIX path as (is_test, is_eval, is_non_prod)."""
    lower = rel_posix.lower()
    parts = lower.split("/")
    dir_parts = set(parts[:-1])
    name = parts[-1]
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
        bool(dir_parts & NON_PROD_DIRS)
        or bool(dir_tokens & {"examples", "fixtures", "fixture", "benchmarks", "demo", "demos"})
        or is_test_name
    )
    return is_test, is_eval, is_non_prod


def _is_scannable_entry(path: Path) -> bool:
    ext = path.suffix.lower()
    if ext in CODE_EXTENSIONS:
        return True
    return ext in CONFIG_SCAN_EXTENSIONS and path.name.lower() not in LOCK_FILENAMES


def _is_skippable_dir(entry: Path, root: Path) -> bool:
    if entry.name in SKIP_DIRS or entry.name.startswith(".") or (entry / "pyvenv.cfg").exists():
        return True
    try:
        entry.resolve().relative_to(root)
    except ValueError:
        return True
    return False


def _record_env_status(env_dirs: dict[str, dict[str, bool]], rel_dir: str, name_lower: str) -> None:
    if name_lower in {".env", ".env.local", ".env.production"}:
        env_dirs.setdefault(rel_dir, {"has_env": False, "has_example": False})["has_env"] = True
    elif name_lower in ENV_TEMPLATE_NAMES:
        env_dirs.setdefault(rel_dir, {"has_env": False, "has_example": False})["has_example"] = True


def _ingest_entry(entry: Path, st: _WalkState) -> None:
    st.total_seen += 1
    rel = entry.relative_to(st.root).as_posix()
    name_lower = entry.name.lower()
    _record_env_status(st.env_dirs, entry.parent.relative_to(st.root).as_posix(), name_lower)
    if is_sensitive_file(entry):
        st.skipped_sensitive += 1
        return
    if name_lower in MANIFEST_FILENAMES:
        st.manifest_files.append(entry)

    is_test, is_eval, is_non_prod = classify_file_role(rel)
    if is_test:
        st.test_files.append(rel)
    if is_eval:
        st.eval_files.append(rel)
    if not _is_scannable_entry(entry):
        return
    if is_non_prod and not st.include_tests:
        st.excluded_non_prod += 1
        return

    ext = entry.suffix.lower()
    if ext in CODE_EXTENSIONS:
        st.lang_counts[ext.lstrip(".")] += 1
    top_bucket = rel.split("/", 1)[0] if "/" in rel else "."
    st.buckets.setdefault(top_bucket, deque()).append(entry)


def _walk_dir(current: Path, st: _WalkState) -> None:
    if st.total_seen >= MAX_WALK_ENTRIES:
        st.walk_capped = True
        return
    try:
        entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return
    for entry in entries:
        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
            continue
        if entry.is_dir():
            if not _is_skippable_dir(entry, st.root):
                _walk_dir(entry, st)
            continue
        _ingest_entry(entry, st)


def _round_robin_select(
    buckets: dict[str, deque[Path]], max_files: int
) -> tuple[list[Path], dict[str, int], bool]:
    selected: list[Path] = []
    bucket_counts: dict[str, int] = {}
    keys = sorted(buckets.keys())
    while len(selected) < max_files:
        progressed = False
        for key in keys:
            if not buckets[key]:
                continue
            selected.append(buckets[key].popleft())
            bucket_counts[key] = bucket_counts.get(key, 0) + 1
            progressed = True
            if len(selected) >= max_files:
                break
        if not progressed:
            break
    return selected, bucket_counts, any(bool(q) for q in buckets.values())


def collect_workspace(
    root: Path, max_files: int = 2000, include_tests: bool = False
) -> dict[str, Any]:
    """Walk target repository safely with round-robin directory quota balancing."""
    resolved_root = root.resolve()
    st = _WalkState(root=resolved_root, include_tests=include_tests)
    _walk_dir(resolved_root, st)
    selected, bucket_counts, truncated = _round_robin_select(st.buckets, max_files=max_files)
    return {
        "scannable_files": selected,
        "manifest_files": st.manifest_files,
        "test_files": sorted(st.test_files),
        "eval_files": sorted(st.eval_files),
        "lang_counts": dict(st.lang_counts),
        "env_dirs": st.env_dirs,
        "bucket_counts": bucket_counts,
        "skipped_sensitive": st.skipped_sensitive,
        "excluded_non_prod": st.excluded_non_prod,
        "total_seen": st.total_seen,
        "truncated": truncated or st.walk_capped,
    }


def detect_tech_stack(manifest_files: list[Path]) -> list[str]:
    """Detect AI/RAG/Agent and backend frameworks from build manifests."""
    corpus = "\n".join(text.lower() for mf in manifest_files if (text := read_text_safe(mf)))
    return [
        label
        for label, tokens in TECH_DEP_SIGNATURES.items()
        if any(tok.lower() in corpus for tok in tokens)
    ]
