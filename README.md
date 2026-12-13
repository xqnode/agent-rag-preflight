# rag-agent-preflight

English | [简体中文](README.zh-CN.md)

**Production Go-Live Preflight Skill for RAG Pipelines & AI Agents** (command: `/preflight`).

> **Local prescan trust boundary**: Stage 1 (`prescan.py`) uses Python standard library only — zero external dependencies, zero API keys, zero network calls, zero website uploads, and strict read-only handling (skips `.env*`, private keys, and service-account JSONs by filename/extension and redacts secret tokens across all JSON output). Stage 2 semantic review executes inside your own host coding agent (Claude Code, Codex, Cursor, or a local model) under that host's privacy policy.

## Why Not a Bare Linter or Generic Review Prompt?

Static LLM linters drown real repositories in false positives (flagging LangChain `lc_secrets` env-var names as leaked keys, parameterized SQL `IN ({placeholders})` as SQL injection, or CPU tokenizers as infinite agent loops). Generic chat review prompts drift across runs and miss files in large repos.

`rag-agent-preflight` uses a **Two-Stage architecture**:

1. **Stage 1 — Deterministic Local Prescan (`prescan.py`)**: Balances scan budget round-robin across top-level directories (so `backend/` never starves `frontend/`), skips `tests/` and `examples/` by default, flags 10 high-confidence Python AST/config rules (**Tier A**), and locates 6 cross-file candidate sinks (**Tier B**) with exact `file:line` anchors and automatic secret redaction.
2. **Stage 2 — Mandatory Host-Agent Semantic Verification (`SKILL.md`)**: Your coding agent (Claude Code, Codex CLI, Cursor, Antigravity) reads upstream callers, RLS policies, middleware, and sandboxes to eliminate false positives before emitting a go-live verdict.

## What It Audits (4 Production Failure Zones · 16 Rules)

| Failure Zone | Tier A (Deterministic AST / Redacted Secret) | Tier B (Candidate Sink → Semantic Verify) |
| :--- | :--- | :--- |
| **1. RAG Grounding & Cross-Tenant ACL** | `R03` Whole-file vector ingest without chunker | `R01` Vector query tenant/ACL/RLS filter · `R02` Empty-retrieval refusal & citations |
| **2. NL2SQL & Tool Write Safety** | `R04` Unparameterized SQL concat · `R05` Unsandboxed `eval`/`exec`/`shell=True` · `R07` Hardcoded credentials | `R06` Write-capable tools missing HITL approval or idempotency |
| **3. Cost, Prompt Cache & Loop Fuses** | `R08` Volatile system prompt busting prefix cache · `R09` Unbounded LLM/Tool `while True` · `R10` Missing `recursion_limit` · `R12` Bare `json.loads` / silent `except: pass` | `R11` LLM call sites & app/gateway budget circuit breaker |
| **4. Crash Recovery & SSE Resilience** | `R13` `StateGraph.compile()` missing checkpointer or using `MemorySaver` · `R14` Web-server global mutable sessions | `R15` SSE disconnect cancel & mid-stream revoke · `R16` Outbound HTTP timeout |

## Quick Install

Install via [Agent Skills CLI](https://skills.sh) (Claude Code, Codex, Cursor, Antigravity):

```bash
npx skills add xqnode/rag-agent-preflight -g
```

Or run the Stage-1 prescanner directly with Python 3.10+ (`-B` avoids `.pyc` writes; zero packages to install):

```bash
python -B skills/rag-agent-preflight/scripts/prescan.py /path/to/your-rag-or-agent-repo --pretty
```

Dry-run on the built-in fixtures to see 100% recall on planted bugs and 0% Tier A false positives on safe production patterns:

```bash
python -B skills/rag-agent-preflight/scripts/prescan.py fixtures/vulnerable-rag-agent --pretty
python -B skills/rag-agent-preflight/scripts/prescan.py fixtures/safe-anti-fp-patterns --pretty
```

## Scope & Intentional Non-Goals

- **Python AST only**: JavaScript/TypeScript files get lightweight candidate path hints (`text/event-stream`, Vercel AI SDK calls) rather than a fragile multi-language AST parser.
- **No fabricated dollar bills**: Static scans cannot measure live latency or real token spend; `rag-agent-preflight` reports concrete architectural risks anchored to `file:line`.
- **No hosted upload scanner**: Stage 1 scanning runs 100% locally with zero network calls; Stage 2 stays inside whichever coding agent/model you choose.

## License

- Code and scripts (`skills/*/scripts/`, `tests/`, `scripts/`): [MIT License](LICENSE).
- Skill rules and production rubrics (`skills/*/SKILL.md`, `skills/*/references/`): [CC BY 4.0](LICENSE-DOCS).
