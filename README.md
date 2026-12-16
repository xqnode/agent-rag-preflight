# agent-rag-preflight

English | [简体中文](README.zh-CN.md)

**Production Go-Live Preflight Skill for AI Agents & RAG Pipelines** (command: `/preflight`).

> **Local prescan trust boundary**: Stage 1 (`prescan.py`) and Stage 3 (`render_report.py`) use Python standard library only — zero external dependencies, zero API keys, zero network calls, zero website uploads, and strict read-only handling (skips `.env*`, private keys, and service-account JSONs by filename/extension and redacts secret tokens across all JSON/HTML output). Stage 2 semantic review executes inside your own host coding agent (Claude Code, Codex, Cursor, or a local model) under that host's privacy policy.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/preflight-report-dark.png">
  <img alt="agent-rag-preflight offline HTML Go-Live Preflight Report preview" src="assets/preflight-report-light.png">
</picture>

## Why Not a Bare Linter or Generic Review Prompt?

Static LLM linters drown real repositories in false positives (flagging LangChain `lc_secrets` env-var names as leaked keys, parameterized SQL `IN ({placeholders})` as SQL injection, or CPU tokenizers as infinite agent loops). Generic chat review prompts drift across runs and miss files in large repos.

`agent-rag-preflight` uses a **Two-Stage verification + Stage-3 offline report architecture**:

1. **Stage 1 — Deterministic Local Prescan (`prescan.py`)**: Balances scan budget round-robin across top-level directories (so `backend/` never starves `frontend/`), skips `tests/` and `examples/` by default, flags 10 high-confidence Python AST/config rules (**Tier A**), and locates 6 cross-file candidate sinks (**Tier B**) with exact `file:line` anchors and automatic secret redaction.
2. **Stage 2 — Mandatory Host-Agent Semantic Verification (`SKILL.md`)**: Your coding agent (Claude Code, Codex CLI, Cursor, Antigravity) reads upstream callers, RLS policies, middleware, and sandboxes to eliminate false positives before emitting a go-live verdict.
3. **Stage 3 — Offline Single-File HTML Preflight Report (`render_report.py`)**: Atomically writes a self-contained light/dark interactive report to `~/.agent-rag-preflight/<project>/report.html` (never inside the target repo) with 4-zone readiness telemetry, interactive filtering, redacted `file:line` source snippets, Before/After diffs, Dismissed/Unverified audit trails, and one-click Markdown verdict copy.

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
npx skills add xqnode/agent-rag-preflight -g
```

Or run the Stage-1 prescanner directly with Python 3.10+ (`-B` avoids `.pyc` writes; zero packages to install):

```bash
python -B skills/agent-rag-preflight/scripts/prescan.py /path/to/your-rag-or-agent-repo --pretty
```

Dry-run on the built-in fixtures to see 100% recall on planted bugs and 0% Tier A false positives on safe production patterns:

```bash
python -B skills/agent-rag-preflight/scripts/prescan.py fixtures/vulnerable-rag-agent --pretty
python -B skills/agent-rag-preflight/scripts/prescan.py fixtures/safe-anti-fp-patterns --pretty
```

Render a Stage-2 verified `report_input.json` into a standalone offline HTML report (with optional read-only `--project` snippet extraction and `--open`):

```bash
python -B skills/agent-rag-preflight/scripts/render_report.py ~/.agent-rag-preflight/<project>/report_input.json --project /path/to/repo --open
```

## Verified OSS Benchmark Gallery

See [`gallery/`](gallery/README.md) for 3 line-by-line verified **Default OSS Setup vs. Enterprise Production Gap** reports locked to `upstream/main` SHAs — interactive live HTML previews: [HKUDS/LightRAG](https://xqnode.github.io/agent-rag-preflight/gallery/lightrag/report.html), [bytedance/deer-flow](https://xqnode.github.io/agent-rag-preflight/gallery/deer-flow/report.html), [agentscope-ai/agentscope](https://xqnode.github.io/agent-rag-preflight/gallery/agentscope/report.html) (3,021 production files scanned, 25 documented dismissal / verified-safe entries, plus 2 upstream bug-fix PRs submitted: [LightRAG #5196](https://github.com/HKUDS/LightRAG/pull/5196) merged, [AgentScope #4743](https://github.com/agentscope-ai/agentscope/pull/4743) open).

## Scope & Intentional Non-Goals

- **Python AST only**: JavaScript/TypeScript files get lightweight candidate path hints (`text/event-stream`, Vercel AI SDK calls) rather than a fragile multi-language AST parser.
- **No fabricated dollar bills**: Static scans cannot measure live latency or real token spend; `agent-rag-preflight` reports concrete architectural risks anchored to `file:line`.
- **No hosted upload scanner**: Stage 1 scanning runs 100% locally with zero network calls; Stage 2 stays inside whichever coding agent/model you choose.

## License

- Code and scripts (`skills/*/scripts/`, `tests/`, `scripts/`): [MIT License](LICENSE).
- Skill rules and production rubrics (`skills/*/SKILL.md`, `skills/*/references/`): [CC BY 4.0](LICENSE-DOCS).
- Maintainer & Chinese AI Engineering Notes: [ai.codenice.cn](https://ai.codenice.cn/?utm_source=github&utm_medium=readme&utm_campaign=agent_rag_preflight) ([Tutorials](https://ai.codenice.cn/tutorials?utm_source=github&utm_medium=readme&utm_campaign=agent_rag_preflight) · [Interview Bank](https://ai.codenice.cn/interview?utm_source=github&utm_medium=readme&utm_campaign=agent_rag_preflight)).
