# Verified Production Preflight Gallery (Locked Commit SHAs)

Every report in this gallery was generated using the full `agent-rag-preflight` Two-Stage + Stage-3 pipeline (`prescan.py` -> manual line-by-line Stage-2 cross-file review -> `render_report.py`) against an exact `upstream/main` commit SHA.

> **Scope & framing**: These reports compare **Default OSS Single-Tenant Setup vs. Multi-Tenant Enterprise Production Readiness**. Open-source frameworks intentionally optimize for zero-friction local onboarding (e.g., single-node SQLite/JSON stores, open dev auth, opt-in HITL approval). Flagging those defaults highlights the configuration checklist required before exposing a deployment to multi-tenant enterprise traffic — not framework "vulnerabilities". Genuine runtime bugs surfaced during auditing were reported upstream via PRs ([HKUDS/LightRAG#5196](https://github.com/HKUDS/LightRAG/pull/5196), [agentscope-ai/agentscope#4743](https://github.com/agentscope-ai/agentscope/pull/4743)).

## Benchmark Summary

| Repository | Locked `upstream/main` SHA | Production Files | Verdict (Default Setup) | Verified Gaps | Dismissed / Verified Safe | Live Preview & Input |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| [HKUDS/LightRAG](https://github.com/HKUDS/LightRAG) | `ff0190dc` | 450 | `BLOCK` | 1 P0 · 3 P1 | 7 | [Live Report](https://xqnode.github.io/agent-rag-preflight/gallery/lightrag/report.html) · [report_input.json](lightrag/report_input.json) |
| [bytedance/deer-flow](https://github.com/bytedance/deer-flow) | `037bbdc1` | 1,827 | `CONDITIONAL` | 0 P0 · 3 P1 · 1 Info | 12 | [Live Report](https://xqnode.github.io/agent-rag-preflight/gallery/deer-flow/report.html) · [report_input.json](deer-flow/report_input.json) |
| [agentscope-ai/agentscope](https://github.com/agentscope-ai/agentscope) | `64e1ac65` | 744 | `BLOCK` | 2 P0 · 2 P1 · 1 Info | 6 | [Live Report](https://xqnode.github.io/agent-rag-preflight/gallery/agentscope/report.html) · [report_input.json](agentscope/report_input.json) |

## Key Takeaways Across All 3 Repositories

1. **Why Stage-2 semantic verification matters**: Across 3,021 scanned production files, 25 documented dismissal / verified-safe entries explicitly cleared static candidates and default guards (hardcoded SQL migrations, double-quoted identifiers, bound `?`/`$1` parameters, built-in empty-retrieval refusal gates, `LocalSandboxProvider` host-bash disabled guards, regex `.search()` false hits, and creator-scoped SSE disconnect cancellation).
2. **Most common enterprise go-live gaps**: Multi-tenant identity/ACL enforcement (R01), opt-in HITL tool approval and stdio MCP allowlists (R06), replacing single-node SQLite/JSON/local backends with shared PostgreSQL/Redis (R13/R14), and enforcing cluster-wide per-tenant LLM spend circuit breakers at an AI gateway (R11).

## Upstream Bug Fixes Submitted During Auditing

Auditing real repositories with `agent-rag-preflight` also surfaced genuine runtime bugs that were submitted upstream via PR:

- **HKUDS/LightRAG**: [PR #5196](https://github.com/HKUDS/LightRAG/pull/5196) (**Merged**) — close upstream async LLM streams reliably on SSE client disconnect (ASGI 2.3/2.4).
- **agentscope-ai/agentscope**: [PR #4743](https://github.com/agentscope-ai/agentscope/pull/4743) — isolate concurrent AG-UI protocol streams to prevent cross-request state contamination.

## Regenerating Any Gallery Report Locally

Each `report_input.json` embeds its verified, redacted `file:line` snippets so anyone can regenerate the exact offline HTML report locally with zero external dependencies:

```bash
python -B skills/agent-rag-preflight/scripts/render_report.py gallery/lightrag/report_input.json --out /tmp/lightrag-report.html --open
python -B skills/agent-rag-preflight/scripts/render_report.py gallery/deer-flow/report_input.json --out /tmp/deer-flow-report.html --open
python -B skills/agent-rag-preflight/scripts/render_report.py gallery/agentscope/report_input.json --out /tmp/agentscope-report.html --open
```
