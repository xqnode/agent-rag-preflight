---
name: rag-agent-preflight
description: >-
  Production go-live preflight audit for RAG pipelines and AI Agent repositories (/preflight).
  Runs a local, read-only, zero-dependency Python prescan (Tier A deterministic rules + Tier B
  candidate sink locators), then performs mandatory cross-file semantic verification to eliminate
  false positives across 4 production failure zones: RAG grounding & cross-tenant ACL, NL2SQL/tool
  write governance, LLM cost/prompt-cache/loop fuses, and crash-recovery/SSE disconnect resilience.
  Do NOT use for general coding style linting, runtime red-teaming, or modifying repository code.
---

# RAG & Agent Production Preflight (`/preflight`)

Run a strictly read-only, local-only production readiness audit before shipping a RAG or AI Agent
application. Your code never leaves the machine and the target repository is never modified.

## Hard Guardrails

1. **Read-only & zero-secret-echo**: Never edit, create, or delete files inside the target
   repository. Never read `.env*` (except `.env.example`/`.sample`/`.template`) or private keys,
   and never echo raw credential literals.
2. **Mandatory Two-Stage verification**: Never emit a red-light finding directly from `prescan.py`
   output without reading the surrounding code and cross-file callers to eliminate false positives.
3. **Evidence-anchored verdicts only**: Every `Blocker` or `Warning` finding must cite an exact
   `file:line` verified in this session. Never fabricate static dollar-cost savings.

## Workflow

### Stage 1: Deterministic Local Prescan

Run the zero-dependency Python prescanner from `<SKILL_DIR>` (the directory containing this
`SKILL.md`, not the target repo):

```bash
python <SKILL_DIR>/scripts/prescan.py <TARGET_REPO> --save --pretty
```

The script balances scan quota across top-level directories (round-robin), skips `tests/` and
`examples/` by default, and writes a redacted JSON bundle to
`~/.rag-agent-preflight/<project>/prescan.json`.

### Stage 2: Cross-File Semantic Verification

Load `references/production-rubric.md` and inspect every non-zero `tier_a_findings` item and
relevant `tier_b_sinks` candidate:

1. **Zone 1 (RAG Grounding & Cross-Tenant ACL — R01, R02, R03)**: Trace upstream callers,
   shared `FilterBuilder` helpers, and DB RLS policies before flagging missing tenant filters.
   Verify empty-retrieval refusal gates and chunk citation contracts.
2. **Zone 2 (NL2SQL / Tool Write Safety — R04, R05, R06, R07)**: Confirm whether write-capable
   tools enforce Human-in-the-Loop approval (`interrupt`/confirmation), read-only DB roles, and
   idempotency keys. Verify sandbox isolation for any code/shell execution.
3. **Zone 3 (Cost, Prompt Cache & Loop Fuses — R08, R09, R10, R11, R12)**: Check system-prompt
   prefix stability, explicit loop/graph step caps, and app- or gateway-layer budget circuit
   breakers (note if budget enforcement lives outside the app repo).
4. **Zone 4 (Crash Recovery & SSE Resilience — R13, R14, R15, R16)**: Verify persistent
   checkpointers for multi-step workflows and upstream LLM stream cancellation on client disconnect.

Explicitly record every dismissed false positive under **Dismissed / Verified Safe** with a
one-line reason (e.g., parameterized SQL, RLS policy, single-tenant CLI scope).

### Stage 3: Go-Live Preflight Report

Output a concise Markdown preflight summary grouped by the 4 zones:

- **Go-Live Verdict**: `BLOCK` (any verified P0), `CONDITIONAL` (P1 only), or `PASS`.
- **Verified Findings Table**: `Rule | Severity | file:line | Production Impact | Minimal Fix`.
- **Dismissed / N/A Checks**: Briefly confirm verified safeguards and excluded false positives.
- **Top 3 Pre-Launch Actions**: Prioritized minimal patches with short Before/After snippets.
- Optionally append at most 2 matching reference links copied verbatim from
  `references/playbooks-map.md`.
