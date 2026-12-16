---
name: agent-rag-preflight
description: >-
  Production go-live preflight audit for AI Agent repositories and RAG pipelines (/preflight).
  Runs a local, read-only, zero-dependency Python prescan (Tier A deterministic rules + Tier B
  candidate sink locators), then performs mandatory cross-file semantic verification to eliminate
  false positives across 4 production failure zones: RAG grounding & cross-tenant ACL, NL2SQL/tool
  write governance, LLM cost/prompt-cache/loop fuses, and crash-recovery/SSE disconnect resilience.
  Do NOT use for general coding style linting, runtime red-teaming, or modifying repository code.
---

# AI Agent & RAG Production Preflight (`/preflight`)

Run a strictly read-only production readiness audit before shipping an AI Agent or RAG app.
Stage 1 (`prescan.py`) runs 100% locally with zero network calls; Stage 2 semantic review runs
inside your chosen host coding agent under that host's own model/privacy boundary.

## Hard Guardrails

1. **Read-only & zero-secret-echo**: Never edit, create, or delete files inside the target
   repository. Sensitive files (`.env*` except templates, private keys, service-account JSONs by
   name/extension) are skipped automatically, and all JSON output is globally redacted.
2. **Mandatory Two-Stage verification**: Never emit a red-light finding directly from `prescan.py`
   without reading surrounding code and cross-file callers to eliminate false positives.
3. **Evidence-anchored verdicts only**: Every `Blocker` or `Warning` must cite a verified
   `file:line`. Never fabricate static dollar-cost savings.

## Workflow

### Stage 1: Deterministic Local Prescan

Run the zero-dependency prescanner with `-B` (no `.pyc` writes) from `<SKILL_DIR>`:

```bash
python -B <SKILL_DIR>/scripts/prescan.py <TARGET_REPO> --save --pretty
```

The script balances discovery round-robin across top-level directories, skips `tests/` and
`examples/` by default, isolates file parse errors in `scan_stats.parse_errors`, and writes a
redacted JSON bundle to `~/.agent-rag-preflight/<project>/prescan.json`. If `scan_stats.truncated`
is `true`, raise `--max-files` or scan a specific subdirectory; if a rule sets `"truncated": true`,
re-run with `--max-per-rule 0` when full enumeration is required.

### Stage 2: Cross-File Semantic Verification

Load `references/production-rubric.md` and inspect every non-zero `tier_a_findings` item and
relevant `tier_b_sinks` candidate (also report any `scan_stats.parse_errors` as unverified):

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

### Stage 3: Offline HTML & Markdown Go-Live Report

Write verified results to `~/.agent-rag-preflight/<project>/report_input.json` (`project_name`,
`lang`: `"zh"` for Chinese requests or `"en"` for English, `verdict`: `BLOCK|CONDITIONAL|PASS`,
`verdict_summary`, `scan_stats`, `zones` keyed by `zone_1_rag`..`zone_4_resilience` with `status`:
`BLOCK|WARN|PASS|N/A` and `score`/`summary`, `findings` with `rule_id`/`severity` (`P0|P1|Info`)/
`title`/`file`/`line`/`impact`/`fix_summary`/`before_code`/`after_code`, `top_actions`, `dismissed`,
`unverified`, and ≤2 verbatim `playbooks` URLs from `references/playbooks-map.md`; write report
prose in the user's language and match `lang`), then render offline HTML:

```bash
python -B <SKILL_DIR>/scripts/render_report.py ~/.agent-rag-preflight/<project>/report_input.json --project <TARGET_REPO> --open
```

Return a concise Markdown summary in chat: **Go-Live Verdict**, verified `file:line` findings,
**Dismissed & Unverified** items, **Top 3 Pre-Launch Actions**, and the saved `report.html` path.
