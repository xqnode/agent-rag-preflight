# Production Go-Live Rubric (4 Failure Zones × 16 Rules)

Every finding produced during `/preflight` must pass Stage-2 host-agent semantic verification.
Never auto-convict a Tier B sink or an unverified Tier A candidate without inspecting callers.

## Severity Scale

- **P0 (Blocker)**: Direct cross-tenant data leak, unparameterized SQL/shell injection, real
  hardcoded credential, unsandboxed write tool without approval, or runaway infinite LLM loop.
- **P1 (Warning)**: Prompt-cache prefix busting, missing crash-recovery checkpointer in long-running
  multi-step workflows, zombie SSE upstream streaming on client disconnect, or unguarded JSON parse.
- **Info / N/A**: Single-tenant CLI scripts where multi-tenant ACL or DB persistence does not apply,
  or budget controls delegated to an external AI gateway.

## Zone 1: RAG Grounding & Cross-Tenant ACL

### R01 (Tier B) — Vector Retrieval Tenant / ACL Filtering
- **Verify**: Trace upstream callers of vector `query`/`search` calls for `tenant_id` / ACL filters,
  shared `FilterBuilder` wrappers, or PostgreSQL Row-Level Security (RLS).
- **Bad vs Good**:
```python
# Bad: global collection query leaks cross-tenant chunks
docs = collection.query(query_texts=[q], n_results=5)

# Good: enforce authenticated tenant_id filter from server session (never user prompt)
docs = collection.query(query_texts=[q], n_results=5, where={"tenant_id": auth.tenant_id})
```

### R02 (Tier B) — Empty-Retrieval Refusal & Verifiable Citations
- **Verify**: Check whether low-score or empty retrieval aborts generation with an explicit refusal,
  and whether retrieved chunk IDs are bound to verifiable citations.

### R03 (Tier A) — Whole-Document Vector Ingestion
- **Verify**: Confirm whether upstream ingestion already chunks documents before calling `.add()` /
  `.upsert()`. Passing raw whole files degrades recall and blows context windows.

## Zone 2: NL2SQL / Tool Calling Safety & Write Governance

### R04 (Tier A) — Unparameterized SQL Interpolation
- **Verify**: Confirm query parameters are bound safely. Parameterized `IN ({placeholders})` where
  `placeholders` only expands `?` or `%s` with a bound `params` list is safe and must be dismissed.
- **Bad vs Good**:
```python
# Bad: LLM or user variable interpolated directly into SQL
cursor.execute(f"SELECT * FROM orders WHERE customer = '{customer}'")

# Good: strict bound parameters + read-only DB role + LIMIT
cursor.execute("SELECT id, total FROM orders WHERE customer = ? LIMIT 100", (customer,))
```

### R05 (Tier A) — Unsandboxed `eval` / `exec` / `shell=True`
- **Verify**: Confirm whether execution runs inside an isolated container/MicroVM sandbox. Running
  model-generated expressions in the host Python process is an immediate P0 blocker.

### R06 (Tier B) — Write-Capable Tools Without HITL or Idempotency
- **Verify**: For any tool executing `INSERT`/`UPDATE`/`DELETE` or external state-mutating HTTP
  calls, check for Human-in-the-Loop approval (`interrupt` / confirmation token) and an idempotency
  key so agent retries cannot duplicate orders, refunds, or mutations.

### R07 (Tier A) — Hardcoded Credentials (Redacted)
- **Verify**: Confirm hit is a real credential or non-placeholder DB password. Uppercase env-var name
  mappings (e.g., LangChain `lc_secrets`) are safe and excluded automatically. Never echo raw values.

## Zone 3: LLM Cost Control, Prompt Cache & Loop Fuses

### R08 (Tier A) — Prompt Cache Prefix Busting
- **Verify**: Check whether volatile values (`datetime.now()`, `uuid4()`, per-request IDs) are
  interpolated anywhere inside the `system` prompt (invalidating OpenAI/Anthropic prefix caching
  for all tokens and turns that follow; the earlier the position, the higher the cache waste).
- **Bad vs Good**:
```python
# Bad: timestamp at byte 0 busts prefix cache every second
system_msg = f"Now: {datetime.now().isoformat()}\nYou are an enterprise analyst..."

# Good: keep system prefix byte-identical; put volatile metadata in the user turn
messages = [
    {"role": "system", "content": STATIC_SYSTEM_PREFIX},
    {"role": "user", "content": f"[{now_iso}] {user_query}"},
]
```

### R09 (Tier A) — Unbounded Agent/LLM `while True` Loop
- **Verify**: Confirm every `while True` invoking an LLM/Tool/HTTP call enforces an explicit step,
  turn, or token budget ceiling. Pure CPU text loops and `CancelledError`-guarded sleep daemons are
  safe and excluded.

### R10 (Tier A) — Missing `recursion_limit` / Disabled `max_iterations`
- **Verify**: Confirm LangGraph `.invoke`/`.ainvoke`/`.astream` passes a bounded `recursion_limit`
  (either directly or via a shared runner helper) and `AgentExecutor` does not disable its default
  cap with `max_iterations=None`.

### R11 (Tier B) — LLM Budget Circuit Breaker
- **Verify**: Check for per-request / per-tenant token or dollar budget enforcement either in app
  middleware or an AI gateway. Omitting `max_tokens` alone is Info-level, never a P0 red light.

### R12 (Tier A) — Bare `json.loads` / Silent `except: pass`
- **Verify**: Ensure LLM tool arguments and structured JSON outputs are parsed inside `try/except`
  with schema validation (Pydantic/Zod) rather than crashing or silently swallowing failures.

## Zone 4: Long-Task Crash Recovery & SSE Streaming Resilience

### R13 (Tier A) — Unpersisted `StateGraph` / `MemorySaver` in Production
- **Verify**: Multi-step or human-approval workflows compiled without a checkpointer or using
  `MemorySaver()` lose in-flight state on restart or multi-worker routing. Use Postgres/Redis/SQLite
  checkpointers in production.

### R14 (Tier A) — Process-Local Mutable Session State
- **Verify**: Module-level `sessions = {}` dicts inside FastAPI/Flask servers split state across
  workers and leak memory unboundedly. Mark `N/A` for single-process local CLIs.

### R15 (Tier B) — SSE / Streaming Disconnect & Client Stream Lifecycle
- **Verify**: Check whether `StreamingResponse` / `EventSourceResponse` / `StreamResponse`
  generators monitor `request.is_disconnected()` / `asyncio.CancelledError` and close upstream LLM
  streams inside `finally`, and whether raw client HTTP streaming calls (`requests.*(..., stream=True)`
  or `httpx.stream`) use `with` or `try/finally: response.close()` across retries and early exits.

### R16 (Tier B) — Outbound HTTP Timeout & Offline Eval Presence
- **Verify**: Check raw `requests`/`httpx` tool calls for explicit timeouts (OpenAI/Anthropic SDK
  v1+ constructors carry defaults and are excluded). Note whether any offline regression/eval suite
  exists before deployment.
