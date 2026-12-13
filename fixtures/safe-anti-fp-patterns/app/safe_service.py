"""Negative regression fixture mirroring real safe patterns from LightRAG and deer-flow."""

import asyncio
import json
import re
from datetime import datetime, timezone

import httpx
from langgraph.graph import StateGraph
from openai import AsyncOpenAI, OpenAI


class PatchedModelAdapter:
    """Mirrors deer-flow patched_deepseek.py:134 lc_secrets env-var mapping (must NOT fire R07)."""

    @property
    def lc_secrets(self) -> dict[str, str]:
        return {"api_key": "DEEPSEEK_API_KEY", "llm_api_key": "LLM_API_KEY"}


def create_sdk_clients() -> tuple[OpenAI, AsyncOpenAI]:
    """OpenAI SDK v1+ has a built-in default timeout (must NOT fire R16)."""
    return OpenAI(), AsyncOpenAI()


def archive_batches(db, batch: str, batches: list[str], max_batches: int) -> list:
    """Mirrors deer-flow archive.py:171 parameterized IN ({placeholders}) (must NOT fire R04)."""
    placeholders = ",".join("?" for _ in batches)
    return db.execute(
        f"SELECT id FROM batches WHERE id != ? ORDER BY (id IN ({placeholders})) DESC LIMIT ?",
        [batch, *batches, max_batches],
    ).fetchall()


def safe_parse_json(raw: str) -> dict:
    """Properly guarded json.loads (must NOT fire R12)."""
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {}


def recursive_split_cpu_loop(text: str, separators: list[str]) -> list[str]:
    """Mirrors LightRAG recursive_character.py:358 pure CPU while True loop (must NOT fire R09)."""
    remaining = list(separators)
    parts: list[str] = []
    while True:
        sep = remaining[-1]
        if not sep or not re.search(re.escape(sep), text):
            parts.append(text)
            break
        head, _, text = text.partition(sep)
        parts.append(head)
    return parts


def bounded_agent_loop(client, messages: list[dict], max_steps: int = 8) -> str:
    """Properly bounded while True agent loop (must NOT fire R09)."""
    step = 0
    while True:
        if step >= max_steps:
            break
        step += 1
        resp = client.chat.completions.create(model="o3-mini", messages=messages)
        if resp:
            return "done"
    return "budget_exceeded"


async def daemon_heartbeat() -> None:
    """CancelledError-guarded sleep daemon (must NOT fire R09)."""
    try:
        while True:
            await asyncio.sleep(5)
    except asyncio.CancelledError:
        return


def build_cache_friendly_messages(user_query: str) -> list[dict]:
    """Static system prefix + dynamic timestamp in user message (must NOT fire R08)."""
    system_prompt = "You are a deterministic enterprise SQL analyst. Cite verified columns only."
    now_iso = datetime.now(timezone.utc).isoformat()
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"[{now_iso}] {user_query}"},
    ]


def run_persistent_graph(postgres_saver, state: dict, base_cfg: dict) -> dict:
    """Persistent checkpointer + recursion_limit + dict-unpack config (must NOT fire R10/R13)."""
    graph = StateGraph(dict).compile(checkpointer=postgres_saver)
    graph.invoke(state, config={**base_cfg, "configurable": {"thread_id": "t1"}})
    return graph.invoke(state, config={"recursion_limit": 25})


def safe_lcel_and_static_sql(chain, db, row_id: str, ids: list[str], agent_executor_cls) -> list:
    """LCEL chain.invoke, AgentExecutor default cap, and static SQL concat (must NOT fire R04/R10)."""
    chain.invoke({"question": "hi"})
    agent_executor_cls(agent=None, tools=[])
    db.execute("SELECT id FROM orders " + "WHERE id = ?", (row_id,))
    return db.execute("SELECT id FROM orders WHERE id IN (%s)" % ",".join("?" * len(ids)), ids).fetchall()


def call_partner_with_timeout(payload: dict) -> int:
    """Explicit HTTP timeout (must NOT fire R16)."""
    resp = httpx.post("https://api.example.com/ping", json=payload, timeout=15.0)
    return resp.status_code
