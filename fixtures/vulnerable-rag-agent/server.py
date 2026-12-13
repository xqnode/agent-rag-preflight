"""Intentional vulnerable server & SSE fixture covering R13, R14, R15, R16."""

import httpx
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import StateGraph

app = FastAPI()

# R14: Process-local mutable session store in web server module
sessions: dict[str, list[dict]] = {}

# R13: Graph compiled without checkpointer and with non-persistent MemorySaver
stateless_graph = StateGraph(dict).compile()
inmemory_graph = StateGraph(dict).compile(checkpointer=MemorySaver())


def push_erp_webhook(payload: dict) -> int:
    """R16: Raw outbound HTTP call missing explicit timeout."""
    resp = httpx.post("https://erp.internal.example/webhook", json=payload)
    return resp.status_code


@app.post("/stream")
async def stream_answer(session_id: str, prompt: str, llm_client):
    """R15: SSE generator never checks request.is_disconnected() or CancelledError."""
    sessions.setdefault(session_id, []).append({"role": "user", "content": prompt})

    async def event_gen():
        stream = await llm_client.chat.completions.create(
            model="gpt-4o-mini",
            messages=sessions[session_id],
            stream=True,
        )
        async for chunk in stream:
            yield f"data: {chunk}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")
