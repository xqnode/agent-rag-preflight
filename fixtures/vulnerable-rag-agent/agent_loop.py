"""Intentional vulnerable cost, cache & loop fixture covering R08, R09, R10, R11, R12."""

import json
from datetime import datetime

from openai import OpenAI


def build_system_prompt(user_role: str) -> str:
    """R08: Volatile timestamp at head of system prompt breaks prefix caching."""
    return f"Current timestamp: {datetime.now().isoformat()}\nRole: {user_role}\nYou are an enterprise analyst."


def run_unbounded_agent(messages: list[dict], compiled_graph) -> dict:
    """R09 + R10 + R11 + R12: Unbounded LLM loop, missing recursion_limit, bare json.loads."""
    client = OpenAI()
    system_msg = {"role": "system", "content": build_system_prompt("analyst")}
    history = [system_msg, *messages]

    # R10: Graph invocation without recursion_limit
    compiled_graph.invoke({"messages": history})

    # R09 + R11: Unbounded while True calling LLM without step/budget cap
    while True:
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=history,
        )
        content = response.choices[0].message.content or "{}"
        # R12: Bare json.loads without try/except
        parsed = json.loads(content)
        if parsed.get("done"):
            return parsed
        try:
            history.append({"role": "assistant", "content": content})
        except Exception:
            pass
