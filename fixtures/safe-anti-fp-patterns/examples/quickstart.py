"""Example script intentionally using MemorySaver and eval (must be excluded by default walker)."""

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import StateGraph

EXAMPLE_SECRET = "sk-fake-example-excluded-00000000000000000"
demo_graph = StateGraph(dict).compile(checkpointer=MemorySaver())


def quick_eval(expr: str):
    return eval(expr)
