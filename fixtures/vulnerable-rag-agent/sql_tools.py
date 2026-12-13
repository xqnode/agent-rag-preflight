"""Intentional vulnerable NL2SQL & tool fixture covering R04, R05, R06, R07."""

import subprocess

from langchain_core.tools import tool

# R07: Synthetic test-only credential fixtures (never real secrets)
SERVICE_API_KEY = "sk-fake-demo-preflight-000000000000000000"
PRIMARY_DB_URL = "postgresql+asyncpg://admin:FakeDemoPass_98765@127.0.0.1:5432/prod"


def query_customer_orders(cursor, customer_name: str):
    """R04: Unparameterized SQL interpolation."""
    sql = f"SELECT id, total FROM orders WHERE customer = '{customer_name}'"
    return cursor.execute(sql).fetchall()


@tool
def run_diagnostic_shell(command: str) -> str:
    """R05: Unsandboxed shell=True and eval inside agent tool."""
    if command.startswith("calc:"):
        return str(eval(command.removeprefix("calc:")))
    out = subprocess.run(command, shell=True, capture_output=True, text=True)
    return out.stdout


@tool
def cancel_order(cursor, order_id: str) -> str:
    """R06: Direct destructive SQL write tool without HITL approval or idempotency."""
    cursor.execute("DELETE FROM orders WHERE id = ?", (order_id,))
    return f"deleted {order_id}"
