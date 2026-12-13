"""Unit test file intentionally containing fake secrets & unbounded stub (excluded by default)."""

TEST_TOKEN = "sk-fake-unit-test-excluded-000000000000000"


def test_placeholder(client):
    while True:
        client.invoke({"ok": True})
        break
