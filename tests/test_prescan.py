"""Unit and fixture regression tests for rag-agent-preflight Stage-1 prescan."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "skills" / "rag-agent-preflight" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import prescan  # noqa: E402
import rules_ast  # noqa: E402
import rules_sinks  # noqa: E402
import walker  # noqa: E402


class TestPreflightPrescan(unittest.TestCase):
    """Verify recall, zero Tier-A false positives, privacy, and anti-starvation."""

    def test_vulnerable_fixture_100pct_recall_and_no_secret_echo(self) -> None:
        fixture = ROOT / "fixtures" / "vulnerable-rag-agent"
        bundle = prescan.build_prescan_bundle(fixture)
        dumped = json.dumps(bundle, ensure_ascii=False)

        for secret in ("sk-fake-demo-preflight-000000000000000000", "FakeDemoPass_98765"):
            self.assertNotIn(secret, dumped, f"Secret value leaked in output: {secret}")

        tier_a = bundle["tier_a_findings"]
        for rid in ("R03", "R04", "R05", "R07", "R08", "R09", "R10", "R12", "R13", "R14"):
            self.assertGreaterEqual(
                tier_a[rid]["total"], 1, f"Expected Tier A rule {rid} to fire on vulnerable fixture"
            )

        tier_b = bundle["tier_b_sinks"]
        for rid in ("R01", "R02", "R06", "R11", "R15", "R16"):
            self.assertGreaterEqual(
                tier_b[rid]["total"], 1, f"Expected Tier B sink {rid} to fire on vulnerable fixture"
            )

        self.assertIn("FastAPI", bundle["tech_stack"])
        self.assertIn("LangGraph", bundle["tech_stack"])
        self.assertIn("Chroma", bundle["tech_stack"])

    def test_safe_fixture_zero_tier_a_false_positives(self) -> None:
        fixture = ROOT / "fixtures" / "safe-anti-fp-patterns"
        bundle = prescan.build_prescan_bundle(fixture)

        for rid, entry in bundle["tier_a_findings"].items():
            self.assertEqual(
                entry["total"],
                0,
                f"Unexpected Tier A false positive on safe fixture for {rid}: {entry['items']}",
            )

        self.assertEqual(bundle["tier_b_sinks"]["R16"]["total"], 0)
        self.assertGreaterEqual(bundle["scan_stats"]["excluded_non_prod_files"], 2)
        self.assertGreaterEqual(bundle["testing"]["test_file_count"], 1)
        self.assertTrue(bundle["env_check"]["has_env_example"])

    def test_include_tests_opt_in_scans_examples_and_tests(self) -> None:
        fixture = ROOT / "fixtures" / "safe-anti-fp-patterns"
        bundle = prescan.build_prescan_bundle(fixture, include_tests=True)
        self.assertEqual(bundle["scan_stats"]["excluded_non_prod_files"], 0)
        self.assertGreaterEqual(bundle["tier_a_findings"]["R07"]["total"], 2)
        self.assertGreaterEqual(bundle["tier_a_findings"]["R13"]["total"], 1)

    def test_round_robin_prevents_backend_starving_frontend(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "backend").mkdir()
            (root / "frontend").mkdir()
            for i in range(25):
                (root / "backend" / f"mod_{i:02d}.py").write_text("x = 1\n", encoding="utf-8")
            for i in range(5):
                (root / "frontend" / f"page_{i}.ts").write_text(
                    "export async function run() {\n"
                    "  const hdr = 'text/event-stream';\n"
                    "  return streamText({ prompt: hdr });\n"
                    "}\n",
                    encoding="utf-8",
                )

            bundle = prescan.build_prescan_bundle(root, max_files=10)
            buckets = bundle["scan_stats"]["bucket_counts"]
            self.assertEqual(buckets["backend"], 5)
            self.assertEqual(buckets["frontend"], 5)
            self.assertTrue(bundle["scan_stats"]["truncated"])
            self.assertGreaterEqual(len(bundle["js_ts_candidates"]), 2)

    def test_sensitive_files_never_opened_via_read_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sensitive = {
                root / ".env": "LLM_API_KEY=sk-never-read-000000000000000000\n",
                root / ".env_backup.json": '{"api_key": "never-read-backup-123456"}',
                root / "secrets.json": '{"jwt_secret": "never-read-json-123456"}',
                root / "private.key": "-----BEGIN PRIVATE KEY-----\n",
            }
            for p, content in sensitive.items():
                p.write_text(content, encoding="utf-8")
            (root / "app.py").write_text("import logging\nlogger = logging.getLogger(__name__)\n")

            orig_read = Path.read_text

            def guarded_read(self_path: Path, *args, **kwargs):
                if self_path.resolve() in {s.resolve() for s in sensitive}:
                    raise AssertionError(f"Sensitive file opened: {self_path}")
                return orig_read(self_path, *args, **kwargs)

            with mock.patch.object(Path, "read_text", guarded_read):
                bundle = prescan.build_prescan_bundle(root)

            self.assertGreaterEqual(bundle["scan_stats"]["skipped_sensitive_files"], 4)
            self.assertTrue(bundle["observability"]["has_structured_logging"])
            self.assertEqual(len(bundle["env_check"]["missing_env_example"]), 1)

    def test_cli_output_paths_and_write_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            target.mkdir()
            (target / "main.py").write_text("x = 1\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_inside = prescan.main([str(target), "--out", str(target / "leak.json")])
            self.assertEqual(rc_inside, 2)
            self.assertFalse((target / "leak.json").exists())

            out_file = Path(tmp) / "out" / "prescan.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_ok = prescan.main([str(target), "--out", str(out_file), "--pretty"])
            self.assertEqual(rc_ok, 0)
            self.assertTrue(out_file.exists())
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["project_name"], "repo")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_missing = prescan.main([str(Path(tmp) / "does-not-exist")])
            self.assertEqual(rc_missing, 1)

    def test_edge_cases_ast_and_helpers(self) -> None:
        code = (
            "import json, os, uuid\n"
            "from langchain.agents import AgentExecutor\n"
            "def f(cur, x, raw):\n"
            "    cur.execute('SELECT id FROM t WHERE k=' + x)\n"
            "    cur.execute('DELETE FROM t WHERE k={}'.format(x))\n"
            "    os.system('ls')\n"
            "    system_prompt = f'id={uuid.uuid4()}'\n"
            "    msg = {'role': 'system', 'content': f'id={uuid.uuid4()}'}\n"
            "    AgentExecutor(agent=None, tools=[])\n"
            "    try:\n"
            "        return json.loads(raw), system_prompt, msg\n"
            "    finally:\n"
            "        pass\n"
        )
        res = rules_ast.analyze_python_tier_a(code, "edge.py")
        self.assertEqual(len(res["R04"]), 2)
        self.assertEqual(len(res["R05"]), 1)
        self.assertEqual(len(res["R08"]), 2)
        self.assertEqual(len(res["R10"]), 1)
        self.assertEqual(len(res["R12"]), 1)

        # Syntax error resilience
        self.assertEqual(rules_ast.analyze_python_tier_a("def broken(:\n", "bad.py")["R04"], [])
        self.assertEqual(
            rules_sinks.analyze_python_tier_b_sinks("def broken(:\n", "bad.py")["R01"], []
        )

        # Nested function sink calls must never be double-counted
        nested = (
            "def outer(collection):\n"
            "    def inner(q):\n"
            "        return collection.query(query_texts=[q])\n"
            "    return inner\n"
        )
        nested_sinks = rules_sinks.analyze_python_tier_b_sinks(nested, "nested.py")
        self.assertEqual(len(nested_sinks["R01"]), 1)

        # Slug & path helpers
        self.assertEqual(prescan.safe_project_slug(".."), "project")
        self.assertEqual(prescan.safe_project_slug("My RAG/App"), "My-RAG-App")
        self.assertEqual(prescan.default_save_path("demo").name, "prescan.json")
        self.assertTrue(walker.is_sensitive_file(Path(".env.local")))
        self.assertFalse(walker.is_sensitive_file(Path(".env.example")))
        self.assertTrue(walker.classify_file_role("scripts/model_examples/demo.py")[2])
        self.assertTrue(walker.classify_file_role("backend/extension_test_fixtures/a.py")[2])


if __name__ == "__main__":
    unittest.main()
