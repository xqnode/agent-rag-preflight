"""Unit and regression tests for agent-rag-preflight Stage-1 prescan."""

from __future__ import annotations

import ast
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "skills" / "agent-rag-preflight" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import prescan  # noqa: E402
import rules_ast  # noqa: E402
import rules_sinks  # noqa: E402
import walker  # noqa: E402


def _locs(entry: dict) -> set[tuple[str, int]]:
    return {(it["file"], it["line"]) for it in entry["items"]}


def _tier_a(code: str, rel: str = "mod.py") -> dict:
    return rules_ast.analyze_python_tier_a(ast.parse(code), code, rel)


def _tier_b(code: str, rel: str = "mod.py") -> dict:
    return rules_sinks.analyze_python_tier_b_sinks(ast.parse(code), rel)


class TestPreflightPrescan(unittest.TestCase):
    """Verify exact fixture recall, zero Tier-A FPs, privacy, and Codex regressions."""

    def test_vulnerable_fixture_exact_evidence_sets_and_no_secret_echo(self) -> None:
        fixture = ROOT / "fixtures" / "vulnerable-rag-agent"
        bundle = prescan.build_prescan_bundle(fixture)
        dumped = json.dumps(bundle, ensure_ascii=False)

        for secret in ("sk-fake-demo-preflight-000000000000000000", "FakeDemoPass_98765"):
            self.assertNotIn(secret, dumped)

        ta = bundle["tier_a_findings"]
        self.assertEqual(_locs(ta["R03"]), {("rag_service.py", 9)})
        self.assertEqual(_locs(ta["R04"]), {("sql_tools.py", 15)})
        self.assertEqual(_locs(ta["R05"]), {("sql_tools.py", 22), ("sql_tools.py", 23)})
        self.assertEqual(_locs(ta["R07"]), {("sql_tools.py", 8), ("sql_tools.py", 9)})
        self.assertEqual(_locs(ta["R08"]), {("agent_loop.py", 11)})
        self.assertEqual(_locs(ta["R09"]), {("agent_loop.py", 24)})
        self.assertEqual(_locs(ta["R10"]), {("agent_loop.py", 21)})
        self.assertEqual(_locs(ta["R12"]), {("agent_loop.py", 31), ("agent_loop.py", 36)})
        self.assertEqual(_locs(ta["R13"]), {("server.py", 15), ("server.py", 16)})
        self.assertEqual(_locs(ta["R14"]), {("server.py", 12)})

        tb = bundle["tier_b_sinks"]
        self.assertEqual(_locs(tb["R01"]), {("rag_service.py", 14)})
        self.assertEqual(_locs(tb["R02"]), {("rag_service.py", 12)})
        self.assertEqual(_locs(tb["R06"]), {("sql_tools.py", 19), ("sql_tools.py", 28)})
        self.assertIn(("rag_service.py", 18), _locs(tb["R11"]))
        self.assertIn(("agent_loop.py", 25), _locs(tb["R11"]))
        self.assertEqual(_locs(tb["R15"]), {("server.py", 39)})
        self.assertFalse(tb["R15"]["items"][0]["has_local_disconnect_guard"])
        self.assertEqual(_locs(tb["R16"]), {("server.py", 21)})

    def test_safe_fixture_zero_tier_a_fps_and_proved_participation(self) -> None:
        fixture = ROOT / "fixtures" / "safe-anti-fp-patterns"
        bundle = prescan.build_prescan_bundle(fixture)

        # Prove app/safe_service.py was genuinely scanned (anti-false-green guard).
        self.assertGreaterEqual(bundle["scan_stats"]["scanned_files"], 1)
        self.assertIn(
            "app/safe_service.py", {it["file"] for it in bundle["tier_b_sinks"]["R11"]["items"]}
        )

        for rid, entry in bundle["tier_a_findings"].items():
            self.assertEqual(entry["total"], 0, f"Unexpected Tier A FP {rid}: {entry['items']}")

        self.assertEqual(bundle["tier_b_sinks"]["R16"]["total"], 0)
        self.assertGreaterEqual(bundle["scan_stats"]["excluded_non_prod_files"], 2)
        self.assertGreaterEqual(bundle["testing"]["test_file_count"], 1)
        self.assertTrue(bundle["env_check"]["has_env_example"])

    def test_p0_privacy_write_guards_and_global_redaction(self) -> None:
        # P0-04: Bytecode writing disabled at module import.
        self.assertTrue(sys.dont_write_bytecode)

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            target.mkdir()
            # P0-02: Service-account and private-key JSONs must never be opened.
            for fname in (
                ".env",
                "private_key.json",
                "service-account.json",
                "firebase-adminsdk-dev.json",
            ):
                (target / fname).write_text(
                    '{"private_key": "-----BEGIN PRIVATE KEY-----"}', encoding="utf-8"
                )

            # P0-03: Secret token inside filename and @tool symbol name must be scrubbed everywhere.
            marker = "ghp_" + "Abc9" * 9
            (target / f"{marker}.py").write_text(
                f"from langchain_core.tools import tool\n"
                f"api_key = '{marker}'\n"
                f"@tool\ndef {marker}():\n    return 1\n",
                encoding="utf-8",
            )

            orig_open = Path.open
            sensitive_names = {
                ".env",
                "private_key.json",
                "service-account.json",
                "firebase-adminsdk-dev.json",
            }

            def guarded_open(self_p: Path, *args, **kwargs):
                if self_p.name in sensitive_names:
                    raise AssertionError(f"Sensitive file opened: {self_p}")
                return orig_open(self_p, *args, **kwargs)

            out_file = Path(tmp) / "out" / "prescan.json"
            buf = io.StringIO()
            with mock.patch.object(Path, "open", guarded_open), redirect_stdout(buf):
                rc = prescan.main([str(target), "--out", str(out_file)])
            self.assertEqual(rc, 0)
            self.assertNotIn(marker, buf.getvalue())
            self.assertNotIn(marker, out_file.read_text(encoding="utf-8"))
            parsed = json.loads(buf.getvalue())
            self.assertGreaterEqual(parsed["scan_stats"]["skipped_sensitive_files"], 4)

            # Cross-platform unconditional target-repo write refusal (--out inside repo & bad dir)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_inside = prescan.main([str(target), "--out", str(target / "leak.json")])
            self.assertEqual(rc_inside, 2)
            self.assertFalse((target / "leak.json").exists())

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_missing = prescan.main([str(Path(tmp) / "no-such-dir")])
            self.assertEqual(rc_missing, 1)

            # --save writes outside target into mocked HOME/.agent-rag-preflight/
            fake_home = Path(tmp) / "fake_home"
            fake_home.mkdir()
            buf = io.StringIO()
            with mock.patch.object(Path, "home", return_value=fake_home), redirect_stdout(buf):
                rc_save = prescan.main([str(target), "--save"])
            self.assertEqual(rc_save, 0)
            self.assertTrue((fake_home / ".agent-rag-preflight" / "repo" / "prescan.json").exists())

            # P0-01: Extended-length Windows path alias (\\?\) must still be blocked.
            if os.name == "nt":
                ext_alias = Path(f"\\\\?\\{target.resolve()}") / "leak.json"
                self.assertTrue(prescan.is_inside_directory(ext_alias, target))
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc_ext = prescan.main([str(target), "--out", str(ext_alias)])
                self.assertEqual(rc_ext, 2)
                self.assertFalse((target / "leak.json").exists())

    def test_p1_tier_a_r03_r04_r05_r08_r09_r10_r12_r13_r14_precision(self) -> None:
        # P1-01: R04 catches ",".join(user_values) and allows variable-indirected safe placeholders.
        bad_sql = (
            "def f(db, user_values, owner):\n"
            "    vals = ','.join(user_values)\n"
            "    db.execute(f'SELECT id FROM t WHERE id IN ({vals}) AND owner=?', [owner])\n"
        )
        self.assertEqual(len(_tier_a(bad_sql)["R04"]), 1)
        safe_sql = (
            "def f(db, ids):\n"
            "    slots = ','.join('?' for _ in ids)\n"
            "    sql = f'SELECT id FROM t WHERE id IN ({slots})'\n"
            "    db.execute(sql, ids)\n"
        )
        self.assertEqual(len(_tier_a(safe_sql)["R04"]), 0)

        # P1-02: R03 scoped to same function; unrelated read or splitter comment cannot pollute.
        unrelated = (
            "def cfg(p): return p.read_text()\ndef ing(col, chunks): col.add(documents=chunks)\n"
        )
        self.assertEqual(len(_tier_a(unrelated)["R03"]), 0)
        comment_bypass = (
            "def ing(col, p):\n"
            "    raw = p.read_text()\n"
            "    col.add(documents=[raw])  # split_text later\n"
        )
        self.assertEqual(len(_tier_a(comment_bypass)["R03"]), 1)

        # P1-03: R09 real loop guard vs print(budget) / step>=8 / requests.get.
        loop_cases = (
            "import requests\n"
            "def bad1(c, budget):\n"
            "    while True:\n"
            "        print(budget)\n"
            "        c.invoke('x')\n"
            "def bad2(url):\n"
            "    while True:\n"
            "        requests.get(url)\n"
            "def ok1(c):\n"
            "    step = 0\n"
            "    while True:\n"
            "        step += 1\n"
            "        if step >= 8:\n"
            "            break\n"
            "        c.invoke('x')\n"
        )
        self.assertEqual(len(_tier_a(loop_cases)["R09"]), 2)

        # P1-03 + Claude P1-1..4: R10 LCEL chain/AgentExecutor default/{**base} vs self.graph/None.
        r10_code = (
            "from langgraph.graph import StateGraph\n"
            "from langchain.agents import AgentExecutor\n"
            "class Svc:\n"
            "    def f(self, graph, chain, llm, tid, base):\n"
            "        chain.invoke({'q': 1})\n"
            "        AgentExecutor(agent=None, tools=[])\n"
            "        AgentExecutor(agent=None, tools=[], max_iterations=None)\n"
            "        graph.invoke({'a': 1}, config={'recursion_limit': 3})\n"
            "        graph.invoke({'a': 1}, config={**base, 'configurable': {'thread_id': tid}})\n"
            "        graph.invoke({'a': 2})\n"
            "        graph.invoke({'a': 3}, config={'configurable': {'thread_id': tid}})\n"
            "        self.graph.invoke({'a': 4})\n"
            "        llm.invoke('hello')\n"
        )
        self.assertEqual(len(_tier_a(r10_code)["R10"]), 4)

        # Claude P1-5: Pure constant SQL literal concat & % placeholder must NOT fire R04.
        static_sql = (
            "def f(db, x, ids):\n"
            "    db.execute('SELECT a FROM t ' + 'WHERE id=?', (x,))\n"
            "    db.execute('SELECT a FROM t WHERE id IN (%s)' % ','.join('?' * len(ids)), ids)\n"
        )
        self.assertEqual(len(_tier_a(static_sql)["R04"]), 0)

        # P1-05: R05 alias/@function_tool, R08 AnnAssign/reassign, R12 except, R13/R14 variants.
        p105_code = (
            "import datetime, json\n"
            "from collections import defaultdict\n"
            "from subprocess import run\n"
            "from agents import function_tool\n"
            "from fastapi import FastAPI\n"
            "from langgraph.graph import StateGraph\n"
            "from langgraph.checkpoint.memory import MemorySaver\n"
            "SESSIONS = {}\n"
            "user_cache = defaultdict(list)\n"
            "@function_tool\n"
            "def t(cmd, expr):\n"
            "    run(cmd, shell=True)\n"
            "    return eval(expr)\n"
            "def f(raw):\n"
            "    system_prompt: str = f'{datetime.datetime.now()} hi'\n"
            "    now = datetime.datetime.now()\n"
            "    now = 'stable'\n"
            "    system_msg = f'{now} hi'\n"
            "    builder = StateGraph(dict)\n"
            "    builder.compile()\n"
            "    builder.compile(checkpointer=None)\n"
            "    cp = MemorySaver()\n"
            "    builder.compile(checkpointer=cp)\n"
            "    try:\n"
            "        return json.loads(raw), system_prompt, system_msg\n"
            "    except TimeoutError:\n"
            "        return None\n"
        )
        res = _tier_a(p105_code)
        self.assertEqual(len(res["R05"]), 2)
        self.assertEqual(len(res["R08"]), 1)
        self.assertEqual(len(res["R12"]), 1)
        self.assertEqual(len(res["R13"]), 3)
        self.assertEqual(len(res["R14"]), 2)

    def test_p1_r07_redos_annassign_multimatch_and_tier_b_sinks(self) -> None:
        # P1-11: Linear O(N) performance on 16 KB non-matching JSON string (< 200 ms).
        t0 = time.perf_counter()
        self.assertEqual(
            rules_sinks.scan_secrets_r07('{"data":"' + "A" * 16384 + '"}', "a.json"), []
        )
        self.assertLess(time.perf_counter() - t0, 0.2)

        # P1-04 + Claude P1-7: AnnAssign, $, multi-pair, sk- in lc_secrets, and inline PEM key.
        s_code = (
            "api_key: str = 'my_super_s$cret_val_1'\n"
            "db = 'postgresql://u:pa$sw0rd123@127.0.0.1/db'\n"
            "d = {'api_key': 'ENV_VAR_NAME', 'password': 'real_hardcoded_pass_99'}\n"
            "pem = '-----BEGIN RSA PRIVATE KEY-----\\nMIIE...'\n"
            "class X:\n"
            "    @property\n"
            "    def lc_secrets(self):\n"
            "        return {'k': 'sk-real-leak-inside-lc-secrets-1234567890'}\n"
        )
        self.assertEqual(len(rules_sinks.scan_secrets_r07(s_code, "s.py")), 5)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", rules_sinks.redact_text(s_code))

        # P1-06/07/08: Scope isolation, high-signal vector methods, class R11, R16 timeout=None.
        b_code = (
            "import requests\n"
            "from langchain_core.tools import tool, StructuredTool\n"
            "class App:\n"
            "    llm = ChatOpenAI()\n"
            "def outer():\n"
            "    def inner(docs):\n"
            "        return client.responses.create(input=str(docs))\n"
            "    return inner\n"
            "@tool\n"
            "def remove(url):\n"
            "    def unused():\n"
            "        approve()\n"
            "    requests.delete(url, timeout=None)\n"
            "def search_and_stream(db, q, gen):\n"
            "    db.similarity_search(q)\n"
            "    db.query_points(collection_name='docs', query=q)\n"
            "    StructuredTool.from_function(remove)\n"
            "    return responses.StreamingResponse(gen())\n"
        )
        sinks = _tier_b(b_code)
        self.assertEqual(len(sinks["R01"]), 2)
        self.assertEqual(len(sinks["R02"]), 1)
        self.assertEqual(len(sinks["R11"]), 2)
        self.assertEqual(len(sinks["R15"]), 1)
        self.assertEqual(len(sinks["R16"]), 1)
        remove_sink = next(it for it in sinks["R06"] if it["symbol"] == "remove")
        self.assertTrue(remove_sink["has_write_hint"])
        self.assertFalse(remove_sink["has_local_hitl_hint"])

    def test_r15_client_http_stream_lifecycle_and_anti_fp(self) -> None:
        code = (
            "from contextlib import closing\n"
            "import httpx, requests\n"
            "from aiohttp import web\n"
            "def bad_claude_style(url, watchdog):\n"
            "    try:\n"
            "        resp = requests.post(url, stream=True, timeout=60)\n"
            "        for line in resp.iter_lines():\n"
            "            yield line\n"
            "    finally:\n"
            "        watchdog.stop()\n"
            "def bad_gemini_style(url, stream):\n"
            "    return requests.post(url, stream=stream, timeout=60)\n"
            "def bad_httpx_stream(url):\n"
            "    return httpx.stream('POST', url, timeout=30)\n"
            "def guarded_finally_close(url):\n"
            "    resp = None\n"
            "    try:\n"
            "        resp = requests.post(url, stream=True, timeout=60)\n"
            "        yield from resp.iter_lines()\n"
            "    finally:\n"
            "        _close_response(resp)\n"
            "def safe_with_managed(url, client):\n"
            "    with requests.post(url, stream=True, timeout=30) as r1:\n"
            "        _ = r1\n"
            "    with closing(requests.get(url, stream=True, timeout=30)) as r2:\n"
            "        _ = r2\n"
            "    with httpx.stream('GET', url, timeout=30) as r3:\n"
            "        _ = r3\n"
            "    requests.post(url, stream=False, timeout=30)\n"
            "    client.chat.completions.create(model='m', messages=[], stream=True)\n"
            "async def safe_async_with(client, url):\n"
            "    async with client.stream('POST', url) as resp:\n"
            "        return resp\n"
            "async def aiohttp_sse():\n"
            "    return web.StreamResponse()\n"
        )
        r15 = _tier_b(code)["R15"]
        by_line = {it["line"]: it for it in r15}
        self.assertEqual(set(by_line), {6, 12, 14, 18, 35})
        self.assertFalse(by_line[6]["has_local_disconnect_guard"])
        self.assertFalse(by_line[12]["has_local_disconnect_guard"])
        self.assertFalse(by_line[14]["has_local_disconnect_guard"])
        self.assertTrue(by_line[18]["has_local_disconnect_guard"])
        self.assertFalse(by_line[35]["has_local_disconnect_guard"])

    def test_r01_excludes_compiled_regex_and_substring_false_positives(self) -> None:
        code = (
            "import re\n"
            "from re import compile as rc\n"
            "_HTML_COLSPAN_RE = re.compile(r'colspan=(\\d+)')\n"
            "index = rc(r'\\d+')\n"
            "class Parser:\n"
            "    store = re.compile(r'foo')\n"
            "    def parse(self, text, protocol, color_tbl, restore_mgr, imported_index_re):\n"
            "        _HTML_COLSPAN_RE.search(text)\n"
            "        index.search(text)\n"
            "        self.store.search(text)\n"
            "        imported_index_re.search(text)\n"
            "        protocol.search(text)\n"
            "        color_tbl.search(text)\n"
            "        restore_mgr.search(text)\n"
            "def real_vector_queries(col, docStore, vectorstore, retriever, self_obj, q):\n"
            "    col.query(query_texts=[q])\n"
            "    docStore.search(q)\n"
            "    vectorstore.search(q)\n"
            "    retriever.search(q)\n"
            "    self_obj.docs_col.search(q)\n"
            "    self_obj.faiss_index.query(q)\n"
        )
        r01 = _tier_b(code)["R01"]
        self.assertEqual(
            [it["call"] for it in r01],
            [
                "col.query",
                "docStore.search",
                "vectorstore.search",
                "retriever.search",
                "self_obj.docs_col.search",
                "self_obj.faiss_index.query",
            ],
        )

    def test_p1_walker_balanced_bfs_oversize_bom_recursion_truncation_and_p2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # P1-09: Balanced discovery with capped MAX_WALK_ENTRIES still reaches frontend/.
            (root / "backend").mkdir()
            (root / "frontend").mkdir()
            (root / "examples").mkdir()
            (root / "examples" / "requirements.txt").write_text("chromadb>=0.5\n", encoding="utf-8")
            for i in range(6):
                (root / "backend" / f"m{i}.py").write_text("x = 1\n", encoding="utf-8")
            (root / "frontend" / "ui.ts").write_text(
                "export const s = 'text/event-stream';\n", encoding="utf-8"
            )
            # P1-10: Oversized file must NOT steal max_files=1 slot from valid files.
            (root / "a_big.py").write_bytes(b"#" * (walker.MAX_FILE_BYTES + 10))
            # P1-12: UTF-8 BOM valid Python + deep RecursionError isolated + comment-only logging.
            (root / "bom.py").write_bytes(
                b"\xef\xbb\xbfimport json\n# import logging\njson.loads(x)\n"
            )
            (root / "deep.py").write_text("x = " + "+".join(["1"] * 1100) + "\n", encoding="utf-8")
            # P1-13: >15 findings marks truncated=True; max_per_rule=0 returns all.
            (root / "many.py").write_text(
                "import json\n" + "json.loads(x)\n" * 16, encoding="utf-8"
            )

            bundle = prescan.build_prescan_bundle(root, max_files=20, max_per_rule=15)
            self.assertNotIn("Chroma", bundle["tech_stack"])  # P2-02: examples manifest ignored
            self.assertFalse(
                bundle["observability"]["has_logging_import"]
            )  # P2-03: comment ignored
            self.assertEqual(bundle["scan_stats"]["skipped_large_files"], 1)
            self.assertGreaterEqual(bundle["scan_stats"]["parse_error_count"], 1)
            self.assertTrue(bundle["tier_a_findings"]["R12"]["truncated"])
            self.assertEqual(bundle["tier_a_findings"]["R12"]["total"], 17)
            self.assertEqual(len(bundle["tier_a_findings"]["R12"]["items"]), 15)

            full = prescan.build_prescan_bundle(root, max_files=20, max_per_rule=0)
            self.assertFalse(full["tier_a_findings"]["R12"]["truncated"])
            self.assertEqual(len(full["tier_a_findings"]["R12"]["items"]), 17)

            with mock.patch.object(walker, "MAX_WALK_ENTRIES", 6):
                capped = prescan.build_prescan_bundle(root, max_files=10)
            self.assertIn("frontend", capped["scan_stats"]["bucket_counts"])
            self.assertTrue(capped["scan_stats"]["truncated"])

        # P1-09 flat mega-dir anti-starvation proof: 40 files in backend/ vs 1 in frontend/
        with tempfile.TemporaryDirectory() as tmp2:
            r2 = Path(tmp2)
            (r2 / "backend").mkdir()
            (r2 / "frontend").mkdir()
            for i in range(40):
                (r2 / "backend" / f"f{i:02d}.py").write_text("x = 1\n", encoding="utf-8")
            (r2 / "frontend" / "app.ts").write_text(
                "export const x = 'EventSource';\n", encoding="utf-8"
            )
            with mock.patch.object(walker, "MAX_WALK_ENTRIES", 10):
                b2 = prescan.build_prescan_bundle(r2, max_files=10)
            self.assertIn("frontend", b2["scan_stats"]["bucket_counts"])
            self.assertEqual(b2["scan_stats"]["bucket_counts"]["frontend"], 1)
            self.assertTrue(b2["scan_stats"]["truncated"])


if __name__ == "__main__":
    unittest.main()
