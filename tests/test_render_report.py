"""Unit, security, and CLI regression tests for Stage-3 offline HTML report renderer."""

from __future__ import annotations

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

import render_report  # noqa: E402
import report_model  # noqa: E402
import report_security  # noqa: E402
import report_snippets  # noqa: E402
import walker  # noqa: E402


def _sample_report_input() -> dict:
    return {
        "schema_version": "1.0",
        "project_name": "vulnerable-rag-agent",
        "repo_ref": "main @ f82e5e4",
        "audited_at": "2026-12-13 15:00 UTC",
        "auditor": "Host Coding Agent",
        "tech_stack": ["FastAPI", "LangGraph", "OpenAI SDK", "Chroma"],
        "verdict": "PASS",  # Deliberately inconsistent; must auto-escalate to BLOCK due to P0.
        "scan_stats": {
            "scanned_files": 4,
            "excluded_non_prod_files": 0,
            "skipped_sensitive_files": 1,
            "truncated": False,
            "parse_error_count": 1,
            "parse_errors": [{"file": "legacy/broken.py", "error_type": "SyntaxError"}],
        },
        "zones": {
            "zone_1_rag": {"status": "PASS", "summary": "Missing tenant filter on Chroma query."},
            "zone_2_tools": {"status": "BLOCK", "score": 15, "summary": "SQLi & unsandboxed eval."},
            "zone_3_cost": {
                "status": "WARN",
                "summary": "Volatile prompt prefix & unbounded loop.",
            },
            "zone_4_resilience": {"status": "WARN", "summary": "MemorySaver & unguarded SSE."},
        },
        "findings": [
            {
                "rule_id": "R01",
                "severity": "P0",
                "title": "Cross-tenant vector retrieval without ACL filter",
                "file": "rag_service.py",
                "line": 14,
                "impact": "Tenant A can retrieve Tenant B chunks | breaks isolation.",
                "verification_note": "Traced callers; no shared FilterBuilder or RLS policy.",
                "fix_summary": "Pass server-authenticated where={'tenant_id': auth.tenant_id}.",
                "before_code": "result = collection.query(query_texts=[question], n_results=5)",
                "after_code": (
                    "result = collection.query(\n"
                    "    query_texts=[question], n_results=5,\n"
                    '    where={"tenant_id": auth.tenant_id},\n'
                    ")"
                ),
            },
            {
                "rule_id": "R04",
                "severity": "P0",
                "title": "Unparameterized SQL interpolation in customer lookup",
                "file": "sql_tools.py",
                "line": 15,
                "impact": "Model or user string injects arbitrary SQL.",
                "fix_summary": "Use bound parameters and a read-only DB role.",
            },
            {
                "rule_id": "R07",
                "severity": "P0",
                "title": "Hardcoded service API key and DB password",
                "file": "sql_tools.py",
                "line": 8,
                "impact": "Credentials exposed in git history.",
                "fix_summary": "Move secrets to environment variables and rotate immediately.",
            },
            {
                "rule_id": "R08",
                "severity": "P1",
                "title": "Volatile datetime.now() busts prompt prefix cache",
                "file": "agent_loop.py",
                "line": 11,
                "impact": "Invalidates provider prefix caching on every request.",
                "fix_summary": "Move dynamic timestamp to user turn.",
            },
            {
                "rule_id": "R11",
                "severity": "Info",
                "title": "LLM calls omit explicit max_tokens ceiling",
                "file": "rag_service.py",
                "line": 18,
                "impact": "Relying on external gateway budget caps.",
                "fix_summary": "Verify AI gateway enforces per-request token limits.",
            },
        ],
        "dismissed": [
            {
                "rule_id": "R04",
                "location": "sql_tools.py:30",
                "status": "Verified Safe",
                "reason": "Uses bound ? placeholder with tuple parameter.",
            }
        ],
        "unverified": [
            {
                "scope": "gateway/budget-policy",
                "category": "external_boundary",
                "detail": "Token budget circuit breaker configured outside application repo.",
            }
        ],
        "playbooks": [
            {
                "title": "RAG Engineering Guide",
                "url": "https://ai.codenice.cn/interview?module=rag&utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight",
            },
            {"title": "Bad JS Link", "url": "javascript:alert(1)"},
            {"title": "Insecure HTTP", "url": "http://example.com/nope"},
            {
                "title": "Tool Security Notes",
                "url": "https://ai.codenice.cn/interview?module=tool_calling&utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight",
            },
            {
                "title": "Extra Third Link Dropped",
                "url": "https://ai.codenice.cn/tutorials?utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight",
            },
        ],
    }


class TestRenderReport(unittest.TestCase):
    """Verify redaction, XSS escaping, write guards, structure, themes, and CLI behavior."""

    def test_verdict_escalation_structure_themes_and_snippets(self) -> None:
        self.assertTrue(sys.dont_write_bytecode)
        fixture = ROOT / "fixtures" / "vulnerable-rag-agent"
        raw = _sample_report_input()
        report = render_report.normalize_report_data(raw, project_root=fixture)

        # Safety invariants: verified P0 forces BLOCK verdict and BLOCK zone status.
        self.assertEqual(report["verdict"], "BLOCK")
        z1 = next(z for z in report["zones"] if z["id"] == "zone_1_rag")
        self.assertEqual(z1["status"], "BLOCK")
        self.assertEqual(len(report["top_actions"]), 3)
        self.assertEqual(len(report["playbooks"]), 2)
        self.assertTrue(all(pb["url"].startswith("https://") for pb in report["playbooks"]))

        # R04 auto-extracted read-only snippet from sql_tools.py:15; R07 NEVER echoes raw secret.
        r04 = next(f for f in report["findings"] if f["rule_id"] == "R04")
        self.assertIsInstance(r04["code_snippet"], dict)
        self.assertEqual(r04["code_snippet"]["hit_line"], 15)
        r07 = next(f for f in report["findings"] if f["rule_id"] == "R07")
        self.assertIn("R07 credential hit", r07["code_snippet"]["lines"][0])

        html_doc = render_report.render_html_from_normalized(report)
        self.assertIn("BLOCK · DO NOT SHIP", html_doc)
        self.assertIn(':root[data-theme="dark"]', html_doc)
        self.assertIn('id="btn-theme"', html_doc)
        self.assertIn('id="btn-copy-md"', html_doc)
        self.assertIn('data-filter-zone="zone_1_rag"', html_doc)
        self.assertIn('data-filter-sev="P0"', html_doc)
        self.assertIn("legacy/broken.py", html_doc)
        self.assertIn("gateway/budget-policy", html_doc)
        self.assertNotIn("<hr", html_doc.lower())
        self.assertNotIn("javascript:alert(1)", html_doc)
        self.assertNotIn("Extra Third Link Dropped", html_doc)
        for secret in ("sk-fake-demo-preflight-000000000000000000", "FakeDemoPass_98765"):
            self.assertNotIn(secret, html_doc)

        # Pipe inside table cell escaped properly in Markdown summary.
        md = render_report.build_markdown_summary(report)
        self.assertIn(r"Tenant A can retrieve Tenant B chunks \| breaks isolation.", md)
        self.assertNotIn("\n---\n", md)

    def test_secondary_redaction_and_xss_script_breakout_defense(self) -> None:
        raw_secret = "sk-proj-RealSecretValue9876543210abcd"
        gh_token = "ghp_" + "XyZ9" * 9
        db_pass = "UltraSecretDbPass_42"
        assign_secret = "my_inline_prod_jwt_token_99"
        xss_breakout = '</script><script>alert("xss")</script><img src=x onerror=alert(1)>'

        payload = {
            "project_name": f"app-{xss_breakout}-{gh_token}",
            "verdict": "BLOCK",
            "findings": [
                {
                    "rule_id": "R05",
                    "severity": "P0",
                    "title": f"Injected {xss_breakout}",
                    "file": 'bad"onmouseover="alert(1).py',
                    "line": 7,
                    "impact": f"Leaks {raw_secret} and postgres://u:{db_pass}@host/db",
                    "fix_summary": "Remove raw eval.",
                    "before_code": (
                        f'jwt_secret = "{assign_secret}"\n'
                        'api_key = "LLM_API_KEY_ENV"\n'
                        'password = "your-placeholder-pass"'
                    ),
                    "after_code": 'jwt_secret = os.environ["JWT_SECRET"]',
                }
            ],
            "dismissed": [
                {
                    "rule_id": "R07",
                    "location": "cfg.py:1",
                    "reason": f"Safe env mapping; test {xss_breakout}",
                }
            ],
        }
        html_doc = render_report.render_html_report(payload)

        for leaked in (raw_secret, gh_token, db_pass, assign_secret):
            self.assertNotIn(leaked, html_doc)
        # Safe env var name and placeholder remain readable.
        self.assertIn("LLM_API_KEY_ENV", html_doc)
        self.assertIn("your-placeholder-pass", html_doc)

        # Zero unescaped XSS or </script> breakout anywhere in rendered HTML.
        self.assertNotIn("<script>alert(", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        self.assertIn("\\u003c/script\\u003e", html_doc)

    def test_snippet_security_blocks_traversal_sensitive_files_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            (repo / ".env").write_text("SECRET=should-never-read\n", encoding="utf-8")
            (repo / "service-account.json").write_text('{"k":"v"}\n', encoding="utf-8")
            (repo / "app.py").write_text(
                'x = 1\npassword = "super_real_secret_pass"\nprint(x)\n', encoding="utf-8"
            )
            outside = base / "outside.py"
            outside.write_text("TOP_SECRET = 1\n", encoding="utf-8")

            self.assertIsNone(report_snippets.extract_safe_snippet(repo, "../outside.py", 1, "R04"))
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, "/etc/passwd", 1, "R04"))
            self.assertIsNone(
                report_snippets.extract_safe_snippet(repo, "C:/Windows/win.ini", 1, "R04")
            )
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, ".env", 1, "R04"))
            self.assertIsNone(
                report_snippets.extract_safe_snippet(repo, "service-account.json", 1, "R04")
            )
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, "app.py", 99, "R04"))
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, "app.py", 0, "R04"))

            # H1: Windows trailing dots/spaces, NTFS ADS ::$DATA, and drive-relative colons.
            (repo / "cert.pem").write_text("SECRET_PEM=1\n", encoding="utf-8")
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, "cert.pem.", 1, "R04"))
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, "cert.pem ", 1, "R04"))
            self.assertIsNone(
                report_snippets.extract_safe_snippet(repo, "cert.pem::$DATA", 1, "R04")
            )
            self.assertIsNone(
                report_snippets.extract_safe_snippet(repo, "sub/D:../app.py", 1, "R04")
            )

            # H2: Adjacent credential lines & multiline PEM blocks never leak into R04 snippets.
            (repo / "mixed.py").write_text(
                "x = 1\n"
                'password = "super_real_secret_pass"\n'
                'PEM = """-----BEGIN RSA PRIVATE KEY-----\n'
                "SYNTHETIC_KEY_BODY_LINE\n"
                '-----END RSA PRIVATE KEY-----"""\n'
                "print(x)\n",
                encoding="utf-8",
            )
            snip = report_snippets.extract_safe_snippet(repo, "mixed.py", 1, "R04")
            self.assertIsNotNone(snip)
            joined = "\n".join(snip["lines"])
            self.assertNotIn("super_real_secret_pass", joined)
            self.assertNotIn("SYNTHETIC_KEY_BODY_LINE", joined)
            self.assertIn("redacted", joined.lower())

            # Symlink escape check (when OS permissions allow creating symlinks).
            link_path = repo / "escape.py"
            try:
                link_path.symlink_to(outside)
            except OSError:
                pass
            else:
                self.assertIsNone(report_snippets.extract_safe_snippet(repo, "escape.py", 1, "R04"))

    def test_pass_conditional_and_list_zones_rendering(self) -> None:
        clean_input = {
            "project_name": "clean-agent",
            "verdict": "PASS",
            "zones": [
                {"id": "z1", "status": "N/A", "summary": "No RAG pipeline in this CLI tool."},
                {"code": "Z2", "status": "PASS", "score": 96, "summary": "HITL & RLS verified."},
                {"id": "zone_3", "status": "PASS", "score": 94, "summary": "Loops bounded."},
                {"id": "Zone 4", "status": "PASS", "score": 92, "summary": "Checkpointer ready."},
            ],
            "findings": [],
            "dismissed": [],
            "scan_stats": {"scanned_files": 12, "truncated": False},
        }
        html_doc = render_report.render_html_report(clean_input)
        self.assertIn("PASS · CLEARED FOR LAUNCH", html_doc)
        self.assertIn("No file-level findings listed", html_doc)

        cond_input = {
            "project_name": "warn-agent",
            "findings": [
                {
                    "rule_id": "R14",
                    "severity": "warning",
                    "title": "In-memory sessions dict",
                    "file": "server.py",
                    "line": 12,
                    "code_snippet": "sessions = {}",
                }
            ],
            "top_actions": [
                {
                    "title": "Externalize session store",
                    "rule_id": "R14",
                    "location": "server.py:12",
                    "action": "Move sessions to Redis with TTL.",
                }
            ],
        }
        cond_html = render_report.render_html_report(cond_input)
        self.assertIn("CONDITIONAL · REVIEW REQUIRED", cond_html)
        self.assertIn("Externalize session store", cond_html)
        self.assertIn("sessions = {}", cond_html)

    def test_cli_write_guards_default_save_open_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "target_repo"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")

            in_file = base / "report_input.json"
            in_file.write_text(json.dumps(_sample_report_input()), encoding="utf-8")

            # Refuse writing inside --project target repository.
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = render_report.main(
                    [str(in_file), "--project", str(target), "--out", str(target / "report.html")]
                )
            self.assertEqual(rc, 2)
            self.assertFalse((target / "report.html").exists())

            # Windows extended-length path alias (\\?\) must also be blocked.
            if os.name == "nt":
                ext_alias = Path(f"\\\\?\\{target.resolve()}") / "report.html"
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc_ext = render_report.main(
                        [str(in_file), "--project", str(target), "--out", str(ext_alias)]
                    )
                self.assertEqual(rc_ext, 2)
                self.assertFalse((target / "report.html").exists())

            # Default save writes to mocked HOME/.agent-rag-preflight/<slug>/report.html + --open.
            fake_home = base / "fake_home"
            fake_home.mkdir()
            buf = io.StringIO()
            with (
                mock.patch.object(Path, "home", return_value=fake_home),
                mock.patch.object(render_report.webbrowser, "open") as mock_open,
                redirect_stdout(buf),
            ):
                rc_ok = render_report.main([str(in_file), "--project", str(target), "--open"])
            self.assertEqual(rc_ok, 0)
            out_html = fake_home / ".agent-rag-preflight" / "vulnerable-rag-agent" / "report.html"
            self.assertTrue(out_html.is_file())
            mock_open.assert_called_once_with(out_html.resolve().as_uri())
            parsed_out = json.loads(buf.getvalue())
            self.assertEqual(parsed_out["verdict"], "BLOCK")

            # Error paths: missing input, invalid JSON, non-object JSON, missing project dir.
            for bad_argv in (
                [str(base / "missing.json")],
                [str(in_file), "--project", str(base / "missing_repo")],
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(render_report.main(bad_argv), 1)

            bad_json = base / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(render_report.main([str(bad_json)]), 1)

            list_json = base / "list.json"
            list_json.write_text("[1, 2, 3]", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(render_report.main([str(list_json)]), 1)

    def test_codex_regressions_h2_h3_m1_m2_m3_m4_m5(self) -> None:
        # H2 + H3: Supplied R07 evidence suppressed; short/space passwords & rediss:// scrubbed.
        sec_payload = {
            "project_name": 'proj password="aBcd123!"',
            "findings": [
                {
                    "rule_id": "R07",
                    "severity": "P0",
                    "file": "cfg.py",
                    "line": 4,
                    "code_snippet": 'RAW_SECRET_LINE = "should_not_appear"',
                    "before_code": 'SECRET_TOKEN = "raw_before_secret_val"',
                    "impact": (
                        'password = "long pass phrase" and '
                        "rediss://user:DemoSynthetic42@cache.internal:6379/0 and "
                        "-----BEGIN PRIVATE KEY-----\nSYNTH_PEM_BODY\n-----END PRIVATE KEY-----"
                    ),
                }
            ],
        }
        sec_html = render_report.render_html_report(sec_payload)
        for leak in (
            "aBcd123!",
            "long pass phrase",
            "DemoSynthetic42",
            "SYNTH_PEM_BODY",
            "should_not_appear",
            "raw_before_secret_val",
        ):
            self.assertNotIn(leak, sec_html)

        # M1: Empty {} never claims PASS; explicit zone BLOCK escalates verdict & caps score.
        empty_norm = report_model.normalize_report_data({})
        self.assertNotEqual(empty_norm["verdict"], "PASS")
        self.assertTrue(all(z["status"] == "WARN" for z in empty_norm["zones"]))

        z_block = report_model.normalize_report_data({"zones": {"Z2": {"status": "BLOCK"}}})
        self.assertEqual(z_block["verdict"], "BLOCK")
        z2 = next(z for z in z_block["zones"] if z["id"] == "zone_2_tools")
        self.assertEqual(z2["status"], "BLOCK")
        self.assertLessEqual(z2["score"], 30)

        # M2: Malformed field types never crash normalization or render negative counters.
        malformed = {
            "scan_stats": {"scanned_files": -3, "parse_error_count": "unknown"},
            "tech_stack": 42,
            "findings": [
                {"rule_id": "R04", "line": float("inf"), "code_snippet": {"lines": 1}},
            ],
            "playbooks": [
                {"title": "Broken", "url": "https://[bad"},
                {"title": "Unlisted", "url": "https://unlisted.invalid/read"},
                {
                    "title": "Tampered UTM",
                    "url": "https://ai.codenice.cn/interview?module=rag&utm_source=evil",
                },
                {
                    "title": "Userinfo",
                    "url": "https://user@ai.codenice.cn/interview?module=rag&utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight",
                },
            ],
        }
        mal_norm = report_model.normalize_report_data(malformed)
        self.assertEqual(mal_norm["scan_stats"]["scanned_files"], 0)
        self.assertEqual(mal_norm["tech_stack"], [])
        self.assertIsNone(mal_norm["findings"][0]["code_snippet"])
        # M3: All unlisted/tampered/malformed playbooks rejected.
        self.assertEqual(mal_norm["playbooks"], [])
        mal_html = render_report.render_html_from_normalized(mal_norm)
        self.assertNotIn("unlisted.invalid", mal_html)

        # M4: Both truncated=True and aggregate parse_error_count surface even with diagnostic rows.
        trunc_norm = report_model.normalize_report_data(
            {
                "scan_stats": {
                    "scanned_files": 5,
                    "truncated": True,
                    "parse_error_count": 3,
                    "parse_errors": [{"file": "broken.py", "error_type": "SyntaxError"}],
                }
            }
        )
        cats = {u["category"] for u in trunc_norm["unverified"]}
        self.assertIn("truncated_scope", cats)
        self.assertIn("parse_error", cats)
        trunc_html = render_report.render_html_from_normalized(trunc_norm)
        self.assertIn("3 parse err · truncated", trunc_html)
        self.assertIn("2 additional file(s) failed AST parsing", trunc_html)

        # M5: Backslashes normalize to finding-01; ambiguous rule does not misjump.
        m5_norm = report_model.normalize_report_data(
            {
                "findings": [
                    {"rule_id": "R04", "severity": "P0", "file": "src/a.py", "line": 1},
                    {"rule_id": "R04", "severity": "P0", "file": "src/b.py", "line": 1},
                ],
                "top_actions": [
                    {
                        "title": "Fix A",
                        "rule_id": "R04",
                        "location": r"src\a.py:1",
                        "action": "Fix",
                    },
                    {
                        "title": "Ambiguous",
                        "rule_id": "R04",
                        "location": "other.py:9",
                        "action": "X",
                    },
                ],
            }
        )
        self.assertEqual(m5_norm["top_actions"][0]["finding_id"], "finding-01")
        self.assertEqual(m5_norm["top_actions"][1]["finding_id"], "")

    def test_claude_regressions_f1_through_f12(self) -> None:
        # F1 + F3: Extended tokens, unquoted secrets, uppercase hex, empty-user rediss://.
        raw_blob = (
            "export DB_PASSWORD=hunter2xyz\n"
            "client_secret: super_client_sec_99\n"
            'SECRET_KEY = "A1B2C3D4E5F6A7B8"\n'
            "Authorization: Bearer abcdef1234567890token\n"
            "gho_1234567890abcdefghij123456 xoxb-1234567890-abcdef\n"
            "sk_live_1234567890abcdef12 AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe\n"
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N\n"
            "rediss://:EmptyUserRedisPass99@cache.internal:6379/0\n"
        )
        scrubbed = report_security.scrub_secret_text(raw_blob)
        for leak in (
            "hunter2xyz",
            "super_client_sec_99",
            "A1B2C3D4E5F6A7B8",
            "abcdef1234567890token",
            "gho_1234567890",
            "xoxb-1234567890",
            "sk_live_1234567890",
            "AIzaSyDaGmWKa4JsXZ",
            "eyJhbGciOiJIUzI1NiJ9",
            "EmptyUserRedisPass99",
        ):
            self.assertNotIn(leak, scrubbed)

        # F2 + F10: Strict snippet allowlist (no dotfiles/tfstate/prod.env) & no \x0c line drift.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / ".git").mkdir(parents=True)
            for fname in (".npmrc", ".netrc", ".git/config", "prod.env", "infra.tfstate", "k.p8"):
                (repo / fname).write_text("token=leaked_value_123\n", encoding="utf-8")
                self.assertIsNone(report_snippets.extract_safe_snippet(repo, fname, 1, "R16"))

            (repo / "ff.py").write_text("a = '\x0c'\nb = 2\nc = 3\n", encoding="utf-8")
            snip = report_snippets.extract_safe_snippet(repo, "ff.py", 2, "R04")
            self.assertIsNotNone(snip)
            self.assertEqual(snip["lines"][1], "b = 2")

            # F8: UTF-16 input JSON must return clean JSON error exit code 1 (no traceback).
            utf16_in = Path(tmp) / "utf16.json"
            utf16_in.write_bytes('{"project_name": "x"}'.encode("utf-16"))
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(render_report.main([str(utf16_in)]), 1)
            self.assertIn("Failed to parse input JSON", buf.getvalue())

        # F4 + F5 + F6 + F7 + F9 + F11 + F12: Fail-closed severity/zone/score/verdict & MD/playbook.
        canon_url = "https://ai.codenice.cn/interview?module=rag&utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight"
        edge = {
            "project_name": "![beacon](https://evil.example/x.png)",
            "verdict": "PASS",
            "zones": {
                "Z1": {"status": "BLOCK", "score": 96, "summary": "Broken ACL"},
                "mystery_zone": {"status": "WARN", "summary": "Unknown"},
            },
            "findings": [
                {"rule_id": "R01", "severity": "Fatal", "file": "a.py", "line": 1},
                {"rule_id": "R08", "severity": "Major", "file": "b.py", "line": 2},
            ],
            "playbooks": [{"title": "Spoofed Click Here", "url": canon_url}],
        }
        norm = report_model.normalize_report_data(edge)
        self.assertEqual(norm["verdict"], "BLOCK")
        sevs = {f["rule_id"]: f["severity"] for f in norm["findings"]}
        self.assertEqual(sevs, {"R01": "P0", "R08": "P1"})
        z1 = next(z for z in norm["zones"] if z["id"] == "zone_1_rag")
        self.assertEqual(z1["status"], "BLOCK")
        self.assertLessEqual(z1["score"], 30)
        self.assertTrue(any(u["category"] == "schema_warning" for u in norm["unverified"]))
        self.assertEqual(norm["playbooks"][0]["title"], "RAG Engineering Guide & Checklist")
        md = render_report.build_markdown_summary(norm)
        self.assertNotIn("![beacon](https://", md)

        # F6 + F9: Missing zones, truncation, or unverified block PASS; zone-only BLOCK copy clean.
        trunc_only = report_model.normalize_report_data(
            {
                "verdict": "PASS",
                "zones": {
                    "z1": {"status": "PASS"},
                    "z2": {"status": "PASS"},
                    "z3": {"status": "PASS"},
                    "z4": {"status": "PASS"},
                },
                "scan_stats": {"scanned_files": 5, "truncated": True},
            }
        )
        self.assertEqual(trunc_only["verdict"], "CONDITIONAL")

        zone_block_only = report_model.normalize_report_data(
            {"zones": {"Z2": {"status": "BLOCK", "score": 95}}}
        )
        self.assertEqual(zone_block_only["verdict"], "BLOCK")
        self.assertNotIn("0 verified P0", zone_block_only["verdict_summary"])
        z2_only = next(z for z in zone_block_only["zones"] if z["id"] == "zone_2_tools")
        self.assertLessEqual(z2_only["score"], 30)

    def test_large_file_streaming_snippet_preserves_security_and_stage1_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            pkg = repo / "lightrag"
            pkg.mkdir(parents=True)

            # Build a >600 KB Python file with UTF-8 BOM, multiline PEM far above target,
            # and an adjacent R07 credential line near the target hit line.
            padding = [f"# padding line {i:05d} {'x' * 60}" for i in range(1, 8001)]
            pem_block = [
                'KEY_BLOB = """-----BEGIN RSA PRIVATE KEY-----',
                *[f"SYNTH_LARGE_PEM_BODY_{i:02d}" for i in range(1, 21)],
                '-----END RSA PRIVATE KEY-----"""',
            ]
            target_section = [
                '    kv_storage: str = field(default="JsonKVStorage")',
                '    api_key = "sk-proj-LargeFileAdjacentSecret1234567890"',
                '    vector_storage: str = field(default="NanoVectorDBStorage")',
            ]
            big_path = pkg / "lightrag.py"
            all_lines = [*padding, *pem_block, "# separator", *target_section]
            big_bytes = ("\ufeff" + "\r\n".join(all_lines) + "\r\n").encode("utf-8")
            self.assertGreater(len(big_bytes), walker.MAX_FILE_BYTES)
            big_path.write_bytes(big_bytes)

            # Stage-1 prescan reader must retain its strict 512 KB ceiling.
            self.assertIsNone(walker.read_text_safe(big_path))

            # Hit deep past 512 KB succeeds and still redacts adjacent credentials.
            hit_line = len(padding) + len(pem_block) + 2
            snip = report_snippets.extract_safe_snippet(
                repo, "lightrag/lightrag.py", hit_line, "R14"
            )
            self.assertIsNotNone(snip)
            self.assertEqual(snip["hit_line"], hit_line)
            joined = "\n".join(snip["lines"])
            self.assertIn('kv_storage: str = field(default="JsonKVStorage")', joined)
            self.assertNotIn("LargeFileAdjacentSecret1234567890", joined)
            self.assertIn("suspected credential", joined)

            # Window starting mid-PEM block (>10 lines below BEGIN) still redacts every body line.
            mid_pem_line = len(padding) + 12
            pem_snip = report_snippets.extract_safe_snippet(
                repo, "lightrag/lightrag.py", mid_pem_line, "R04"
            )
            self.assertIsNotNone(pem_snip)
            pem_joined = "\n".join(pem_snip["lines"])
            self.assertNotIn("SYNTH_LARGE_PEM_BODY", pem_joined)
            self.assertIn("[REDACTED PRIVATE KEY]", pem_joined)

            # Out-of-range line (past final newline) returns None cleanly.
            self.assertIsNone(
                report_snippets.extract_safe_snippet(
                    repo, "lightrag/lightrag.py", len(all_lines) + 1, "R14"
                )
            )

            # Hard cap above MAX_SNIPPET_FILE_BYTES refuses reading cleanly.
            with mock.patch.object(report_snippets, "MAX_SNIPPET_FILE_BYTES", 1024):
                self.assertIsNone(
                    report_snippets.extract_safe_snippet(
                        repo, "lightrag/lightrag.py", hit_line, "R14"
                    )
                )

            # Sensitive >512 KB file and symlink escape remain blocked.
            big_env = repo / ".env"
            big_env.write_bytes(big_bytes)
            self.assertIsNone(report_snippets.extract_safe_snippet(repo, ".env", 5, "R04"))
            outside_big = base / "outside_big.py"
            outside_big.write_bytes(big_bytes)
            link_big = repo / "escape_big.py"
            try:
                link_big.symlink_to(outside_big)
            except OSError:
                pass
            else:
                self.assertIsNone(
                    report_snippets.extract_safe_snippet(repo, "escape_big.py", 5, "R04")
                )

    def test_gallery_inputs_render_and_extract_large_file_snippets(self) -> None:
        for slug, exp_verdict in (
            ("lightrag", "BLOCK"),
            ("deer-flow", "CONDITIONAL"),
            ("agentscope", "BLOCK"),
        ):
            g_in = json.loads(
                (ROOT / "gallery" / slug / "report_input.json").read_text(encoding="utf-8")
            )
            norm = report_model.normalize_report_data(g_in)
            self.assertEqual(norm["verdict"], exp_verdict)
            html_doc = render_report.render_html_from_normalized(norm)
            self.assertNotIn("<hr", html_doc.lower())
            for ext_res in ('<img src="http', '<script src="http', '<link href="http', "url(http"):
                self.assertNotIn(ext_res, html_doc.lower())

        # Verify AgentScope & LightRAG gallery remediation code survives scrubbing intact.
        as_html = render_report.render_html_report(
            json.loads(
                (ROOT / "gallery" / "agentscope" / "report_input.json").read_text(encoding="utf-8")
            )
        )
        self.assertIn("download_secret=os.environ[", as_html)
        self.assertNotIn("download_secret=[REDACTED]", as_html)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lightrag_stub"
            pkg = repo / "lightrag"
            pkg.mkdir(parents=True)
            lines = [f"# pad {i:04d} {'x' * 65}" for i in range(1, 900)]
            lines[889] = '    kv_storage: str = field(default="JsonKVStorage")'
            lines.extend([f"# tail {i:04d} {'y' * 65}" for i in range(900, 7500)])
            stub = pkg / "lightrag.py"
            stub.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertGreater(stub.stat().st_size, walker.MAX_FILE_BYTES)

            lr_in = json.loads(
                (ROOT / "gallery" / "lightrag" / "report_input.json").read_text(encoding="utf-8")
            )
            r14 = next(f for f in lr_in["findings"] if f["file"] == "lightrag/lightrag.py")
            r14.pop("code_snippet", None)
            lr_norm = report_model.normalize_report_data(lr_in, project_root=repo)
            lr_r14 = next(f for f in lr_norm["findings"] if f["file"] == "lightrag/lightrag.py")
            self.assertIsInstance(lr_r14["code_snippet"], dict)
            self.assertEqual(lr_r14["code_snippet"]["hit_line"], 890)
            self.assertIn("JsonKVStorage", "\n".join(lr_r14["code_snippet"]["lines"]))

    def test_blind_review_multiline_pem_arrays_and_expanded_redaction(self) -> None:
        # P0-1 / Claude P1-1: Structured code_snippet.lines PEM/PGP bodies must never leak.
        payload = {
            "findings": [
                {
                    "rule_id": "R04",
                    "severity": "P0",
                    "file": "a.py",
                    "line": 2,
                    "code_snippet": {
                        "start_line": 1,
                        "hit_line": 2,
                        "lines": [
                            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
                            "SYNTH_PGP_ARRAY_SECRET_BODY_1234",
                            "-----END PGP PRIVATE KEY BLOCK-----",
                        ],
                    },
                }
            ]
        }
        html_doc = render_report.render_html_report(payload)
        self.assertNotIn("SYNTH_PGP_ARRAY_SECRET_BODY_1234", html_doc)

        # P0-2 + Claude P2-2 + P2-1: Expanded redaction without breaking valid code examples.
        blob = (
            'password = """triple_secret_val_99"""\n'
            'pw = os.getenv("ANY_VAR", "env_default_secret_88")\n'
            'api_key = "$ecret123"\n'
            'password = "it\'s a secret value"\n'
            "db_password: |\n  yaml_multiline_secret_77\n"
            "DB_PASS: db_pass_secret_66\n"
            "MYSQL_PWD=mysql_pwd_secret_55\n"
            "requirepass redis_req_secret_44\n"
            'download_secret = os.environ["AGENTSCOPE_DOWNLOAD_SECRET"]\n'
            "download_secret: str | None = None\n"
            "TOKEN_SECRET=\n"
            "LIGHTRAG_API_KEY=\n"
            "TOKEN_SECRET=<32-byte-random-secret>\n"
        )
        cleaned = report_security.scrub_secret_text(blob)
        for leak in (
            "triple_secret_val_99",
            "env_default_secret_88",
            "$ecret123",
            "it's a secret value",
            "yaml_multiline_secret_77",
            "db_pass_secret_66",
            "mysql_pwd_secret_55",
            "redis_req_secret_44",
        ):
            self.assertNotIn(leak, cleaned)
        for preserved in (
            'download_secret = os.environ["AGENTSCOPE_DOWNLOAD_SECRET"]',
            "download_secret: str | None = None",
            "TOKEN_SECRET=\nLIGHTRAG_API_KEY=",
            "TOKEN_SECRET=<32-byte-random-secret>",
        ):
            self.assertIn(preserved, cleaned)

        # P1-4: Linear regex speed on 2,000 spaces after secret key (< 0.1s).
        t0 = time.perf_counter()
        report_security.scrub_secret_text("password:" + " " * 2000 + "x")
        self.assertLess(time.perf_counter() - t0, 0.1)

    def test_blind_review_fail_closed_invariants_and_cli_resilience(self) -> None:
        base_pass = {
            "verdict": "PASS",
            "verdict_summary": "All clear!",
            "zones": {
                "zone_1_rag": {"status": "PASS"},
                "zone_2_tools": {"status": "PASS"},
                "zone_3_cost": {"status": "PASS"},
                "zone_4_resilience": {"status": "PASS"},
            },
        }
        # P0-3: Duplicate zone alias keeps stricter BLOCK and replaces optimistic summary.
        dup = {
            **base_pass,
            "zones": {
                **base_pass["zones"],
                "zone_1_rag": {"status": "BLOCK"},
                "Z1": {"status": "PASS"},
            },
        }
        dup_norm = report_model.normalize_report_data(dup)
        self.assertEqual(dup_norm["verdict"], "BLOCK")
        self.assertNotIn("All clear!", dup_norm["verdict_summary"])

        # P0-3: Non-array findings raises ValueError instead of silently yielding PASS.
        with self.assertRaises(ValueError):
            report_model.normalize_report_data(
                {**base_pass, "findings": {"rule_id": "R01", "severity": "P0"}}
            )

        # P0-3 + P1-5: Detail-less/string unverified, string parse_errors, skipped_large block PASS.
        for patch in (
            {"unverified": [{"scope": "gateway"}]},
            {"unverified": ["check external WAF"]},
            {"scan_stats": {"parse_errors": ["broken.py"]}},
            {"scan_stats": {"scanned_files": 0, "skipped_large_files": 1}},
        ):
            res = report_model.normalize_report_data({**base_pass, **patch})
            self.assertEqual(res["verdict"], "CONDITIONAL")

        # P2-3 / Claude P2-1: Huge int score never raises OverflowError; OSError returns rc=1 JSON.
        huge = report_model.normalize_report_data(
            {
                **base_pass,
                "zones": {**base_pass["zones"], "zone_1_rag": {"status": "PASS", "score": 10**400}},
            }
        )
        self.assertEqual(huge["zones"][0]["score"], 100)

        with tempfile.TemporaryDirectory() as tmp:
            in_p = Path(tmp) / "in.json"
            in_p.write_text(json.dumps(base_pass), encoding="utf-8")
            out_dir = Path(tmp) / "existing_dir"
            out_dir.mkdir()
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = render_report.main([str(in_p), "--out", str(out_dir)])
            self.assertEqual(rc, 1)
            self.assertIn("Failed to write report output", buf.getvalue())

    def test_blind_review_streaming_byte_cap_samestat_line_cap_and_windows_skip(self) -> None:
        # P1-2: Strict raw-byte ceiling rejects streams exceeding max_bytes even after fstat.
        growing = io.BytesIO("α".encode() * 10)  # 20 UTF-8 bytes, 10 chars
        with mock.patch.object(report_snippets, "MAX_SNIPPET_FILE_BYTES", 10):
            self.assertIsNone(report_snippets._stream_snippet_window(growing, "a.py", 1, 1))

        # P1-4: Lines exceeding MAX_SNIPPET_LINE_CHARS are omitted cleanly.
        long_stream = io.BytesIO(("x = '" + "A" * 2500 + "'\ny = 2\n").encode("utf-8"))
        snip = report_snippets._stream_snippet_window(long_stream, "a.py", 1, 1)
        self.assertIsNotNone(snip)
        self.assertIn("exceeds snippet length limit", snip["lines"][0])
        self.assertEqual(snip["lines"][1], "y = 2")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "VeNv").mkdir(parents=True)
            (repo / "VeNv" / "mod.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

            # P1-3: samestat identity mismatch closes fd and returns None.
            with mock.patch.object(os.path, "samestat", return_value=False):
                self.assertIsNone(report_snippets.extract_safe_snippet(repo, "ok.py", 1, "R04"))

            # P2-2: Windows case-insensitive SKIP_DIRS blocks VeNv/mod.py.
            if os.name == "nt":
                self.assertIsNone(
                    report_snippets.extract_safe_snippet(repo, "VeNv/mod.py", 1, "R04")
                )

    def test_round2_regressions_multiline_redos_yaml_and_null_schema(self) -> None:
        # P0-1: Multiline JSON, multiline os.getenv(), and ${KEY:-fallback} must never leak.
        ml_blob = (
            '{"password":\n  "DemoVal_527A!"}\n'
            'password = os.getenv(\n  "DB_PASSWORD",\n  "DemoVal_527B!"\n)\n'
            "password: ${DB_PASS:-DemoVal_527C!}\n"
            "ok: ${PROVISIONER_API_KEY:-}\n"
            "password: | # production\n  DemoVal_527D!\n\n  DemoVal_527E!\n"
        )
        scrubbed = report_security.scrub_secret_text(ml_blob)
        for leak in (
            "DemoVal_527A!",
            "DemoVal_527B!",
            "DemoVal_527C!",
            "DemoVal_527D!",
            "DemoVal_527E!",
        ):
            self.assertNotIn(leak, scrubbed)
        self.assertIn("${PROVISIONER_API_KEY:-}", scrubbed)

        # Array/streaming multiline JSON + multiline os.getenv + long-line triple-quote + YAML.
        arr_html = render_report.render_html_report(
            {
                "findings": [
                    {
                        "rule_id": "R04",
                        "severity": "P0",
                        "file": "a.py",
                        "line": 2,
                        "code_snippet": {
                            "start_line": 1,
                            "hit_line": 2,
                            "lines": [
                                '{"password":',
                                '  "StreamArrSecret_1"}',
                                "password = os.getenv(",
                                '  "DB_PASSWORD",',
                                '  "StreamArrSecret_2"',
                                ")",
                                "password: | # comment",
                                "  StreamArrSecret_3",
                            ],
                        },
                    }
                ]
            }
        )
        for leak in ("StreamArrSecret_1", "StreamArrSecret_2", "StreamArrSecret_3"):
            self.assertNotIn(leak, arr_html)

        long_triple = io.BytesIO(
            ("password = " + " " * 2100 + '"""\nLongTripleSecret_99\n"""\nx = 1\n').encode("utf-8")
        )
        lt_snip = report_snippets._stream_snippet_window(long_triple, "a.py", 2, 1)
        self.assertIsNotNone(lt_snip)
        self.assertNotIn("LongTripleSecret_99", "\n".join(lt_snip["lines"]))

        # P1-1: Unclosed quote with 30 backslashes must stay linear (< 0.05s, zero 2^N ReDoS).
        t0 = time.perf_counter()
        report_security.scrub_secret_text('password = "' + "\\" * 30)
        report_security.scrub_secret_text('password = os.getenv("K", "' + "\\" * 30)
        self.assertLess(time.perf_counter() - t0, 0.05)

        # P1-3: Explicit findings:null, unverified:[{}], parse_errors:[null], bad scan_stats/zone.
        base_pass = {
            "verdict": "PASS",
            "zones": {
                "zone_1_rag": {"status": "PASS"},
                "zone_2_tools": {"status": "PASS"},
                "zone_3_cost": {"status": "PASS"},
                "zone_4_resilience": {"status": "PASS"},
            },
        }
        with self.assertRaises(ValueError):
            report_model.normalize_report_data({**base_pass, "findings": None})
        for bad_patch, expected_v in (
            ({"unverified": [{}]}, "CONDITIONAL"),
            ({"scan_stats": {"parse_errors": [None]}}, "CONDITIONAL"),
            ({"scan_stats": "unavailable"}, "CONDITIONAL"),
            (
                {"zones": {**base_pass["zones"], "Z1": {"status": "PASS"}, "zone_1_rag": "BLOCK"}},
                "BLOCK",
            ),
        ):
            res = report_model.normalize_report_data({**base_pass, **bad_patch})
            self.assertEqual(res["verdict"], expected_v)

    def test_playbooks_whitelist_and_repo_url_gate(self) -> None:
        # 1. All 10 playbooks-map.md entries (6 original + 4 added) load verbatim with zero dupes.
        utm_pf = "utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight"
        expected_entries = {
            f"https://ai.codenice.cn/interview?module=rag&{utm_pf}": (
                "RAG Engineering Guide & Checklist"
            ),
            f"https://ai.codenice.cn/interview?module=tool_calling&{utm_pf}": (
                "Tool Calling & AI Security Notes"
            ),
            f"https://ai.codenice.cn/interview?module=security&{utm_pf}": ("AI Security Checklist"),
            f"https://ai.codenice.cn/interview?module=agent_arch&{utm_pf}": (
                "Agent Architecture & Guardrails"
            ),
            f"https://ai.codenice.cn/interview?module=engineering&{utm_pf}": (
                "AI Production Engineering Notes"
            ),
            f"https://ai.codenice.cn/tutorials?{utm_pf}": "AI Engineering Tutorials Index",
            f"https://ai.codenice.cn/courses/anchorkb?{utm_pf}": (
                "Enterprise RAG Reference (AnchorKB)"
            ),
            f"https://ai.codenice.cn/courses/ecom-analysis-agent?{utm_pf}": (
                "NL2SQL & HITL Agent Reference"
            ),
            f"https://ai.codenice.cn/courses/supply-chain-agent?{utm_pf}": (
                "Durable LangGraph Agent Reference"
            ),
            f"https://ai.codenice.cn/resume?{utm_pf}": (
                "AI Engineering Resume Examples (Free Preview)"
            ),
        }
        self.assertEqual(report_security.ALLOWED_PLAYBOOKS, expected_entries)
        raw_map = report_security._PLAYBOOKS_MAP.read_text(encoding="utf-8")
        raw_matches = report_security._PLAYBOOK_LINK_RE.findall(raw_map)
        self.assertEqual(len(raw_matches), len(expected_entries))
        for url, title in expected_entries.items():
            self.assertEqual(
                report_security.sanitize_playbook_entry(url), {"title": title, "url": url}
            )

        # Spoofed host / userinfo / unlisted / wrong-medium URLs must be rejected.
        self.assertFalse(
            report_security._is_valid_playbook_url(
                f"https://ai.codenice.cn@example.org/docs?{utm_pf}"
            )
        )
        self.assertFalse(
            report_security._is_valid_playbook_url(f"https://ai.codenice.cn.evil.com/docs?{utm_pf}")
        )
        for rejected in (
            f"https://ai.codenice.cn/vip?{utm_pf}",
            f"https://ai.codenice.cn/courses/ai-gateway?{utm_pf}",
            "https://ai.codenice.cn/courses/anchorkb"
            "?utm_source=github&utm_medium=readme&utm_campaign=agent_rag_preflight",
        ):
            self.assertIsNone(report_security.sanitize_playbook_entry(rejected))

        # 2. prescan.py CLI STDOUT must never emit site URLs.
        import prescan  # noqa: E402

        buf = io.StringIO()
        fixture = str(ROOT / "fixtures" / "vulnerable-rag-agent")
        with redirect_stdout(buf):
            rc = prescan.main([fixture])
        self.assertEqual(rc, 0)
        self.assertNotIn("codenice.cn", buf.getvalue().lower())

        # 3. scripts/check_repo.py URL gate loaded without mutating global sys.path.
        import importlib.util  # noqa: E402

        path_before = list(sys.path)
        spec = importlib.util.spec_from_file_location(
            "check_repo_gate", ROOT / "scripts" / "check_repo.py"
        )
        assert spec is not None and spec.loader is not None
        check_repo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check_repo)
        self.assertEqual(sys.path, path_before)

        utm_rm = "utm_source=github&utm_medium=readme&utm_campaign=agent_rag_preflight"
        utm_rm_html = "utm_source=github&amp;utm_medium=readme&amp;utm_campaign=agent_rag_preflight"
        good_cases = [
            ("README.en.md", f"[ok](https://ai.codenice.cn/?{utm_rm})"),
            ("README.en.md", f"[ok](<https://ai.codenice.cn/tutorials?{utm_rm}>)"),
            ("README.en.md", f'<a href="https://ai.codenice.cn/?{utm_rm_html}">ok</a>'),
            ("README.en.md", "[other](https://github.com/example/ai.codenice.cn)"),
            ("README.md", f"[ok](https://ai.codenice.cn/courses/anchorkb?{utm_rm})"),
            ("README.md", f"见 https://ai.codenice.cn/?{utm_rm}。"),
            (
                "skills/agent-rag-preflight/references/playbooks-map.md",
                f"[ok](https://ai.codenice.cn/resume?{utm_pf})",
            ),
        ]
        for rel, md_text in good_cases:
            errs: list[str] = []
            check_repo._check_md_urls(md_text, rel, errs)
            self.assertEqual(errs, [], f"Unexpected errors for {rel} -> {md_text}: {errs}")

        bad_cases = [
            ("README.en.md", "[bad](https://ai.codenice.cn)"),
            ("README.en.md", "[bad](//ai.codenice.cn/courses/anchorkb)"),
            ("README.en.md", f"[bad](https://ai%2ecodenice.cn/vip?{utm_rm})"),
            ("README.en.md", f"[bad](https://o'neil@ai.codenice.cn/vip?{utm_rm})"),
            ("README.en.md", f"[bad](HTTPS://AI.CODENICE.CN/vip?{utm_rm})"),
            ("README.en.md", f"[bad](http://ai.codenice.cn/?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn@example.org/docs?{utm_rm})"),
            ("README.md", f"[bad](https://user@ai.codenice.cn/resume?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn.evil.com/resume?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/vip?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/VIP/plans?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/%2e/vip?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/resume/../vip?{utm_rm})"),
            ("README.en.md", f"[bad](https://ai.codenice.cn/./courses/anchorkb?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/courses?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/courses/ai-gateway?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/courses/AnchorKB?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/courses/anchorkb;foo?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/courses/anchorkb/?{utm_rm})"),
            ("README.en.md", f"[bad](https://ai.codenice.cn/courses/anchorkb?{utm_rm})"),
            ("README.md", f"[bad](https://ai.codenice.cn/tutorials?{utm_pf})"),
            (
                "skills/agent-rag-preflight/references/playbooks-map.md",
                f"[bad](https://ai.codenice.cn/resume?{utm_rm})",
            ),
            ("README.md", f"[bad](https://ai.codenice.cn/resume?{utm_rm}&utm_medium=evil)"),
            ("README.en.md", f"[bad](https://ai.codenice.cn/?{utm_rm}&amp;utm_medium=evil)"),
            (
                "README.md",
                f"[bad](https://ai.codenice.cn/interview?{utm_rm}&module=&module=rag)",
            ),
            (
                "README.md",
                f"[bad](https://ai.codenice.cn/interview?module=rag&region=&{utm_rm})",
            ),
            (
                "README.md",
                f"[bad](https://ai.codenice.cn/interview?module=rag&copy=1&copy=2&{utm_rm})",
            ),
            ("README.en.md", f"[bad](https://ai.codenice.cn/?{utm_rm}&utm_medium=)"),
            ("README.en.md", f"[bad](https://ai.codenice.cn/?{utm_rm}&utm_source=)"),
            (
                "skills/agent-rag-preflight/references/playbooks-map.md",
                f"[bad](https://ai.codenice.cn/resume?{utm_pf}!)",
            ),
            ("README.en.md", "[bad](https://ai.codenice.cn/)"),
            (
                "skills/agent-rag-preflight/references/playbooks-map.md",
                f"[a](https://ai.codenice.cn/resume?{utm_pf}) [b](https://ai.codenice.cn/resume?{utm_pf})",
            ),
        ]
        for rel, md_text in bad_cases:
            errs = []
            check_repo._check_md_urls(md_text, rel, errs)
            self.assertTrue(errs, f"Expected URL gate to reject {rel} -> {md_text}")

    def test_bilingual_zh_report_html_markdown_cli_and_i18n(self) -> None:
        raw = _sample_report_input()
        raw["lang"] = "zh-CN"
        raw["playbooks"] = [
            {
                "title": "Spoofed",
                "url": "https://ai.codenice.cn/courses/anchorkb"
                "?utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight",
            },
            {
                "title": "Spoofed 2",
                "url": "https://ai.codenice.cn/resume"
                "?utm_source=github&utm_medium=preflight&utm_campaign=agent_rag_preflight",
            },
        ]
        norm = report_model.normalize_report_data(
            raw, project_root=ROOT / "fixtures" / "vulnerable-rag-agent"
        )
        self.assertEqual(norm["lang"], "zh")
        self.assertEqual(norm["zones"][0]["name"], "RAG 幻觉溯源与跨租户 ACL")
        self.assertEqual(norm["zones"][1]["short_name"], "工具安全")

        html_doc = render_report.render_html_from_normalized(norm)
        for zh_marker in (
            '<html lang="zh-CN"',
            "阻断 · 暂勿上线",
            "复制 Markdown",
            "深色主题",
            "四大生产雷区就绪度",
            "上线前 Top 3 优先动作",
            "已核验风险台账",
            "已排除误报与核验安全项",
            "未验证范围与解析诊断",
            "由 agent-rag-preflight 本地生成",
            "企业级 AI 知识库实战对照（AnchorKB）",
            "AI 工程标杆简历（支持免费试看）",
            "浅色主题",
            "全部折叠",
        ):
            self.assertIn(zh_marker, html_doc)
        body_only = html_doc.split("<body", 1)[1].split("<script>", 1)[0]
        for en_leak in ("BLOCK · DO NOT SHIP", "4-Zone Production Readiness", "P0 Blockers"):
            self.assertNotIn(en_leak, body_only)

        md = render_report.build_markdown_summary(norm)
        for md_marker in (
            "# 生产上线准入体检报告:",
            "**上线裁决**",
            "## 四大雷区就绪度",
            "## 已核验风险项",
        ):
            self.assertIn(md_marker, md)

        # CLI --lang zh-CN / invalid --lang fr must work and gracefully fall back without crashing.
        with tempfile.TemporaryDirectory() as tmp:
            in_file = Path(tmp) / "in.json"
            out_zh = Path(tmp) / "zh.html"
            out_fr = Path(tmp) / "fr.html"
            en_payload = _sample_report_input()
            in_file.write_text(json.dumps(en_payload), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    render_report.main([str(in_file), "--lang", "zh-CN", "--out", str(out_zh)]), 0
                )
                self.assertEqual(
                    render_report.main([str(in_file), "--lang", "fr", "--out", str(out_fr)]), 0
                )
            self.assertIn('<html lang="zh-CN"', out_zh.read_text(encoding="utf-8"))
            self.assertIn('<html lang="en"', out_fr.read_text(encoding="utf-8"))

        # Strict normalize_lang + zh fallback strings (zero English leak on minimal zh payload).
        import report_sections  # noqa: E402

        self.assertEqual(report_sections.normalize_lang("zh-"), "en")
        self.assertEqual(report_sections.normalize_lang("zh-Hans"), "zh")
        self.assertEqual(report_sections.normalize_lang(123), "en")
        min_zh = report_model.normalize_report_data(
            {
                "lang": "zh",
                "findings": [{"rule_id": "R01", "severity": "P1"}],
                "dismissed": [{"rule_id": "R04", "location": "a.py:1"}],
                "unverified": [{"scope": "gateway"}],
                "scan_stats": {
                    "truncated": True,
                    "skipped_large_files": 1,
                    "parse_errors": [{"file": "broken.py"}],
                },
            }
        )
        min_md = render_report.build_markdown_summary(min_zh)
        for zh_fb in (
            "R01 生产风险项",
            "按最小改动方案修复。",
            "Stage-1 扫描配额已截断",
            "超过 512 KB",
            "AST 解析错误",
            "未验证范围（未提供具体说明）。",
        ):
            self.assertIn(zh_fb, min_md)
        for en_fb in (
            "production gap",
            "Apply minimal fix",
            "Stage-1 budget truncated",
            "AST parse error",
            "detail omitted",
        ):
            self.assertNotIn(en_fb, min_md)

        # _validate_i18n_data must reject missing dicts, mismatched placeholders, and escaped URLs.
        import importlib.util  # noqa: E402

        spec = importlib.util.spec_from_file_location(
            "check_repo_i18n", ROOT / "scripts" / "check_repo.py"
        )
        assert spec is not None and spec.loader is not None
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        base_i18n = json.loads(
            (ROOT / "skills" / "agent-rag-preflight" / "assets" / "i18n.json").read_text(
                encoding="utf-8"
            )
        )
        # 1) Missing section 'js' on both sides must report error without KeyError.
        no_js = {k: {dk: dv for dk, dv in v.items() if dk != "js"} for k, v in base_i18n.items()}
        errs: list[str] = []
        gate._validate_i18n_data(no_js, errs)
        self.assertTrue(any("js" in e for e in errs))
        # 2) Mismatched placeholder, nested format spec, bad conversion, or type mismatch caught.
        for bad_val in ("有条件放行：{count}", "{p1:{width}}", "{p1!q}", None):
            bad_ph = json.loads(json.dumps(base_i18n))
            bad_ph["zh"]["fb"]["cond"] = bad_val
            errs = []
            gate._validate_i18n_data(bad_ph, errs)
            self.assertTrue(errs, f"Expected _validate_i18n_data to reject {bad_val!r}")
        # 3) JSON-escaped external URL (\u003a) must be caught after decoding.
        raw_bad_url = json.dumps(base_i18n, ensure_ascii=False).replace(
            "Stage-2 核验安全", "https\\u003a//example.org"
        )
        bad_url = json.loads(raw_bad_url)
        errs = []
        gate._validate_i18n_data(bad_url, errs)
        self.assertTrue(any("External URL" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
