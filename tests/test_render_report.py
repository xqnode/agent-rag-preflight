"""Unit, security, and CLI regression tests for Stage-3 offline HTML report renderer."""

from __future__ import annotations

import io
import json
import os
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

import render_report  # noqa: E402
import report_model  # noqa: E402
import report_security  # noqa: E402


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
                "url": "https://ai.codenice.cn/interview?module=rag&utm_source=github&utm_medium=preflight&utm_campaign=rag_agent_preflight",
            },
            {"title": "Bad JS Link", "url": "javascript:alert(1)"},
            {"title": "Insecure HTTP", "url": "http://example.com/nope"},
            {
                "title": "Tool Security Notes",
                "url": "https://ai.codenice.cn/interview?module=tool_calling&utm_source=github&utm_medium=preflight&utm_campaign=rag_agent_preflight",
            },
            {
                "title": "Extra Third Link Dropped",
                "url": "https://ai.codenice.cn/tutorials?utm_source=github&utm_medium=preflight&utm_campaign=rag_agent_preflight",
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

            self.assertIsNone(report_security.extract_safe_snippet(repo, "../outside.py", 1, "R04"))
            self.assertIsNone(report_security.extract_safe_snippet(repo, "/etc/passwd", 1, "R04"))
            self.assertIsNone(
                report_security.extract_safe_snippet(repo, "C:/Windows/win.ini", 1, "R04")
            )
            self.assertIsNone(report_security.extract_safe_snippet(repo, ".env", 1, "R04"))
            self.assertIsNone(
                report_security.extract_safe_snippet(repo, "service-account.json", 1, "R04")
            )
            self.assertIsNone(report_security.extract_safe_snippet(repo, "app.py", 99, "R04"))
            self.assertIsNone(report_security.extract_safe_snippet(repo, "app.py", 0, "R04"))

            # H1: Windows trailing dots/spaces, NTFS ADS ::$DATA, and drive-relative colons.
            (repo / "cert.pem").write_text("SECRET_PEM=1\n", encoding="utf-8")
            self.assertIsNone(report_security.extract_safe_snippet(repo, "cert.pem.", 1, "R04"))
            self.assertIsNone(report_security.extract_safe_snippet(repo, "cert.pem ", 1, "R04"))
            self.assertIsNone(
                report_security.extract_safe_snippet(repo, "cert.pem::$DATA", 1, "R04")
            )
            self.assertIsNone(
                report_security.extract_safe_snippet(repo, "sub/D:../app.py", 1, "R04")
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
            snip = report_security.extract_safe_snippet(repo, "mixed.py", 1, "R04")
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
                self.assertIsNone(report_security.extract_safe_snippet(repo, "escape.py", 1, "R04"))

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

            # Default save writes to mocked HOME/.rag-agent-preflight/<slug>/report.html + --open.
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
            out_html = fake_home / ".rag-agent-preflight" / "vulnerable-rag-agent" / "report.html"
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
                    "url": "https://user@ai.codenice.cn/interview?module=rag&utm_source=github&utm_medium=preflight&utm_campaign=rag_agent_preflight",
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
                self.assertIsNone(report_security.extract_safe_snippet(repo, fname, 1, "R16"))

            (repo / "ff.py").write_text("a = '\x0c'\nb = 2\nc = 3\n", encoding="utf-8")
            snip = report_security.extract_safe_snippet(repo, "ff.py", 2, "R04")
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
        canon_url = "https://ai.codenice.cn/interview?module=rag&utm_source=github&utm_medium=preflight&utm_campaign=rag_agent_preflight"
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


if __name__ == "__main__":
    unittest.main()
