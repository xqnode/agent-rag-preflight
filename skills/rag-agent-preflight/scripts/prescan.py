#!/usr/bin/env python3
"""Deterministic Stage-1 prescan CLI for rag-agent-preflight (stdlib only).

Produces a compact, redacted JSON evidence bundle with Tier A high-confidence
findings and Tier B candidate sink locators. Never reads .env* or private key
files, never echoes raw secrets, and refuses to write inside the target repo.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

# Ensure sibling modules resolve cleanly when executed directly as a script.
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from rules_ast import analyze_python_tier_a  # noqa: E402
from rules_sinks import (  # noqa: E402
    analyze_python_tier_b_sinks,
    scan_js_ts_candidates,
    scan_secrets_r07,
)
from walker import collect_workspace, detect_tech_stack, read_text_safe  # noqa: E402

MAX_FINDINGS_PER_RULE = 15

TIER_A_META: dict[str, tuple[str, str]] = {
    "R03": ("zone_1_rag", "Whole-document vector ingestion without chunker"),
    "R04": ("zone_2_tools", "Unparameterized SQL dynamic interpolation"),
    "R05": ("zone_2_tools", "Unsandboxed eval/exec/shell=True inside AI/tool module"),
    "R07": ("zone_2_tools", "Hardcoded credentials or DB URI passwords (redacted)"),
    "R08": ("zone_3_cost", "Prompt cache prefix busting (volatile system prompt)"),
    "R09": ("zone_3_cost", "Unbounded LLM/Tool while True loop without budget guard"),
    "R10": ("zone_3_cost", "Agent/Graph invocation missing recursion_limit/max_iterations"),
    "R12": ("zone_3_cost", "Bare json.loads() or silent except: pass"),
    "R13": ("zone_4_resilience", "StateGraph compiled without persistent checkpointer"),
    "R14": ("zone_4_resilience", "Process-local mutable session store in web module"),
}

TIER_B_META: dict[str, tuple[str, str, str]] = {
    "R01": ("zone_1_rag", "Vector DB query sites", "Verify cross-tenant ACL filter / RLS"),
    "R02": ("zone_1_rag", "RAG prompt assembly sites", "Verify refusal gate & citations"),
    "R06": ("zone_2_tools", "Agent tool entrypoints", "Verify HITL approval & idempotency"),
    "R11": ("zone_3_cost", "LLM request call sites", "Verify budget circuit breaker"),
    "R15": ("zone_4_resilience", "SSE / Streaming endpoints", "Verify disconnect cancel"),
    "R16": ("zone_4_resilience", "HTTP calls without timeout", "Verify timeout & retry bounds"),
}

LOGGING_RE = re.compile(r"\bimport\s+logging\b|\bfrom\s+loguru\b|\bstructlog\b")


def _build_env_gaps(env_dirs: dict[str, dict[str, bool]]) -> tuple[bool, list[dict[str, str]]]:
    has_any = any(v["has_example"] for v in env_dirs.values())
    gaps = [
        {"dir": d, "note": ".env exists without matching .env.example"}
        for d, flags in sorted(env_dirs.items())
        if flags["has_env"] and not flags["has_example"]
    ]
    if not env_dirs and not has_any:
        gaps.append({"dir": ".", "note": "No .env.example template detected"})
    return has_any, gaps


def _format_rules(
    raw: dict[str, list[dict[str, Any]]], meta: dict[str, tuple[str, ...]]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for rid, info in meta.items():
        entry: dict[str, Any] = {
            "rule_id": rid,
            "zone": info[0],
            "title": info[1],
            "total": len(raw[rid]),
            "items": raw[rid][:MAX_FINDINGS_PER_RULE],
        }
        if len(info) > 2:
            entry["verify_hint"] = info[2]
        out[rid] = entry
    return out


def build_prescan_bundle(
    root: Path, max_files: int = 2000, include_tests: bool = False
) -> dict[str, Any]:
    """Run Stage-1 deterministic prescan and return structured JSON bundle."""
    started = time.perf_counter()
    resolved_root = root.resolve()
    ws = collect_workspace(resolved_root, max_files=max_files, include_tests=include_tests)
    tier_a: dict[str, list[dict[str, Any]]] = {rid: [] for rid in TIER_A_META}
    tier_b: dict[str, list[dict[str, Any]]] = {rid: [] for rid in TIER_B_META}
    js_ts: list[dict[str, Any]] = []
    has_logging, scanned, skipped_large = False, 0, 0

    for path in ws["scannable_files"]:
        text = read_text_safe(path)
        if text is None:
            skipped_large += 1
            continue
        scanned += 1
        rel = path.relative_to(resolved_root).as_posix()
        ext = path.suffix.lower()

        tier_a["R07"].extend(scan_secrets_r07(text, rel, is_python=(ext == ".py")))
        if ext == ".py":
            has_logging = has_logging or bool(LOGGING_RE.search(text))
            for rid, items in analyze_python_tier_a(text, rel).items():
                tier_a[rid].extend(items)
            for rid, items in analyze_python_tier_b_sinks(text, rel).items():
                tier_b[rid].extend(items)
        elif ext in {".js", ".ts", ".jsx", ".tsx", ".vue"}:
            js_ts.extend(scan_js_ts_candidates(text, rel))

    has_env_example, env_gaps = _build_env_gaps(ws["env_dirs"])
    return {
        "schema_version": "1.0",
        "project_name": root.name,
        "scan_stats": {
            "scanned_files": scanned,
            "skipped_large_files": skipped_large,
            "excluded_non_prod_files": ws["excluded_non_prod"],
            "skipped_sensitive_files": ws["skipped_sensitive"],
            "total_files_seen": ws["total_seen"],
            "truncated": ws["truncated"],
            "bucket_counts": ws["bucket_counts"],
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        },
        "tech_stack": detect_tech_stack(ws["manifest_files"]),
        "languages": ws["lang_counts"],
        "testing": {
            "test_file_count": len(ws["test_files"]),
            "eval_file_count": len(ws["eval_files"]),
            "test_files": ws["test_files"][:15],
            "eval_files": ws["eval_files"][:15],
        },
        "env_check": {"has_env_example": has_env_example, "missing_env_example": env_gaps},
        "observability": {"has_structured_logging": has_logging},
        "tier_a_findings": _format_rules(tier_a, TIER_A_META),
        "tier_b_sinks": _format_rules(tier_b, TIER_B_META),
        "js_ts_candidates": js_ts[:20],
    }


def safe_project_slug(project_name: str) -> str:
    """Convert project directory name into a filesystem-safe slug."""
    cleaned = re.sub(r'[\\/:*?"<>|\s\x00-\x1f]+', "-", project_name.strip()).strip(".-")
    return "project" if not cleaned or cleaned in {".", ".."} else cleaned


def default_save_path(project_name: str) -> Path:
    """Resolve default save path under ~/.rag-agent-preflight/<slug>/prescan.json."""
    base = (Path.home() / ".rag-agent-preflight").resolve()
    out = (base / safe_project_slug(project_name) / "prescan.json").resolve()
    out.relative_to(base)
    return out


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Stage-1 deterministic prescan for rag-agent-preflight."
    )
    p.add_argument("target", nargs="?", default=".", help="Target repo directory (read-only).")
    p.add_argument("--save", action="store_true", help="Save JSON under ~/.rag-agent-preflight/.")
    p.add_argument("--out", help="Explicit output JSON path (must lie outside target repo).")
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    p.add_argument("--max-files", type=int, default=2000, help="Max production files to scan.")
    p.add_argument("--include-tests", action="store_true", help="Include test/example dirs.")
    return p


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for deterministic Stage-1 prescan."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    args = _build_arg_parser().parse_args(argv)
    target = Path(args.target).expanduser().resolve()
    if not target.is_dir():
        print(
            json.dumps({"error": f"Target directory does not exist: {target}"}, ensure_ascii=False)
        )
        return 1

    bundle = build_prescan_bundle(
        target, max_files=args.max_files, include_tests=args.include_tests
    )
    out_path = (
        Path(args.out).expanduser().resolve()
        if args.out
        else (default_save_path(bundle["project_name"]) if args.save else None)
    )
    if out_path is not None:
        try:
            out_path.relative_to(target)
            err = {"error": "Refusing to write prescan output inside target repository."}
            print(json.dumps(err, ensure_ascii=False))
            return 2
        except ValueError:
            pass
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        bundle["saved_to"] = str(out_path)

    print(json.dumps(bundle, ensure_ascii=False, indent=2 if args.pretty else None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
