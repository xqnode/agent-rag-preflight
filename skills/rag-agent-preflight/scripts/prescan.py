#!/usr/bin/env python3
"""Deterministic Stage-1 prescan CLI for rag-agent-preflight (stdlib only).

Produces a compact, globally redacted JSON evidence bundle with Tier A findings
and Tier B candidate sink locators. Never reads sensitive files, disables .pyc
writes before importing sibling modules, and atomically guards target-repo writes.
"""

from __future__ import annotations

import sys

# Prevent writing __pycache__/*.pyc into the target repo if installed in-repo.
sys.dont_write_bytecode = True

import argparse  # noqa: E402
import ast  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from rules_ast import analyze_python_tier_a  # noqa: E402
from rules_sinks import (  # noqa: E402
    analyze_python_tier_b_sinks,
    redact_obj,
    scan_js_ts_candidates,
    scan_secrets_r07,
)
from walker import collect_workspace, detect_tech_stack, read_text_safe  # noqa: E402

DEFAULT_MAX_PER_RULE = 15

TIER_A_META: dict[str, tuple[str, str]] = {
    "R03": ("zone_1_rag", "Whole-document vector ingestion without chunker"),
    "R04": ("zone_2_tools", "Unparameterized SQL dynamic interpolation"),
    "R05": ("zone_2_tools", "Unsandboxed eval/exec/shell=True inside AI/tool module"),
    "R07": ("zone_2_tools", "Hardcoded credentials or DB URI passwords (redacted)"),
    "R08": ("zone_3_cost", "Prompt cache prefix busting (volatile system prompt)"),
    "R09": ("zone_3_cost", "Unbounded LLM/Tool/HTTP while True loop without budget guard"),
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

LOGGING_MODS = frozenset({"logging", "loguru", "structlog"})


def _normalize_path_str(path: Path) -> str:
    raw = str(path.resolve())
    if raw.startswith("\\\\?\\UNC\\"):
        raw = "\\\\" + raw[8:]
    elif raw.startswith("\\\\?\\"):
        raw = raw[4:]
    return os.path.normcase(os.path.normpath(raw))


def is_inside_directory(candidate: Path, directory: Path) -> bool:
    """Return True if candidate lies inside or equals directory (Windows-safe)."""
    cand_norm = _normalize_path_str(candidate)
    dir_norm = _normalize_path_str(directory)
    try:
        if os.path.commonpath([cand_norm, dir_norm]) == dir_norm:
            return True
    except ValueError:
        pass
    if directory.exists():
        for anc in (candidate, *candidate.parents):
            if anc.exists():
                try:
                    if os.path.samefile(anc, directory):
                        return True
                except OSError:
                    continue
    return False


def _atomic_write_text(out_path: Path, content: str) -> None:
    """Write via temp file + os.replace() to avoid truncating existing hardlinks in-place."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".preflight_", suffix=".tmp", dir=str(out_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, out_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _build_env_gaps(env_dirs: dict[str, dict[str, bool]]) -> tuple[bool, list[dict[str, str]]]:
    has_any = any(v["has_example"] for v in env_dirs.values())
    gaps = [
        {"dir": d, "note": ".env exists without matching .env.example"}
        for d, f in sorted(env_dirs.items())
        if f["has_env"] and not f["has_example"]
    ]
    if not env_dirs and not has_any:
        gaps.append({"dir": ".", "note": "No .env.example template detected"})
    return has_any, gaps


def _has_logging_import(tree: ast.Module) -> bool:
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) and any(a.name.split(".")[0] in LOGGING_MODS for a in n.names):
            return True
        if isinstance(n, ast.ImportFrom) and n.module and n.module.split(".")[0] in LOGGING_MODS:
            return True
    return False


def _format_rules(
    raw: dict[str, list[dict[str, Any]]], meta: dict[str, tuple[str, ...]], max_per_rule: int
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for rid, info in meta.items():
        items = raw[rid]
        sliced = items if max_per_rule <= 0 else items[:max_per_rule]
        entry: dict[str, Any] = {
            "rule_id": rid,
            "zone": info[0],
            "title": info[1],
            "total": len(items),
            "truncated": len(items) > len(sliced),
            "items": sliced,
        }
        if len(info) > 2:
            entry["verify_hint"] = info[2]
        out[rid] = entry
    return out


def _analyze_python_file(
    text: str,
    rel: str,
    tier_a: dict[str, list[dict[str, Any]]],
    tier_b: dict[str, list[dict[str, Any]]],
    parse_errors: list[dict[str, str]],
) -> bool:
    try:
        tree = ast.parse(text)
        has_log = _has_logging_import(tree)
        for rid, items in analyze_python_tier_a(tree, text, rel).items():
            tier_a[rid].extend(items)
        for rid, items in analyze_python_tier_b_sinks(tree, rel).items():
            tier_b[rid].extend(items)
        return has_log
    except (SyntaxError, RecursionError, ValueError) as exc:
        parse_errors.append({"file": rel, "error_type": type(exc).__name__})
        return False


def build_prescan_bundle(
    root: Path,
    max_files: int = 2000,
    include_tests: bool = False,
    max_per_rule: int = DEFAULT_MAX_PER_RULE,
) -> dict[str, Any]:
    """Run Stage-1 deterministic prescan and return globally redacted JSON bundle."""
    started = time.perf_counter()
    resolved_root = root.resolve()
    ws = collect_workspace(resolved_root, max_files=max_files, include_tests=include_tests)
    tier_a: dict[str, list[dict[str, Any]]] = {rid: [] for rid in TIER_A_META}
    tier_b: dict[str, list[dict[str, Any]]] = {rid: [] for rid in TIER_B_META}
    js_ts: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    has_logging, scanned, skipped_large = False, 0, ws["skipped_large"]

    for path in ws["scannable_files"]:
        text = read_text_safe(path)
        if text is None:
            skipped_large += 1
            continue
        rel = path.relative_to(resolved_root).as_posix()
        ext = path.suffix.lower()
        tier_a["R07"].extend(scan_secrets_r07(text, rel))
        if ext == ".py":
            prev_errs = len(parse_errors)
            has_logging = (
                _analyze_python_file(text, rel, tier_a, tier_b, parse_errors) or has_logging
            )
            if len(parse_errors) == prev_errs:
                scanned += 1
        else:
            scanned += 1
            if ext in {".js", ".ts", ".jsx", ".tsx", ".vue"}:
                js_ts.extend(scan_js_ts_candidates(text, rel))

    has_env_example, env_gaps = _build_env_gaps(ws["env_dirs"])
    bundle = {
        "schema_version": "1.0",
        "project_name": resolved_root.name,
        "scan_stats": {
            "scanned_files": scanned,
            "skipped_large_files": skipped_large,
            "excluded_non_prod_files": ws["excluded_non_prod"],
            "skipped_sensitive_files": ws["skipped_sensitive"],
            "parse_error_count": len(parse_errors),
            "parse_errors": parse_errors[:20],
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
        "observability": {"has_logging_import": has_logging},
        "tier_a_findings": _format_rules(tier_a, TIER_A_META, max_per_rule),
        "tier_b_sinks": _format_rules(tier_b, TIER_B_META, max_per_rule),
        "js_ts_candidates": js_ts[:20],
    }
    return redact_obj(bundle)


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
    p.add_argument(
        "--max-per-rule", type=int, default=DEFAULT_MAX_PER_RULE, help="Cap per rule (0=all)."
    )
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
            json.dumps(
                redact_obj({"error": f"Target directory does not exist: {target}"}),
                ensure_ascii=False,
            )
        )
        return 1

    bundle = build_prescan_bundle(
        target,
        max_files=args.max_files,
        include_tests=args.include_tests,
        max_per_rule=args.max_per_rule,
    )
    out_path = (
        Path(args.out).expanduser().resolve()
        if args.out
        else (default_save_path(bundle["project_name"]) if args.save else None)
    )
    if out_path is not None:
        if is_inside_directory(out_path, target):
            err = {"error": "Refusing to write prescan output inside target repository."}
            print(json.dumps(err, ensure_ascii=False))
            return 2
        _atomic_write_text(out_path, json.dumps(bundle, ensure_ascii=False, indent=2) + "\n")
        bundle["saved_to"] = redact_obj(str(out_path))

    print(json.dumps(bundle, ensure_ascii=False, indent=2 if args.pretty else None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
