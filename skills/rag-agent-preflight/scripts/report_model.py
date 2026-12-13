"""Report schema normalization and fail-closed safety invariants for Stage-3.

Validates untrusted/partial Stage-2 `report_input.json` safely, enforces
fail-closed verdict & zone invariants (unknown severities default to P1,
unknown zone keys are recorded as unverified instead of overwriting Z1,
missing zones / truncated scans / parse errors / unverified blind spots
prevent false PASS clearance, and explicit scores respect BLOCK/WARN caps).
Uses Python standard library only.
"""

from __future__ import annotations

import datetime
import math
import re
from pathlib import Path
from typing import Any

from prescan import TIER_A_META, TIER_B_META
from report_security import (
    extract_safe_snippet,
    normalize_snippet,
    safe_nonneg_int,
    sanitize_playbook_entry,
    scrub_report_secrets,
)

ZONE_DEFS: tuple[tuple[str, str, str, str], ...] = (
    ("zone_1_rag", "Z1", "RAG Grounding & Cross-Tenant ACL", "RAG"),
    ("zone_2_tools", "Z2", "NL2SQL & Tool Write Safety", "Tools"),
    ("zone_3_cost", "Z3", "Cost, Prompt Cache & Loop Fuses", "Cost"),
    ("zone_4_resilience", "Z4", "Crash Recovery & SSE Resilience", "Resilience"),
)
ZONE_BY_ID: dict[str, tuple[str, str, str]] = {
    zid: (code, name, short) for zid, code, name, short in ZONE_DEFS
}
ZONE_ALIASES: dict[str, str] = {
    alias: zid
    for idx, (zid, code, _, short) in enumerate(ZONE_DEFS, start=1)
    for alias in (zid, code.lower(), short.lower(), f"zone{idx}", f"zone_{idx}")
}
RULE_TO_ZONE: dict[str, str] = {
    **{rid: meta[0] for rid, meta in TIER_A_META.items()},
    **{rid: meta[0] for rid, meta in TIER_B_META.items()},
}

SEV_ORDER = {"P0": 0, "P1": 1, "Info": 2}
VERDICT_RANK = {"PASS": 0, "CONDITIONAL": 1, "BLOCK": 2}
_ZONE_CLEAN_RE = re.compile(r"[\s-]+")


def _normalize_severity(raw: Any) -> str:
    tok = str(raw or "").strip().upper()
    if tok.startswith("P0") or tok in {"BLOCKER", "CRITICAL", "HIGH", "FATAL", "SEVERE"}:
        return "P0"
    if tok in {"INFO", "LOW", "NOTE", "N/A", "NA"}:
        return "Info"
    # Fail closed: unknown or warning-level labels default to P1 rather than Info.
    return "P1"


def _resolve_zone_key(raw_zone: Any) -> str | None:
    key = _ZONE_CLEAN_RE.sub("_", str(raw_zone or "").strip().lower()).strip("_")
    return ZONE_ALIASES.get(key) if key else None


def _normalize_findings(
    raw_findings: Any, project_root: Path | None, schema_warnings: list[dict[str, str]]
) -> list[dict[str, Any]]:
    items = raw_findings if isinstance(raw_findings, list) else []
    normalized: list[dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        rule_id = str(raw.get("rule_id") or "CUSTOM").strip().upper()
        zone_id = _resolve_zone_key(raw.get("zone")) or RULE_TO_ZONE.get(rule_id)
        if zone_id is None:
            zone_id = "zone_1_rag"
            schema_warnings.append(
                {
                    "scope": f"finding:{rule_id}",
                    "category": "schema_warning",
                    "detail": f"Unknown zone {raw.get('zone')!r}; defaulted to Z1 for display.",
                }
            )
        sev = _normalize_severity(raw.get("severity"))
        file_rel = str(raw.get("file") or "").strip().replace("\\", "/")
        line_num = safe_nonneg_int(raw.get("line"), 0)
        loc = f"{file_rel}:{line_num}" if file_rel and line_num > 0 else (file_rel or "repo-wide")

        snippet = normalize_snippet(raw.get("code_snippet"), rule_id, line_num)
        if snippet is None and project_root is not None and file_rel and line_num > 0:
            snippet = extract_safe_snippet(project_root, file_rel, line_num, rule_id)

        before_code = (
            "# [Redacted R07 credential pattern — rotate and load via environment variables]"
            if rule_id == "R07" and raw.get("before_code")
            else str(raw.get("before_code") or "").strip("\n")
        )
        normalized.append(
            {
                "rule_id": rule_id,
                "zone": zone_id,
                "zone_code": ZONE_BY_ID[zone_id][0],
                "severity": sev,
                "title": str(raw.get("title") or f"{rule_id} production gap").strip(),
                "file": file_rel,
                "line": line_num,
                "location": loc,
                "impact": str(
                    raw.get("impact") or "Unverified production reliability risk."
                ).strip(),
                "verification_note": str(raw.get("verification_note") or "").strip(),
                "fix_summary": str(
                    raw.get("fix_summary") or "Apply minimal guardrail patch."
                ).strip(),
                "code_snippet": snippet,
                "before_code": before_code,
                "after_code": str(raw.get("after_code") or "").strip("\n"),
            }
        )

    normalized.sort(
        key=lambda f: (SEV_ORDER[f["severity"]], f["zone"], f["rule_id"], f["location"])
    )
    for idx, item in enumerate(normalized, start=1):
        item["id"] = f"finding-{idx:02d}"
    return normalized


def _index_raw_zones(
    raw_zones: Any, warnings: list[dict[str, str]]
) -> tuple[dict[str, dict[str, Any]], str]:
    indexed: dict[str, dict[str, Any]] = {}
    extra = "PASS"
    if isinstance(raw_zones, dict):
        entries: list[tuple[Any, Any]] = list(raw_zones.items())
    elif isinstance(raw_zones, list):
        entries = [(e.get("id") or e.get("code"), e) for e in raw_zones if isinstance(e, dict)]
    else:
        entries = []
    for raw_key, entry in entries:
        if not isinstance(entry, dict):
            continue
        zid = _resolve_zone_key(raw_key)
        if zid is None:
            st = str(entry.get("status") or "").strip().upper()
            extra = (
                "BLOCK"
                if st in {"BLOCK", "FAIL"}
                else (extra if extra == "BLOCK" else "CONDITIONAL")
            )
            warnings.append(
                {
                    "scope": f"zones:{raw_key or 'missing_id'}",
                    "category": "schema_warning",
                    "detail": f"Unrecognized zone key {raw_key!r} (status={st or 'unspecified'}).",
                }
            )
            continue
        indexed[zid] = entry
    return indexed, extra


def _resolve_zone_status(raw_status: Any, p0: int, p1: int, has_src: bool) -> str:
    tok = str(raw_status or "").strip().upper()
    if tok in {"BLOCK", "FAIL"} or p0 > 0:
        return "BLOCK"
    if tok in {"WARN", "WARNING", "CONDITIONAL"} or p1 > 0:
        return "WARN"
    if tok in {"N/A", "NA"}:
        return "N/A"
    return "PASS" if (tok == "PASS" and has_src) else "WARN"


def _compute_zone_score(raw_score: Any, status: str, p0: int, p1: int, info: int) -> int | None:
    if status == "N/A":
        return None
    is_num = isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool)
    score = (
        max(0, min(100, int(round(raw_score))))
        if (is_num and math.isfinite(raw_score))
        else max(10, min(100, 100 - p0 * 35 - p1 * 15 - info * 3))
    )
    return min(score, 30) if status == "BLOCK" else (min(score, 65) if status == "WARN" else score)


def _zone_fallback_summary(status: str, p0: int, p1: int, has_src: bool) -> str:
    if status == "BLOCK":
        return f"{p0} blocker(s) require resolution." if p0 else "Zone marked BLOCK."
    if status == "WARN":
        if p1:
            return f"{p1} warning(s) flagged for hardening."
        return "Zone marked WARN — hardening required." if has_src else "Not reviewed in Stage-2."
    return "Not applicable to target scope." if status == "N/A" else "Verified safe."


def _normalize_zones(
    raw_zones: Any, findings: list[dict[str, Any]], schema_warnings: list[dict[str, str]]
) -> tuple[list[dict[str, Any]], str]:
    indexed, extra_verdict = _index_raw_zones(raw_zones, schema_warnings)
    zones: list[dict[str, Any]] = []
    for zid, code, name, short_name in ZONE_DEFS:
        zf = [f for f in findings if f["zone"] == zid]
        p0 = sum(1 for f in zf if f["severity"] == "P0")
        p1 = sum(1 for f in zf if f["severity"] == "P1")
        info = sum(1 for f in zf if f["severity"] == "Info")
        src = indexed.get(zid, {})
        status = _resolve_zone_status(src.get("status"), p0, p1, bool(src))
        score = (
            None
            if (not src and not p0 and not p1)
            else _compute_zone_score(src.get("score"), status, p0, p1, info)
        )
        fb = _zone_fallback_summary(status, p0, p1, bool(src))
        zones.append(
            {
                "id": zid,
                "code": code,
                "name": str(src.get("name") or name).strip(),
                "short_name": short_name,
                "status": status,
                "score": score,
                "p0_count": p0,
                "p1_count": p1,
                "info_count": info,
                "summary": str(src.get("summary") or fb).strip(),
            }
        )
    return zones, extra_verdict


def _normalize_actions(raw_actions: Any, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_loc = {(f["rule_id"], f["location"]): f["id"] for f in findings}
    rule_ids: dict[str, list[str]] = {}
    for f in findings:
        rule_ids.setdefault(f["rule_id"], []).append(f["id"])

    actions: list[dict[str, Any]] = []
    for idx, raw in enumerate(raw_actions[:3] if isinstance(raw_actions, list) else [], start=1):
        if not isinstance(raw, dict):
            continue
        rule = str(raw.get("rule_id") or "").strip().upper()
        loc = str(raw.get("location") or "").strip().replace("\\", "/")
        fid = by_loc.get((rule, loc), "")
        if not fid and len(rule_ids.get(rule, [])) == 1:
            fid = rule_ids[rule][0]
        actions.append(
            {
                "priority": idx,
                "title": str(raw.get("title") or f"Action {idx}").strip(),
                "rule_id": rule,
                "location": loc,
                "action": str(raw.get("action") or "").strip(),
                "finding_id": fid,
            }
        )
    if actions:
        return actions
    return [
        {
            "priority": idx,
            "title": f["title"],
            "rule_id": f["rule_id"],
            "location": f["location"],
            "action": f["fix_summary"],
            "finding_id": f["id"],
        }
        for idx, f in enumerate(findings[:3], start=1)
    ]


def _normalize_scan_stats(raw_stats: Any) -> dict[str, Any]:
    s = raw_stats if isinstance(raw_stats, dict) else {}
    raw_errs = s.get("parse_errors")
    errs = [e for e in raw_errs if isinstance(e, dict)] if isinstance(raw_errs, list) else []
    return {
        "scanned_files": safe_nonneg_int(s.get("scanned_files"), 0),
        "excluded_non_prod_files": safe_nonneg_int(s.get("excluded_non_prod_files"), 0),
        "skipped_sensitive_files": safe_nonneg_int(s.get("skipped_sensitive_files"), 0),
        "truncated": bool(s.get("truncated", False)),
        "parse_error_count": max(safe_nonneg_int(s.get("parse_error_count"), len(errs)), len(errs)),
        "parse_errors": errs,
    }


def _normalize_unverified(
    raw_unverified: Any, scan_stats: dict[str, Any], schema_warnings: list[dict[str, str]]
) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _add(scope: str, cat: str, detail: str) -> bool:
        if not detail or (scope, detail) in seen:
            return False
        seen.add((scope, detail))
        merged.append({"scope": scope, "category": cat, "detail": detail})
        return True

    parse_rows = sum(
        _add(
            str(err.get("file") or "unknown").strip().replace("\\", "/"),
            "parse_error",
            str(err.get("note") or err.get("error_type") or "AST parse error").strip(),
        )
        for err in scan_stats["parse_errors"]
    )
    if scan_stats["parse_error_count"] > parse_rows:
        missing = scan_stats["parse_error_count"] - parse_rows
        _add("stage-1-ast", "parse_error", f"{missing} additional file(s) failed AST parsing.")
    if scan_stats["truncated"]:
        _add("stage-1-walker", "truncated_scope", "Stage-1 budget truncated; raise --max-files.")
    for item in [*(raw_unverified if isinstance(raw_unverified, list) else []), *schema_warnings]:
        if isinstance(item, dict):
            _add(
                str(item.get("scope") or item.get("file") or "external").strip(),
                str(item.get("category") or "manual_check").strip(),
                str(item.get("detail") or item.get("note") or "").strip(),
            )
    return merged


def _resolve_min_verdict(
    p0: int, p1: int, zones: list[dict[str, Any]], unverified: list[dict[str, Any]], extra: str
) -> str:
    if p0 > 0 or extra == "BLOCK" or any(z["status"] == "BLOCK" for z in zones):
        return "BLOCK"
    if p1 > 0 or extra == "CONDITIONAL" or unverified or any(z["status"] == "WARN" for z in zones):
        return "CONDITIONAL"
    return "PASS"


def normalize_report_data(raw: dict[str, Any], project_root: Path | None = None) -> dict[str, Any]:
    """Validate, enrich, redact, and enforce fail-closed verdict invariants on Stage-2 input."""
    if not isinstance(raw, dict):
        raise ValueError("report_input.json root must be a JSON object")
    data = scrub_report_secrets(raw)
    schema_warnings: list[dict[str, str]] = []
    scan_stats = _normalize_scan_stats(data.get("scan_stats"))
    findings = _normalize_findings(data.get("findings"), project_root, schema_warnings)
    zones, extra_verdict = _normalize_zones(data.get("zones"), findings, schema_warnings)
    unverified = _normalize_unverified(data.get("unverified"), scan_stats, schema_warnings)

    p0 = sum(1 for f in findings if f["severity"] == "P0")
    p1 = sum(1 for f in findings if f["severity"] == "P1")
    min_v = _resolve_min_verdict(p0, p1, zones, unverified, extra_verdict)
    req_v = str(data.get("verdict") or min_v).strip().upper()
    verdict = (
        req_v if req_v in VERDICT_RANK and VERDICT_RANK[req_v] >= VERDICT_RANK[min_v] else min_v
    )

    dismissed = [
        {
            "rule_id": str(d.get("rule_id") or "-").strip().upper(),
            "location": str(d.get("location") or d.get("file") or "repo-wide").strip(),
            "status": str(d.get("status") or "Dismissed").strip(),
            "reason": str(d.get("reason") or "Verified safe during Stage-2 review.").strip(),
        }
        for d in (data.get("dismissed") if isinstance(data.get("dismissed"), list) else [])
        if isinstance(d, dict)
    ]
    playbooks = [
        entry
        for pb in (data.get("playbooks") if isinstance(data.get("playbooks"), list) else [])
        if isinstance(pb, dict) and (entry := sanitize_playbook_entry(str(pb.get("url") or "")))
    ][:2]
    raw_stack = data.get("tech_stack") if isinstance(data.get("tech_stack"), list) else []
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summaries = {
        "BLOCK": (
            f"Go-live blocked by {p0} verified P0 blocker(s) and {p1} P1 warning(s)."
            if p0
            else "Go-live blocked by zone-level gate failure; resolve blocked zone(s)."
        ),
        "CONDITIONAL": f"Conditional: 0 P0 blockers, {p1} warning(s) or unverified scope(s).",
        "PASS": "All 4 production zones passed Stage-2 with zero unverified blind spots.",
    }
    fallback_proj = project_root.name if project_root else "unknown-project"
    return scrub_report_secrets(
        {
            "schema_version": str(data.get("schema_version") or "1.0"),
            "project_name": str(data.get("project_name") or fallback_proj).strip(),
            "repo_ref": str(data.get("repo_ref") or "").strip(),
            "audited_at": str(data.get("audited_at") or now_utc).strip(),
            "auditor": str(data.get("auditor") or "Host Coding Agent").strip(),
            "tech_stack": [str(t).strip() for t in raw_stack if str(t).strip()],
            "verdict": verdict,
            "verdict_summary": str(data.get("verdict_summary") or summaries[verdict]).strip(),
            "counts": {"p0": p0, "p1": p1, "total": len(findings), "dismissed": len(dismissed)},
            "scan_stats": scan_stats,
            "zones": zones,
            "findings": findings,
            "top_actions": _normalize_actions(data.get("top_actions"), findings),
            "dismissed": dismissed,
            "unverified": unverified,
            "playbooks": playbooks,
        }
    )
