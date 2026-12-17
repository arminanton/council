"""Persistent per-project Findings & Resolutions Registry for Council v2.0.

Stores every finding ever surfaced per repository in that project's SQLite
``ledger.db`` (and exports a human-readable ``findings.json`` mirror) so
subsequent Council runs know which issues are ``FIXED``, ``ACCEPTED_TRADEOFF``,
``NOT_APPLICABLE``, or ``DEFERRED_NON_BLOCKING`` and do not re-flag resolved
items unless current code or tests prove persistence or regression.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def init_findings_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS findings_registry (
            id TEXT PRIMARY KEY,
            project_root TEXT NOT NULL,
            finding_key TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            file_path TEXT NOT NULL DEFAULT '',
            symbol_or_category TEXT NOT NULL DEFAULT '',
            decision_adr_id TEXT NOT NULL DEFAULT '',
            commit_sha TEXT NOT NULL DEFAULT '',
            regression_test TEXT NOT NULL DEFAULT '',
            resolution_summary TEXT NOT NULL DEFAULT '',
            autonomous_decision_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_project_key "
        "ON findings_registry(project_root, finding_key)"
    )


def _normalize_finding_path(file_path: str) -> str:
    p = (file_path or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = re.sub(r":\d+(?:-\d+)?$", "", p)
    return p


def compute_finding_key(
    *,
    file_path: str = "",
    symbol_or_category: str = "",
    title: str = "",
    explicit_id: str = "",
) -> str:
    norm_file = _normalize_finding_path(file_path)
    norm_cat = re.sub(r"[^a-z0-9_]+", "_", (symbol_or_category or "").strip().lower()).strip("_")
    raw_title = (title or "").strip()
    # Extract concrete code identifiers (snake_case / dotted attrs / backticked symbols)
    # so different critic phrasings of the same bug in the same file/category deduplicate cleanly.
    sym_tokens = re.findall(r"`([A-Za-z0-9_.-]+)`|\b([a-z_][a-z0-9]*(?:_[a-z0-9]+)+)\b", raw_title)
    syms: list[str] = []
    for bt, sn in sym_tokens:
        tok = (bt or sn).strip().lower()
        if tok and tok not in syms:
            syms.append(tok)
    if syms:
        bucket = ",".join(sorted(syms))
    else:
        norm_title = " ".join(re.findall(r"[a-z0-9_]+", raw_title.lower()))
        bucket = hashlib.sha256(norm_title.encode("utf-8", errors="replace")).hexdigest()[:16] if norm_title else (explicit_id or "").strip().lower()
    seed = f"{norm_file}|{norm_cat}|{bucket or explicit_id}"
    return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:16]


_VALID_STATUSES = frozenset({
    "OPEN",
    "FIX_REQUIRED",
    "FIXED",
    "ACCEPTED_TRADEOFF",
    "NOT_APPLICABLE",
    "DEFERRED_NON_BLOCKING",
})


def upsert_finding_resolution(
    db_path: Path,
    *,
    project_root: str,
    finding_key: str,
    title: str,
    severity: str = "warning",
    status: str = "OPEN",
    file_path: str = "",
    symbol_or_category: str = "",
    decision_adr_id: str = "",
    commit_sha: str = "",
    regression_test: str = "",
    resolution_summary: str = "",
    autonomous_decision: dict[str, Any] | None = None,
    findings_json_path: Path | None = None,
) -> dict[str, Any]:
    norm_status = str(status or "OPEN").strip().upper()
    if norm_status not in _VALID_STATUSES:
        norm_status = "OPEN"
    now_iso = datetime.now(UTC).isoformat()
    row_id = hashlib.sha256(f"{project_root}\0{finding_key}".encode()).hexdigest()[:12]
    dec_json = json.dumps(autonomous_decision or {}, ensure_ascii=False, sort_keys=True)

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("BEGIN IMMEDIATE")
        try:
            init_findings_table(conn)
            conn.execute(
                """
                INSERT INTO findings_registry (
                    id, project_root, finding_key, title, severity, status,
                    file_path, symbol_or_category, decision_adr_id, commit_sha,
                    regression_test, resolution_summary, autonomous_decision_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project_root, finding_key) DO UPDATE SET
                    title=excluded.title,
                    severity=excluded.severity,
                    status=excluded.status,
                    file_path=CASE WHEN excluded.file_path != '' THEN excluded.file_path ELSE findings_registry.file_path END,
                    symbol_or_category=CASE WHEN excluded.symbol_or_category != '' THEN excluded.symbol_or_category ELSE findings_registry.symbol_or_category END,
                    decision_adr_id=CASE WHEN excluded.decision_adr_id != '' THEN excluded.decision_adr_id ELSE findings_registry.decision_adr_id END,
                    commit_sha=CASE WHEN excluded.commit_sha != '' THEN excluded.commit_sha ELSE findings_registry.commit_sha END,
                    regression_test=CASE WHEN excluded.regression_test != '' THEN excluded.regression_test ELSE findings_registry.regression_test END,
                    resolution_summary=CASE WHEN excluded.resolution_summary != '' THEN excluded.resolution_summary ELSE findings_registry.resolution_summary END,
                    autonomous_decision_json=CASE WHEN excluded.autonomous_decision_json != '{}' THEN excluded.autonomous_decision_json ELSE findings_registry.autonomous_decision_json END,
                    updated_at=excluded.updated_at
                """,
                (
                    row_id,
                    project_root,
                    finding_key,
                    title[:400],
                    str(severity or "warning").lower(),
                    norm_status,
                    file_path[:300],
                    symbol_or_category[:120],
                    decision_adr_id[:64],
                    commit_sha[:64],
                    regression_test[:300],
                    resolution_summary[:1000],
                    dec_json,
                    now_iso,
                    now_iso,
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    if findings_json_path is not None:
        export_findings_json(db_path, project_root=project_root, out_path=findings_json_path)
    return {"id": row_id, "finding_key": finding_key, "status": norm_status}


def record_findings_from_adjudication(
    db_path: Path,
    *,
    project_root: str,
    arbiter_verdict: dict[str, Any],
    deliberations: list[dict[str, Any]],
    decision_id: str,
    commit_sha: str = "",
    stage0_passed: bool = False,
    touched_files: list[str] | None = None,
    findings_json_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Persist critic findings and autonomous Arbiter dispositions into the registry."""
    # Map finding ID -> critic finding metadata
    by_id: dict[str, dict[str, Any]] = {}
    for d in deliberations:
        if not isinstance(d, dict):
            continue
        for f in d.get("findings") or []:
            if isinstance(f, dict) and f.get("id"):
                by_id[str(f["id"])] = f

    auto_by_id: dict[str, dict[str, Any]] = {}
    for ad in arbiter_verdict.get("autonomous_decisions") or []:
        if isinstance(ad, dict) and ad.get("finding_id"):
            auto_by_id[str(ad["finding_id"])] = ad

    norm_touched = sorted({
        _normalize_finding_path(f)
        for f in (touched_files or [])
        if isinstance(f, str) and f.strip()
    })
    norm_touched_set = set(norm_touched)
    fix_required_keys_this_run: set[str] = set()

    verdict_allow = stage0_passed and str(arbiter_verdict.get("verdict") or "").strip().lower() == "allow"
    recorded: list[dict[str, Any]] = []
    handled_fids: set[str] = set()
    # Reconcile finding_dispositions
    for fd in arbiter_verdict.get("finding_dispositions") or []:
        if not isinstance(fd, dict):
            continue
        fid = str(fd.get("id") or "").strip()
        if fid:
            handled_fids.add(fid)
        disp = str(fd.get("disposition") or "").strip().upper()
        meta = by_id.get(fid, {})
        auto = auto_by_id.get(fid, {})
        auto_status = str(auto.get("status") or "").strip().upper()
        if disp == "CONFIRMED_BLOCKER" and not verdict_allow:
            status = "OPEN"
        elif auto_status in _VALID_STATUSES:
            # Never persist FIXED when the final verdict is not allow or Stage 0 failed
            status = "OPEN" if (auto_status == "FIXED" and not verdict_allow) else auto_status
        elif disp == "CONFIRMED_BLOCKER":
            status = "FIXED" if verdict_allow else "OPEN"
        elif disp == "CONFIRMED_WARNING":
            status = "DEFERRED_NON_BLOCKING"
        elif disp == "FALSE_POSITIVE_WITH_EVIDENCE":
            status = "NOT_APPLICABLE"
        else:
            status = "DEFERRED_NON_BLOCKING"

        norm_f = _normalize_finding_path(str(meta.get("file") or ""))
        title = str(meta.get("claim") or fd.get("evidence") or fid)[:300]
        fkey = compute_finding_key(
            file_path=norm_f,
            symbol_or_category=str(meta.get("category") or fid),
            title=title,
            explicit_id=fid,
        )
        if status == "FIX_REQUIRED":
            fix_required_keys_this_run.add(fkey)
        recorded.append(
            upsert_finding_resolution(
                db_path,
                project_root=project_root,
                finding_key=fkey,
                title=title,
                severity=str(meta.get("severity") or ("blocker" if disp == "CONFIRMED_BLOCKER" else "warning")),
                status=status,
                file_path=norm_f,
                symbol_or_category=str(meta.get("category") or fid),
                decision_adr_id=decision_id,
                commit_sha=commit_sha,
                regression_test=str(meta.get("verified_by") or ""),
                resolution_summary=str(auto.get("detailed_rationale") or fd.get("evidence") or "")[:800],
                autonomous_decision=auto,
                findings_json_path=None,
            )
        )

    # Also persist any standalone autonomous_decisions not in finding_dispositions
    keep_open_keys_this_run: set[str] = set()
    for fkey_open in fix_required_keys_this_run:
        keep_open_keys_this_run.add(fkey_open)
    for rec_item in recorded:
        if rec_item.get("status") in ("OPEN", "FIX_REQUIRED") and rec_item.get("finding_key"):
            keep_open_keys_this_run.add(str(rec_item["finding_key"]))
    for fid, auto in auto_by_id.items():
        if fid in handled_fids:
            continue
        raw_meta = by_id.get(fid)
        if raw_meta is None:
            # Reject autonomous decisions referencing unknown finding IDs when findings were supplied
            # or when the referenced file isn't in touched_files.
            auto_file = _normalize_finding_path(str(auto.get("file") or auto.get("file_path") or ""))
            if by_id or not auto_file or (norm_touched_set and auto_file not in norm_touched_set):
                continue
            meta_s: dict[str, Any] = {"file": auto_file, "category": auto.get("category") or fid}
        else:
            meta_s = raw_meta
        norm_f = _normalize_finding_path(str(meta_s.get("file") or ""))
        if raw_meta is None and norm_touched_set and norm_f and norm_f not in norm_touched_set:
            continue
        title = str(auto.get("problem_statement") or meta_s.get("claim") or fid)[:300]
        raw_auto_st = str(auto.get("status") or "OPEN").strip().upper()
        if raw_auto_st not in _VALID_STATUSES:
            raw_auto_st = "OPEN"
        auto_st = "OPEN" if (raw_auto_st == "FIXED" and not verdict_allow) else raw_auto_st
        fkey = compute_finding_key(
            file_path=norm_f,
            symbol_or_category=str(meta_s.get("category") or fid),
            title=title,
            explicit_id=fid,
        )
        if auto_st in ("OPEN", "FIX_REQUIRED"):
            keep_open_keys_this_run.add(fkey)
        recorded.append(
            upsert_finding_resolution(
                db_path,
                project_root=project_root,
                finding_key=fkey,
                title=title,
                severity=str(meta_s.get("severity") or "warning"),
                status=auto_st,
                file_path=norm_f,
                symbol_or_category=str(meta_s.get("category") or fid),
                decision_adr_id=decision_id,
                commit_sha=commit_sha,
                regression_test=str(meta_s.get("verified_by") or ""),
                resolution_summary=str(auto.get("detailed_rationale") or "")[:800],
                autonomous_decision=auto,
                findings_json_path=None,
            )
        )

    # If final verdict is allow and Stage 0 passed, mark previously OPEN findings
    # FIXED ONLY for explicitly touched non-empty files with a valid commit_sha,
    # preserving any same-run FIX_REQUIRED entries.
    clean_sha = (commit_sha or "").strip()[:64]
    if verdict_allow and clean_sha and norm_touched:
        placeholders = ", ".join("?" for _ in norm_touched)
        excl_clause = ""
        extra_params: list[Any] = []
        if keep_open_keys_this_run:
            excl_ph = ", ".join("?" for _ in keep_open_keys_this_run)
            excl_clause = f" AND finding_key NOT IN ({excl_ph})"
            extra_params = sorted(keep_open_keys_this_run)
        with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=15000;")
            conn.execute("BEGIN IMMEDIATE")
            try:
                init_findings_table(conn)
                conn.execute(
                    f"UPDATE findings_registry SET status='FIXED', decision_adr_id=?, commit_sha=?, updated_at=? "
                    f"WHERE project_root=? AND status IN ('OPEN', 'FIX_REQUIRED') "
                    f"AND file_path != '' AND file_path IN ({placeholders}){excl_clause}",
                    (decision_id, clean_sha, datetime.now(UTC).isoformat(), project_root, *norm_touched, *extra_params),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    if findings_json_path is not None:
        export_findings_json(db_path, project_root=project_root, out_path=findings_json_path)
    return recorded


def query_prior_findings(
    db_path: Path,
    *,
    project_root: str,
    files: list[str] | None = None,
    limit: int = 40,
) -> list[dict[str, Any]]:
    if not db_path.is_file():
        return []
    with sqlite3.connect(str(db_path), timeout=15.0) as conn:
        conn.row_factory = sqlite3.Row
        init_findings_table(conn)
        rows = conn.execute(
            "SELECT id, project_root, finding_key, title, severity, status, file_path, "
            "symbol_or_category, decision_adr_id, commit_sha, regression_test, resolution_summary, updated_at "
            "FROM findings_registry WHERE project_root = ? ORDER BY updated_at DESC LIMIT ?",
            (project_root, max(1, int(limit))),
        ).fetchall()
    items = [dict(r) for r in rows]
    if files:
        fset = {f.strip().replace("\\", "/") for f in files if f}
        # Prioritize matching-file findings first, then recent project-wide decisions
        matched = [it for it in items if it.get("file_path") in fset]
        other = [it for it in items if it.get("file_path") not in fset]
        items = matched + other[: max(0, limit - len(matched))]
    return items[:limit]


def export_findings_json(db_path: Path, *, project_root: str, out_path: Path) -> None:
    items = query_prior_findings(db_path, project_root=project_root, limit=500)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"project_root": project_root, "findings": items}, indent=2), encoding="utf-8")
    os.replace(tmp, out_path)


def _sanitize_replay_field(val: Any) -> str:
    txt = str(val or "").replace("\r", " ").replace("\n", " ")
    txt = txt.replace("<<", "< <").replace(">>", "> >")
    return " ".join(txt.split())


def format_prior_findings_block(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return ""
    lines = [
        "[PRIOR FINDINGS & RESOLUTIONS REGISTRY]",
        (
            "Rule: Do NOT re-report FIXED, ACCEPTED_TRADEOFF, or NOT_APPLICABLE entries UNLESS "
            "current code or tests in the dossier prove the defect still persists or regressed "
            "(in which case cite the exact current file:line proving persistence)."
        ),
    ]
    for it in findings[:25]:
        loc = _sanitize_replay_field(it.get("file_path") or "(repo)")
        sym = _sanitize_replay_field(it.get("symbol_or_category") or it.get("id"))
        title = _sanitize_replay_field(it.get("title"))
        res_sum = _sanitize_replay_field(it.get("resolution_summary") or "recorded")
        adr_id = _sanitize_replay_field(it.get("decision_adr_id") or "-")
        c_sha = _sanitize_replay_field(it.get("commit_sha") or "-")
        st = _sanitize_replay_field(it.get("status"))
        lines.append(
            f"- [{st}] {loc} ({sym}): "
            f"{title} — resolution: {res_sum} "
            f"(ADR={adr_id}, commit={c_sha})"
        )
    return "\n".join(lines)
