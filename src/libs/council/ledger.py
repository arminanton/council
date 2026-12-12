"""Persistent ADR + Goal Ledger (~/.gemini/council/).

Records every ``gate`` and ``review_diff`` decision across projects to:
  - SQLite database: ``~/.gemini/council/ledger.db``
  - Markdown ADRs:   ``~/.gemini/council/adr/ADR-<ts>-<id>.md``
  - Goal Ledger:     ``~/.gemini/council/ledger/<project_slug>.md``

Respects ``COUNCIL_LEDGER_DIR`` env var for testing/isolation.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .git_state import compute_git_state_hash

logger = logging.getLogger(__name__)


def get_ledger_dir() -> Path:
    override = os.environ.get("COUNCIL_LEDGER_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    if os.environ.get("PYTEST_CURRENT_TEST"):
        import tempfile

        return (Path(tempfile.gettempdir()) / "council-pytest-ledger").resolve()
    return (Path.home() / ".gemini" / "council").resolve()


def _project_slug(project_root: str) -> str:
    name = Path(project_root or "global").name or "global"
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "project"
    digest = hashlib.sha256((project_root or "global").encode("utf-8")).hexdigest()[:6]
    return f"{slug}-{digest}"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path), timeout=10.0) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                tool TEXT NOT NULL,
                project_root TEXT NOT NULL,
                objective TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL,
                risk_level TEXT NOT NULL,
                mode TEXT NOT NULL,
                panel TEXT NOT NULL,
                evidence_hash TEXT NOT NULL,
                diff_hash TEXT NOT NULL,
                git_state_hash TEXT NOT NULL DEFAULT '',
                stage0_status TEXT NOT NULL,
                ceo_override_reason TEXT NOT NULL,
                rationale TEXT NOT NULL,
                adr_path TEXT NOT NULL,
                ledger_path TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS goals (
                goal_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                project_root TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL,
                last_decision_id TEXT NOT NULL,
                last_verdict TEXT NOT NULL,
                evidence_hash TEXT NOT NULL
            )
            """
        )
        cols = {row[1] for row in conn.execute("PRAGMA table_info(decisions)").fetchall()}
        if "git_state_hash" not in cols:
            conn.execute("ALTER TABLE decisions ADD COLUMN git_state_hash TEXT NOT NULL DEFAULT ''")
        conn.commit()


def record_decision(
    *,
    tool: str,
    objective: str,
    result: dict[str, Any],
    project_root: str = "",
    risk_level: str = "medium",
    real_diff: str = "",
    stage0_payload: dict[str, Any] | None = None,
    git_state_hash: str = "",
    ledger_dir: Path | None = None,
) -> dict[str, str]:
    """Persist a council decision to SQLite, ADR markdown, and Goal Ledger markdown."""
    base_dir = ledger_dir or get_ledger_dir()
    adr_dir = base_dir / "adr"
    goal_dir = base_dir / "ledger"
    db_path = base_dir / "ledger.db"
    adr_dir.mkdir(parents=True, exist_ok=True)
    goal_dir.mkdir(parents=True, exist_ok=True)
    _init_db(db_path)

    now = datetime.now(timezone.utc)
    ts_iso = now.isoformat()
    ts_slug = now.strftime("%Y%m%dT%H%M%SZ")
    decision_id = uuid.uuid4().hex[:12]

    arb = result.get("arbiter") if isinstance(result.get("arbiter"), dict) else {}
    meta = result.get("meta") if isinstance(result.get("meta"), dict) else {}
    verdict = str(
        result.get("verdict")
        or result.get("gate")
        or arb.get("verdict")
        or "conditional"
    ).lower()
    try:
        confidence = float(
            result.get("confidence")
            if result.get("confidence") is not None
            else arb.get("confidence", 0.0)
        )
    except (TypeError, ValueError):
        confidence = 0.0

    mode = str(meta.get("mode") or result.get("mode") or "deep")
    panel = str(meta.get("panel") or result.get("panel") or "")
    ceo_override_reason = str(arb.get("ceo_override_reason") or result.get("ceo_override_reason") or "")
    rationale = str(
        arb.get("what_evidence_supports")
        or arb.get("accuracy_ceiling_reason")
        or result.get("reason")
        or ""
    )

    stage0 = stage0_payload or (meta.get("stage0") if isinstance(meta.get("stage0"), dict) else {})
    evidence_obj = {
        "stage0": stage0,
        "evidence": result.get("evidence") or {},
        "deliberations_summary": [
            {
                "persona": d.get("persona"),
                "veto": bool(d.get("veto")),
                "veto_reason": d.get("veto_reason", ""),
                "grounded_citations": d.get("grounded_citations") or [],
                "confidence": d.get("confidence"),
            }
            for d in (result.get("deliberations") or [])
            if isinstance(d, dict)
        ],
    }
    evidence_hash = _sha256_text(json.dumps(evidence_obj, sort_keys=True, default=str))
    diff_hash = _sha256_text(real_diff or "")
    stage0_status = str(stage0.get("status") or ("skipped" if not stage0 else "checked"))

    proj = project_root or os.getcwd()
    resolved_git_hash = (git_state_hash or "").strip() or compute_git_state_hash(proj)
    slug = _project_slug(proj)
    adr_path = adr_dir / f"ADR-{ts_slug}-{decision_id}.md"
    ledger_path = goal_dir / f"{slug}.md"

    # Build ADR markdown
    veto_lines = []
    for d in (result.get("deliberations") or []):
        if isinstance(d, dict) and d.get("veto"):
            cites = ", ".join(str(c) for c in (d.get("grounded_citations") or []))
            veto_lines.append(
                f"- **{d.get('persona', 'critic')}**: {d.get('veto_reason', '')} (citations: {cites or 'none'})"
            )
    blockers = stage0.get("hard_blockers") or []
    blocker_lines = [f"- {b}" for b in blockers] if blockers else ["- None"]

    adr_md = "\n".join([
        f"# ADR-{ts_slug}-{decision_id}: {verdict.upper()} ({tool})",
        "",
        f"- **Timestamp:** `{ts_iso}`",
        f"- **Project Root:** `{proj}`",
        f"- **Tool:** `{tool}` | **Mode:** `{mode}` | **Panel:** `{panel or 'default'}` | **Risk:** `{risk_level}`",
        f"- **Verdict:** `{verdict}` | **Confidence:** `{confidence:.2f}`",
        f"- **Evidence Hash:** `{evidence_hash}`",
        f"- **Diff Hash:** `{diff_hash}`",
        f"- **Git State Hash:** `{resolved_git_hash or 'none'}`",
        f"- **Stage 0 Status:** `{stage0_status}`",
        *(
            [f"- **CEO Override Reason:** {ceo_override_reason}"]
            if ceo_override_reason
            else []
        ),
        "",
        "## Objective / Proposal",
        "",
        objective.strip() or "(empty)",
        "",
        "## Rationale",
        "",
        rationale.strip() or "(no rationale recorded)",
        "",
        "## Stage 0 Hard Blockers",
        "",
        *blocker_lines,
        "",
        "## Critic Vetoes",
        "",
        *(veto_lines if veto_lines else ["- None"]),
        "",
    ])
    adr_path.write_text(adr_md, encoding="utf-8")

    # Update project Goal Ledger markdown
    if not ledger_path.exists():
        header = "\n".join([
            f"# Council Goal Ledger — `{proj}`",
            "",
            "| Timestamp | Decision ID | Tool | Verdict | Confidence | Stage 0 | Evidence Hash | ADR |",
            "|---|---|---|---|---|---|---|---|",
            "",
        ])
        ledger_path.write_text(header, encoding="utf-8")

    row = (
        f"| `{ts_iso}` | `{decision_id}` | `{tool}` | `{verdict}` | `{confidence:.2f}` "
        f"| `{stage0_status}` | `{evidence_hash[:12]}` | [{adr_path.name}](../adr/{adr_path.name}) |\n"
    )
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(row)

    goal_id = _sha256_text(f"{proj}::{objective.strip()[:400]}")[:16]
    goal_status = "approved" if verdict == "allow" else ("blocked" if verdict == "deny" else "pending_revision")
    payload_json = json.dumps(result, ensure_ascii=False, default=str)[:50000]

    with sqlite3.connect(str(db_path), timeout=10.0) as conn:
        conn.execute(
            """
            INSERT INTO decisions (
                id, created_at, tool, project_root, objective, verdict, confidence,
                risk_level, mode, panel, evidence_hash, diff_hash, git_state_hash, stage0_status,
                ceo_override_reason, rationale, adr_path, ledger_path, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision_id,
                ts_iso,
                tool,
                proj,
                objective[:2000],
                verdict,
                confidence,
                risk_level,
                mode,
                panel,
                evidence_hash,
                diff_hash,
                resolved_git_hash,
                stage0_status,
                ceo_override_reason,
                rationale[:4000],
                str(adr_path),
                str(ledger_path),
                payload_json,
            ),
        )
        conn.execute(
            """
            INSERT INTO goals (
                goal_id, created_at, updated_at, project_root, objective, status,
                last_decision_id, last_verdict, evidence_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(goal_id) DO UPDATE SET
                updated_at=excluded.updated_at,
                status=excluded.status,
                last_decision_id=excluded.last_decision_id,
                last_verdict=excluded.last_verdict,
                evidence_hash=excluded.evidence_hash
            """,
            (
                goal_id,
                ts_iso,
                ts_iso,
                proj,
                objective[:2000],
                goal_status,
                decision_id,
                verdict,
                evidence_hash,
            ),
        )
        conn.commit()

    return {
        "decision_id": decision_id,
        "goal_id": goal_id,
        "evidence_hash": evidence_hash,
        "diff_hash": diff_hash,
        "git_state_hash": resolved_git_hash,
        "adr_path": str(adr_path),
        "ledger_path": str(ledger_path),
        "db_path": str(db_path),
    }


def query_ledger(
    *,
    project_root: str | None = None,
    git_state_hash: str | None = None,
    limit: int = 20,
    ledger_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Return recent decisions from the SQLite ledger (newest first)."""
    base_dir = ledger_dir or get_ledger_dir()
    db_path = base_dir / "ledger.db"
    if not db_path.exists():
        return []
    _init_db(db_path)
    sql = (
        "SELECT id, created_at, tool, project_root, objective, verdict, confidence, "
        "risk_level, mode, panel, evidence_hash, diff_hash, git_state_hash, stage0_status, "
        "ceo_override_reason, rationale, adr_path, ledger_path FROM decisions"
    )
    clauses: list[str] = []
    params: list[Any] = []
    if project_root:
        clauses.append("project_root = ?")
        params.append(project_root)
    if git_state_hash:
        clauses.append("git_state_hash = ?")
        params.append(git_state_hash)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(max(1, int(limit)))
    with sqlite3.connect(str(db_path), timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def has_fresh_verdict(
    git_state_hash: str,
    *,
    project_root: str | None = None,
    ledger_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Return the latest decision matching ``git_state_hash`` iff it is allow/conditional."""
    if not git_state_hash:
        return None
    rows = query_ledger(
        project_root=project_root,
        git_state_hash=git_state_hash,
        limit=1,
        ledger_dir=ledger_dir,
    )
    if not rows:
        return None
    latest = rows[0]
    if str(latest.get("verdict") or "").strip().lower() in ("allow", "conditional"):
        return latest
    return None
