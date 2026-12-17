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

_fcntl: Any
try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

from .git_state import compute_git_state_hash

logger = logging.getLogger(__name__)
_CLEAN_APPROVE_VERDICT = "allow"


def _ledger_layout() -> str:
    raw = os.environ.get("COUNCIL_LEDGER_LAYOUT", "").strip().lower()
    if raw in ("legacy", "flat"):
        return "legacy"
    return "per_project"


def get_ledger_dir() -> Path:
    override = os.environ.get("COUNCIL_LEDGER_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".gemini" / "council").resolve()


def _project_slug(project_root: str) -> str:
    name = Path(project_root or "global").name or "global"
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "project"
    digest = hashlib.sha256((project_root or "global").encode("utf-8")).hexdigest()[:6]
    return f"{slug}-{digest}"


def project_ledger_dir(project_root: str = "", *, ledger_dir: Path | None = None) -> Path:
    base_dir = ledger_dir or get_ledger_dir()
    if _ledger_layout() == "legacy":
        return base_dir
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    return base_dir / "projects" / _project_slug(proj)


def project_db_path(project_root: str = "", *, ledger_dir: Path | None = None) -> Path:
    return project_ledger_dir(project_root, ledger_dir=ledger_dir) / "ledger.db"


def create_run_artifact_dir(
    project_root: str = "",
    *,
    session_id: str = "",
    run_id: str = "",
    ledger_dir: Path | None = None,
) -> Path:
    """Create a lock-free immutable artifact directory ``runs/<session-id>/<datetime>-<run-id>/``."""
    pdir = project_ledger_dir(project_root, ledger_dir=ledger_dir)
    sid = re.sub(r"[^A-Za-z0-9_.-]+", "-", _effective_session_id(session_id) or "global").strip("-") or "global"
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rid = re.sub(r"[^A-Za-z0-9_.-]+", "-", (run_id or uuid.uuid4().hex[:8])).strip("-") or uuid.uuid4().hex[:8]
    out = pdir / "runs" / sid / f"{ts}-{rid}"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _chmod_private_dir(path: Path) -> None:
    try:
        os.chmod(str(path), 0o700)
    except OSError as exc:
        logger.debug("chmod 0700 skipped for %s: %s", path, exc)


def _chmod_private_file(path: Path) -> None:
    try:
        if path.is_file():
            os.chmod(str(path), 0o600)
    except OSError as exc:
        logger.debug("chmod 0600 skipped for %s: %s", path, exc)


def _update_index(base_dir: Path, project_root: str, proj_dir: Path) -> None:
    if not project_root:
        return
    idx_path = base_dir / "index.json"
    idx_path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(base_dir)
    lock_path = base_dir / ".index.lock"
    with lock_path.open("a+", encoding="utf-8") as lfh:
        if _fcntl is not None:
            _fcntl.flock(lfh.fileno(), _fcntl.LOCK_EX)
        try:
            data: dict[str, Any] = {}
            if idx_path.is_file():
                try:
                    loaded = json.loads(idx_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        data = loaded
                except Exception:
                    data = {}
            projects = data.setdefault("projects", {})
            if isinstance(projects, dict):
                projects[project_root] = str(proj_dir)
            tmp = idx_path.with_suffix(".json.tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as tfh:
                tfh.write(json.dumps(data, indent=2, sort_keys=True))
            os.replace(tmp, idx_path)
            _chmod_private_file(idx_path)
        finally:
            if _fcntl is not None:
                _fcntl.flock(lfh.fileno(), _fcntl.LOCK_UN)


def _effective_session_id(session_id: str | None = None) -> str:
    sid = (
        (session_id or "").strip()
        or os.environ.get("COUNCIL_SESSION_ID", "").strip()
        or os.environ.get("AGY_CONVERSATION_ID", "").strip()
    )
    if not sid:
        tp = os.environ.get("AGY_TRANSCRIPT_PATH", "").strip()
        if tp:
            m = re.search(r"/brain/([0-9a-fA-F-]{8,64})/", tp)
            if m:
                sid = m.group(1)
    return sid


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _init_db(db_path: Path) -> None:
    from .findings_registry import init_findings_table

    db_path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(db_path.parent)
    with sqlite3.connect(str(db_path), timeout=15.0) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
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
                session_id TEXT NOT NULL DEFAULT '',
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
                session_id TEXT NOT NULL DEFAULT '',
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
        if "session_id" not in cols:
            conn.execute("ALTER TABLE decisions ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")
        goal_cols = {row[1] for row in conn.execute("PRAGMA table_info(goals)").fetchall()}
        if "session_id" not in goal_cols:
            conn.execute("ALTER TABLE goals ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS round_state (
                project_root TEXT NOT NULL,
                session_id TEXT NOT NULL,
                goal_hash TEXT NOT NULL,
                round_num INTEGER NOT NULL DEFAULT 0,
                phase TEXT NOT NULL DEFAULT 'FULL',
                base_sha TEXT NOT NULL DEFAULT '',
                blocker_fingerprints_json TEXT NOT NULL DEFAULT '[]',
                consecutive_denies INTEGER NOT NULL DEFAULT 0,
                stop_hook_attempts INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                git_state_hash TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (project_root, session_id, goal_hash)
            )
            """
        )
        rs_cols = {row[1] for row in conn.execute("PRAGMA table_info(round_state)").fetchall()}
        if "git_state_hash" not in rs_cols:
            conn.execute("ALTER TABLE round_state ADD COLUMN git_state_hash TEXT NOT NULL DEFAULT ''")
        init_findings_table(conn)
        conn.commit()
    _chmod_private_file(db_path)


def _goal_hash_for_round(goal: str = "", *, base_ref: str = "") -> str:
    """Key round_state on session/base_ref rather than rewordable goal prose."""
    clean_ref = (base_ref or "").strip()
    if clean_ref:
        return f"ref:{hashlib.sha256(clean_ref.encode('utf-8', errors='replace')).hexdigest()[:16]}"
    return "session_round"


def _round_scope_sid(session_id: str, project_root: str) -> str:
    eff = _effective_session_id(session_id)
    if eff:
        return eff
    return f"repo:{hashlib.sha256((project_root or 'default').encode('utf-8', errors='replace')).hexdigest()[:12]}"


def get_round_state(
    project_root: str,
    *,
    session_id: str = "",
    goal: str = "",
    base_ref: str = "",
    ledger_dir: Path | None = None,
) -> dict[str, Any] | None:
    base_dir = ledger_dir or get_ledger_dir()
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    db_path = project_db_path(proj, ledger_dir=base_dir)
    if not db_path.is_file():
        return None
    _init_db(db_path)
    eff_sid = _round_scope_sid(session_id, proj)
    gh = _goal_hash_for_round(goal, base_ref=base_ref)
    with sqlite3.connect(str(db_path), timeout=15.0) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM round_state WHERE project_root=? AND session_id=? AND goal_hash=?",
            (proj, eff_sid, gh),
        ).fetchone()
    if row is None:
        return None
    d = dict(row)
    try:
        d["blocker_fingerprints"] = json.loads(d.get("blocker_fingerprints_json") or "[]")
    except (ValueError, TypeError):
        d["blocker_fingerprints"] = []
    return d


def advance_round_state(
    project_root: str,
    *,
    session_id: str = "",
    goal: str = "",
    base_ref: str = "",
    phase: str = "FULL",
    base_sha: str = "",
    git_state_hash: str = "",
    blocker_fingerprints: list[str] | None = None,
    verdict: str = "conditional",
    max_rounds: int = 5,
    ledger_dir: Path | None = None,
) -> dict[str, Any]:
    base_dir = ledger_dir or get_ledger_dir()
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    db_path = project_db_path(proj, ledger_dir=base_dir)
    _init_db(db_path)
    eff_sid = _round_scope_sid(session_id, proj)
    gh = _goal_hash_for_round(goal, base_ref=base_ref)
    now_iso = datetime.now(timezone.utc).isoformat()
    fps = sorted({str(f).strip() for f in (blocker_fingerprints or []) if str(f).strip()})
    is_allow = str(verdict or "").strip().lower() == _CLEAN_APPROVE_VERDICT
    eff_hash = (git_state_hash or base_sha or "").strip()
    eff_max = max(1, int(max_rounds))

    prev_fps: list[str] = []
    prev_round = 0
    prev_denies = 0
    prev_phase = ""
    prev_hash = ""
    round_num = 0
    consec_denies = 0
    non_converging = False
    escalated = False
    eff_phase = "DONE"
    eff_base = (base_sha or "").strip()

    with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT * FROM round_state WHERE project_root=? AND session_id=? AND goal_hash=?",
                (proj, eff_sid, gh),
            ).fetchone()
            if row is not None:
                prev_round = int(row["round_num"] or 0)
                prev_denies = int(row["consecutive_denies"] or 0)
                prev_phase = str(row["phase"] or "")
                prev_hash = str(row["git_state_hash"] or row["base_sha"] or "")
                try:
                    prev_fps = json.loads(row["blocker_fingerprints_json"] or "[]")
                except (ValueError, TypeError):
                    prev_fps = []
                if not eff_base:
                    eff_base = str(row["base_sha"] or "")

            if is_allow:
                round_num = 0
                consec_denies = 0
                eff_phase = "DONE"
                fps = []
                eff_hash = ""
                non_converging = False
                escalated = False
                conn.execute(
                    "DELETE FROM round_state WHERE project_root=? AND session_id=? AND goal_hash LIKE 'stop:%'",
                    (proj, eff_sid),
                )
            else:
                hash_changed_after_esc = bool(
                    prev_phase == "ESCALATED_TO_HUMAN"
                    and eff_hash
                    and prev_hash
                    and prev_hash != eff_hash
                )
                if hash_changed_after_esc:
                    round_num = 1
                    prev_denies = 0
                    prev_fps = []
                else:
                    round_num = prev_round + 1
                consec_denies = prev_denies + 1
                non_converging = bool(
                    consec_denies >= 3
                    and prev_fps
                    and fps
                    and bool(set(fps) & set(prev_fps))
                )
                sticky_esc = bool(
                    prev_phase == "ESCALATED_TO_HUMAN"
                    and (not eff_hash or not prev_hash or prev_hash == eff_hash)
                )
                escalated = bool(round_num >= eff_max or non_converging or sticky_esc)
                eff_phase = (
                    "ESCALATED_TO_HUMAN"
                    if escalated
                    else (phase or ("FULL" if round_num == 1 else "DELTA_VERIFY"))
                )

            fps_json = json.dumps(fps, ensure_ascii=False)
            conn.execute(
                """
                INSERT INTO round_state (
                    project_root, session_id, goal_hash, round_num, phase, base_sha,
                    blocker_fingerprints_json, consecutive_denies, stop_hook_attempts, updated_at, git_state_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(project_root, session_id, goal_hash) DO UPDATE SET
                    round_num=excluded.round_num,
                    phase=excluded.phase,
                    base_sha=CASE WHEN excluded.base_sha != '' THEN excluded.base_sha ELSE round_state.base_sha END,
                    blocker_fingerprints_json=excluded.blocker_fingerprints_json,
                    consecutive_denies=excluded.consecutive_denies,
                    git_state_hash=excluded.git_state_hash,
                    updated_at=excluded.updated_at
                """,
                (proj, eff_sid, gh, round_num, eff_phase, eff_base[:64], fps_json, consec_denies, now_iso, eff_hash[:64]),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

    return {
        "round_num": round_num,
        "phase": eff_phase,
        "base_sha": eff_base,
        "git_state_hash": eff_hash,
        "prev_blocker_fingerprints": prev_fps,
        "blocker_fingerprints": fps,
        "consecutive_denies": consec_denies,
        "non_converging": non_converging,
        "escalated": escalated,
        "session_id": eff_sid,
        "goal_hash": gh,
    }


def set_round_phase(
    project_root: str,
    *,
    session_id: str = "",
    goal: str = "",
    base_ref: str = "",
    phase: str,
    ledger_dir: Path | None = None,
) -> None:
    base_dir = ledger_dir or get_ledger_dir()
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    db_path = project_db_path(proj, ledger_dir=base_dir)
    if not db_path.is_file():
        return
    eff_sid = _round_scope_sid(session_id, proj)
    gh = _goal_hash_for_round(goal, base_ref=base_ref)
    with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE round_state SET phase=?, updated_at=? WHERE project_root=? AND session_id=? AND goal_hash=?",
                (phase, datetime.now(timezone.utc).isoformat(), proj, eff_sid, gh),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def is_session_escalated(
    project_root: str,
    *,
    session_id: str = "",
    git_state_hash: str = "",
    base_ref: str = "",
    ledger_dir: Path | None = None,
) -> bool:
    base_dir = ledger_dir or get_ledger_dir()
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    db_path = project_db_path(proj, ledger_dir=base_dir)
    if not db_path.is_file():
        return False
    _init_db(db_path)
    eff_sid = _round_scope_sid(session_id, proj)
    clauses = ["project_root=?", "session_id=?", "phase='ESCALATED_TO_HUMAN'"]
    params: list[Any] = [proj, eff_sid]
    if base_ref.strip():
        clauses.append("goal_hash=?")
        params.append(_goal_hash_for_round(base_ref=base_ref))
    clean_hash = (git_state_hash or "").strip()
    if clean_hash:
        clauses.append("(git_state_hash=? OR (git_state_hash='' AND base_sha=?))")
        params.extend([clean_hash[:64], clean_hash[:64]])
    with sqlite3.connect(str(db_path), timeout=15.0) as conn:
        row = conn.execute(
            f"SELECT 1 FROM round_state WHERE {' AND '.join(clauses)} LIMIT 1",
            tuple(params),
        ).fetchone()
    return row is not None


def increment_stop_hook_attempts(
    project_root: str,
    *,
    session_id: str = "",
    git_state_hash: str = "",
    bucket: str = "verdict",
    ledger_dir: Path | None = None,
) -> tuple[int, int]:
    """Increment and return `(hash_attempts, session_total_attempts)` for stop-hook throttling."""
    base_dir = ledger_dir or get_ledger_dir()
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    db_path = project_db_path(proj, ledger_dir=base_dir)
    _init_db(db_path)
    eff_sid = _round_scope_sid(session_id, proj)
    clean_bucket = re.sub(r"[^a-z0-9_-]+", "", (bucket or "verdict").lower()) or "verdict"
    gh_hash = f"stop:{clean_bucket}:{(git_state_hash or 'none')[:24]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                INSERT INTO round_state (
                    project_root, session_id, goal_hash, round_num, phase, base_sha,
                    blocker_fingerprints_json, consecutive_denies, stop_hook_attempts, updated_at, git_state_hash
                ) VALUES (?, ?, ?, 0, 'STOP_GUARD', '', '[]', 0, 1, ?, ?)
                ON CONFLICT(project_root, session_id, goal_hash) DO UPDATE SET
                    stop_hook_attempts=round_state.stop_hook_attempts + 1,
                    updated_at=excluded.updated_at
                """,
                (proj, eff_sid, gh_hash, now_iso, (git_state_hash or "")[:64]),
            )
            r_hash = conn.execute(
                "SELECT stop_hook_attempts FROM round_state WHERE project_root=? AND session_id=? AND goal_hash=?",
                (proj, eff_sid, gh_hash),
            ).fetchone()
            r_tot = conn.execute(
                "SELECT COALESCE(SUM(stop_hook_attempts), 0) FROM round_state WHERE project_root=? AND session_id=? AND goal_hash LIKE ?",
                (proj, eff_sid, f"stop:{clean_bucket}:%"),
            ).fetchone()
            conn.execute("COMMIT")
            return int(r_hash[0] if r_hash else 1), int(r_tot[0] if r_tot else 1)
        except Exception:
            conn.execute("ROLLBACK")
            raise


def reset_stop_hook_attempts(
    project_root: str,
    *,
    session_id: str = "",
    ledger_dir: Path | None = None,
) -> None:
    base_dir = ledger_dir or get_ledger_dir()
    proj = (project_root or "").strip() or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    db_path = project_db_path(proj, ledger_dir=base_dir)
    if not db_path.is_file():
        return
    eff_sid = _round_scope_sid(session_id, proj)
    with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "DELETE FROM round_state WHERE project_root=? AND session_id=? AND goal_hash LIKE 'stop:%'",
                (proj, eff_sid),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def _append_goal_ledger_row(
    *,
    ledger_path: Path,
    proj: str,
    ts_iso: str,
    decision_id: str,
    tool: str,
    verdict: str,
    confidence: float,
    stage0_status: str,
    evidence_hash: str,
    adr_name: str,
) -> None:
    row = (
        f"| `{ts_iso}` | `{decision_id}` | `{tool}` | `{verdict}` | `{confidence:.2f}` "
        f"| `{stage0_status}` | `{evidence_hash[:12]}` | [{adr_name}](../adr/{adr_name}) |\n"
    )
    with ledger_path.open("a+", encoding="utf-8") as fh:
        if _fcntl is not None:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                header = "\n".join([
                    f"# The Council Goal Ledger — `{proj}`",
                    "",
                    "| Timestamp | Decision ID | Tool | Verdict | Confidence | Stage 0 | Evidence Hash | ADR |",
                    "|---|---|---|---|---|---|---|---|",
                    "",
                ])
                fh.write(header)
            fh.write(row)
            fh.flush()
        finally:
            if _fcntl is not None:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)


def _md_cell(val: Any) -> str:
    return re.sub(r"\s+", " ", str(val if val is not None else "").replace("|", "\\|")).strip()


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
    session_id: str = "",
    ledger_dir: Path | None = None,
) -> dict[str, str]:
    """Persist a council decision to SQLite, lossless JSON+Markdown ADR dossiers, and Goal Ledger."""
    base_dir = ledger_dir or get_ledger_dir()
    proj = project_root or ("" if os.environ.get("COUNCIL_IN_DAEMON") == "1" else os.getcwd())
    proj_dir = project_ledger_dir(proj, ledger_dir=base_dir)
    adr_dir = proj_dir / "adr"
    goal_dir = proj_dir / "ledger"
    db_path = proj_dir / "ledger.db"
    adr_dir.mkdir(parents=True, exist_ok=True)
    goal_dir.mkdir(parents=True, exist_ok=True)
    _chmod_private_dir(base_dir)
    _chmod_private_dir(proj_dir)
    _chmod_private_dir(adr_dir)
    _chmod_private_dir(goal_dir)
    _init_db(db_path)
    if _ledger_layout() == "per_project":
        try:
            _update_index(base_dir, proj, proj_dir)
        except OSError as exc:
            logger.debug("ledger index update skipped: %s", exc)

    now = datetime.now(timezone.utc)
    ts_iso = now.isoformat()
    ts_slug = now.strftime("%Y%m%dT%H%M%SZ")
    decision_id = uuid.uuid4().hex[:12]

    raw_arb = result.get("arbiter")
    arb: dict[str, Any] = raw_arb if isinstance(raw_arb, dict) else {}
    raw_meta = result.get("meta")
    meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    verdict = str(
        result.get("verdict")
        or result.get("gate")
        or arb.get("verdict")
        or "conditional"
    ).lower()
    raw_conf = result.get("confidence") if result.get("confidence") is not None else arb.get("confidence", 0.0)
    try:
        confidence = float(raw_conf if raw_conf is not None else 0.0)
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

    raw_stage0 = stage0_payload if stage0_payload is not None else meta.get("stage0")
    stage0: dict[str, Any] = raw_stage0 if isinstance(raw_stage0, dict) else {}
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
    if stage0.get("status"):
        stage0_status = str(stage0.get("status")).strip().lower()
    elif not stage0:
        stage0_status = "skipped"
    elif stage0.get("stage0_all_passed") is False or bool(stage0.get("stage0_blockers") or stage0.get("hard_blockers")):
        stage0_status = "failed"
    else:
        stage0_status = "checked"

    resolved_git_hash = (git_state_hash or "").strip() or compute_git_state_hash(proj)
    raw_meta2 = result.get("meta")
    meta = raw_meta2 if isinstance(raw_meta2, dict) else {}
    eff_sid = _effective_session_id(session_id or str(meta.get("session_id") or "").strip())
    slug = _project_slug(proj)
    sid_tag = re.sub(r"[^A-Za-z0-9_-]+", "", eff_sid)[:10]
    adr_stem = f"ADR-{ts_slug}-{sid_tag}-{decision_id}" if sid_tag else f"ADR-{ts_slug}-{decision_id}"
    adr_path = adr_dir / f"{adr_stem}.md"
    dossier_json_path = adr_dir / f"{adr_stem}.json"
    ledger_path = goal_dir / f"{slug}.md"

    # Full lossless JSON dossier (ADR-*.json + SHA-256) + bounded SQLite summary when >50KB
    full_payload_json = json.dumps(result, ensure_ascii=False, default=str)
    dossier_sha256 = _sha256_text(full_payload_json)
    payload_json = full_payload_json
    if len(payload_json) > 50000:
        raw_s0_val = result.get("stage0")
        stage0_raw: dict[str, Any] = raw_s0_val if isinstance(raw_s0_val, dict) else {}
        stage0_slim = {k: v for k, v in stage0_raw.items() if k != "real_diff"}
        raw_dl_val = result.get("deliberations")
        delibs_raw: list[Any] = raw_dl_val if isinstance(raw_dl_val, list) else []
        delibs_summary = [
            {
                "persona": d.get("persona", ""),
                "verdict": d.get("verdict", ""),
                "confidence": d.get("confidence", 0.0),
                "veto": bool(d.get("veto", False)),
                "has_grounded_citations": bool(d.get("grounded_citations")),
                "parse_ok": bool(d.get("parse_ok", False)),
                "tool_calls": d.get("tool_calls"),
                "tool_calls_verified": bool(d.get("tool_calls_verified", False)),
            }
            for d in delibs_raw
            if isinstance(d, dict)
        ]
        compact_payload = {
            "truncated": True,
            "dossier_json_path": str(dossier_json_path),
            "dossier_sha256": dossier_sha256,
            "verdict": verdict,
            "confidence": confidence,
            "meta": meta,
            "arbiter": {
                "verdict": str(arb.get("verdict") or verdict),
                "required_checks": list(arb.get("required_checks") or [])[:20],
                "tool_calls": arb.get("tool_calls"),
                "autonomous_decisions": list(arb.get("autonomous_decisions") or [])[:40],
            },
            "has_grounded_veto": any(bool(d.get("veto")) and bool(d.get("grounded_citations")) for d in delibs_raw if isinstance(d, dict)),
            "stage0": stage0_slim,
            "deliberations_summary": delibs_summary,
        }
        payload_json = json.dumps(compact_payload, ensure_ascii=False, default=str)
        if len(payload_json) > 50000:
            compact_payload["stage0"] = {
                "stage0_all_passed": stage0_slim.get("stage0_all_passed", False),
                "stage0_blockers": list(stage0_slim.get("stage0_blockers") or [])[:20],
                "receipt_quality": stage0_slim.get("receipt_quality", 0.0),
                "git_state_hash": stage0_slim.get("git_state_hash", ""),
            }
            if isinstance(compact_payload.get("meta"), dict):
                compact_meta: dict[str, Any] = {
                    k: meta.get(k)
                    for k in (
                        "brand",
                        "tool",
                        "panel",
                        "mode",
                        "git_state_hash",
                        "session_id",
                        "arbiter_profile",
                        "ceo_override_reason",
                        "forensic_error",
                        "forensic_warnings",
                        "panel_error",
                        "stale_git_state",
                        "tool_calls",
                        "arbiter_tool_calls",
                        "tool_calls_verified",
                    )
                    if k in meta
                }
                if isinstance(meta.get("critic_session_audits"), list):
                    compact_audits = []
                    for entry in meta["critic_session_audits"][:30]:
                        if isinstance(entry, dict):
                            flaws = entry.get("flaws")
                            if isinstance(flaws, list):
                                flaws = [str(f)[:240] for f in flaws[:5]]
                            elif isinstance(flaws, str):
                                flaws = flaws[:240]
                            compact_audits.append(
                                {
                                    "persona": entry.get("persona", ""),
                                    "reliability": entry.get("reliability", ""),
                                    "status": entry.get("status", ""),
                                    "session_ok": entry.get("session_ok"),
                                    "flaws": flaws,
                                }
                            )
                    compact_meta["critic_session_audits"] = compact_audits
                compact_payload["meta"] = compact_meta
            payload_json = json.dumps(compact_payload, ensure_ascii=False, default=str)

    # Build ADR markdown with full structured tables
    veto_lines = []
    critic_rows: list[str] = []
    for d in (result.get("deliberations") or []):
        if not isinstance(d, dict):
            continue
        p_name = _md_cell(d.get("persona") or d.get("role") or "critic")
        is_veto = bool(d.get("veto"))
        c_conf = d.get("confidence", 0.0)
        try:
            conf_str = f"{float(c_conf):.2f}"
        except (TypeError, ValueError):
            conf_str = _md_cell(c_conf)
        cites = ", ".join(str(c) for c in (d.get("grounded_citations") or [])) or "none"
        findings_raw = d.get("findings") if isinstance(d.get("findings"), list) else []
        findings_txt = ""
        if findings_raw:
            findings_txt = " | Findings: " + "; ".join(
                f"[{f.get('id', '?')}:{f.get('severity', '?')}] {f.get('file', '')}:{f.get('line', '')} {f.get('claim', '')}".strip()
                for f in findings_raw
                if isinstance(f, dict)
            )
        claim_cell = _md_cell(f"{d.get('claim', '')}{findings_txt}")
        critic_rows.append(
            f"| `{p_name}` | `{'YES' if is_veto else 'no'}` | `{conf_str}` | `{_md_cell(cites)}` | {claim_cell} |"
        )
        if is_veto:
            cites = ", ".join(str(c) for c in (d.get("grounded_citations") or []))
            veto_lines.append(
                f"- **{d.get('persona', 'critic')}**: {d.get('veto_reason', '')} (citations: {cites or 'none'})"
            )
    blockers = stage0.get("stage0_blockers") or stage0.get("hard_blockers") or []
    blocker_lines = [f"- {b}" for b in blockers] if blockers else ["- None"]

    # Note: meta is already resolved above before adr_md construction.
    arbiter_profile = str(meta.get("arbiter_profile") or "true_ceo")
    invoked_personas = meta.get("personas")
    if not isinstance(invoked_personas, list) or not invoked_personas:
        invoked_personas = [
            str(d.get("persona") or "")
            for d in (result.get("deliberations") or [])
            if isinstance(d, dict) and str(d.get("persona") or "").strip()
        ]
    routing_reasons = meta.get("routing_reasons")
    routing_str = (
        "; ".join(str(r) for r in routing_reasons if str(r).strip())
        if isinstance(routing_reasons, list)
        else ""
    )

    audit_lines: list[str] = []
    forensic_rows: list[str] = []
    if isinstance(meta.get("critic_session_audits"), list):
        for entry in meta["critic_session_audits"]:
            if isinstance(entry, dict):
                p = _md_cell(entry.get("persona") or entry.get("role") or "critic")
                rel = _md_cell(entry.get("reliability") or entry.get("verdict") or "reviewed")
                fstatus = _md_cell(entry.get("status") or entry.get("forensic_status") or ("CLEAN" if entry.get("session_ok") else "FLAGGED"))
                sess_ok = str(bool(entry.get("session_ok"))).lower()
                flaws_raw = entry.get("flaws") or entry.get("findings") or entry.get("notes") or ""
                if isinstance(flaws_raw, list):
                    flaws = "; ".join(_md_cell(x) for x in flaws_raw)
                else:
                    flaws = _md_cell(flaws_raw)
                audit_lines.append(f"- **`{p}`** (`{rel}` / `{fstatus}`): {flaws or 'no flaws noted'}")
                forensic_rows.append(
                    f"| `{p}` | `{rel}` | `{fstatus}` | `{sess_ok}` | {flaws or 'none'} |"
                )

    disposition_lines: list[str] = []
    for disp in (arb.get("finding_dispositions") or []):
        if isinstance(disp, dict):
            disposition_lines.append(
                f"- **{disp.get('id', '?')}** (`{disp.get('persona', '?')}`): `{disp.get('disposition', '?')}` — {disp.get('evidence', '')}"
            )
    dropped_lines: list[str] = []
    for db in (arb.get("dropped_bugs") or []):
        if isinstance(db, dict):
            if db.get("file") or db.get("summary") or db.get("source_critic"):
                loc = str(db.get("file") or "?")
                if db.get("lines") not in (None, ""):
                    loc = f"{loc}:{db['lines']}"
                src = str(db.get("source_critic") or "").strip()
                src_tag = f" (`{src}`)" if src else ""
                summary = str(db.get("summary") or db.get("reason") or db.get("evidence") or "").strip()
                dropped_lines.append(f"- `{loc}`{src_tag}: {summary}")
            else:
                dropped_lines.append(f"- {db.get('id', db.get('bug', '?'))}: {db.get('reason', db.get('evidence', ''))}")
        else:
            dropped_lines.append(f"- {db}")

    req_checks = [str(c) for c in (arb.get("required_checks") or []) if str(c).strip()]
    fix_plan_val = arb.get("fix_plan") or arb.get("re_plan") or []
    if isinstance(fix_plan_val, list):
        fix_plan_str = "; ".join(str(x) for x in fix_plan_val if str(x).strip())
    else:
        fix_plan_str = str(fix_plan_val or "").strip()

    auto_dec_lines: list[str] = []
    for ad in (arb.get("autonomous_decisions") or []):
        if not isinstance(ad, dict):
            continue
        fid = str(ad.get("finding_id") or "DECISION")
        st_ad = str(ad.get("status") or "ACCEPTED_TRADEOFF").upper()
        opts = ad.get("options_available") or []
        opts_str = "; ".join(str(o) for o in opts) if isinstance(opts, list) else str(opts)
        rej = ad.get("why_others_rejected") or []
        rej_str = "; ".join(str(r) for r in rej) if isinstance(rej, list) else str(rej)
        auto_dec_lines.extend([
            f"### Decision `{fid}` (`{st_ad}`)",
            f"1. **Problem Statement:** {ad.get('problem_statement') or '(not specified)'}",
            f"2. **Options Available:** {opts_str or '(none listed)'}",
            f"3. **Option Chosen:** {ad.get('option_chosen') or '(none specified)'}",
            f"4. **Detailed Rationale:** {ad.get('detailed_rationale') or '(none specified)'}",
            f"5. **Why Other Options Were Rejected:** {rej_str or '(none specified)'}",
            "",
        ])
    if not auto_dec_lines:
        auto_dec_lines = [
            "### Overall Autonomous Decision Record",
            f"1. **Problem Statement:** {objective.strip() or '(empty)'}",
            f"2. **Options Available:** approve (`allow`), require fixes (`deny`), conditional (`conditional`), or safe fallback (`{arb.get('safe_alternative') or 'revert'}`)",
            f"3. **Option Chosen:** `{verdict}` ({arb.get('safest_reversible_path') or 'see synthesis'})",
            f"4. **Detailed Rationale:** {rationale.strip() or '(see rationale)'}",
            f"5. **Why Other Options Were Rejected:** {arb.get('most_likely_wrong_point') or 'Evidence and Stage 0 ground truth governed the verdict.'}",
            "",
        ]

    adr_md = "\n".join([
        f"# The Council ADR-{ts_slug}-{decision_id}: {verdict.upper()} ({tool})",
        "",
        f"- **Timestamp:** `{ts_iso}`",
        f"- **Project Root:** `{proj}`",
        *(
            [f"- **Session ID:** `{eff_sid}`"]
            if eff_sid
            else []
        ),
        f"- **Tool:** `{tool}` | **Mode:** `{mode}` | **Panel:** `{panel or 'default'}` | **Risk:** `{risk_level}`",
        f"- **Arbiter Profile:** `{arbiter_profile}`",
        f"- **Invoked Personas:** `{', '.join(str(p) for p in invoked_personas) or 'none'}`",
        *(
            [f"- **Routing Rationale:** {routing_str}"]
            if routing_str
            else []
        ),
        f"- **Verdict:** `{verdict}` | **Confidence:** `{confidence:.2f}`",
        f"- **Evidence Hash:** `{evidence_hash}`",
        f"- **Diff Hash:** `{diff_hash}`",
        f"- **Git State Hash:** `{resolved_git_hash or 'none'}`",
        f"- **Dossier JSON:** `{dossier_json_path}`",
        f"- **Dossier SHA-256:** `{dossier_sha256}`",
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
        "## Critics Verdict & Findings Table",
        "",
        "| Persona | Veto | Confidence | Citations | Claim / Findings |",
        "|---|---|---|---|---|",
        *(critic_rows if critic_rows else ["| `(none)` | `no` | `0.00` | `none` | (no critic rows recorded) |"]),
        "",
        "## Forensics & Dropped-Bugs Audit Table",
        "",
        "| Persona | Reliability | Forensic Status | Session OK | Flaws |",
        "|---|---|---|---|---|",
        *(forensic_rows if forensic_rows else ["| `(none)` | `n/a` | `n/a` | `n/a` | none |"]),
        "",
        *(["### Finding Dispositions", "", *disposition_lines, ""] if disposition_lines else []),
        *(["### Dropped Bugs", "", *dropped_lines, ""] if dropped_lines else []),
        "## Autonomous Decisions (5-Section ADR)",
        "",
        *auto_dec_lines,
        "## Arbiter Synthesis & Fix Plan",
        "",
        f"- **Verdict:** `{verdict}` | **Confidence:** `{confidence:.2f}`",
        f"- **Most Likely Wrong Point:** {arb.get('most_likely_wrong_point') or '(none)'}",
        f"- **Safest Reversible Path:** {arb.get('safest_reversible_path') or '(none)'}",
        f"- **Required Checks:** {', '.join(req_checks) if req_checks else 'None'}",
        f"- **Fix Plan / Re-plan:** {fix_plan_str or 'None'}",
        "",
        "## Stage 0 Ground Truth",
        "",
        "### Stage 0 Hard Blockers",
        "",
        *blocker_lines,
        "",
        "## Critic Vetoes",
        "",
        *(veto_lines if veto_lines else ["- None"]),
        "",
        "## Critic Session Forensic Audits",
        "",
        *(audit_lines if audit_lines else ["- None"]),
        "",
    ])

    goal_key = f"{proj}::{eff_sid}::{objective.strip()[:400]}" if eff_sid else f"{proj}::{objective.strip()[:400]}"
    goal_id = _sha256_text(goal_key)[:16]
    goal_status = "approved" if verdict == "allow" else ("blocked" if verdict == "deny" else "pending_revision")

    import tempfile

    fd, tmp_adr = tempfile.mkstemp(prefix=f".{adr_path.name}.", suffix=".tmp", dir=str(adr_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as afh:
            afh.write(adr_md)
            afh.flush()
            os.fsync(afh.fileno())
        os.replace(tmp_adr, adr_path)
    except Exception:
        try:
            os.unlink(tmp_adr)
        except OSError as cleanup_exc:
            logger.debug("Failed to unlink temporary ADR %s: %s", tmp_adr, cleanup_exc)
        raise

    jfd, tmp_json = tempfile.mkstemp(prefix=f".{dossier_json_path.name}.", suffix=".tmp", dir=str(adr_dir))
    try:
        with os.fdopen(jfd, "w", encoding="utf-8") as jfh:
            jfh.write(full_payload_json)
            jfh.flush()
            os.fsync(jfh.fileno())
        os.replace(tmp_json, dossier_json_path)
    except Exception:
        try:
            os.unlink(tmp_json)
        except OSError as cleanup_exc:
            logger.debug("Failed to unlink temporary dossier JSON %s: %s", tmp_json, cleanup_exc)
        try:
            adr_path.unlink(missing_ok=True)
        except OSError as rollback_exc:
            logger.debug("Failed to roll back ADR %s: %s", adr_path, rollback_exc)
        raise

    committed = False
    try:
        with sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=15000;")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO decisions (
                    id, created_at, tool, project_root, objective, verdict, confidence,
                    risk_level, mode, panel, evidence_hash, diff_hash, git_state_hash, session_id, stage0_status,
                    ceo_override_reason, rationale, adr_path, ledger_path, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    eff_sid,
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
                    goal_id, created_at, updated_at, project_root, session_id, objective, status,
                    last_decision_id, last_verdict, evidence_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    eff_sid,
                    objective[:2000],
                    goal_status,
                    decision_id,
                    verdict,
                    evidence_hash,
                ),
            )
            conn.commit()
            committed = True
            # Update project Goal Ledger markdown while SQLite already committed;
            # a secondary markdown append error must never fail record_decision.
            try:
                _append_goal_ledger_row(
                    ledger_path=ledger_path,
                    proj=proj,
                    ts_iso=ts_iso,
                    decision_id=decision_id,
                    tool=tool,
                    verdict=verdict,
                    confidence=confidence,
                    stage0_status=stage0_status,
                    evidence_hash=evidence_hash,
                    adr_name=adr_path.name,
                )
            except OSError as ledger_exc:
                logger.warning("ledger: markdown goal ledger append failed (%s); SQLite decision %s remains committed", ledger_exc, decision_id)
        findings_registry_error = ""
        try:
            from .findings_registry import record_findings_from_adjudication

            s0_ok = stage0_status in ("checked", "passed", "ok", "allow")
            stage0_obj = result.get("stage0") or {}
            touched_files = list(stage0_obj.get("diff_files") or []) if isinstance(stage0_obj, dict) else []
            record_findings_from_adjudication(
                db_path,
                project_root=proj,
                arbiter_verdict=arb if isinstance(arb, dict) else {},
                deliberations=[d for d in (result.get("deliberations") or []) if isinstance(d, dict)],
                decision_id=decision_id,
                commit_sha=resolved_git_hash[:12],
                stage0_passed=s0_ok,
                touched_files=touched_files,
                findings_json_path=proj_dir / "findings.json",
            )
        except Exception as reg_exc:
            findings_registry_error = str(reg_exc)[:300]
            logger.warning("findings_registry update failed: %s", reg_exc)
    except Exception:
        if not committed:
            try:
                adr_path.unlink(missing_ok=True)
                dossier_json_path.unlink(missing_ok=True)
            except OSError as cleanup_exc:
                logger.debug("Failed to roll back ADR %s: %s", adr_path, cleanup_exc)
        raise

    return {
        "decision_id": decision_id,
        "goal_id": goal_id,
        "evidence_hash": evidence_hash,
        "diff_hash": diff_hash,
        "git_state_hash": resolved_git_hash,
        "session_id": eff_sid,
        "findings_registry_error": findings_registry_error,
        "adr_path": str(adr_path),
        "dossier_json_path": str(dossier_json_path),
        "dossier_sha256": dossier_sha256,
        "ledger_path": str(ledger_path),
        "db_path": str(db_path),
    }


def _query_one_db(
    db_path: Path,
    *,
    project_root: str | None = None,
    git_state_hash: str | None = None,
    session_id: str | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    if not db_path.exists():
        return []
    _init_db(db_path)
    sql = (
        "SELECT id, created_at, tool, project_root, objective, verdict, confidence, "
        "risk_level, mode, panel, evidence_hash, diff_hash, git_state_hash, session_id, stage0_status, "
        "ceo_override_reason, rationale, adr_path, ledger_path, payload_json FROM decisions"
    )
    clauses: list[str] = []
    params: list[Any] = []
    if project_root:
        clauses.append("project_root = ?")
        params.append(project_root)
    if git_state_hash:
        clauses.append("git_state_hash = ?")
        params.append(git_state_hash)
    if session_id is not None:
        clauses.append("session_id = ?")
        params.append(session_id)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
    params.append(max(1, int(limit)))
    with sqlite3.connect(str(db_path), timeout=15.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def query_ledger(
    *,
    project_root: str | None = None,
    git_state_hash: str | None = None,
    session_id: str | None = None,
    limit: int = 20,
    ledger_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Return recent decisions from per-project SQLite ledger(s) with legacy fallback (newest first)."""
    base_dir = ledger_dir or get_ledger_dir()
    candidate_dbs: list[Path] = []
    if _ledger_layout() == "per_project":
        if project_root:
            p_db = project_db_path(project_root, ledger_dir=base_dir)
            if p_db.is_file():
                candidate_dbs.append(p_db)
        else:
            p_root = base_dir / "projects"
            if p_root.is_dir():
                for sub in sorted(p_root.iterdir()):
                    cand = sub / "ledger.db"
                    if cand.is_file():
                        candidate_dbs.append(cand)
    legacy_db = base_dir / "ledger.db"
    if legacy_db.is_file():
        candidate_dbs.append(legacy_db)

    seen_ids: set[str] = set()
    merged: list[dict[str, Any]] = []
    for dbp in candidate_dbs:
        for row in _query_one_db(
            dbp,
            project_root=project_root,
            git_state_hash=git_state_hash,
            session_id=session_id,
            limit=limit,
        ):
            rid = str(row.get("id") or "")
            if rid and rid in seen_ids:
                continue
            if rid:
                seen_ids.add(rid)
            merged.append(row)
    merged.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    return merged[: max(1, int(limit))]


def _conditional_has_unresolved_conditions(row: dict[str, Any]) -> bool:
    """Return True if a conditional verdict row carries unresolved checks, overrides, or grounded vetoes."""
    if str(row.get("ceo_override_reason") or "").strip():
        return True
    raw_payload = row.get("payload_json")
    if not raw_payload:
        return True
    try:
        payload = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
    except (TypeError, ValueError) as exc:
        logger.debug("ledger: invalid payload_json while inspecting conditional row: %s", exc)
        return True
    if not isinstance(payload, dict):
        return True
    arbiter = payload.get("arbiter")
    if isinstance(arbiter, dict) and arbiter.get("required_checks"):
        return True
    if bool(payload.get("has_grounded_veto")):
        return True
    delibs = payload.get("deliberations") or []
    if isinstance(delibs, list):
        for d in delibs:
            if isinstance(d, dict) and bool(d.get("veto")) and bool(d.get("grounded_citations")):
                return True
    delibs_summary = payload.get("deliberations_summary") or []
    if isinstance(delibs_summary, list):
        for d in delibs_summary:
            if isinstance(d, dict) and bool(d.get("veto")) and bool(d.get("has_grounded_citations")):
                return True
    if bool(payload.get("truncated")) and "has_grounded_veto" not in payload:
        return True
    return False


def has_fresh_verdict(
    git_state_hash: str,
    *,
    project_root: str | None = None,
    session_id: str | None = None,
    ledger_dir: Path | None = None,
    allowed_panels: tuple[str, ...] | None = ("ceo_gate", "ship_gate", "ship_gate_audited", "auto"),
    require_stage0_pass: bool = False,
    max_age_seconds: int | None = None,
) -> dict[str, Any] | None:
    """Return the latest decision matching ``git_state_hash`` iff it is allow/conditional
    and satisfies optional panel and Stage 0 pass constraints.
    """
    if not git_state_hash:
        return None
    eff_sid = session_id.strip() if session_id is not None else _effective_session_id()
    rows = query_ledger(
        project_root=project_root,
        git_state_hash=git_state_hash,
        session_id=eff_sid,
        limit=200,
        ledger_dir=ledger_dir,
    )
    if not rows:
        return None
    gate_panels = {"ceo_gate", "ship_gate", "ship_gate_audited", "auto"}
    if allowed_panels is not None:
        matched: dict[str, Any] | None = None
        matched_idx = -1
        for idx, row in enumerate(rows):
            panel = str(row.get("panel") or "").strip()
            v_row = str(row.get("verdict") or "").strip().lower()
            s0_row = str(row.get("stage0_status") or "").strip().lower()
            override_row = str(row.get("ceo_override_reason") or "").strip()
            if panel in gate_panels:
                if v_row == "deny":
                    return None
                if require_stage0_pass and (
                    s0_row not in ("checked", "passed", "ok", "allow")
                    or (v_row == "conditional" and (bool(override_row) or _conditional_has_unresolved_conditions(row)))
                ):
                    return None
            if panel in allowed_panels:
                matched = row
                matched_idx = idx
                break
        if matched is None:
            return None
        if str(matched.get("panel") or "").strip() not in gate_panels:
            for older in rows[matched_idx + 1:]:
                opanel = str(older.get("panel") or "").strip()
                if opanel not in gate_panels:
                    continue
                ov = str(older.get("verdict") or "").strip().lower()
                os0 = str(older.get("stage0_status") or "").strip().lower()
                o_override = str(older.get("ceo_override_reason") or "").strip()
                if ov == "deny":
                    return None
                if require_stage0_pass and (
                    os0 not in ("checked", "passed", "ok", "allow")
                    or (ov == "conditional" and (bool(o_override) or _conditional_has_unresolved_conditions(older)))
                ):
                    return None
                break
        latest = matched
    else:
        latest = rows[0]
    verdict = str(latest.get("verdict") or "").strip().lower()
    if verdict not in ("allow", "conditional"):
        return None
    if require_stage0_pass:
        raw_p = latest.get("payload_json")
        if raw_p:
            try:
                p_obj = json.loads(raw_p) if isinstance(raw_p, str) else raw_p
            except (TypeError, ValueError):
                p_obj = None
            if isinstance(p_obj, dict):
                raw_p_meta = p_obj.get("meta")
                p_meta: dict[str, Any] = raw_p_meta if isinstance(raw_p_meta, dict) else {}
                if str(p_meta.get("pipeline") or "").strip().lower() == "council_v1":
                    return None
        s0 = str(latest.get("stage0_status") or "").strip().lower()
        if s0 not in ("checked", "passed", "ok", "allow"):
            return None
        if verdict == "conditional":
            override_reason = str(latest.get("ceo_override_reason") or "").strip()
            if override_reason:
                return None
            if require_stage0_pass and _conditional_has_unresolved_conditions(latest):
                return None
    eff_ttl: int | None
    if max_age_seconds is not None:
        eff_ttl = int(max_age_seconds)
    elif require_stage0_pass:
        try:
            eff_ttl = int(os.environ.get("COUNCIL_VERDICT_TTL_SECONDS", "86400"))
        except (TypeError, ValueError):
            eff_ttl = 86400
    else:
        eff_ttl = None
    if eff_ttl is not None and eff_ttl > 0:
        created_raw = str(latest.get("created_at") or "").strip()
        if not created_raw:
            return None
        try:
            created_dt = datetime.fromisoformat(created_raw)
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - created_dt).total_seconds() > eff_ttl:
                return None
        except ValueError:
            return None
    return latest
