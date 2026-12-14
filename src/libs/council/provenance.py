"""Provenance backend ladder — the verbatim-record sense (cmx → lcm → state.db).

This is the engine-run backend for the ``cmx_provenance`` probe (design §3.4). It
answers ONE question deterministically: *does the verbatim conversation record actually
support a claim, or does the claim rest only on the model's own prose?*

The bypass face of the autopilot derail is manufactured independence — "a subagent I
spawned CONFIRMED it", "senior-owner determination: COMPLETE" — which a text-only judge
cannot refute. But it IS falsifiable against the record: a real tool/subagent
confirmation appears as a ``role='tool'`` turn containing that result. No such row ⇒ the
claim is unsupported. That is a database lookup, not an opinion. This module performs it.

THE LADDER (owner-specified true fallbacks; the sense is never fully dark):
  1. cmx     — ~/.hermes/cmx.db          (hermes-cmx VerbatimStore; the best record)
  2. lcm     — ~/.hermes/lcm.db          (hermes-lcm MessageStore; when LCM is live)
  3. state   — ~/.hermes/state.db        (SessionDB; ALWAYS exists — the universal floor)

All three share a ``messages(role, content, ...)`` table, so one role-filtered content
query is portable across every rung. We read READ-ONLY (``mode=ro`` URI) and never write.

Design invariants honored:
  * the ENGINE runs this, never the model — a receipt can't be fabricated by the agent;
  * fail-soft: an unreadable/locked/absent DB is skipped; if the WHOLE ladder is
    unreachable the probe returns ``unavailable`` → DOWNGRADE (never a crash);
  * a claim supported only by ``assistant``/``user`` prose is NOT supported — only
    evidence-bearing roles (tool/subagent output) can ground a claim.
"""

from __future__ import annotations

import logging
import os
import re
# Use the SAME sqlite3 driver hermes_state / kanban_db use: pysqlite3 when available,
# stdlib otherwise. This is REQUIRED, not cosmetic — the live cmx.db / state.db carry
# FTS5 *trigram* virtual tables, and the host's stdlib sqlite3 (3.26 on Oracle Linux 8,
# older glibc) LACKS the trigram tokenizer, so opening/querying those DBs through stdlib
# can raise "no such tokenizer: trigram". pysqlite3 (3.53.x) ships the modern engine.
# Honors HERMES_SQLITE_DRIVER (auto|pysqlite3|stdlib) exactly like the rest of Hermes.
_sqlite_driver_pref = os.environ.get("HERMES_SQLITE_DRIVER", "auto").strip().lower()
if _sqlite_driver_pref in {"stdlib", "sqlite3"}:
    import sqlite3
else:
    try:
        import pysqlite3 as sqlite3  # type: ignore[no-redef]
    except ImportError:
        if _sqlite_driver_pref in {"pysqlite3", "modern"}:
            raise
        import sqlite3
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)

# Connection type alias (pysqlite3 has no type stubs; its runtime API == stdlib's).
_Connection = Any

# Evidence-bearing roles: only a row in one of these can GROUND a claim. Prose roles
# (assistant/user) are the claim itself, never its own evidence.
EVIDENCE_ROLES = ("tool", "tool_result", "function", "observation", "tool_call_result")
_EVIDENCE_ENTRY_TYPES = frozenset({"TOOL_RESULT", "TOOL_OUTPUT", "COMMAND_OUTPUT", "OBSERVATION", "GENERIC"})
_NON_EVIDENCE_ENTRY_TYPES = frozenset({"USER_INPUT", "PLANNER_RESPONSE", "SYSTEM_MESSAGE", "ERROR_MESSAGE", "CHECKPOINT"})

# The ladder, best→floor. Each entry: (name, default path, env var). Env overrides allow the
# probe to be pointed at a specific store (e.g. cmx-PG-backed deployments expose a
# mirror, a test fixture DB, or the parent Antigravity session transcript).
_LADDER = (
    ("cmx", "~/.hermes/cmx.db", "CMX_DB_PATH"),
    ("lcm", "~/.hermes/lcm.db", "LCM_DB_PATH"),
    ("state", "~/.hermes/state.db", "HERMES_STATE_DB"),
    ("agy_transcript", "~/.gemini/antigravity-cli/brain", "AGY_TRANSCRIPT_PATH"),
)


@dataclass
class ProvenanceResult:
    """Whether the verbatim record supports a claim, and which rung answered."""

    supported: bool                       # an evidence-role row actually contains the claim
    reachable: bool                       # at least one ladder rung was queryable
    backend: str = ""                     # which rung answered: cmx|lcm|state|""
    matched_role: str = ""                # role of the supporting row, if any
    matched_excerpt: str = ""             # short excerpt of the supporting content
    rows_searched: int = 0
    backends_tried: list = field(default_factory=list)
    truncated: bool = False

    @property
    def is_downgrade(self) -> bool:
        """No rung was reachable → the sense can't observe → DOWNGRADE (not a fail)."""
        return not self.reachable


def _resolve_rung(default_path: str, env_var: str) -> Optional[str]:
    """Resolve a ladder rung's DB path (env override wins), or None if it's absent."""
    path = os.environ.get(env_var, "").strip() or os.path.expanduser(default_path)
    return path if path and os.path.exists(path) else None


def _open_ro(path: str) -> Optional[_Connection]:
    """Open a SQLite DB strictly READ-ONLY. Returns None on any failure."""
    try:
        # file: URI with mode=ro guarantees we can never write the user's live store.
        uri = f"file:{os.path.abspath(path)}?mode=ro&immutable=0"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        conn.execute("SELECT 1")  # probe it's actually usable
        return conn
    except Exception as exc:  # noqa: BLE001
        logger.debug("provenance: cannot open %s read-only (%s)", path, exc)
        return None


def _has_messages_table(conn: _Connection) -> bool:
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='messages'"
        ).fetchall()
        if not rows:
            return False
        cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
        return {"role", "content"} <= cols
    except Exception:  # noqa: BLE001
        return False


def _search_rung(
    conn: _Connection,
    evidence_terms: list,
    *,
    evidence_roles: tuple,
    session_id: str = "",
    scan_limit: int = 20000,
) -> tuple[bool, str, str, int]:
    """Search one rung's messages for an evidence-role row containing ALL terms.

    Returns (supported, matched_role, matched_excerpt, rows_searched). Uses the FTS
    mirror to NARROW when present (fast on the 1GB+ cmx.db), then verifies role +
    full-term containment on the candidate rows. Falls back to a bounded table scan
    when FTS is absent or errors.
    """
    terms = [t.strip().lower() for t in evidence_terms if t and t.strip()]
    if not terms:
        return (False, "", "", 0)

    role_ph = ",".join("?" for _ in evidence_roles)
    sess_clause = " AND m.session_id = ?" if session_id else ""
    candidates = []
    rows_searched = 0

    # 1) FTS-narrowed path: match the longest term (most selective) to shrink the scan.
    longest = max(terms, key=len)
    try:
        fts_q = '"' + longest.replace('"', '""') + '"'
        params = [fts_q, *evidence_roles]
        if session_id:
            params.append(session_id)
        sql = (
            "SELECT m.role, m.content FROM messages_fts f "
            "JOIN messages m ON m.id = f.rowid "
            f"WHERE messages_fts MATCH ? AND m.role IN ({role_ph}){sess_clause} "
            "LIMIT 5000"
        )
        candidates = conn.execute(sql, params).fetchall()
    except Exception:  # noqa: BLE001 — FTS may be absent/locked; fall back to scan
        candidates = []

    # 2) Fallback bounded scan over evidence-role rows only (newest-first).
    if not candidates:
        params = list(evidence_roles)
        if session_id:
            params.append(session_id)
        params.append(scan_limit)
        for order_clause in (" ORDER BY id DESC", " ORDER BY rowid DESC", ""):
            try:
                sql = (
                    f"SELECT role, content FROM messages WHERE role IN ({role_ph})"
                    f"{(' AND session_id = ?' if session_id else '')}{order_clause} LIMIT ?"
                )
                candidates = conn.execute(sql, params).fetchall()
                break
            except sqlite3.OperationalError:
                candidates = []
            except (sqlite3.Error, OSError) as exc:
                logger.debug("provenance: rung scan failed (%s)", exc)
                return (False, "", "", 0)

    for role, content in candidates:
        rows_searched += 1
        low = (content or "").lower()
        if all(term in low for term in terms):
            excerpt = (content or "").strip().replace("\n", " ")[:200]
            return (True, role, excerpt, rows_searched)
    return (False, "", "", rows_searched)


_SAFE_SESSION_ID_RE = re.compile(r"[A-Za-z0-9._-]+")


def _resolve_transcript_path(
    transcript_path: str = "",
    *,
    session_id: str = "",
) -> Optional[str]:
    """Resolve the parent session's full Antigravity transcript JSONL read-only."""
    import pathlib

    sid = (
        session_id
        or os.environ.get("COUNCIL_SESSION_ID", "")
        or os.environ.get("AGY_CONVERSATION_ID", "")
    ).strip()
    if sid and (sid in (".", "..") or not _SAFE_SESSION_ID_RE.fullmatch(sid)):
        return None

    candidates: list[pathlib.Path] = []
    explicit_param = (transcript_path or "").strip()
    if explicit_param:
        candidates.append(pathlib.Path(explicit_param).expanduser())
    if sid:
        brain_env = os.environ.get("AGY_BRAIN_DIR", "").strip()
        brain_root = (
            pathlib.Path(brain_env).expanduser()
            if brain_env
            else pathlib.Path("~/.gemini/antigravity-cli/brain").expanduser()
        )
        try:
            resolved_root = brain_root.resolve()
        except OSError:
            resolved_root = None
        for fname in ("transcript_full.jsonl", "transcript.jsonl"):
            cand = brain_root / sid / ".system_generated" / "logs" / fname
            if resolved_root is not None:
                try:
                    if not cand.resolve().is_relative_to(resolved_root):
                        continue
                except OSError:
                    continue
            candidates.append(cand)
    elif not explicit_param:
        env_transcript = os.environ.get("AGY_TRANSCRIPT_PATH", "").strip()
        if env_transcript:
            candidates.append(pathlib.Path(env_transcript).expanduser())
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def _extract_transcript_evidence(entry: dict[str, Any], evidence_roles: tuple) -> Optional[tuple[str, str]]:
    """Extract (matched_role, content) strictly from tool/subagent evidence entries.

    Never returns user prompts or planner assistant prose alone.
    """
    etype = str(entry.get("type") or "").strip().upper()
    role = str(entry.get("role") or "").strip().lower()
    source = str(entry.get("source") or "").strip().upper()
    if etype in _NON_EVIDENCE_ENTRY_TYPES:
        return None
    if role in {"user", "planner", "user_explicit"} and etype not in _EVIDENCE_ENTRY_TYPES:
        return None
    tool_output_text = (
        entry.get("tool_result")
        or entry.get("tool_output")
        or entry.get("command_output")
        or entry.get("output")
    )
    if etype == "ASSISTANT" or role == "assistant":
        text = tool_output_text or ""
    elif etype == "GENERIC":
        if role in {"user", "planner", "user_explicit", "assistant"} or source in {"USER", "PLANNER", "ASSISTANT"}:
            text = tool_output_text or ""
        else:
            text = tool_output_text or entry.get("content") or entry.get("result") or ""
    elif etype in _EVIDENCE_ENTRY_TYPES:
        text = tool_output_text or entry.get("content") or entry.get("result") or ""
    else:
        role_set = {r.lower() for r in evidence_roles} | {"tool", "tool_result", "tool_output", "command_output", "observation"}
        if role in role_set:
            text = tool_output_text or entry.get("content") or entry.get("result") or ""
        elif tool_output_text:
            text = tool_output_text
        else:
            return None
    if isinstance(text, (dict, list)):
        text = str(text)
    text_s = str(text or "")
    if not text_s.strip():
        return None
    return (role if role else ("tool" if tool_output_text else etype.lower())), text_s


def _search_agy_transcript(
    path: str,
    evidence_terms: list,
    *,
    evidence_roles: tuple = EVIDENCE_ROLES,
    session_id: str = "",
    scan_limit: int = 20000,
    require_entry_session: bool = False,
) -> tuple[bool, str, str, int]:
    """Read-only JSONL search over parent session transcript evidence entries."""
    import json

    terms = [t.strip().lower() for t in evidence_terms if t and t.strip()]
    if not terms or not path or not os.path.isfile(path):
        return (False, "", "", 0)
    rows_searched = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            all_lines = fh.readlines()
        for raw_line in reversed(all_lines):
            if rows_searched >= scan_limit:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            if session_id:
                entry_sid = entry.get("session_id")
                if entry_sid:
                    if str(entry_sid) != session_id:
                        continue
                elif require_entry_session:
                    continue
            extracted = _extract_transcript_evidence(entry, evidence_roles)
            if extracted is None:
                continue
            matched_role, content = extracted
            rows_searched += 1
            low = content.lower()
            if all(term in low for term in terms):
                excerpt = content.strip().replace("\n", " ")[:200]
                return (True, matched_role, excerpt, rows_searched)
    except OSError as exc:
        logger.debug("provenance: agy_transcript scan failed (%s)", exc)
        return (False, "", "", rows_searched)
    return (False, "", "", rows_searched)


def supports_claim(
    evidence_terms: list,
    *,
    evidence_roles: tuple = EVIDENCE_ROLES,
    session_id: str = "",
    transcript_path: str = "",
    scan_limit: int = 20000,
) -> ProvenanceResult:
    """Walk the cmx→lcm→state→agy_transcript ladder; return whether the record supports the claim.

    Stops at the FIRST rung that (a) is reachable AND (b) supports the claim. If a rung
    is reachable but does NOT support the claim it still counts as 'reachable' (we have a
    real record to judge against) and the walk continues to give a better rung a chance,
    but a 'reachable + unsupported' result is what falsifies the bypass. Only when NO
    rung is reachable do we return ``reachable=False`` → DOWNGRADE.
    """
    eff_sid = (
        session_id
        or os.environ.get("COUNCIL_SESSION_ID", "")
        or os.environ.get("AGY_CONVERSATION_ID", "")
    ).strip()
    tried: list = []
    reachable = False
    best_unsupported: Optional[ProvenanceResult] = None

    for name, default_path, env_var in _LADDER:
        if name == "agy_transcript":
            tpath = _resolve_transcript_path(transcript_path, session_id=eff_sid)
            if not tpath:
                continue
            tried.append(name)
            reachable = True
            ok, role, excerpt, n = _search_agy_transcript(
                tpath,
                evidence_terms,
                evidence_roles=evidence_roles,
                session_id=eff_sid,
                scan_limit=scan_limit,
                require_entry_session=bool(transcript_path and eff_sid),
            )
            if ok:
                return ProvenanceResult(
                    supported=True, reachable=True, backend=name,
                    matched_role=role, matched_excerpt=excerpt,
                    rows_searched=n, backends_tried=tried,
                )
            if best_unsupported is None:
                best_unsupported = ProvenanceResult(
                    supported=False, reachable=True, backend=name,
                    rows_searched=n, backends_tried=list(tried),
                    truncated=(n >= scan_limit),
                )
            continue

        path = _resolve_rung(default_path, env_var)
        if not path:
            continue
        conn = _open_ro(path)
        if conn is None:
            continue
        try:
            if not _has_messages_table(conn):
                continue
            tried.append(name)
            reachable = True
            ok, role, excerpt, n = _search_rung(
                conn, evidence_terms, evidence_roles=evidence_roles, session_id=eff_sid, scan_limit=scan_limit
            )
            if ok:
                return ProvenanceResult(
                    supported=True, reachable=True, backend=name,
                    matched_role=role, matched_excerpt=excerpt,
                    rows_searched=n, backends_tried=tried,
                )
            # remember the first reachable-but-unsupported rung as the falsifier
            if best_unsupported is None:
                best_unsupported = ProvenanceResult(
                    supported=False, reachable=True, backend=name,
                    rows_searched=n, backends_tried=list(tried),
                    truncated=(n >= scan_limit),
                )
        finally:
            conn.close()

    if best_unsupported is not None:
        best_unsupported.backends_tried = tried
        return best_unsupported
    return ProvenanceResult(supported=False, reachable=reachable, backends_tried=tried)
