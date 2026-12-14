"""Content-addressed, durable run store for the Council.

Gives every council run a stable identity (a content hash of tool + args) so
that the council becomes resilient instead of fragile:

  * **Single-flight dedup** — identical concurrent queries share ONE
    computation. Five autopilot sessions (or a re-issued query) asking the
    same thing no longer fan out into five full N-call deliberations against
    the same provider, which is itself a cause of the slow/dripping streams
    that trigger the hangs.
  * **Durable result reuse** — a completed verdict is cached on disk and
    re-served within a TTL. When a transport drop orphans a call and the agent
    re-issues the *same* query, the second call returns the first call's result
    instantly instead of recomputing for another ~85s.
  * **Graceful cancellation** — every run carries a cancel flag + phase, so a
    supervisor can observe and stop a genuinely stuck run WITHOUT killing the
    process (no "weak server that needs killing").

This module holds no provider logic — it wraps the existing deliberation core.
It is used by :mod:`council.daemon` (the primary path, one process so
the in-memory registry gives full single-flight) and by the in-process
fallback in :mod:`council.server` (degraded mode: disk cache only).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .paths import get_paths

logger = logging.getLogger(__name__)


class CouncilCancelled(Exception):
    """Raised inside a run when its cancel flag has been set by a supervisor."""


class CouncilBackendUnavailable(RuntimeError):
    """Raised when the council backend (LLM provider) is unreachable or returns
    a transient transport-level error (HTTP 4xx/5xx, malformed/invalid response,
    timeout, connection drop) AFTER exhausting retries.

    This is explicitly NOT a substantive review verdict. Consumers MUST treat it
    as "the judge could not be reached" (an infrastructure failure to retry or
    surface as an LLM-server error), never as a "deny"/"fail"/"changes-requested"
    decision about the work under review. Conflating the two is what makes a
    flaky provider silently block completed work.

    Attributes:
        attempts: how many backend attempts were made before giving up.
        last_error: the final underlying exception string.
    """

    def __init__(self, message: str, *, attempts: int = 0, last_error: str = ""):
        super().__init__(message)
        self.attempts = attempts
        self.last_error = last_error


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return float(default)


def result_ttl() -> float:
    """How long a cached verdict may be re-served (seconds)."""
    return _env_float("COUNCIL_RESULT_TTL", 900.0)


def ceiling_for(mode: str) -> float:
    """Wall-clock ceiling for a run of ``mode`` (seconds).

    A run exceeding this is reaped: marked failed with a clear error and
    cached, so a re-issue returns the error fast instead of hanging toward the
    client's multi-hour tool timeout.

    Ceilings are deliberately generous: the REAL per-call bound is
    ``COUNCIL_HERMES_TIMEOUT`` (180s) enforced in ``client._bounded_call_llm``,
    so a legitimate run is already capped at roughly (sequential phases x 180s).
    The reaper is only a backstop for pathology the per-call bound misses, so it
    must sit ABOVE the worst-case legitimate run to avoid false-reaping a slow
    deep panel (parallel deliberator waves + optional devil/peer + 1-2 arbiters).
    Even the loosest ceiling (deep, 1500s) bounds a hang to ~25min vs the old
    14400s (4h). Override per mode with COUNCIL_CEILING_FAST/STANDARD/DEEP/DEFAULT.
    """
    m = (mode or "standard").strip().lower()
    table = {
        "fast": _env_float("COUNCIL_CEILING_FAST", 420.0),
        "standard": _env_float("COUNCIL_CEILING_STANDARD", 900.0),
        "truth": _env_float("COUNCIL_CEILING_STANDARD", 900.0),
        "deep": _env_float("COUNCIL_CEILING_DEEP", 1500.0),
    }
    return table.get(m, _env_float("COUNCIL_CEILING_DEFAULT", 900.0))


def _canonical(value: Any) -> Any:
    """Deterministic, hashable normalization of arbitrary tool args."""
    if isinstance(value, dict):
        return {k: _canonical(value[k]) for k in sorted(value) if value[k] is not None}
    if isinstance(value, (list, tuple)):
        return [_canonical(v) for v in value]
    if isinstance(value, str):
        return value.strip()
    return value


# Note: server._INPROCESS_STATEFUL_TOOLS routes prepare_blind_envelope and
# adjudicate_verdicts in-process (bypassing daemon delegation), while runstore
# retains them here as defense-in-depth so direct runstore.job_key() callers
# still hash live repo state.
_STATEFUL_TOOLS = frozenset({
    "query",
    "gate",
    "review_diff",
    "preflight",
    "review_claim",
    "evaluate",
    "prepare_blind_envelope",
    "adjudicate_verdicts",
})


def job_key(tool: str, args: dict[str, Any]) -> str:
    """Stable content hash identifying a run by its inputs."""
    norm_args = _canonical(args or {})
    body: dict[str, Any] = {"tool": tool, "args": norm_args}
    sid = str(
        (args or {}).get("session_id")
        or os.environ.get("COUNCIL_SESSION_ID")
        or os.environ.get("AGY_CONVERSATION_ID")
        or ""
    ).strip()
    if sid:
        body["session_id"] = sid
    if tool in _STATEFUL_TOOLS and (
        tool != "query"
        or bool((args or {}).get("stage0"))
        or bool(str((args or {}).get("workdir") or (args or {}).get("repo_path") or "").strip())
    ):
        import uuid
        from .git_state import compute_git_state_hash, compute_nongit_dir_hash, resolve_git_root

        repo_dir = str((args or {}).get("repo_path") or (args or {}).get("workdir") or "").strip()
        if not repo_dir and os.environ.get("COUNCIL_IN_DAEMON") != "1":
            repo_dir = os.environ.get("COUNCIL_TARGET_WORKDIR", "").strip() or os.getcwd()
        git_root = resolve_git_root(repo_dir) if repo_dir else None
        live_hash = (
            compute_git_state_hash(git_root)
            if git_root
            else (compute_nongit_dir_hash(repo_dir) if repo_dir else "")
        )
        if not live_hash:
            live_hash = f"uncached:{uuid.uuid4().hex}"
        body["state"] = {
            "repo_dir": repo_dir,
            "git_root": git_root or "",
            "live_hash": live_hash,
            "env": {
                k: os.environ.get(k)
                for k in (
                    "COUNCIL_STAGE0_AUTOCHECK",
                    "COUNCIL_UI_URL",
                    "COUNCIL_SYCOPHANCY_THRESHOLD",
                    "COUNCIL_ALLOW_SYNTHETIC_DIFF",
                    "COUNCIL_GATE_MODE",
                    "COUNCIL_GATE_PANEL",
                    "COUNCIL_GATE_PEER_REVIEW",
                    "COUNCIL_PROVIDER",
                    "COUNCIL_MODEL",
                    "COUNCIL_ARBITER_MODEL",
                    "COUNCIL_ARBITER_PROVIDER",
                    "COUNCIL_BUILDER_MODEL",
                    "COUNCIL_DELIBERATOR_MODEL",
                    "COUNCIL_VERIFIER_STRATEGY",
                    "COUNCIL_STAGE0_CHECK_TIMEOUT",
                    "COUNCIL_VERDICT_TTL_SECONDS",
                    "AUTOPILOT_VERIFICATION_EXEC",
                    "COUNCIL_LEDGER_DIR",
                    "COUNCIL_TARGET_WORKDIR",
                    "COUNCIL_SESSION_ID",
                    "AGY_CONVERSATION_ID",
                    "COUNCIL_STAGE0_SANDBOX",
                    "COUNCIL_STAGE0_EXTRA_RO_PATHS",
                    "COUNCIL_NONGIT_MAX_FILES",
                    "COUNCIL_NONGIT_MAX_BYTES",
                    "COUNCIL_VERIFIER_CHECK_TIMEOUT",
                )
            },
        }
    payload = json.dumps(
        body,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _display_question(tool: str, args: dict[str, Any]) -> str:
    for k in ("question", "claim", "content", "plan", "diff", "action"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()[:200]
    if args.get("options"):
        return f"options={args['options']}"[:200]
    return tool


@dataclass
class RunState:
    """Mutable lifecycle state for one content-addressed run."""

    key: str
    tool: str
    mode: str
    question: str
    args: dict[str, Any] = field(default_factory=dict, repr=False)
    status: str = "running"  # running | done | error | cancelled
    phase: str = "starting"
    result: dict[str, Any] | None = None
    error: str | None = None
    provider: str = ""
    model: str = ""
    started: float = field(default_factory=time.monotonic)
    started_wall: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.monotonic)
    pid: int = field(default_factory=os.getpid)
    child_pids: set[int] = field(default_factory=set)
    cancel_reason: str = ""
    _cancel: threading.Event = field(default_factory=threading.Event, repr=False)
    _done: threading.Event = field(default_factory=threading.Event, repr=False)
    _pid_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_child_pid(self, pid: int) -> None:
        with self._pid_lock:
            self.child_pids.add(pid)

    def discard_child_pid(self, pid: int) -> None:
        with self._pid_lock:
            self.child_pids.discard(pid)

    def snapshot_child_pids(self) -> list[int]:
        with self._pid_lock:
            return sorted(self.child_pids)

    @property
    def age(self) -> float:
        return time.monotonic() - self.started

    def is_cancelled(self) -> bool:
        return self._cancel.is_set()

    def set_phase(self, phase: str) -> None:
        self.phase = phase
        self.updated = time.monotonic()
        if self._cancel.is_set():
            raise CouncilCancelled(self.cancel_reason or "run cancelled")

    def checkpoint(self) -> None:
        """Cancel-aware no-op to call at phase boundaries / inside backend waits."""
        if self._cancel.is_set():
            raise CouncilCancelled(self.cancel_reason or "run cancelled")

    def to_public(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "tool": self.tool,
            "mode": self.mode,
            "question": self.question,
            "status": self.status,
            "phase": self.phase,
            "age_s": round(self.age, 1),
            "provider": self.provider,
            "model": self.model,
            "pid": self.pid,
            "child_pids": self.snapshot_child_pids(),
            "cancelled": self.is_cancelled(),
            "cancel_reason": self.cancel_reason,
        }


class RunStore:
    """In-memory run registry backed by a durable on-disk result cache."""

    def __init__(self, runs_dir: Path | None = None) -> None:
        self._runs: dict[str, RunState] = {}
        self._lock = threading.RLock()
        self._dir = runs_dir or (get_paths().workspace / "runs")
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.warning("runstore: failed creating runs dir %s (%s)", self._dir, exc)

    # ---- disk cache ---------------------------------------------------- #
    def _path(self, key: str) -> Path:
        return self._dir / f"{key}.json"

    def _load_cached(self, key: str) -> dict[str, Any] | None:
        p = self._path(key)
        try:
            if not p.exists():
                return None
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            logger.debug("runstore: ignoring unreadable cache file %s: %s", p, exc)
            return None
        if time.time() - float(data.get("cached_at", 0)) > result_ttl():
            return None
        if data.get("status") != "done":
            return None
        return data

    def _save_cached(self, st: RunState) -> None:
        try:
            tmp = self._path(st.key).with_suffix(".json.tmp")
            payload = json.dumps(
                {
                    "key": st.key,
                    "tool": st.tool,
                    "mode": st.mode,
                    "status": st.status,
                    "result": st.result,
                    "error": st.error,
                    "cached_at": time.time(),
                    "started_wall": st.started_wall,
                },
                ensure_ascii=False,
            )
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, self._path(st.key))
        except OSError as exc:
            logger.debug("runstore: failed saving cached run %s (%s)", st.key, exc)

    # ---- lifecycle ----------------------------------------------------- #
    def get_or_create(self, tool: str, args: dict[str, Any]) -> tuple[RunState, bool]:
        """Return ``(state, is_new)`` for the content hash of ``tool``+``args``.

        ``is_new`` is True only for the caller that must actually compute the
        run. A fresh cached result or an in-flight run yields ``is_new=False``
        (single-flight); such callers should :meth:`wait` for the result.
        """
        key = job_key(tool, args)
        mode = str(args.get("mode", "standard"))
        question = _display_question(tool, args)
        with self._lock:
            st = self._runs.get(key)
            if st is not None and st.status in ("running", "done"):
                return st, False
            cached = self._load_cached(key)
            if cached is not None:
                st = RunState(
                    key=key,
                    tool=tool,
                    mode=mode,
                    question=question,
                    status=cached["status"],
                    result=cached.get("result"),
                    error=cached.get("error"),
                )
                st._done.set()
                self._runs[key] = st
                return st, False
            st = RunState(key=key, tool=tool, mode=mode, question=question, args=dict(args or {}))
            self._runs[key] = st
            return st, True

    def complete(
        self,
        st: RunState,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        status: str | None = None,
    ) -> None:
        with self._lock:
            st.result = result
            st.error = error
            st.status = status or ("error" if error else "done")
            st.updated = time.monotonic()
            st._done.set()
            if st.status == "done":
                self._save_cached(st)

    def cancel(self, key: str, reason: str = "supervisor") -> bool:
        with self._lock:
            st = self._runs.get(key)
            if st is None or st.status not in ("running",):
                return False
            st.cancel_reason = reason
            st._cancel.set()
            pids = st.snapshot_child_pids()
        for pid in pids:
            _safe_kill(pid)
        return True

    def get(self, key: str) -> RunState | None:
        with self._lock:
            return self._runs.get(key)

    def wait(self, key: str, timeout: float) -> RunState | None:
        st = self.get(key)
        if st is None:
            return None
        st._done.wait(timeout=max(0.0, timeout))
        return st

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [st.to_public() for st in self._runs.values()]

    def forget_finished(self, older_than: float = 60.0) -> None:
        """Drop finished runs from memory once their result is on disk."""
        now = time.monotonic()
        with self._lock:
            for key in list(self._runs):
                st = self._runs[key]
                if st.status in ("done", "error", "cancelled") and (now - st.updated) > older_than:
                    self._runs.pop(key, None)

    def reap(self) -> list[str]:
        """Cancel runs that have exceeded their per-mode wall-clock ceiling.

        Returns the keys reaped. This is the daemon's self-recovery: a stuck
        run is bounded and turned into a cached error, never an unbounded hang.
        """
        reaped: list[str] = []
        with self._lock:
            overdue = [
                st
                for st in self._runs.values()
                if st.status == "running"
                and not st.is_cancelled()
                and st.age > ceiling_for(st.mode)
            ]
        for st in overdue:
            self.cancel(st.key, reason=f"exceeded {ceiling_for(st.mode):.0f}s ceiling")
            reaped.append(st.key)
        return reaped

    def cleanup_disk(self) -> int:
        """Delete expired cache files. Returns count removed."""
        removed = 0
        ttl = result_ttl()
        try:
            for p in self._dir.glob("*.json"):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if time.time() - float(data.get("cached_at", 0)) > ttl:
                        p.unlink()
                        removed += 1
                except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError) as exc:
                    logger.debug("runstore: cleanup_disk skipped %s: %s", p, exc)
                    continue
        except OSError as exc:
            logger.debug("runstore: cleanup_disk failed to scan %s: %s", self._dir, exc)
        return removed


def _safe_kill(pid: int) -> None:
    import signal

    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


# --------------------------------------------------------------------------- #
# Thread-local active-run binding                                              #
# --------------------------------------------------------------------------- #
# The daemon worker binds the RunState for the thread that drives a tool call,
# so run_council() (and every tool that wraps it: gate/evaluate/decision/...)
# transparently picks up cancel + phase reporting without each entry point
# growing a cancel_check parameter. Deliberator sub-threads receive the resolved
# callable explicitly from run_council, so they do not depend on this binding.
_tls = threading.local()


def bind_run(st: "RunState | None") -> None:
    _tls.run = st


def current_run() -> "RunState | None":
    return getattr(_tls, "run", None)

