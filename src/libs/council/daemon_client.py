"""Client for the Council daemon, with transparent auto-start.

Used by the stdio adapter (:mod:`council.server`) to delegate a tool call
to the long-lived daemon, and by the ``--daemon-status`` / watchdog tooling.

Design contract: ``call_via_daemon`` returns ``None`` only when the daemon is
genuinely unusable (cannot start / submit fails). In that case the caller must
fall back to the in-process path so the council never goes dark. Once a job is
submitted, this client stays with the daemon and polls in short increments — so
a client-side transport drop cannot orphan the work (it keeps running in the
daemon and a re-issue re-joins it by content hash).
"""

from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .daemon import _code_fingerprint, _effective_env_fingerprint, pid_path, socket_path
from .runstore import ceiling_for

logger = logging.getLogger(__name__)


def _request(req: dict[str, Any], timeout: float = 10.0) -> dict[str, Any] | None:
    path = socket_path()
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(timeout)
        c.connect(str(path))
        c.sendall((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = bytearray()
        while True:
            b = c.recv(1 << 20)
            if not b:
                break
            buf.extend(b)
            if b"\n" in b:
                break
        c.close()
        if not buf.strip():
            return None
        return json.loads(buf.decode("utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        logger.debug("daemon_client request failed: %s", exc)
        return None


def ping() -> dict[str, Any] | None:
    return _request({"op": "ping"}, timeout=2.0)


def _alive() -> bool:
    r = ping()
    return bool(r and r.get("ok"))


_PER_INVOCATION_OVERRIDE_ENV = (
    "COUNCIL_LEDGER_DIR",
    "COUNCIL_STAGE0_AUTOCHECK",
    "COUNCIL_ALLOW_SYNTHETIC_DIFF",
    "COUNCIL_SYCOPHANCY_AUTOFORCE",
    "COUNCIL_SYCOPHANCY_THRESHOLD",
    "COUNCIL_GATE_MODE",
    "COUNCIL_GATE_PANEL",
    "COUNCIL_GATE_PEER_REVIEW",
    "COUNCIL_ARBITER_MODEL",
    "COUNCIL_ARBITER_PROVIDER",
    "COUNCIL_BUILDER_MODEL",
    "COUNCIL_DELIBERATOR_MODEL",
    "COUNCIL_VERIFIER_STRATEGY",
    "COUNCIL_MAC_SAFARI",
    "COUNCIL_EVIDENCE_SEARCH",
    "COUNCIL_MAX_PARALLEL",
    "COUNCIL_RESULT_TTL",
    "COUNCIL_STAGE0_CACHE_TTL",
    "COUNCIL_STAGE0_CHECK_TIMEOUT",
    "COUNCIL_VERDICT_TTL_SECONDS",
    "AUTOPILOT_VERIFICATION_EXEC",
    "COUNCIL_CLI_TIMEOUT",
    "COUNCIL_HERMES_TIMEOUT",
    "COUNCIL_BACKEND_RETRIES",
    "COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER",
    "COUNCIL_STAGE0_SANDBOX",
    "COUNCIL_STAGE0_EXTRA_RO_PATHS",
    "COUNCIL_NONGIT_MAX_FILES",
    "COUNCIL_NONGIT_MAX_BYTES",
    "COUNCIL_VERIFIER_CHECK_TIMEOUT",
)

_SPAWN_STRIP_ENV = (
    "COUNCIL_SESSION_ID",
    "AGY_CONVERSATION_ID",
    "AGY_TRANSCRIPT_PATH",
    "COUNCIL_TARGET_WORKDIR",
    "COUNCIL_UI_URL",
    "COUNCIL_PROVIDER",
    "COUNCIL_MODEL",
    "COUNCIL_ARBITER_MODEL",
    "COUNCIL_ARBITER_PROVIDER",
    "COUNCIL_BUILDER_MODEL",
    "COUNCIL_DELIBERATOR_MODEL",
    "COUNCIL_VERIFIER_STRATEGY",
    "COUNCIL_MAC_SAFARI",
    "COUNCIL_EVIDENCE_SEARCH",
    "COUNCIL_MAX_PARALLEL",
    "COUNCIL_RESULT_TTL",
    "COUNCIL_API_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "OMNIGLYPH_AGY_DEBUG",
    *_PER_INVOCATION_OVERRIDE_ENV,
)


def _spawn_daemon() -> None:
    src = os.environ.get("COUNCIL_SRC", "").strip()
    libs = str(Path(src) / "libs") if src else str(Path(__file__).resolve().parents[1])
    boot = (
        "import sys;"
        f"sys.path.insert(0, {libs!r});"
        "from council.daemon import main;"
        "raise SystemExit(main())"
    )
    log = socket_path().parent / "council-daemon.log"
    try:
        log_fd = os.open(str(log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        logf = os.fdopen(log_fd, "ab", buffering=0)
    except Exception as exc:
        logging.getLogger(__name__).debug("daemon log open failed: %s", exc)
        logf = subprocess.DEVNULL
    spawn_env = os.environ.copy()
    for _k in tuple(spawn_env):
        if _k in _SPAWN_STRIP_ENV or _k.startswith("PYTEST_"):
            spawn_env.pop(_k, None)
    try:
        subprocess.Popen(
            [sys.executable, "-c", boot],
            cwd=str(socket_path().parent),
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=logf,
            start_new_session=True,  # detach: survives this stdio server's lifecycle
            env=spawn_env,
            close_fds=True,
        )
    except Exception as exc:
        logging.getLogger(__name__).debug("daemon spawn failed: %s", exc)
    finally:
        if logf is not subprocess.DEVNULL:
            try:
                logf.close()
            except OSError as exc:
                logging.getLogger(__name__).debug("daemon log close failed: %s", exc)


def _is_stale_daemon(ping_resp: dict[str, Any] | None) -> bool:
    if not ping_resp or not ping_resp.get("ok"):
        return False
    remote_fp = ping_resp.get("code_fingerprint")
    if isinstance(remote_fp, str) and bool(remote_fp) and remote_fp != _code_fingerprint():
        return True
    remote_env = ping_resp.get("effective_env")
    stripped_env = {k: v for k, v in os.environ.items() if k not in _SPAWN_STRIP_ENV}
    expected_env = _effective_env_fingerprint(env=stripped_env)
    return isinstance(remote_env, str) and bool(remote_env) and remote_env != expected_env


def _restart_if_stale() -> bool:
    """Return True if a healthy, up-to-date daemon is running; shut down stale ones."""
    r = ping()
    if not r or not r.get("ok"):
        return False
    if not _is_stale_daemon(r):
        return True
    _request({"op": "shutdown"}, timeout=2.0)
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if not ping():
            break
        time.sleep(0.1)
    return False


def ensure_daemon(timeout: float = 8.0) -> bool:
    """Return True if a daemon is (or becomes) reachable. Spawns one if needed."""
    if os.environ.get("COUNCIL_DAEMON", "1").strip() in {"0", "false", "no", "off"}:
        return False
    if _restart_if_stale():
        return True
    lock_path = socket_path().parent / "council-daemon.spawn.lock"
    try:
        import fcntl

        lock = open(lock_path, "w")
        fcntl.flock(lock, fcntl.LOCK_EX)
    except Exception as exc:
        logging.getLogger(__name__).debug("daemon spawn lock acquire failed: %s", exc)
        lock = None
    try:
        if _restart_if_stale():
            return True
        _spawn_daemon()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if _alive():
                return True
            time.sleep(0.2)
        return _alive()
    finally:
        if lock is not None:
            try:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_UN)
                lock.close()
            except Exception as exc:
                logging.getLogger(__name__).debug("daemon spawn lock release failed: %s", exc)


def _error_result(tool: str, args: dict[str, Any], message: str) -> dict[str, Any]:
    """A council-shaped error payload so the agent gets a clear, parseable miss."""
    return {
        "question": str(args.get("question") or args.get("action") or args.get("claim") or ""),
        "verdict": "error",
        "confidence": 0.0,
        "error": message,
        "meta": {"mode": str(args.get("mode", "standard")), "via": "daemon", "ok": False},
    }


def call_via_daemon(tool: str, args: dict[str, Any]) -> dict[str, Any] | None:
    """Delegate ``tool``/``args`` to the daemon. Returns the result dict, or
    ``None`` if the daemon is unusable (caller should fall back in-process)."""
    if not ensure_daemon():
        return None
    from .server import apply_caller_env_defaults

    fwd_args = apply_caller_env_defaults(tool, args)
    sub = _request({"op": "submit", "tool": tool, "args": fwd_args}, timeout=15.0)
    if not sub or not sub.get("ok"):
        return None
    key = sub["job_key"]
    mode = str(fwd_args.get("mode", "standard"))
    # Generous overall budget: the daemon's own reaper enforces the real ceiling;
    # we just need to outlast it so we observe the cancelled/error result.
    deadline = time.monotonic() + ceiling_for(mode) + 180.0
    misses = 0
    while True:
        res = _request({"op": "result", "job_key": key, "wait_s": 5.0}, timeout=20.0)
        if res is None:
            misses += 1
            if misses >= 1 and not _alive():
                # Daemon vanished before doing any work we can recover — fall back.
                return None
            if time.monotonic() > deadline:
                return _error_result(tool, fwd_args, "daemon unreachable while awaiting result")
            time.sleep(1.0)
            continue
        misses = 0
        status = res.get("status")
        if status == "done":
            return res.get("result")
        if status in ("error", "cancelled"):
            return _error_result(tool, fwd_args, res.get("error") or status)
        if status == "missing":
            return None
        if time.monotonic() > deadline:
            _request({"op": "cancel", "job_key": key, "reason": "adapter deadline"}, timeout=5.0)
            return _error_result(tool, fwd_args, f"exceeded adapter deadline for mode={mode}")


def status() -> dict[str, Any] | None:
    return _request({"op": "status"}, timeout=5.0)
