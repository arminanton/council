"""Council daemon — durable, re-attachable, self-recovering run owner.

Why this exists
---------------
The council's fragility was structural, not a bad timeout value:

  * an in-flight ``call_tool`` lived entirely inside the per-connection stdio
    server, so a client disconnect (the keepalive-reconnect bug) ORPHANED the
    work — the agent then polled toward a multi-hour tool timeout;
  * every session (and every re-issued query) ran a *full* N-call deliberation
    against the same provider, a thundering herd that itself produced the slow
    streams that triggered the hangs;
  * the only "fix" on offer was killing the server — treating the symptom.

The daemon moves the work OUT of the stdio connection and into a single,
long-lived owner. The stdio server becomes a thin adapter that submits a job
and polls for the result in short calls (see :mod:`council.daemon_client`
and the delegation in :mod:`council.server`). Consequences:

  * **Re-attach** — if a transport drop kills the adapter mid-call, the job keeps
    running here; the agent's re-issue (same content hash) re-joins the same job
    or gets its cached result. No lost work, no recompute.
  * **Single-flight** — identical concurrent queries share ONE computation.
  * **Self-recovery** — a per-mode wall-clock reaper turns a genuinely stuck run
    into a cached error instead of an unbounded hang. Nothing needs killing.
  * **Isolation** — bounded worker concurrency; one slow job cannot starve the
    others, and a cancel targets exactly one ``job_key``.

Transport: newline-delimited JSON over an ``AF_UNIX`` stream socket at
``$COUNCIL_WORKSPACE/state/council-daemon.sock``. One request per connection.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .config import EFFECTIVE_ENV_KEYS as _EFFECTIVE_ENV_KEYS
from .paths import ensure_workspace_dirs, get_paths
from .runstore import CouncilCancelled, RunStore, bind_run, result_ttl

logger = logging.getLogger(__name__)


def _effective_env_fingerprint(
    keys: tuple[str, ...] = _EFFECTIVE_ENV_KEYS,
    env: Mapping[str, str] | None = None,
) -> str:
    """Hash sorted effective override env key=value pairs for daemon drift detection."""
    src_env = os.environ if env is None else env
    h = hashlib.sha256()
    for k in sorted(set(keys)):
        val = str(src_env.get(k, "")).strip()
        h.update(f"{k}={val}\n".encode("utf-8"))
    return h.hexdigest()


def _state_dir() -> Path:
    d = get_paths().workspace / "state"
    d.mkdir(parents=True, exist_ok=True)
    return d


def socket_path() -> Path:
    override = os.environ.get("COUNCIL_DAEMON_SOCK", "").strip()
    return Path(override) if override else (_state_dir() / "council-daemon.sock")


def pid_path() -> Path:
    return _state_dir() / "council-daemon.pid"


def _max_jobs() -> int:
    try:
        return max(1, int(os.environ.get("COUNCIL_DAEMON_MAX_JOBS", "4")))
    except (TypeError, ValueError):
        return 4


def _recv_line(conn: socket.socket, limit: int = 8 * 1024 * 1024) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        b = conn.recv(65536)
        if not b:
            break
        chunks.append(b)
        total += len(b)
        if b"\n" in b or total > limit:
            break
    return b"".join(chunks)


def _code_fingerprint() -> str:
    """Hash sorted (filename, mtime_ns, size) for all *.py/*.yaml in council package and defaults."""
    pkg_dir = Path(__file__).resolve().parent
    h = hashlib.sha256()
    files = sorted(
        [*pkg_dir.glob("*.py"), *pkg_dir.glob("*.yaml")],
        key=lambda item: item.name,
    )
    defaults_dir = pkg_dir.parent.parent / "defaults"
    if defaults_dir.is_dir():
        defaults_files = sorted(
            (p for p in defaults_dir.rglob("*") if p.is_file() and p.suffix in {".yaml", ".yml"}),
            key=lambda item: str(item.relative_to(defaults_dir)),
        )
        files.extend(defaults_files)
    for p in files:
        try:
            st = p.stat()
        except OSError:
            continue
        h.update(f"{p.name}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
    return h.hexdigest()


class CouncilDaemon:
    def __init__(self) -> None:
        ensure_workspace_dirs()
        self.store = RunStore()
        self.pool = ThreadPoolExecutor(
            max_workers=_max_jobs(), thread_name_prefix="council-job"
        )
        self._stop = threading.Event()
        self._draining = False
        self._sock: socket.socket | None = None
        self._started = time.time()
        self._code_fingerprint = _code_fingerprint()
        self._effective_env = _effective_env_fingerprint()
        self._futures_lock = threading.Lock()
        self._active_futures: dict[str, Any] = {}
        self._sweep_stale_running_markers()

    def _sweep_stale_running_markers(self) -> int:
        """Remove stale audit/_running/*.run markers whose PIDs are no longer alive."""
        run_dir = get_paths().workspace / "audit" / "_running"
        if not run_dir.is_dir():
            return 0
        removed = 0
        now_wall = time.time()
        for mf in run_dir.glob("*.run"):
            try:
                st_mf = mf.stat()
                txt = mf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            pid = 0
            for line in txt.splitlines():
                if line.startswith("pid:"):
                    try:
                        pid = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pid = 0
                    break
            if pid <= 0 and (now_wall - st_mf.st_mtime) < 30.0:
                continue
            alive = False
            if pid > 0:
                try:
                    os.kill(pid, 0)
                    alive = True
                except PermissionError:
                    alive = True
                except ProcessLookupError:
                    alive = False
                except OSError:
                    alive = False
            if not alive:
                try:
                    mf.unlink()
                    removed += 1
                except OSError as exc:
                    logger.debug("daemon stale marker unlink skipped (%s): %s", mf, exc)
        return removed

    # ---- job execution ------------------------------------------------- #
    def _run_job(self, key: str) -> None:
        st = self.store.get(key)
        if st is None:
            return
        bind_run(st)
        try:
            from .server import _call_tool_inprocess  # lazy: avoids importing FastMCP

            st.set_phase("dispatched")
            result = _call_tool_inprocess(st.tool, dict(st.args))
            try:
                meta = result.get("meta", {}) if isinstance(result, dict) else {}
                st.provider = str(meta.get("provider", st.provider))
                st.model = str(meta.get("model", st.model))
            except (AttributeError, TypeError, ValueError) as exc:
                logger.debug("daemon job meta extraction skipped for %s: %s", st.key, exc)
            self.store.complete(st, result=result)
        except CouncilCancelled as exc:
            self.store.complete(st, error=f"cancelled: {exc}", status="cancelled")
        except Exception as exc:  # noqa: BLE001 — surfaced to the caller as an error result
            self.store.complete(st, error=f"{type(exc).__name__}: {exc}", status="error")
        finally:
            with self._futures_lock:
                self._active_futures.pop(key, None)
            bind_run(None)

    def submit(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if self._draining:
            return {"ok": False, "error": "daemon draining"}
        st, is_new = self.store.get_or_create(tool, args)
        if is_new:
            with self._futures_lock:
                fut = self.pool.submit(self._run_job, st.key)
                self._active_futures[st.key] = fut
        return {
            "ok": True,
            "job_key": st.key,
            "status": st.status,
            "phase": st.phase,
            "cached": (not is_new) and st.status in ("done", "error"),
            "reattached": (not is_new) and st.status == "running",
        }

    # ---- request dispatch --------------------------------------------- #
    def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        op = req.get("op")
        if op == "ping":
            snap = self.store.snapshot()
            return {
                "ok": True,
                "pid": os.getpid(),
                "uptime_s": round(time.time() - self._started, 1),
                "runs": len(snap),
                "active_runs": sum(1 for r in snap if r.get("status") == "running"),
                "draining": self._draining,
                "max_jobs": _max_jobs(),
                "result_ttl_s": result_ttl(),
                "code_fingerprint": self._code_fingerprint,
                "effective_env": self._effective_env,
            }
        if op == "shutdown":
            self._draining = True

            def _drain_and_stop() -> None:
                while not self._stop.is_set():
                    if not any(r.get("status") == "running" for r in self.store.snapshot()):
                        break
                    self._stop.wait(timeout=0.1)
                self.stop()

            threading.Thread(target=_drain_and_stop, name="council-daemon-shutdown", daemon=True).start()
            return {"ok": True, "stopping": True, "draining": True}
        if op == "submit":
            tool = req.get("tool")
            args = req.get("args") or {}
            if not tool:
                return {"ok": False, "error": "missing tool"}
            return self.submit(tool, args)
        if op == "result":
            key = req.get("job_key", "")
            wait_s = float(req.get("wait_s", 0) or 0)
            st = self.store.wait(key, wait_s) if wait_s > 0 else self.store.get(key)
            if st is None:
                return {"ok": False, "error": "unknown job_key", "status": "missing"}
            out: dict[str, Any] = {
                "ok": True,
                "job_key": key,
                "status": st.status,
                "phase": st.phase,
                "age_s": round(st.age, 1),
                "provider": st.provider,
                "model": st.model,
            }
            if st.status == "done":
                out["result"] = st.result
            elif st.status in ("error", "cancelled"):
                out["error"] = st.error
            return out
        if op == "poll":
            st = self.store.get(req.get("job_key", ""))
            if st is None:
                return {"ok": False, "status": "missing"}
            return {"ok": True, **st.to_public()}
        if op == "status":
            return {"ok": True, "pid": os.getpid(), "runs": self.store.snapshot()}
        if op == "cancel":
            key = req.get("job_key", "")
            if not key:
                # cancel_stale: cancel everything older than max_age_s
                max_age = float(req.get("max_age_s", 0) or 0)
                cancelled = []
                for r in self.store.snapshot():
                    if r["status"] == "running" and r["age_s"] >= max_age and not r["cancelled"]:
                        if self.store.cancel(r["key"], reason=req.get("reason", "manual")):
                            cancelled.append(r["key"])
                return {"ok": True, "cancelled": cancelled}
            return {"ok": self.store.cancel(key, reason=req.get("reason", "manual"))}
        return {"ok": False, "error": f"unknown op: {op}"}

    def _handle(self, conn: socket.socket) -> None:
        try:
            raw = _recv_line(conn)
            req = json.loads(raw.decode("utf-8")) if raw.strip() else {}
            resp = self._dispatch(req)
        except Exception as exc:  # noqa: BLE001
            resp = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        try:
            conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
        except OSError as exc:
            logger.debug("daemon response send failed: %s", exc)
        finally:
            try:
                conn.close()
            except OSError as exc:
                logger.debug("daemon socket close failed: %s", exc)

    # ---- background maintenance --------------------------------------- #
    def _reaper_loop(self) -> None:
        last_cleanup = 0.0
        while not self._stop.is_set():
            try:
                reaped = self.store.reap()
                if reaped:
                    sys.stderr.write(f"[council-daemon] reaped {len(reaped)} stuck run(s): {reaped}\n")
                    sys.stderr.flush()
                self.store.forget_finished(older_than=max(60.0, result_ttl() / 4))
                now = time.monotonic()
                if now - last_cleanup > 300:
                    self.store.cleanup_disk()
                    last_cleanup = now
            except (OSError, ValueError, RuntimeError) as exc:
                logger.warning("daemon reaper loop iteration failed: %s", exc)
            self._stop.wait(timeout=3.0)

    # ---- lifecycle ----------------------------------------------------- #
    def stop(self, *_a: Any) -> None:
        self._stop.set()
        try:
            if self._sock is not None:
                self._sock.close()
        except OSError as exc:
            logger.debug("daemon listener close failed: %s", exc)

    def serve(self) -> int:
        os.environ["COUNCIL_IN_DAEMON"] = "1"  # workers must not recurse into delegation
        path = socket_path()
        if _ping_existing(path):
            sys.stderr.write(f"[council-daemon] already running at {path}; exiting\n")
            return 0
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        old_umask = os.umask(0o177)
        try:
            srv.bind(str(path))
        finally:
            os.umask(old_umask)
        os.chmod(str(path), 0o600)
        try:
            sock_ino: int | None = path.stat().st_ino
        except OSError:
            sock_ino = None
        srv.listen(64)
        self._sock = srv
        pid_path().write_text(str(os.getpid()), encoding="utf-8")
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, self.stop)
            except (ValueError, OSError):
                pass
        threading.Thread(target=self._reaper_loop, name="council-reaper", daemon=True).start()
        sys.stderr.write(
            f"[council-daemon] listening on {path} pid={os.getpid()} max_jobs={_max_jobs()}\n"
        )
        sys.stderr.flush()
        while not self._stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            conn.settimeout(120)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
        try:
            srv.close()
        finally:
            self.pool.shutdown(wait=True)
            try:
                if sock_ino is None or path.stat().st_ino == sock_ino:
                    path.unlink()
            except FileNotFoundError as exc:
                logging.getLogger(__name__).debug("daemon socket already removed: %s", exc)
            except OSError as exc:
                logging.getLogger(__name__).debug("daemon socket unlink failed: %s", exc)
            try:
                if pid_path().read_text(encoding="utf-8").strip() == str(os.getpid()):
                    pid_path().unlink()
            except OSError as exc:
                logging.getLogger(__name__).debug("daemon pid unlink failed: %s", exc)
        return 0


def _ping_existing(path: Path) -> bool:
    """Return True if a live daemon already answers on ``path``."""
    if not path.exists():
        return False
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(2.0)
        c.connect(str(path))
        c.sendall(b'{"op":"ping"}\n')
        data = c.recv(65536)
        c.close()
        return bool(data) and json.loads(data.decode("utf-8")).get("ok") is True
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        logger.debug("daemon ping_existing failed for %s: %s", path, exc)
        return False


def main(argv: list[str] | None = None) -> int:
    return CouncilDaemon().serve()


if __name__ == "__main__":
    raise SystemExit(main())
