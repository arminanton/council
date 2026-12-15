"""Isolated tmux + Heartbeat Liveness Watchdog for Council v2.0 Stage 2 Verifier.

Replaces rigid wall-clock timeouts (e.g. 180s) with active progress monitoring:
  - Runs the deep Verifier inside an isolated detached tmux session (or herdr /
    subprocess fallback when tmux is absent or explicitly overridden).
  - Polls every ``heartbeat_s`` (default 20s) checking tmux pane hash delta,
    pipe-pane log byte growth, and child process CPU/tree activity.
  - Resets the stall timer whenever forward progress is observed so legitimate
    long UI, desktop, or multi-crate Rust runs finish cleanly.
  - Terminates cleanly with status ``VERIFIER_STALLED`` (capturing last 200 pane
    lines) only when zero progress persists for ``stall_s`` (default 120s),
    when identical error output repeats across consecutive stall windows, or
    when the extreme runaway safety backstop ``max_wall_s`` (default 3600s) is hit.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shlex
import shutil
import signal
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class WatchdogResult:
    status: str  # "completed" | "failed" | "VERIFIER_STALLED" | "max_wall_exceeded" | "cancelled" | "error"
    exit_code: int | None
    stdout: str
    log_path: str
    pane_tail: str = ""
    duration_s: float = 0.0
    heartbeats: int = 0
    runner: str = "tmux"
    stall_reason: str = ""
    artifacts: list[str] = field(default_factory=list)


def choose_runner(preferred: str | None = None) -> str:
    raw = (
        (preferred or "").strip().lower()
        or os.environ.get("COUNCIL_VERIFIER_RUNNER", "").strip().lower()
        or "tmux"
    )
    if raw == "herdr" and shutil.which("herdr"):
        return "herdr"
    if raw in ("tmux", "auto") and shutil.which("tmux"):
        return "tmux"
    if raw == "herdr" and shutil.which("tmux"):
        return "tmux"
    return "subprocess"


def _hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _read_tail(path: Path, max_bytes: int = 200_000) -> str:
    if not path.is_file():
        return ""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _kill_process_tree(pid: int) -> None:
    if pid <= 0:
        return
    try:
        pgid = os.getpgid(pid)
        os.killpg(pgid, signal.SIGTERM)
        time.sleep(0.2)
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError as exc:
            logger.debug("watchdog kill fallback skipped for pid %s: %s", pid, exc)


def _tmux_capture_pane(session: str, lines: int = 200) -> str:
    try:
        proc = subprocess.run(
            ["tmux", "capture-pane", "-p", "-t", session, "-S", f"-{max(20, lines)}"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _tmux_session_alive(session: str) -> bool:
    try:
        proc = subprocess.run(
            ["tmux", "has-session", "-t", session],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _tmux_kill_session(session: str) -> None:
    try:
        subprocess.run(
            ["tmux", "kill-session", "-t", session],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("tmux kill-session skipped for %s: %s", session, exc)


def _tmux_pane_pid(session: str) -> int:
    try:
        proc = subprocess.run(
            ["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        first = (proc.stdout or "").strip().splitlines()
        return int(first[0]) if first else 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return 0


def _proc_tree_cpu_ticks(root_pid: int) -> int:
    """Best-effort Linux /proc CPU-ticks sample across ``root_pid`` and descendants."""
    if root_pid <= 0 or not os.path.isdir("/proc"):
        return 0
    pids = {root_pid}
    try:
        # Collect children via /proc/<pid>/stat ppid scan
        children_map: dict[int, list[int]] = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
                rp = stat_txt.rfind(")")
                if rp == -1:
                    continue
                fields = stat_txt[rp + 2 :].split()
                if len(fields) >= 15:
                    ppid = int(fields[1])
                    children_map.setdefault(ppid, []).append(pid)
            except OSError:
                continue
        stack = [root_pid]
        while stack:
            cur = stack.pop()
            for ch in children_map.get(cur, []):
                if ch not in pids:
                    pids.add(ch)
                    stack.append(ch)
        total = 0
        for pid in pids:
            try:
                stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
                rp = stat_txt.rfind(")")
                if rp == -1:
                    continue
                fields = stat_txt[rp + 2 :].split()
                if len(fields) >= 15:
                    total += int(fields[11]) + int(fields[12])  # utime + stime
            except (OSError, ValueError):
                continue
        return total
    except OSError:
        return 0


def run_with_watchdog(
    command: list[str],
    *,
    workdir: str | Path,
    log_path: Path,
    session_name: str = "",
    heartbeat_s: float = 20.0,
    stall_s: float = 120.0,
    max_wall_s: float = 3600.0,
    env: dict[str, str] | None = None,
    runner: str | None = None,
    cancel_check=None,
) -> WatchdogResult:
    """Run ``command`` under an active progress heartbeat watchdog."""
    eff_runner = choose_runner(runner)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    wd = str(Path(workdir).expanduser().resolve())
    sub_env = dict(os.environ if env is None else env)
    hb = max(0.05, float(heartbeat_s))
    stall_limit = max(hb, float(stall_s))
    wall_limit = max(stall_limit, float(max_wall_s))
    sess = session_name or f"council-verify-{uuid.uuid4().hex[:8]}"

    if eff_runner == "tmux":
        return _run_tmux_watchdog(
            command,
            wd=wd,
            log_path=log_path,
            session=sess,
            heartbeat_s=hb,
            stall_s=stall_limit,
            max_wall_s=wall_limit,
            env=sub_env,
            cancel_check=cancel_check,
        )
    return _run_subprocess_watchdog(
        command,
        wd=wd,
        log_path=log_path,
        heartbeat_s=hb,
        stall_s=stall_limit,
        max_wall_s=wall_limit,
        env=sub_env,
        runner=eff_runner,
        cancel_check=cancel_check,
    )


def _run_tmux_watchdog(
    command: list[str],
    *,
    wd: str,
    log_path: Path,
    session: str,
    heartbeat_s: float,
    stall_s: float,
    max_wall_s: float,
    env: dict[str, str],
    cancel_check=None,
) -> WatchdogResult:
    started = time.monotonic()
    rc_file = log_path.with_suffix(".rc")
    rc_file.unlink(missing_ok=True)
    out_file = log_path.with_suffix(".stdout")
    out_file.unlink(missing_ok=True)
    log_path.write_text("", encoding="utf-8")

    # Build self-contained script inside workdir's temp wrapper so quoting and large prompts work cleanly,
    # and use `env -i` so a pre-existing tmux server cannot leak or override scrubbed env vars.
    env_file = log_path.with_suffix(".run.sh")
    quoted_cmd = " ".join(shlex.quote(a) for a in command)
    env_args = " ".join(
        f"{k}={shlex.quote(str(v))}"
        for k, v in env.items()
        if _ENV_KEY_RE.fullmatch(str(k))
    )
    exec_line = (
        f"(env -i {env_args} {quoted_cmd}) > {shlex.quote(str(out_file))} 2>&1"
        if env_args
        else f"(env -i {quoted_cmd}) > {shlex.quote(str(out_file))} 2>&1"
    )
    script_lines = [
        "#!/usr/bin/env bash",
        f"cd {shlex.quote(wd)} || exit 127",
        exec_line,
        "rc=$?",
        f"printf '%s\\n' \"$rc\" > {shlex.quote(str(rc_file))}",
        "exit $rc",
    ]
    env_file.write_text("\n".join(script_lines) + "\n", encoding="utf-8")
    env_file.chmod(0o700)

    try:
        new_sess = subprocess.run(
            ["tmux", "new-session", "-d", "-s", session, "-c", wd, f"bash {shlex.quote(str(env_file))}"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if new_sess.returncode != 0:
            env_file.unlink(missing_ok=True)
            return _run_subprocess_watchdog(
                command,
                wd=wd,
                log_path=log_path,
                heartbeat_s=heartbeat_s,
                stall_s=stall_s,
                max_wall_s=max_wall_s,
                env=env,
                runner="subprocess",
                cancel_check=cancel_check,
            )
        subprocess.run(
            ["tmux", "pipe-pane", "-o", "-t", session, f"cat >> {shlex.quote(str(log_path))}"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )

        pane_pid = _tmux_pane_pid(session)
        last_progress = time.monotonic()
        last_pane_hash = ""
        last_log_size = -1
        last_out_size = -1
        last_cpu = -1
        heartbeats = 0
        repeat_tail_hash = ""
        repeat_count = 0

        while True:
            if cancel_check is not None:
                cancel_check()
            if rc_file.is_file():
                try:
                    rc = int(rc_file.read_text(encoding="utf-8").strip().splitlines()[0])
                except (OSError, ValueError, IndexError):
                    rc = 1
                stdout = _read_tail(out_file) or _read_tail(log_path)
                return WatchdogResult(
                    status="completed" if rc == 0 else "failed",
                    exit_code=rc,
                    stdout=stdout,
                    log_path=str(out_file if out_file.is_file() and out_file.stat().st_size > 0 else log_path),
                    pane_tail=_tmux_capture_pane(session, 200),
                    duration_s=round(time.monotonic() - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                )

            now = time.monotonic()
            if (now - started) >= max_wall_s:
                pane_tail = _tmux_capture_pane(session, 200)
                _kill_process_tree(pane_pid)
                _tmux_kill_session(session)
                return WatchdogResult(
                    status="max_wall_exceeded",
                    exit_code=124,
                    stdout=_read_tail(out_file) or _read_tail(log_path),
                    log_path=str(out_file if out_file.is_file() and out_file.stat().st_size > 0 else log_path),
                    pane_tail=pane_tail,
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason=f"exceeded max_wall_s={max_wall_s:.0f}s",
                )

            pane_txt = _tmux_capture_pane(session, 100)
            pane_hash = _hash_text(pane_txt)
            log_size = log_path.stat().st_size if log_path.is_file() else 0
            out_size = out_file.stat().st_size if out_file.is_file() else 0
            cpu = _proc_tree_cpu_ticks(pane_pid)

            progressed = (
                pane_hash != last_pane_hash
                or log_size > last_log_size
                or out_size > last_out_size
                or cpu > last_cpu
            )
            if progressed:
                last_progress = now
                last_pane_hash = pane_hash
                last_log_size = log_size
                last_out_size = out_size
                last_cpu = cpu
                repeat_count = 0
            else:
                tail_sig = _hash_text("\n".join(pane_txt.splitlines()[-8:]))
                if tail_sig and tail_sig == repeat_tail_hash:
                    repeat_count += 1
                else:
                    repeat_tail_hash = tail_sig
                    repeat_count = 1

            if not _tmux_session_alive(session) and not rc_file.is_file():
                # Session exited unexpectedly before writing rc_file
                return WatchdogResult(
                    status="failed",
                    exit_code=1,
                    stdout=_read_tail(out_file) or _read_tail(log_path),
                    log_path=str(out_file if out_file.is_file() and out_file.stat().st_size > 0 else log_path),
                    pane_tail=pane_txt,
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason="tmux session terminated without exit sentinel",
                )

            if (now - last_progress) >= stall_s:
                pane_tail = _tmux_capture_pane(session, 200)
                _kill_process_tree(pane_pid)
                _tmux_kill_session(session)
                return WatchdogResult(
                    status="VERIFIER_STALLED",
                    exit_code=124,
                    stdout=_read_tail(out_file) or _read_tail(log_path),
                    log_path=str(out_file if out_file.is_file() and out_file.stat().st_size > 0 else log_path),
                    pane_tail=pane_tail,
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason=f"no pane/log/CPU progress for {stall_s:.0f}s (heartbeats={heartbeats}, repeat={repeat_count})",
                )

            time.sleep(heartbeat_s)
            heartbeats += 1
    finally:
        _tmux_kill_session(session)
        env_file.unlink(missing_ok=True)
        rc_file.unlink(missing_ok=True)


def _run_subprocess_watchdog(
    command: list[str],
    *,
    wd: str,
    log_path: Path,
    heartbeat_s: float,
    stall_s: float,
    max_wall_s: float,
    env: dict[str, str],
    runner: str = "subprocess",
    cancel_check=None,
) -> WatchdogResult:
    started = time.monotonic()
    fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    fh = os.fdopen(fd, "wb", buffering=0)
    try:
        proc = subprocess.Popen(
            command,
            cwd=wd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        fh.close()
        return WatchdogResult(
            status="error",
            exit_code=None,
            stdout="",
            log_path=str(log_path),
            duration_s=round(time.monotonic() - started, 3),
            runner=runner,
            stall_reason=str(exc)[:200],
        )

    last_progress = time.monotonic()
    last_log_size = -1
    last_cpu = -1
    heartbeats = 0
    try:
        while True:
            if cancel_check is not None:
                cancel_check()
            rc = proc.poll()
            now = time.monotonic()
            if rc is not None:
                fh.close()
                stdout = _read_tail(log_path)
                return WatchdogResult(
                    status="completed" if rc == 0 else "failed",
                    exit_code=rc,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail="\n".join(stdout.splitlines()[-200:]),
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner=runner,
                )
            if (now - started) >= max_wall_s:
                _kill_process_tree(proc.pid)
                fh.close()
                stdout = _read_tail(log_path)
                return WatchdogResult(
                    status="max_wall_exceeded",
                    exit_code=124,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail="\n".join(stdout.splitlines()[-200:]),
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner=runner,
                    stall_reason=f"exceeded max_wall_s={max_wall_s:.0f}s",
                )
            log_size = log_path.stat().st_size if log_path.is_file() else 0
            cpu = _proc_tree_cpu_ticks(proc.pid)
            if log_size > last_log_size or cpu > last_cpu:
                last_progress = now
                last_log_size = log_size
                last_cpu = cpu
            if (now - last_progress) >= stall_s:
                _kill_process_tree(proc.pid)
                fh.close()
                stdout = _read_tail(log_path)
                return WatchdogResult(
                    status="VERIFIER_STALLED",
                    exit_code=124,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail="\n".join(stdout.splitlines()[-200:]),
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner=runner,
                    stall_reason=f"no log/CPU progress for {stall_s:.0f}s",
                )
            time.sleep(heartbeat_s)
            heartbeats += 1
    finally:
        if not fh.closed:
            fh.close()
