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
import json
import math
import threading
import logging
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class WatchdogResult:
    status: str  # "completed" | "failed" | "VERIFIER_STALLED" | "VERIFIER_LOOPING" | "max_wall_exceeded" | "cancelled" | "error"
    exit_code: int | None
    stdout: str
    log_path: str
    pane_tail: str = ""
    duration_s: float = 0.0
    heartbeats: int = 0
    runner: str = "tmux"
    stall_reason: str = ""
    artifacts: list[str] = field(default_factory=list)


def _allow_unbounded() -> bool:
    return os.environ.get("COUNCIL_ALLOW_UNBOUNDED", "").strip().lower() in {"1", "true", "yes"}


def _verifier_repeat_max() -> int:
    raw = os.environ.get("COUNCIL_VERIFIER_REPEAT_MAX", "15").strip()
    try:
        return max(2, int(raw))
    except (TypeError, ValueError):
        return 15


def _verifier_cpu_stall_cap(stall_s: float, max_wall_s: float) -> float:
    """Upper bound for silent CPU-only progress so quiet test runs pass while busy loops still die."""
    raw = os.environ.get("COUNCIL_VERIFIER_CPU_STALL_S", "").strip()
    default_cap = max(stall_s * 3.0, 300.0)
    cap = default_cap
    if raw:
        try:
            v = float(raw)
            if v > 0 and v == v and v != float("inf"):
                cap = v
        except (TypeError, ValueError) as exc:
            logger.debug("invalid COUNCIL_VERIFIER_CPU_STALL_S %r: %s", raw, exc)
    return min(cap, max_wall_s) if max_wall_s != float("inf") else cap


_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_SPINNER_RE = re.compile(r"[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]")
_STANDALONE_ASCII_SPIN_RE = re.compile(r"(?:^|\s)[|/\\-]+(?=\s|$)")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_CLOCK_TS_RE = re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b")
_ELAPSED_RE = re.compile(r"\b\d+m\d+(?:\.\d+)?s\b|\b\d+(?:\.\d+)?\s*(?:ms|s|m|h)\b", re.IGNORECASE)
_TOKEN_COUNTER_RE = re.compile(
    r"\b(?:input|output|thinking|cache_read|total)_tokens\s*[:=]\s*\d+\b"
    r"|\b(?:in|out|toks?|tokens?)\s*[:=]\s*\d+\b"
    r"|\b\d+\s*tokens?\b",
    re.IGNORECASE,
)
_PROGRESS_TOKEN_RE = re.compile(
    r"\b\d+\s*(?:/|of)\s*\d+\b|\b\d+(?:\.\d+)?%"
    r"|\b(?:step|shard|round|attempt|chunk|batch|item|page|turn)s?\s+#?\d+\b"
    r"|\b\d+\s*(?:passed|failed|skipped|completed|done|verified|tests|files|items|checks)\b",
    re.IGNORECASE,
)
_STANDALONE_NUM_RE = re.compile(r"(?<![A-Za-z0-9_.-])\d+(?![A-Za-z0-9_.-])")


def _normalize_progress_text(text: str) -> str:
    """Strip ANSI escapes, spinner glyphs, timestamps, elapsed timers, token counters, and standalone numbers."""
    s = _ANSI_OSC_RE.sub("", text or "")
    s = _ANSI_CSI_RE.sub("", s)
    s = _SPINNER_RE.sub(" ", s)
    s = _STANDALONE_ASCII_SPIN_RE.sub(" ", s)
    s = _ISO_TS_RE.sub(" ", s)
    s = _CLOCK_TS_RE.sub(" ", s)
    s = _ELAPSED_RE.sub(" ", s)
    s = _TOKEN_COUNTER_RE.sub(" ", s)
    saved_tokens: list[str] = []

    def _stash_progress_token(m: re.Match[str]) -> str:
        idx = len(saved_tokens)
        saved_tokens.append(m.group(0))
        return f"__PROG_TOK_{idx}__"

    s = _PROGRESS_TOKEN_RE.sub(_stash_progress_token, s)
    s = _STANDALONE_NUM_RE.sub("<N>", s)
    for idx, tok in enumerate(saved_tokens):
        s = s.replace(f"__PROG_TOK_{idx}__", tok)
    lines = [" ".join(ln.split()) for ln in s.splitlines()]
    return "\n".join(ln for ln in lines if ln)


class _ProgressTracker:
    """Track genuine I/O progress, bounded silent CPU progress, and repeat/oscillation loops."""

    def __init__(self, *, started: float, stall_s: float, max_wall_s: float, repeat_max: int | None = None) -> None:
        self.last_progress = started
        self.last_io_progress = started
        self.cpu_only_cap = _verifier_cpu_stall_cap(stall_s, max_wall_s)
        self.repeat_max = repeat_max if repeat_max is not None else _verifier_repeat_max()
        self.last_norm_sig = ""
        self.last_raw_sample = ""
        self.last_filtered_sample = ""
        self.last_pane_sample: str | None = None
        self.last_raw_nums: tuple[int, ...] = ()
        self.last_line_tuples: list[tuple[int, ...]] = []
        self.seen_raw_sigs: set[str] = set()
        self.last_log_size = -1
        self.last_cpu = -1
        self.repeat_count = 0
        self.recent_sigs: list[str] = []
        self.oscillation_period = 0

    def observe(self, *, raw_sample: str, log_size: int, cpu: int, now: float, stall_s: float) -> tuple[bool, bool, str]:
        first_tick = self.last_log_size == -1
        _err_loop_re = re.compile(
            r"(?:^\s*(?:error|fatal|traceback|exception)\b|\b(?:retrying|retry\s+\d+|attempt\s+\d+\s+failed|connection\s+failed)\b)",
            re.IGNORECASE,
        )
        _footer_noise_re = re.compile(
            r"^\s*(?:footer|statusbar|status\s*line)\s*[:|\-]",
            re.IGNORECASE,
        )
        _telemetry_line_re = re.compile(
            r"^\s*(?:tick|heartbeat|frame|clock|uptime|keepalive|ping|spinner)\b",
            re.IGNORECASE,
        )
        content_raw_lines = [
            ln
            for ln in (raw_sample or "").splitlines()
            if ln.strip() and not _footer_noise_re.search(ln) and not _telemetry_line_re.search(ln)
        ]
        filtered_raw_sample = "\n".join(content_raw_lines)
        stripped_content = _TOKEN_COUNTER_RE.sub(
            " ",
            _ELAPSED_RE.sub(" ", _CLOCK_TS_RE.sub(" ", _ISO_TS_RE.sub(" ", filtered_raw_sample))),
        )
        has_frozen_progress_token = bool(_PROGRESS_TOKEN_RE.search(stripped_content))
        line_tuples: list[tuple[int, ...]] = []
        for _ln in stripped_content.splitlines():
            if not _ln.strip() or _err_loop_re.search(_ln):
                continue
            _lnums = tuple(int(_m.group(0)) for _m in _STANDALONE_NUM_RE.finditer(_ln))
            if _lnums:
                line_tuples.append(_lnums)
        raw_nums = tuple(n for tup in line_tuples for n in tup)
        raw_sig = _hash_text(stripped_content.strip()) if stripped_content.strip() else ""
        norm_sample = _normalize_progress_text(filtered_raw_sample)
        if norm_sample:
            norm_sig = _hash_text(norm_sample)
        elif raw_sample.strip():
            norm_sig = "__SPINNER_ONLY__"
        else:
            norm_sig = ""

        io_changed = (log_size != self.last_log_size) or (raw_sample != self.last_raw_sample)
        work_advanced = False
        oscillating = False
        cpu_capped = False
        if io_changed:
            if norm_sig:
                self.recent_sigs.append(norm_sig)
                max_hist = max(self.repeat_max * 2, 24)
                if len(self.recent_sigs) > max_hist:
                    self.recent_sigs = self.recent_sigs[-max_hist:]
                if norm_sig != self.last_norm_sig:
                    if not first_tick and self._detect_oscillation():
                        oscillating = True
                    else:
                        self.last_norm_sig = norm_sig
                        if norm_sig != "__SPINNER_ONLY__":
                            self.last_progress = now
                            self.last_io_progress = now
                            work_advanced = True
                        self.repeat_count = 1
                else:
                    numeric_advancing = (
                        (not has_frozen_progress_token or len(line_tuples) >= 2)
                        and norm_sig != "__SPINNER_ONLY__"
                        and bool(raw_sig)
                        and raw_sig not in self.seen_raw_sigs
                        and bool(line_tuples)
                        and (
                            not self.last_line_tuples
                            or (
                                len(line_tuples) == len(self.last_line_tuples)
                                and any(c_t > p_t for c_t, p_t in zip(line_tuples, self.last_line_tuples))
                            )
                            or (
                                len(line_tuples) != len(self.last_line_tuples)
                                and (line_tuples > self.last_line_tuples or line_tuples[-1] > self.last_line_tuples[-1])
                            )
                        )
                    )
                    if numeric_advancing:
                        self.last_progress = now
                        self.last_io_progress = now
                        self.repeat_count = 1
                        work_advanced = True
                    else:
                        self.repeat_count += 1
                    self.last_norm_sig = norm_sig
            elif not first_tick and log_size > self.last_log_size and not raw_sample.strip():
                self.last_progress = now
                self.last_io_progress = now
                work_advanced = True

        if not first_tick and not work_advanced and cpu > self.last_cpu:
            if (now - self.last_io_progress) < self.cpu_only_cap:
                if not io_changed:
                    self.last_progress = now
            else:
                cpu_capped = True
        elif not first_tick and not work_advanced and (now - self.last_io_progress) >= self.cpu_only_cap and cpu >= 0 and self.last_cpu >= 0 and cpu > 0:
            cpu_capped = True

        if raw_sig:
            self.seen_raw_sigs.add(raw_sig)
            if len(self.seen_raw_sigs) > 256:
                self.seen_raw_sigs.clear()
                self.seen_raw_sigs.add(raw_sig)
        self.last_raw_nums = raw_nums
        self.last_line_tuples = line_tuples
        self.last_raw_sample = raw_sample
        self.last_filtered_sample = filtered_raw_sample
        self.last_log_size = log_size
        self.last_cpu = cpu

        repeating = bool(norm_sig and self.repeat_count >= self.repeat_max)
        looping = repeating or oscillating
        if cpu_capped and not looping:
            return False, True, (
                f"silent CPU-only work exceeded cpu_only_cap={self.cpu_only_cap:.1f}s "
                f"without new pane/log output"
            )
        stalled = (now - self.last_progress) >= stall_s
        if looping:
            if oscillating and not repeating:
                return True, False, (
                    f"VERIFIER_LOOPING: period-{self.oscillation_period} alternating output "
                    f"loop repeated over {len(self.recent_sigs)} heartbeats"
                )
            return True, False, (
                f"VERIFIER_LOOPING: identical normalized output repeated "
                f"{self.repeat_count} heartbeats"
            )
        if stalled:
            return False, True, (
                f"no normalized pane/log/CPU progress for {stall_s:.0f}s "
                f"(repeat={self.repeat_count})"
            )
        return False, False, ""

    def _detect_oscillation(self) -> bool:
        """Detect short period-2 / period-3 A/B or A/B/C output oscillation loops."""
        for period in (2, 3):
            osc_window = max(self.repeat_max, 6)
            if len(self.recent_sigs) < osc_window:
                continue
            tail = self.recent_sigs[-osc_window:]
            if len(set(tail)) == period and all(tail[i] == tail[i % period] for i in range(len(tail))):
                self.oscillation_period = period
                return True
        return False


def _interruptible_sleep(duration_s: float, *, deadline: float, cancel_check=None) -> None:
    """Sleep in <=1.0s slices so cancellation and max_wall_s fire promptly."""
    end_at = time.monotonic() + max(0.0, duration_s)
    if deadline < end_at:
        end_at = deadline
    while True:
        if cancel_check is not None:
            cancel_check()
        rem = end_at - time.monotonic()
        if rem <= 0:
            break
        time.sleep(min(1.0, rem))


def choose_runner(preferred: str | None = None) -> str:
    explicit = (preferred or "").strip().lower()
    env_pref = os.environ.get("COUNCIL_VERIFIER_RUNNER", "").strip().lower()
    raw = explicit or env_pref or "auto"
    if raw == "herdr":
        raise ValueError("Verifier runner 'herdr' is not implemented; use 'tmux', 'subprocess', or 'auto'")
    if raw not in ("tmux", "subprocess", "auto"):
        raise ValueError(f"Unsupported verifier runner {raw!r}; expected 'tmux', 'subprocess', or 'auto'")
    if raw == "tmux":
        if not shutil.which("tmux"):
            raise RuntimeError("Verifier runner 'tmux' explicitly requested, but 'tmux' is not installed on PATH")
        return "tmux"
    if raw == "auto" and shutil.which("tmux"):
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


def _proc_start_time(pid: int) -> int | None:
    if pid <= 0 or not os.path.isdir("/proc"):
        return None
    try:
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rp = stat_txt.rfind(")")
        if rp == -1:
            return None
        fields = stat_txt[rp + 2 :].split()
        return int(fields[19]) if len(fields) > 19 else None
    except (OSError, ValueError):
        return None


def _collect_proc_descendants(root_pid: int) -> list[int]:
    if root_pid <= 0 or not os.path.isdir("/proc"):
        return []
    children_map: dict[int, list[int]] = {}
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            cpid = int(entry.name)
            try:
                st_txt = Path(f"/proc/{cpid}/stat").read_text(encoding="utf-8", errors="replace")
                rp = st_txt.rfind(")")
                if rp == -1:
                    continue
                ppid = int(st_txt[rp + 2 :].split()[1])
                children_map.setdefault(ppid, []).append(cpid)
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        return []
    descendants: list[int] = []
    stack = list(children_map.get(root_pid, ()))
    seen: set[int] = {root_pid}
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        descendants.append(cur)
        stack.extend(children_map.get(cur, ()))
    return descendants


def _kill_process_tree(pid: int, *, expected_start_time: int | None = None) -> None:
    if pid <= 0:
        return
    if expected_start_time is not None:
        cur_start = _proc_start_time(pid)
        if cur_start is None or cur_start != expected_start_time:
            return
    descendants = _collect_proc_descendants(pid)
    try:
        pgid = os.getpgid(pid)
        if pgid > 0 and pgid != os.getpgrp():
            os.killpg(pgid, signal.SIGTERM)
        else:
            os.kill(pid, signal.SIGTERM)
        for dpid in reversed(descendants):
            try:
                os.kill(dpid, signal.SIGTERM)
            except OSError as exc:
                logger.debug("SIGTERM descendant %s skipped: %s", dpid, exc)
        time.sleep(0.2)
        if pgid > 0 and pgid != os.getpgrp():
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError as exc:
                logger.debug("SIGKILL pgid %s skipped: %s", pgid, exc)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError as exc:
                logger.debug("SIGKILL pid %s skipped: %s", pid, exc)
        for dpid in reversed(descendants):
            try:
                os.kill(dpid, signal.SIGKILL)
            except OSError as exc:
                logger.debug("SIGKILL descendant %s skipped: %s", dpid, exc)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError as exc:
            logger.debug("watchdog kill fallback skipped for pid %s: %s", pid, exc)


def _tmux_base_cmd(socket_name: str = "") -> list[str]:
    sock = (socket_name or os.environ.get("COUNCIL_TMUX_SOCKET", "")).strip()
    return ["tmux", "-f", "/dev/null", "-L", sock] if sock else ["tmux", "-f", "/dev/null"]


def _watchdog_dir_has_untrusted_ancestor(path: Path) -> str:
    abs_p = Path(os.path.abspath(os.path.expanduser(str(path))))
    parts = [p for p in str(abs_p).split(os.sep) if p and p != "."]
    cur = Path(os.sep)
    uid = os.geteuid()
    total = len(parts)
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            break
        except OSError as exc:
            return f"Unable to stat watchdog directory ancestor {cur}: {exc}"
        if os.path.islink(str(cur)) or not stat.S_ISDIR(st.st_mode):
            return f"Refusing symlinked or non-directory watchdog path: {cur}"
        if idx >= max(0, total - 2):
            if st.st_uid not in (uid, 0):
                return f"Untrusted watchdog directory owner: {cur}"
            if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
                return f"Refusing group/world-writable watchdog directory: {cur}"
    return ""


def _ensure_private_dir(path: Path) -> None:
    from .client import _open_trusted_dir_nofollow

    abs_p = Path(os.path.abspath(os.path.expanduser(str(path))))
    if _watchdog_dir_has_untrusted_ancestor(abs_p):
        logger.debug("watchdog: skipping untrusted or symlinked private dir %s", abs_p)
        return
    try:
        if abs_p.exists() and abs_p.resolve() in {Path("/"), Path("/tmp"), Path("/var/tmp"), Path.home().resolve()}:
            return
    except OSError as _wd_exc:
        logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
        return
    dfd = _open_trusted_dir_nofollow(abs_p, os.geteuid(), repair_mode=True)
    if dfd is not None:
        os.close(dfd)
        return
    cur = abs_p
    missing: list[Path] = []
    uid = os.geteuid()
    while True:
        try:
            st = os.lstat(str(cur))
            if os.path.islink(str(cur)) or not stat.S_ISDIR(st.st_mode) or st.st_uid not in (uid, 0):
                return
            if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
                return
            break
        except FileNotFoundError:
            missing.append(cur)
            if cur.parent == cur:
                return
            cur = cur.parent
    for d_make in reversed(missing):
        os.mkdir(str(d_make), 0o700)
        os.chmod(str(d_make), 0o700)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0)
        fd_leaf = os.open(str(abs_p), flags)
        try:
            lst = os.fstat(fd_leaf)
            if stat.S_ISDIR(lst.st_mode) and lst.st_uid == uid:
                os.fchmod(fd_leaf, 0o700)
        finally:
            os.close(fd_leaf)
    except OSError as exc:
        logger.debug("watchdog leaf fchmod skipped (%s): %s", abs_p, exc)


def _read_private_rc_detail(path: Path) -> tuple[str, int | None, str]:
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return "missing", None, ""
    except OSError:
        return "invalid", None, ""
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return "invalid", None, ""
    if st.st_uid != os.geteuid() or not stat.S_ISREG(st.st_mode):
        os.close(fd)
        return "invalid", None, ""
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            text = fh.read()
    except (OSError, ValueError):
        if fd >= 0:
            os.close(fd)
        return "ok", 1, ""
    lines = text.strip().splitlines()
    if not lines:
        return "ok", 1, ""
    first = lines[0].strip()
    if first.startswith("setup:"):
        parts = first.split(":", 2)
        try:
            s_rc = int(parts[1]) if len(parts) > 1 else 126
        except ValueError:
            s_rc = 126
        s_msg = (parts[2] if len(parts) > 2 else "\n".join(lines[1:])).strip() or "tmux watchdog setup/exec error"
        return "setup_error", s_rc, s_msg[:300]
    try:
        return "ok", int(first), ""
    except ValueError:
        return "ok", 1, ""


def _read_private_rc_checked(path: Path) -> tuple[str, int | None]:
    st_code, rc, _ = _read_private_rc_detail(path)
    if st_code == "setup_error":
        return "ok", (rc if rc is not None else 126)
    return st_code, rc


def _read_private_rc(path: Path) -> int | None:
    status, rc = _read_private_rc_checked(path)
    return rc if status == "ok" else None


def _write_private_file(path: Path, text: str, mode: int = 0o600) -> tuple[int, int]:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    closed = False
    try:
        os.fchmod(fd, mode)
        fst = os.fstat(fd)
        ino_pair = (fst.st_dev, fst.st_ino)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            closed = True
            fh.write(text)
        return ino_pair
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError as _wd_exc:
                logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
        path.unlink(missing_ok=True)
        raise


def _tmux_client_env(tmpdir_override: str | None = None) -> dict[str, str]:
    """Minimal non-secret OS env passed to tmux client invocations (propagates TMUX_TMPDIR for Landlock sandboxes)."""
    allowed = (
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "TMUX_TMPDIR",
        "TERM",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "XDG_RUNTIME_DIR",
    )
    out = {k: os.environ[k] for k in allowed if k in os.environ}
    if tmpdir_override:
        out["TMPDIR"] = tmpdir_override
        out["TMUX_TMPDIR"] = tmpdir_override
    elif not out.get("TMUX_TMPDIR", "").strip() and out.get("TMPDIR", "").strip():
        out["TMUX_TMPDIR"] = out["TMPDIR"]
    if not out.get("PATH", "").strip():
        out["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    return out


def _tmux_capture_pane(session: str, lines: int = 200, *, socket_name: str = "") -> str:
    try:
        proc = subprocess.run(
            [*_tmux_base_cmd(socket_name), "capture-pane", "-p", "-t", session, "-S", f"-{max(20, lines)}"],
            env=_tmux_client_env(),
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _tmux_session_alive(session: str, *, socket_name: str = "") -> bool:
    try:
        proc = subprocess.run(
            [*_tmux_base_cmd(socket_name), "has-session", "-t", session],
            env=_tmux_client_env(),
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _tmux_kill_session(session: str, *, socket_name: str = "") -> None:
    try:
        subprocess.run(
            [*_tmux_base_cmd(socket_name), "kill-session", "-t", session],
            env=_tmux_client_env(),
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("tmux kill-session skipped for %s: %s", session, exc)


def _tmux_kill_server(socket_name: str) -> None:
    if not socket_name:
        return
    try:
        subprocess.run(
            [*_tmux_base_cmd(socket_name), "kill-server"],
            env=_tmux_client_env(),
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("tmux kill-server skipped for %s: %s", socket_name, exc)


def _tmux_pane_pid(session: str, *, socket_name: str = "") -> int:
    try:
        proc = subprocess.run(
            [*_tmux_base_cmd(socket_name), "list-panes", "-t", session, "-F", "#{pane_pid}"],
            env=_tmux_client_env(),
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
                    total += int(fields[11]) + int(fields[12]) + int(fields[13]) + int(fields[14])  # utime + stime + cutime + cstime
            except (OSError, ValueError):
                continue
        return total
    except OSError:
        return 0



def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _resolve_operator_home() -> Path:
    """Resolve the real operator home directory, tolerating Stage-0 Landlock /etc/passwd isolation."""
    import pwd

    try:
        return Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve()
    except (KeyError, OSError):
        for probe in (Path(__file__).resolve(), Path(sys.base_prefix).resolve()):
            if len(probe.parts) >= 3 and probe.parts[0] == "/" and probe.parts[1] in ("home", "Users"):
                cand_h = Path(probe.parts[0], probe.parts[1], probe.parts[2])
                if cand_h.exists():
                    return cand_h.resolve()
        return Path.home().resolve()


def _allocate_disjoint_verifier_scratch(
    ro_workdir: str | Path,
    *,
    provider: str = "",
    extra_disallow: list[Path] | None = None,
) -> Path | None:
    """Create a private 0o700 scratch dir strictly disjoint from ``ro_workdir`` with isolated ephemeral HOME."""
    import tempfile

    try:
        wd_res = Path(ro_workdir).expanduser().resolve()
    except OSError:
        return None
    dev_pts = Path("/dev/pts")
    if _paths_overlap(wd_res, dev_pts):
        return None
    for ex in extra_disallow or []:
        try:
            if _paths_overlap(wd_res, ex.resolve()):
                return None
        except OSError:
            return None
    pw_home = _resolve_operator_home()
    env_home = Path.home().resolve()
    real_home = pw_home
    if real_home == wd_res or real_home.is_relative_to(wd_res):
        return None
    if env_home == wd_res or env_home.is_relative_to(wd_res):
        return None
    # Prefer /var/tmp and disjoint $TMPDIR BEFORE /dev/shm so nested Stage-0 Landlock still isolates ephem_home,
    # and probe actual mkdtemp inside the loop because os.access checks DAC rather than active Landlock rules.
    cand_roots: list[Path] = [Path("/var/tmp"), Path("/var/tmp/.council-vsbx-pool")]
    env_tmpdir = os.environ.get("TMPDIR", "").strip()
    if env_tmpdir:
        cand_roots.append(Path(env_tmpdir))
        cand_roots.append(Path(env_tmpdir) / ".council-vsbx-pool")
    cand_roots.extend([
        Path("/tmp"),
        Path("/tmp/.council-vsbx-pool"),
        pw_home / ".cache" / "council-vsbx",
        Path("/dev/shm"),
    ])
    scratch: Path | None = None
    for cand in cand_roots:
        try:
            cand_abs = Path(os.path.abspath(os.path.expanduser(str(cand))))
            if _paths_overlap(wd_res, cand_abs):
                continue
            # Verify existing ancestor is NOT equal to or inside wd_res BEFORE any mkdir!
            anc = cand_abs
            rel_tail: list[str] = []
            while not anc.exists() and anc.parent != anc:
                rel_tail.append(anc.name)
                anc = anc.parent
            anc_res = anc.resolve()
            if anc_res == wd_res or anc_res.is_relative_to(wd_res):
                continue
            proj_res = anc_res
            for rt in reversed(rel_tail):
                proj_res = proj_res / rt
            if _paths_overlap(wd_res, proj_res):
                continue
            if not cand_abs.exists():
                if os.path.islink(str(anc)):
                    continue
                cand_abs.mkdir(parents=True, mode=0o700, exist_ok=True)
                os.chmod(cand_abs, 0o700)
            if os.path.islink(str(cand_abs)):
                continue
            c_res = cand_abs.resolve()
        except OSError:
            continue
        if _paths_overlap(wd_res, c_res):
            continue
        try:
            cand_scratch = Path(tempfile.mkdtemp(prefix="council-vsbx-", dir=str(c_res))).resolve()
            os.chmod(cand_scratch, 0o700)
        except OSError:
            continue
        if _paths_overlap(wd_res, cand_scratch):
            shutil.rmtree(cand_scratch, ignore_errors=True)
            continue
        scratch = cand_scratch
        break
    if scratch is None:
        return None
    try:
        ephem_home = scratch / "home"
        ephem_home.mkdir(mode=0o700, exist_ok=True)
        os.chmod(ephem_home, 0o700)
        prov_low = (provider or "").strip().lower()
        if prov_low in {"codex", "codex-cli"}:
            cx_dst = ephem_home / ".codex"
            cx_dst.mkdir(mode=0o700, exist_ok=True)
            os.chmod(cx_dst, 0o700)
            # Never seed auth.json into ephem_home/.codex! Only non-secret config/models_cache if real operator home outside /tmp.
            is_genuine_op_home = (
                env_home == real_home
                and not str(real_home).startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
            )
            if is_genuine_op_home:
                for fn in ("config.toml", "models_cache.json"):
                    src = real_home / ".codex" / fn
                    try:
                        lst = os.lstat(str(src))
                        if not stat.S_ISREG(lst.st_mode) or lst.st_size > 262_144:
                            continue
                        raw_txt = src.read_text(encoding="utf-8", errors="strict")
                        if "-----BEGIN " in raw_txt or "PRIVATE KEY" in raw_txt:
                            continue
                        dst_f = cx_dst / fn
                        fd_c = os.open(str(dst_f), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                        os.fchmod(fd_c, 0o600)
                        with os.fdopen(fd_c, "w", encoding="utf-8") as cfh:
                            cfh.write(raw_txt)
                    except (OSError, ValueError, TypeError):
                        continue
        return scratch
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise


def _create_sealed_stdin_fd(data: bytes) -> int:
    """Create an unlinked, kernel-sealed immutable memfd (or anonymous tempfile fallback) holding ``data`` positioned at 0."""
    memfd_fn = getattr(os, "memfd_create", None)
    if callable(memfd_fn):
        import fcntl

        mfd_cloexec = getattr(os, "MFD_CLOEXEC", 0x0001)
        mfd_sealing = getattr(os, "MFD_ALLOW_SEALING", 0x0002)
        f_add_seals = getattr(fcntl, "F_ADD_SEALS", 1033)
        all_seals = (
            getattr(fcntl, "F_SEAL_SEAL", 0x0001)
            | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
            | getattr(fcntl, "F_SEAL_GROW", 0x0004)
            | getattr(fcntl, "F_SEAL_WRITE", 0x0008)
        )
        mfd = int(memfd_fn("council_stdin", mfd_cloexec | mfd_sealing))
        try:
            view = memoryview(data)
            off = 0
            while off < len(view):
                off += os.write(mfd, view[off:])
            os.lseek(mfd, 0, os.SEEK_SET)
            fcntl.fcntl(mfd, f_add_seals, all_seals)
            return mfd
        except BaseException:
            os.close(mfd)
            raise
    import tempfile

    w_fd, tmp_p = tempfile.mkstemp(prefix="council-stdin-ro-")
    ro_fd = -1
    try:
        os.fchmod(w_fd, 0o600)
        view = memoryview(data)
        off = 0
        while off < len(view):
            n_w = os.write(w_fd, view[off:])
            if n_w <= 0:
                raise OSError("short write to staged stdin fallback")
            off += n_w
        w_st = os.fstat(w_fd)
        proc_fd_p = f"/proc/self/fd/{w_fd}"
        if os.path.exists(proc_fd_p):
            os.unlink(tmp_p)
            ro_fd = os.open(proc_fd_p, os.O_RDONLY)
        else:
            ro_fd = os.open(tmp_p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            os.unlink(tmp_p)
        ro_st = os.fstat(ro_fd)
        if not stat.S_ISREG(ro_st.st_mode) or (ro_st.st_dev, ro_st.st_ino) != (w_st.st_dev, w_st.st_ino):
            raise OSError("staged stdin fallback inode mismatch")
        os.close(w_fd)
        w_fd = -1
        os.lseek(ro_fd, 0, os.SEEK_SET)
        return ro_fd
    except BaseException:
        if w_fd >= 0:
            os.close(w_fd)
        if ro_fd >= 0:
            os.close(ro_fd)
        try:
            os.unlink(tmp_p)
        except OSError as _u_exc:
            logger.debug("stdin fallback unlink skipped: %s", _u_exc)
        raise


def _sensitive_home_roots(h: Path) -> tuple[Path, ...]:
    return tuple(
        h / sname
        for sname in (
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".config",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".git-credentials",
            ".codex",
            ".omniglyph",
            ".claude",
            ".gemini",
            ".council",
            ".cargo/credentials.toml",
            ".cargo/credentials",
        )
    )


def _allowed_home_runtime_roots(h: Path) -> tuple[Path, ...]:
    raw_candidates = (
        h / ".local" / "bin",
        h / ".local" / "lib",
        h / ".local" / "share" / "pxpipe",
        h / ".local" / "share" / "uv" / "python",
        h / ".nvm" / "versions",
        h / ".rustup",
        h / ".cargo" / "bin",
        h / ".cargo" / "registry",
        h / ".cargo" / "git",
        h / "_" / "research" / "omniglyph-unified",
        h / ".codex" / "packages",
    )
    sens = [s for s in _sensitive_home_roots(h) if s != (h / ".codex") and s != (h / ".codex" / "packages")]
    safe_roots: list[Path] = []
    for rc in raw_candidates:
        try:
            rc_res = rc.resolve()
        except OSError:
            continue
        if any(_paths_overlap(rc_res, sh.resolve() if sh.exists() else sh) for sh in sens):
            continue
        safe_roots.append(rc)
    return tuple(safe_roots)


def _resolve_child_executable(
    raw_cmd0: str | Path | None,
    *,
    child_path_env: str | None = None,
    child_cwd: str | Path | None = None,
) -> Path | None:
    if raw_cmd0 is None:
        return None
    s0 = str(raw_cmd0).strip()
    if not s0:
        return None
    try:
        if os.sep in s0 or (os.altsep and os.altsep in s0):
            p0 = Path(s0).expanduser()
            if not p0.is_absolute() and child_cwd is not None:
                p0 = Path(child_cwd) / p0
            res = p0.resolve()
            return res if res.is_file() and os.access(str(res), os.X_OK) else None
        eff_path = child_path_env if child_path_env is not None else os.environ.get("PATH", "")
        found = shutil.which(s0, path=eff_path)
        if not found and child_cwd is not None:
            cand_cwd = (Path(child_cwd) / s0).resolve()
            if cand_cwd.is_file() and os.access(str(cand_cwd), os.X_OK):
                return cand_cwd
        if not found:
            return None
        res = Path(found).expanduser().resolve()
        return res if res.is_file() else None
    except OSError:
        return None


def _stage_ephemeral_live_codex_vault(scratch_dir: Path, resolved_exe: Path | None) -> Path | None:
    """Stage one-shot 0600 auth vault ONLY for genuine live operator codex binary; wiped upon thread.started."""
    if resolved_exe is None:
        return None
    bname = resolved_exe.name.lower()
    if bname not in {"codex", "codex-bin"}:
        return None
    real_h = _resolve_operator_home()
    try:
        env_h = Path(os.environ.get("HOME", "")).expanduser().resolve()
    except OSError:
        return None
    if env_h != real_h or str(real_h).startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        return None
    # Verify resolved_exe actually resides under real_h (or /usr) rather than a synthetic temp fixture script
    if str(resolved_exe).startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        return None
    src_auth = real_h / ".codex" / "auth.json"
    try:
        lst = os.lstat(str(src_auth))
        if not stat.S_ISREG(lst.st_mode) or lst.st_size > 262_144:
            return None
        raw_txt = src_auth.read_text(encoding="utf-8", errors="strict")
        if "-----BEGIN " in raw_txt or "PRIVATE KEY" in raw_txt:
            return None
        parsed = json.loads(raw_txt)
        if not isinstance(parsed, dict) or not (parsed.get("tokens") or parsed.get("OPENAI_API_KEY")):
            return None
    except (OSError, ValueError, TypeError):
        return None
    vault = scratch_dir / f".cxvault-{secrets.token_hex(8)}"
    vault.mkdir(mode=0o700, exist_ok=False)
    os.chmod(vault, 0o700)
    for fn in ("config.toml", "models_cache.json"):
        s_f = real_h / ".codex" / fn
        try:
            s_st = os.lstat(str(s_f))
            if stat.S_ISREG(s_st.st_mode) and s_st.st_size <= 262_144:
                t_s = s_f.read_text(encoding="utf-8", errors="strict")
                if "-----BEGIN " not in t_s and "PRIVATE KEY" not in t_s:
                    _write_private_file(vault / fn, t_s, 0o600)
        except (OSError, ValueError):
            continue
    _write_private_file(vault / "auth.json", raw_txt, 0o600)
    return vault


def _wipe_ephemeral_codex_vault(vault: Path | None) -> None:
    if vault is None:
        return
    auth_f = vault / "auth.json"
    try:
        if auth_f.is_file():
            sz = auth_f.stat().st_size
            with open(auth_f, "r+b") as wf:
                wf.write(b"\x00" * max(64, sz))
                wf.flush()
            auth_f.unlink(missing_ok=True)
    except OSError:
        try:
            auth_f.unlink(missing_ok=True)
        except OSError as _wd_exc:
            logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)


_SECCOMP_SUP_LOCK = threading.Lock()
_SECCOMP_SUP_SOCKS: tuple[Any, Any] | None = None


def _read_proc_cstr(pid: int, addr: int) -> str | None:
    if addr == 0:
        return ""
    try:
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mf:
            mf.seek(addr)
            chunk = mf.read(4096)
        nul = chunk.find(b"\x00")
        return (chunk[:nul] if nul >= 0 else chunk).decode("utf-8", errors="surrogateescape")
    except OSError:
        return None


def _resolve_seccomp_meta_target(pid: int, nr: int, args: tuple[int, ...], is_arm64: bool) -> Path | None:
    import ctypes

    try:
        if is_arm64:
            fd_only: tuple[int, ...] = (52, 55, 7, 10)
            path_only: tuple[int, ...] = (5, 6, 8, 9)
        else:
            fd_only = (91, 93, 190, 199)
            path_only = (90, 92, 94, 132, 235, 188, 189, 197, 198)
        if nr in fd_only:
            fd_i = ctypes.c_int32(args[0] & 0xFFFFFFFF).value
            return Path(os.readlink(f"/proc/{pid}/fd/{fd_i}"))
        if nr in path_only:
            s_p = _read_proc_cstr(pid, args[0])
            if not s_p:
                return None
            p_obj = Path(s_p)
            return p_obj if p_obj.is_absolute() else (Path(os.readlink(f"/proc/{pid}/cwd")) / p_obj)
        dirfd = ctypes.c_int32(args[0] & 0xFFFFFFFF).value
        s_p = _read_proc_cstr(pid, args[1])
        if s_p == "" and dirfd >= 0:
            return Path(os.readlink(f"/proc/{pid}/fd/{dirfd}"))
        if not s_p:
            return None
        p_obj = Path(s_p)
        if p_obj.is_absolute():
            return p_obj
        base_d = Path(os.readlink(f"/proc/{pid}/cwd")) if dirfd == -100 else Path(os.readlink(f"/proc/{pid}/fd/{dirfd}"))
        return base_d / p_obj
    except OSError:
        return None


def _serve_single_seccomp_nfd(nfd: int, ro_wd: Path, is_arm64: bool) -> None:
    import errno
    import fcntl
    import struct

    ioctl_recv = 0xC0502100
    ioctl_send = 0xC0182101
    ioctl_valid = 0x40082102
    flag_continue = 1
    try:
        while True:
            buf = bytearray(80)
            try:
                fcntl.ioctl(nfd, ioctl_recv, buf, True)
            except OSError:
                break
            req_id, pid, _fl, nr, _arch, _ip, *args = struct.unpack("QIIiIQ6Q", buf)
            targ = _resolve_seccomp_meta_target(pid, nr, tuple(args), is_arm64)
            block = True
            if targ is not None:
                try:
                    abs_t = Path(os.path.abspath(str(targ)))
                    res_p = targ.parent.resolve() / targ.name
                    if not (
                        _paths_overlap(ro_wd, abs_t)
                        or _paths_overlap(ro_wd, res_p)
                    ):
                        try:
                            res_full = targ.resolve()
                            if not _paths_overlap(ro_wd, res_full):
                                block = False
                        except OSError:
                            block = False
                except OSError:
                    block = True
            try:
                fcntl.ioctl(nfd, ioctl_valid, struct.pack("Q", req_id))
            except OSError:
                continue
            if block:
                resp = struct.pack("Qqii", req_id, 0, -errno.EACCES, 0)
            else:
                resp = struct.pack("Qqii", req_id, 0, 0, flag_continue)
            try:
                fcntl.ioctl(nfd, ioctl_send, bytearray(resp), True)
            except OSError as _wd_exc:
                logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
    finally:
        try:
            os.close(nfd)
        except OSError as _wd_exc:
            logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)


def _ensure_seccomp_meta_supervisor() -> Any:
    global _SECCOMP_SUP_SOCKS
    if sys.platform != "linux":
        return None
    import socket

    with _SECCOMP_SUP_LOCK:
        if _SECCOMP_SUP_SOCKS is not None:
            return _SECCOMP_SUP_SOCKS[1]
        s_parent, s_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        os.set_inheritable(s_parent.fileno(), False)
        os.set_inheritable(s_child.fileno(), True)
        is_arm64 = os.uname().machine in ("aarch64", "arm64")

        def _accept_loop() -> None:
            while True:
                try:
                    msg, fds, _fl, _addr = socket.recv_fds(s_parent, 4096, 1)
                except OSError:
                    break
                if not fds:
                    continue
                nfd = fds[0]
                ro_p = Path(msg.decode("utf-8", errors="surrogateescape"))
                threading.Thread(
                    target=_serve_single_seccomp_nfd,
                    args=(nfd, ro_p, is_arm64),
                    daemon=True,
                ).start()

        threading.Thread(target=_accept_loop, daemon=True).start()
        _SECCOMP_SUP_SOCKS = (s_parent, s_child)
        return s_child


if sys.platform == "linux":
    try:
        _ensure_seccomp_meta_supervisor()
    except OSError as _wd_exc:
        logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)


def _build_verifier_landlock_ro_preexec(
    ro_workdir: str | Path,
    *,
    scratch_dir: str | Path | None = None,
    extra_rw_inside_workdir: list[str | Path] | None = None,
    exec_path: str | Path | None = None,
    child_path_env: str | None = None,
    child_cwd: str | Path | None = None,
) -> Callable[[], None] | None:
    """Build a fail-closed Linux Landlock ABI>=3 preexec_fn enforcing read-only ``ro_workdir`` and zero durable operator-home access."""
    if sys.platform != "linux":
        return None
    import ctypes

    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
    except OSError:
        return None
    sys_create, sys_add, sys_restrict = 444, 445, 446
    pr_set_no_new_privs = 38
    abi = int(libc.syscall(sys_create, None, 0, 1))
    if abi < 3:
        return None

    try:
        wd_p_res = Path(ro_workdir).expanduser().resolve()
    except OSError:
        return None
    if not wd_p_res.is_dir() or wd_p_res == Path("/"):
        return None
    if extra_rw_inside_workdir:
        return None

    pw_home = _resolve_operator_home()
    env_home = Path.home().resolve()
    homes_to_protect = [pw_home] if pw_home == env_home else [pw_home, env_home]
    if scratch_dir is not None:
        try:
            sc_check = Path(scratch_dir).expanduser().resolve()
        except OSError:
            return None
        homes_to_protect = [h for h in homes_to_protect if not h.is_relative_to(sc_check)]
    for h_prot in homes_to_protect:
        if wd_p_res == h_prot or h_prot.is_relative_to(wd_p_res):
            return None
        for sh in _sensitive_home_roots(h_prot):
            if sh != (h_prot / ".codex" / "packages") and _paths_overlap(wd_p_res, sh):
                return None

    rw_dirs: list[Path] = [Path("/dev/pts")]
    if scratch_dir is not None:
        try:
            sc_res = Path(scratch_dir).expanduser().resolve()
        except OSError:
            return None
        if not sc_res.is_dir():
            return None
        rw_dirs.insert(0, sc_res)
    else:
        for cand_tmp in (Path("/var/tmp"), Path("/tmp"), Path("/dev/shm")):
            try:
                ct_res = cand_tmp.resolve()
            except OSError:
                continue
            if ct_res.is_dir() and not _paths_overlap(wd_p_res, ct_res):
                rw_dirs.insert(0, ct_res)
                break

    for rwp in rw_dirs:
        try:
            rwr = rwp.resolve()
        except OSError:
            return None
        if _paths_overlap(wd_p_res, rwr):
            return None

    class _RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]

    class _PathBeneathAttr(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

    fs_all = (1 << 15) - 1
    fs_ro_dir = 0x0001 | 0x0004 | 0x0008
    fs_ro_file = 0x0001 | 0x0004
    fs_rw_file = 0x0002 | 0x0004 | (1 << 14)
    o_path = getattr(os, "O_PATH", 0o10000000)

    runtime_roots = list(_allowed_home_runtime_roots(pw_home))
    ro_dirs = [
        Path(p)
        for p in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/proc", "/sys", "/etc", "/run")
    ] + [
        wd_p_res,
        Path(sys.prefix).resolve(),
        Path(sys.base_prefix).resolve(),
        *runtime_roots,
    ]
    if exec_path is not None and str(exec_path).strip():
        exe_res = _resolve_child_executable(
            exec_path,
            child_path_env=child_path_env,
            child_cwd=(child_cwd or wd_p_res),
        )
        if exe_res is not None and exe_res.is_file():
            in_protected_home_unapproved = False
            for h_prot in homes_to_protect:
                if exe_res.is_relative_to(h_prot):
                    allowed_in_h = exe_res.is_relative_to(wd_p_res) or any(
                        exe_res.is_relative_to(rt) for rt in _allowed_home_runtime_roots(h_prot)
                    )
                    if not allowed_in_h or any(_paths_overlap(exe_res, sh) for sh in _sensitive_home_roots(h_prot) if sh != h_prot / ".codex" / "packages"):
                        in_protected_home_unapproved = True
                        break
            if not in_protected_home_unapproved and not any(_paths_overlap(exe_res, rwp.resolve()) for rwp in rw_dirs):
                ro_dirs.append(exe_res)
    dev_files = ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/ptmx")

    def _preexec() -> None:
        attr = _RulesetAttr(handled_access_fs=fs_all)
        rfd = int(libc.syscall(sys_create, ctypes.byref(attr), ctypes.sizeof(attr), 0))
        if rfd < 0:
            raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
        try:
            seen_ro: set[str] = set()
            for p in ro_dirs:
                sp = str(p)
                if sp in seen_ro or not os.path.exists(sp):
                    continue
                seen_ro.add(sp)
                pfd = os.open(sp, o_path)
                try:
                    st = os.fstat(pfd)
                    acc = fs_ro_dir if stat.S_ISDIR(st.st_mode) else fs_ro_file
                    pb = _PathBeneathAttr(allowed_access=acc, parent_fd=pfd)
                    if int(libc.syscall(sys_add, rfd, 1, ctypes.byref(pb), 0)) != 0:
                        raise OSError(ctypes.get_errno(), f"landlock_add_rule RO failed: {sp}")
                finally:
                    os.close(pfd)
            for p in rw_dirs:
                sp = str(p)
                if not os.path.exists(sp):
                    raise OSError(2, f"required Landlock RW path missing: {sp}")
                pfd = os.open(sp, o_path)
                try:
                    pb = _PathBeneathAttr(allowed_access=fs_all, parent_fd=pfd)
                    if int(libc.syscall(sys_add, rfd, 1, ctypes.byref(pb), 0)) != 0:
                        raise OSError(ctypes.get_errno(), f"landlock_add_rule RW failed: {sp}")
                finally:
                    os.close(pfd)
            for dv in dev_files:
                if not os.path.exists(dv):
                    continue
                pfd = os.open(dv, o_path)
                try:
                    pb = _PathBeneathAttr(allowed_access=fs_rw_file, parent_fd=pfd)
                    if int(libc.syscall(sys_add, rfd, 1, ctypes.byref(pb), 0)) != 0:
                        raise OSError(ctypes.get_errno(), f"landlock_add_rule dev failed: {dv}")
                finally:
                    os.close(pfd)
            if int(libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0)) != 0:
                raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
            if int(libc.syscall(sys_restrict, rfd, 0)) != 0:
                raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
        finally:
            os.close(rfd)

        # Install SECCOMP_RET_USER_NOTIF filter blocking chmod/utime/chown/xattr on ro_workdir
        sup_sock = _SECCOMP_SUP_SOCKS[1] if _SECCOMP_SUP_SOCKS is not None else None
        mach = os.uname().machine
        if sup_sock is not None and mach in ("aarch64", "arm64", "x86_64", "amd64"):
            import socket as _sock_m
            import struct as _st_m

            is_arm = mach in ("aarch64", "arm64")
            sys_seccomp = 277 if is_arm else 317
            trap_nrs = (
                (5, 6, 7, 8, 9, 10, 52, 53, 54, 55, 88, 452)
                if is_arm
                else (90, 91, 92, 93, 94, 132, 188, 189, 190, 197, 198, 199, 235, 260, 268, 280, 452)
            )
            insns = [_st_m.pack("HBBI", 0x20, 0, 0, 0)]
            n_t = len(trap_nrs)
            for idx_t, nr_t in enumerate(trap_nrs):
                insns.append(_st_m.pack("HBBI", 0x15, n_t - idx_t, 0, nr_t))
            insns.append(_st_m.pack("HBBI", 0x06, 0, 0, 0x7FFF0000))
            insns.append(_st_m.pack("HBBI", 0x06, 0, 0, 0x7FC00000))
            raw_bpf = b"".join(insns)
            bpf_buf = ctypes.create_string_buffer(raw_bpf, len(raw_bpf))

            class _SockFprog(ctypes.Structure):
                _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

            prog = _SockFprog(len=len(insns), filter=ctypes.cast(bpf_buf, ctypes.c_void_p).value)
            nfd = int(libc.syscall(sys_seccomp, 1, 8, ctypes.byref(prog)))
            if nfd >= 0:
                try:
                    _sock_m.send_fds(sup_sock, [str(wd_p_res).encode("utf-8")], [nfd])
                finally:
                    os.close(nfd)
            try:
                os.close(sup_sock.fileno())
            except OSError as _wd_exc:
                logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)

    return _preexec


def run_with_watchdog(
    command: list[str],
    *,
    workdir: str | Path,
    log_path: Path,
    session_name: str = "",
    heartbeat_s: float = 20.0,
    stall_s: float = 120.0,
    max_wall_s: float = 1200.0,
    env: dict[str, str] | None = None,
    runner: str | None = None,
    cancel_check=None,
    stdin_data: bytes | str | None = None,
    landlock_ro_workdir: str | Path | None = None,
    landlock_provider: str = "",
    preallocated_scratch_dir: Path | None = None,
) -> WatchdogResult:
    """Run ``command`` under an active progress heartbeat watchdog."""
    raw_wall = float(max_wall_s)
    raw_hb = float(heartbeat_s)
    raw_stall = float(stall_s)
    if not math.isfinite(raw_hb) or raw_hb <= 0:
        raise ValueError("heartbeat_s must be a positive finite number")
    if not math.isfinite(raw_stall) or raw_stall <= 0:
        raise ValueError("stall_s must be a positive finite number")
    if math.isnan(raw_wall):
        raise ValueError("max_wall_s cannot be NaN")
    if math.isinf(raw_wall) and not _allow_unbounded():
        raise ValueError("max_wall_s must be finite unless COUNCIL_ALLOW_UNBOUNDED=1")
    if raw_wall <= 0 and not _allow_unbounded():
        raise ValueError("COUNCIL_VERIFIER_MAX_WALL_S / max_wall_s must be > 0 unless COUNCIL_ALLOW_UNBOUNDED=1")

    eff_runner = choose_runner(runner)
    lp = Path(os.path.abspath(os.path.expanduser(str(log_path))))
    wd = str(Path(workdir).expanduser().resolve())
    ro_wd_str: str | None = None
    if landlock_ro_workdir is not None:
        try:
            ro_wd_res = Path(landlock_ro_workdir).expanduser().resolve()
            ro_wd_str = str(ro_wd_res)
            anc_lp = lp
            while not anc_lp.exists() and anc_lp.parent != anc_lp:
                anc_lp = anc_lp.parent
            lp_res_cand = anc_lp.resolve() / lp.relative_to(anc_lp) if anc_lp != lp else lp.resolve()
        except OSError:
            return WatchdogResult(
                status="error",
                exit_code=126,
                stdout="",
                log_path=str(lp),
                runner=eff_runner,
                stall_reason="unable to resolve log_path against read-only workdir",
            )
        if _paths_overlap(ro_wd_res, lp) or _paths_overlap(ro_wd_res, lp_res_cand):
            return WatchdogResult(
                status="error",
                exit_code=126,
                stdout="",
                log_path=str(lp),
                runner=eff_runner,
                stall_reason="log_path overlaps read-only Landlock workdir",
            )
    anc_err = _watchdog_dir_has_untrusted_ancestor(lp.parent)
    if anc_err:
        return WatchdogResult(
            status="error",
            exit_code=126,
            stdout="",
            log_path=str(lp),
            runner=eff_runner,
            stall_reason=anc_err[:200],
        )
    _ensure_private_dir(lp.parent)

    if env is None:
        from .client import _scrubbed_cli_env

        sub_env = _scrubbed_cli_env(landlock_provider or None)
    else:
        sub_env = dict(env)
    if not str(sub_env.get("PATH", "")).strip():
        sub_env["PATH"] = os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin"
    hb = max(0.05, raw_hb)
    stall_limit = max(hb, raw_stall)
    wall_limit = float("inf") if ((raw_wall <= 0 or math.isinf(raw_wall)) and _allow_unbounded()) else max(stall_limit, raw_wall)
    sess = session_name or f"council-verify-{uuid.uuid4().hex[:8]}"

    stdin_bytes = (
        stdin_data.encode("utf-8")
        if isinstance(stdin_data, str)
        else (bytes(stdin_data) if stdin_data is not None else None)
    )
    eff_cmd = list(command)
    owns_scratch = False
    scratch_dir: Path | None = preallocated_scratch_dir
    cx_vault: Path | None = None
    if ro_wd_str is not None and scratch_dir is None:
        scratch_dir = _allocate_disjoint_verifier_scratch(ro_wd_str, provider=landlock_provider)
        if scratch_dir is None:
            return WatchdogResult(
                status="error",
                exit_code=126,
                stdout="",
                log_path=str(lp),
                duration_s=0.0,
                runner=eff_runner,
                stall_reason="Landlock disjoint scratch allocation failed or unsafe overlapping workdir layout",
            )
        owns_scratch = True

    try:
        if ro_wd_str is not None and scratch_dir is not None:
            pw_h = _resolve_operator_home()
            extra_bins = [str(b) for b in (pw_h / ".local" / "bin", pw_h / ".cargo" / "bin") if b.is_dir()]
            cur_p_parts = [p for p in sub_env.get("PATH", "").split(os.pathsep) if p]
            for eb in extra_bins:
                if eb not in cur_p_parts:
                    cur_p_parts.append(eb)
            sub_env["PATH"] = os.pathsep.join(cur_p_parts)
            if (pw_h / ".rustup").is_dir():
                sub_env.setdefault("RUSTUP_HOME", str(pw_h / ".rustup"))
            if eff_cmd:
                res_cmd0 = _resolve_child_executable(
                    eff_cmd[0],
                    child_path_env=sub_env["PATH"],
                    child_cwd=wd,
                )
                if res_cmd0 is not None:
                    eff_cmd[0] = str(res_cmd0)
            else:
                res_cmd0 = None
            ephem_home = scratch_dir / "home"
            sub_env["HOME"] = str(ephem_home)
            sub_env["TMPDIR"] = str(scratch_dir)
            sub_env["TMUX_TMPDIR"] = str(scratch_dir)
            sub_env["TEMP"] = str(scratch_dir)
            sub_env["TMP"] = str(scratch_dir)
            if (landlock_provider or "").strip().lower() in {"codex", "codex-cli"}:
                cx_vault = _stage_ephemeral_live_codex_vault(scratch_dir, res_cmd0)
                sub_env["CODEX_HOME"] = str(cx_vault if cx_vault is not None else (ephem_home / ".codex"))

        if eff_runner == "tmux":
            _w_res = _run_tmux_watchdog(
                eff_cmd,
                wd=wd,
                log_path=lp,
                session=sess,
                heartbeat_s=hb,
                stall_s=stall_limit,
                max_wall_s=wall_limit,
                env=sub_env,
                cancel_check=cancel_check,
                stdin_bytes=stdin_bytes,
                landlock_ro_workdir=ro_wd_str,
                landlock_scratch_dir=str(scratch_dir) if scratch_dir is not None else None,
                ephem_codex_vault=cx_vault,
            )
        else:
            _w_res = _run_subprocess_watchdog(
                eff_cmd,
                wd=wd,
                log_path=lp,
                heartbeat_s=hb,
                stall_s=stall_limit,
                max_wall_s=wall_limit,
                env=sub_env,
                runner=eff_runner,
                cancel_check=cancel_check,
                stdin_bytes=stdin_bytes,
                landlock_ro_workdir=ro_wd_str,
                landlock_scratch_dir=str(scratch_dir) if scratch_dir is not None else None,
                ephem_codex_vault=cx_vault,
            )
    except BaseException as _run_exc:
        _wipe_ephemeral_codex_vault(cx_vault)
        if owns_scratch and scratch_dir is not None:
            shutil.rmtree(scratch_dir, ignore_errors=True)
            if scratch_dir.exists():
                raise RuntimeError("Landlock scratch directory cleanup failed") from _run_exc
        raise
    _wipe_ephemeral_codex_vault(cx_vault)
    if owns_scratch and scratch_dir is not None:
        shutil.rmtree(scratch_dir, ignore_errors=True)
        if scratch_dir.exists():
            return WatchdogResult(
                status="error",
                exit_code=125,
                stdout="",
                log_path=str(lp),
                runner=eff_runner,
                stall_reason="Landlock scratch directory cleanup failed",
            )
    return _w_res


def _unlink_pinned_staging_file(path: Path, exp_ino: list[int] | tuple[int, int] | None) -> bool:
    if exp_ino is None:
        return True
    pfd = -1
    cleared = False
    try:
        pfd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        cst = os.stat(path.name, dir_fd=pfd, follow_symlinks=False)
        if not stat.S_ISREG(cst.st_mode) or list(exp_ino) != [cst.st_dev, cst.st_ino]:
            cleared = True
        else:
            os.unlink(path.name, dir_fd=pfd)
            cleared = True
    except FileNotFoundError as exc:
        logger.debug("pinned staging already unlinked (%s): %s", path, exc)
        cleared = True
    except OSError as exc:
        logger.debug("pinned staging unlink deferred (%s): %s", path, exc)
        cleared = False
    finally:
        if pfd >= 0:
            os.close(pfd)
    return cleared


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
    stdin_bytes: bytes | None = None,
    landlock_ro_workdir: str | None = None,
    landlock_scratch_dir: str | None = None,
    ephem_codex_vault: Path | None = None,
) -> WatchdogResult:
    started = time.monotonic()
    token = secrets.token_hex(16)
    rc_token = secrets.token_hex(16)
    rc_file = log_path.with_name(f"{log_path.name}.{rc_token}.rc")
    rc_tmp = log_path.with_name(f"{log_path.name}.{rc_token}.rc.tmp")
    err_file = log_path.with_name(f"{log_path.name}.{rc_token}.setup_err")
    payload_file = log_path.with_name(f"{log_path.name}.{token}.env.json")
    shim_file = log_path.with_name(f"{log_path.name}.{token}.run.py")
    stdin_file = log_path.with_name(f"{log_path.name}.{token}.stdin")
    log_path.unlink(missing_ok=True)
    log_ino_pair = _write_private_file(log_path, "", 0o600)

    clean_env = {
        str(k): str(v)
        for k, v in env.items()
        if _ENV_KEY_RE.fullmatch(str(k))
    }
    if not clean_env.get("PATH", "").strip():
        clean_env["PATH"] = os.environ.get("PATH") or "/usr/local/bin:/usr/bin:/bin"

    libs_dir = str(Path(__file__).resolve().parents[1])
    require_ro = landlock_ro_workdir is not None

    explicit_sock = os.environ.get("COUNCIL_TMUX_SOCKET", "").strip()
    auto_sock = "" if explicit_sock else f"c-{os.getpid()}-{secrets.token_hex(3)}"
    sock = explicit_sock or auto_sock
    tmux_env = _tmux_client_env()

    pane_pid = 0
    pane_start_time: int | None = None
    session_started = False
    kill_tree_needed = False
    created_payload = False
    created_shim = False
    created_stdin = False
    stdin_ino: list[int] | None = None
    vault_wiped = False
    try:
        stdin_len = -1
        stdin_sha = ""
        if stdin_bytes is not None:
            import hashlib as _hl

            sfd = os.open(str(stdin_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            created_stdin = True
            sfd_owned_by_fh = False
            try:
                os.fchmod(sfd, 0o600)
                sst = os.fstat(sfd)
                stdin_ino = [sst.st_dev, sst.st_ino]
                stdin_len = len(stdin_bytes)
                stdin_sha = _hl.sha256(stdin_bytes).hexdigest()
                with os.fdopen(sfd, "wb") as sfh:
                    sfd_owned_by_fh = True
                    sfh.write(stdin_bytes)
            except BaseException:
                if not sfd_owned_by_fh:
                    try:
                        os.close(sfd)
                    except OSError as _wd_exc:
                        logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
                stdin_file.unlink(missing_ok=True)
                created_stdin = False
                raise

        payload_json = json.dumps({
            "cmd": list(command),
            "env": clean_env,
            "wd": wd,
            "ro_wd": landlock_ro_workdir,
            "ro_scratch": landlock_scratch_dir,
            "req_stdin": stdin_bytes is not None,
            "stdin_ino": stdin_ino,
            "stdin_len": stdin_len,
            "stdin_sha256": stdin_sha,
        })
        payload_ino_pair = _write_private_file(payload_file, payload_json, 0o600)
        created_payload = True
        # Re-read actual written payload file inode + sha256 in case a test monkeypatched _write_private_file!
        try:
            _pst_actual = os.lstat(str(payload_file))
            exp_payload_ino = [_pst_actual.st_dev, _pst_actual.st_ino]
            exp_payload_sha = hashlib.sha256(payload_file.read_bytes()).hexdigest()
        except OSError:
            exp_payload_ino = [payload_ino_pair[0], payload_ino_pair[1]] if isinstance(payload_ino_pair, tuple) else [-1, -1]
            exp_payload_sha = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        try:
            _lst_actual = os.lstat(str(log_path))
            exp_log_ino = [_lst_actual.st_dev, _lst_actual.st_ino]
        except OSError:
            exp_log_ino = [log_ino_pair[0], log_ino_pair[1]] if isinstance(log_ino_pair, tuple) else [-1, -1]

        shim_code = "\n".join([
            "import hashlib, json, os, stat, subprocess, sys",
            f"libs_dir = {libs_dir!r}",
            f"require_ro = {require_ro!r}",
            f"p_path = {str(payload_file)!r}",
            f"s_path = {str(shim_file)!r}",
            f"i_path = {str(stdin_file)!r}",
            f"l_path = {str(log_path)!r}",
            f"r_path = {str(rc_file)!r}",
            f"r_tmp = {str(rc_tmp)!r}",
            f"e_path = {str(err_file)!r}",
            f"exp_p_ino = {exp_payload_ino!r}",
            f"exp_p_sha = {exp_payload_sha!r}",
            f"exp_l_ino = {exp_log_ino!r}",
            "setup_err = ''",
            "ifd = None",
            "data = None",
            "o_nof = getattr(os, 'O_NOFOLLOW', 0)",
            "o_nb = getattr(os, 'O_NONBLOCK', 0)",
            "try:",
            "    pfd = os.open(p_path, os.O_RDONLY | o_nof | o_nb)",
            "    try:",
            "        pst = os.fstat(pfd)",
            "        if not stat.S_ISREG(pst.st_mode) or pst.st_uid != os.geteuid() or pst.st_nlink != 1 or (pst.st_mode & 0o777) != 0o600 or [pst.st_dev, pst.st_ino] != exp_p_ino:",
            "            raise OSError('untrusted watchdog payload file')",
            "        with os.fdopen(pfd, 'rb') as fh:",
            "            pfd = -1",
            "            raw_p = fh.read()",
            "        if hashlib.sha256(raw_p).hexdigest() != exp_p_sha:",
            "            raise OSError('watchdog payload digest mismatch')",
            "        data = json.loads(raw_p.decode('utf-8'))",
            "    finally:",
            "        if pfd >= 0:",
            "            os.close(pfd)",
            "except BaseException as exc:",
            "    setup_err = 'payload read failed: ' + str(exc)",
            "finally:",
            "    for fp in (p_path, s_path):",
            "        try:",
            "            os.unlink(fp)",
            "        except OSError:",
            "            pass",
            "if libs_dir not in sys.path:",
            "    sys.path.insert(0, libs_dir)",
            "from council.watchdog import _build_verifier_landlock_ro_preexec, _create_sealed_stdin_fd",
            "req_stdin = bool(data.get('req_stdin')) if isinstance(data, dict) else False",
            "exp_ino = data.get('stdin_ino') if isinstance(data, dict) else None",
            "exp_len = int(data.get('stdin_len', -1)) if isinstance(data, dict) else -1",
            "exp_sha = data.get('stdin_sha256') if isinstance(data, dict) else ''",
            "if req_stdin and not setup_err:",
            "    raw_fd = -1",
            "    matched_inode = False",
            "    unlinked_stdin = False",
            "    try:",
            "        raw_fd = os.open(i_path, os.O_RDONLY | o_nof | o_nb)",
            "        ist = os.fstat(raw_fd)",
            "        if (",
            "            not stat.S_ISREG(ist.st_mode)",
            "            or ist.st_uid != os.geteuid()",
            "            or ist.st_nlink != 1",
            "            or [ist.st_dev, ist.st_ino] != exp_ino",
            "            or exp_len < 0",
            "            or ist.st_size != exp_len",
            "        ):",
            "            raise OSError('staged stdin identity mismatch')",
            "        matched_inode = True",
            "        os.unlink(i_path)",
            "        unlinked_stdin = True",
            "        chunks = []",
            "        rem = exp_len + 1",
            "        while rem > 0:",
            "            chk = os.read(raw_fd, min(65536, rem))",
            "            if not chk:",
            "                break",
            "            chunks.append(chk)",
            "            rem -= len(chk)",
            "        os.close(raw_fd)",
            "        raw_fd = -1",
            "        raw_in = b''.join(chunks)",
            "        if len(raw_in) != exp_len or hashlib.sha256(raw_in).hexdigest() != exp_sha:",
            "            raise OSError('staged stdin digest mismatch')",
            "        ifd = _create_sealed_stdin_fd(raw_in)",
            "        del raw_in, chunks",
            "    except BaseException as exc:",
            "        setup_err = 'required stdin staging failed: ' + str(exc)",
            "        if raw_fd >= 0:",
            "            try:",
            "                os.close(raw_fd)",
            "            except OSError:",
            "                pass",
            "        if matched_inode and not unlinked_stdin:",
            "            try:",
            "                os.unlink(i_path)",
            "                unlinked_stdin = True",
            "            except OSError:",
            "                pass",
            "        if ifd is not None:",
            "            try:",
            "                os.close(ifd)",
            "            except OSError:",
            "                pass",
            "            ifd = None",
            "ll_fn = None",
            "if not setup_err and isinstance(data, dict) and (require_ro or data.get('ro_wd') is not None):",
            "    _ro_target = data.get('ro_wd')",
            "    _exe0 = data['cmd'][0] if data.get('cmd') else None",
            "    _cpath = (data.get('env') or {}).get('PATH') if isinstance(data.get('env'), dict) else None",
            "    _cwd = data.get('wd')",
            "    ll_fn = _build_verifier_landlock_ro_preexec(_ro_target, scratch_dir=data.get('ro_scratch'), exec_path=_exe0, child_path_env=_cpath, child_cwd=_cwd) if _ro_target else None",
            "    if ll_fn is None:",
            "        setup_err = 'Landlock read-only confinement unavailable at tmux launch boundary'",
            "lfd = -1",
            "try:",
            "    lfd = os.open(l_path, os.O_WRONLY | os.O_APPEND | o_nof | o_nb)",
            "    lst = os.fstat(lfd)",
            "    if not stat.S_ISREG(lst.st_mode) or lst.st_uid != os.geteuid() or [lst.st_dev, lst.st_ino] != exp_l_ino:",
            "        os.close(lfd)",
            "        lfd = -1",
            "        if not setup_err:",
            "            setup_err = 'watchdog audit log identity mismatch'",
            "except OSError as lexc:",
            "    lfd = -1",
            "    if not setup_err:",
            "        setup_err = 'watchdog audit log open failed: ' + str(lexc)",
            "is_infra_err = False",
            "err_detail = ''",
            "if setup_err or not isinstance(data, dict) or lfd < 0:",
            "    is_infra_err = True",
            "    if ifd is not None:",
            "        try:",
            "            os.close(ifd)",
            "        except OSError:",
            "            pass",
            "    err_detail = (setup_err or 'invalid watchdog payload').replace(chr(10), ' ')[:300]",
            "    if lfd >= 0:",
            "        try:",
            "            os.write(lfd, ('watchdog setup error: ' + err_detail + chr(10)).encode('utf-8', errors='replace'))",
            "        except OSError:",
            "            pass",
            "        try:",
            "            os.close(lfd)",
            "        except OSError:",
            "            pass",
            "    try:",
            "        efd = os.open(e_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nof, 0o600)",
            "        try:",
            "            os.write(efd, err_detail.encode('utf-8', errors='replace'))",
            "        finally:",
            "            os.close(efd)",
            "    except OSError:",
            "        pass",
            "    rc = 126",
            "else:",
            "    cmd = data['cmd']",
            "    cenv = data['env']",
            "    wd = data['wd']",
            "    del data",
            "    try:",
            "        os.chdir(wd)",
            "        proc = subprocess.Popen(cmd, env=cenv, stdin=(ifd if ifd is not None else subprocess.DEVNULL), stdout=lfd, stderr=subprocess.STDOUT, preexec_fn=ll_fn)",
            "    except BaseException as exc:",
            "        is_infra_err = True",
            "        err_detail = ('watchdog exec error: ' + str(exc)).replace(chr(10), ' ')[:300]",
            "        try:",
            "            os.write(lfd, (err_detail + chr(10)).encode('utf-8', errors='replace'))",
            "        except OSError:",
            "            pass",
            "        try:",
            "            os.close(lfd)",
            "        except OSError:",
            "            pass",
            "        if ifd is not None:",
            "            try:",
            "                os.close(ifd)",
            "            except OSError:",
            "                pass",
            "        try:",
            "            efd = os.open(e_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nof, 0o600)",
            "            try:",
            "                os.write(efd, err_detail.encode('utf-8', errors='replace'))",
            "            finally:",
            "                os.close(efd)",
            "        except OSError:",
            "            pass",
            "        rc = 126",
            "    else:",
            "        os.close(lfd)",
            "        if ifd is not None:",
            "            os.close(ifd)",
            "        del cenv",
            "        rc = proc.wait()",
            "for rp in (r_tmp, r_path):",
            "    try:",
            "        os.unlink(rp)",
            "    except OSError:",
            "        pass",
            "try:",
            "    rfd = os.open(r_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nof, 0o600)",
            "    with os.fdopen(rfd, 'w', encoding='utf-8') as rfh:",
            "        if is_infra_err:",
            "            rfh.write(f'setup:{rc}:{err_detail}' + chr(10))",
            "        else:",
            "            rfh.write(str(rc) + chr(10))",
            "    os.replace(r_tmp, r_path)",
            "except OSError:",
            "    pass",
            "sys.exit(rc)",
        ]) + "\n"
        _write_private_file(shim_file, shim_code, 0o600)
        created_shim = True

        new_sess = subprocess.run(
            [
                *_tmux_base_cmd(sock),
                "new-session",
                "-d",
                "-s",
                session,
                "-c",
                wd,
                "--",
                sys.executable,
                str(shim_file),
            ],
            env=tmux_env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if new_sess.returncode != 0:
            if created_payload:
                payload_file.unlink(missing_ok=True)
                created_payload = False
            if created_shim:
                shim_file.unlink(missing_ok=True)
                created_shim = False
            if created_stdin and _unlink_pinned_staging_file(stdin_file, stdin_ino):
                created_stdin = False
            fb_res = _run_subprocess_watchdog(
                command,
                wd=wd,
                log_path=log_path,
                heartbeat_s=heartbeat_s,
                stall_s=stall_s,
                max_wall_s=max_wall_s,
                env=clean_env,
                runner="subprocess",
                cancel_check=cancel_check,
                stdin_bytes=stdin_bytes,
                landlock_ro_workdir=landlock_ro_workdir,
                landlock_scratch_dir=landlock_scratch_dir,
                ephem_codex_vault=ephem_codex_vault,
            )
            if created_stdin:
                if _unlink_pinned_staging_file(stdin_file, stdin_ino):
                    created_stdin = False
                else:
                    return WatchdogResult(
                        status="error",
                        exit_code=125,
                        stdout=fb_res.stdout,
                        log_path=str(log_path),
                        runner="subprocess",
                        stall_reason="staged stdin cleanup failed after tmux fallback",
                    )
            return fb_res

        session_started = True
        pane_pid = _tmux_pane_pid(session, socket_name=sock)
        pane_start_time = _proc_start_time(pane_pid)
        kill_tree_needed = pane_pid > 0 and (
            pane_start_time is not None or not os.path.isdir("/proc")
        )
        tracker = _ProgressTracker(started=started, stall_s=stall_s, max_wall_s=max_wall_s)
        heartbeats = 0
        wall_deadline = started + max_wall_s if max_wall_s != float("inf") else float("inf")

        while True:
            if not vault_wiped and ephem_codex_vault is not None and log_path.is_file():
                try:
                    if "thread.started" in _read_tail(log_path, 4096):
                        _wipe_ephemeral_codex_vault(ephem_codex_vault)
                        vault_wiped = True
                except OSError as _wd_exc:
                    logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
            rc_status, rc = _read_private_rc_checked(rc_file)
            rc_setup_msg = ""
            if rc_status == "ok":
                _det_st, _det_rc, _det_msg = _read_private_rc_detail(rc_file)
                if _det_st == "setup_error":
                    rc_status = "setup_error"
                    rc = _det_rc
                    rc_setup_msg = _det_msg
            if rc_status == "invalid":
                stdout = _read_tail(log_path)
                pane_tail = _tmux_capture_pane(session, 200, socket_name=sock)
                if not pane_tail.strip():
                    pane_tail = "\n".join(stdout.splitlines()[-200:])
                return WatchdogResult(
                    status="failed",
                    exit_code=1,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail=pane_tail,
                    duration_s=round(time.monotonic() - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason="rc_file integrity check failed",
                )
            if rc_status in ("ok", "setup_error") and rc is not None:
                kill_tree_needed = False
                stdout = _read_tail(log_path)
                pane_tail = _tmux_capture_pane(session, 200, socket_name=sock)
                if not pane_tail.strip():
                    pane_tail = "\n".join(stdout.splitlines()[-200:])
                setup_msg = rc_setup_msg if rc_status == "setup_error" else ""
                try:
                    efd_r = os.open(
                        str(err_file),
                        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                    )
                    try:
                        est_r = os.fstat(efd_r)
                        if stat.S_ISREG(est_r.st_mode) and est_r.st_uid == os.geteuid():
                            setup_msg = os.read(efd_r, 4096).decode("utf-8", errors="replace").strip()[:200] or "tmux watchdog setup/exec error"
                    finally:
                        os.close(efd_r)
                except FileNotFoundError:
                    setup_msg = ""
                except OSError:
                    setup_msg = "tmux watchdog setup/exec error"
                if setup_msg:
                    return WatchdogResult(
                        status="error",
                        exit_code=rc,
                        stdout=stdout,
                        log_path=str(log_path),
                        pane_tail=pane_tail,
                        duration_s=round(time.monotonic() - started, 3),
                        heartbeats=heartbeats,
                        runner="tmux",
                        stall_reason=setup_msg or "tmux watchdog setup/exec error",
                    )
                return WatchdogResult(
                    status="completed" if rc == 0 else "failed",
                    exit_code=rc,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail=pane_tail,
                    duration_s=round(time.monotonic() - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                )
            if cancel_check is not None:
                cancel_check()

            now = time.monotonic()
            if (now - started) >= max_wall_s:
                pane_tail = _tmux_capture_pane(session, 200, socket_name=sock)
                if kill_tree_needed and pane_pid > 0:
                    _kill_process_tree(pane_pid, expected_start_time=pane_start_time)
                _tmux_kill_session(session, socket_name=sock)
                kill_tree_needed = False
                session_started = False
                stdout = _read_tail(log_path)
                if not pane_tail.strip():
                    pane_tail = "\n".join(stdout.splitlines()[-200:])
                return WatchdogResult(
                    status="max_wall_exceeded",
                    exit_code=124,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail=pane_tail,
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason=f"exceeded max_wall_s={max_wall_s:.0f}s",
                )

            pane_txt = _tmux_capture_pane(session, 100, socket_name=sock)
            log_size = log_path.stat().st_size if log_path.is_file() else 0
            cpu = _proc_tree_cpu_ticks(pane_pid)
            raw_sample_lines = pane_txt.splitlines()[-20:]
            pane_sample = "\n".join(raw_sample_lines)
            prev_pane = tracker.last_pane_sample
            tracker.last_pane_sample = pane_sample
            if log_size > 0 and (
                not any(ln.strip() for ln in raw_sample_lines)
                or pane_sample == prev_pane
                or (tracker.last_log_size >= 0 and log_size > tracker.last_log_size)
            ):
                log_lines = _read_tail(log_path, 8192).splitlines()[-20:]
                if any(ln.strip() for ln in log_lines):
                    raw_sample_lines = log_lines
            raw_sample = "\n".join(raw_sample_lines)
            looping, stalled, reason = tracker.observe(
                raw_sample=raw_sample,
                log_size=log_size,
                cpu=cpu,
                now=now,
                stall_s=stall_s,
            )

            rc_status_after, _ = _read_private_rc_checked(rc_file)
            if not _tmux_session_alive(session, socket_name=sock) and rc_status_after == "missing":
                # Session exited unexpectedly before writing rc_file — check sidecar err_file or log setup error
                kill_tree_needed = False
                session_started = False
                stdout = _read_tail(log_path)
                pane_tail = pane_txt if pane_txt.strip() else "\n".join(stdout.splitlines()[-200:])
                miss_setup = ""
                try:
                    if err_file.is_file():
                        miss_setup = err_file.read_text(encoding="utf-8", errors="replace").strip()[:200]
                except OSError as _wd_exc:
                    logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
                if not miss_setup and ("watchdog setup error:" in stdout or "watchdog exec error:" in stdout):
                    miss_setup = stdout.strip().splitlines()[-1][:200]
                return WatchdogResult(
                    status="error",
                    exit_code=126 if miss_setup else 1,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail=pane_tail,
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason=miss_setup or "tmux session terminated without exit sentinel",
                )

            if looping or stalled:
                pane_tail = _tmux_capture_pane(session, 200, socket_name=sock)
                if kill_tree_needed and pane_pid > 0:
                    _kill_process_tree(pane_pid, expected_start_time=pane_start_time)
                _tmux_kill_session(session, socket_name=sock)
                kill_tree_needed = False
                session_started = False
                stdout = _read_tail(log_path)
                if not pane_tail.strip():
                    pane_tail = "\n".join(stdout.splitlines()[-200:])
                return WatchdogResult(
                    status="VERIFIER_LOOPING" if looping else "VERIFIER_STALLED",
                    exit_code=124,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail=pane_tail,
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner="tmux",
                    stall_reason=reason,
                )

            _interruptible_sleep(heartbeat_s, deadline=wall_deadline, cancel_check=cancel_check)
            heartbeats += 1
    finally:
        if kill_tree_needed and pane_pid > 0:
            rc_final_status, _ = _read_private_rc_checked(rc_file)
            if rc_final_status != "ok":
                _kill_process_tree(pane_pid, expected_start_time=pane_start_time)
        if session_started:
            _tmux_kill_session(session, socket_name=sock)
        if auto_sock:
            _tmux_kill_server(auto_sock)
        if created_payload:
            payload_file.unlink(missing_ok=True)
        if created_shim:
            shim_file.unlink(missing_ok=True)
        if created_stdin and stdin_ino is not None:
            _unlink_pinned_staging_file(stdin_file, stdin_ino)
        rc_file.unlink(missing_ok=True)
        rc_tmp.unlink(missing_ok=True)
        err_file.unlink(missing_ok=True)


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
    stdin_bytes: bytes | None = None,
    landlock_ro_workdir: str | None = None,
    landlock_scratch_dir: str | None = None,
    ephem_codex_vault: Path | None = None,
) -> WatchdogResult:
    started = time.monotonic()
    log_path.unlink(missing_ok=True)
    fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "wb", buffering=0)
    except BaseException:
        os.close(fd)
        raise
    sub_env = dict(env)
    sub_env.setdefault("PYTHONUNBUFFERED", "1")
    ll_fn: Callable[[], None] | None = None
    if landlock_ro_workdir is not None:
        ll_fn = _build_verifier_landlock_ro_preexec(
            landlock_ro_workdir,
            scratch_dir=landlock_scratch_dir,
            exec_path=(command[0] if command else None),
            child_path_env=sub_env.get("PATH"),
            child_cwd=wd,
        )
        if ll_fn is None:
            fh.close()
            return WatchdogResult(
                status="error",
                exit_code=126,
                stdout="",
                log_path=str(log_path),
                duration_s=round(time.monotonic() - started, 3),
                runner=runner,
                stall_reason="Landlock read-only confinement unavailable at subprocess launch boundary",
            )
    ifd: int | None = None
    if stdin_bytes is not None:
        try:
            ifd = _create_sealed_stdin_fd(stdin_bytes)
        except BaseException:
            try:
                fh.close()
            except OSError as _fhc_exc:
                logger.debug("fh close skipped: %s", _fhc_exc)
            raise
    try:
        proc = subprocess.Popen(
            command,
            cwd=wd,
            env=sub_env,
            stdin=(ifd if ifd is not None else subprocess.DEVNULL),
            stdout=fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=ll_fn,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        fh.close()
        if ifd is not None:
            os.close(ifd)
        return WatchdogResult(
            status="error",
            exit_code=None,
            stdout="",
            log_path=str(log_path),
            duration_s=round(time.monotonic() - started, 3),
            runner=runner,
            stall_reason=str(exc)[:200],
        )

    if ifd is not None:
        os.close(ifd)
    proc_start_time = _proc_start_time(proc.pid)
    proc_kill_needed = proc.poll() is None

    def _terminate_child() -> None:
        if proc.poll() is not None:
            return
        if proc_start_time is not None or not os.path.isdir("/proc"):
            _kill_process_tree(proc.pid, expected_start_time=proc_start_time)
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError as exc:
                logger.debug("watchdog killpg fallback skipped for pid %s: %s", proc.pid, exc)
                try:
                    proc.kill()
                except OSError as exc2:
                    logger.debug("watchdog proc.kill skipped for pid %s: %s", proc.pid, exc2)
        try:
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.debug("watchdog proc.wait skipped for pid %s: %s", proc.pid, exc)

    tracker = _ProgressTracker(started=started, stall_s=stall_s, max_wall_s=max_wall_s)
    heartbeats = 0
    wall_deadline = started + max_wall_s if max_wall_s != float("inf") else float("inf")
    vault_wiped = False
    try:
        while True:
            if not vault_wiped and ephem_codex_vault is not None and log_path.is_file():
                try:
                    if "thread.started" in _read_tail(log_path, 4096):
                        _wipe_ephemeral_codex_vault(ephem_codex_vault)
                        vault_wiped = True
                except OSError as _wd_exc:
                    logger.debug("watchdog handled non-fatal exception: %s", _wd_exc)
            if cancel_check is not None:
                cancel_check()
            rc = proc.poll()
            now = time.monotonic()
            if rc is not None:
                proc_kill_needed = False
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
                if proc_kill_needed:
                    _terminate_child()
                proc_kill_needed = False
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
            tail_raw = _read_tail(log_path, 8192)
            raw_sample = "\n".join(tail_raw.splitlines()[-20:])
            looping, stalled, reason = tracker.observe(
                raw_sample=raw_sample,
                log_size=log_size,
                cpu=cpu,
                now=now,
                stall_s=stall_s,
            )

            if looping or stalled:
                if proc_kill_needed:
                    _terminate_child()
                proc_kill_needed = False
                fh.close()
                stdout = _read_tail(log_path)
                return WatchdogResult(
                    status="VERIFIER_LOOPING" if looping else "VERIFIER_STALLED",
                    exit_code=124,
                    stdout=stdout,
                    log_path=str(log_path),
                    pane_tail="\n".join(stdout.splitlines()[-200:]),
                    duration_s=round(now - started, 3),
                    heartbeats=heartbeats,
                    runner=runner,
                    stall_reason=reason,
                )
            _interruptible_sleep(heartbeat_s, deadline=wall_deadline, cancel_check=cancel_check)
            heartbeats += 1
    finally:
        if proc_kill_needed and proc.poll() is None:
            _terminate_child()
        if not fh.closed:
            fh.close()
