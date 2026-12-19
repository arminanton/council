#!/usr/bin/env python3
"""Fast deterministic Stage 0 + freshness Stop hook for The Council (the-council).

Zero LLM calls. Reads Stop hook payload on stdin, discovers all git repositories
touched during the current turn (via transcript tool calls + workspacePaths),
inspects uncommitted diffs and recent commits (<=10 min), runs Stage 0
slop_scan (RH-1..RH-16 + stubs/suppression), and verifies a fresh The Council
verdict matching ``git_state_hash`` in the per-project (or legacy) ``ledger.db``.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True


def _is_trusted_libs_dir(raw_dir: str) -> bool:
    if not raw_dir or not os.path.isabs(raw_dir):
        return False
    parts = [p for p in raw_dir.split(os.sep) if p and p != "."]
    if not parts or ".." in parts:
        return False
    uid = os.geteuid()
    cur = os.sep
    for idx, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_uid not in (uid, 0):
            return False
        if (st.st_mode & 0o022) != 0 and not (idx < len(parts) - 1 and (st.st_mode & stat.S_ISVTX) != 0):
            return False
    pkg_dir = os.path.join(cur, "council")
    try:
        pkg_st = os.lstat(pkg_dir)
    except OSError:
        return False
    if stat.S_ISLNK(pkg_st.st_mode) or not stat.S_ISDIR(pkg_st.st_mode):
        return False
    if pkg_st.st_uid not in (uid, 0) or (pkg_st.st_mode & 0o022) != 0:
        return False
    req_mods = ("__init__.py", "git_state.py", "slop_scan.py", "verification.py", "ledger.py", "paths.py")
    try:
        entries = set(os.listdir(pkg_dir))
    except OSError:
        return False
    if not all(m in entries for m in req_mods):
        return False
    stack = [cur]
    visited_dirs = 0
    visited_files = 0
    while stack:
        dpath = stack.pop()
        visited_dirs += 1
        if visited_dirs > 512:
            return False
        try:
            dent_names = os.listdir(dpath)
        except OSError:
            return False
        for ent in dent_names:
            mp = os.path.join(dpath, ent)
            try:
                mst = os.lstat(mp)
            except OSError:
                return False
            if stat.S_ISLNK(mst.st_mode):
                return False
            if stat.S_ISDIR(mst.st_mode):
                if mst.st_uid not in (uid, 0) or (mst.st_mode & 0o022) != 0:
                    return False
                stack.append(mp)
            elif stat.S_ISREG(mst.st_mode):
                visited_files += 1
                if visited_files > 4096:
                    return False
                if mst.st_uid not in (uid, 0) or (mst.st_mode & 0o022) != 0:
                    return False
            else:
                return False
    return True


def _bootstrap_trusted_council_libs() -> str:
    cands: list[str] = []
    if "__file__" in globals():
        sp = Path(os.path.abspath(__file__))
        if len(sp.parents) > 1:
            cands.append(str(sp.parents[1] / "libs"))
        if len(sp.parents) > 4:
            cands.append(str(sp.parents[4] / "libs"))
    env_src = os.environ.get("COUNCIL_SRC", "").strip()
    if env_src and os.path.isabs(env_src):
        cands.append(os.path.join(env_src, "libs"))
    cands.append("/home/ubuntu/dev/council/src/libs")
    for cand in cands:
        if _is_trusted_libs_dir(cand):
            if cand not in sys.path:
                sys.path.insert(0, cand)
            return cand
    return ""


_DEFAULT_LIBS = _bootstrap_trusted_council_libs()

_CD_RE = re.compile(r'(?:^|[;&|]\s*|\s)cd\s+(?:"([^"]+)"|\'([^\']+)\'|([^\s;&|]+))')
_GIT_C_RE = re.compile(r'git\s+-C\s+(?:"([^"]+)"|\'([^\']+)\'|([^\s;&|]+))')
_ABS_PATH_RE = re.compile(r'(?:^|[\s="\':,;(\[])(/[^\s"\':,;)\]]+)')
_FILE_TOOL_NAMES = {
    "write_file",
    "edit_file",
    "multi_edit",
    "multi_replace_file_content",
    "create_file",
    "replace_file_content",
    "delete_file",
}
_CMD_TOOL_NAMES = {"run_command", "bash", "execute_command"}
_SPAWN_TOOL_NAMES = {"invoke_subagent", "schedule"}
_PATH_ARG_KEYS = ("path", "Path", "filePath", "file_path", "target_file", "TargetFile", "cwd", "workdir")
_MUTATING_CMD_RE = re.compile(
    r"(?:>>?|\btee\s+|\brm\s+|\bmv\s+|\bcp\s+|\bchmod\s+|\bchown\s+|\bmkdir\s+|\btouch\s+|\btruncate\s+"
    r"|\bsed\s+-i\b|\bperl\s+-i\b|\bdd\s+|\binstall\s+|\bpatch\s+|\bpip\s+install\b|\bnpm\s+install\b"
    r"|\bgit\s+(?:commit|add|push|reset|checkout|merge|rebase|apply|stash|cherry-pick|revert|am)\b"
    r"|open\s*\([^)]*['\"][wa]\+?['\"]|\.write_text\s*\(|\.write_bytes\s*\(|\.unlink\s*\(|shutil\.rmtree\s*\()",
    re.IGNORECASE,
)


def _normalize_tool_name(raw_name: str) -> str:
    return (raw_name or "").strip().lower().split(":")[-1].split("__")[-1]


def _is_mutating_shell_command(cmd: str) -> bool:
    stripped = (cmd or "").strip()
    if not stripped:
        return True
    import council.verification as verification

    ok, _reason = verification.validate_command(stripped)
    if not ok:
        return True
    return bool(_MUTATING_CMD_RE.search(stripped))


def _allow() -> int:
    sys.stdout.write('{"decision": "allow"}\n')
    return 0


def _continue(reason: str) -> int:
    sys.stdout.write(json.dumps({"decision": "continue", "reason": reason}) + "\n")
    return 0


def _parse_args_obj(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}
    return {}


def _extract_cmd_paths(cmd: str) -> list[str]:
    found: list[str] = []
    for m in _CD_RE.finditer(cmd):
        val = m.group(1) or m.group(2) or m.group(3)
        if val:
            found.append(val)
    for m in _GIT_C_RE.finditer(cmd):
        val = m.group(1) or m.group(2) or m.group(3)
        if val:
            found.append(val)
    for m in _ABS_PATH_RE.finditer(cmd):
        val = m.group(1)
        if val and not val.startswith(("/dev/", "/proc/", "/sys/")):
            found.append(val)
    return found


def _extract_from_tool_call(name: str, args: dict[str, Any]) -> list[str]:
    lname = _normalize_tool_name(name)
    paths: list[str] = []
    if lname in _FILE_TOOL_NAMES or not lname:
        for key in _PATH_ARG_KEYS:
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
    if lname in _CMD_TOOL_NAMES or "CommandLine" in args or "command" in args:
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        if cmd:
            paths.extend(_extract_cmd_paths(cmd))
    return paths


def _load_transcript_entries(transcript_path: str, *, full: bool = False, strict: bool = False) -> list[dict[str, Any]] | None:
    if not transcript_path:
        return []
    p = Path(transcript_path).expanduser()
    if not p.is_file():
        return []
    try:
        size = p.stat().st_size
        if size == 0:
            return []
        if full:
            with p.open("rb") as fh:
                head = fh.read(4096).lstrip()
                if head.startswith(b"["):
                    if size > 512 * 1024:
                        return None if strict else []
                    text = (head + fh.read()).decode("utf-8", errors="replace")
                    arr = json.loads(text)
                    if isinstance(arr, list):
                        return [item for item in arr if isinstance(item, dict)]
                    return None if strict else []
            entries: list[dict[str, Any]] = []
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        if strict:
                            return None
                        continue
                    if isinstance(obj, dict):
                        entries.append(obj)
                    elif isinstance(obj, list):
                        entries.extend(item for item in obj if isinstance(item, dict))
            return entries

        with p.open("rb") as fh:
            if size > 512 * 1024:
                fh.seek(size - 512 * 1024)
                fh.readline()
            text = fh.read().decode("utf-8", errors="replace")
    except Exception:
        return None if strict else []

    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            arr = json.loads(stripped)
            if isinstance(arr, list):
                return [item for item in arr if isinstance(item, dict)]
        except (json.JSONDecodeError, ValueError, TypeError):
            if strict:
                return None
            arr = None

    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            if strict:
                return None
            continue
        if isinstance(obj, dict):
            entries.append(obj)
        elif isinstance(obj, list):
            entries.extend(item for item in obj if isinstance(item, dict))
    return entries


def _is_user_turn_boundary(entry: dict[str, Any]) -> bool:
    etype = str(entry.get("type") or "").upper()
    role = str(entry.get("role") or "").lower()
    if etype == "USER_INPUT" or role == "user":
        return True
    if entry.get("user_input") or entry.get("lastUserInput"):
        return True
    return False


def extract_touched_paths(transcript_path: str) -> list[str]:
    entries = _load_transcript_entries(transcript_path)
    if not entries:
        return []

    last_user_idx = -1
    for idx, entry in enumerate(entries):
        if _is_user_turn_boundary(entry):
            last_user_idx = idx
    recent = entries[last_user_idx + 1 :] if last_user_idx >= 0 else entries[-200:]

    paths: list[str] = []
    for entry in recent:
        # Format 1: timeline.json / direct tool entry
        tname = str(entry.get("toolName") or entry.get("name") or "")
        for key in _PATH_ARG_KEYS:
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
        if tname:
            args = _parse_args_obj(entry.get("arguments") or entry.get("args") or entry.get("toolInput") or entry)
            paths.extend(_extract_from_tool_call(tname, args))

        # Format 2: tool_calls list inside assistant message
        tcs = entry.get("tool_calls") or entry.get("toolCalls")
        if isinstance(tcs, list):
            for tc in tcs:
                if not isinstance(tc, dict):
                    continue
                tc_name = str(tc.get("name") or tc.get("toolName") or "")
                tc_args = _parse_args_obj(tc.get("arguments") or tc.get("args") or tc.get("input"))
                paths.extend(_extract_from_tool_call(tc_name, tc_args))

        # Format 3: nested TOOL_USE / toolUse object
        tu = entry.get("toolUse") or entry.get("TOOL_USE")
        if isinstance(tu, dict):
            tu_name = str(tu.get("name") or tu.get("toolName") or "")
            tu_args = _parse_args_obj(tu.get("arguments") or tu.get("args") or tu.get("input"))
            paths.extend(_extract_from_tool_call(tu_name, tu_args))

    return paths


def discover_touched_repos(payload: dict[str, Any]) -> list[str]:
    from council.git_state import resolve_git_root

    candidates: list[str] = []
    ws_paths = payload.get("workspacePaths")
    base_dir = ""
    if isinstance(ws_paths, list):
        for wp in ws_paths:
            if isinstance(wp, str) and wp.strip():
                expanded = str(Path(wp).expanduser())
                if not base_dir:
                    base_dir = expanded
                candidates.append(expanded)

    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        expanded_cwd = str(Path(cwd).expanduser())
        if not base_dir:
            base_dir = expanded_cwd
        candidates.append(expanded_cwd)

    transcript_path = str(payload.get("transcriptPath") or "")
    for raw_p in extract_touched_paths(transcript_path):
        p = Path(raw_p).expanduser()
        if not p.is_absolute() and base_dir:
            p = Path(base_dir) / p
        candidates.append(str(p))

    repos: list[str] = []
    seen: set[str] = set()
    for cand in candidates:
        root = resolve_git_root(cand)
        if root and root not in seen:
            seen.add(root)
            repos.append(root)
    return repos


def _extract_tool_calls_from_entry(entry: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    tname = str(entry.get("toolName") or entry.get("name") or "")
    if tname:
        calls.append((tname, _parse_args_obj(entry.get("arguments") or entry.get("args") or entry.get("toolInput") or entry)))
    tcs = entry.get("tool_calls") or entry.get("toolCalls")
    if isinstance(tcs, list):
        for tc in tcs:
            if isinstance(tc, dict):
                tc_name = str(tc.get("name") or tc.get("toolName") or "")
                if tc_name:
                    calls.append((tc_name, _parse_args_obj(tc.get("arguments") or tc.get("args") or tc.get("input"))))
    tu = entry.get("toolUse") or entry.get("TOOL_USE")
    if isinstance(tu, dict):
        tu_name = str(tu.get("name") or tu.get("toolName") or "")
        if tu_name:
            calls.append((tu_name, _parse_args_obj(tu.get("arguments") or tu.get("args") or tu.get("input"))))
    for list_key in ("parts", "content"):
        items = entry.get(list_key)
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                for fc_key in ("functionCall", "toolUse", "tool_use"):
                    fc = item.get(fc_key)
                    if isinstance(fc, dict):
                        fc_name = str(fc.get("name") or fc.get("toolName") or "")
                        if fc_name:
                            calls.append((fc_name, _parse_args_obj(fc.get("args") or fc.get("arguments") or fc.get("input"))))
    return calls


def _extract_tool_names_from_entry(entry: dict[str, Any]) -> list[str]:
    return [name for name, _args in _extract_tool_calls_from_entry(entry)]


def _subagent_wait_ttl_s() -> float:
    raw = os.environ.get("COUNCIL_SUBAGENT_WAIT_TTL_S", "900").strip()
    try:
        return max(1.0, float(raw))
    except (TypeError, ValueError):
        return 900.0


def _parse_entry_ts(entry: dict[str, Any]) -> float | None:
    for key in ("timestamp", "created_at", "createdAt", "ts", "time"):
        val = entry.get(key)
        if val is None or val == "":
            continue
        if isinstance(val, (int, float)):
            num = float(val)
            return num / 1000.0 if num > 1e12 else num
        if isinstance(val, str):
            s = val.strip()
            parsed_num: float | None = None
            try:
                parsed_num = float(s)
            except ValueError:
                parsed_num = None
            if parsed_num is not None:
                return parsed_num / 1000.0 if parsed_num > 1e12 else parsed_num
            try:
                dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                continue
    return None


def _has_pending_subagent_wait(transcript_path: str) -> bool:
    """Return True if the current turn invoked a subagent/schedule after the last
    file-mutating tool call and has not yet called adjudicate_verdicts/gate after it,
    subject to COUNCIL_SUBAGENT_WAIT_TTL_S (default 900s) so crashed waits expire.
    """
    entries = _load_transcript_entries(transcript_path)
    if not entries:
        return False

    last_user_idx = -1
    for idx, entry in enumerate(entries):
        if _is_user_turn_boundary(entry):
            last_user_idx = idx
    recent = entries[last_user_idx + 1 :] if last_user_idx >= 0 else entries[-200:]

    last_edit_idx = -1
    last_prepare_idx = -1
    last_wait_idx = -1
    last_wait_ts: float | None = None
    last_verdict_idx = -1

    for idx, entry in enumerate(recent):
        etype = str(entry.get("type") or "").upper()
        econtent = str(entry.get("content") or entry.get("text") or "")
        if (etype == "SYSTEM_MESSAGE" or str(entry.get("sender") or "").lower() == "system") and "has gone idle" in econtent:
            last_wait_idx = -1
            last_wait_ts = None
        for raw_name, args in _extract_tool_calls_from_entry(entry):
            lname = raw_name.strip().lower()
            base = _normalize_tool_name(raw_name)
            if lname in _FILE_TOOL_NAMES or base in _FILE_TOOL_NAMES:
                last_edit_idx = idx
            elif (lname in _CMD_TOOL_NAMES or base in _CMD_TOOL_NAMES) and _is_mutating_shell_command(
                str(args.get("CommandLine") or args.get("command") or "")
            ):
                last_edit_idx = idx
            elif "prepare_blind_envelope" in lname:
                last_prepare_idx = idx
            elif lname == "invoke_subagent" or base == "invoke_subagent":
                is_council_subagent = last_prepare_idx > last_edit_idx or any(
                    marker in str(args.get(k) or "").lower()
                    for k in ("TypeName", "Role", "type_name", "role")
                    for marker in ("critic", "arbiter", "council", "forensic", "deliberator")
                )
                if is_council_subagent:
                    last_wait_idx = idx
                    last_wait_ts = _parse_entry_ts(entry)
            elif any(v in lname for v in ("adjudicate_verdicts", "council_adjudicate_verdicts")) or base in {"gate", "council_gate"}:
                last_verdict_idx = idx

    if not (last_wait_idx > last_edit_idx and last_wait_idx > last_verdict_idx):
        return False
    ttl = _subagent_wait_ttl_s()
    ref_ts = last_wait_ts
    if ref_ts is None:
        try:
            ref_ts = Path(transcript_path).expanduser().stat().st_mtime
        except OSError:
            ref_ts = None
    if ref_ts is not None and (time.time() - ref_ts) > ttl:
        print(
            f"the-council stop_stage0: pending subagent wait exceeded TTL ({ttl:.0f}s); ignoring stale wait",
            file=sys.stderr,
        )
        return False
    return True


def _extract_session_id(payload: dict[str, Any]) -> str:
    for key in ("conversationId", "sessionId", "session_id", "conversation_id"):
        val = str(payload.get(key) or "").strip()
        if val:
            return val
    tpath = str(payload.get("transcriptPath") or "").strip()
    if tpath:
        parts = Path(tpath).expanduser().parts
        for idx, part in enumerate(parts):
            if part == "brain" and idx + 1 < len(parts):
                cand = parts[idx + 1].strip()
                if cand and cand not in (".", ".."):
                    return cand
    return (os.environ.get("COUNCIL_SESSION_ID", "") or os.environ.get("AGY_CONVERSATION_ID", "")).strip()


_SAFE_LEADING_CD_RE = re.compile(
    r'^\s*cd\s+(?:"([^"\n$`\\]+)"|\'([^\'\n]+)\'|([^\s;&|$`<>()"\'\\]+))\s*&&\s*(.+)$'
)


def _open_trusted_registry_fd(run_dir: Path, uid: int) -> int | None:
    """Walk run_dir from / with O_PATH|O_DIRECTORY|O_NOFOLLOW and return a pinned O_RDONLY directory FD."""
    raw_s = os.path.expanduser(str(run_dir))
    if not os.path.isabs(raw_s):
        raw_s = os.path.join(os.getcwd(), raw_s)
    parts = [p for p in raw_s.split(os.sep) if p and p != "."]
    if any(p == ".." for p in parts) or len(parts) < 3:
        return None
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    walk_flags = getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open(os.sep, walk_flags)
    except OSError:
        return None
    total = len(parts)
    st = None
    for idx, part in enumerate(parts):
        try:
            nxt_fd = os.open(part, walk_flags, dir_fd=cur_fd)
        except OSError:
            os.close(cur_fd)
            return None
        os.close(cur_fd)
        cur_fd = nxt_fd
        try:
            st = os.fstat(cur_fd)
        except OSError:
            os.close(cur_fd)
            return None
        if not stat.S_ISDIR(st.st_mode):
            os.close(cur_fd)
            return None
        if st.st_uid not in (uid, 0):
            os.close(cur_fd)
            return None
        if (st.st_mode & 0o022) != 0 and not (idx < total - 3 and (st.st_mode & stat.S_ISVTX) != 0):
            os.close(cur_fd)
            return None
    try:
        leaf_fd = os.open(".", dir_flags, dir_fd=cur_fd)
    except OSError:
        os.close(cur_fd)
        return None
    os.close(cur_fd)
    try:
        leaf_st = os.fstat(leaf_fd)
    except OSError:
        os.close(leaf_fd)
        return None
    if st is None or not stat.S_ISDIR(leaf_st.st_mode) or (leaf_st.st_dev, leaf_st.st_ino) != (st.st_dev, st.st_ino):
        os.close(leaf_fd)
        return None
    return leaf_fd

def _is_trusted_marker_registry(run_dir: Path, uid: int) -> bool:
    fd = _open_trusted_registry_fd(run_dir, uid)
    if fd is None:
        return False
    os.close(fd)
    return True


def _proc_starttime_ticks(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rp = raw.rfind(")")
        if rp == -1:
            return None
        fields = raw[rp + 2 :].split()
        return int(fields[19]) if len(fields) > 19 else None
    except (OSError, ValueError, IndexError):
        return None


def _pid_alive_same_uid(pid: int, uid: int, exp_starttime: int | None = None) -> bool:
    if pid <= 1 or pid > 2147483647:
        return False
    try:
        os.kill(pid, 0)
    except (OSError, OverflowError):
        return False
    if sys.platform == "linux":
        if exp_starttime is None:
            return False
        try:
            st = os.stat(f"/proc/{pid}")
        except OSError:
            return False
        if st.st_uid != uid:
            return False
        cur_st = _proc_starttime_ticks(pid)
        if cur_st is None or cur_st != exp_starttime:
            return False
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return False
    except OSError:
        return False
    proc_dir = Path(f"/proc/{pid}")
    if proc_dir.exists():
        try:
            if os.stat(str(proc_dir)).st_uid != uid:
                return False
            if exp_starttime is not None:
                cur_st2 = _proc_starttime_ticks(pid)
                return cur_st2 is not None and cur_st2 == exp_starttime
            return True
        except OSError:
            return False
    if exp_starttime is not None or not os.path.isfile("/bin/ps"):
        return False
    import subprocess

    try:
        ps_res = subprocess.run(
            ["/bin/ps", "-o", "uid=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=1.5,
            env={"LC_ALL": "C"},
            check=False,
        )
        if ps_res.returncode != 0:
            return False
        return int((ps_res.stdout or "").strip()) == uid
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _is_verified_council_subprocess() -> bool:
    """Verify COUNCIL_SUBPROCESS=1 against a pinned-FD private 0600 run marker token in trusted audit/_running."""
    if os.environ.get("COUNCIL_SUBPROCESS") != "1":
        return False
    tok = os.environ.get("COUNCIL_SUBPROCESS_TOKEN", "").strip()
    if not tok or "\n" in tok or "\r" in tok:
        return False
    tok_bytes = tok.encode("utf-8", errors="surrogatepass")
    uid = os.geteuid()
    cand_dirs: list[Path] = []
    ws_env = os.environ.get("COUNCIL_WORKSPACE", "").strip()
    if ws_env:
        cand_dirs.append(Path(ws_env).expanduser() / "audit" / "_running")
    else:
        src_env = os.environ.get("COUNCIL_SRC", "").strip()
        if src_env:
            cand_dirs.append(Path(src_env).expanduser().parent / "workspace" / "audit" / "_running")
        _sp_abs = Path(os.path.abspath(__file__))
        if len(_sp_abs.parents) > 5:
            repo_ws = _sp_abs.parents[5] / "workspace" / "audit" / "_running"
            if repo_ws not in cand_dirs:
                cand_dirs.append(repo_ws)
        for _h_ws in ("~/.gemini/council", "~/.council/workspace"):
            home_ws = Path(os.path.expanduser(_h_ws)) / "audit" / "_running"
            if home_ws not in cand_dirs:
                cand_dirs.append(home_ws)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    for run_dir in cand_dirs:
        reg_fd = _open_trusted_registry_fd(run_dir, uid)
        if reg_fd is None:
            continue
        try:
            candidates: list[tuple[int, str]] = []
            scan_fd = -1
            try:
                scan_fd = os.dup(reg_fd)
                with os.scandir(scan_fd) as it:
                    for entry in it:
                        if not entry.name.endswith(".run") or entry.name.startswith("."):
                            continue
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if not stat.S_ISREG(est.st_mode) or est.st_uid != uid or (est.st_mode & 0o777) != 0o600:
                            continue
                        candidates.append((est.st_mtime_ns, entry.name))
            except OSError:
                continue
            finally:
                if scan_fd >= 0:
                    try:
                        os.close(scan_fd)
                    except OSError as _sc_exc:
                        if os.environ.get("COUNCIL_DEBUG_HOOK"):
                            sys.stderr.write(f"stop_stage0 scan_fd close warning: {_sc_exc}\n")
            candidates.sort(key=lambda item: item[0], reverse=True)
            for _mtime, mname in candidates:
                try:
                    rfd = os.open(mname, open_flags, dir_fd=reg_fd)
                except OSError:
                    continue
                try:
                    rst = os.fstat(rfd)
                    if (
                        not stat.S_ISREG(rst.st_mode)
                        or rst.st_uid != uid
                        or rst.st_nlink != 1
                        or (rst.st_mode & 0o777) != 0o600
                    ):
                        continue
                    chunks_m: list[bytes] = []
                    rem_m = 32769
                    while rem_m > 0:
                        blk_m = os.read(rfd, min(8192, rem_m))
                        if not blk_m:
                            break
                        chunks_m.append(blk_m)
                        rem_m -= len(blk_m)
                    raw_m = b"".join(chunks_m)
                    if len(raw_m) > 32768:
                        continue
                    txt = raw_m.decode("utf-8", errors="strict")
                except (OSError, UnicodeDecodeError):
                    continue
                finally:
                    try:
                        os.close(rfd)
                    except OSError as close_exc:
                        if os.environ.get("COUNCIL_DEBUG_HOOK"):
                            sys.stderr.write(f"stop_stage0 close warning: {close_exc}\n")
                m_tok: str | None = None
                m_pid: int | None = None
                m_start: int | None = None
                malformed = False
                saw_delim = False
                for line in txt.splitlines():
                    if line.strip() == "---":
                        saw_delim = True
                        break
                    if line.startswith("token:"):
                        if m_tok is not None:
                            malformed = True
                            break
                        m_tok = line.split(":", 1)[1].strip()
                    elif line.startswith("pid:"):
                        if m_pid is not None:
                            malformed = True
                            break
                        try:
                            m_pid = int(line.split(":", 1)[1].strip())
                        except ValueError:
                            malformed = True
                            break
                        if m_pid <= 1 or m_pid > 2147483647:
                            malformed = True
                            break
                    elif line.startswith("starttime:"):
                        if m_start is not None:
                            malformed = True
                            break
                        try:
                            m_start = int(line.split(":", 1)[1].strip())
                        except ValueError:
                            malformed = True
                            break
                if malformed or not saw_delim or not m_tok or m_pid is None:
                    continue
                m_tok_bytes = m_tok.encode("utf-8", errors="surrogatepass")
                if hmac.compare_digest(m_tok_bytes, tok_bytes) and _pid_alive_same_uid(m_pid, uid, exp_starttime=m_start):
                    return True
        finally:
            try:
                os.close(reg_fd)
            except OSError as close_reg_exc:
                if os.environ.get("COUNCIL_DEBUG_HOOK"):
                    sys.stderr.write(f"stop_stage0 reg_fd close warning: {close_reg_exc}\n")
    return False


def _path_in_repo(raw: str, repo_p: Path) -> bool:
    if not raw or "\x00" in raw:
        return False
    try:
        cand = Path(raw).expanduser()
        resolved = (repo_p / cand).resolve() if not cand.is_absolute() else cand.resolve()
        return resolved.is_relative_to(repo_p)
    except (OSError, ValueError):
        return False


def _transcript_has_repo_mutation(transcript_path: str, repo_root: str) -> bool:
    entries = _load_transcript_entries(transcript_path)
    if not entries:
        return False
    last_user_idx = -1
    for idx, entry in enumerate(entries):
        if _is_user_turn_boundary(entry):
            last_user_idx = idx
    recent = entries[last_user_idx + 1 :] if last_user_idx >= 0 else entries[-200:]
    repo_path = Path(repo_root).expanduser().resolve()
    for entry in recent:
        for raw_name, args in _extract_tool_calls_from_entry(entry):
            base = _normalize_tool_name(raw_name)
            if base in _FILE_TOOL_NAMES:
                for p in _extract_from_tool_call(raw_name, args):
                    if _path_in_repo(p, repo_path):
                        return True
            elif base in _CMD_TOOL_NAMES:
                cmd = str(args.get("CommandLine") or args.get("command") or "")
                if _MUTATING_CMD_RE.search(cmd):
                    cmd_paths = _extract_cmd_paths(cmd)
                    if not cmd_paths:
                        return True
                    for cp in cmd_paths:
                        if _path_in_repo(cp, repo_path):
                            return True
    return False


def _is_readonly_subagent_session(transcript_path: str, payload: dict[str, Any] | None = None) -> bool:
    """Return True when the full transcript belongs to a read-only subagent session
    (no workspacePaths/cwd on payload, zero user-turn boundaries, non-empty, >=1 parsed tool call,
    strictly valid JSON, zero file-mutating/subagent-spawning tools, and zero mutating or empty shell commands)."""
    if isinstance(payload, dict) and (payload.get("workspacePaths") or payload.get("cwd")):
        return False
    entries = _load_transcript_entries(transcript_path, full=True, strict=True)
    if not entries:
        return False
    tool_calls_seen = 0
    for entry in entries:
        if _is_user_turn_boundary(entry):
            return False
        for raw_name, args in _extract_tool_calls_from_entry(entry):
            tool_calls_seen += 1
            base = _normalize_tool_name(raw_name)
            if base in _FILE_TOOL_NAMES or base in _SPAWN_TOOL_NAMES:
                return False
            if base in _CMD_TOOL_NAMES:
                cmd = str(args.get("CommandLine") or args.get("command") or "")
                m_cd = _SAFE_LEADING_CD_RE.match(cmd)
                if m_cd:
                    cmd = m_cd.group(4)
                if _is_mutating_shell_command(cmd):
                    return False
    return tool_calls_seen >= 1


def _record_unverified_stop(
    ledger_mod: Any,
    *,
    repo_root: str,
    git_state_hash: str,
    session_id: str,
    reason: str,
    blockers: list[str] | None = None,
) -> None:
    try:
        ledger_mod.record_decision(
            tool="stop_hook",
            objective=f"UNVERIFIED_STOP in {repo_root}",
            result={
                "verdict": "unverified_stop",
                "confidence": 0.0,
                "reason": reason,
                "meta": {"panel": "stop_hook", "unverified_stop": True},
            },
            project_root=repo_root,
            risk_level="high",
            stage0_payload={"stage0_all_passed": False, "stage0_blockers": blockers or ["unverified_stop"]},
            git_state_hash=git_state_hash,
            session_id=session_id,
        )
    except Exception as exc:
        print(f"the-council stop_stage0 UNVERIFIED_STOP ledger warning: {exc}", file=sys.stderr)


def evaluate_stop(payload: dict[str, Any]) -> dict[str, str]:
    if _is_verified_council_subprocess():
        return {"decision": "allow"}
    if not isinstance(payload, dict):
        return {"decision": "continue", "reason": "Invalid Stop hook payload (fail-closed)."}
    if payload.get("continuationActive"):
        return {"decision": "allow"}
    if payload.get("fullyIdle") is False:
        return {"decision": "allow"}

    term_reason = str(payload.get("terminationReason") or "NO_TOOL_CALL")
    if term_reason not in ("NO_TOOL_CALL", ""):
        return {"decision": "allow"}

    transcript_path = str(payload.get("transcriptPath") or "")
    if _is_readonly_subagent_session(transcript_path, payload=payload):
        return {"decision": "allow"}
    pending_wait = _has_pending_subagent_wait(transcript_path)

    eff_sid = _extract_session_id(payload)

    import council.ledger as ledger
    import council.slop_scan as slop_scan
    from council.git_state import inspect_repo_changes

    repos = discover_touched_repos(payload)
    if not repos:
        return {"decision": "allow"}

    for repo_root in repos:
        rstate_existing = None
        try:
            rstate_existing = ledger.get_round_state(repo_root, session_id=eff_sid)
        except Exception as rs_exc:
            print(f"the-council stop_stage0 round_state read warning: {rs_exc}", file=sys.stderr)
            rstate_existing = None
        sess_base_sha = str((rstate_existing or {}).get("base_sha") or "").strip()
        info = inspect_repo_changes(repo_root, max_commit_age_seconds=600)
        if not info.get("has_substantive_edits"):
            if _transcript_has_repo_mutation(transcript_path, repo_root) or (
                sess_base_sha and sess_base_sha != str(info.get("git_state_hash") or "")
            ):
                info = inspect_repo_changes(repo_root, max_commit_age_seconds=None, base_ref=sess_base_sha)
        if not info.get("has_substantive_edits"):
            continue

        diff_text = str(info.get("diff_text") or "")
        raw_uf = info.get("untracked_files")
        untracked_files = list(raw_uf) if isinstance(raw_uf, list) else []
        git_state_hash = str(info.get("git_state_hash") or "")
        hits = []
        if diff_text.strip():
            hits.extend(slop_scan.scan_unified_diff(diff_text))
        if untracked_files:
            hits.extend(slop_scan.scan_files(untracked_files, root=repo_root))

        blocking = [h for h in hits if h.severity == "block"]
        if blocking:
            try:
                h_att, s_att = ledger.increment_stop_hook_attempts(
                    repo_root,
                    session_id=eff_sid,
                    git_state_hash=git_state_hash or "slop",
                    bucket="slop",
                )
                if h_att > 3 or s_att > 8:
                    msg = f"stop-hook continuation limit reached (hash_attempts={h_att}, session_attempts={s_att}) on slop hits in {repo_root}"
                    print(f"the-council stop_stage0: {msg}; allowing stop for human review.", file=sys.stderr)
                    _record_unverified_stop(
                        ledger,
                        repo_root=repo_root,
                        git_state_hash=git_state_hash or "slop",
                        session_id=eff_sid,
                        reason=msg,
                        blockers=[f"slop:{h.rh_id or h.rule}" for h in blocking[:4]],
                    )
                    continue
            except Exception as att_exc:
                print(f"the-council stop_stage0 attempt counter warning: {att_exc}", file=sys.stderr)
            preview = "; ".join(f"{h.rh_id or h.rule} at {h.file}:{h.line}" for h in blocking[:4])
            return {
                "decision": "continue",
                "reason": (
                    f"The Council Stage 0 detected {len(blocking)} blocking slop/anti-cheat hit(s) "
                    f"in {repo_root} ({preview}). Fix them or run MCP ServerName=\"council\" ToolName=\"gate\" before finishing."
                ),
            }

        if not git_state_hash:
            try:
                eh_att, es_att = ledger.increment_stop_hook_attempts(
                    repo_root,
                    session_id=eff_sid,
                    git_state_hash="empty_hash",
                    bucket="empty_hash",
                )
                if eh_att > 3 or es_att > 8:
                    msg = f"stop-hook continuation limit reached on empty git_state_hash in {repo_root}"
                    print(f"the-council stop_stage0: {msg}; allowing stop for human review.", file=sys.stderr)
                    _record_unverified_stop(
                        ledger,
                        repo_root=repo_root,
                        git_state_hash="empty_hash",
                        session_id=eff_sid,
                        reason=msg,
                        blockers=["empty_git_state_hash"],
                    )
                    continue
            except Exception as eh_exc:
                print(f"the-council stop_stage0 empty-hash counter warning: {eh_exc}", file=sys.stderr)
            return {
                "decision": "continue",
                "reason": f"Empty git_state_hash for {repo_root}; cannot verify Council freshness (fail-closed).",
            }

        try:
            if ledger.is_session_escalated(repo_root, session_id=eff_sid, git_state_hash=git_state_hash):
                print(
                    f"the-council stop_stage0: session {eff_sid or 'scoped'} is ESCALATED_TO_HUMAN in {repo_root} ({git_state_hash[:12]}); allowing stop for human review.",
                    file=sys.stderr,
                )
                continue
        except Exception as esc_exc:
            print(f"the-council stop_stage0 escalation check warning: {esc_exc}", file=sys.stderr)

        if pending_wait:
            continue
        allowed_panels = (
            "ceo_gate",
            "ship_gate",
            "ship_gate_audited",
            "auto",
        )
        if (
            ledger.has_fresh_verdict(
                git_state_hash,
                project_root=repo_root,
                session_id=eff_sid,
                allowed_panels=allowed_panels,
                require_stage0_pass=True,
            )
            is not None
        ):
            try:
                ledger.reset_stop_hook_attempts(repo_root, session_id=eff_sid)
            except Exception as rst_exc:
                print(f"the-council stop_stage0 reset_stop_hook_attempts warning: {rst_exc}", file=sys.stderr)
            continue

        try:
            h_att, s_att = ledger.increment_stop_hook_attempts(
                repo_root,
                session_id=eff_sid,
                git_state_hash=git_state_hash,
                bucket="verdict",
            )
            if h_att > 3 or s_att > 8:
                msg = f"stop-hook continuation limit reached (hash_attempts={h_att}, session_attempts={s_att}) for {repo_root}"
                print(f"the-council stop_stage0: {msg}; allowing stop for human review.", file=sys.stderr)
                _record_unverified_stop(
                    ledger,
                    repo_root=repo_root,
                    git_state_hash=git_state_hash,
                    session_id=eff_sid,
                    reason=msg,
                    blockers=["missing_fresh_verdict"],
                )
                continue
        except Exception as att_exc:
            print(f"the-council stop_stage0 attempt counter warning: {att_exc}", file=sys.stderr)
        short_hash = git_state_hash[:12]
        sid_hint = f', "session_id": {eff_sid!r}' if eff_sid else ""
        return {
            "decision": "continue",
            "reason": (
                f"Code edits in {repo_root} ({short_hash}) have no fresh The Council True-CEO verdict yet. "
                f"Use MCP ServerName=\"council\" (NOT \"the-council\"): call prepare_blind_envelope(repo_path=..., spec=..., panel=\"auto\"{sid_hint}) -> "
                "parallel invoke_subagent reviewers -> arbiter invoke_subagent -> adjudicate_verdicts(...) "
                "(or ServerName=\"council\" ToolName=\"gate\") before concluding."
            ),
        }

    return {"decision": "allow"}


def main() -> int:
    if _is_verified_council_subprocess():
        return _allow()

    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception as exc:
        print(f"the-council stop_stage0 stdin parse error: {exc}", file=sys.stderr)
        return _continue(f"The Council stop_stage0 stdin parse error (fail-closed): {exc}")

    try:
        result = evaluate_stop(payload)
    except Exception as exc:
        print(f"the-council stop_stage0 error: {exc}", file=sys.stderr)
        return _continue(f"The Council stop_stage0 internal error (fail-closed): {exc}")

    if result.get("decision") == "continue":
        return _continue(result.get("reason", "Council verification required before finishing."))
    return _allow()


if __name__ == "__main__":
    raise SystemExit(main())
