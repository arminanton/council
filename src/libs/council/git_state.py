"""Deterministic Git repository state hashing shared by Council MCP and hooks."""

from __future__ import annotations

import hashlib
import subprocess
import time
from pathlib import Path

SUBSTANTIVE_CODE_EXTENSIONS: frozenset[str] = frozenset({
    ".rs", ".py", ".ts", ".tsx", ".js", ".go", ".java", ".swift", ".c", ".cc", ".h", ".cpp",
})


def _git(repo_path: str | Path, *args: str, timeout: float = 2.0) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(repo_path), *args],
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except Exception:
        return None


def resolve_git_root(path: str | Path) -> str | None:
    """Return the canonical git top-level directory for ``path``, or None."""
    p = Path(path).expanduser()
    if p.is_file():
        p = p.parent
    if not p.exists():
        # Walk up to nearest existing parent
        cur = p
        while not cur.exists() and cur != cur.parent:
            cur = cur.parent
        p = cur
    proc = _git(p, "rev-parse", "--show-toplevel")
    if proc is None or proc.returncode != 0:
        return None
    root = proc.stdout.decode("utf-8", errors="replace").strip()
    if not root:
        return None
    try:
        return str(Path(root).resolve())
    except Exception:
        return root


def compute_git_state_hash(repo_path: str | Path) -> str:
    """Compute a deterministic SHA-256 of HEAD + staged/unstaged/untracked state.

    Returns ``""`` if ``repo_path`` is not inside a git repository.
    """
    root = resolve_git_root(repo_path)
    if not root:
        return ""

    head_proc = _git(root, "rev-parse", "--verify", "HEAD")
    if head_proc is None:
        return ""
    if head_proc.returncode == 0:
        head_sha = head_proc.stdout.decode("utf-8", errors="replace").strip()
        diff_proc = _git(root, "diff", "HEAD", "--no-color", "--no-ext-diff", timeout=5.0)
        if diff_proc is None or diff_proc.returncode not in (0, 1):
            return ""
        diff_bytes = diff_proc.stdout
    else:
        head_sha = "UNBORN"
        cached_proc = _git(root, "diff", "--cached", "--no-color", "--no-ext-diff", timeout=5.0)
        unstaged_proc = _git(root, "diff", "--no-color", "--no-ext-diff", timeout=5.0)
        if cached_proc is None or cached_proc.returncode not in (0, 1):
            return ""
        if unstaged_proc is None or unstaged_proc.returncode not in (0, 1):
            return ""
        diff_bytes = cached_proc.stdout + b"\n--UNSTAGED--\n" + unstaged_proc.stdout

    untracked_proc = _git(root, "ls-files", "--others", "--exclude-standard", "-z", timeout=3.0)
    if untracked_proc is None or untracked_proc.returncode != 0:
        return ""
    untracked_paths: list[str] = []
    if untracked_proc.stdout:
        raw_items = untracked_proc.stdout.split(b"\x00")
        untracked_paths = sorted(
            {item.decode("utf-8", errors="surrogateescape") for item in raw_items if item}
        )

    h = hashlib.sha256()
    h.update(f"HEAD:{head_sha}\n".encode("utf-8"))
    h.update(f"DIFF_LEN:{len(diff_bytes)}\n".encode("utf-8"))
    h.update(diff_bytes)
    h.update(b"\nUNTRACKED:\n")
    root_path = Path(root)
    for rel in untracked_paths:
        fp = root_path / rel
        if fp.is_symlink():
            try:
                target = str(fp.readlink())
            except OSError:
                return ""
            h.update(f"SYMLINK:{rel}:{target}\n".encode("utf-8", errors="surrogateescape"))
            continue
        if fp.is_file():
            try:
                data = fp.read_bytes()
            except OSError:
                return ""
            h.update(f"FILE:{rel}:{len(data)}\n".encode("utf-8", errors="surrogateescape"))
            h.update(hashlib.sha256(data).hexdigest().encode("ascii"))
            h.update(b"\n")
    return h.hexdigest()


def get_recent_commit_diff(repo_path: str | Path, max_age_seconds: int = 600) -> tuple[str, list[str]]:
    """If ``HEAD`` was committed within ``max_age_seconds``, return ``(diff_text, files)``."""
    root = resolve_git_root(repo_path)
    if not root:
        return "", []
    ts_proc = _git(root, "log", "-1", "--format=%ct")
    if ts_proc is None or ts_proc.returncode != 0:
        return "", []
    try:
        commit_ts = int(ts_proc.stdout.decode("utf-8", errors="replace").strip())
    except ValueError:
        return "", []
    if (time.time() - commit_ts) > max_age_seconds:
        return "", []

    has_parent = _git(root, "rev-parse", "--verify", "HEAD~1")
    if has_parent is not None and has_parent.returncode == 0:
        diff_proc = _git(root, "diff", "HEAD~1..HEAD", "--no-color", "--no-ext-diff", timeout=5.0)
    else:
        diff_proc = _git(root, "show", "--format=", "--patch", "HEAD", "--no-color", "--no-ext-diff", timeout=5.0)
    if diff_proc is None or diff_proc.returncode != 0:
        return "", []
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")
    files: list[str] = []
    seen: set[str] = set()
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            fp = line[6:].strip()
            if fp and fp not in seen:
                seen.add(fp)
                files.append(fp)
    return diff_text, files


def has_substantive_code_edits(files: list[str]) -> bool:
    """Return True if any path in ``files`` has a substantive code extension."""
    for f in files:
        if Path(f.strip()).suffix.lower() in SUBSTANTIVE_CODE_EXTENSIONS:
            return True
    return False


def _extract_diff_files(diff_text: str) -> list[str]:
    files: list[str] = []
    seen: set[str] = set()
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            fp = line[6:].strip()
            if fp and fp not in seen:
                seen.add(fp)
                files.append(fp)
    return files


def inspect_repo_changes(repo_path: str | Path, max_commit_age_seconds: int = 600) -> dict[str, object]:
    """Inspect uncommitted/untracked changes and recent commits (<= max_commit_age_seconds).

    Returns a dict with ``git_root``, ``git_state_hash``, ``diff_text``, ``files``,
    ``untracked_files``, ``source``, and ``has_substantive_edits``.
    """
    root = resolve_git_root(repo_path)
    if not root:
        return {
            "git_root": "",
            "git_state_hash": "",
            "diff_text": "",
            "files": [],
            "untracked_files": [],
            "source": "not_git",
            "has_substantive_edits": False,
        }

    git_state_hash = compute_git_state_hash(root)
    head_proc = _git(root, "rev-parse", "--verify", "HEAD")
    if head_proc is not None and head_proc.returncode == 0:
        diff_proc = _git(root, "diff", "HEAD", "--no-color", "--no-ext-diff", timeout=5.0)
        uncommitted_diff = (
            diff_proc.stdout.decode("utf-8", errors="replace")
            if diff_proc is not None and diff_proc.returncode in (0, 1)
            else ""
        )
    else:
        cached_proc = _git(root, "diff", "--cached", "--no-color", "--no-ext-diff", timeout=5.0)
        unstaged_proc = _git(root, "diff", "--no-color", "--no-ext-diff", timeout=5.0)
        c_txt = (
            cached_proc.stdout.decode("utf-8", errors="replace")
            if cached_proc is not None and cached_proc.returncode in (0, 1)
            else ""
        )
        u_txt = (
            unstaged_proc.stdout.decode("utf-8", errors="replace")
            if unstaged_proc is not None and unstaged_proc.returncode in (0, 1)
            else ""
        )
        uncommitted_diff = "\n".join(part for part in (c_txt, u_txt) if part.strip())

    untracked_proc = _git(root, "ls-files", "--others", "--exclude-standard", "-z", timeout=3.0)
    untracked_files: list[str] = []
    if untracked_proc is not None and untracked_proc.returncode == 0 and untracked_proc.stdout:
        untracked_files = sorted(
            {item.decode("utf-8", errors="surrogateescape") for item in untracked_proc.stdout.split(b"\x00") if item}
        )

    uncommitted_files = _extract_diff_files(uncommitted_diff)
    for uf in untracked_files:
        if uf not in uncommitted_files:
            uncommitted_files.append(uf)

    if has_substantive_code_edits(uncommitted_files):
        return {
            "git_root": root,
            "git_state_hash": git_state_hash,
            "diff_text": uncommitted_diff,
            "files": uncommitted_files,
            "untracked_files": untracked_files,
            "source": "uncommitted",
            "has_substantive_edits": True,
        }

    recent_diff, recent_files = get_recent_commit_diff(root, max_age_seconds=max_commit_age_seconds)
    if recent_diff and has_substantive_code_edits(recent_files):
        return {
            "git_root": root,
            "git_state_hash": git_state_hash,
            "diff_text": recent_diff,
            "files": recent_files,
            "untracked_files": [],
            "source": "recent_commit",
            "has_substantive_edits": True,
        }

    return {
        "git_root": root,
        "git_state_hash": git_state_hash,
        "diff_text": "",
        "files": uncommitted_files,
        "untracked_files": untracked_files,
        "source": "clean" if not uncommitted_files else "non_code",
        "has_substantive_edits": False,
    }
