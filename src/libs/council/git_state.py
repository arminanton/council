"""Deterministic Git repository state hashing shared by Council MCP and hooks."""

from __future__ import annotations

import hashlib
import logging
import os
import stat
import subprocess
import time
from pathlib import Path

logger = logging.getLogger(__name__)

SUBSTANTIVE_CODE_EXTENSIONS: frozenset[str] = frozenset({
    ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".java", ".swift", ".c", ".cc", ".h", ".cpp",
    ".sh", ".bash", ".zsh",
    ".html", ".htm", ".vue", ".svelte", ".css", ".scss",
    ".yaml", ".yml",
})
SUBSTANTIVE_FILENAMES: frozenset[str] = frozenset({
    "makefile", "gnumakefile", "pyproject.toml", ".coveragerc", "setup.cfg",
    "package.json", "cargo.toml", "cmakelists.txt", "tox.ini", "pytest.ini", "ruff.toml",
})
_EPHEMERAL_CACHE_DIRS: frozenset[str] = frozenset({
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".hypothesis",
})
_ALWAYS_SKIP_DIRS: frozenset[str] = _EPHEMERAL_CACHE_DIRS | frozenset({
    ".git", ".venv", "venv", "node_modules",
})
_TOP_LEVEL_BUILD_DIRS: frozenset[str] = frozenset({
    "target", "build", "dist",
})
_NONGIT_SKIP_DIRS: frozenset[str] = _ALWAYS_SKIP_DIRS | _TOP_LEVEL_BUILD_DIRS


def _normalize_rel_parts(rel_path: str) -> tuple[list[str], bool]:
    raw = rel_path.replace("\\", "/").lstrip("/")
    while raw.startswith("./"):
        raw = raw[2:]
    is_dir = raw.endswith("/")
    parts = [p for p in raw.rstrip("/").split("/") if p]
    return parts, is_dir


def is_ignored_repo_path(rel_path: str) -> bool:
    parts, is_dir = _normalize_rel_parts(rel_path)
    dir_parts = parts if is_dir else parts[:-1]
    return (
        any(part in _ALWAYS_SKIP_DIRS for part in dir_parts)
        or bool(dir_parts and dir_parts[0] in _TOP_LEVEL_BUILD_DIRS)
    )


def _resolve_nongit_cap(explicit: int | None, env_var: str) -> int | None:
    """Resolve optional non-git cap: None or <=0 means unlimited unless positive env override."""
    if explicit is not None:
        return explicit if explicit > 0 else None
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return None
    try:
        val = int(raw)
        return val if val > 0 else None
    except ValueError:
        logger.warning("Ignoring invalid integer in %s=%r", env_var, raw)
        return None


def diagnose_nongit_dir_hash(
    dir_path: str | Path,
    *,
    max_files: int | None = None,
    max_total_bytes: int | None = None,
) -> tuple[str, str]:
    """Compute a deterministic SHA-256 of non-symlink files in a non-git directory.

    By default unlimited (``None`` or ``0``); optional caps can be passed explicitly or set
    via ``COUNCIL_NONGIT_MAX_FILES`` / ``COUNCIL_NONGIT_MAX_BYTES``.
    Returns ``(hash_str, diagnostic_reason)``. On cap/error, returns ``("", reason)``.
    """
    eff_max_files = _resolve_nongit_cap(max_files, "COUNCIL_NONGIT_MAX_FILES")
    eff_max_bytes = _resolve_nongit_cap(max_total_bytes, "COUNCIL_NONGIT_MAX_BYTES")
    try:
        root = Path(dir_path).expanduser().resolve()
        if not root.is_dir():
            return "", "not_a_directory"
        h = hashlib.sha256()
        count = 0
        total_bytes = 0
        walk_error = False

        def _on_err(_exc: OSError) -> None:
            nonlocal walk_error
            walk_error = True

        for dirpath, dirs, files in os.walk(root, followlinks=False, onerror=_on_err):
            if walk_error:
                return "", "walk_error"
            is_root = Path(dirpath) == root
            dirs[:] = sorted(
                d for d in dirs
                if d not in _ALWAYS_SKIP_DIRS
                and not (is_root and d in _TOP_LEVEL_BUILD_DIRS)
                and not os.path.islink(os.path.join(dirpath, d))
            )
            for fname in sorted(files):
                fpath = os.path.join(dirpath, fname)
                if os.path.islink(fpath):
                    continue
                rel = os.path.relpath(fpath, root).replace("\\", "/")
                if is_ignored_repo_path(rel):
                    continue
                st = os.stat(fpath, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    continue
                count += 1
                if eff_max_files is not None and count > eff_max_files:
                    return "", f"cap_exceeded:max_files={eff_max_files}"
                if eff_max_bytes is not None and total_bytes + st.st_size > eff_max_bytes:
                    return "", f"cap_exceeded:max_total_bytes={eff_max_bytes}"
                file_hash = hashlib.sha256()
                with open(fpath, "rb") as fh:
                    while True:
                        chunk = fh.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if eff_max_bytes is not None and total_bytes > eff_max_bytes:
                            return "", f"cap_exceeded:max_total_bytes={eff_max_bytes}"
                        file_hash.update(chunk)
                h.update(
                    f"{rel}\0{st.st_size}\0{file_hash.hexdigest()}\n".encode(
                        "utf-8", errors="surrogateescape"
                    )
                )
        if walk_error:
            return "", "walk_error"
        return f"nongit:{h.hexdigest()}", ""
    except OSError as exc:
        return "", f"os_error:{exc.__class__.__name__}"


def compute_nongit_dir_hash(
    dir_path: str | Path,
    *,
    max_files: int | None = None,
    max_total_bytes: int | None = None,
) -> str:
    """Compute a deterministic SHA-256 of non-symlink files in a non-git directory.

    Unlimited by default; fails closed (returns ``""`` and logs diagnostic warning) if an
    explicit cap or ``COUNCIL_NONGIT_MAX_FILES`` / ``COUNCIL_NONGIT_MAX_BYTES`` is exceeded.
    """
    digest, reason = diagnose_nongit_dir_hash(
        dir_path,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
    )
    if reason.startswith("cap_exceeded:"):
        logger.warning("compute_nongit_dir_hash(%s) failed closed: %s", dir_path, reason)
    return digest


def list_nongit_files(
    dir_path: str | Path,
    *,
    max_files: int | None = None,
) -> list[str] | None:
    """Return sorted relative regular non-symlink non-ignored files in a non-git dir, or None on error/cap."""
    eff_max_files = _resolve_nongit_cap(max_files, "COUNCIL_NONGIT_MAX_FILES")
    try:
        root = Path(dir_path).expanduser().resolve()
        if not root.is_dir():
            return None
        out: list[str] = []
        walk_error = False

        def _on_err(_exc: OSError) -> None:
            nonlocal walk_error
            walk_error = True

        for dirpath, dirs, files in os.walk(root, followlinks=False, onerror=_on_err):
            if walk_error:
                return None
            is_root = Path(dirpath) == root
            dirs[:] = sorted(
                d for d in dirs
                if d not in _ALWAYS_SKIP_DIRS
                and not (is_root and d in _TOP_LEVEL_BUILD_DIRS)
                and not os.path.islink(os.path.join(dirpath, d))
            )
            for fname in sorted(files):
                fpath = os.path.join(dirpath, fname)
                if os.path.islink(fpath):
                    continue
                rel = os.path.relpath(fpath, root).replace("\\", "/")
                if is_ignored_repo_path(rel):
                    continue
                st = os.stat(fpath, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode):
                    continue
                out.append(rel)
                if eff_max_files is not None and len(out) > eff_max_files:
                    logger.warning("list_nongit_files(%s) failed closed: max_files=%d", dir_path, eff_max_files)
                    return None
        if walk_error:
            return None
        return sorted(out)
    except OSError:
        return None


def _git(repo_path: str | Path, *args: str, timeout: float = 2.0) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(repo_path), "-c", "core.quotepath=false", *args],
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
            {
                rel
                for item in raw_items
                if item
                for rel in (item.decode("utf-8", errors="surrogateescape"),)
                if not is_ignored_repo_path(rel)
            }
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
        try:
            st = os.stat(fp, follow_symlinks=False)
        except OSError:
            return ""
        if not stat.S_ISREG(st.st_mode):
            continue
        try:
            file_hash = hashlib.sha256()
            file_len = 0
            with open(fp, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    file_len += len(chunk)
                    file_hash.update(chunk)
        except OSError:
            return ""
        h.update(f"FILE:{rel}:{file_len}\n".encode("utf-8", errors="surrogateescape"))
        h.update(file_hash.hexdigest().encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def get_recent_commit_base(repo_path: str | Path, max_age_seconds: int | None = 3600) -> str:
    """Return the base ref/SHA prior to consecutive recent first-parent commits within ``max_age_seconds``,
    or prior to ``HEAD`` when ``max_age_seconds`` is ``None``/``<= 0``. Returns ``""`` if none."""
    root = resolve_git_root(repo_path)
    if not root:
        return ""
    if max_age_seconds is None or max_age_seconds <= 0:
        head_proc = _git(root, "rev-parse", "--verify", "--end-of-options", "HEAD", timeout=3.0)
        if head_proc is None or head_proc.returncode != 0:
            return ""
        has_parent = _git(root, "rev-parse", "--verify", "--end-of-options", "HEAD^", timeout=3.0)
        if has_parent is not None and has_parent.returncode == 0:
            return "HEAD^"
        empty_proc = _git(root, "hash-object", "-t", "tree", "/dev/null", timeout=3.0)
        empty_sha = (
            empty_proc.stdout.decode("ascii", errors="ignore").strip()
            if empty_proc is not None and empty_proc.returncode == 0
            else ""
        )
        return empty_sha or "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    log_proc = _git(root, "log", "--first-parent", "-n", "50", "--format=%H %ct", timeout=3.0)
    if log_proc is None or log_proc.returncode != 0:
        return ""
    now = time.time()
    recent_shas: list[str] = []
    for line in log_proc.stdout.decode("utf-8", errors="replace").splitlines():
        parts = line.strip().split()
        if len(parts) != 2:
            continue
        sha, ts_raw = parts
        try:
            commit_ts = int(ts_raw)
        except ValueError:
            break
        if (now - commit_ts) > max_age_seconds:
            break
        recent_shas.append(sha)
    if not recent_shas:
        return ""
    oldest_sha = recent_shas[-1]
    has_parent = _git(root, "rev-parse", "--verify", f"{oldest_sha}^")
    if has_parent is not None and has_parent.returncode == 0:
        return f"{oldest_sha}^"
    empty_proc = _git(root, "hash-object", "-t", "tree", "/dev/null", timeout=3.0)
    empty_sha = (
        empty_proc.stdout.decode("ascii", errors="ignore").strip()
        if empty_proc is not None and empty_proc.returncode == 0
        else ""
    )
    return empty_sha or "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def get_recent_commit_diff(
    repo_path: str | Path,
    max_age_seconds: int = 3600,
    *,
    base_ref: str = "",
) -> tuple[str, list[str]]:
    """If ``base_ref`` is given or ``HEAD`` was committed within ``max_age_seconds``, return ``(diff_text, files)``."""
    root = resolve_git_root(repo_path)
    if not root:
        return "", []
    clean_base_ref = (base_ref or "").strip()
    if clean_base_ref:
        if clean_base_ref.startswith("-"):
            return "", []
        ver = _git(root, "rev-parse", "--verify", "--end-of-options", clean_base_ref, timeout=3.0)
        base = clean_base_ref if (ver is not None and ver.returncode == 0) else ""
    else:
        base = get_recent_commit_base(root, max_age_seconds=max_age_seconds)
    if not base or base.startswith("-"):
        return "", []
    diff_proc = _git(root, "diff", "--no-color", "--no-ext-diff", "--end-of-options", f"{base}..HEAD", timeout=5.0)
    if diff_proc is None or diff_proc.returncode != 0:
        return "", []
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")
    return diff_text, _extract_diff_files(diff_text)


def has_substantive_code_edits(files: list[str]) -> bool:
    """Return True if any path in ``files`` is a substantive code, script, config, or UI file."""
    for f in files:
        p = Path(f.strip())
        if p.suffix.lower() in SUBSTANTIVE_CODE_EXTENSIONS:
            return True
        name = p.name.lower()
        if name in SUBSTANTIVE_FILENAMES or name == "jest.config" or name.startswith("jest.config."):
            return True
    return False


def _unquote_diff_path(raw: str) -> str:
    p = raw.strip()
    if len(p) >= 2 and p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    return p


def _extract_diff_files(diff_text: str) -> list[str]:
    files: list[str] = []
    seen: set[str] = set()
    pending_old = ""
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            pending_old = ""
            continue
        if line.startswith("--- a/") or line.startswith('--- "a/'):
            raw = line[6:] if line.startswith("--- a/") else '"' + line[7:]
            pending_old = _unquote_diff_path(raw)
            continue
        if line.startswith("--- /dev/null"):
            pending_old = ""
            continue
        if line.startswith("+++ /dev/null") and pending_old:
            if pending_old not in seen:
                seen.add(pending_old)
                files.append(pending_old)
            pending_old = ""
            continue
        if line.startswith("+++ b/") or line.startswith('+++ "b/'):
            raw = line[6:] if line.startswith("+++ b/") else '"' + line[7:]
            fp = _unquote_diff_path(raw)
            pending_old = ""
            if fp and fp not in seen:
                seen.add(fp)
                files.append(fp)
    return files


def inspect_repo_changes(
    repo_path: str | Path,
    max_commit_age_seconds: int | None = 600,
    *,
    base_ref: str = "",
) -> dict[str, object]:
    """Inspect uncommitted/untracked changes and recent commits (<= max_commit_age_seconds, or HEAD against base_ref/HEAD^).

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
        # Unborn HEAD: inspect changes against git's empty tree SHA so staged/unborn
        # additions are still visible to diff inspection & slop_scan.
        empty_tree_proc = _git(root, "hash-object", "-t", "tree", "/dev/null", timeout=3.0)
        unborn_empty_sha = (
            empty_tree_proc.stdout.decode("utf-8", errors="replace").strip()
            if empty_tree_proc is not None and empty_tree_proc.returncode == 0 and empty_tree_proc.stdout.strip()
            else "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        )
        diff_proc = _git(root, "diff", unborn_empty_sha, "--no-color", "--no-ext-diff", timeout=5.0)
        uncommitted_diff = (
            diff_proc.stdout.decode("utf-8", errors="replace")
            if diff_proc is not None and diff_proc.returncode in (0, 1)
            else ""
        )

    untracked_proc = _git(root, "ls-files", "--others", "--exclude-standard", "-z", timeout=3.0)
    untracked_files: list[str] = []
    if untracked_proc is not None and untracked_proc.returncode == 0 and untracked_proc.stdout:
        untracked_files = sorted(
            {
                rel
                for item in untracked_proc.stdout.split(b"\x00")
                if item
                for rel in (item.decode("utf-8", errors="surrogateescape"),)
                if not is_ignored_repo_path(rel)
            }
        )

    uncommitted_files = _extract_diff_files(uncommitted_diff)
    for uf in untracked_files:
        if uf not in uncommitted_files:
            uncommitted_files.append(uf)

    clean_base = (base_ref or "").strip()
    recent_base = ""
    if clean_base and not clean_base.startswith("-"):
        ver_b = _git(root, "rev-parse", "--verify", "--end-of-options", clean_base, timeout=3.0)
        if ver_b is not None and ver_b.returncode == 0:
            recent_base = clean_base
    if not recent_base:
        recent_base = get_recent_commit_base(root, max_age_seconds=max_commit_age_seconds)
    if recent_base and not recent_base.startswith("-"):
        combined_proc = _git(root, "diff", "--no-color", "--no-ext-diff", "--end-of-options", recent_base, timeout=5.0)
        if combined_proc is not None and combined_proc.returncode == 0:
            combined_diff = combined_proc.stdout.decode("utf-8", errors="replace")
            combined_files = _extract_diff_files(combined_diff)
            for uf in untracked_files:
                if uf not in combined_files:
                    combined_files.append(uf)
            if has_substantive_code_edits(combined_files):
                source = "uncommitted" if (uncommitted_files or untracked_files) else "recent_commit"
                return {
                    "git_root": root,
                    "git_state_hash": git_state_hash,
                    "diff_text": combined_diff,
                    "files": combined_files,
                    "untracked_files": untracked_files,
                    "source": source,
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

    return {
        "git_root": root,
        "git_state_hash": git_state_hash,
        "diff_text": "",
        "files": uncommitted_files,
        "untracked_files": untracked_files,
        "source": "clean" if not uncommitted_files else "non_code",
        "has_substantive_edits": False,
    }
