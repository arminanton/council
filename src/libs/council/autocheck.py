"""Auto-drafted verification gates — make grounding work WITHOUT author effort.

The deterministic harness (``verification.py``) can run a criterion's check and
ground its satisfaction in a real exit code. But requiring the goal author to hand-
write ``{verify: <cmd>}`` tokens defeats the point for the common case: a person who
types ``/autopilot goal "fix the failing tests"`` will never add tokens, so the
harness would be a no-op exactly when it's most needed.

This module closes that gap. At contract-freeze time it:

  1. DETECTS the project's own checks from its config files — pytest/tox/nox from
     ``pyproject.toml``/``pytest.ini``/``tests/``; ``go test`` from ``go.mod``;
     ``cargo test`` from ``Cargo.toml``; ``npm/pnpm/yarn test`` from
     ``package.json`` (only when a real ``test`` script exists); ``ruff``/``mypy``
     when configured; ``make <target>`` when a Makefile has test/lint/build. Every
     detected command is validated through the SAME read-only allowlist the harness
     enforces, so auto-draft can never introduce a command the harness would refuse.

  2. ATTACHES a detected check to each agent-achievable criterion that lacks one —
     by keyword (a "tests pass" criterion gets the test command, a "lint clean" one
     gets the linter, …), and falls back to the project's primary check for a
     generic criterion. An optional LLM seam can do the mapping when present; the
     deterministic keyword mapper is the always-available default (no LLM required).

  3. SYNTHESIZES criteria when the goal has NONE (a bare one-line goal). "fix the
     failing tests" parses to zero bullet criteria today; here we add a single
     agent-achievable criterion bound to the detected primary check, so the bare
     goal still gets a real gate.

The result: ``/autopilot goal "<text>"`` and ``/autopilot goal <file.md>`` both get
grounded gates automatically, with no token syntax and no opt-in, while every
executed command still passes the conservative allowlist. Auto-draft is best-effort
and fail-soft: any detection error yields the original contract unchanged.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

from . import verification as _verification
from .contract import (
    AGENT_ACHIEVABLE,
    AcceptanceContract,
    Criterion,
)

logger = logging.getLogger(__name__)

_TRUTHY = {"1", "true", "yes", "on"}


def autodraft_enabled(agent: Any = None) -> bool:
    """Whether to auto-draft verification gates. Default ON — this is the whole
    point (zero-effort grounding for a plain ``/autopilot goal``). Disable with
    autopilot.autodraft_checks=false / AUTOPILOT_AUTODRAFT_CHECKS=0."""
    if agent is not None:
        val = getattr(agent, "_autopilot_autodraft_checks", None)
        if val is not None:
            return bool(val)
    env = os.environ.get("AUTOPILOT_AUTODRAFT_CHECKS", "").strip().lower()
    if env in {"0", "false", "no", "off"}:
        return False
    return True


# --------------------------------------------------------------------------- #
# project check detection                                                      #
# --------------------------------------------------------------------------- #
# Each detector is (kind, command, marker-predicate). ``kind`` keys the keyword
# mapper below. The command is what the engine will run — every one is built from
# allowlisted read-only/test verbs only.
def _exists(root: str, *names: str) -> bool:
    return any(os.path.exists(os.path.join(root, n)) for n in names)


def _read(root: str, name: str, limit: int = 20000) -> str:
    try:
        with open(os.path.join(root, name), "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except Exception:  # noqa: BLE001
        return ""


def _has_python_tests(root: str) -> bool:
    try:
        for entry in os.listdir(root):
            if entry.endswith(".py") and (entry.startswith("test_") or entry.endswith("_test.py")):
                if os.path.isfile(os.path.join(root, entry)):
                    return True
    except OSError as exc:
        logger.debug("autocheck root python test scan skipped (%s): %s", root, exc)
    for dname in ("tests", "test"):
        tdir = os.path.join(root, dname)
        if not os.path.isdir(tdir):
            continue
        try:
            for entry in os.listdir(tdir):
                if entry.endswith(".py"):
                    return True
                sub = os.path.join(tdir, entry)
                if os.path.isdir(sub):
                    for sub_entry in os.listdir(sub):
                        if sub_entry.endswith(".py"):
                            return True
        except OSError:
            continue
    return False


def detect_project_checks(root: str) -> dict[str, str]:
    """Return an ordered ``{kind: command}`` map of checks detected from ``root``.

    Deterministic, read-only (only reads config files), and conservative: a check is
    emitted only when its tool is actually configured for this project. Every command
    is allowlist-validated before inclusion, so this can never surface a command the
    harness would refuse.
    """
    checks: dict[str, str] = {}
    try:
        # --- Rust ---
        if _exists(root, "Cargo.toml"):
            checks.setdefault("test", "cargo test")
            checks.setdefault("build", "cargo check")
        # --- Go ---
        if _exists(root, "go.mod"):
            checks.setdefault("test", "go test ./...")
            checks.setdefault("build", "go build ./...")
            checks.setdefault("vet", "go vet ./...")
        # --- Node: only when a real test script exists (avoid the npm default
        #     "no test specified" exit-1 trap) ---
        pkg = _read(root, "package.json")
        if pkg:
            try:
                scripts = (json.loads(pkg).get("scripts") or {}) if pkg.strip() else {}
            except Exception:  # noqa: BLE001
                scripts = {}
            mgr = "pnpm" if _exists(root, "pnpm-lock.yaml") else ("yarn" if _exists(root, "yarn.lock") else "npm")
            if isinstance(scripts, dict):
                if scripts.get("test") and "no test specified" not in str(scripts.get("test")):
                    checks.setdefault("test", f"{mgr} test")
                if scripts.get("lint"):
                    checks.setdefault("lint", f"{mgr} run lint")
                if scripts.get("build"):
                    checks.setdefault("build", f"{mgr} run build")
        # --- Make targets (precede Python in native CMake/Rust/Go repos) ---
        mk = _read(root, "Makefile") or _read(root, "makefile")
        has_native_manifest = _exists(root, "CMakeLists.txt", "Cargo.toml", "go.mod")
        if mk and has_native_manifest:
            for tgt in ("test", "lint", "check"):
                if re.search(rf"^{tgt}\s*:", mk, re.MULTILINE):
                    checks.setdefault(tgt if tgt != "check" else "test", f"make {tgt}")
        # --- Python: pytest / tox / nox ---
        pyproject = _read(root, "pyproject.toml")
        if _has_pytest_configured(root):
            checks.setdefault("test", "pytest -q")
        if "[tool.ruff" in pyproject or _exists(root, "ruff.toml", ".ruff.toml"):
            checks.setdefault("lint", "ruff check .")
        if "[tool.mypy" in pyproject or _exists(root, "mypy.ini", ".mypy.ini"):
            checks.setdefault("type", "mypy .")
        # --- Make targets (only the read-only-ish ones) ---
        if mk and not has_native_manifest:
            for tgt in ("test", "lint", "check"):
                if re.search(rf"^{tgt}\s*:", mk, re.MULTILINE):
                    checks.setdefault(tgt if tgt != "check" else "test", f"make {tgt}")
    except Exception as exc:  # noqa: BLE001 — detection must never crash freeze
        logger.debug("autopilot: project check detection failed (%s)", exc)

    # validate every detected command through the harness allowlist; drop any that
    # would be refused (defense in depth — detection should only ever emit safe cmds)
    safe: dict[str, str] = {}
    for kind, cmd in checks.items():
        ok, _reason = _verification.validate_command(cmd)
        if ok:
            safe[kind] = cmd
        else:
            logger.debug("autopilot: dropped non-allowlisted auto-check %r (%s)", cmd, _reason)
    return safe


_SCOPED_SKIP_DIRS = frozenset({
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
    "__pycache__",
})


_SUBPROJECT_MANIFESTS = (
    "Cargo.toml",
    "go.mod",
    "package.json",
    "pyproject.toml",
    "pytest.ini",
    "tox.ini",
    "setup.cfg",
    "Makefile",
    "makefile",
    "CMakeLists.txt",
)

_PYTHON_CONFIG_BASENAMES = frozenset({
    "pyproject.toml",
    "pytest.ini",
    "tox.ini",
    "setup.cfg",
    "setup.py",
    "conftest.py",
    "mypy.ini",
    ".mypy.ini",
    "ruff.toml",
    ".ruff.toml",
})


def _has_pytest_configured(root: str) -> bool:
    pyproject = _read(root, "pyproject.toml")
    return (
        _exists(root, "pytest.ini", "tox.ini", "setup.cfg", "conftest.py")
        or "pytest" in pyproject
        or _has_python_tests(root)
    )


def _is_python_check(cmd: str) -> bool:
    first = (cmd.strip().split() or [""])[0]
    base = os.path.basename(first)
    return base in {"pytest", "python", "python3", "tox", "nox", "mypy", "pyright", "ruff", "flake8", "pylint"}


def _sub_has_python_changes(root_path: str, sub: str, changed_files: list[str]) -> bool:
    sub_real = os.path.realpath(os.path.abspath(sub))
    sub_prefix = sub_real.rstrip(os.sep) + os.sep
    for rel in changed_files:
        if not isinstance(rel, str) or not rel.strip():
            continue
        fp = rel.strip()
        full = os.path.realpath(os.path.abspath(fp if os.path.isabs(fp) else os.path.join(root_path, fp)))
        if not (full == sub_real or full.startswith(sub_prefix)):
            continue
        base = os.path.basename(full)
        if full.endswith((".py", ".pyi")) or base in _PYTHON_CONFIG_BASENAMES:
            return True
    return False


def detect_scoped_project_checks(
    root: str,
    changed_files: list[str] | None = None,
) -> list[tuple[str, str, str]]:
    """Detect project checks at ``root`` and in matching changed-file
    subdirectories (falling back to depth-1 subdirs when neither ``root`` nor
    changed-file ancestors match).

    Returns a deduplicated list of ``(sub_workdir, kind, cmd)`` tuples.
    """
    root_path = os.path.realpath(os.path.abspath(root))
    results: list[tuple[str, str, str]] = []
    seen_entries: set[tuple[str, str, str]] = set()

    top_checks = detect_project_checks(root_path)
    if top_checks:
        has_native_root = _exists(root_path, "CMakeLists.txt", "Cargo.toml", "go.mod")
        py_changed_root = _sub_has_python_changes(root_path, root_path, changed_files) if changed_files else True
        for kind, cmd in top_checks.items():
            if has_native_root and not py_changed_root and _is_python_check(cmd):
                continue
            item = (root_path, kind, cmd)
            if item not in seen_entries:
                seen_entries.add(item)
                results.append(item)
        if has_native_root and py_changed_root and _has_pytest_configured(root_path):
            py_item = (root_path, "test", "pytest -q")
            if py_item not in seen_entries and _verification.validate_command("pytest -q")[0]:
                seen_entries.add(py_item)
                results.append(py_item)

    candidate_dirs: list[str] = []
    seen_dirs: set[str] = set()

    def _add_dir(d: str) -> None:
        ad = os.path.abspath(d)
        if os.path.islink(ad):
            return
        real_ad = os.path.realpath(ad)
        if real_ad == root_path or not real_ad.startswith(root_path + os.sep) or real_ad in seen_dirs:
            return
        rel_parts = os.path.relpath(real_ad, root_path).split(os.sep)
        if any(part in _SCOPED_SKIP_DIRS for part in rel_parts):
            return
        if os.path.isdir(real_ad):
            seen_dirs.add(real_ad)
            candidate_dirs.append(real_ad)

    for rel in changed_files or []:
        if not isinstance(rel, str) or not rel.strip():
            continue
        fp = rel.strip()
        full = fp if os.path.isabs(fp) else os.path.join(root_path, fp)
        cur = os.path.abspath(full if os.path.isdir(full) else os.path.dirname(full))
        ancestors: list[str] = []
        while cur.startswith(root_path + os.sep):
            ancestors.append(cur)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
        for anc in ancestors:
            _add_dir(anc)

    def _scan_sub_dirs(dirs: list[str]) -> None:
        for sub in dirs:
            if not _exists(sub, *_SUBPROJECT_MANIFESTS):
                continue
            sub_checks = detect_project_checks(sub)
            has_native_manifest = _exists(sub, "CMakeLists.txt", "Cargo.toml", "go.mod")
            py_changed = _sub_has_python_changes(root_path, sub, changed_files) if changed_files else True
            for kind, cmd in sub_checks.items():
                if has_native_manifest and not py_changed and _is_python_check(cmd):
                    continue
                item = (sub, kind, cmd)
                if item not in seen_entries:
                    seen_entries.add(item)
                    results.append(item)
            if has_native_manifest and py_changed and _has_pytest_configured(sub):
                py_item = (sub, "test", "pytest -q")
                if py_item not in seen_entries and _verification.validate_command("pytest -q")[0]:
                    seen_entries.add(py_item)
                    results.append(py_item)

    _scan_sub_dirs(candidate_dirs)

    if not results:
        fallback_dirs: list[str] = []
        seen_fallback = set(candidate_dirs)
        try:
            for entry in sorted(os.listdir(root_path)):
                if entry in _SCOPED_SKIP_DIRS or entry.startswith("."):
                    continue
                cand = os.path.join(root_path, entry)
                if os.path.islink(cand):
                    continue
                real_cand = os.path.realpath(cand)
                if not real_cand.startswith(root_path + os.sep) or real_cand == root_path:
                    continue
                if os.path.isdir(real_cand) and real_cand not in seen_fallback:
                    seen_fallback.add(real_cand)
                    fallback_dirs.append(real_cand)
        except OSError as exc:
            logger.debug("autopilot: failed listing %s (%s)", root_path, exc)
        _scan_sub_dirs(fallback_dirs)

    return results


# Keyword → check-kind mapping. Split into SPECIFIC keywords (name the tool/domain
# unambiguously → weight 3) and GENERIC outcome words (could fit several kinds →
# weight 1). This makes "type checks pass" map to the type checker (specific "type"
# beats generic "pass"/"check") rather than to the test runner.
_KIND_KEYWORDS_SPECIFIC = {
    "test": ("test", "spec", "unit", "integration", "suite", "pytest", "jest", "regression"),
    "lint": ("lint", "ruff", "flake", "eslint", "style", "format", "pep8"),
    "type": ("type", "mypy", "tsc", "typecheck", "typing", "annotation"),
    "build": ("build", "compile", "bundle", "binary", "package", "link"),
    "vet": ("vet", "govet"),
}
_KIND_KEYWORDS_GENERIC = {
    "test": ("pass", "green", "ci", "passing", "fail"),
    "lint": ("clean", "lint-clean"),
    "type": (),
    "build": ("builds", "compiles"),
    "vet": (),
}


def _pick_check_for(text: str, checks: dict[str, str]) -> str:
    """Choose the most appropriate detected command for a criterion's text.

    A SPECIFIC keyword (names the tool/domain) is weighted above a GENERIC outcome
    word, so "type checks pass" → mypy (specific "type") not pytest (generic "pass").
    """
    low = text.lower()
    best_kind, best_score = "", 0
    for kind in checks:
        score = 3 * sum(1 for kw in _KIND_KEYWORDS_SPECIFIC.get(kind, ()) if kw in low)
        score += 1 * sum(1 for kw in _KIND_KEYWORDS_GENERIC.get(kind, ()) if kw in low)
        if score > best_score:
            best_kind, best_score = kind, score
    if best_kind:
        return checks[best_kind]
    return ""  # no keyword match — caller decides whether to use a primary default


def _primary_check(checks: dict[str, str]) -> str:
    """The single most representative check for a generic/sole criterion."""
    for kind in ("test", "build", "lint", "type", "vet"):
        if kind in checks:
            return checks[kind]
    return next(iter(checks.values()), "")


# --------------------------------------------------------------------------- #
# optional LLM mapping seam (deterministic keyword mapper is the default)      #
# --------------------------------------------------------------------------- #
def _llm_map_checks(goal_text: str, criteria: list, checks: dict[str, str],
                    council_model: str = "") -> dict[str, str]:
    """Optional: ask an auxiliary model to map criterion_id -> command, choosing
    only from the detected ``checks`` commands. Returns {} on any failure, so the
    deterministic keyword mapper governs. Never raises."""
    try:
        from .client import call_model
        from .config import load_config, runtime_provider
        from .parsing import extract_json_object

        cfg = load_config()
        provider, default_model = runtime_provider(cfg)
        model = council_model or default_model
        crit_lines = "\n".join(f"- {c.id}: {c.text}" for c in criteria)
        cmd_lines = "\n".join(f"- {k}: {v}" for k, v in checks.items())
        sys = (
            "You map acceptance criteria to verification commands for an autonomous "
            "agent. Choose ONLY from the provided commands (or empty if none fits). "
            'Respond with ONLY one JSON object: {"map": [{"id": "C01", "command": '
            '"pytest -q"}]}. Use a command verbatim from the list; do not invent one.'
        )
        user = f"GOAL:\n{goal_text[:1500]}\n\nCRITERIA:\n{crit_lines}\n\nAVAILABLE COMMANDS:\n{cmd_lines}"
        resp = call_model(sys, user, provider=provider, model=model, max_tokens=500)
        data = extract_json_object(resp.text) or {}
        allowed = set(checks.values())
        out: dict[str, str] = {}
        for item in (data.get("map") or []):
            cid = str(item.get("id", "")).strip()
            cmd = str(item.get("command", "")).strip()
            if cid and cmd in allowed:
                out[cid] = cmd
        return out
    except Exception as exc:  # noqa: BLE001
        logger.debug("autopilot: LLM check-mapping unavailable (%s)", exc)
        return {}


# --------------------------------------------------------------------------- #
# public API — draft checks into a contract                                    #
# --------------------------------------------------------------------------- #
def autodraft_contract(
    contract: AcceptanceContract,
    *,
    goal_text: str,
    root: str,
    use_llm: bool = False,
    council_model: str = "",
) -> AcceptanceContract:
    """Return a contract whose agent-achievable criteria carry auto-drafted
    ``verify_cmd``s wherever they lacked one, plus a synthesized criterion when the
    goal had none. Fail-soft: returns the input contract unchanged on any problem or
    when no project checks are detectable.

    The frozen content-hash is recomputed so the auto-drafted commands are part of
    the immutable contract (they cannot drift mid-run, same guarantee as authored
    criteria).
    """
    try:
        checks = detect_project_checks(root)
        if not checks:
            return contract

        existing = list(contract.criteria)
        # 1) synthesize a criterion if the goal produced none
        if not existing:
            primary = _primary_check(checks)
            if not primary:
                return contract
            synth = Criterion(
                id="C01",
                text=_synth_text(goal_text, primary),
                satisfiability=AGENT_ACHIEVABLE,
                verify_cmd=primary,
            )
            return _refrozen(AcceptanceContract(criteria=(synth,), source_len=contract.source_len), goal_text)

        # 2) optional LLM mapping (only for criteria lacking a command)
        llm_map: dict[str, str] = {}
        needing = [c for c in existing if c.satisfiability == AGENT_ACHIEVABLE and not c.verify_cmd]
        if use_llm and needing:
            llm_map = _llm_map_checks(goal_text, needing, checks, council_model=council_model)

        # 3) attach a check to each agent-achievable criterion that lacks one
        new_crits: list = []
        drafted = 0
        for c in existing:
            if c.satisfiability == AGENT_ACHIEVABLE and not c.verify_cmd:
                cmd = llm_map.get(c.id) or _pick_check_for(c.text, checks)
                # only fall back to the primary check when the criterion looks like a
                # build/verify outcome, not for e.g. a docs criterion that no check covers
                if not cmd and _looks_verifiable(c.text):
                    cmd = _primary_check(checks)
                if cmd:
                    c = Criterion(id=c.id, text=c.text, satisfiability=c.satisfiability, verify_cmd=cmd)
                    drafted += 1
            new_crits.append(c)
        if not drafted:
            return contract
        logger.info("autopilot: auto-drafted %d verification gate(s) from project checks %s",
                    drafted, list(checks.values()))
        return _refrozen(AcceptanceContract(criteria=tuple(new_crits), source_len=contract.source_len), goal_text)
    except Exception as exc:  # noqa: BLE001 — auto-draft must never break freeze
        logger.debug("autopilot: autodraft failed (%s)", exc)
        return contract


_VERIFIABLE_HINTS = (
    "test", "pass", "build", "compile", "lint", "type", "green", "ci", "suite",
    "spec", "run", "works", "succeed", "zero error", "no error", "no warning",
    "clean", "fix", "bug", "fail",
)


def _looks_verifiable(text: str) -> bool:
    low = text.lower()
    return any(h in low for h in _VERIFIABLE_HINTS)


def _synth_text(goal_text: str, primary: str) -> str:
    g = " ".join((goal_text or "").split())[:160] or "the goal"
    return f"The work for «{g}» is complete and the project's checks pass ({primary})"


def run_diff_scoped_static_checks(
    root: str,
    diff_text: str,
    diff_files: list[str] | None = None,
    *,
    timeout: float = 45.0,
) -> dict[str, Any]:
    """Run installed static analyzers (ruff, mypy, pyright, tsc, cargo clippy --offline) scoped
    to changed files and separate errors on modified lines from pre-existing debt.

    Returns ``{"ran": [...], "diff_errors": [...], "preexisting_notes": [...], "skipped_checks": [...], "receipts": [...]}``.
    """
    import json
    import shutil
    import subprocess
    import sys
    import tempfile
    from pathlib import Path

    from .dossier import parse_diff_hunks

    hunks = parse_diff_hunks(diff_text)
    changed = [f for f in (diff_files or list(hunks.keys())) if f]
    py_files = [f for f in changed if f.endswith(".py") and os.path.isfile(os.path.join(root, f))]
    ts_files = [f for f in changed if f.endswith((".ts", ".tsx")) and os.path.isfile(os.path.join(root, f))]
    has_cargo = os.path.isfile(os.path.join(root, "Cargo.toml"))
    rs_changed = any(f.endswith(".rs") or os.path.basename(f) == "Cargo.toml" for f in changed)

    def _in_hunk(rel: str, lineno: int) -> bool:
        ranges = hunks.get(rel) or []
        if not ranges:
            return True
        return any((s - 1) <= lineno <= (e + 1) for s, e in ranges)

    def _find_tool(name: str) -> str | None:
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        exe_dir_res = Path(exe_dir).resolve()
        root_res = Path(root).resolve()
        for repo_cand in (
            os.path.join(root, ".venv", "bin", name),
            os.path.join(root, "venv", "bin", name),
        ):
            if os.path.lexists(repo_cand):
                if os.path.isfile(repo_cand) and os.access(repo_cand, os.X_OK):
                    try:
                        if Path(repo_cand).resolve().is_relative_to(root_res):
                            return repo_cand
                    except OSError as exc:
                        logger.debug("repo tool resolve skipped (%s): %s", repo_cand, exc)
                # Fail closed when a repo-local venv binary/symlink escapes root_res
                return None
        own_cand = os.path.join(exe_dir, name)
        if os.path.isfile(own_cand) and os.access(own_cand, os.X_OK):
            try:
                if Path(own_cand).resolve().is_relative_to(exe_dir_res):
                    return own_cand
            except OSError as exc:
                logger.debug("exe_dir tool resolve skipped (%s): %s", own_cand, exc)
        return shutil.which(name)

    def _run_confined_static(cmd: list[str], *, tool_timeout: float) -> subprocess.CompletedProcess[str]:
        root_p = Path(root).resolve()
        ephemeral_root = Path(tempfile.mkdtemp(prefix="council-static-"))
        try:
            for sub in ("home/.config", "home/.cache", "home/.local/share", "home/.local/state", "tmp"):
                (ephemeral_root / sub).mkdir(parents=True, exist_ok=True)
            venv_root: Path | None = None
            for vname in (".venv", "venv"):
                if (root_p / vname).is_dir() and not (root_p / vname).is_symlink():
                    venv_root = root_p
                    break
            env = _verification._scrubbed_env(
                str(root_p),
                include_workdir_venv=venv_root is not None,
                venv_root=venv_root,
                ephemeral_root=ephemeral_root,
            )
            ll_preexec, _ll_abi = _verification._build_landlock_preexec(
                root_p,
                ephemeral_root,
                venv_root=venv_root,
            )

            def _preexec() -> None:
                os.setsid()
                if ll_preexec is not None:
                    ll_preexec()

            return subprocess.run(
                cmd,
                cwd=str(root_p),
                env=env,
                preexec_fn=_preexec,
                capture_output=True,
                text=True,
                timeout=tool_timeout,
                check=False,
            )
        finally:
            shutil.rmtree(ephemeral_root, ignore_errors=True)

    ran: list[str] = []
    diff_errors: list[str] = []
    preexisting_notes: list[str] = []
    skipped_checks: list[dict[str, str]] = []
    receipts: list[dict[str, Any]] = []

    if py_files:
        ruff_bin = _find_tool("ruff")
        if ruff_bin:
            ran.append("ruff")
            try:
                pyproject_txt = _read(root, "pyproject.toml")
                ruff_configured = "[tool.ruff" in pyproject_txt or _exists(root, "ruff.toml", ".ruff.toml")
                base_ruff_cmd = [ruff_bin, "check", "--output-format", "concise"]
                if not ruff_configured:
                    base_ruff_cmd.extend(["--isolated", "--select", "E9,F63,F7,F82"])
                in_diff: list[str] = []
                pre_cnt = 0
                ruff_err_rc: int | None = None
                ruff_err_tail = ""
                for idx in range(0, len(py_files), 30):
                    batch = py_files[idx : idx + 30]
                    proc = _run_confined_static([*base_ruff_cmd, "--", *batch], tool_timeout=timeout)
                    parsed_any = False
                    for line in (proc.stdout or "").splitlines():
                        m = re.match(r"^([^:\s]+):(\d+):\d+:\s*(.+)$", line.strip())
                        if not m:
                            continue
                        parsed_any = True
                        rel_f, ln_s, msg = m.group(1), int(m.group(2)), m.group(3)
                        if _in_hunk(rel_f, ln_s):
                            in_diff.append(f"ruff:{rel_f}:{ln_s}: {msg[:120]}")
                        else:
                            pre_cnt += 1
                    if proc.returncode not in (0, 1) or (proc.returncode != 0 and not parsed_any):
                        ruff_err_rc = proc.returncode or 1
                        ruff_err_tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:800]
                        break
                if ruff_err_rc is not None:
                    diff_errors.append(f"ruff: tool error (exit {ruff_err_rc}): {ruff_err_tail[:120]}")
                    receipts.append({
                        "criterion_id": "stage0_ruff_diff",
                        "command": f"ruff check -- {' '.join(py_files[:5])}",
                        "status": "error",
                        "exit_code": ruff_err_rc,
                        "stdout_tail": "",
                        "stderr_tail": ruff_err_tail or f"ruff failed with exit {ruff_err_rc}",
                        "trusted": False,
                    })
                else:
                    diff_errors.extend(in_diff)
                    if pre_cnt:
                        preexisting_notes.append(f"ruff: {pre_cnt} pre-existing lint note(s) outside diff hunks")
                    receipts.append({
                        "criterion_id": "stage0_ruff_diff",
                        "command": f"ruff check -- {' '.join(py_files[:5])}",
                        "status": "fail" if in_diff else "pass",
                        "exit_code": 1 if in_diff else 0,
                        "stdout_tail": "\n".join(in_diff[:10]) or f"0 diff-hunk errors ({pre_cnt} pre-existing outside diff)",
                        "stderr_tail": "",
                        "trusted": True,
                    })
            except Exception as exc:
                diff_errors.append(f"ruff: exception ({exc})")
                receipts.append({
                    "criterion_id": "stage0_ruff_diff",
                    "command": f"ruff check -- {' '.join(py_files[:5])}",
                    "status": "error",
                    "exit_code": 1,
                    "stdout_tail": "",
                    "stderr_tail": str(exc)[:400],
                    "trusted": False,
                })
        else:
            reason = "ruff binary not found"
            preexisting_notes.append(f"ruff skipped: {reason}")
            skipped_checks.append({"tool": "ruff", "status": "skipped", "reason": reason})

        mypy_bin = _find_tool("mypy")
        if mypy_bin:
            ran.append("mypy")
            try:
                in_diff_m: list[str] = []
                pre_m = 0
                mypy_err_rc: int | None = None
                mypy_err_tail = ""
                for idx in range(0, len(py_files), 30):
                    batch = py_files[idx : idx + 30]
                    proc = _run_confined_static(
                        [mypy_bin, "--ignore-missing-imports", "--follow-imports=silent", "--no-error-summary", "--", *batch],
                        tool_timeout=timeout,
                    )
                    parsed_any = False
                    for line in (proc.stdout or "").splitlines():
                        m = re.match(r"^([^:\s]+):(\d+)(?::\d+)?:\s*error:\s*(.+)$", line.strip())
                        if not m:
                            continue
                        parsed_any = True
                        rel_f, ln_s, msg = m.group(1), int(m.group(2)), m.group(3)
                        if _in_hunk(rel_f, ln_s):
                            in_diff_m.append(f"mypy:{rel_f}:{ln_s}: {msg[:120]}")
                        else:
                            pre_m += 1
                    if proc.returncode not in (0, 1) or (proc.returncode != 0 and not parsed_any):
                        mypy_err_rc = proc.returncode or 1
                        mypy_err_tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:800]
                        break
                if mypy_err_rc is not None:
                    diff_errors.append(f"mypy: tool error (exit {mypy_err_rc}): {mypy_err_tail[:120]}")
                    receipts.append({
                        "criterion_id": "stage0_mypy_diff",
                        "command": f"mypy -- {' '.join(py_files[:5])}",
                        "status": "error",
                        "exit_code": mypy_err_rc,
                        "stdout_tail": "",
                        "stderr_tail": mypy_err_tail or f"mypy failed with exit {mypy_err_rc}",
                        "trusted": False,
                    })
                else:
                    diff_errors.extend(in_diff_m)
                    if pre_m:
                        preexisting_notes.append(f"mypy: {pre_m} pre-existing type note(s) outside diff hunks")
                    receipts.append({
                        "criterion_id": "stage0_mypy_diff",
                        "command": f"mypy -- {' '.join(py_files[:5])}",
                        "status": "fail" if in_diff_m else "pass",
                        "exit_code": 1 if in_diff_m else 0,
                        "stdout_tail": "\n".join(in_diff_m[:10]) or f"0 diff-hunk errors ({pre_m} pre-existing outside diff)",
                        "stderr_tail": "",
                        "trusted": True,
                    })
            except Exception as exc:
                diff_errors.append(f"mypy: exception ({exc})")
                receipts.append({
                    "criterion_id": "stage0_mypy_diff",
                    "command": f"mypy -- {' '.join(py_files[:5])}",
                    "status": "error",
                    "exit_code": 1,
                    "stdout_tail": "",
                    "stderr_tail": str(exc)[:400],
                    "trusted": False,
                })
        else:
            reason = "mypy binary not found"
            preexisting_notes.append(f"mypy skipped: {reason}")
            skipped_checks.append({"tool": "mypy", "status": "skipped", "reason": reason})

        pyright_bin = _find_tool("pyright")
        pyright_configured = os.path.isfile(os.path.join(root, "pyrightconfig.json")) or "[tool.pyright" in _read(root, "pyproject.toml")
        if not pyright_bin:
            reason = "pyright binary not found"
            preexisting_notes.append(f"pyright skipped: {reason}")
            skipped_checks.append({"tool": "pyright", "status": "skipped", "reason": reason})
        elif not pyright_configured:
            reason = "pyright not configured (no pyrightconfig.json or [tool.pyright])"
            preexisting_notes.append(f"pyright skipped: {reason}")
            skipped_checks.append({"tool": "pyright", "status": "skipped", "reason": reason})
        else:
            ran.append("pyright")
            try:
                in_diff_p: list[str] = []
                pre_p = 0
                pyright_err_rc: int | None = None
                pyright_err_tail = ""
                for idx in range(0, len(py_files), 30):
                    batch = py_files[idx : idx + 30]
                    proc = _run_confined_static([pyright_bin, "--outputjson", "--", *batch], tool_timeout=timeout)
                    raw_out = (proc.stdout or "").strip()
                    try:
                        pdata = json.loads(raw_out) if raw_out else None
                    except ValueError:
                        pdata = None
                    if not isinstance(pdata, dict) or not isinstance(pdata.get("generalDiagnostics"), list):
                        pyright_err_rc = proc.returncode or 1
                        pyright_err_tail = ((proc.stderr or "") + "\n" + raw_out).strip()[:800] or "invalid or missing pyright JSON"
                        break
                    diags = pdata["generalDiagnostics"]
                    parsed_err_diag = False
                    for diag in diags:
                        if not isinstance(diag, dict):
                            continue
                        if str(diag.get("severity") or "").lower() != "error":
                            continue
                        fpath = str(diag.get("file") or "")
                        if not fpath:
                            continue
                        parsed_err_diag = True
                        rel_f = os.path.relpath(fpath, root).replace("\\", "/") if os.path.isabs(fpath) else fpath.replace("\\", "/")
                        rng = diag.get("range")
                        start_obj = rng.get("start") if isinstance(rng, dict) else {}
                        ln_s = int((start_obj.get("line", 0) if isinstance(start_obj, dict) else 0)) + 1
                        msg = str(diag.get("message") or "").splitlines()[0][:120]
                        if _in_hunk(rel_f, ln_s):
                            in_diff_p.append(f"pyright:{rel_f}:{ln_s}: {msg}")
                        else:
                            pre_p += 1
                    if (proc.returncode != 0 and not parsed_err_diag) or (proc.stderr or "").strip():
                        pyright_err_rc = proc.returncode or 1
                        pyright_err_tail = ((proc.stderr or "") + "\n" + raw_out).strip()[:800] or f"pyright exited {proc.returncode} without diagnostics"
                        break
                if pyright_err_rc is not None:
                    diff_errors.append(f"pyright: tool error (exit {pyright_err_rc}): {pyright_err_tail[:120]}")
                    receipts.append({
                        "criterion_id": "stage0_pyright_diff",
                        "command": f"pyright --outputjson -- {' '.join(py_files[:5])}",
                        "status": "error",
                        "exit_code": pyright_err_rc,
                        "stdout_tail": "",
                        "stderr_tail": pyright_err_tail,
                        "trusted": False,
                    })
                else:
                    diff_errors.extend(in_diff_p)
                    if pre_p:
                        preexisting_notes.append(f"pyright: {pre_p} pre-existing type note(s) outside diff hunks")
                    receipts.append({
                        "criterion_id": "stage0_pyright_diff",
                        "command": f"pyright --outputjson -- {' '.join(py_files[:5])}",
                        "status": "fail" if in_diff_p else "pass",
                        "exit_code": 1 if in_diff_p else 0,
                        "stdout_tail": "\n".join(in_diff_p[:10]) or f"0 diff-hunk errors ({pre_p} pre-existing outside diff)",
                        "stderr_tail": "",
                        "trusted": True,
                    })
            except Exception as exc:
                diff_errors.append(f"pyright: exception ({exc})")
                receipts.append({
                    "criterion_id": "stage0_pyright_diff",
                    "command": f"pyright --outputjson -- {' '.join(py_files[:5])}",
                    "status": "error",
                    "exit_code": 1,
                    "stdout_tail": "",
                    "stderr_tail": str(exc)[:400],
                    "trusted": False,
                })

    if ts_files:
        if not os.path.isfile(os.path.join(root, "tsconfig.json")):
            reason = "tsconfig.json not found"
            preexisting_notes.append(f"tsc skipped: {reason}")
            skipped_checks.append({"tool": "tsc", "status": "skipped", "reason": reason})
        else:
            root_res = Path(root).resolve()
            local_tsc = os.path.join(root, "node_modules", ".bin", "tsc")
            local_tsc_confined = False
            if os.path.isfile(local_tsc) and os.access(local_tsc, os.X_OK):
                try:
                    local_tsc_confined = Path(local_tsc).resolve().is_relative_to(root_res)
                except OSError:
                    local_tsc_confined = False
            tsc_bin = local_tsc if local_tsc_confined else shutil.which("tsc")
            if not tsc_bin:
                reason = "tsc binary not found"
                preexisting_notes.append(f"tsc skipped: {reason}")
                skipped_checks.append({"tool": "tsc", "status": "skipped", "reason": reason})
            else:
                ran.append("tsc")
                try:
                    proc = _run_confined_static([tsc_bin, "--noEmit", "--pretty", "false"], tool_timeout=timeout)
                    in_diff_t: list[str] = []
                    pre_t = 0
                    parsed_any_t = False
                    for line in (proc.stdout or "").splitlines():
                        m = re.match(r"^([^\(\s]+)\((\d+),\d+\):\s*error\s+(TS\d+:\s*.+)$", line.strip())
                        if not m:
                            continue
                        parsed_any_t = True
                        rel_f = m.group(1).replace("\\", "/").lstrip("./")
                        ln_s = int(m.group(2))
                        msg = m.group(3)[:120]
                        if rel_f in ts_files:
                            if _in_hunk(rel_f, ln_s):
                                in_diff_t.append(f"tsc:{rel_f}:{ln_s}: {msg}")
                            else:
                                pre_t += 1
                        else:
                            in_diff_t.append(f"tsc:{rel_f}:{ln_s}: {msg}")
                    if (proc.returncode != 0 and not parsed_any_t) or (proc.stderr or "").strip():
                        tsc_err_rc = proc.returncode or 1
                        tsc_err_tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[:800] or f"tsc exited {proc.returncode}"
                        diff_errors.append(f"tsc: tool error (exit {tsc_err_rc}): {tsc_err_tail[:120]}")
                        receipts.append({
                            "criterion_id": "stage0_tsc_diff",
                            "command": "tsc --noEmit",
                            "status": "error",
                            "exit_code": tsc_err_rc,
                            "stdout_tail": "",
                            "stderr_tail": tsc_err_tail,
                            "trusted": False,
                        })
                    else:
                        diff_errors.extend(in_diff_t)
                        if pre_t:
                            preexisting_notes.append(f"tsc: {pre_t} pre-existing type note(s) outside diff hunks")
                        receipts.append({
                            "criterion_id": "stage0_tsc_diff",
                            "command": "tsc --noEmit",
                            "status": "fail" if in_diff_t else "pass",
                            "exit_code": 1 if in_diff_t else 0,
                            "stdout_tail": "\n".join(in_diff_t[:10]) or f"0 diff-hunk errors ({pre_t} pre-existing outside diff)",
                            "stderr_tail": "",
                            "trusted": True,
                        })
                except Exception as exc:
                    diff_errors.append(f"tsc: exception ({exc})")
                    receipts.append({
                        "criterion_id": "stage0_tsc_diff",
                        "command": "tsc --noEmit",
                        "status": "error",
                        "exit_code": 1,
                        "stdout_tail": "",
                        "stderr_tail": str(exc)[:400],
                        "trusted": False,
                    })

    if has_cargo and rs_changed:
        cargo_bin = _find_tool("cargo")
        if cargo_bin:
            ran.append("clippy")
            try:
                clippy_cmd = "cargo clippy --offline --all-targets -- -D warnings"
                rec = _verification._run_one(
                    "stage0_clippy",
                    clippy_cmd,
                    timeout=max(timeout, 60.0),
                    workdir=root,
                    output_cap=4000,
                )
                rd = rec.to_dict()
                rd["trusted"] = rec.status in ("pass", "fail")
                receipts.append(rd)
                if rec.status == "fail":
                    diff_errors.append(f"clippy: exit {rec.exit_code}")
                elif rec.status != "pass":
                    diff_errors.append(f"clippy: {rec.status} ({rec.stderr_tail[:120]})")
            except Exception as exc:
                diff_errors.append(f"clippy: exception ({exc})")
                receipts.append({
                    "criterion_id": "stage0_clippy",
                    "command": "cargo clippy --offline --all-targets -- -D warnings",
                    "status": "error",
                    "exit_code": 1,
                    "stdout_tail": "",
                    "stderr_tail": str(exc)[:400],
                    "trusted": False,
                })

    return {
        "ran": ran,
        "diff_errors": diff_errors,
        "preexisting_notes": preexisting_notes,
        "skipped_checks": skipped_checks,
        "receipts": receipts,
    }


def _refrozen(contract: AcceptanceContract, goal_text: str) -> AcceptanceContract:
    import hashlib

    h = hashlib.sha256(
        "\n".join(f"{c.id}:{c.satisfiability}:{c.verify_cmd}:{c.text}" for c in contract.criteria).encode("utf-8")
    ).hexdigest()[:16]
    return AcceptanceContract(criteria=contract.criteria, content_hash=h, source_len=contract.source_len)
