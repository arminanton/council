"""Deterministic verification harness — receipts that GROUND the completion gate.

The autopilot completion gate (the Council) is, by construction, a TEXT-ONLY
reviewer: it reasons over the goal + the agent's self-reported result. The NuData
"Gate A" post-mortem named the gap precisely — the Council arbiter said verbatim
"I cannot execute the AWS pull or read the repo; I must judge from the text
provided." A text-only judge can only ever check *consistency* of a completion
claim, never its *correctness*; so a confident, well-written "done" with no real
artifact behind it can pass.

This module closes that gap the same way ``evidence.py`` closes it for web facts:
the ENGINE (not the model, not a persona) runs the contract's executable
``Verify:`` commands ONCE per turn, captures real exit-code / stdout / stderr
**receipts**, and hands them to two consumers:

    1. the per-criterion satisfaction gate — a criterion with ``exit 0`` is
       satisfied as a FACT, not inferred from prose; and
    2. the Council's context — its reasoning is now grounded in the engine's
       independent re-run, not the agent's narration.

Independence is structural: the harness runs in the engine's trust domain, outside
the model's control, the same boundary the Council itself sits on. This is NOT
"give the personas tools" — that path caused multi-thousand-second hangs when every
persona tried to gather evidence in a sandbox. The harness is one bounded,
deterministic, allowlisted pass.

Safety posture (default-OFF; opt-in only):
  * disabled unless ``autopilot.verification_exec`` / ``AUTOPILOT_VERIFICATION_EXEC``
    is truthy — executing commands from a goal contract is a real capability and the
    operator must grant it;
  * every command's argv[0] (and, for a shell pipeline, each segment's first token)
    must be on an allowlist of read-only / test verbs (pytest, go test, ruff, npm
    test, grep, ls, cat, test, …); anything else is REFUSED, not run;
  * hard per-command timeout and output cap; total wall-clock budget across the turn;
  * commands run in a fixed working directory with a scrubbed environment;
  * any refusal / timeout / error is recorded as a receipt with that status — it
    never raises into the gate, and a refused/failed check NEVER counts as satisfied
    (fail-closed: only a real ``exit 0`` grounds satisfaction).

Operational conventions (P4):
  * Stage 0 verification commands should use relative paths inside ``workdir``
    (absolute ``/home/...`` or ``/Users/...`` read paths are refused fail-closed).
  * For Rust repositories with cold ephemeral ``CARGO_TARGET_DIR`` rebuilds
    exceeding 60s, raise ``AUTOPILOT_VERIFICATION_TIMEOUT`` /
    ``COUNCIL_STAGE0_CHECK_TIMEOUT`` accordingly.
"""

from __future__ import annotations

import ctypes
import logging
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_TRUTHY = {"1", "true", "yes", "on"}

# Allowlisted command verbs. Deliberately read-only / test-oriented: a verify check
# proves a state, it does not mutate one. argv[0] is matched by basename so an
# absolute path (/usr/bin/pytest) is fine. A shell pipeline is split on the shell
# operators and EACH segment's leading token must be on this list.
_ALLOWED_VERBS = frozenset({
    # test runners
    "pytest", "py.test", "tox", "nox", "unittest",
    "go", "cargo", "npm", "pnpm", "yarn", "jest", "vitest", "mocha",
    "phpunit", "rspec", "rake", "mvn", "gradle", "ctest", "make",
    # linters / type / format checkers
    "ruff", "flake8", "pylint", "mypy", "pyright", "black", "isort",
    "eslint", "tsc", "prettier", "golangci-lint", "gofmt", "vet", "clippy",
    "shellcheck", "yamllint", "hadolint",
    # read-only inspection
    "grep", "rg", "egrep", "fgrep", "find", "ls", "cat", "head", "tail",
    "wc", "test", "[", "true", "false", "echo", "stat", "file", "diff",
    "sha256sum", "md5sum", "cksum", "python", "python3", "node",
    "git",  # restricted to read-only subcommands below
    "jq", "sed", "awk", "sort", "uniq", "cut", "tr", "basename", "dirname",
})

# For a few verbs the FIRST argument (subcommand) decides read-only-ness. We only
# allow the read-only subcommands; anything else under these verbs is refused.
_SUBCOMMAND_ALLOW = {
    "ruff": {"check", "rule", "linter", "version"},
    "go": {"test", "vet", "build", "list", "version"},
    "cargo": {"test", "check", "clippy", "build", "fmt"},
    "npm": {"test", "run", "ci", "ls", "audit"},
    "pnpm": {"test", "run", "ls", "audit"},
    "yarn": {"test", "run", "list", "audit"},
    "git": {"status", "log", "diff", "show", "rev-parse", "ls-files",
            "grep", "branch", "describe", "cat-file", "for-each-ref", "blame"},
    "make": set(),   # make targets are arbitrary; allow bare/any but flag below
    "python": set(),
    "python3": set(),
    "node": set(),
}

# Shell operators we split a pipeline on so we can validate each segment.
_SHELL_SPLIT = ("&&", "||", "|", ";")
# Operators that mask prior exit codes (refused fail-closed in validate_command).
_FORBIDDEN_CHAIN_OPS = ("||", ";")
# Trailing segments that always return 0 and mask upstream failures.
_TRAILING_ALWAYS_TRUE_VERBS = frozenset({"true", "echo", ":"})

# Always-forbidden tokens anywhere in a command (defense in depth against a verb
# on the allowlist being used to mutate / exfiltrate). A command containing any of
# these is refused even if argv[0] is allowed.
_FORBIDDEN_SUBSTRINGS = (
    ">", ">>", "<", "$(", "`", "rm ", "mv ", "cp ", "dd ", "chmod", "chown",
    "curl", "wget", "ssh", "scp", "rsync", "nc ", "ncat", "telnet",
    "sudo", "su ", "kill", "pkill", "reboot", "shutdown", "mkfs",
    ":(){", "eval", "exec ", "source ", "pip install", "npm install -g",
    "apt ", "apt-get", "yum ", "brew ", "docker ", "kubectl",
)


@dataclass
class Receipt:
    """One executed check's deterministic receipt."""

    criterion_id: str
    command: str
    status: str            # "pass" | "fail" | "refused" | "timeout" | "error" | "skipped"
    exit_code: Optional[int]
    stdout_tail: str
    stderr_tail: str
    duration_s: float
    ran_at: str
    sandbox: str = ""

    @property
    def passed(self) -> bool:
        return self.status == "pass"

    def to_dict(self) -> dict[str, Any]:
        d = {
            "criterion_id": self.criterion_id,
            "command": self.command,
            "status": self.status,
            "exit_code": self.exit_code,
            "stdout_tail": self.stdout_tail,
            "stderr_tail": self.stderr_tail,
            "duration_s": round(self.duration_s, 3),
            "ran_at": self.ran_at,
        }
        if self.sandbox:
            d["sandbox"] = self.sandbox
        return d


@dataclass
class VerificationReport:
    """All receipts produced this turn + the engine-derived satisfied set."""

    receipts: list = field(default_factory=list)
    enabled: bool = False
    note: str = ""

    @property
    def satisfied_ids(self) -> set:
        """Criterion ids whose check actually PASSED (exit 0). Fail-closed."""
        return {r.criterion_id for r in self.receipts if r.passed}

    @property
    def failed_ids(self) -> set:
        return {r.criterion_id for r in self.receipts if r.status in ("fail", "timeout", "error")}

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "note": self.note,
            "receipts": [r.to_dict() for r in self.receipts],
            "satisfied_ids": sorted(self.satisfied_ids),
            "failed_ids": sorted(self.failed_ids),
        }


# --------------------------------------------------------------------------- #
# config                                                                       #
# --------------------------------------------------------------------------- #
def exec_enabled(agent: Any = None) -> bool:
    """Whether the deterministic harness may EXECUTE checks. Default ON.

    Rationale for default-ON: the autopilot agent already has terminal access and
    already runs these exact test/lint commands during its work, so the harness
    running them as an INDEPENDENT, structured gate adds no new capability or attack
    surface — it just converts self-reported "tests pass" into an engine-verified
    fact. The real safety boundary is the read-only allowlist + forbidden-token scan
    in ``validate_command`` (mutating/network verbs are refused), not an opt-in flag.
    Disable with autopilot.verification_exec=false / AUTOPILOT_VERIFICATION_EXEC=0.
    """
    if agent is not None:
        val = getattr(agent, "_autopilot_verification_exec", None)
        if val is not None:
            return bool(val)
    env = os.environ.get("AUTOPILOT_VERIFICATION_EXEC", "").strip().lower()
    if env in {"0", "false", "no", "off"}:
        return False
    return True


def _per_cmd_timeout(agent: Any = None) -> float:
    return float(_cfg(agent, "_autopilot_verification_timeout", "AUTOPILOT_VERIFICATION_TIMEOUT", 60))


def _total_budget(agent: Any = None) -> float:
    return float(_cfg(agent, "_autopilot_verification_budget", "AUTOPILOT_VERIFICATION_BUDGET", 240))


def _output_cap() -> int:
    try:
        return int(os.environ.get("AUTOPILOT_VERIFICATION_OUTPUT_CAP", "4000"))
    except (TypeError, ValueError):
        return 4000


def _workdir(agent: Any = None) -> str:
    wd = _cfg(agent, "_autopilot_verification_workdir", "AUTOPILOT_VERIFICATION_WORKDIR", "")
    if wd and os.path.isdir(str(wd)):
        return str(wd)
    return os.getcwd()


def _cfg(agent: Any, attr: str, env: str, default: Any) -> Any:
    if agent is not None:
        v = getattr(agent, attr, None)
        if v is not None:
            return v
    v = os.environ.get(env, "")
    return v if v != "" else default


# --------------------------------------------------------------------------- #
# allowlist validation                                                         #
# --------------------------------------------------------------------------- #
_PYTHON_ALLOWED_MODULES = frozenset({
    "pytest", "unittest", "mypy", "ruff", "flake8", "pylint", "py_compile", "compileall",
})
_NODE_ALLOWED_FLAGS = frozenset({"--test", "--check", "--version", "-v"})
_MAKE_ALLOWED_FLAGS_NOARG = frozenset({"-n", "-s", "-k", "-B"})
_MAKE_ALLOWED_FLAGS_ARG: frozenset[str] = frozenset()
_MAKE_ALLOWED_TARGETS = frozenset({"test", "check", "lint", "vet", "build", "typecheck", "fmt-check", "verify"})
_LOCAL_VENV_BIN_RE = re.compile(r"(?:\./|(?:\.\./){1,2})?(?:\.venv|venv)/bin/[A-Za-z0-9._-]+")
_ALLOWED_ABS_BIN_DIRS = frozenset({"/usr/bin", "/usr/local/bin", "/bin"})


_SENSITIVE_ABS_PATHS = (
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/master.passwd",
)
_SENSITIVE_DOT_MARKERS = (
    "/.ssh", "/.aws", "/.gnupg", "/.gemini", "/.kube", "/.docker", "/.netrc",
    "/.cargo/credentials", "/.cargo/credentials.toml",
)
_READ_PATH_CONFINED_VERBS = frozenset({
    "cat", "head", "tail", "ls", "find", "stat", "file",
    "grep", "rg", "egrep", "fgrep", "sed", "awk", "jq",
    "wc", "sort", "uniq", "diff", "sha256sum", "md5sum", "cksum",
    "cut", "tr", "shellcheck", "yamllint", "eslint", "flake8", "pylint",
    "pyright", "black", "isort", "tsc", "prettier", "gofmt", "golangci-lint", "hadolint",
    "python", "python3", "node", "make", "pytest", "ruff", "mypy", "cargo",
})


def _normalize_path_for_check(item: str) -> str:
    collapsed = re.sub(r"/+", "/", item)
    if collapsed.startswith("/"):
        return posixpath.normpath(collapsed)
    return collapsed


def _check_segment_path_confinement(verb: str, tokens: list[str]) -> tuple[bool, str]:
    """Block sensitive system/user paths, home dotdirs, and parent-dir traversal in command args."""
    for tok in tokens[1:]:
        parts_to_check = [tok]
        if "=" in tok:
            parts_to_check.append(tok.split("=", 1)[1])
        if tok.startswith(("-C", "-f")) and len(tok) > 2:
            parts_to_check.append(tok[2:])
        expanded: list[str] = []
        for item in parts_to_check:
            expanded.append(item)
            norm = _normalize_path_for_check(item)
            if norm != item:
                expanded.append(norm)
        for item in expanded:
            low_tok = item.lower()
            for sensitive in _SENSITIVE_ABS_PATHS:
                if sensitive in low_tok:
                    return False, f"sensitive system path not allowlisted: {tok!r}"
            for dot_marker in _SENSITIVE_DOT_MARKERS:
                if dot_marker in low_tok:
                    return False, f"sensitive dotdir path not allowlisted: {tok!r}"
            if item.startswith("~") or item == "/root" or item.startswith("/root/"):
                return False, f"home/root path reference not allowlisted: {tok!r}"
            if item == ".." or item.startswith("../") or "/../" in item or item.endswith("/..") or item == "\\..":
                return False, f"parent path traversal not allowlisted: {tok!r}"
            if re.search(r"/(?:home|users)/[^/]+/\.[^/]", item, re.I):
                return False, f"user hidden dotfile path not allowlisted: {tok!r}"
            if verb in _READ_PATH_CONFINED_VERBS and (
                item in ("/", "/home", "/Users", "/etc", "/var", "/proc", "/sys")
                or item.startswith(("/home/", "/Users/", "/etc/", "/var/", "/proc/", "/sys/"))
            ):
                return False, f"outside-workdir absolute path not allowlisted for {verb}: {tok!r}"
            if verb == "git" and (
                item in ("/", "/etc", "/var", "/proc", "/sys")
                or item.startswith(("/etc/", "/var/", "/proc/", "/sys/"))
            ):
                return False, f"system path not allowlisted for git: {tok!r}"
    return True, ""


def _validate_pytest_args(args: list[str]) -> tuple[bool, str]:
    for a in args:
        if (
            a in {
                "--version", "-V", "-h", "--help", "--collect-only", "--co",
                "--override-ini", "-o", "--rootdir", "--basetemp",
                "-c", "-p", "--config-file", "--confcutdir", "--pyargs",
            }
            or a.startswith((
                "--override-ini=", "--rootdir=", "--basetemp=",
                "--config-file=", "--confcutdir=", "--pyargs=",
            ))
            or (
                a.startswith("-")
                and not a.startswith("--")
                and not a.startswith(("-r", "-k", "-m", "-W", "-n"))
                and any(ch in a[1:] for ch in ("c", "p", "o"))
            )
        ):
            return False, f"pytest flag not allowed: {a}"
    return True, ""


def _segment_ok(segment: str) -> tuple[bool, str]:
    """Validate ONE pipeline segment. Returns (ok, reason_if_not)."""
    try:
        tokens = shlex.split(segment, comments=False, posix=True)
    except ValueError as exc:
        return False, f"unparsable segment ({exc})"
    if not tokens:
        return False, "empty segment"
    cmd0 = tokens[0]
    if "\\" in cmd0:
        return False, f"backslash not allowed in command: {cmd0}"
    if "/" in cmd0 and not _LOCAL_VENV_BIN_RE.fullmatch(cmd0) and os.path.dirname(cmd0) not in _ALLOWED_ABS_BIN_DIRS:
        return False, f"path-qualified command not allowed: {cmd0}"
    verb = os.path.basename(cmd0)
    if verb not in _ALLOWED_VERBS:
        return False, f"verb not allowlisted: {verb}"
    if verb in {"python", "python3"}:
        args = tokens[1:]
        if any(
            a in {"--init-hook", "-c", "--rcfile", "--load-plugins"}
            or a.startswith(("--init-hook=", "--rcfile=", "--load-plugins="))
            for a in args
        ):
            return False, f"{verb} inline/hook/plugin flags not allowed"
        if args in (["--version"], ["-V"]):
            return _check_segment_path_confinement(verb, tokens)
        if len(args) >= 2 and args[0] == "-m" and args[1] in _PYTHON_ALLOWED_MODULES:
            if args[1] == "pytest":
                ok_pyt, reason_pyt = _validate_pytest_args(args[2:])
                if not ok_pyt:
                    return False, reason_pyt
            return _check_segment_path_confinement(verb, tokens)
        return False, f"{verb} requires --version/-V or -m <allowlisted_module>"
    if verb in {"pytest", "py.test"}:
        ok_pyt, reason_pyt = _validate_pytest_args(tokens[1:])
        if not ok_pyt:
            return False, reason_pyt
    if verb == "pylint":
        if any(
            a in {"--init-hook", "--rcfile", "--load-plugins"}
            or a.startswith(("--init-hook=", "--rcfile=", "--load-plugins="))
            for a in tokens[1:]
        ):
            return False, "pylint --init-hook/--rcfile/--load-plugins flag not allowed"
    if verb in {"rg", "grep", "egrep", "fgrep"}:
        if any(
            a in {"--pre", "--pre-glob", "--hostname-bin"}
            or a.startswith(("--pre=", "--pre-glob=", "--hostname-bin="))
            or (verb == "rg" and (a == "--no-index" or a.startswith("--no-index=")))
            for a in tokens[1:]
        ):
            return False, f"{verb} --pre/--pre-glob/--hostname-bin/--no-index flag not allowed"
        args_g = tokens[1:]
        i_g = 0
        while i_g < len(args_g):
            ag = args_g[i_g]
            if ag == "--":
                break
            pat_file: str | None = None
            if ag in {"-f", "--file"}:
                if i_g + 1 >= len(args_g):
                    return False, f"{verb} {ag} missing file argument"
                pat_file = args_g[i_g + 1]
                i_g += 2
            elif ag.startswith("--file="):
                pat_file = ag.split("=", 1)[1]
                i_g += 1
            elif ag.startswith("-") and not ag.startswith("--") and "f" in ag[1:]:
                f_idx = ag.index("f", 1)
                rest_f = ag[f_idx + 1 :]
                if rest_f:
                    pat_file = rest_f
                    i_g += 1
                else:
                    if i_g + 1 >= len(args_g):
                        return False, f"{verb} -f missing file argument"
                    pat_file = args_g[i_g + 1]
                    i_g += 2
            else:
                i_g += 1
            if pat_file is not None:
                norm_pf = pat_file.replace("\\", "/")
                if (
                    norm_pf.startswith(("/", "~"))
                    or ".." in norm_pf.split("/")
                    or (len(norm_pf) >= 2 and norm_pf[1] == ":")
                ):
                    return False, f"{verb} -f/--file outside repo not allowed: {pat_file!r}"
    if verb == "sort":
        for a in tokens[1:]:
            if a == "--":
                break
            if (
                a in {"-o", "--output", "--compress-program", "--temporary-directory", "-T"}
                or a.startswith(("-o", "-T", "--output=", "--compress-program=", "--temporary-directory="))
                or (
                    a.startswith("-")
                    and not a.startswith("--")
                    and not a.startswith(("-t", "-k"))
                    and ("o" in a[1:] or "T" in a[1:])
                )
            ):
                return False, f"sort flag not allowed: {a}"
    if verb == "uniq":
        pos_args = 0
        i_u = 1
        while i_u < len(tokens):
            au = tokens[i_u]
            if au == "--":
                pos_args += len(tokens) - (i_u + 1)
                break
            if au in {"-f", "--skip-fields", "-s", "--skip-chars", "-w", "--check-chars"}:
                i_u += 2
                continue
            if au.startswith("-") and au != "-":
                i_u += 1
                continue
            pos_args += 1
            i_u += 1
        if pos_args > 1:
            return False, "uniq output file argument not allowed"
    if verb == "node":
        args = tokens[1:]
        if not args or args[0] not in _NODE_ALLOWED_FLAGS:
            return False, "node requires --test, --check, --version, or -v"
        if any(
            a in {"-e", "--eval", "-p", "--print", "-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file"}
            or a.startswith(("--eval=", "--require=", "--import=", "--loader=", "--experimental-loader=", "--env-file="))
            for a in args[1:]
        ):
            return False, "node eval/require/loader/env-file flags not allowed"
        return _check_segment_path_confinement(verb, tokens)
    if verb == "make":
        args = tokens[1:]
        targets: list[str] = []
        i = 0
        while i < len(args):
            t = args[i]
            if t in _MAKE_ALLOWED_FLAGS_NOARG:
                i += 1
            elif t in _MAKE_ALLOWED_FLAGS_ARG:
                if i + 1 >= len(args):
                    return False, f"make flag {t} missing argument"
                i += 2
            elif t.startswith("-"):
                return False, f"make flag not allowlisted: {t}"
            elif "=" in t:
                return False, f"make variable override not allowlisted: {t}"
            elif t in _MAKE_ALLOWED_TARGETS:
                targets.append(t)
                i += 1
            else:
                return False, f"make target not allowlisted: {t}"
        if not targets:
            return False, "make requires at least one allowlisted target"
        return _check_segment_path_confinement(verb, tokens)
    if verb == "git":
        if any(
            a in {
                "-c", "--config-env", "--git-dir", "--work-tree", "--output",
                "--exec-path", "--upload-pack", "--receive-pack",
                "--open-files-in-pager", "--ext-diff", "--textconv",
                "--no-index",
            }
            or a.startswith((
                "-c", "--config-env=", "--git-dir=", "--work-tree=", "--output=",
                "--exec-path=", "--upload-pack=", "--receive-pack=",
                "--open-files-in-pager=", "--ext-diff=", "--textconv=",
                "--no-index=",
            ))
            for a in tokens[1:]
        ):
            return False, "git execution/config flags not allowed"
        git_sub = ""
        sub_idx = -1
        _gk = 1
        while _gk < len(tokens):
            _gt = tokens[_gk]
            if _gt in {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}:
                _gk += 2
                continue
            if _gt.startswith("-"):
                _gk += 1
                continue
            git_sub = _gt
            sub_idx = _gk
            break
        if git_sub == "grep" and sub_idx >= 1:
            args_gg = tokens[sub_idx + 1 :]
            i_gg = 0
            while i_gg < len(args_gg):
                agg = args_gg[i_gg]
                if agg == "--":
                    break
                pat_f_gg: str | None = None
                if agg in {"-f", "--file"}:
                    if i_gg + 1 >= len(args_gg):
                        return False, f"git grep {agg} missing file argument"
                    pat_f_gg = args_gg[i_gg + 1]
                    i_gg += 2
                elif agg.startswith("--file="):
                    pat_f_gg = agg.split("=", 1)[1]
                    i_gg += 1
                elif agg.startswith("-") and not agg.startswith("--") and "f" in agg[1:]:
                    f_idx = agg.index("f", 1)
                    rest_f = agg[f_idx + 1 :]
                    if rest_f:
                        pat_f_gg = rest_f
                        i_gg += 1
                    else:
                        if i_gg + 1 >= len(args_gg):
                            return False, "git grep -f missing file argument"
                        pat_f_gg = args_gg[i_gg + 1]
                        i_gg += 2
                else:
                    i_gg += 1
                if pat_f_gg is not None:
                    norm_pf = pat_f_gg.replace("\\", "/")
                    if (
                        norm_pf.startswith(("/", "~"))
                        or ".." in norm_pf.split("/")
                        or (len(norm_pf) >= 2 and norm_pf[1] == ":")
                    ):
                        return False, f"git grep -f/--file outside repo not allowed: {pat_f_gg!r}"
    if verb == "find":
        if any(a in {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"} for a in tokens[1:]):
            return False, "find exec/delete/output flags not allowed"
    if verb == "sed":
        _SED_SAFE_NOARG_FLAGS = frozenset({
            "-n", "--quiet", "--silent",
            "-E", "-r", "--regexp-extended",
            "-u", "--unbuffered",
            "-z", "--null-data",
            "--posix", "-s", "--separate",
        })
        script_tok = ""
        i = 1
        while i < len(tokens):
            a = tokens[i]
            if a in _SED_SAFE_NOARG_FLAGS:
                i += 1
                continue
            if a in {"-l", "--line-length"}:
                if i + 1 >= len(tokens) or not tokens[i + 1].isdigit():
                    return False, "sed -l/--line-length requires numeric argument"
                i += 2
                continue
            if a.startswith("--line-length=") and a.split("=", 1)[1].isdigit():
                i += 1
                continue
            if a.startswith("-l") and len(a) > 2 and a[2:].isdigit():
                i += 1
                continue
            if a.startswith("-"):
                return False, f"sed flag not allowed: {a}"
            if not script_tok:
                script_tok = a
            i += 1
        if not script_tok:
            return False, "sed script missing"
        _sed_addr_re = re.compile(
            r"^(?:\d+|\$|/(?:\\.|[^/\\])*/)(?:\s*,\s*(?:\d+|\$|\+\d+|~\d+|/(?:\\.|[^/\\])*/))?\s*!?\s*"
        )
        _sed_s_re = re.compile(r"s([^\w\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1([gipI0-9]*)")
        _sed_y_re = re.compile(r"y([^\w\s])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1")
        _sed_ro_re = re.compile(r"(?:p|n|d|l|P|N|D|h|H|g|G|x|=|q\s*(?:\d+)?)")
        for raw_piece in re.split(r"[;\n{}]+", script_tok):
            piece = raw_piece.strip()
            if not piece:
                continue
            cmd = _sed_addr_re.sub("", piece, count=1).strip()
            if not cmd:
                continue
            if not (_sed_s_re.fullmatch(cmd) or _sed_y_re.fullmatch(cmd) or _sed_ro_re.fullmatch(cmd)):
                return False, "sed e/w/unsafe command not allowed"
    if verb == "awk":
        for a in tokens[1:]:
            if a in {"-f", "--file", "-E", "--exec"} or a.startswith(("-f", "--file=", "-E", "--exec=")):
                return False, "awk script/exec file flag not allowed"
        joined_awk = " ".join(tokens[1:])
        if re.search(r"\bsystem\s*\(", joined_awk) or "getline" in joined_awk or "|" in joined_awk or ">" in joined_awk:
            return False, "awk system/getline/pipe/redirect not allowed"
    if verb == "go":
        if any(
            a in {"-exec", "--exec", "-toolexec", "--toolexec", "-vettool", "--vettool"}
            or a.startswith(("-exec=", "--exec=", "-toolexec=", "--toolexec=", "-vettool=", "--vettool="))
            for a in tokens[1:]
        ):
            return False, "go -exec/-toolexec/-vettool flag not allowed"
    if verb == "cargo":
        k = 1
        if k < len(tokens) and re.fullmatch(r"\+[A-Za-z0-9._-]+", tokens[k]):
            k += 1
        while k < len(tokens) and tokens[k].startswith("-"):
            if tokens[k] in ("--version", "-V") and k == len(tokens) - 1:
                return _check_segment_path_confinement(verb, tokens)
            if tokens[k] not in ("-q", "--quiet", "-v", "--verbose", "--offline", "--frozen", "--locked"):
                return False, f"cargo global flag not allowlisted: {tokens[k]}"
            k += 1
        if k >= len(tokens):
            return False, "cargo subcommand missing"
        sub = tokens[k]
        if sub not in _SUBCOMMAND_ALLOW["cargo"]:
            return False, f"cargo subcommand not allowlisted: {sub}"
        rest_args = tokens[k + 1 :]
        cargo_args = rest_args[: rest_args.index("--")] if "--" in rest_args else rest_args
        for arg in cargo_args:
            if arg in {
                "--config", "--target-dir", "--manifest-path", "--out-dir", "--artifact-dir", "-Z", "--emit",
            } or arg.startswith((
                "--config=", "--target-dir=", "--manifest-path=", "--out-dir=", "--artifact-dir=", "-Z", "--emit=",
            )):
                return False, f"cargo flag not allowlisted: {arg}"
        if sub == "test" and "--no-run" in cargo_args:
            return False, "cargo test --no-run not allowed"
        if sub == "fmt" and "--check" not in rest_args:
            return False, "cargo fmt requires --check"
        return _check_segment_path_confinement(verb, tokens)
    allowed_subs = _SUBCOMMAND_ALLOW.get(verb)
    if allowed_subs:  # non-empty set => the subcommand is constrained
        sub = ""
        k = 1
        while k < len(tokens):
            t = tokens[k]
            if verb == "git":
                if t == "-C":
                    if k + 1 >= len(tokens):
                        return False, "git -C requires target"
                    k += 2
                    continue
                if t.startswith("-C") and len(t) > 2:
                    k += 1
                    continue
                if t in {"--git-dir", "--work-tree", "--exec-path"} or t.startswith(
                    ("--git-dir=", "--work-tree=", "--exec-path=")
                ):
                    return False, f"git global flag not allowlisted: {t}"
            if not t.startswith("-"):
                sub = t
                break
            k += 1
        if sub and sub not in allowed_subs:
            return False, f"{verb} subcommand not allowlisted: {sub}"
        if verb == "git" and sub == "grep":
            grep_args = tokens[k + 1 :]
            for a in grep_args:
                if a == "--":
                    break
                if (
                    a == "-O"
                    or a.startswith("--open-files-in-pager")
                    or (a.startswith("-") and not a.startswith("--") and "O" in a[1:])
                ):
                    return False, "git grep -O flag not allowed"
        if verb == "git" and sub == "branch":
            branch_args = tokens[k + 1 :]
            if any(
                a in {
                    "-f", "--force", "-d", "-D", "--delete", "-m", "-M", "--move",
                    "-c", "-C", "--copy", "--set-upstream-to", "--unset-upstream",
                    "--edit-description",
                }
                or a.startswith((
                    "--force=", "--delete=", "--move=", "--copy=",
                    "--set-upstream-to=", "--edit-description=",
                ))
                for a in branch_args
            ):
                return False, "git branch mutating flags not allowed"
            has_query_flag = any(
                a in {"--list", "-l", "--contains", "--no-contains", "--points-at", "--merged", "--no-merged"}
                or a.startswith(("--list=", "--contains=", "--no-contains=", "--points-at=", "--merged=", "--no-merged="))
                for a in branch_args
            )
            if not has_query_flag and any(not a.startswith("-") for a in branch_args):
                return False, "git branch positional creation/rename not allowed"
    return _check_segment_path_confinement(verb, tokens)


def _split_shell_segments_with_ops(command: str) -> tuple[list[str], list[str]] | None:
    """Split shell command on &&, ||, |, ; only outside single/double quotes.

    Returns `(segments, operators)` where `len(operators) == len(segments) - 1`,
    or `None` on unclosed quote / trailing escape.
    """
    segments: list[str] = []
    operators: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
                buf.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = False
            buf.append(ch)
            i += 1
            continue
        if ch == "\\":
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if command.startswith("&&", i) or command.startswith("||", i):
            segments.append("".join(buf))
            operators.append(command[i : i + 2])
            buf.clear()
            i += 2
            continue
        if ch in ("|", ";"):
            segments.append("".join(buf))
            operators.append(ch)
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    if escaped or in_single or in_double:
        return None
    segments.append("".join(buf))
    return segments, operators


def _split_shell_segments(command: str) -> list[str] | None:
    """Split shell command on &&, ||, |, ; only outside single/double quotes."""
    res = _split_shell_segments_with_ops(command)
    return res[0] if res is not None else None


def _has_unquoted_shell_meta(command: str) -> bool:
    """Return True when command contains unquoted glob/subshell/expansion characters."""
    in_single = False
    in_double = False
    escaped = False
    for ch in command:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if not in_single and not in_double and ch in ("*", "?", "~", "$", "(", ")", "{", "}", "[", "]", "&", "|", ";"):
            return True
        if in_double and ch in ("$", "`"):
            return True
    return False


def validate_command(command: str) -> tuple[bool, str]:
    """Allowlist gate. Returns (ok, reason). A command is runnable only if every
    pipeline segment's leading verb is allowlisted and no forbidden token appears.
    """
    if not command or not command.strip():
        return False, "empty command"
    if "\n" in command or "\r" in command:
        return False, "newline/CR not allowed in verify command"
    if re.search(r"(?<![>&])&(?![>&])", command):
        return False, "background operator '&' not allowed"
    low = command.lower()
    for bad in _FORBIDDEN_SUBSTRINGS:
        if bad in low:
            return False, f"forbidden token: {bad.strip()!r}"
    # split into pipeline segments (quote-aware) and validate operators + every leading verb
    split_res = _split_shell_segments_with_ops(command)
    if split_res is None:
        return False, "unclosed quote or trailing escape in command"
    segments, operators = split_res
    for op in operators:
        if op in _FORBIDDEN_CHAIN_OPS:
            return False, f"exit-code-masking shell operator {op!r} not allowed"
    if not any(seg.strip() for seg in segments):
        return False, "empty pipeline segment not allowed"
    for seg in segments:
        seg_s = seg.strip()
        if not seg_s:
            return False, "empty pipeline segment not allowed"
        ok, reason = _segment_ok(seg_s)
        if not ok:
            return False, reason
    if len(segments) > 1:
        try:
            last_tokens = shlex.split(segments[-1], comments=False, posix=True)
        except ValueError as exc:
            return False, f"unparsable trailing segment ({exc})"
        if last_tokens:
            last_verb = os.path.basename(last_tokens[0]).lower()
            if last_verb in _TRAILING_ALWAYS_TRUE_VERBS:
                return False, f"trailing always-true segment {last_verb!r} masks exit status"
    return True, ""


# --------------------------------------------------------------------------- #
# execution                                                                    #
# --------------------------------------------------------------------------- #
def _tail(text: str, cap: int) -> str:
    text = text or ""
    if len(text) <= cap:
        return text
    return "…[head truncated]…\n" + text[-cap:]


def _resolve_safe_cargo_ro_subdirs(real_home: Path) -> list[Path]:
    """Return safe read-only Cargo subdirs without exposing credentials.toml or config."""
    raw_cargo = os.environ.get("CARGO_HOME", "").strip()
    base = Path(raw_cargo).expanduser() if raw_cargo else (real_home / ".cargo")
    out: list[Path] = []
    for sub in ("bin", "registry", "git"):
        cand = base / sub
        if cand.is_dir() and _is_safe_ro_toolchain_path(cand, real_home):
            out.append(cand)
    return out


def _scrubbed_env(
    workdir: str | Path | None = None,
    *,
    include_workdir_venv: bool = False,
    venv_root: str | Path | None = None,
    ephemeral_root: str | Path | None = None,
) -> dict[str, str]:
    """A minimal environment for the check: PATH + a handful of safe locale vars.
    Strips credentials/tokens/user identity so a verify command can't read them out."""
    keep: tuple[str, ...] = (
        "PATH", "LANG", "LC_ALL", "TERM", "TMPDIR",
        "PYTHONPATH",
        "VIRTUAL_ENV", "GOPATH", "GOCACHE", "GOMODCACHE", "CARGO_HOME", "RUSTUP_HOME",
    )
    if ephemeral_root is None:
        keep = keep + ("HOME",)
    env = {k: os.environ[k] for k in keep if k in os.environ}
    for strip_var in (
        "USER", "LOGNAME", "USERNAME", "MAIL", "SUDO_USER", "SUDO_UID", "SUDO_GID", "LNAME",
        "NODE_PATH", "PYTHONSTARTUP",
        "PYTHONUSERBASE", "BASH_ENV", "ENV", "ZDOTDIR", "LD_PRELOAD", "LD_LIBRARY_PATH",
        "SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_CLIENT", "SSH_CONNECTION",
        "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY", "GOOGLE_API_KEY", "COUNCIL_LEDGER_DIR", "COUNCIL_API_TOKEN",
    ):
        env.pop(strip_var, None)
    for k in list(env):
        if k.startswith(("AWS_", "COUNCIL_")):
            env.pop(k, None)
    if ephemeral_root is not None:
        ep = Path(ephemeral_root)
        ep_home = str(ep / "home")
        ep_tmp_path = ep / "tmp"
        ep_tmp_path.mkdir(parents=True, exist_ok=True)
        ep_tmp = str(ep_tmp_path)
        env["HOME"] = ep_home
        env["TMPDIR"] = ep_tmp
        env["TEMP"] = ep_tmp
        env["TMP"] = ep_tmp
        env["TMUX_TMPDIR"] = ep_tmp
        env["XDG_CONFIG_HOME"] = str(ep / "home" / ".config")
        env["XDG_CACHE_HOME"] = str(ep / "home" / ".cache")
        env["XDG_DATA_HOME"] = str(ep / "home" / ".local" / "share")
        env["XDG_STATE_HOME"] = str(ep / "home" / ".local" / "state")
        real_home_path = Path.home()
        ep_cargo = ep / "cargo"
        ep_cargo.mkdir(parents=True, exist_ok=True)
        env["CARGO_HOME"] = str(ep_cargo)
        env["CARGO_TARGET_DIR"] = str(ep / "cargo-target")
        for src in _resolve_safe_cargo_ro_subdirs(real_home_path):
            if src.name not in ("registry", "git"):
                continue
            dst = ep_cargo / src.name
            if not dst.exists() and not dst.is_symlink():
                try:
                    os.symlink(src, dst)
                except OSError as exc:
                    logger.debug("cargo subdir symlink skipped (%s -> %s): %s", src, dst, exc)
        if "RUSTUP_HOME" not in env and (real_home_path / ".rustup").is_dir():
            env["RUSTUP_HOME"] = str(real_home_path / ".rustup")
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    existing_parts = [p for p in env["PATH"].split(os.pathsep) if p]
    candidates: list[str] = []
    venv_anchor = venv_root if venv_root is not None and str(venv_root).strip() else workdir
    if include_workdir_venv and venv_anchor is not None and str(venv_anchor).strip():
        wd = Path(venv_anchor).expanduser()
        for venv_name in (".venv", "venv"):
            venv_dir = wd / venv_name
            bin_dir = venv_dir / "bin"
            if (
                venv_dir.is_dir()
                and not venv_dir.is_symlink()
                and bin_dir.is_dir()
                and not bin_dir.is_symlink()
            ):
                env["VIRTUAL_ENV"] = str(venv_dir)
                env.pop("PYTHONHOME", None)
                candidates.append(str(bin_dir))
                break
    if sys.executable:
        candidates.append(os.path.dirname(os.path.abspath(sys.executable)))
    for cargo_sub in _resolve_safe_cargo_ro_subdirs(Path.home()):
        if cargo_sub.name == "bin":
            candidates.append(str(cargo_sub))
    append: list[str] = []
    seen = set(existing_parts)
    for d in candidates:
        if d and d not in seen and os.path.isdir(d):
            append.append(d)
            seen.add(d)
    if append:
        env["PATH"] = os.pathsep.join(existing_parts + append)
    env["AUTOPILOT_VERIFICATION"] = "1"  # let checks know they run under the harness
    env["PYTHONDONTWRITEBYTECODE"] = "1"  # avoid polluting untracked repo state with __pycache__
    return env


# --------------------------------------------------------------------------- #
# Layer 2 kernel sandbox: Linux Landlock LSM + ephemeral HOME/tmp              #
# --------------------------------------------------------------------------- #
_LANDLOCK_CREATE_RULESET = 444
_LANDLOCK_ADD_RULE = 445
_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_PR_SET_NO_NEW_PRIVS = 38


class _LandlockRulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _LandlockPathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _detect_landlock_abi() -> int:
    """Return supported Linux Landlock ABI version (1..N), or 0 if unavailable."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        abi = int(libc.syscall(_LANDLOCK_CREATE_RULESET, None, 0, _LANDLOCK_CREATE_RULESET_VERSION))
        return abi if abi > 0 else 0
    except Exception:
        return 0


def _is_safe_ro_toolchain_path(p: Path, real_home: Path) -> bool:
    """Ensure extra toolchain/runtime prefixes never expose real $HOME root or sensitive dotdirs."""
    try:
        rp = p.resolve()
    except OSError:
        return False
    if not rp.exists():
        return False
    try:
        real_home_res = real_home.resolve()
    except OSError:
        real_home_res = real_home
    if rp in {
        Path("/"), Path("/home"), Path("/Users"), Path("/tmp"),
        real_home,
        real_home_res,
    }:
        return False
    for sys_root in (Path("/etc"), Path("/var"), Path("/proc"), Path("/sys"), Path("/root")):
        if rp == sys_root or rp.is_relative_to(sys_root):
            return False
    for m in _SENSITIVE_DOT_MARKERS:
        cred_dir = real_home_res / m.lstrip("/")
        try:
            cred_res = cred_dir.resolve()
        except OSError:
            cred_res = cred_dir
        if rp == cred_res or rp.is_relative_to(cred_res):
            return False
    safe_dotdir_subpaths = {
        ".local": (".local/bin", ".local/share/uv", ".local/share/mise", ".local/share/pipx", ".local/pipx"),
        ".cache": (".cache/ms-playwright", ".cache/pip", ".cache/uv"),
        ".nvm": (".nvm/versions",),
        ".cargo": (".cargo/bin", ".cargo/registry", ".cargo/git"),
    }
    allowed_home_top = {".rustup", ".pyenv", ".asdf", *safe_dotdir_subpaths.keys()}
    if rp.is_relative_to(real_home_res):
        rel_parts = rp.relative_to(real_home_res).parts
        if not rel_parts or rel_parts[0] not in allowed_home_top:
            return False
    for dotdir_name in (".local", ".cache", ".config", ".nvm", ".cargo"):
        parent = real_home_res / dotdir_name
        try:
            parent_res = parent.resolve()
        except OSError:
            parent_res = parent
        if rp == parent_res:
            return False
        if rp.is_relative_to(parent_res):
            allowed_rels = safe_dotdir_subpaths.get(dotdir_name, ())
            allowed_ok = False
            for rel in allowed_rels:
                sub = real_home_res / rel
                try:
                    sub_res = sub.resolve()
                except OSError:
                    sub_res = sub
                if rp == sub_res or rp.is_relative_to(sub_res):
                    allowed_ok = True
                    break
            if not allowed_ok:
                return False
    return True


def _build_landlock_preexec(
    workdir: Path,
    ephemeral_root: Path,
    *,
    venv_root: Path | None = None,
) -> tuple[Any, int]:
    """Return ``(preexec_fn, abi)`` enforcing Landlock filesystem isolation, or ``(None, 0)``."""
    raw_flag = os.environ.get("COUNCIL_STAGE0_SANDBOX", "").strip().lower()
    if raw_flag in ("0", "false", "no", "off"):
        return None, 0
    abi = _detect_landlock_abi()
    if abi < 1:
        return None, 0

    fs_all = (1 << 13) - 1
    if abi >= 2:
        fs_all |= 1 << 13  # REFER
    if abi >= 3:
        fs_all |= 1 << 14  # TRUNCATE
    fs_ro_dir = 0x0001 | 0x0004 | 0x0008  # EXECUTE | READ_FILE | READ_DIR
    fs_ro_file = 0x0001 | 0x0004  # EXECUTE | READ_FILE
    fs_rw_file = 0x0002 | 0x0004 | ((1 << 14) if abi >= 3 else 0)  # WRITE_FILE | READ_FILE | TRUNCATE

    rw_entries: list[tuple[str, bool]] = []
    for rw_dir in (workdir, ephemeral_root, Path("/dev/shm"), Path("/dev/pts")):
        try:
            r = rw_dir.resolve()
            if r.is_dir():
                rw_entries.append((str(r), True))
        except OSError as exc:
            logger.debug("Landlock rw_dir skipped (%s): %s", rw_dir, exc)
    for dev_node in ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/ptmx"):
        if os.path.exists(dev_node):
            rw_entries.append((dev_node, False))

    ro_candidates: list[Path] = [
        Path(p)
        for p in (
            "/usr", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/proc", "/sys",
            "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates", "/etc/ld.so.cache",
            "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/hosts", "/etc/resolv.conf",
            "/etc/nsswitch.conf", "/etc/localtime", "/etc/timezone", "/etc/mime.types",
            "/etc/protocols", "/etc/services", "/etc/gitconfig", "/etc/ssl/certs",
        )
    ]
    real_home = Path.home()
    try:
        real_home_res = real_home.resolve()
    except OSError:
        real_home_res = real_home
    trusted_runtime_roots: list[Path] = [
        Path(sys.prefix),
        Path(sys.base_prefix),
    ]
    if sys.executable:
        exe_p = Path(sys.executable)
        trusted_runtime_roots.append(exe_p.parent.parent)
        try:
            trusted_runtime_roots.append(exe_p.resolve().parent.parent)
        except OSError as exc:
            logger.debug("Landlock sys.executable resolve skipped: %s", exc)
    runtime_candidates: list[Path] = []
    for anchor in (workdir, venv_root):
        if anchor is None:
            continue
        for vn in (".venv", "venv"):
            venv_dir = anchor / vn
            bin_dir = venv_dir / "bin"
            if venv_dir.is_symlink() or bin_dir.is_symlink():
                continue
            for py_name in ("python", "python3", "pytest"):
                py_cand = bin_dir / py_name
                if py_cand.exists() and _venv_binary_confined(py_cand, venv_dir):
                    trusted_runtime_roots.append(venv_dir)
                    try:
                        runtime_candidates.append(py_cand.resolve().parent.parent)
                    except OSError as exc:
                        logger.debug("Landlock venv %s resolve skipped (%s): %s", py_name, py_cand, exc)
                    break
    for tr in trusted_runtime_roots:
        try:
            tr_res = tr.resolve()
        except OSError:
            continue
        if not tr_res.exists() or tr_res in (Path("/"), Path("/home"), Path("/Users"), Path("/tmp"), real_home_res):
            continue
        if any(
            tr_res == sr or tr_res.is_relative_to(sr)
            for sr in (Path("/etc"), Path("/var"), Path("/proc"), Path("/sys"), Path("/root"))
        ):
            continue
        in_sensitive = False
        for m in _SENSITIVE_DOT_MARKERS:
            cred = real_home_res / m.lstrip("/")
            try:
                cred_res = cred.resolve()
            except OSError:
                cred_res = cred
            if tr_res == cred_res or tr_res.is_relative_to(cred_res):
                in_sensitive = True
                break
        if not in_sensitive:
            ro_candidates.append(tr_res)
    for env_k in ("VIRTUAL_ENV", "PLAYWRIGHT_BROWSERS_PATH", "RUSTUP_HOME", "GOPATH", "GOMODCACHE"):
        ev = os.environ.get(env_k, "").strip()
        if ev:
            runtime_candidates.append(Path(ev).expanduser())
    runtime_candidates.extend(_resolve_safe_cargo_ro_subdirs(real_home))
    for tool_name in ("cargo", "rustc"):
        tool_exe = shutil.which(tool_name)
        if tool_exe:
            runtime_candidates.append(Path(tool_exe).parent)
    for rel_cand in (
        ".local/bin", ".nvm/versions", ".rustup",
        ".cache/ms-playwright", ".local/share/uv", ".pyenv", ".asdf", ".local/share/mise",
    ):
        runtime_candidates.append(real_home / rel_cand)
    try:
        from . import git_state as _git_state

        git_root = _git_state.resolve_git_root(workdir)
        if git_root is not None:
            gr = Path(git_root).resolve()
            wd_res = workdir.resolve()
            rh_res = real_home.resolve()
            in_sensitive_home = any(
                gr == (rh_res / m.lstrip("/")).resolve() or gr.is_relative_to((rh_res / m.lstrip("/")).resolve())
                for m in _SENSITIVE_DOT_MARKERS
            )
            in_home_dotdir = (
                gr != rh_res
                and gr.is_relative_to(rh_res)
                and gr.relative_to(rh_res).parts[0].startswith(".")
            )
            in_sys_or_top = gr in (
                Path("/"), Path("/home"), Path("/Users"), Path("/tmp"),
            ) or any(
                gr == sr or gr.is_relative_to(sr)
                for sr in (Path("/etc"), Path("/var"), Path("/proc"), Path("/sys"), Path("/root"))
            )
            if (
                gr != wd_res
                and wd_res.is_relative_to(gr)
                and gr != rh_res
                and not rh_res.is_relative_to(gr)
                and not in_sensitive_home
                and not in_home_dotdir
                and not in_sys_or_top
            ):
                ro_candidates.append(gr)
    except OSError as exc:
        logger.debug("Landlock git_root resolve skipped: %s", exc)
    for rc in runtime_candidates:
        if _is_safe_ro_toolchain_path(rc, real_home):
            ro_candidates.append(rc)

    extra_raw = os.environ.get("COUNCIL_STAGE0_EXTRA_RO_PATHS", "").strip()
    if extra_raw:
        for part in extra_raw.split(os.pathsep):
            stripped_part = part.strip()
            if not stripped_part:
                continue
            extra_p = Path(stripped_part).expanduser()
            if _is_safe_ro_toolchain_path(extra_p, real_home):
                ro_candidates.append(extra_p)
            else:
                logger.warning("Landlock skipped unsafe extra RO path %s", stripped_part)

    seen_ro: set[str] = set()
    ro_entries: list[tuple[str, bool]] = []
    for p in ro_candidates:
        try:
            rp = p.resolve()
        except OSError:
            continue
        sp = str(rp)
        if sp in seen_ro or not rp.exists():
            continue
        seen_ro.add(sp)
        ro_entries.append((sp, rp.is_dir()))

    def _preexec() -> None:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")
        ruleset = _LandlockRulesetAttr(fs_all)
        rs_fd = libc.syscall(_LANDLOCK_CREATE_RULESET, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0)
        if rs_fd < 0:
            raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
        o_path_cloexec = os.O_PATH | os.O_CLOEXEC
        try:
            def _add_path(path_str: str, access_mask: int, *, optional: bool = False) -> None:
                try:
                    fd = os.open(path_str, o_path_cloexec)
                except OSError:
                    if optional:
                        return
                    raise
                try:
                    pb = _LandlockPathBeneathAttr(access_mask, fd)
                    if libc.syscall(_LANDLOCK_ADD_RULE, rs_fd, _LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(pb), 0) != 0:
                        raise OSError(ctypes.get_errno(), f"landlock_add_rule failed for {path_str}")
                finally:
                    os.close(fd)

            for path_str, is_dir in rw_entries:
                _add_path(path_str, fs_all if is_dir else fs_rw_file, optional=False)
            for path_str, is_dir in ro_entries:
                _add_path(path_str, fs_ro_dir if is_dir else fs_ro_file, optional=True)
            if libc.syscall(_LANDLOCK_RESTRICT_SELF, rs_fd, 0) != 0:
                raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
        finally:
            os.close(rs_fd)

    return _preexec, abi


_PYTHON_VENV_BINS = frozenset({
    "pytest", "test", "ruff", "mypy", "flake8", "pylint", "pyright",
    "black", "isort", "python", "python3", "tox", "unittest",
})


def _venv_binary_confined(cand: Path, venv_base: Path) -> bool:
    """Ensure a .venv/bin/<tool> entrypoint stays confined to the venv or matching system binary."""
    if not (cand.is_file() and os.access(cand, os.X_OK)):
        return False
    if not cand.is_symlink():
        return cand.parent.resolve().is_relative_to(venv_base.resolve())
    try:
        resolved_cand = cand.resolve()
    except OSError:
        return False
    if resolved_cand.is_relative_to(venv_base.resolve()):
        return True
    if str(resolved_cand.parent) in _ALLOWED_ABS_BIN_DIRS and (
        resolved_cand.name == cand.name
        or (cand.name.startswith("python") and resolved_cand.name.startswith("python"))
    ):
        return True
    if cand.name.startswith("python") and resolved_cand.name.startswith("python"):
        try:
            if resolved_cand.is_relative_to(Path(sys.base_prefix).resolve()):
                return True
        except OSError as exc:
            logger.debug("base_prefix confinement check skipped for %s: %s", cand, exc)
        try:
            home_res = Path.home().resolve()
            if resolved_cand.is_relative_to(home_res) and _is_safe_ro_toolchain_path(resolved_cand.parent, Path.home()):
                return True
        except OSError as exc:
            logger.debug("home toolchain confinement check skipped for %s: %s", cand, exc)
    return False


_RELOCATABLE_PY_MODULES = {
    "pytest": "pytest",
    "ruff": "ruff",
    "mypy": "mypy",
    "pyright": "pyright",
    "flake8": "flake8",
    "pylint": "pylint",
    "isort": "isort",
    "black": "black",
}


def _venv_script_shebang_relocated(cand: Path, venv_base: Path) -> bool:
    """Return True if `cand` is a `#!` script pointing to a python interpreter outside `venv_base`."""
    try:
        with open(cand, "rb") as fh:
            first_line = fh.readline(512)
    except OSError:
        return False
    if not first_line.startswith(b"#!"):
        return False
    shebang = first_line[2:].decode("utf-8", errors="replace").strip()
    if not shebang:
        return False
    interp = shebang.split()[0]
    interp_path = Path(interp)
    if "python" not in interp_path.name.lower():
        return False
    try:
        return not Path(os.path.abspath(str(interp_path))).is_relative_to(Path(os.path.abspath(str(venv_base))))
    except (OSError, ValueError):
        return False


def _resolve_single_venv_segment(
    segment: str,
    sub_wd_path: Path,
    root_path: Path | None,
    include_venv: bool | None,
) -> tuple[str, bool, Path | None]:
    stripped = segment.lstrip()
    lead_ws = segment[: len(segment) - len(stripped)]
    bin_name = (stripped.split() or [""])[0]
    use_venv = (bin_name in _PYTHON_VENV_BINS) if include_venv is None else bool(include_venv)
    if not (use_venv and bin_name and re.fullmatch(r"[A-Za-z0-9._-]+", bin_name)):
        return segment, False, None
    for venv_dir in (".venv", "venv"):
        venv_base = sub_wd_path / venv_dir
        if venv_base.is_symlink() or (venv_base / "bin").is_symlink():
            continue
        cand = venv_base / "bin" / bin_name
        if _venv_binary_confined(cand, venv_base):
            if bin_name in _RELOCATABLE_PY_MODULES and _venv_script_shebang_relocated(cand, venv_base):
                # Guard against relocated venv console scripts with stale shebangs
                # pointing to another workspace's `.venv/bin/python`.
                venv_py = venv_base / "bin" / "python"
                if _venv_binary_confined(venv_py, venv_base):
                    rewritten = re.sub(
                        r"^" + re.escape(bin_name) + r"(?=\s|$)",
                        f"./{venv_dir}/bin/python -m {_RELOCATABLE_PY_MODULES[bin_name]}",
                        stripped,
                        count=1,
                    )
                    return lead_ws + rewritten, True, sub_wd_path
            rewritten = re.sub(
                r"^" + re.escape(bin_name) + r"(?=\s|$)",
                f"./{venv_dir}/bin/{bin_name}",
                stripped,
                count=1,
            )
            return lead_ws + rewritten, True, sub_wd_path
    if root_path is not None and sub_wd_path.resolve() != root_path.resolve():
        for venv_dir in (".venv", "venv"):
            venv_base = root_path / venv_dir
            if venv_base.is_symlink() or (venv_base / "bin").is_symlink():
                continue
            cand = venv_base / "bin" / bin_name
            if _venv_binary_confined(cand, venv_base):
                rel_exec = os.path.relpath(cand, sub_wd_path).replace("\\", "/")
                if re.fullmatch(r"(?:\.\./){1,2}(?:\.venv|venv)/bin/[A-Za-z0-9._-]+", rel_exec):
                    if bin_name in _RELOCATABLE_PY_MODULES and _venv_script_shebang_relocated(cand, venv_base):
                        venv_py = venv_base / "bin" / "python"
                        if _venv_binary_confined(venv_py, venv_base):
                            rel_py = os.path.relpath(venv_py, sub_wd_path).replace("\\", "/")
                            rewritten = re.sub(
                                r"^" + re.escape(bin_name) + r"(?=\s|$)",
                                f"{rel_py} -m {_RELOCATABLE_PY_MODULES[bin_name]}",
                                stripped,
                                count=1,
                            )
                            return lead_ws + rewritten, True, root_path
                    rewritten = re.sub(
                        r"^" + re.escape(bin_name) + r"(?=\s|$)",
                        rel_exec,
                        stripped,
                        count=1,
                    )
                    return lead_ws + rewritten, True, root_path
    return segment, False, None


def resolve_confined_venv_command(
    cmd: str,
    sub_wd: str | Path,
    *,
    repo_wd: str | Path | None = None,
    include_venv: bool | None = None,
) -> tuple[str, bool, Path | None]:
    """Rewrite Python tool commands across pipeline segments to confined .venv/bin/<tool> when safely present."""
    sub_wd_path = Path(sub_wd).expanduser()
    root_path = Path(repo_wd).expanduser() if repo_wd is not None else None
    segments = _split_shell_segments(cmd) or []
    if len(segments) <= 1:
        rewritten, bound, vroot = _resolve_single_venv_segment(cmd, sub_wd_path, root_path, include_venv)
        return rewritten, bound, vroot

    # Multi-segment pipeline: rebuild preserving original shell operators.
    any_bound = False
    resolved_root: Path | None = None
    # Only rewrite segments outside quotes cleanly by matching _split_shell_segments when unquoted
    out_parts: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    seg_start = 0
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if escaped:
            escaped = False
        elif ch == "\\" and not in_single:
            escaped = True
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            op = None
            if cmd.startswith(("&&", "||"), i):
                op = cmd[i : i + 2]
            elif ch in ("|", ";"):
                op = ch
            if op is not None:
                seg_text = cmd[seg_start:i]
                rw, bound, vroot = _resolve_single_venv_segment(seg_text, sub_wd_path, root_path, include_venv)
                if bound:
                    any_bound = True
                    resolved_root = resolved_root or vroot
                out_parts.append(rw)
                out_parts.append(op)
                i += len(op)
                seg_start = i
                continue
        i += 1
    tail_seg = cmd[seg_start:]
    rw_tail, bound_tail, vroot_tail = _resolve_single_venv_segment(tail_seg, sub_wd_path, root_path, include_venv)
    if bound_tail:
        any_bound = True
        resolved_root = resolved_root or vroot_tail
    out_parts.append(rw_tail)
    return ("".join(out_parts) if any_bound else cmd), any_bound, resolved_root


def _kill_process_group(pid: int) -> None:
    """Terminate an entire process group cleanly (SIGTERM then SIGKILL)."""
    import signal

    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        try:
            os.killpg(pid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            return
        time.sleep(0.05)
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError) as exc:
        logger.debug("process-group SIGKILL skipped for pid %s: %s", pid, exc)


def _run_one(
    criterion_id: str,
    command: str,
    *,
    timeout: float,
    workdir: str,
    output_cap: int,
    include_workdir_venv: bool = False,
    venv_root: str | Path | None = None,
) -> Receipt:
    started = time.monotonic()
    ran_at = datetime.now(timezone.utc).isoformat()
    ok, reason = validate_command(command)
    if not ok:
        return Receipt(criterion_id, command, "refused", None, "", reason, 0.0, ran_at)
    ephemeral_root = Path(tempfile.mkdtemp(prefix="council-stage0-"))
    sandbox_label = "env_only"
    try:
        for sub in ("home/.config", "home/.cache", "home/.local/share", "home/.local/state", "tmp"):
            (ephemeral_root / sub).mkdir(parents=True, exist_ok=True)
        env = _scrubbed_env(
            workdir,
            include_workdir_venv=include_workdir_venv,
            venv_root=venv_root,
            ephemeral_root=ephemeral_root,
        )
        vr_path = Path(venv_root) if venv_root is not None and str(venv_root).strip() else None
        ll_preexec, ll_abi = _build_landlock_preexec(Path(workdir), ephemeral_root, venv_root=vr_path)
        sandbox_label = f"landlock_v{ll_abi}" if ll_preexec is not None else "env_only"

        def _preexec_psgroup_and_sandbox() -> None:
            # Put command and all children/pipelines in a dedicated process group BEFORE applying Landlock so timeouts kill the whole process tree cleanly.
            os.setsid()
            if ll_preexec is not None:
                ll_preexec()

        split_res = _split_shell_segments_with_ops(command)
        has_ops = bool(split_res and split_res[1])
        use_direct_argv = not has_ops and not _has_unquoted_shell_meta(command)
        popen_cmd: list[str] | str
        use_shell = False
        if use_direct_argv:
            try:
                popen_cmd = shlex.split(command, comments=False, posix=True)
            except ValueError:
                popen_cmd = command
                use_shell = True
        else:
            bash_bin = shutil.which("bash") or ("/bin/bash" if os.path.exists("/bin/bash") else None)
            if not bash_bin:
                return Receipt(
                    criterion_id, command, "error", None, "",
                    "bash required for pipefail pipeline execution",
                    time.monotonic() - started, ran_at, sandbox=sandbox_label,
                )
            # Execute pipelines with `-o pipefail` so failing upstream commands (e.g. `pytest | cat`) never mask exit code 0.
            popen_cmd = [bash_bin, "-o", "pipefail", "-c", command]

        from .runstore import current_run as _current_run

        _active_run = _current_run()
        proc = subprocess.Popen(  # nosec B602 — every segment is allowlist-validated above and single-segment commands avoid shell=True.
            popen_cmd,
            shell=use_shell,
            cwd=workdir,
            env=env,
            preexec_fn=_preexec_psgroup_and_sandbox,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if _active_run is not None:
            _active_run.add_child_pid(proc.pid)
        try:
            try:
                out_s, err_s = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill_process_group(proc.pid)
                try:
                    rem_out, rem_err = proc.communicate(timeout=2.0)
                except Exception:
                    rem_out, rem_err = "", ""
                raw_out = rem_out or ""
                raw_err = rem_err or ""
                msg = f"timed out after {timeout}s"
                combined_err = (raw_err.rstrip() + "\n" + msg).strip() if raw_err.strip() else msg
                return Receipt(
                    criterion_id, command, "timeout", None,
                    _tail(raw_out, output_cap), _tail(combined_err, output_cap),
                    time.monotonic() - started, ran_at, sandbox=sandbox_label,
                )
        finally:
            if _active_run is not None:
                _active_run.discard_child_pid(proc.pid)
        dur = time.monotonic() - started
        rc = proc.returncode
        status = "pass" if rc == 0 else ("error" if rc == 127 else "fail")
        return Receipt(
            criterion_id, command, status, rc,
            _tail(out_s, output_cap), _tail(err_s, output_cap), dur, ran_at,
            sandbox=sandbox_label,
        )
    except FileNotFoundError as exc:
        return Receipt(criterion_id, command, "error", None, "", str(exc)[:300],
                       time.monotonic() - started, ran_at, sandbox=sandbox_label)
    except Exception as exc:  # noqa: BLE001 — a broken check must never crash the gate
        return Receipt(criterion_id, command, "error", None, "", str(exc)[:300],
                       time.monotonic() - started, ran_at, sandbox=sandbox_label)
    finally:
        shutil.rmtree(ephemeral_root, ignore_errors=True)


_TRIVIAL_CONTRACT_VERBS = frozenset({"true", "echo", "test", "[", ":"})


def _is_trivial_verify_command(command: str) -> bool:
    split_res = _split_shell_segments_with_ops(command)
    if split_res is None or not split_res[0]:
        return False
    segments = [s.strip() for s in split_res[0] if s.strip()]
    if not segments:
        return False
    for seg in segments:
        try:
            toks = shlex.split(seg, comments=False, posix=True)
        except ValueError:
            return False
        if not toks:
            return False
        if os.path.basename(toks[0]).lower() not in _TRIVIAL_CONTRACT_VERBS:
            return False
    return True


def _git_porcelain_snapshot(repo_wd: str | None) -> str | None:
    if not repo_wd:
        return None
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo_wd,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0:
            ephemeral_dirs = (".pytest_cache/", "__pycache__/", ".mypy_cache/", ".ruff_cache/")
            kept: list[str] = []
            for ln in proc.stdout.splitlines():
                path_part = ln[3:].strip().strip('"').replace("\\", "/")
                if ln.startswith("?? ") and (
                    path_part.rstrip("/") in {".pytest_cache", "__pycache__", ".mypy_cache", ".ruff_cache"}
                    or os.path.basename(path_part) == ".coverage"
                    or os.path.basename(path_part).startswith(".coverage.")
                    or any(f"/{ed}" in f"/{path_part}" for ed in ephemeral_dirs)
                ):
                    continue
                kept.append(ln)
            return "\n".join(kept)
    except Exception as exc:
        logger.debug("git status snapshot skipped for %s: %s", repo_wd, exc)
        return None
    return None


def run_verifications(agent: Any, contract: Any) -> VerificationReport:
    """Run every criterion's verify_cmd ONCE (bounded) and return receipts.

    No-op (empty, enabled=False) unless the operator opted in AND the contract has
    at least one verifiable criterion. Honors a per-command timeout and a total
    wall-clock budget; once the budget is spent the remaining checks are recorded
    as ``skipped`` (never silently dropped). Never raises.
    """
    report = VerificationReport()
    try:
        verifiable = contract.verifiable_criteria() if contract and not contract.is_empty else []
        if not verifiable:
            report.note = "no verifiable criteria (no {verify: …} commands in contract)"
            return report
        # RE-ENTRANCY GUARD: if we are ALREADY running inside a harness check (the
        # child process inherits AUTOPILOT_VERIFICATION=1), do NOT start a nested
        # harness. This stops the pathological case where a goal's check re-invokes
        # an autopilot run (e.g. the check IS a test suite that drives autopilot),
        # which would recurse. The outer harness is the one that counts.
        if os.environ.get("AUTOPILOT_VERIFICATION", "").strip() == "1":
            report.enabled = False
            report.note = "nested harness suppressed (already inside a verification run)"
            return report
        if not exec_enabled(agent):
            report.enabled = False
            report.note = (
                f"{len(verifiable)} verifiable criteria present but execution is OFF "
                "(set autopilot.verification_exec=true to run them)"
            )
            return report
        report.enabled = True
        per_cmd = _per_cmd_timeout(agent)
        budget = _total_budget(agent)
        workdir = _workdir(agent)
        from .git_state import resolve_git_root as _resolve_git_root

        repo_wd = _resolve_git_root(workdir)
        cap = _output_cap()
        spent = 0.0
        for c in verifiable:
            if spent >= budget:
                report.receipts.append(Receipt(
                    c.id, c.verify_cmd, "skipped", None, "",
                    f"turn verification budget {budget}s exhausted",
                    0.0, datetime.now(timezone.utc).isoformat(),
                ))
                continue
            if _is_trivial_verify_command(c.verify_cmd):
                r = Receipt(
                    c.id, c.verify_cmd, "refused", None, "",
                    "trivial always-true command not allowed as verification check",
                    0.0, datetime.now(timezone.utc).isoformat(),
                )
                report.receipts.append(r)
                continue
            remaining = max(1.0, min(per_cmd, budget - spent))
            exec_cmd, venv_bound, venv_root = resolve_confined_venv_command(
                c.verify_cmd, workdir, repo_wd=repo_wd
            )
            before_status = _git_porcelain_snapshot(repo_wd)
            r = _run_one(
                c.id,
                exec_cmd,
                timeout=remaining,
                workdir=workdir,
                output_cap=cap,
                include_workdir_venv=venv_bound,
                venv_root=venv_root,
            )
            after_status = _git_porcelain_snapshot(repo_wd) if before_status is not None else None
            if before_status is not None and after_status is not None and after_status != before_status:
                msg = "verification command mutated repository state"
                err_tail = (r.stderr_tail.rstrip() + "\n" + msg).strip() if r.stderr_tail.strip() else msg
                r = Receipt(
                    r.criterion_id, r.command, "fail", r.exit_code,
                    r.stdout_tail, _tail(err_tail, cap), r.duration_s, r.ran_at, sandbox=r.sandbox,
                )
            spent += r.duration_s
            report.receipts.append(r)
            logger.info("autopilot: verify %s `%s` -> %s (exit=%s, %.1fs)",
                        c.id, c.verify_cmd[:80], r.status, r.exit_code, r.duration_s)
        passed = len(report.satisfied_ids)
        report.note = f"ran {len(report.receipts)} checks, {passed} passed, {len(report.failed_ids)} failed"
        return report
    except Exception as exc:  # noqa: BLE001 — harness must never break the gate
        logger.warning("autopilot: verification harness failed (%s)", exc)
        report.note = f"harness error: {exc}"
        return report


def format_receipts_block(report: VerificationReport, *, max_chars: int = 4000) -> str:
    """Render receipts as a compact text block for the Council's context — the
    engine's independent re-run, presented as ground truth the judge can rely on."""
    if not report.receipts:
        return ""
    lines = ["ENGINE VERIFICATION RECEIPTS (deterministic re-run by the engine, "
             "outside the agent's control — treat as ground truth):"]
    for r in report.receipts:
        head = f"  [{r.criterion_id}] {r.status.upper()}"
        if r.exit_code is not None:
            head += f" (exit {r.exit_code})"
        head += f": {r.command[:160]}"
        lines.append(head)
        detail = "\n".join(p for p in (r.stderr_tail.strip(), r.stdout_tail.strip()) if p)
        if detail and r.status in ("fail", "timeout", "error", "refused"):
            snippet = detail[:400].replace("\n", " ")
            lines.append(f"      └─ {snippet}")
    block = "\n".join(lines)
    return block[:max_chars]
