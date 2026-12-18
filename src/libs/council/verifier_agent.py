"""Engine-run verification agent — the Council's OWN tool-using verifier.

The Council personas are TEXT reasoners: they cannot open a file, run a command,
or fetch a URL. So when a claim needs real-world grounding, a persona can only
say "this is unverified" — it cannot go and check. This module is the missing
half: a single, bounded, tool-enabled agent the ENGINE runs (never a persona) to
gather first-class evidence, which is then fed back to the text personas.

Design (locked Council architecture — the engine observes reality, personas judge
its receipts; verification is chosen by the engine, executed by the engine):

  * ONE verifier per deliberation, not N. The personas surface WHAT they cannot
    confirm (their falsifiers / assumptions / open questions); the engine
    aggregates those into a single verification brief; the verifier checks them
    all in one unbiased pass; the findings become shared evidence for every
    persona's next pass. This avoids M personas each re-verifying the same fact.

  * Provider-aware, harness-agnostic. The verifier drives whatever agent CLI the
    active provider names:
      - ``copilot``      -> the GitHub Copilot CLI (``copilot -p`` WITH a bounded
                            tool allowlist: read files, run read-only shell, fetch
                            URLs). This is the copilot-native path.
      - ``codex``        -> ``codex exec`` (read-only sandbox).
      - anything else / unavailable -> returns an empty finding set (the council
        degrades to its built-in SSRF web-evidence + text reasoning, never hangs).

  * Bounded by construction. Hard wall-clock timeout (COUNCIL_VERIFIER_TIMEOUT,
    default 180s) enforced by the same subprocess-kill machinery the CLI lanes
    use, plus a strict tool allowlist so the agent cannot wander. This is the
    direct fix for the historic multi-thousand-second hang: tools are enabled but
    FENCED (allowlist + deadline), not wide-open (--allow-all-tools) and not
    disabled (--available-tools "").

The verifier returns a list of *finding dicts* shaped like the engine's
verification receipts, so ``deliberation._format_receipts`` can render them as
first-class evidence with zero new plumbing:

    {"label": "<what was checked>", "status": "pass|fail|unverified",
     "detail": "<verbatim finding>", "command": "<optional tool/command>"}
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import signal
import time
import uuid
from pathlib import Path
from typing import Any

from .runstore import CouncilCancelled, _safe_kill, current_run

logger = logging.getLogger(__name__)


# Providers whose agent CLI can actually run tools for verification.
_AGENT_PROVIDERS = {"copilot", "copilot-cli", "codex", "codex-cli", "agy", "antigravity"}
_STRUCTURED_DEEP_PROVIDERS = {"agy", "antigravity", "codex", "codex-cli"}
_PLAIN_TEXT_DEEP_PROVIDERS = {"copilot", "copilot-cli"}


def verification_enabled(provider: str | None, mode: str | None = None) -> bool:
    """True when the engine should run the verification pass.

    GENERAL council capability (William: "this structure is for council usage in
    general, not only for copilot; hermes uses the same automatically"). The
    two-pass structure — personas surface what they cannot confirm, ONE unbiased
    verifier checks it, personas re-decide with the findings — improves accuracy
    for ANY provider and any entry point (MCP tool call, autopilot auto-review).

    Gating is by COST, not provider: skipped in ``fast`` mode (speed lane) and via
    the operator kill-switch COUNCIL_VERIFIER=0. Otherwise on. The *strategy* then
    adapts to what the provider can do (see choose_strategy):
      - agent CLI (copilot/codex) -> a real tool-using verifier agent
      - anything else (hermes/offline/gemini) -> web-search verification of the
        open items (universal via evidence.py; no host tools required).
    """
    if os.environ.get("COUNCIL_VERIFIER", "1").strip().lower() in {"0", "false", "no", "off"}:
        return False
    if (mode or "").strip().lower() == "fast":
        return False
    return True


def choose_strategy(provider: str | None, *, workdir: str | None = None) -> str:
    """Pick the verification strategy for a provider: 'agent', 'deep_tmux', 'local_readonly', or 'search'.

    - Explicit ``COUNCIL_VERIFIER_STRATEGY`` wins if set ('agent', 'deep_tmux', 'local_readonly', 'search').
    - 'agent' when the provider names copilot/codex AND that CLI is on PATH.
    - 'local_readonly' for ``agy`` / ``antigravity`` (preserving deterministic Stage 2 baseline) or explicit local ``workdir``.
    - otherwise 'search'.
    """
    forced = os.environ.get("COUNCIL_VERIFIER_STRATEGY", "").strip().lower()
    if forced in {"agent", "deep_tmux", "local_readonly", "search"}:
        if forced == "agent":
            p = (provider or os.environ.get("COUNCIL_PROVIDER", "")).strip().lower()
            if p in _AGENT_PROVIDERS:
                if p in {"agy", "antigravity"}:
                    binary = os.environ.get("AGY_CLI", "agy")
                elif p.startswith("copilot"):
                    binary = os.environ.get("COPILOT_CLI", "copilot")
                else:
                    binary = os.environ.get("CODEX_CLI", "codex")
                if shutil.which(binary):
                    return "agent"
            return "local_readonly" if workdir else "search"
        return forced

    p = (provider or os.environ.get("COUNCIL_PROVIDER", "")).strip().lower()
    if p in {"copilot", "copilot-cli", "codex", "codex-cli"}:
        if p in _PLAIN_TEXT_DEEP_PROVIDERS and workdir and os.path.isdir(workdir):
            return "local_readonly"
        binary = os.environ.get("COPILOT_CLI", "copilot") if p.startswith("copilot") \
            else os.environ.get("CODEX_CLI", "codex")
        if shutil.which(binary):
            return "agent"
    if p in {"agy", "antigravity"}:
        return "local_readonly"
    if workdir and os.path.isdir(workdir):
        return "local_readonly"
    return "search"


def _verifier_timeout() -> float:
    try:
        return max(10.0, float(os.environ.get("COUNCIL_VERIFIER_TIMEOUT", "180")))
    except (TypeError, ValueError):
        return 180.0


def _bounded_tool_allowlist() -> str:
    """The FENCED tool set the verifier may use (comma list, override-able).

    Read-only-ish by default: read files, run shell (for read-only checks like
    ls/cat/grep/curl), fetch URLs. The operator can widen/narrow via
    COUNCIL_VERIFIER_TOOLS. Kept deliberately small so the agent cannot wander
    into a multi-thousand-second exploration (the historic hang)."""
    return os.environ.get("COUNCIL_VERIFIER_TOOLS", "shell,read,fetch").strip()


# --------------------------------------------------------------------------- #
# Verification brief: distilled from the personas' own "what I can't confirm"  #
# --------------------------------------------------------------------------- #
def build_brief(question: str, deliberations: list[dict[str, Any]], *, max_items: int = 12) -> list[str]:
    """Aggregate the open verification questions the text personas surfaced.

    Each deliberator emits ``falsifier`` (the observation that would prove it
    wrong), ``assumptions`` (load-bearing, must-hold), and
    ``best_counterargument``. Those ARE the checkable items — the things a
    tool-using agent should confirm or refute. We dedupe + cap them into one
    unbiased brief so the verifier checks each concern exactly once.

    Returns a flat list of item strings (back-compat). For per-persona
    attribution (so one persona's need does not mislead another's lens on the
    second pass), use :func:`build_brief_attributed`.
    """
    return [it["item"] for it in build_brief_attributed(question, deliberations, max_items=max_items)]


def build_brief_attributed(
    question: str, deliberations: list[dict[str, Any]], *, max_items: int = 12
) -> list[dict[str, Any]]:
    """Like :func:`build_brief` but keeps ATTRIBUTION: which persona asked for what."""
    from .parsing import canonicalize_verification_requests

    order: list[str] = []
    by_item: dict[str, dict[str, Any]] = {}

    for rec in canonicalize_verification_requests(deliberations):
        req_id = str(rec.get("request_id") or "").strip()
        if req_id:
            key = f"vr:{req_id}"
        else:
            norm_i = " ".join(str(rec.get("item") or "").lower().split())
            norm_t = str(rec.get("target") or "").strip().lower()
            norm_ct = str(rec.get("check_type") or "").strip().lower()
            key = f"vr_hash:{hashlib.sha256(f'{norm_i}|{norm_t}|{norm_ct}'.encode('utf-8', errors='replace')).hexdigest()[:16]}"
        if key not in by_item:
            by_item[key] = rec
            order.append(key)

    def _add(text: Any, persona: str, kind: str) -> None:
        s = str(text or "").strip()
        if not s or len(s) < 8:
            return
        norm_s = " ".join(s.lower().split())
        key = f"item:{hashlib.sha256(norm_s.encode('utf-8', errors='replace')).hexdigest()[:16]}"
        if key not in by_item:
            by_item[key] = {
                "item": s,
                "personas": [],
                "kinds": [],
                "request_ids": [],
                "target": "",
                "check_type": "",
                "falsifies": "",
            }
            order.append(key)
        rec = by_item[key]
        if persona and persona not in rec["personas"]:
            rec["personas"].append(persona)
        if kind not in rec["kinds"]:
            rec["kinds"].append(kind)

    explicit_count = len(order)
    for d in deliberations or []:
        if not isinstance(d, dict):
            continue
        pid = str(d.get("persona") or d.get("role") or "critic")
        _add(d.get("falsifier"), pid, "falsifier")
        raw_assump = d.get("assumptions")
        if isinstance(raw_assump, (list, tuple)):
            for a in raw_assump:
                _add(a, pid, "assumption")
    # Counterarguments are secondary — include only if we have room.
    limit = max(max_items, explicit_count)
    if len(order) < limit:
        for d in deliberations or []:
            if not isinstance(d, dict):
                continue
            pid = str(d.get("persona") or d.get("role") or "critic")
            _add(d.get("best_counterargument"), pid, "counter")

    return [by_item[k] for k in order[:limit]]


def _verifier_prompt(question: str, brief: list[str], context: str = "") -> str:
    """The instruction handed to the tool-using verifier agent."""
    numbered = "\n".join(f"{i+1}. {item}" for i, item in enumerate(brief))
    ctx = f"\n\nContext under review:\n{context.strip()[:2000]}" if context.strip() else ""
    return (
        "You are the Council's VERIFIER. A panel of text-only critics is judging "
        "the claim below but cannot run tools. Your job: use your available tools "
        "(read files, run read-only shell commands, fetch URLs) to CHECK each open "
        "item and report what you actually observed — not what you assume.\n\n"
        f"Claim / question under review:\n{question.strip()[:2000]}{ctx}\n\n"
        "Open items to verify (from the critics):\n"
        f"{numbered}\n\n"
        "For EACH item, actually check it with a tool where possible. Then respond "
        "with ONLY a JSON array — no prose, no markdown fences — where each element is:\n"
        '  {"label": "<the item, short>", "status": "pass|fail|unverified", '
        '"detail": "<what you OBSERVED, with the concrete evidence>", '
        '"command": "<the tool/command you ran, or empty>"}\n'
        "Rules: status=pass only if a tool observation supports it; status=fail if "
        "an observation refutes it; status=unverified if you could not check it. "
        "Never claim pass/fail without a real observation. Be unbiased: you are not "
        "arguing for either side, only reporting what the tools show."
    )



_SECRET_EXCERPT_RE = re.compile(
    r"(?:-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----|"
    r"\bsk-[A-Za-z0-9_-]{12,}|\bgh[pousr]_[A-Za-z0-9_]{16,}|\bAKIA[0-9A-Z]{16}\b|"
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}|"
    r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|API_KEY|SECRET|TOKEN|PASSWORD)\s*[:=]\s*\S+)",
    re.IGNORECASE,
)


def _redact_sensitive_excerpt(text: str, limit: int = 500) -> str:
    scrubbed = _SECRET_EXCERPT_RE.sub("[REDACTED]", text or "")
    return scrubbed[-limit:]


def _init_private_workspace_root(ws_base: Path) -> None:
    """Create missing private owned components down to ws_base with 0700 without altering modes of pre-existing directories."""
    uid = os.geteuid()
    missing: list[Path] = []
    cur = ws_base
    while True:
        is_missing = False
        try:
            st = os.lstat(str(cur))
            if os.path.islink(str(cur)) or not os.path.isdir(str(cur)) or st.st_uid not in (uid, 0):
                return
            break
        except FileNotFoundError:
            is_missing = True
        except OSError:
            return
        if is_missing:
            missing.append(cur)
            if cur.parent == cur:
                return
            cur = cur.parent
    for d_create in reversed(missing):
        try:
            os.mkdir(str(d_create), 0o700)
            os.chmod(str(d_create), 0o700)
        except OSError:
            return


def _prepare_verifier_audit_dir(
    audit_dir: str | Path | None,
    ro_workdir: str | Path | None,
) -> tuple[Path, str]:
    """Return (un-resolved absolute Path preserving symlinks for O_NOFOLLOW, overlap_error)."""
    from .watchdog import _paths_overlap

    wd_res: Path | None = None
    if ro_workdir is not None:
        try:
            wd_res = Path(ro_workdir).expanduser().resolve()
        except OSError:
            return Path("/nonexistent"), "unable to resolve verifier workdir"

    if audit_dir is not None:
        raw_exp = os.path.abspath(os.path.expanduser(str(audit_dir)))
        cand = Path(raw_exp)
        if wd_res is not None:
            try:
                cand_res = cand.resolve()
            except OSError:
                return cand, "unable to resolve explicit verifier audit_dir"
            if _paths_overlap(wd_res, cand) or _paths_overlap(wd_res, cand_res):
                return cand, "audit_dir overlaps read-only Landlock workdir"
        return cand, ""

    base = os.environ.get("COUNCIL_WORKSPACE") or os.path.expanduser("~/.gemini/council")
    ws_base = Path(os.path.abspath(os.path.expanduser(str(base))))
    def_cand = ws_base / "audit"
    if wd_res is not None:
        try:
            def_res = def_cand.resolve()
            overlaps = _paths_overlap(wd_res, def_cand) or _paths_overlap(wd_res, def_res)
        except OSError:
            overlaps = True
        if overlaps:
            fb_ws = Path(os.path.abspath(os.path.expanduser("~/.gemini/council")))
            _init_private_workspace_root(fb_ws)
            fallback = fb_ws / "audit"
            try:
                fb_res = fallback.resolve()
            except OSError:
                return fallback, "unable to resolve fallback verifier audit_dir"
            if _paths_overlap(wd_res, fallback) or _paths_overlap(wd_res, fb_res):
                return fallback, "fallback audit_dir overlaps read-only Landlock workdir"
            return fallback, ""
    _init_private_workspace_root(ws_base)
    return def_cand, ""


def _verifier_argv_max_bytes() -> int:
    raw = os.environ.get("COUNCIL_VERIFIER_ARGV_MAX_BYTES", "16384").strip()
    try:
        return min(16384, max(64, int(raw)))
    except ValueError:
        return 16384


def _linux_bwrap_userns_restricted() -> bool:
    import sys as _sys

    if _sys.platform != "linux":
        return False
    for sysctl_path, blocked_val in (
        ("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "1"),
        ("/proc/sys/kernel/unprivileged_userns_clone", "0"),
    ):
        try:
            if Path(sysctl_path).read_text(encoding="utf-8").strip() == blocked_val:
                return True
        except OSError:
            continue
    return False


def _agent_command(provider: str, model: str, prompt: str) -> list[str] | None:
    """Build the tool-ENABLED agent command for a verification run.

    Distinct from client._cli_command (which DISABLES tools for text personas):
    here we deliberately grant a BOUNDED tool allowlist so the verifier can
    observe reality, fenced by the deadline enforced in run_verification.
    """
    p = provider.strip().lower()
    if p in {"copilot", "copilot-cli"}:
        binary = os.environ.get("COPILOT_CLI", "copilot")
        tools = _bounded_tool_allowlist()
        cmd = [binary, "--model", model]
        # Reasoning effort for the verifier. It does real analysis (decide what to
        # check, interpret tool output), so a mid effort is a sensible default —
        # higher than the text personas' (whose effort is unset/low) but bounded by
        # the hard verifier timeout. Override with COUNCIL_VERIFIER_EFFORT; falls
        # back to COUNCIL_REASONING_EFFORT, else 'medium'. Empty string disables.
        _eff = os.environ.get("COUNCIL_VERIFIER_EFFORT")
        if _eff is None:
            _eff = os.environ.get("COUNCIL_REASONING_EFFORT", "medium")
        effort = (_eff or "").strip()
        if effort:
            cmd += ["--effort", effort]
        # Context window tier: the copilot CLI exposes --context <default|long_context>.
        # The verifier may read sizeable files/output, so allow opting into the long
        # window via COUNCIL_VERIFIER_CONTEXT (accepts 'long'/'long_context' or
        # 'default'); unset = the CLI's persisted default.
        ctx_size = os.environ.get("COUNCIL_VERIFIER_CONTEXT", "").strip().lower()
        if ctx_size:
            tier = "long_context" if ctx_size in {"long", "long_context", "large"} else "default"
            cmd += ["--context", tier]
        if tools:
            # Bounded allowlist — NOT --allow-all-tools (the historic hang cause).
            cmd += ["--allow-tool", *[t for t in tools.replace(",", " ").split() if t]]
        cmd += ["-p", prompt]
        return cmd
    if p in {"codex", "codex-cli"}:
        binary = os.environ.get("CODEX_CLI", "").strip() or "codex"
        # codex read-only sandbox already permits reads; --json emits structured JSONL tool records.
        cmd_cx = [binary, "exec", "--json", "--skip-git-repo-check", "--sandbox", "read-only", "--ephemeral"]
        if model and model.strip().lower() not in {"default", "auto", "offline", "offline-same-model", "same-model"}:
            cmd_cx += ["--model", model]
        cmd_cx.append(prompt)
        return cmd_cx
    if p in {"agy", "antigravity"}:
        from .config import resolve_budget_profile_models

        binary = (
            os.environ.get("AGY_CLI", "").strip()
            or shutil.which("agy")
            or ("/home/ubuntu/.local/bin/agy" if os.path.exists("/home/ubuntu/.local/bin/agy") else None)
            or shutil.which("agy-bin")
            or "agy"
        )
        eff_model = (
            os.environ.get("COUNCIL_VERIFIER_MODEL", "").strip()
            or (model if model and model.lower() not in {"default", "auto", "offline", "offline-same-model", "inherit"} else "")
            or resolve_budget_profile_models()["verifier"]
        )
        from .client import _agy_isolation_settings_json

        cmd = [
            binary,
            "--disable-slash-commands",
            "--output-format",
            "stream-json",
            "--settings",
            _agy_isolation_settings_json(stateless=False),
            "--model",
            eff_model,
        ]
        _eff_suffixes = ("-none", "-low", "-medium", "-high", "-xhigh", "-max")
        _m_low = eff_model.lower()
        _has_effort_suffix = any(_m_low.endswith(sfx) for sfx in _eff_suffixes)
        if not _m_low.startswith("gemini-pro-orchestrator"):
            effort = (os.environ.get("COUNCIL_VERIFIER_EFFORT") or "high").strip()
            if effort and (not _has_effort_suffix or _m_low.endswith(f"-{effort.lower()}")):
                cmd += ["--effort", effort]
        cmd += ["-p", prompt]
        return cmd
    return None


async def _run_agent_async(
    command: list[str],
    *,
    timeout: float,
    audit_dir: Path,
    provider: str | None = None,
    workdir: str | None = None,
    run_state=None,
) -> tuple[str, int]:
    """Run the verifier subprocess with a hard deadline + validated audit log + Landlock RO confinement."""
    import shutil as _sh_mod

    from .client import (
        _delete_ephemeral_agy_conversation,
        _extract_agy_json_response,
        _is_truthy_env,
        _open_trusted_dir_nofollow,
        _resolve_live_agy_command_model,
        _scrubbed_cli_env,
        _unlink_running_marker,
        _write_running_marker,
    )
    from .watchdog import (
        _allocate_disjoint_verifier_scratch,
        _build_verifier_landlock_ro_preexec,
        _resolve_operator_home,
    )

    prov_norm = (provider or "").strip().lower()
    exec_cmd = list(command)
    if prov_norm in {"agy", "antigravity"}:
        exec_cmd = _resolve_live_agy_command_model(exec_cmd)

    ll_preexec = None
    scratch_dir: Path | None = None
    sub_env = _scrubbed_cli_env(provider)
    eff_wd = str(Path(workdir or os.getcwd()).expanduser().resolve())

    if prov_norm in {"codex", "codex-cli"} and _linux_bwrap_userns_restricted():
        exe_base = os.path.basename(exec_cmd[0]).lower() if exec_cmd else ""
        if "codex" in exe_base:
            if "--sandbox" in exec_cmd:
                s_i = exec_cmd.index("--sandbox")
                del exec_cmd[s_i : min(len(exec_cmd), s_i + 2)]
            if "--dangerously-bypass-approvals-and-sandbox" not in exec_cmd:
                ins_i = 2 if len(exec_cmd) >= 2 and exec_cmd[1] == "exec" else 1
                exec_cmd.insert(ins_i, "--dangerously-bypass-approvals-and-sandbox")
        scratch_dir = _allocate_disjoint_verifier_scratch(eff_wd, provider=prov_norm)
        if scratch_dir is None:
            raise RuntimeError("Landlock disjoint scratch allocation failed for codex verifier")
        ll_preexec = _build_verifier_landlock_ro_preexec(
            eff_wd,
            scratch_dir=scratch_dir,
            exec_path=(exec_cmd[0] if exec_cmd else None),
        )
        if ll_preexec is None:
            _sh_mod.rmtree(scratch_dir, ignore_errors=True)
            raise RuntimeError("Linux Landlock ABI>=3 read-only confinement unavailable for codex verifier")
        pw_h = _resolve_operator_home()
        if (pw_h / ".rustup").is_dir():
            sub_env.setdefault("RUSTUP_HOME", str(pw_h / ".rustup"))
        ephem_home = scratch_dir / "home"
        sub_env["HOME"] = str(ephem_home)
        sub_env["TMPDIR"] = str(scratch_dir)
        sub_env["TMUX_TMPDIR"] = str(scratch_dir)
        sub_env["CODEX_HOME"] = str(ephem_home / ".codex")

    stdin_payload: bytes | None = None
    if exec_cmd and len(exec_cmd[-1].encode("utf-8")) > _verifier_argv_max_bytes():
        raw_prompt = exec_cmd[-1]
        if prov_norm in {"agy", "antigravity"} and len(exec_cmd) >= 2 and exec_cmd[-2] == "-p":
            exec_cmd = [*exec_cmd[:-2], "--input-format", "stream-json"]
            stdin_payload = (
                json.dumps({"event": "user", "message": {"content": raw_prompt}}, ensure_ascii=False) + "\n"
            ).encode("utf-8")
        elif prov_norm in {"codex", "codex-cli"}:
            exec_cmd = [*exec_cmd[:-1], "-"]
            stdin_payload = raw_prompt.encode("utf-8")
        else:
            if scratch_dir is not None:
                _sh_mod.rmtree(scratch_dir, ignore_errors=True)
                if scratch_dir.exists():
                    raise RuntimeError('Landlock scratch directory cleanup failed')
            raise ValueError(
                f"Verifier provider {provider!r} does not support confined stdin transport for prompts exceeding {_verifier_argv_max_bytes()} UTF-8 bytes"
            )

    run_id = f"{time.strftime('%Y%m%dT%H%M%S')}-verifier-{uuid.uuid4().hex[:8]}"
    log_name = f"run-{run_id}.log"
    log_path = audit_dir / log_name
    marker_cmd = [*exec_cmd, "<stdin>"] if stdin_payload is not None else exec_cmd

    try:
        marker = _write_running_marker(
            audit_dir,
            run_id,
            provider or "verifier",
            "verifier",
            log_path,
            marker_cmd,
            os.getpid(),
            subprocess_token=sub_env.get("COUNCIL_SUBPROCESS_TOKEN", ""),
        )
    except BaseException:
        if scratch_dir is not None:
            _sh_mod.rmtree(scratch_dir, ignore_errors=True)
            if scratch_dir.exists():
                raise RuntimeError('Landlock scratch directory cleanup failed')
        raise

    aud_fd = _open_trusted_dir_nofollow(audit_dir, os.geteuid(), repair_mode=True)
    if aud_fd is None:
        _unlink_running_marker(marker)
        if scratch_dir is not None:
            _sh_mod.rmtree(scratch_dir, ignore_errors=True)
            if scratch_dir.exists():
                raise RuntimeError('Landlock scratch directory cleanup failed')
        raise PermissionError(f"Untrusted verifier audit directory: {audit_dir}")
    try:
        log_fd = os.open(
            log_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=aud_fd,
        )
    except BaseException:
        os.close(aud_fd)
        _unlink_running_marker(marker)
        if scratch_dir is not None:
            _sh_mod.rmtree(scratch_dir, ignore_errors=True)
            if scratch_dir.exists():
                raise RuntimeError('Landlock scratch directory cleanup failed')
        raise
    os.close(aud_fd)

    cmd_summary = (
        f"{' '.join(exec_cmd)} <STDIN>"
        if stdin_payload is not None
        else f"{' '.join(exec_cmd[:-1])} <PROMPT len={len(exec_cmd[-1]) if exec_cmd else 0}>"
    )
    log_fh = os.fdopen(log_fd, "wb", buffering=0)
    proc = None
    out = b""
    err = b""
    try:
        log_fh.write(
            f"# council VERIFIER run {run_id}\n# command: {cmd_summary}\n# timeout: {timeout}s\n# ---- output ----\n".encode(
                "utf-8", "replace"
            )
        )
        proc = await asyncio.create_subprocess_exec(
            *exec_cmd,
            cwd=workdir or None,
            env=sub_env,
            stdin=asyncio.subprocess.PIPE if stdin_payload is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            preexec_fn=ll_preexec,
        )
        if run_state is not None:
            run_state.add_child_pid(proc.pid)
        try:
            out, err = await asyncio.wait_for(proc.communicate(stdin_payload), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                proc.kill()
            try:
                await proc.wait()
            except Exception as wait_exc:
                logger.debug("verifier proc.wait failed: %s", wait_exc)
            log_fh.write(f"\n# ---- TIMEOUT after {timeout}s ----\n".encode("utf-8"))
            log_fh.close()
            return "", 124

        if out:
            log_fh.write(out)
        if err:
            log_fh.write(b"\n# ---- stderr ----\n" + err)
        log_fh.close()
    finally:
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except OSError as _pk_exc:
                        logger.debug("proc.kill skipped: %s", _pk_exc)
            if proc.returncode is None:
                try:
                    os.waitpid(proc.pid, 0)
                except OSError:
                    try:
                        await proc.wait()
                    except BaseException as _pw_exc:
                        logger.debug("proc.wait skipped: %s", _pw_exc)
        try:
            if proc is not None and run_state is not None:
                run_state.discard_child_pid(proc.pid)
        finally:
            if not log_fh.closed:
                try:
                    log_fh.close()
                except OSError as _lfc_exc:
                    logger.debug("verifier log_fh fallback close warning: %s", _lfc_exc)
            _unlink_running_marker(marker)
            if scratch_dir is not None:
                _sh_mod.rmtree(scratch_dir, ignore_errors=True)
                if scratch_dir.exists():
                    raise RuntimeError('Landlock scratch directory cleanup failed')

    text = (out or b"").decode("utf-8", "replace")
    if prov_norm in {"agy", "antigravity"} and not _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
        _, ephem_cid = _extract_agy_json_response(text)
        if ephem_cid:
            await asyncio.to_thread(_delete_ephemeral_agy_conversation, ephem_cid, command[0] if command else "")
    return text, proc.returncode if proc.returncode is not None else 0

def _parse_findings(text: str) -> list[dict[str, Any]]:
    """Extract the JSON findings array from the verifier's output (tolerant)."""
    if not text:
        return []
    # Find the first '[' ... matching ']' that parses as a list of dicts.
    start = text.find("[")
    while start != -1:
        depth = 0
        for i in range(start, len(text)):
            c = text[i]
            if c == "[":
                depth += 1
            elif c == "]":
                depth -= 1
                if depth == 0:
                    chunk = text[start:i + 1]
                    try:
                        data = json.loads(chunk)
                        if isinstance(data, list):
                            out = []
                            for it in data:
                                if isinstance(it, dict) and (it.get("label") or it.get("detail")):
                                    out.append({
                                        "label": str(it.get("label", ""))[:200],
                                        "status": str(it.get("status", "unverified")).strip().lower()[:20],
                                        "detail": str(it.get("detail", ""))[:1500],
                                        "command": str(it.get("command", ""))[:400],
                                    })
                            if out:
                                return out
                    except Exception:
                        pass
                    break
        start = text.find("[", start + 1)
    return []


def _run_search_verification(question: str, brief: list[str], result: dict[str, Any]) -> dict[str, Any]:
    """Universal (provider-agnostic) verification: check the open items via web
    evidence (evidence.py). Works under ANY provider — hermes, offline, gemini —
    because evidence.py needs no host tools (registered backend if wired, else the
    built-in SSRF-guarded DuckDuckGo fallback). Each brief item becomes a search;
    verified sources are recorded as 'unverified'->'pass' evidence receipts that
    the personas weigh on their second pass.

    This is intentionally weaker than the agent strategy (it gathers corroborating
    sources rather than running the actual check), but it still grounds the second
    pass in real fetched evidence instead of pure text — improving accuracy for the
    text lanes exactly as William asked, with zero host coupling.
    """
    result["strategy"] = "search"
    try:
        from .evidence import citation_quality_aggregate, fetch_evidence, score_sources
    except Exception as exc:
        result["error"] = f"evidence backend unavailable: {exc}"
        result["verification_incomplete"] = True
        return result

    findings: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []
    search_errors: list[str] = []
    # Cap the number of searched items so a big brief can't explode latency.
    for item in brief[: min(len(brief), 6)]:
        try:
            bundle = fetch_evidence(None, search_query=f"{question} {item}"[:300])
            scored = score_sources(bundle, item)
            q = citation_quality_aggregate(scored)
            srcs = bundle.verified_sources or []
            if srcs:
                top = srcs[0]
                detail = f"{getattr(top, 'title', '')[:120]} — {getattr(top, 'snippet', '')[:400]}"
                status = "pass" if q >= 0.5 else "unverified"
                findings.append({"label": item[:200], "status": status,
                                 "detail": detail, "command": f"web_search: {item[:80]}"})
                receipts.append({
                    "criterion_id": item[:80], "command": "web_search",
                    "status": status, "exit_code": 0 if status == "pass" else None,
                    "stdout_tail": detail,
                })
            else:
                findings.append({"label": item[:200], "status": "unverified",
                                 "detail": "no corroborating sources found", "command": "web_search"})
        except Exception as exc:
            logger.debug("verifier_agent: search verification item failed: %s", exc)
            search_errors.append(str(exc)[:120])

    if not receipts and search_errors:
        result["error"] = "; ".join(search_errors)[:200]
        result["verification_incomplete"] = True
    result["strategy"] = "search"
    result["findings"] = findings
    result["receipts"] = receipts
    result["ran"] = bool(receipts)  # only 'ran' when we produced usable evidence
    return result


_LOCAL_FILE_RE = re.compile(r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]+)(?::(\d+))?")


def _is_sensitive_filename(path_or_name: str) -> bool:
    raw = str(path_or_name or "").strip().lower()
    if not raw:
        return False
    names = [Path(raw).name]
    if ":" in raw:
        names.append(Path(raw.split(":", 1)[1]).name)
    for name in names:
        if (
            name == ".env"
            or name.startswith(".env.")
            or name.endswith((".pem", ".key", ".p12", ".pfx"))
            or any(tok in name for tok in ("secret", "credential", "id_rsa", "id_ed25519"))
        ):
            return True
    return False


def _safe_read_within(workdir: Path, rel_or_abs: str, *, max_bytes: int = 4096) -> tuple[bool, str]:
    """Read a file strictly inside workdir; reject path traversal."""
    try:
        base = workdir.resolve()
        candidate = Path(rel_or_abs)
        target = (candidate if candidate.is_absolute() else (base / candidate)).resolve()
        target.relative_to(base)
        if not target.is_file():
            return False, f"File not found inside workdir: {rel_or_abs}"
        if _is_sensitive_filename(rel_or_abs) or _is_sensitive_filename(target.name):
            return False, f"Refused sensitive file inside workdir: {rel_or_abs}"
        text = target.read_text(encoding="utf-8", errors="replace")[:max_bytes]
        return True, text
    except (OSError, ValueError) as exc:
        return False, f"Refused or unreadable path {rel_or_abs}: {exc}"


def _brief_command_confined(cmd: str, wd: Path) -> bool:
    """Return True iff a backticked brief command stays strictly inside ``wd``."""
    if any(ch in cmd for ch in ("&&", "||", "|", ";", "&", ">", "<", "\n", "\r", "\x00", "`", "$")):
        return False
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return False
    if not tokens:
        return False
    base = wd.resolve()
    for tok in tokens:
        if (
            tok.startswith(("/", "~", "@"))
            or ".." in tok
            or any(pat in tok for pat in ("=/", "=~", "=@", ":/", ":~", ":@"))
        ):
            return False
    exe = tokens[0]
    if exe not in {"pytest", "ruff", "mypy", "git"}:
        return False

    if exe == "pytest":
        noarg = {
            "-q", "--quiet", "-v", "--verbose", "-vv", "-x", "--exitfirst", "-s",
            "--no-header", "--collect-only", "--co", "--lf", "--last-failed", "--ff", "--failed-first",
        }
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok.startswith("-"):
                flag, has_eq, eq_val = tok.partition("=")
                if flag in noarg and not has_eq:
                    i += 1
                    continue
                if flag in {"--tb", "--maxfail", "--durations", "-k", "-m"}:
                    if has_eq:
                        val = eq_val
                        i += 1
                    else:
                        if i + 1 >= len(tokens):
                            return False
                        val = tokens[i + 1]
                        i += 2
                    if flag == "--tb" and val in {"auto", "long", "short", "line", "native", "no"}:
                        continue
                    if flag in {"--maxfail", "--durations"} and val.isdigit():
                        continue
                    if flag in {"-k", "-m"} and re.fullmatch(r"[A-Za-z0-9_ .-]+", val):
                        continue
                    return False
                return False
            path_part = tok.split("::", 1)[0]
            if _is_sensitive_filename(tok) or _is_sensitive_filename(path_part):
                return False
            if path_part:
                try:
                    if not (base / path_part).resolve().is_relative_to(base):
                        return False
                except (OSError, ValueError):
                    return False
            i += 1
        return True

    if exe == "ruff":
        if len(tokens) < 2 or tokens[1] != "check":
            return False
        noarg = {"-q", "--quiet", "-v", "--verbose", "--statistics", "--no-fix"}
        i = 2
        while i < len(tokens):
            tok = tokens[i]
            if tok.startswith("-"):
                flag, has_eq, eq_val = tok.partition("=")
                if flag in noarg and not has_eq:
                    i += 1
                    continue
                if flag in {"--select", "--ignore"}:
                    if has_eq:
                        val = eq_val
                        i += 1
                    else:
                        if i + 1 >= len(tokens):
                            return False
                        val = tokens[i + 1]
                        i += 2
                    if re.fullmatch(r"[A-Za-z0-9_,]+", val):
                        continue
                    return False
                return False
            path_part = tok.split("::", 1)[0]
            if _is_sensitive_filename(tok) or _is_sensitive_filename(path_part):
                return False
            if path_part:
                try:
                    if not (base / path_part).resolve().is_relative_to(base):
                        return False
                except (OSError, ValueError):
                    return False
            i += 1
        return True

    if exe == "mypy":
        noarg = {
            "--no-error-summary", "--show-error-codes", "--strict",
            "--ignore-missing-imports", "--no-incremental", "-v", "--verbose",
        }
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok.startswith("-"):
                if tok in noarg:
                    i += 1
                    continue
                return False
            path_part = tok.split("::", 1)[0]
            if _is_sensitive_filename(tok) or _is_sensitive_filename(path_part):
                return False
            if path_part:
                try:
                    if not (base / path_part).resolve().is_relative_to(base):
                        return False
                except (OSError, ValueError):
                    return False
            i += 1
        return True

    # exe == "git"
    if len(tokens) < 2 or tokens[1] not in {"status", "diff", "log", "show"}:
        return False
    noarg = {
        "--short", "-s", "--porcelain", "--stat", "--name-only", "--name-status",
        "--oneline", "--no-patch", "--cached", "--staged", "--no-ext-diff",
    }
    i = 2
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("-"):
            flag, has_eq, eq_val = tok.partition("=")
            if flag in noarg and not has_eq:
                i += 1
                continue
            if not has_eq and tok.startswith("-n") and len(tok) > 2 and tok[2:].isdigit():
                i += 1
                continue
            if flag in {"-n", "--max-count"}:
                if has_eq:
                    val = eq_val
                    i += 1
                else:
                    if i + 1 >= len(tokens):
                        return False
                    val = tokens[i + 1]
                    i += 2
                if val.isdigit():
                    continue
                return False
            return False
        path_part = tok.split("::", 1)[0]
        if _is_sensitive_filename(tok) or _is_sensitive_filename(path_part):
            return False
        git_path = path_part.split(":", 1)[1] if ":" in path_part else path_part
        if git_path:
            if _is_sensitive_filename(git_path):
                return False
            try:
                if not (base / git_path).resolve().is_relative_to(base):
                    return False
            except (OSError, ValueError):
                return False
        i += 1
    return True


def _run_local_readonly_verification(
    question: str,
    brief: list[str],
    context: str,
    workdir: str | None,
    result: dict[str, Any],
) -> dict[str, Any]:
    """Deterministic local read-only verification for agy / single-provider runs.

    Executes allowlisted repo checks (autocheck + git status/diff) and inspects
    files mentioned in the brief/context strictly inside workdir. Never mutates.
    """
    import re as _re
    from .autocheck import detect_project_checks
    from .verification import _run_one, resolve_confined_venv_command, validate_command

    raw_wd = (workdir or os.environ.get("COUNCIL_TARGET_WORKDIR") or "").strip()
    if not raw_wd:
        return _run_search_verification(question, brief, result)
    wd = Path(raw_wd).resolve()
    findings: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []
    incomplete = False

    if not wd.is_dir():
        result["error"] = f"workdir does not exist: {wd}"
        result["verification_incomplete"] = True
        receipts.append({
            "criterion_id": "local_workdir",
            "command": f"stat {wd}",
            "status": "fail",
            "exit_code": 1,
            "stderr_tail": result["error"],
        })
        result["receipts"] = receipts
        return result

    # 1. Inspect local git status if inside a git repository
    if (wd / ".git").exists():
        rec = _run_one("local_git_status", "git status --short", timeout=15.0, workdir=str(wd), output_cap=8000)
        receipts.append(rec.to_dict())
        findings.append({
            "label": "local git status",
            "status": "pass" if rec.status == "pass" else "fail",
            "detail": (rec.stdout_tail or rec.stderr_tail or "clean")[:400],
            "command": rec.command,
        })
        if rec.status != "pass":
            incomplete = True

    # 2. Run primary detected project check (tests / lint) if available
    checks = detect_project_checks(str(wd))
    for kind in ("test", "lint", "type", "build"):
        cmd = checks.get(kind)
        if not cmd:
            continue
        ok_cmd, _ = validate_command(cmd)
        if not ok_cmd:
            continue
        exec_cmd, venv_found, venv_owner = resolve_confined_venv_command(cmd, wd)
        try:
            _check_timeout = max(1.0, float(os.environ.get("COUNCIL_VERIFIER_CHECK_TIMEOUT", "300")))
        except (TypeError, ValueError):
            _check_timeout = 300.0
        rec = _run_one(
            f"local_{kind}",
            exec_cmd,
            timeout=_check_timeout,
            workdir=str(wd),
            output_cap=8000,
            include_workdir_venv=venv_found,
            venv_root=str(venv_owner) if venv_owner is not None else None,
        )
        receipts.append(rec.to_dict())
        st = "pass" if rec.status == "pass" else "fail"
        if rec.status in {"timeout", "error", "refused"}:
            incomplete = True
        findings.append({
            "label": f"project {kind} check ({cmd})",
            "status": st,
            "detail": (rec.stdout_tail if st == "pass" else (rec.stderr_tail or rec.stdout_tail)),
            "command": cmd,
        })
        # Run at most test + lint to keep latency bounded
        if kind == "lint":
            break

    # 3. Verify files referenced in brief/context exist inside workdir
    seen_files: set[str] = set()
    for item in brief[:6]:
        for m in _LOCAL_FILE_RE.finditer(item):
            fp = m.group(1)
            if fp in seen_files or len(seen_files) >= 6:
                continue
            seen_files.add(fp)
            ok_read, snippet = _safe_read_within(wd, fp, max_bytes=600)
            st = "unverified" if ok_read else "fail"
            findings.append({
                "label": item[:200],
                "status": st,
                "detail": snippet[:300],
                "command": f"read_file {fp}",
            })
            receipts.append({
                "criterion_id": f"file:{fp}"[:80],
                "command": f"read_file {fp}",
                "status": st,
                "exit_code": 0 if ok_read else 1,
                "stdout_tail": snippet[:300] if ok_read else "",
                "stderr_tail": "" if ok_read else snippet[:300],
            })

    # 4. Also allow any explicitly cited safe read-only commands in brief items
    cmd_re = _re.compile(r"`((?:pytest|ruff|mypy|git\s+(?:status|diff|log|show))\b[^`]{1,100})`")
    for item in brief[:4]:
        for cm in cmd_re.finditer(item):
            cand = cm.group(1).strip()
            ok_cmd, _ = validate_command(cand)
            if ok_cmd and _brief_command_confined(cand, wd):
                exec_cand, cand_venv, cand_owner = resolve_confined_venv_command(cand, wd)
                try:
                    _brief_timeout = max(1.0, float(os.environ.get("COUNCIL_VERIFIER_CHECK_TIMEOUT", "300")))
                except (TypeError, ValueError):
                    _brief_timeout = 300.0
                rec = _run_one(
                    item[:60],
                    exec_cand,
                    timeout=_brief_timeout,
                    workdir=str(wd),
                    output_cap=8000,
                    include_workdir_venv=cand_venv,
                    venv_root=str(cand_owner) if cand_owner is not None else None,
                )
                receipts.append(rec.to_dict())
                if rec.status in {"timeout", "error", "refused"}:
                    incomplete = True
                findings.append({
                    "label": item[:200],
                    "status": "pass" if rec.status == "pass" else "fail",
                    "detail": (rec.stdout_tail or rec.stderr_tail),
                    "command": cand,
                })
            else:
                logger.debug("verifier_agent: skipped disallowed brief command %r", cand)

    # 5. If no local checks or files yielded receipts, degrade safely to web search
    if not receipts:
        return _run_search_verification(question, brief, result)

    result["strategy"] = "local_readonly"
    result["findings"] = findings
    result["receipts"] = receipts
    result["ran"] = True
    result["verification_incomplete"] = incomplete
    if incomplete:
        result["error"] = "One or more local_readonly verification checks failed, timed out, or errored"
    return result


def run_verification(
    question: str,
    deliberations: list[dict[str, Any]],
    *,
    provider: str,
    model: str,
    context: str = "",
    audit_dir: Path | None = None,
    mode: str = "standard",
    workdir: str | None = None,
    cancel_check=None,
) -> dict[str, Any]:
    """Run ONE bounded, tool-using verifier over the personas' open items.

    Returns a payload:
      {"ran": bool, "provider": ..., "brief": [...items...],
       "findings": [{label,status,detail,command}...],
       "receipts": [ ...engine-receipt-shaped dicts... ],
       "verification_incomplete": bool,
       "error": "<if any>"}

    ``receipts`` are shaped for deliberation._format_receipts so the caller can
    inject them as first-class evidence with no extra plumbing. Never raises: on
    timeout/failure in deep/local_readonly runs, sets verification_incomplete=True
    and emits fail/timeout receipts so gates block rather than silently allowing.
    """
    result: dict[str, Any] = {
        "ran": False, "provider": provider, "strategy": "",
        "brief": [], "attributed": [], "findings": [], "receipts": [],
        "verification_incomplete": False, "error": "",
    }
    if not verification_enabled(provider, mode=mode):
        return result
    attributed = build_brief_attributed(question, deliberations)
    brief = [a["item"] for a in attributed]
    result["brief"] = brief
    result["attributed"] = attributed
    if not brief:
        return result  # nothing concrete to verify

    eff_provider = (provider or os.environ.get("COUNCIL_PROVIDER", "")).strip().lower()
    strategy = choose_strategy(eff_provider, workdir=workdir)
    forced = os.environ.get("COUNCIL_VERIFIER_STRATEGY", "").strip().lower()
    if forced not in {"agent", "deep_tmux", "local_readonly", "search"}:
        from .parsing import canonicalize_verification_requests

        if canonicalize_verification_requests(deliberations):
            if eff_provider in _STRUCTURED_DEEP_PROVIDERS:
                strategy = "deep_tmux"
            else:
                err_msg = (
                    f"Provider {eff_provider or '(none)'!r} does not support structured Stage 2 "
                    "verification_requests manifest verification; use one of: agy, antigravity, codex, codex-cli"
                )
                result["provider"] = eff_provider or provider
                result["strategy"] = "unsupported_provider"
                result["verification_incomplete"] = True
                result["ran"] = False
                result["error"] = err_msg
                result["receipts"] = [{
                    "criterion_id": "verifier_provider",
                    "command": f"provider={eff_provider or provider}",
                    "status": "error",
                    "exit_code": 1,
                    "stderr_tail": err_msg,
                }]
                _attribute_findings(result, attributed)
                return result
    result["strategy"] = strategy
    if strategy == "local_readonly":
        out = _run_local_readonly_verification(question, brief, context, workdir, result)
        _attribute_findings(out, attributed)
        return out
    if strategy == "deep_tmux":
        out = run_deep_verifier_tmux(
            question,
            attributed,
            provider=eff_provider or provider,
            model=model,
            context=context,
            audit_dir=audit_dir,
            workdir=workdir,
            cancel_check=cancel_check,
            result=result,
        )
        _attribute_findings(out, attributed)
        return out
    if strategy == "search":
        out = _run_search_verification(question, brief, result)
        _attribute_findings(out, attributed)
        return out

    if strategy == "agent" and eff_provider in _PLAIN_TEXT_DEEP_PROVIDERS:
        if workdir and os.path.isdir(workdir):
            result["strategy"] = "local_readonly"
            out = _run_local_readonly_verification(question, brief, context, workdir, result)
        else:
            result["strategy"] = "search"
            out = _run_search_verification(question, brief, result)
        _attribute_findings(out, attributed)
        return out

    command = _agent_command(provider, model, _verifier_prompt(question, brief, context))
    if not command or not shutil.which(command[0]):
        if workdir and os.path.isdir(workdir):
            result["strategy"] = "local_readonly"
            out = _run_local_readonly_verification(question, brief, context, workdir, result)
        else:
            # Fall back to universal web-search verification rather than skip.
            result["strategy"] = "search"
            out = _run_search_verification(question, brief, result)
        _attribute_findings(out, attributed)
        return out

    eff_workdir_1 = workdir or os.getcwd()
    ro_wd_1 = (
        eff_workdir_1
        if provider.strip().lower() in {"codex", "codex-cli"} and _linux_bwrap_userns_restricted()
        else None
    )
    eff_audit_dir, overlap_err = _prepare_verifier_audit_dir(audit_dir, ro_wd_1)
    if overlap_err:
        result["error"] = overlap_err
        result["verification_incomplete"] = True
        return result
    from .client import _open_trusted_dir_nofollow

    t_fd = _open_trusted_dir_nofollow(eff_audit_dir / "_running", os.geteuid(), repair_mode=True)
    if t_fd is None:
        result["error"] = f"Untrusted or symlinked verifier audit directory: {eff_audit_dir}"
        result["verification_incomplete"] = True
        return result
    os.close(t_fd)
    audit_dir = eff_audit_dir

    timeout = _verifier_timeout()
    active_run = current_run()
    try:
        def _fn() -> tuple[str, int]:
            return asyncio.run(
                _run_agent_async(
                    command,
                    timeout=timeout,
                    audit_dir=audit_dir,
                    provider=provider,
                    workdir=eff_workdir_1,
                    run_state=active_run,
                )
            )
        text, rc = _run_in_thread(_fn, cancel_check=cancel_check) if cancel_check is not None else _run_in_thread(_fn)
    except CouncilCancelled:
        raise
    except Exception as exc:
        result["error"] = _redact_sensitive_excerpt(f"verifier run failed: {exc}", 500)
        result["verification_incomplete"] = True
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": " ".join(command[:3]),
            "status": "error",
            "exit_code": 1,
            "stderr_tail": result["error"],
        }]
        return result
    if provider.strip().lower() in {"agy", "antigravity"}:
        from .client import (
            _delete_ephemeral_agy_conversation,
            _extract_agy_json_response,
            _is_truthy_env,
        )

        extracted_text, ephem_cid = _extract_agy_json_response(text, strict_stream_result=True)
        if ephem_cid and not _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
            _delete_ephemeral_agy_conversation(ephem_cid, command[0])
        text = extracted_text
    elif provider.strip().lower() in {"codex", "codex-cli"}:
        text = _extract_codex_json_response(text)

    if rc == 124:
        result["error"] = f"verifier timed out after {timeout:.0f}s"
        result["verification_incomplete"] = True
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": " ".join(command[:3]),
            "status": "timeout",
            "exit_code": 124,
            "stderr_tail": result["error"],
        }]
        return result
    if rc != 0:
        result["error"] = f"verifier exited with code {rc}"
        result["verification_incomplete"] = True
        result["ran"] = False
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": " ".join(command[:3]),
            "status": "error",
            "exit_code": rc,
            "stderr_tail": _redact_sensitive_excerpt(text or str(result["error"]), 500),
        }]
        return result
    findings = _parse_findings(text)
    if not findings:
        result["error"] = "verifier returned no parseable findings"
        result["verification_incomplete"] = True
        result["ran"] = False
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": " ".join(command[:3]),
            "status": "error",
            "exit_code": 1,
            "stderr_tail": _redact_sensitive_excerpt(text or str(result["error"]), 500),
        }]
        return result
    if len(findings) < len(attributed):
        result["verification_incomplete"] = True
        result["error"] = f"verifier returned {len(findings)} finding(s) for {len(attributed)} requested check(s)"
    receipts = []
    saw_command_backed = False
    for f in findings:
        st = str(f.get("status", "unverified")).strip().lower()
        cmd_s = str(f.get("command", "")).strip()
        if st == "pass" and not cmd_s:
            st = "unverified"
            f["status"] = "unverified"
        if cmd_s:
            saw_command_backed = True
        detail = _redact_sensitive_excerpt(str(f.get("detail", "")), 500)
        rec = {
            "criterion_id": str(f.get("label", ""))[:80] or "check",
            "command": cmd_s,
            "status": st,
            "exit_code": 0 if st == "pass" else (1 if st == "fail" else None),
        }
        if st == "pass":
            rec["stdout_tail"] = detail
        else:
            rec["stderr_tail"] = detail
        receipts.append(rec)
    if not saw_command_backed:
        result["verification_incomplete"] = True
        if not result.get("error"):
            result["error"] = "verifier returned findings without executed evidence commands"
    result["findings"] = findings
    result["ran"] = bool(findings) and saw_command_backed
    result["receipts"] = receipts
    _attribute_findings(result, attributed)
    return result


def _attribute_findings(result: dict[str, Any], attributed: list[dict[str, Any]]) -> None:
    """Tag each finding with the personas that asked for it, by matching the
    finding's label back to the originating brief item. This lets the second pass
    hand each persona ONLY the findings for its own concerns, so one persona's
    need never contaminates another's lens (William's requirement)."""
    if not attributed:
        return
    # Build a lowercase prefix index of item -> personas.
    idx = [(a["item"].lower()[:80], a.get("personas", [])) for a in attributed]
    for f in result.get("findings", []):
        label = str(f.get("label", "")).lower()[:80]
        who: list[str] = []
        for item_key, personas in idx:
            # Match if either contains the other's leading text (verifier may
            # paraphrase the label). Cheap + robust for short items.
            if item_key and (item_key in label or label in item_key
                             or item_key[:40] == label[:40]):
                who = personas
                break
        f["personas"] = who


def findings_for_persona(result: dict[str, Any], persona_id: str) -> list[dict[str, Any]]:
    """Return the verifier findings relevant to ONE persona (its own concerns
    first), plus any global/unattributed findings. Used to build a per-persona
    evidence block for the second deliberation pass so each lens sees the facts it
    asked for without another persona's framing bleeding in."""
    findings = result.get("findings", []) or []
    mine = [f for f in findings if persona_id in (f.get("personas") or [])]
    shared = [f for f in findings if not (f.get("personas") or [])]
    return mine + shared


def _run_in_thread(fn, *, cancel_check=None, max_wait_s: float | None = None):
    """Run ``fn`` to completion in a dedicated thread with its own event loop.

    call_model uses this pattern because FastMCP executes sync tool functions
    while an event loop is already running, making a bare asyncio.run illegal.
    """
    import threading

    box: dict[str, Any] = {}

    def _runner() -> None:
        try:
            box["r"] = fn()
        except BaseException as exc:  # noqa: BLE001 — re-raised in caller
            box["e"] = exc

    has_loop = False
    try:
        asyncio.get_running_loop()
        has_loop = True
    except RuntimeError:
        has_loop = False

    if not has_loop and cancel_check is None and max_wait_s is None:
        # No running loop and no cancel polling needed — safe to run directly.
        return fn()

    th = threading.Thread(target=_runner, name="council-verifier", daemon=True)
    th.start()
    active_run = current_run()
    allow_unbounded = os.environ.get("COUNCIL_ALLOW_UNBOUNDED", "").strip().lower() in {"1", "true", "yes"}
    join_limit = max_wait_s if max_wait_s is not None else (None if allow_unbounded else _verifier_timeout() + 30.0)
    started = time.monotonic()
    try:
        while th.is_alive():
            if join_limit is not None:
                rem = join_limit - (time.monotonic() - started)
                if rem <= 0:
                    if active_run is not None:
                        for pid in active_run.snapshot_child_pids():
                            _safe_kill(pid)
                    raise TimeoutError(f"Verifier thread exceeded outer join deadline ({join_limit:.0f}s)")
                th.join(timeout=min(0.5, rem))
            else:
                th.join(timeout=0.5)
            if th.is_alive() and cancel_check is not None:
                cancel_check()
    except CouncilCancelled:
        if active_run is not None:
            for pid in active_run.snapshot_child_pids():
                _safe_kill(pid)
        raise
    if "e" in box:
        raise box["e"]
    return box["r"]


def parse_verification_manifest(text: str, expected_request_ids: list[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Parse Stage 2 Verifier manifest JSON and check 100% request ID completeness."""
    from .parsing import extract_json_object

    parsed = extract_json_object(text)
    manifest: list[dict[str, Any]] = []
    independent: list[dict[str, Any]] = []
    if isinstance(parsed, dict):
        raw_m = parsed.get("manifest") or parsed.get("verification_manifest") or []
        if isinstance(raw_m, list):
            for it in raw_m:
                if isinstance(it, dict):
                    manifest.append({
                        "request_id": str(it.get("request_id") or it.get("id") or "").strip(),
                        "status": str(it.get("status") or "UNVERIFIABLE_WITH_REASON").strip().upper(),
                        "evidence_command": str(it.get("evidence_command") or it.get("command") or "").strip(),
                        "artifact_paths": [str(a) for a in (it.get("artifact_paths") or []) if str(a).strip()],
                        "observed_excerpt": str(it.get("observed_excerpt") or it.get("detail") or "").strip()[:1500],
                    })
        raw_ind = parsed.get("independent_findings") or []
        if isinstance(raw_ind, list):
            independent = [it for it in raw_ind if isinstance(it, dict)]
    elif not manifest:
        for f in _parse_findings(text):
            st_raw = str(f.get("status") or "").lower()
            mapped = "CONFIRMED_PASS" if st_raw == "pass" else ("CONFIRMED_DEFECT" if st_raw == "fail" else "UNVERIFIABLE_WITH_REASON")
            manifest.append({
                "request_id": str(f.get("label") or "").strip()[:60],
                "status": mapped,
                "evidence_command": str(f.get("command") or "").strip(),
                "artifact_paths": [],
                "observed_excerpt": str(f.get("detail") or "").strip()[:1500],
            })

    seen_ids = {m["request_id"] for m in manifest if m.get("request_id")}
    missing_ids = [rid for rid in (expected_request_ids or []) if rid and rid not in seen_ids]
    return manifest, independent, missing_ids


def _extract_codex_json_response(raw_text: str) -> str:
    if not raw_text:
        return ""
    saw_codex_jsonl = False
    for line in reversed(raw_text.split("\n")):
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        t = str(obj.get("type") or "")
        if t in {"thread.started", "turn.started", "turn.completed", "item.started", "item.updated", "item.completed"}:
            saw_codex_jsonl = True
        if t == "item.completed":
            item = obj.get("item")
            if isinstance(item, dict) and str(item.get("type") or "") == "agent_message":
                txt = str(item.get("text") or "").strip()
                if txt:
                    return txt
    return "" if saw_codex_jsonl else raw_text


def _read_log_bounded(
    path: Path,
    max_bytes: int = 32 * 1024 * 1024,
    *,
    provider: str = "",
) -> str:
    from .forensics import _read_log_bounded as _bounded_read

    return _bounded_read(path, max_bytes=max_bytes, provider=provider)


def run_deep_verifier_tmux(
    question: str,
    attributed: list[dict[str, Any]],
    *,
    provider: str,
    model: str,
    context: str = "",
    audit_dir: Path | None = None,
    workdir: str | None = None,
    cancel_check=None,
    result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run ONE deep tool-using Verifier in an isolated tmux session with heartbeat watchdog."""
    from .client import (
        _delete_ephemeral_agy_conversation,
        _extract_agy_json_response,
        _is_truthy_env,
        _resolve_live_agy_command_model,
        _scrubbed_cli_env,
    )
    from .watchdog import run_with_watchdog

    try:
        raw_max_wall = float(os.environ.get("COUNCIL_VERIFIER_MAX_WALL_S", "1200.0"))
    except (TypeError, ValueError):
        raw_max_wall = 1200.0
    if raw_max_wall <= 0 and os.environ.get("COUNCIL_ALLOW_UNBOUNDED", "").strip().lower() not in {"1", "true", "yes"}:
        raise ValueError("COUNCIL_VERIFIER_MAX_WALL_S must be > 0 unless COUNCIL_ALLOW_UNBOUNDED=1")

    out = result if result is not None else {
        "ran": False, "provider": provider, "strategy": "deep_tmux",
        "brief": [a["item"] for a in attributed], "attributed": attributed,
        "findings": [], "receipts": [], "manifest": [], "independent_findings": [],
        "verification_incomplete": False, "error": "",
    }
    wd = str(Path(workdir).expanduser().resolve()) if workdir else os.getcwd()
    used_ids: set[str] = set()
    for entry in attributed:
        for raw_rid in entry.get("request_ids") or []:
            s_rid = str(raw_rid or "").strip()
            if s_rid:
                used_ids.add(s_rid)
        if entry.get("request_id"):
            used_ids.add(str(entry["request_id"]).strip())

    req_lines: list[dict[str, Any]] = []
    expected_ids: list[str] = []
    brief_counter = 1
    req_counter = 1
    for entry in attributed:
        raw_req_id = str(entry.get("request_id") or "").strip()
        rids = [str(r).strip() for r in (entry.get("request_ids") or []) if str(r).strip()]
        is_explicit = bool(raw_req_id or rids or "verification_request" in (entry.get("kinds") or []))
        if is_explicit:
            if raw_req_id or rids:
                rid = raw_req_id or rids[0]
            else:
                while f"REQ-{req_counter}" in used_ids:
                    req_counter += 1
                rid = f"REQ-{req_counter}"
                used_ids.add(rid)
                req_counter += 1
            expected_ids.append(rid)
        else:
            while f"BRIEF-{brief_counter}" in used_ids:
                brief_counter += 1
            rid = f"BRIEF-{brief_counter}"
            used_ids.add(rid)
            brief_counter += 1
        req_lines.append({
            "tag": f"[{rid}]",
            "request_id": rid,
            "personas": list(entry.get("personas") or []),
            "target": str(entry.get("target") or "-").replace("\n", " ").replace("\r", " "),
            "item": str(entry.get("item") or "").replace("\n", " ").replace("\r", " "),
        })

    import secrets as _secrets
    _nonce = _secrets.token_hex(8)
    _req_json = json.dumps(req_lines, ensure_ascii=False, separators=(",", ":"))
    prompt = (
        "You are Council Stage 2 DEEP VERIFIER. Answer EVERY verification request below AND perform "
        "an independent deep audit (trace callers, test edge inputs, verify Playwright/Camoufox UI or desktop/TUI "
        "visual alignment if applicable, and run vacuity checks on new tests). "
        "Prefer targeted verification commands (specific pytest files or -k selectors, scoped repro scripts), "
        "batch related inspections into consolidated one-liners (aim for <= 20 tool calls total so you finish promptly), "
        "and reuse Stage 0 receipts where already covered instead of blindly re-running the entire test suite.\n\n"
        f"Objective:\n<<OBJECTIVE {_nonce}>>\n{question[:1500]}\n<<END OBJECTIVE {_nonce}>>\n\n"
        f"Verification Requests:\n<<VERIFICATION_REQUESTS {_nonce}>>\n{_req_json}\n<<END VERIFICATION_REQUESTS {_nonce}>>\n\n"
        f"Context:\n<<CONTEXT {_nonce}>>\n{context[:85000]}\n<<END CONTEXT {_nonce}>>\n\n"
        "Respond with ONLY one JSON object (copy each observed_excerpt verbatim as a contiguous substring from actual tool/command output; never elide with '...' or join separate outputs):\n"
        '{"manifest":[{"request_id":"...","status":"CONFIRMED_PASS|CONFIRMED_DEFECT|UNVERIFIABLE_WITH_REASON",'
        '"evidence_command":"...","artifact_paths":[],"observed_excerpt":"..."}],'
        '"independent_findings":[{"label":"...","status":"pass|fail","detail":"...","command":"..."}]}'
    )
    norm_provider = (provider or "").strip().lower()
    if not norm_provider:
        eff_provider = "agy"
    elif norm_provider not in _STRUCTURED_DEEP_PROVIDERS:
        err_msg = (
            f"Provider {norm_provider!r} does not support structured Stage 2 manifest verification; "
            "use one of: agy, antigravity, codex, codex-cli"
        )
        out["provider"] = norm_provider
        out["strategy"] = "unsupported_provider"
        out["verification_incomplete"] = True
        out["error"] = err_msg
        out["receipts"] = [{
            "criterion_id": "verifier_provider",
            "command": f"provider={norm_provider}",
            "status": "error",
            "exit_code": 1,
            "stderr_tail": err_msg,
        }]
        return out
    else:
        eff_provider = norm_provider
    out["provider"] = eff_provider
    command = _agent_command(eff_provider, model, prompt)
    if command and eff_provider in {"agy", "antigravity"}:
        command = _resolve_live_agy_command_model(command)
    if not command or not shutil.which(command[0]):
        err_msg = f"Structured verifier CLI binary for provider {eff_provider!r} not found on PATH"
        out["verification_incomplete"] = True
        out["ran"] = False
        out["error"] = err_msg
        out["receipts"] = [{
            "criterion_id": "verifier_cli_missing",
            "command": command[0] if command else eff_provider,
            "status": "error",
            "exit_code": 127,
            "stderr_tail": err_msg,
        }]
        return out

    ro_wd_2 = (
        wd
        if eff_provider in {"codex", "codex-cli"} and _linux_bwrap_userns_restricted()
        else None
    )
    eff_audit_dir, overlap_err = _prepare_verifier_audit_dir(audit_dir, ro_wd_2)
    if overlap_err:
        out["error"] = overlap_err
        out["verification_incomplete"] = True
        return out
    from .client import _open_trusted_dir_nofollow

    t_fd = _open_trusted_dir_nofollow(eff_audit_dir / "_running", os.geteuid(), repair_mode=True)
    if t_fd is None:
        out["error"] = f"Untrusted or symlinked verifier audit directory: {eff_audit_dir}"
        out["verification_incomplete"] = True
        return out
    os.close(t_fd)
    audit_dir = eff_audit_dir
    log_path = audit_dir / f"verifier-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}.log"

    def _env_float(name: str, default: float) -> float:
        try:
            return max(0.05, float(os.environ.get(name, str(default))))
        except (TypeError, ValueError):
            return default


    from .client import _unlink_running_marker, _write_running_marker
    from .watchdog import _build_verifier_landlock_ro_preexec

    sub_env = _scrubbed_cli_env(eff_provider)
    exec_cmd = list(command)
    stdin_payload: bytes | None = None
    ro_sandbox_wd: str | None = None
    if eff_provider in {"codex", "codex-cli"} and _linux_bwrap_userns_restricted():
        # Fail-closed: if Linux bwrap userns is restricted, require kernel Landlock ABI>=3 RO confinement or refuse launch.
        if _build_verifier_landlock_ro_preexec(wd, exec_path=(exec_cmd[0] if exec_cmd else None)) is None:
            out["error"] = "Linux userns restricted and kernel Landlock ABI>=3 read-only confinement is unavailable"
            out["verification_incomplete"] = True
            return out
        if "--sandbox" in exec_cmd:
            sbx_idx = exec_cmd.index("--sandbox")
            del exec_cmd[sbx_idx : min(len(exec_cmd), sbx_idx + 2)]
        if "--dangerously-bypass-approvals-and-sandbox" not in exec_cmd:
            ins_at = 2 if len(exec_cmd) >= 2 and exec_cmd[1] == "exec" else 1
            exec_cmd.insert(ins_at, "--dangerously-bypass-approvals-and-sandbox")
        ro_sandbox_wd = wd
    if len(prompt.encode("utf-8")) > _verifier_argv_max_bytes():
        if eff_provider in {"agy", "antigravity"} and len(exec_cmd) >= 2 and exec_cmd[-2] == "-p":
            exec_cmd = [*exec_cmd[:-2], "--input-format", "stream-json"]
            stdin_payload = (
                json.dumps({"event": "user", "message": {"content": prompt}}, ensure_ascii=False) + "\n"
            ).encode("utf-8")
        elif eff_provider in {"codex", "codex-cli"} and exec_cmd and exec_cmd[-1] == prompt:
            exec_cmd = [*exec_cmd[:-1], "-"]
            stdin_payload = prompt.encode("utf-8")
        else:
            out["error"] = (
                f"Verifier provider {eff_provider!r} does not support confined stdin transport "
                f"for prompts exceeding {_verifier_argv_max_bytes()} UTF-8 bytes"
            )
            out["verification_incomplete"] = True
            return out
    v_run_id = log_path.stem
    marker_cmd = [*exec_cmd, "<stdin>"] if stdin_payload is not None else exec_cmd
    v_marker = _write_running_marker(
        audit_dir,
        v_run_id,
        eff_provider,
        model or "verifier",
        log_path,
        marker_cmd,
        os.getpid(),
        subprocess_token=sub_env.get("COUNCIL_SUBPROCESS_TOKEN", ""),
    )
    try:
        wres = run_with_watchdog(
            exec_cmd,
            workdir=wd,
            log_path=log_path,
            heartbeat_s=_env_float("COUNCIL_VERIFIER_HEARTBEAT_S", 20.0),
            stall_s=_env_float("COUNCIL_VERIFIER_STALL_S", 120.0),
            max_wall_s=raw_max_wall,
            env=sub_env,
            cancel_check=cancel_check,
            stdin_data=stdin_payload,
            landlock_ro_workdir=ro_sandbox_wd,
            landlock_provider=eff_provider,
        )
    finally:
        _unlink_running_marker(v_marker)
    out["log_path"] = wres.log_path
    out["watchdog"] = {
        "status": wres.status,
        "runner": wres.runner,
        "duration_s": wres.duration_s,
        "heartbeats": wres.heartbeats,
        "stall_reason": _redact_sensitive_excerpt(wres.stall_reason, 300),
    }
    raw_text = ""
    if wres.log_path:
        lp = Path(wres.log_path)
        if lp.is_file():
            raw_text = _read_log_bounded(lp, provider=eff_provider)
    else:
        raw_text = wres.stdout
    if eff_provider in {"agy", "antigravity"}:
        extracted_text, ephem_cid = _extract_agy_json_response(raw_text, strict_stream_result=True)
        if ephem_cid and not _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
            _delete_ephemeral_agy_conversation(ephem_cid, command[0])
        raw_text = extracted_text
    elif eff_provider in {"codex", "codex-cli"}:
        raw_text = _extract_codex_json_response(raw_text)

    if wres.status in ("VERIFIER_STALLED", "VERIFIER_LOOPING", "max_wall_exceeded", "error"):
        manifest, independent, missing_ids = parse_verification_manifest(raw_text, expected_request_ids=expected_ids)
        out["manifest"] = manifest
        out["independent_findings"] = independent
        out["missing_request_ids"] = missing_ids
        out["stall_status"] = wres.status
        out["stall_reason"] = _redact_sensitive_excerpt(wres.stall_reason, 300)
        out["verification_incomplete"] = True
        out["error"] = _redact_sensitive_excerpt(wres.stall_reason or wres.status, 300)
        out["receipts"] = [{
            "criterion_id": "verifier_watchdog",
            "command": " ".join(command[:4]),
            "status": "timeout" if wres.status in ("VERIFIER_STALLED", "VERIFIER_LOOPING", "max_wall_exceeded") else "error",
            "exit_code": wres.exit_code,
            "stderr_tail": (wres.stall_reason + "\n" + _redact_sensitive_excerpt(wres.pane_tail, 500)).strip(),
        }]
        return out

    manifest, independent, missing_ids = parse_verification_manifest(raw_text, expected_request_ids=expected_ids)
    out["manifest"] = manifest
    out["independent_findings"] = independent
    out["missing_request_ids"] = missing_ids
    if wres.status == "failed":
        err_msg = _redact_sensitive_excerpt(wres.stall_reason or f"verifier exited with code {wres.exit_code}", 300)
        out["verification_incomplete"] = True
        out["error"] = err_msg
        out["receipts"] = [{
            "criterion_id": "verifier_watchdog",
            "command": " ".join(command[:4]),
            "status": "error",
            "exit_code": wres.exit_code,
            "stderr_tail": (err_msg + "\n" + _redact_sensitive_excerpt(wres.pane_tail, 500)).strip(),
        }]
        return out
    findings: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []
    for m in manifest:
        st_m = m["status"]
        r_st = "pass" if st_m == "CONFIRMED_PASS" else ("fail" if st_m == "CONFIRMED_DEFECT" else "unverified")
        findings.append({
            "label": m["request_id"],
            "status": r_st,
            "detail": m["observed_excerpt"],
            "command": m["evidence_command"],
        })
        rec = {
            "criterion_id": m["request_id"][:80] or "verifier",
            "command": m["evidence_command"],
            "status": r_st,
            "exit_code": 0 if r_st == "pass" else (1 if r_st == "fail" else None),
            ("stdout_tail" if r_st == "pass" else "stderr_tail"): m["observed_excerpt"],
        }
        receipts.append(rec)
    for ind in independent:
        findings.append({
            "label": str(ind.get("label") or "independent_check")[:200],
            "status": str(ind.get("status") or "unverified").lower(),
            "detail": str(ind.get("detail") or "")[:1500],
            "command": str(ind.get("command") or "")[:400],
        })
    out["findings"] = findings
    out["receipts"] = receipts
    out["ran"] = bool(manifest or independent)
    if not manifest and not independent:
        out["verification_incomplete"] = True
        out["ran"] = False
        err_msg = str(out.get("error") or "Verifier completed with empty or unparseable manifest output")
        out["error"] = err_msg
        if not out["receipts"]:
            out["receipts"] = [{
                "criterion_id": "verifier_output",
                "command": " ".join(command[:4]),
                "status": "error",
                "exit_code": wres.exit_code if wres.exit_code is not None else 1,
                "stderr_tail": (raw_text or wres.pane_tail or err_msg)[-500:],
            }]
    elif missing_ids:
        out["verification_incomplete"] = True
        out["error"] = f"Verifier omitted request ID(s): {', '.join(missing_ids)}"
    return out
