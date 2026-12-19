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
import math
import logging
import os
import re
import shlex
import shutil
import signal
import stat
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
    raw_s = os.environ.get("COUNCIL_VERIFIER_TIMEOUT", "180").strip()
    val = float(raw_s)
    if not math.isfinite(val) or val <= 0:
        raise ValueError("COUNCIL_VERIFIER_TIMEOUT must be a positive finite number")
    return max(1.0, val)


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


def _ancestors_are_trusted(target: Path, uid: int) -> bool:
    """Walk from / without following symlinks; return True only when every existing ancestor is an owned non-writable dir."""
    raw_exp = os.path.expanduser(str(target))
    if not os.path.isabs(raw_exp):
        raw_exp = os.path.join(os.getcwd(), raw_exp)
    parts = [p for p in raw_exp.split(os.sep) if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        return False
    cur = Path(os.sep)
    total = len(parts)
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(str(cur))
        except FileNotFoundError:
            break
        except OSError as exc:
            logger.debug("ancestor lstat failed (%s): %s", cur, exc)
            return False
        if os.path.islink(str(cur)) or not os.path.isdir(str(cur)):
            return False
        if st.st_uid not in (uid, 0):
            return False
        if (st.st_mode & 0o022) != 0 and not (idx < max(0, total - 1) and (st.st_mode & 0o1000) != 0):
            return False
    return True


def _resolve_projected(cand: Path) -> Path:
    anc = cand
    rel_parts: list[str] = []
    while not anc.exists() and anc.parent != anc:
        rel_parts.append(anc.name)
        anc = anc.parent
    base_res = anc.resolve()
    for p in reversed(rel_parts):
        base_res = base_res / p
    return base_res


def _init_private_workspace_root(ws_base: Path) -> None:
    """Create missing private owned components down to ws_base with 0700 ONLY after full root-to-leaf ancestor validation."""
    uid = os.geteuid()
    if not _ancestors_are_trusted(ws_base, uid):
        return
    missing: list[Path] = []
    cur = Path(os.path.abspath(os.path.expanduser(str(ws_base))))
    while True:
        try:
            st = os.lstat(str(cur))
            if os.path.islink(str(cur)) or not os.path.isdir(str(cur)) or st.st_uid not in (uid, 0):
                return
            if (st.st_mode & 0o022) != 0 and not (st.st_mode & 0o1000):
                return
            break
        except FileNotFoundError:
            missing.append(cur)
            if cur.parent == cur:
                return
            cur = cur.parent
        except OSError:
            return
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
    """Return (un-resolved absolute Path preserving symlinks for O_NOFOLLOW, overlap_error) without mutating rejected paths."""
    from .watchdog import _paths_overlap

    wd_res: Path | None = None
    if ro_workdir is not None:
        try:
            wd_res = Path(ro_workdir).expanduser().resolve()
        except OSError:
            return Path("/nonexistent"), "unable to resolve verifier workdir"

    if audit_dir is not None:
        raw_exp0 = os.path.expanduser(str(audit_dir))
        if not os.path.isabs(raw_exp0):
            raw_exp0 = os.path.join(os.getcwd(), raw_exp0)
        if ".." in [p for p in raw_exp0.split(os.sep) if p]:
            return Path(raw_exp0), "audit_dir contains parent traversal component"
        cand = Path(os.path.abspath(raw_exp0))
        if wd_res is not None:
            try:
                cand_res = _resolve_projected(cand)
            except OSError:
                return cand, "unable to resolve explicit verifier audit_dir"
            if _paths_overlap(wd_res, cand) or _paths_overlap(wd_res, cand_res):
                return cand, "audit_dir overlaps read-only Landlock workdir"
        return cand, ""

    base = os.environ.get("COUNCIL_WORKSPACE") or os.path.expanduser("~/.gemini/council")
    raw_ws0 = os.path.expanduser(str(base))
    if not os.path.isabs(raw_ws0):
        raw_ws0 = os.path.join(os.getcwd(), raw_ws0)
    if ".." in [p for p in raw_ws0.split(os.sep) if p]:
        return Path(raw_ws0) / "audit", "COUNCIL_WORKSPACE contains parent traversal component"
    ws_base = Path(os.path.abspath(raw_ws0))
    def_cand = ws_base / "audit"
    if wd_res is not None:
        try:
            def_res = _resolve_projected(def_cand)
            overlaps = _paths_overlap(wd_res, def_cand) or _paths_overlap(wd_res, def_res)
        except OSError:
            overlaps = True
        if overlaps:
            fb_ws = Path(os.path.abspath(os.path.expanduser("~/.gemini/council")))
            fallback = fb_ws / "audit"
            try:
                fb_res = _resolve_projected(fallback)
            except OSError:
                return fallback, "unable to resolve fallback verifier audit_dir"
            if _paths_overlap(wd_res, fallback) or _paths_overlap(wd_res, fb_res):
                return fallback, "fallback audit_dir overlaps read-only Landlock workdir"
            _init_private_workspace_root(fb_ws)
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
    saw_readable = False
    restricted = False
    for sysctl_path, blocked_val in (
        ("/proc/sys/kernel/apparmor_restrict_unprivileged_userns", "1"),
        ("/proc/sys/kernel/unprivileged_userns_clone", "0"),
    ):
        try:
            val = Path(sysctl_path).read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            continue
        except OSError as exc:
            logger.debug("userns sysctl unreadable (%s): %s", sysctl_path, exc)
            restricted = True
            break
        saw_readable = True
        if val == blocked_val:
            restricted = True
            break
    return restricted or (not saw_readable)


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
    capture_meta: dict[str, Any] | None = None,
) -> tuple[str, int]:
    """Run the verifier subprocess with a hard deadline + validated audit log + Landlock RO confinement."""
    import shutil as _sh_mod

    from .client import (
        _delete_ephemeral_agy_conversation,
        _extract_agy_json_response,
        _is_truthy_env,
        _open_trusted_dir_nofollow,
        _redact_cmd_for_audit,
        _resolve_live_agy_command_model,
        _scrubbed_cli_env,
        _unlink_running_marker,
        _write_running_marker,
    )
    from .watchdog import (
        _abspath_child_argv0,
        _resolve_operator_home,
    )

    if not math.isfinite(float(timeout)) or float(timeout) <= 0:
        raise ValueError("verifier timeout must be a positive finite number")

    prov_norm = (provider or "").strip().lower()
    exec_cmd = list(command)
    if prov_norm in {"agy", "antigravity"}:
        exec_cmd = _resolve_live_agy_command_model(exec_cmd)

    # Pre-launch argv size check BEFORE scratch/marker setup so unsupported providers reject cleanly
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
            raise ValueError(
                f"Verifier provider {provider!r} does not support confined stdin transport for prompts exceeding {_verifier_argv_max_bytes()} UTF-8 bytes"
            )

    def _write_all_bytes(fh_obj: Any, payload_b: bytes) -> None:
        mv = memoryview(payload_b)
        off = 0
        while off < len(mv):
            nw = fh_obj.write(bytes(mv[off:]))
            if nw is None or int(nw) <= 0:
                raise OSError("short or non-progress write to verifier audit log")
            off += int(nw)

    ll_preexec = None
    scratch_dir: Path | None = None
    marker: Path | None = None
    log_fd: int = -1
    log_fh = None
    proc = None
    out_buf = bytearray()
    err_buf = bytearray()
    out_overflow = 0
    err_overflow = 0
    stdin_unsent = 0
    max_capture_bytes = 16 * 1024 * 1024
    sub_env = _scrubbed_cli_env(provider)
    eff_wd = str(Path(workdir or os.getcwd()).expanduser().resolve())

    try:
        if prov_norm in {"codex", "codex-cli"} and _linux_bwrap_userns_restricted():
            exe_base = os.path.basename(exec_cmd[0]).lower() if exec_cmd else ""
            if "codex" in exe_base:
                if "--sandbox" in exec_cmd:
                    s_i = exec_cmd.index("--sandbox")
                    del exec_cmd[s_i : min(len(exec_cmd), s_i + 2)]
                if "--dangerously-bypass-approvals-and-sandbox" not in exec_cmd:
                    ins_i = 2 if len(exec_cmd) >= 2 and exec_cmd[1] == "exec" else 1
                    exec_cmd.insert(ins_i, "--dangerously-bypass-approvals-and-sandbox")
            from . import watchdog as _wd_mod

            scratch_dir = _wd_mod._allocate_disjoint_verifier_scratch(eff_wd, provider=prov_norm)
            if scratch_dir is None:
                raise RuntimeError("Landlock disjoint scratch allocation failed for codex verifier")
            pw_h = _resolve_operator_home()
            extra_bins = [str(b) for b in (pw_h / ".local" / "bin", pw_h / ".cargo" / "bin") if b.is_dir()]
            cur_p_parts = [p for p in sub_env.get("PATH", "").split(os.pathsep) if p and os.path.isabs(p)]
            for eb in extra_bins:
                if eb not in cur_p_parts:
                    cur_p_parts.append(eb)
            sub_env["PATH"] = os.pathsep.join(cur_p_parts)
            if (pw_h / ".rustup").is_dir():
                sub_env.setdefault("RUSTUP_HOME", str(pw_h / ".rustup"))
            abs_exe0 = _abspath_child_argv0(
                exec_cmd[0] if exec_cmd else None,
                child_path_env=sub_env["PATH"],
                child_cwd=eff_wd,
            )
            if abs_exe0 is not None and exec_cmd:
                exec_cmd[0] = abs_exe0
            ll_preexec = _wd_mod._build_verifier_landlock_ro_preexec(
                eff_wd,
                scratch_dir=scratch_dir,
                exec_path=(exec_cmd[0] if exec_cmd else None),
                child_path_env=sub_env["PATH"],
                child_cwd=eff_wd,
            )
            if ll_preexec is None:
                raise RuntimeError("Linux Landlock ABI>=3 read-only confinement unavailable for codex verifier")
            if _wd_mod._SECCOMP_SUP_ADDR:
                sub_env["COUNCIL_SECCOMP_SUP_ADDR"] = _wd_mod._SECCOMP_SUP_ADDR
            need_zero_cx = not bool(sub_env.get("OPENAI_API_KEY"))
            ephem_home = _wd_mod._init_pinned_runtime_home(scratch_dir.resolve(), write_codex_cfg=need_zero_cx)
            sub_env["HOME"] = str(ephem_home)
            sub_env["TMPDIR"] = str(scratch_dir)
            sub_env["TMUX_TMPDIR"] = str(scratch_dir)
            sub_env["CODEX_HOME"] = str(ephem_home / ".codex")
            if need_zero_cx:
                sub_env["NO_PROXY"] = "127.0.0.1,localhost"
                sub_env["no_proxy"] = "127.0.0.1,localhost"
                for px_k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                    sub_env.pop(px_k, None)
                if exec_cmd and "--direct" not in exec_cmd and _wd_mod._codex_wrapper_supports_direct(exec_cmd[0]):
                    exec_cmd.insert(1, "--direct")

        run_id = f"{time.strftime('%Y%m%dT%H%M%S')}-verifier-{uuid.uuid4().hex[:8]}"
        log_name = f"run-{run_id}.log"
        log_path = audit_dir / log_name
        if capture_meta is not None:
            capture_meta["log_path"] = str(log_path)
        marker_cmd = [*exec_cmd, "<stdin>"] if stdin_payload is not None else exec_cmd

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

        aud_fd = _open_trusted_dir_nofollow(audit_dir, os.geteuid(), repair_mode=True)
        if aud_fd is None:
            raise PermissionError(f"Untrusted verifier audit directory: {audit_dir}")
        try:
            log_fd = os.open(
                log_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=aud_fd,
            )
        finally:
            os.close(aud_fd)

        os.fchmod(log_fd, 0o600)
        log_fh = os.fdopen(log_fd, "wb", buffering=0)
        log_fd = -1

        cmd_summary = _redact_cmd_for_audit(
            list(exec_cmd),
            stream_stdin_len=(len(stdin_payload) if stdin_payload is not None else None),
        )
        _write_all_bytes(
            log_fh,
            f"# council VERIFIER run {run_id}\n# command: {cmd_summary}\n# timeout: {timeout}s\n# ---- output ----\n".encode(
                "utf-8", "replace"
            ),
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

        async def _read_bounded(stream: Any, buf: bytearray, is_stderr: bool = False) -> None:
            nonlocal out_overflow, err_overflow
            if stream is None:
                return
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                rem = max_capture_bytes - len(buf)
                if rem > 0:
                    take = min(rem, len(chunk))
                    buf.extend(chunk[:take])
                    extra = len(chunk) - take
                else:
                    extra = len(chunk)
                if extra > 0:
                    if is_stderr:
                        err_overflow += extra
                    else:
                        out_overflow += extra

        async def _feed_stdin_concurrent() -> None:
            nonlocal stdin_unsent
            assert proc is not None
            p_stdin = getattr(proc, "stdin", None)
            if stdin_payload is None or p_stdin is None:
                return
            mv = memoryview(stdin_payload)
            off = 0
            step = 65536
            try:
                while off < len(mv):
                    end_i = min(len(mv), off + step)
                    p_stdin.write(mv[off:end_i])
                    await p_stdin.drain()
                    off = end_i
            except (BrokenPipeError, ConnectionResetError, OSError):
                stdin_unsent = max(1, len(mv) - off)
            finally:
                close_failed = False
                try:
                    p_stdin.close()
                except (BrokenPipeError, ConnectionResetError, OSError) as _va_exc:
                    close_failed = True
                    logger.debug("verifier stdin close failed: %s", _va_exc)
                wait_closed = getattr(p_stdin, "wait_closed", None)
                if callable(wait_closed):
                    try:
                        await wait_closed()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        close_failed = True
                if close_failed and stdin_unsent == 0:
                    stdin_unsent = max(1, len(mv) - off)

        async def _feed_and_wait() -> None:
            assert proc is not None
            nonlocal out_overflow, err_overflow
            if getattr(proc, "stdout", None) is None and hasattr(proc, "communicate"):
                c_out, c_err = await proc.communicate(stdin_payload)
                if c_out:
                    out_buf.extend(c_out[:max_capture_bytes])
                    if len(c_out) > max_capture_bytes:
                        out_overflow += len(c_out) - max_capture_bytes
                if c_err:
                    err_buf.extend(c_err[:max_capture_bytes])
                    if len(c_err) > max_capture_bytes:
                        err_overflow += len(c_err) - max_capture_bytes
                return
            await asyncio.gather(
                _feed_stdin_concurrent(),
                _read_bounded(proc.stdout, out_buf, is_stderr=False),
                _read_bounded(proc.stderr, err_buf, is_stderr=True),
            )
            await proc.wait()

        timed_out = False
        try:
            await asyncio.wait_for(_feed_and_wait(), timeout=timeout)
        except asyncio.TimeoutError:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except OSError as _va_exc:
                        logger.debug("verifier handled non-fatal exception: %s", _va_exc)
            if proc.returncode is None:
                try:
                    await proc.wait()
                except Exception as wait_exc:
                    logger.debug("verifier proc.wait failed: %s", wait_exc)

        overflow_notes: list[str] = []
        if out_overflow > 0:
            overflow_notes.append(f"# capture_overflow stdout: <truncated {out_overflow} bytes>")
        if err_overflow > 0:
            overflow_notes.append(f"# capture_overflow stderr: <truncated {err_overflow} bytes>")
        if stdin_unsent > 0:
            overflow_notes.append(f"# stdin_incomplete: <truncated {stdin_unsent} bytes>")

        if out_buf:
            _write_all_bytes(log_fh, bytes(out_buf))
        if err_buf:
            _write_all_bytes(log_fh, b"\n# ---- stderr ----\n" + bytes(err_buf))
        if overflow_notes:
            _write_all_bytes(log_fh, ("\n" + "\n".join(overflow_notes) + "\n").encode("utf-8"))
        if timed_out:
            _write_all_bytes(log_fh, f"\n# ---- TIMEOUT after {timeout}s ----\n".encode("utf-8"))
        log_fh.close()
        raw_out_s = bytes(out_buf).decode("utf-8", "replace")
        raw_err_s = bytes(err_buf).decode("utf-8", "replace")
        if overflow_notes:
            raw_err_s = (raw_err_s + "\n" + "\n".join(overflow_notes)).lstrip("\n")
        if capture_meta is not None:
            capture_meta["raw_stdout"] = raw_out_s
            capture_meta["raw_stderr"] = raw_err_s
            capture_meta["stdout_overflow_bytes"] = out_overflow
            capture_meta["stderr_overflow_bytes"] = err_overflow
            capture_meta["stdin_incomplete_bytes"] = stdin_unsent
            capture_meta["capture_incomplete"] = bool(out_overflow or err_overflow or stdin_unsent)
        if timed_out:
            return raw_out_s, 124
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
        if proc is not None and proc.returncode is None:
            try:
                await proc.wait()
            except BaseException:
                try:
                    os.waitpid(proc.pid, 0)
                except OSError as _pw_exc:
                    logger.debug("proc.wait skipped: %s", _pw_exc)
        try:
            if proc is not None and run_state is not None:
                run_state.discard_child_pid(proc.pid)
        finally:
            if log_fd >= 0:
                try:
                    os.close(log_fd)
                except OSError as _va_exc:
                    logger.debug("verifier handled non-fatal exception: %s", _va_exc)
            if log_fh is not None and not log_fh.closed:
                try:
                    log_fh.close()
                except OSError as _lfc_exc:
                    logger.debug("verifier log_fh fallback close warning: %s", _lfc_exc)
            if marker is not None:
                _unlink_running_marker(marker)
            if scratch_dir is not None:
                _sh_mod.rmtree(scratch_dir, ignore_errors=True)
                if scratch_dir.exists():
                    raise RuntimeError("Landlock scratch directory cleanup failed")

    text = bytes(out_buf).decode("utf-8", "replace")
    if prov_norm in {"agy", "antigravity"} and not _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
        _, ephem_cid = _extract_agy_json_response(text)
        if ephem_cid:
            await asyncio.to_thread(_delete_ephemeral_agy_conversation, ephem_cid, command[0] if command else "")
    eff_rc = proc.returncode if proc.returncode is not None else 0
    if eff_rc == 0 and stdin_unsent > 0:
        eff_rc = 125
    return text, eff_rc

def _coerce_finding_list(data: Any) -> list[dict[str, Any]]:
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    allowed_st = {"pass", "fail", "unverified"}
    for it in data:
        if not isinstance(it, dict):
            return []
        if not (it.get("label") or it.get("detail")):
            return []
        st_v = str(it.get("status", "unverified")).strip().lower()[:20]
        if "status" in it and st_v not in allowed_st:
            return []
        out.append({
            "label": _redact_sensitive_excerpt(str(it.get("label", "")), 200),
            "status": st_v if st_v in allowed_st else "unverified",
            "detail": _redact_sensitive_excerpt(str(it.get("detail", "")), 1500),
            "command": _redact_sensitive_excerpt(it["command"], 400) if isinstance(it.get("command"), str) else "",
        })
    return out


def _parse_findings(text: str) -> list[dict[str, Any]]:
    """Extract a single unambiguous JSON findings array using json.JSONDecoder (safe on brackets in strings)."""
    if not text:
        return []
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[A-Za-z0-9_-]*\n?", "", stripped)
        stripped = re.sub(r"\n?```\s*$", "", stripped).strip()
    try:
        direct = json.loads(stripped)
        coerced_direct = _coerce_finding_list(direct)
        if coerced_direct:
            return coerced_direct
        if isinstance(direct, dict) and isinstance(direct.get("findings"), list):
            coerced_obj = _coerce_finding_list(direct["findings"])
            if coerced_obj:
                return coerced_obj
    except (ValueError, TypeError) as _va_exc:
        logger.debug("verifier handled non-fatal exception: %s", _va_exc)

    decoder = json.JSONDecoder()
    candidates: list[list[dict[str, Any]]] = []
    in_str = False
    esc = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "[":
            try:
                parsed, end_idx = decoder.raw_decode(text, i)
                coerced = _coerce_finding_list(parsed)
                if coerced:
                    candidates.append(coerced)
                    i = end_idx
                    continue
            except (ValueError, TypeError) as _va_exc:
                logger.debug("verifier handled non-fatal exception: %s", _va_exc)
        i += 1
    if len(candidates) == 1:
        return candidates[0]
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
            bundle = fetch_evidence(None, search_query=_redact_sensitive_excerpt(f"{question[:150]} {item[:140]}", 300))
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

    short_expected_ids: list[str] = []
    entry_all_rids: dict[str, list[str]] = {}
    prompt_brief: list[str] = []
    for a_entry in attributed:
        raw_r = str(a_entry.get("request_id") or "").strip()
        r_list = [str(x).strip() for x in (a_entry.get("request_ids") or []) if str(x).strip()]
        all_ids_here: list[str] = []
        if raw_r:
            all_ids_here.append(raw_r)
        for rx in r_list:
            if rx not in all_ids_here:
                all_ids_here.append(rx)
        if all_ids_here or "verification_request" in (a_entry.get("kinds") or []):
            primary_eid = all_ids_here[0] if all_ids_here else ""
            for rx in all_ids_here:
                if rx not in short_expected_ids:
                    short_expected_ids.append(rx)
            if primary_eid:
                entry_all_rids[primary_eid] = all_ids_here
                for rx in all_ids_here:
                    entry_all_rids.setdefault(rx, all_ids_here)
            prompt_brief.append(f"[{primary_eid}] {a_entry['item']}" if primary_eid else a_entry["item"])
        else:
            prompt_brief.append(a_entry["item"])
    if short_expected_ids:
        result["expected_request_ids"] = list(short_expected_ids)

    command = _agent_command(provider, model, _verifier_prompt(question, prompt_brief, context))
    if not command or not shutil.which(command[0]):
        if workdir and os.path.isdir(workdir):
            result["strategy"] = "local_readonly"
            out = _run_local_readonly_verification(question, brief, context, workdir, result)
        else:
            result["strategy"] = "search"
            out = _run_search_verification(question, brief, result)
        if short_expected_ids:
            out["missing_request_ids"] = list(short_expected_ids)
            out["verification_incomplete"] = True
            out["ran"] = False
            if not out.get("error"):
                out["error"] = (
                    f"Verifier CLI binary unavailable for explicit request ID(s): {', '.join(short_expected_ids)}"
                )
            for fb_r in out.get("receipts") or []:
                if isinstance(fb_r, dict) and fb_r.get("status") == "pass":
                    fb_r["status"] = "unverified"
                    fb_r["exit_code"] = None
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
    from .client import _detect_agy_envelope_truncation, _open_trusted_dir_nofollow

    t_fd = _open_trusted_dir_nofollow(eff_audit_dir / "_running", os.geteuid(), repair_mode=True)
    if t_fd is None:
        result["error"] = f"Untrusted or symlinked verifier audit directory: {eff_audit_dir}"
        result["verification_incomplete"] = True
        return result
    os.close(t_fd)
    audit_dir = eff_audit_dir

    timeout = _verifier_timeout()
    active_run = current_run()
    cap_meta: dict[str, Any] = {}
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
                    capture_meta=cap_meta,
                )
            )
        text, rc = _run_in_thread(_fn, cancel_check=cancel_check) if cancel_check is not None else _run_in_thread(_fn)
    except CouncilCancelled:
        raise
    except Exception:
        result["error"] = "verifier process launch or execution failed"
        result["verification_incomplete"] = True
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": _redact_sensitive_excerpt(" ".join(command[:3]), 200),
            "status": "error",
            "exit_code": 1,
            "stderr_tail": "verifier process launch or execution failed",
        }]
        return result

    raw_stream_out = str(cap_meta.get("raw_stdout") if "raw_stdout" in cap_meta else (text or ""))
    raw_stream_err = str(cap_meta.get("raw_stderr") or "")
    if cap_meta.get("log_path"):
        result["log_path"] = cap_meta["log_path"]

    prov_low_s = provider.strip().lower()
    saw_structured_stream = False
    observed_tool_runs: list[tuple[str, str, str, int | None]] = []
    if prov_low_s in {"codex", "codex-cli"}:
        for sln in raw_stream_out.splitlines():
            ss = sln.strip()
            if not ss.startswith("{"):
                continue
            try:
                sobj = json.loads(ss)
            except (ValueError, TypeError):
                continue
            if not isinstance(sobj, dict):
                continue
            sev = str(sobj.get("type") or "")
            if sev in {"thread.started", "turn.started", "turn.completed", "item.started", "item.completed", "error"}:
                saw_structured_stream = True
            if sev == "item.completed" and isinstance(sobj.get("item"), dict):
                sit = sobj["item"]
                sit_t = str(sit.get("type") or "")
                if sit_t in {"command_execution", "mcp_tool_call"}:
                    scmd = str(sit.get("command") or sit.get("name") or "").strip()
                    sout = str(sit.get("aggregated_output") or sit.get("output") or "")
                    raw_ec = sit.get("exit_code")
                    sit_st = str(sit.get("status") or "").strip().lower()
                    if type(raw_ec) is int:
                        obs_ec = None if (sit_st in {"failed", "error"} and raw_ec == 0) else raw_ec
                    else:
                        obs_ec = None
                    observed_tool_runs.append((scmd, sit_t, sout, obs_ec))
    elif prov_low_s in {"agy", "antigravity"}:
        for sln in raw_stream_out.splitlines():
            ss = sln.strip()
            if not ss.startswith("{"):
                continue
            try:
                sobj = json.loads(ss)
            except (ValueError, TypeError):
                continue
            if not isinstance(sobj, dict):
                continue
            if sobj.get("event") in {"init", "step_update", "result", "done"}:
                saw_structured_stream = True
            if sobj.get("event") == "step_update" and isinstance(sobj.get("step_update"), dict):
                su = sobj["step_update"]
                if str(su.get("step_type") or "") == "tool":
                    st_u = str(su.get("state") or "").strip().upper()
                    if st_u in {"COMPLETED", "DONE", "SUCCESS", "SUCCEEDED", "FINISHED", "OK", "ERROR", "FAILED"}:
                        ti = su.get("tool_info") if isinstance(su.get("tool_info"), dict) else {}
                        raw_ti_cmd = str(ti.get("command") or "").strip()
                        tname_low = str(su.get("tool_name") or "").strip().lower()
                        tout_s = str(ti.get("output") or ti.get("stdout") or su.get("output") or "")
                        raw_ec = ti.get("exit_code")
                        if type(raw_ec) is int:
                            obs_ec = None if (st_u in {"ERROR", "FAILED"} and raw_ec == 0) else raw_ec
                        else:
                            obs_ec = None
                        observed_tool_runs.append((raw_ti_cmd, tname_low, tout_s, obs_ec))

    stream_truncated = bool(cap_meta.get("capture_incomplete")) or _detect_agy_envelope_truncation(
        raw_stream_out, raw_stream_err, stream_json=saw_structured_stream
    )

    if prov_low_s in {"agy", "antigravity"}:
        from .client import (
            _delete_ephemeral_agy_conversation,
            _extract_agy_json_response,
            _is_truthy_env,
        )

        extracted_text, ephem_cid = _extract_agy_json_response(text, strict_stream_result=True)
        if ephem_cid and not _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
            _delete_ephemeral_agy_conversation(ephem_cid, command[0])
        text = extracted_text
    elif prov_low_s in {"codex", "codex-cli"}:
        text = _extract_codex_json_response(text)

    if rc == 124:
        result["error"] = f"verifier timed out after {timeout:.0f}s"
        result["verification_incomplete"] = True
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": _redact_sensitive_excerpt(" ".join(command[:3]), 200),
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
            "command": _redact_sensitive_excerpt(" ".join(command[:3]), 200),
            "status": "error",
            "exit_code": rc,
            "stderr_tail": result["error"],
        }]
        return result

    if stream_truncated:
        result["verification_incomplete"] = True
        result["error"] = "Verifier output contains binary <truncated N bytes> transport truncation marker"

    findings = _parse_findings(text)
    if not findings:
        result["error"] = result.get("error") or "verifier returned no parseable findings"
        result["verification_incomplete"] = True
        result["ran"] = False
        result["receipts"] = [{
            "criterion_id": "verifier_agent",
            "command": _redact_sensitive_excerpt(" ".join(command[:3]), 200),
            "status": "error",
            "exit_code": 1,
            "stderr_tail": str(result["error"]),
        }]
        return result
    if len(findings) < len(attributed):
        result["verification_incomplete"] = True
        if not result.get("error"):
            result["error"] = f"verifier returned {len(findings)} finding(s) for {len(attributed)} requested check(s)"

    from .forensics import _commands_match_forensic

    receipts = []
    saw_command_backed = False
    seen_labels: set[str] = set()
    used_obs_indices: set[int] = set()
    credited_expected: set[str] = set()
    eid_by_lower = {eid.lower(): eid for eid in short_expected_ids}
    exact_item_to_eid: dict[str, str] = {}
    for a_ent in attributed:
        r0 = str(a_ent.get("request_id") or ((a_ent.get("request_ids") or [""])[0])).strip()
        if r0:
            norm_it = " ".join(str(a_ent.get("item") or "").strip().lower().split())
            if norm_it:
                exact_item_to_eid[norm_it] = r0

    for idx_f, f in enumerate(findings):
        raw_lbl = _redact_sensitive_excerpt(str(f.get("label", "")).strip(), 200)
        f["label"] = raw_lbl
        mapped_id = ""
        lbl_low = " ".join(raw_lbl.lower().split())
        if lbl_low.startswith("[") and "]" in lbl_low:
            tag_cand = raw_lbl[1 : raw_lbl.index("]")].strip()
            if tag_cand.lower() in eid_by_lower:
                mapped_id = eid_by_lower[tag_cand.lower()]
        if not mapped_id and lbl_low in eid_by_lower:
            mapped_id = eid_by_lower[lbl_low]
        if not mapped_id and lbl_low in exact_item_to_eid:
            mapped_id = exact_item_to_eid[lbl_low]

        crit_id = mapped_id or raw_lbl or f"check_{idx_f + 1}"
        if crit_id in seen_labels:
            result["verification_incomplete"] = True
            if not result.get("error"):
                result["error"] = f"verifier returned duplicate check disposition for {crit_id}"
        seen_labels.add(crit_id)

        st = str(f.get("status", "unverified")).strip().lower()
        cmd_s = _redact_sensitive_excerpt(str(f.get("command", "")).strip(), 400)
        f["command"] = cmd_s
        detail = _redact_sensitive_excerpt(str(f.get("detail", "")), 500)
        f["detail"] = detail
        rec_exit: int | None = None

        if not cmd_s or not saw_structured_stream:
            if st in {"pass", "fail"}:
                st = "unverified"
                f["status"] = "unverified"
            result["verification_incomplete"] = True
        else:
            matched_run: tuple[str, str, int | None] | None = None
            for idx_obs, (o_cmd, _o_tool, o_out, o_ec) in enumerate(observed_tool_runs):
                if idx_obs in used_obs_indices or not o_cmd:
                    continue
                if _commands_match_forensic(cmd_s, o_cmd):
                    matched_run = (o_cmd, o_out, o_ec)
                    used_obs_indices.add(idx_obs)
                    break

            obs_tail = ""
            if matched_run is None or type(matched_run[2]) is not int:
                st = "unverified"
                f["status"] = "unverified"
                rec_exit = None
                obs_tail = _redact_sensitive_excerpt(matched_run[1], 500) if matched_run is not None else detail
                result["verification_incomplete"] = True
            else:
                obs_cmd_s, obs_out_s, obs_ec_int = matched_run[0], matched_run[1], matched_run[2]
                cmd_s = _redact_sensitive_excerpt(obs_cmd_s, 400)
                f["command"] = cmd_s
                obs_tail = _redact_sensitive_excerpt(obs_out_s, 500)
                rec_exit = obs_ec_int
                saw_command_backed = True
                if rec_exit != 0:
                    st = "fail"
                    f["status"] = "fail"
                elif st not in {"pass", "fail"}:
                    st = "unverified"

        expanded_rids = entry_all_rids.get(mapped_id, [crit_id]) if mapped_id else [crit_id]
        if st in {"pass", "fail"} and type(rec_exit) is int and mapped_id:
            if (st == "pass" and rec_exit == 0) or st == "fail":
                for ex_id in expanded_rids:
                    credited_expected.add(ex_id)

        eff_tail = obs_tail if cmd_s and saw_structured_stream else detail
        for emit_id in expanded_rids:
            rec: dict[str, Any] = {
                "criterion_id": emit_id,
                "command": cmd_s,
                "status": st,
                "exit_code": rec_exit,
            }
            if st == "pass":
                rec["stdout_tail"] = eff_tail
            else:
                rec["stderr_tail"] = eff_tail
            receipts.append(rec)

    if short_expected_ids:
        missing_short = [eid for eid in short_expected_ids if eid not in credited_expected]
        result["missing_request_ids"] = missing_short
        if missing_short:
            result["verification_incomplete"] = True
            if not result.get("error"):
                result["error"] = f"Verifier omitted validated execution for request ID(s): {', '.join(missing_short)}"

    if not saw_command_backed:
        result["verification_incomplete"] = True
        if not result.get("error"):
            result["error"] = "verifier returned findings without executed evidence commands"
    result["findings"] = findings
    result["ran"] = bool(findings) and saw_command_backed and not stream_truncated and not bool(result.get("missing_request_ids"))
    result["receipts"] = receipts
    _attribute_findings(result, attributed)
    return result


def _attribute_findings(result: dict[str, Any], attributed: list[dict[str, Any]]) -> None:
    """Tag each finding with the personas that asked for it, preferring exact request IDs before brief item text."""
    if not attributed:
        return
    by_exact_id: dict[str, list[str]] = {}
    non_id_items: list[tuple[str, list[str]]] = []
    for a in attributed:
        personas = list(a.get("personas") or [])
        rids = [str(x).strip() for x in (a.get("request_ids") or []) if str(x).strip()]
        r0 = str(a.get("request_id") or "").strip()
        if r0 and r0 not in rids:
            rids.insert(0, r0)
        for rid in rids:
            by_exact_id[rid.lower()] = personas
        if not rids:
            non_id_items.append((str(a.get("item") or "").lower()[:80], personas))

    for f in result.get("findings", []):
        raw_label = str(f.get("label", "")).strip()
        lbl_low = raw_label.lower()
        if lbl_low.startswith("[") and "]" in lbl_low:
            tag = lbl_low[1 : lbl_low.index("]")].strip()
            if tag in by_exact_id:
                f["personas"] = list(by_exact_id[tag])
                continue
        if lbl_low in by_exact_id:
            f["personas"] = list(by_exact_id[lbl_low])
            continue
        who: list[str] = []
        short_lbl = lbl_low[:80]
        for item_key, personas in non_id_items:
            if item_key and short_lbl and (item_key == short_lbl or item_key in short_lbl):
                who = list(personas)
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

    raw_wall_env = os.environ.get("COUNCIL_VERIFIER_MAX_WALL_S", "1200.0").strip()
    try:
        raw_max_wall = float(raw_wall_env)
    except (TypeError, ValueError):
        raw_max_wall = 1200.0
    allow_unb_env = os.environ.get("COUNCIL_ALLOW_UNBOUNDED", "").strip().lower() in {"1", "true", "yes"}
    if math.isnan(raw_max_wall):
        raise ValueError("COUNCIL_VERIFIER_MAX_WALL_S cannot be NaN")
    if math.isinf(raw_max_wall) and not allow_unb_env:
        raise ValueError("COUNCIL_VERIFIER_MAX_WALL_S must be finite unless COUNCIL_ALLOW_UNBOUNDED=1")
    if raw_max_wall <= 0 and not allow_unb_env:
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
        "CRITICAL MANIFEST & SANDBOX STAGING RULES:\n"
        "1. Emit one manifest entry for EVERY non-[BRIEF-*] entry in Verification Requests (and optionally [BRIEF-*] entries), "
        "copying each request_id string verbatim character-for-character (NEVER invent, rename, or group request_id values).\n"
        "2. LANDLOCK SANDBOX NOTE: You execute inside an isolated read-only Landlock sandbox where the host user's real $HOME dotdirs "
        "(such as ~/.gemini/config/plugins/...) are intentionally inaccessible (Permission denied). Whenever a request asks to verify an "
        "'installed plugin', 'packaged hook invocation', 'hooks.json command', or 'deployment', stage a clean packaged copy from the "
        "repository checkout (src/integrations/agy/plugin, src/libs, src/bin) into a temporary directory under $TMPDIR (mktemp -d, chmod 700), "
        "execute the real decoded hooks.json command or script against that staged installation, and report CONFIRMED_PASS or CONFIRMED_DEFECT.\n"
        "3. NEVER leave an expected request_id as UNVERIFIABLE_WITH_REASON for any repository, hook, CLI, or runtime matrix check "
        "(any expected request_id left UNVERIFIABLE_WITH_REASON fails the Stage 2 forensic gate automatically). Always execute the runtime "
        "matrix or reproducer via .venv/bin/python or sh in $TMPDIR and emit a definitive CONFIRMED_PASS or CONFIRMED_DEFECT.\n"
        "4. Set evidence_command to the EXACT verbatim command string executed by the tool call (prefer one single command per check; NEVER write prose in evidence_command).\n"
        "5. Copy observed_excerpt verbatim (>= 12 non-whitespace chars) as a contiguous substring from actual tool stdout/stderr (never elide with '...' or join separate outputs), "
        "and use CONFIRMED_PASS only when that command exited with code 0.\n"
        "Respond with ONLY one JSON object:\n"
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

    deep_userns_restricted = (
        _linux_bwrap_userns_restricted() if eff_provider in {"codex", "codex-cli"} else False
    )
    ro_wd_2 = wd if deep_userns_restricted else None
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

    out["expected_request_ids"] = list(expected_ids)

    def _env_float(name: str, default: float) -> float:
        raw_v = os.environ.get(name)
        if raw_v is None:
            return default
        try:
            val_f = float(raw_v)
        except (TypeError, ValueError):
            return default
        if not math.isfinite(val_f) or val_f <= 0:
            raise ValueError(f"{name} must be a positive finite number")
        return max(0.05, val_f)

    from .client import _unlink_running_marker, _write_running_marker
    from .watchdog import _allocate_disjoint_verifier_scratch, _build_verifier_landlock_ro_preexec

    sub_env = _scrubbed_cli_env(eff_provider)
    exec_cmd = list(command)
    stdin_payload: bytes | None = None
    ro_sandbox_wd: str | None = None
    deep_scratch: Path | None = None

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

    if deep_userns_restricted:
        deep_scratch = _allocate_disjoint_verifier_scratch(wd, provider=eff_provider)
        if deep_scratch is None:
            out["error"] = "Landlock disjoint scratch allocation failed for codex verifier"
            out["verification_incomplete"] = True
            return out

    v_marker: Path | None = None
    try:
        if ro_sandbox_wd is None and deep_scratch is not None:
            if _build_verifier_landlock_ro_preexec(
                wd,
                scratch_dir=deep_scratch,
                exec_path=(exec_cmd[0] if exec_cmd else None),
                child_cwd=wd,
            ) is None:
                out["error"] = "Linux userns restricted and kernel Landlock ABI>=3 read-only confinement is unavailable"
                out["verification_incomplete"] = True
                return out
            if "--sandbox" in exec_cmd:
                sbx_idx = exec_cmd.index("--sandbox")
                del exec_cmd[sbx_idx : min(len(exec_cmd), sbx_idx + 2)]
            if "--dangerously-bypass-approvals-and-sandbox" not in exec_cmd:
                ins_at = 2 if len(exec_cmd) >= 2 and exec_cmd[1] == "exec" else 1
                exec_cmd.insert(ins_at, "--dangerously-bypass-approvals-and-sandbox")
            from .watchdog import _codex_wrapper_supports_direct

            if not sub_env.get("OPENAI_API_KEY"):
                sub_env["NO_PROXY"] = "127.0.0.1,localhost"
                sub_env["no_proxy"] = "127.0.0.1,localhost"
                for px_k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
                    sub_env.pop(px_k, None)
                if exec_cmd and "--direct" not in exec_cmd and _codex_wrapper_supports_direct(exec_cmd[0]):
                    exec_cmd.insert(1, "--direct")
            ro_sandbox_wd = wd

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
            preallocated_scratch_dir=deep_scratch,
        )
        out["log_path"] = wres.log_path
        _static_wd_reasons = {
            "max_wall_exceeded": "verifier exceeded max_wall_s limit",
            "VERIFIER_STALLED": "verifier stalled without forward progress",
            "VERIFIER_LOOPING": "verifier terminated due to repeating output loop",
            "error": "verifier watchdog infrastructure error",
            "cancelled": "verifier run cancelled",
        }
        safe_wd_reason = (
            ""
            if wres.status == "completed"
            else (
                f"verifier exited with code {wres.exit_code}"
                if wres.status == "failed"
                else _static_wd_reasons.get(wres.status, "verifier execution failed")
            )
        )
        out["watchdog"] = {
            "status": wres.status,
            "runner": wres.runner,
            "duration_s": wres.duration_s,
            "heartbeats": wres.heartbeats,
            "stall_reason": safe_wd_reason,
        }

        from .forensics import (
            _ToolRecord,
            _inspect_open_log_handle,
            _normalize_ws,
            _open_private_log,
            _read_tail_complete_lines,
            _record_matches_manifest_entry,
        )

        raw_text = ""
        has_auth_hdr = False
        log_truncated = False
        log_scan_error = ""
        tool_records: list[_ToolRecord] = []
        if not wres.log_path:
            log_scan_error = "Verifier log_path missing"
        else:
            lp = Path(wres.log_path)
            fh_v = _open_private_log(lp)
            if fh_v is None:
                log_scan_error = "Verifier private audit log missing or untrusted"
            else:
                try:
                    with fh_v:
                        vst = os.fstat(fh_v.fileno())
                        if vst.st_size <= 8 * 1024 * 1024:
                            raw_bytes_v = fh_v.read(8 * 1024 * 1024 + 1)
                            raw_text = raw_bytes_v[: 8 * 1024 * 1024].decode("utf-8", errors="replace")
                        else:
                            head_b = fh_v.read(65536)
                            first_nl = head_b.find(b"\n")
                            first_ln = (head_b[: first_nl + 1] if first_nl >= 0 else head_b).decode("utf-8", errors="replace")
                            tail_b = _read_tail_complete_lines(fh_v, vst.st_size, 8 * 1024 * 1024)
                            raw_text = first_ln + tail_b.decode("utf-8", errors="replace")
                        has_auth_hdr, tool_records, log_truncated, log_scan_error = _inspect_open_log_handle(
                            fh_v, provider=eff_provider
                        )
                except OSError as _vexc:
                    log_scan_error = f"Verifier log read error: {type(_vexc).__name__}"
                if not log_scan_error and not has_auth_hdr and wres.status == "completed":
                    log_scan_error = "Verifier log missing authenticated provider stream header"

        if eff_provider in {"agy", "antigravity"}:
            extracted_text, ephem_cid = _extract_agy_json_response(raw_text, strict_stream_result=True)
            if ephem_cid and not _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
                _delete_ephemeral_agy_conversation(ephem_cid, command[0])
            raw_text = extracted_text
        elif eff_provider in {"codex", "codex-cli"}:
            raw_text = _extract_codex_json_response(raw_text)

        manifest, independent, missing_ids = parse_verification_manifest(raw_text, expected_request_ids=expected_ids)

        # Preserve unredacted/untruncated command & excerpt strictly in local map for tool-record matching,
        # while redacting every published manifest/independent field immediately before any return!
        orig_match_inputs: list[tuple[str, str]] = []
        for m_ent in manifest:
            orig_match_inputs.append((
                str(m_ent.get("evidence_command") or ""),
                str(m_ent.get("observed_excerpt") or ""),
            ))
            m_ent["request_id"] = _redact_sensitive_excerpt(str(m_ent.get("request_id") or ""), 200)
            m_ent["evidence_command"] = _redact_sensitive_excerpt(str(m_ent.get("evidence_command") or ""), 400)
            m_ent["observed_excerpt"] = _redact_sensitive_excerpt(str(m_ent.get("observed_excerpt") or ""), 1500)
        orig_ind_inputs: list[tuple[str, str]] = []
        for ind in independent:
            orig_ind_inputs.append((
                str(ind.get("command") or ""),
                str(ind.get("detail") or ""),
            ))
            ind["label"] = _redact_sensitive_excerpt(str(ind.get("label") or "independent_check"), 200)
            ind["detail"] = _redact_sensitive_excerpt(str(ind.get("detail") or ""), 1500)
            ind["command"] = _redact_sensitive_excerpt(str(ind.get("command") or ""), 400)

        # Descriptor-walked artifact export from deep_scratch (excluding .runtime_home, symlinks, and >8 MiB payloads)
        archive_rejected: list[str] = []
        if deep_scratch is not None and manifest:
            sc_res = deep_scratch.resolve()
            art_archive_root = audit_dir / f"{v_run_id}-artifacts"
            max_art_bytes = 8 * 1024 * 1024
            run_budget_box = [max_art_bytes]
            run_count_box = [0]
            o_nof = getattr(os, "O_NOFOLLOW", 0)
            o_dir = getattr(os, "O_DIRECTORY", 0)
            o_nb = getattr(os, "O_NONBLOCK", 0)

            def _copy_reg_fd_exclusively(src_dfd: int, src_name: str, dst_dfd: int, dst_name: str, budget_rem: int) -> int:
                if budget_rem <= 0:
                    raise OSError("cumulative scratch artifact size budget exhausted")
                sfd = os.open(src_name, os.O_RDONLY | o_nof | o_nb, dir_fd=src_dfd)
                try:
                    sst = os.fstat(sfd)
                    if not stat.S_ISREG(sst.st_mode) or sst.st_nlink != 1 or sst.st_size > budget_rem:
                        raise OSError("ineligible or oversize scratch artifact file")
                    dfd_out = os.open(dst_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nof, 0o600, dir_fd=dst_dfd)
                    copied = 0
                    try:
                        os.fchmod(dfd_out, 0o600)
                        while True:
                            blk = os.read(sfd, min(65536, budget_rem - copied + 1))
                            if not blk:
                                break
                            copied += len(blk)
                            if copied > budget_rem:
                                raise OSError("scratch artifact exceeded size cap during copy")
                            mv = memoryview(blk)
                            off = 0
                            while off < len(mv):
                                nw = os.write(dfd_out, mv[off:])
                                if nw <= 0:
                                    raise OSError("short artifact archive write")
                                off += nw
                    except BaseException:
                        os.close(dfd_out)
                        try:
                            os.unlink(dst_name, dir_fd=dst_dfd)
                        except OSError as _art_unl_exc:
                            logger.debug("artifact rollback unlink skipped: %s", _art_unl_exc)
                        raise
                    os.close(dfd_out)
                    return copied
                finally:
                    os.close(sfd)

            def _copy_dir_tree_fd(src_dfd: int, dst_dfd: int, budget_box: list[int], count_box: list[int], depth: int) -> None:
                if depth > 4:
                    raise OSError("artifact directory depth exceeded")
                dup_s = os.dup(src_dfd)
                try:
                    sc_cm = os.scandir(dup_s)
                except BaseException:
                    os.close(dup_s)
                    raise
                with sc_cm as it:
                    for ent in it:
                        if ent.name in (".", "..", ".runtime_home"):
                            continue
                        count_box[0] += 1
                        if count_box[0] > 64:
                            raise OSError("artifact directory file count exceeded")
                        est = ent.stat(follow_symlinks=False)
                        if stat.S_ISLNK(est.st_mode):
                            raise OSError("symlink inside artifact directory")
                        if stat.S_ISREG(est.st_mode):
                            used = _copy_reg_fd_exclusively(src_dfd, ent.name, dst_dfd, ent.name, budget_box[0])
                            budget_box[0] -= used
                        elif stat.S_ISDIR(est.st_mode):
                            os.mkdir(ent.name, 0o700, dir_fd=dst_dfd)
                            sub_s = os.open(ent.name, os.O_RDONLY | o_dir | o_nof, dir_fd=src_dfd)
                            try:
                                sub_d = os.open(ent.name, os.O_RDONLY | o_dir | o_nof, dir_fd=dst_dfd)
                                try:
                                    os.fchmod(sub_d, 0o700)
                                    _copy_dir_tree_fd(sub_s, sub_d, budget_box, count_box, depth + 1)
                                finally:
                                    os.close(sub_d)
                            finally:
                                os.close(sub_s)
                        else:
                            raise OSError("unsupported special file in artifact directory")

            def _export_one_scratch_path(rel_parts: tuple[str, ...], dst_slot_name: str) -> str:
                if not rel_parts or rel_parts[0] == ".runtime_home" or any(p in ("", ".", "..") for p in rel_parts):
                    raise PermissionError("refused unsafe scratch artifact path")
                run_count_box[0] += 1
                if run_count_box[0] > 64:
                    raise OSError("cumulative artifact count exceeded")
                arch_dfd_opt = _open_trusted_dir_nofollow(art_archive_root, os.geteuid(), repair_mode=True)
                if arch_dfd_opt is None:
                    raise PermissionError("untrusted artifact archive directory")
                arch_dfd = arch_dfd_opt
                root_sfd = -1
                cur_dfd = -1
                try:
                    root_sfd = os.open(str(sc_res), os.O_RDONLY | o_dir | o_nof)
                    cur_dfd = root_sfd
                    for seg in rel_parts[:-1]:
                        nxt = os.open(seg, os.O_RDONLY | o_dir | o_nof, dir_fd=cur_dfd)
                        os.close(cur_dfd)
                        cur_dfd = nxt
                    leaf_name = rel_parts[-1]
                    lst = os.stat(leaf_name, dir_fd=cur_dfd, follow_symlinks=False)
                    if stat.S_ISLNK(lst.st_mode):
                        raise PermissionError("refused symlink scratch artifact")
                    try:
                        if stat.S_ISREG(lst.st_mode):
                            used_b = _copy_reg_fd_exclusively(cur_dfd, leaf_name, arch_dfd, dst_slot_name, run_budget_box[0])
                            run_budget_box[0] -= used_b
                            return str(art_archive_root / dst_slot_name)
                        if stat.S_ISDIR(lst.st_mode):
                            os.mkdir(dst_slot_name, 0o700, dir_fd=arch_dfd)
                            dst_sub_path = art_archive_root / dst_slot_name
                            src_sub = os.open(leaf_name, os.O_RDONLY | o_dir | o_nof, dir_fd=cur_dfd)
                            try:
                                dst_sub = os.open(dst_slot_name, os.O_RDONLY | o_dir | o_nof, dir_fd=arch_dfd)
                                try:
                                    os.fchmod(dst_sub, 0o700)
                                    _copy_dir_tree_fd(src_sub, dst_sub, run_budget_box, run_count_box, 0)
                                finally:
                                    os.close(dst_sub)
                            except BaseException:
                                shutil.rmtree(dst_sub_path, ignore_errors=True)
                                raise
                            finally:
                                os.close(src_sub)
                            return str(dst_sub_path)
                        raise PermissionError("unsupported scratch artifact entry")
                    except BaseException:
                        raise
                finally:
                    if cur_dfd >= 0:
                        os.close(cur_dfd)
                    os.close(arch_dfd)

            sc_prefix = str(sc_res).rstrip(os.sep) + os.sep
            for m_idx, m_ent in enumerate(manifest):
                raw_aps = m_ent.get("artifact_paths")
                if not isinstance(raw_aps, list) or not raw_aps:
                    continue
                rewritten_aps: list[str] = []
                for idx_ap, ap_val in enumerate(raw_aps):
                    if not isinstance(ap_val, str) or not ap_val.strip():
                        continue
                    ap_s = ap_val.strip()
                    is_in_scratch = ap_s == str(sc_res) or ap_s.startswith(sc_prefix)
                    if not is_in_scratch:
                        try:
                            if os.path.isabs(ap_s) and Path(ap_s).resolve().is_relative_to(sc_res):
                                is_in_scratch = True
                        except OSError:
                            is_in_scratch = False
                    if is_in_scratch:
                        if ap_s.startswith(sc_prefix):
                            rel_parts = tuple(p for p in ap_s[len(sc_prefix) :].split(os.sep) if p)
                        else:
                            rel_parts = ()
                        slot_name = f"slot_{m_idx}_{idx_ap}"
                        try:
                            exported = _export_one_scratch_path(rel_parts, slot_name)
                            rewritten_aps.append(exported)
                        except OSError as _exp_exc:
                            logger.debug("scratch artifact export rejected (%s): %s", slot_name, _exp_exc)
                            archive_rejected.append(_redact_sensitive_excerpt(f"{m_ent.get('request_id') or '?'}:{slot_name}", 120))
                    else:
                        rewritten_aps.append(ap_s)
                m_ent["artifact_paths"] = rewritten_aps

        if archive_rejected:
            out["artifact_archive_rejected"] = archive_rejected

        out["manifest"] = manifest
        out["independent_findings"] = independent
        out["missing_request_ids"] = missing_ids

        safe_cmd_head = _redact_sensitive_excerpt(" ".join(command[:4]), 200)
        if wres.status != "completed":
            out["stall_status"] = wres.status or "error"
            out["stall_reason"] = safe_wd_reason or "verifier execution failed"
            out["verification_incomplete"] = True
            out["ran"] = False
            out["error"] = out["stall_reason"]
            out["receipts"] = [{
                "criterion_id": "verifier_watchdog",
                "command": safe_cmd_head,
                "status": "timeout" if wres.status in ("VERIFIER_STALLED", "VERIFIER_LOOPING", "max_wall_exceeded") else "error",
                "exit_code": wres.exit_code if wres.exit_code is not None else 1,
                "stderr_tail": out["stall_reason"],
            }]
            return out

        if log_scan_error:
            out["verification_incomplete"] = True
            out["ran"] = False
            out["error"] = log_scan_error
        elif log_truncated:
            out["verification_incomplete"] = True
            out["error"] = "Verifier log contains binary <truncated N bytes> marker"

        findings: list[dict[str, Any]] = []
        receipts: list[dict[str, Any]] = []
        unverified_manifest_ids: list[str] = []
        for idx_m, m in enumerate(manifest):
            st_m = m["status"]
            safe_rid = str(m["request_id"])
            safe_exc = str(m["observed_excerpt"])
            safe_ecmd = str(m["evidence_command"])
            orig_ecmd, orig_exc = orig_match_inputs[idx_m] if idx_m < len(orig_match_inputs) else (safe_ecmd, safe_exc)
            matched_trec = None
            if st_m in ("CONFIRMED_PASS", "CONFIRMED_DEFECT") and not log_scan_error and not log_truncated and bool(tool_records):
                norm_orig_exc = _normalize_ws(orig_exc)
                norm_safe_exc = _normalize_ws(safe_exc)
                if norm_orig_exc:
                    cand_trecs = [
                        tr for tr in tool_records if _record_matches_manifest_entry(tr, norm_orig_exc, orig_ecmd.strip())
                    ]
                    if not cand_trecs and norm_safe_exc:
                        cand_trecs = [
                            tr for tr in tool_records if _record_matches_manifest_entry(tr, norm_safe_exc, safe_ecmd.strip())
                        ]
                    if st_m == "CONFIRMED_PASS":
                        matched_trec = next(
                            (tr for tr in cand_trecs if type(tr.exit_code) is int and tr.exit_code == 0),
                            cand_trecs[0] if cand_trecs else None,
                        )
                    else:
                        matched_trec = next(
                            (tr for tr in cand_trecs if type(tr.exit_code) is int and tr.exit_code != 0),
                            cand_trecs[0] if cand_trecs else None,
                        )
            if log_truncated or log_scan_error:
                r_st = "unverified"
                rec_ec: int | None = None
                if st_m in ("CONFIRMED_PASS", "CONFIRMED_DEFECT"):
                    unverified_manifest_ids.append(safe_rid or "?")
            elif st_m in ("CONFIRMED_PASS", "CONFIRMED_DEFECT") and matched_trec is None:
                r_st = "unverified"
                rec_ec = None
                unverified_manifest_ids.append(safe_rid or "?")
            elif st_m == "CONFIRMED_PASS":
                assert matched_trec is not None
                if not (type(matched_trec.exit_code) is int and matched_trec.exit_code == 0):
                    r_st = "unverified" if type(matched_trec.exit_code) is not int else "fail"
                    rec_ec = matched_trec.exit_code if type(matched_trec.exit_code) is int else None
                    unverified_manifest_ids.append(safe_rid or "?")
                else:
                    r_st = "pass"
                    rec_ec = 0
            elif st_m == "CONFIRMED_DEFECT":
                assert matched_trec is not None
                if type(matched_trec.exit_code) is not int:
                    r_st = "unverified"
                    rec_ec = None
                    unverified_manifest_ids.append(safe_rid or "?")
                else:
                    r_st = "fail"
                    rec_ec = matched_trec.exit_code
            else:
                r_st = "unverified"
                rec_ec = None

            findings.append({
                "label": safe_rid,
                "status": r_st,
                "detail": safe_exc,
                "command": safe_ecmd,
            })
            rec = {
                "criterion_id": safe_rid or "verifier",
                "command": safe_ecmd,
                "status": r_st,
                "exit_code": rec_ec,
                ("stdout_tail" if r_st == "pass" else "stderr_tail"): safe_exc,
            }
            receipts.append(rec)

        for idx_i, ind in enumerate(independent):
            ind_cmd = str(ind.get("command") or "").strip()
            ind_det = str(ind.get("detail") or "")
            orig_icmd, orig_idet = orig_ind_inputs[idx_i] if idx_i < len(orig_ind_inputs) else (ind_cmd, ind_det)
            norm_orig_id = _normalize_ws(orig_idet)
            norm_id = _normalize_ws(ind_det)
            ind_matched = None
            if norm_orig_id and orig_icmd.strip() and tool_records and not log_truncated and not log_scan_error:
                ind_matched = next(
                    (tr for tr in tool_records if _record_matches_manifest_entry(tr, norm_orig_id, orig_icmd.strip())),
                    None,
                )
                if ind_matched is None and norm_id and ind_cmd:
                    ind_matched = next(
                        (tr for tr in tool_records if _record_matches_manifest_entry(tr, norm_id, ind_cmd)),
                        None,
                    )
            raw_ist = str(ind.get("status") or "unverified").lower()
            if ind_matched is None:
                eff_ist = "unverified"
            elif raw_ist == "pass" and type(ind_matched.exit_code) is int and ind_matched.exit_code == 0:
                eff_ist = "pass"
            elif raw_ist == "fail":
                eff_ist = "fail"
            else:
                eff_ist = "unverified"
            ind["status"] = eff_ist
            findings.append({
                "label": str(ind.get("label") or "independent_check"),
                "status": eff_ist,
                "detail": ind_det,
                "command": ind_cmd,
            })
        out["findings"] = findings
        out["receipts"] = receipts
        if unverified_manifest_ids:
            out["verification_incomplete"] = True
            if not out.get("error"):
                out["error"] = f"Verifier manifest entries lack authenticated tool output: {', '.join(unverified_manifest_ids)}"
        out["ran"] = (
            bool(manifest)
            and not log_truncated
            and not bool(log_scan_error)
            and not bool(unverified_manifest_ids)
        )
        if not manifest and not independent:
            out["verification_incomplete"] = True
            out["ran"] = False
            err_msg = str(out.get("error") or "Verifier completed with empty or unparseable manifest output")
            out["error"] = err_msg
            if not out["receipts"]:
                out["receipts"] = [{
                    "criterion_id": "verifier_output",
                    "command": safe_cmd_head,
                    "status": "error",
                    "exit_code": wres.exit_code if wres.exit_code is not None else 1,
                    "stderr_tail": err_msg,
                }]
        elif missing_ids:
            out["verification_incomplete"] = True
            out["ran"] = False
            if not out.get("error"):
                out["error"] = f"Verifier omitted request ID(s): {', '.join(missing_ids)}"
        return out
    finally:
        if v_marker is not None:
            _unlink_running_marker(v_marker)
        if deep_scratch is not None:
            shutil.rmtree(deep_scratch, ignore_errors=True)
            if deep_scratch.exists():
                out["verification_incomplete"] = True
                out["error"] = "Landlock scratch directory cleanup failed"
