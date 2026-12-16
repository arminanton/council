from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Literal, cast

from .deliberation import (
    adjudicate_verdicts,
    decision,
    evaluate,
    gate,
    preflight,
    prepare_blind_envelope,
    review_claim,
    review_diff,
    review_plan,
    run_council,
)


def _schema(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required or [],
        },
    }


# Canonical tool names are SHORT (query, gate, ...). Under a server registered as
# ``council`` in config.yaml, Hermes exposes them as ``mcp_council_query`` etc. -
# no more ``mcp_council_council_query`` double-"council". The legacy ``council_*``
# names remain available as back-compat aliases (gated by COUNCIL_LEGACY_TOOL_NAMES,
# default on) so existing integrations and already-running sessions keep working.
_CANONICAL: tuple[str, ...] = (
    "query", "review_claim", "evaluate", "decision",
    "review_plan", "review_diff", "gate", "preflight",
    "prepare_blind_envelope", "adjudicate_verdicts",
)
_LEGACY_PREFIX = "council_"
_INPROCESS_STATEFUL_TOOLS = frozenset({"prepare_blind_envelope", "adjudicate_verdicts"})
logger = logging.getLogger(__name__)


def _council_code_fingerprint() -> str:
    pkg_dir = Path(__file__).resolve().parent
    h = hashlib.sha256()
    for p in sorted(pkg_dir.glob("*.py")):
        try:
            st = p.stat()
            h.update(f"{p.name}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
        except OSError:
            continue
    return h.hexdigest()[:16]


_SERVER_BOOT_FINGERPRINT = _council_code_fingerprint()


def _maybe_reexec_stale(name: str, call_args: dict[str, Any]) -> dict[str, Any] | None:
    if os.environ.get("COUNCIL_IN_REEXEC") == "1":
        return None
    if os.environ.get("COUNCIL_AUTO_REEXEC_STALE", "1").strip().lower() in {"0", "false", "no", "off"}:
        return None
    if name not in _INPROCESS_STATEFUL_TOOLS:
        return None
    current_fp = _council_code_fingerprint()
    if current_fp == _SERVER_BOOT_FINGERPRINT:
        return None
    env = os.environ.copy()
    env["COUNCIL_IN_REEXEC"] = "1"
    pkg_libs = str(Path(__file__).resolve().parents[1])
    if pkg_libs not in env.get("PYTHONPATH", ""):
        env["PYTHONPATH"] = f"{pkg_libs}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else pkg_libs
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "council.server", "--call-tool", name, "--args-json", json.dumps(call_args, default=str)],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                parsed.setdefault("meta", {})
                if isinstance(parsed["meta"], dict):
                    parsed["meta"]["reexeced_stale_server"] = True
                return parsed
    except Exception as exc:
        logger.warning("council: stale server re-exec failed (%s); running in-process", exc)
    return None


def _legacy_enabled() -> bool:
    return os.environ.get("COUNCIL_LEGACY_TOOL_NAMES", "1").strip().lower() not in {"0", "false", "no", "off"}


def _normalize_tool_name(name: str) -> str:
    """Map a legacy ``council_<x>`` name to its canonical short name ``<x>``.

    Idempotent: short names pass through unchanged. This keeps the daemon job
    key + dispatch identical whether a caller used the new or legacy name, so
    dedup/caching works across both.
    """
    n = (name or "").strip()
    if n.startswith(_LEGACY_PREFIX) and n[len(_LEGACY_PREFIX):] in _CANONICAL:
        return n[len(_LEGACY_PREFIX):]
    return n


def _tool_schemas_canonical() -> list[dict[str, Any]]:
    text_prop = {"type": "string"}
    bool_prop = {"type": "boolean"}
    return [
        _schema(
            "query",
            "Persona-first adversarial Council deliberation",
            {
                "question": text_prop,
                "mode": text_prop,
                "panel": text_prop,
                "preset": text_prop,
                "evidence_search": bool_prop,
                "evidence_urls": {"type": "array", "items": text_prop},
                "peer_review": bool_prop,
                "verdict_only": bool_prop,
                "max_tokens": {"type": "integer"},
                "personas": {"type": "array", "items": text_prop},
                "blind": bool_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "session_id": text_prop,
            },
            ["question"],
        ),
        _schema(
            "review_claim",
            "Fact-check or stress-test a claim",
            {
                "claim": text_prop,
                "context": text_prop,
                "mode": text_prop,
                "panel": text_prop,
                "evidence_search": bool_prop,
                "blind": bool_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "record_ledger": bool_prop,
                "session_id": text_prop,
            },
            ["claim"],
        ),
        _schema(
            "evaluate",
            "Evaluate content quality",
            {
                "content": text_prop,
                "question": text_prop,
                "criteria": {"type": "array", "items": text_prop},
                "mode": text_prop,
                "panel": text_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "session_id": text_prop,
            },
            ["content"],
        ),
        _schema("decision", "Compare options and recommend a decision", {"options": {"type": "array", "items": text_prop}, "decision_context": text_prop, "criteria": {"type": "array", "items": text_prop}, "mode": text_prop, "session_id": text_prop}, ["options"]),
        _schema("review_plan", "Review an implementation/execution plan", {"plan": text_prop, "objective": text_prop, "risk_level": text_prop, "mode": text_prop, "session_id": text_prop}, ["plan"]),
        _schema(
            "review_diff",
            "Review a code diff with Stage 0 ground truth and blind isolation",
            {
                "diff": text_prop,
                "objective": text_prop,
                "files": {"type": "array", "items": text_prop},
                "risk_level": text_prop,
                "mode": text_prop,
                "panel": text_prop,
                "extra_personas": {"type": "array", "items": text_prop},
                "arbiter_profile": text_prop,
                "blind": bool_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "allow_synthetic_diff": bool_prop,
                "record_ledger": bool_prop,
                "ui_url": text_prop,
                "session_id": text_prop,
                "use_v2": bool_prop,
            },
            ["diff"],
        ),
        _schema(
            "gate",
            "Adversarial True-CEO safety and completion gate",
            {
                "action": text_prop,
                "context": text_prop,
                "risk_level": text_prop,
                "verdict_only": bool_prop,
                "mode": text_prop,
                "panel": text_prop,
                "extra_personas": {"type": "array", "items": text_prop},
                "arbiter_profile": text_prop,
                "peer_review": bool_prop,
                "blind": bool_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "diff": text_prop,
                "files": {"type": "array", "items": text_prop},
                "allow_synthetic_diff": bool_prop,
                "record_ledger": bool_prop,
                "ui_url": text_prop,
                "session_id": text_prop,
                "use_v2": bool_prop,
            },
            ["action"],
        ),
        _schema("preflight", "Structured risky-action preflight", {"action": text_prop, "context": text_prop, "risk_level": text_prop, "checks": {"type": "array", "items": text_prop}, "ui_url": text_prop, "session_id": text_prop, "workdir": text_prop}, ["action"]),
        _schema(
            "prepare_blind_envelope",
            "Run Stage 0 ground truth and emit blind envelopes + persona briefs for parallel subagent reviewers",
            {
                "repo_path": text_prop,
                "workdir": text_prop,
                "spec": text_prop,
                "action": text_prop,
                "context": text_prop,
                "panel": text_prop,
                "extra_personas": {"type": "array", "items": text_prop},
                "arbiter_profile": text_prop,
                "files": {"type": "array", "items": text_prop},
                "risk_level": text_prop,
                "blind": bool_prop,
                "ui_url": text_prop,
                "session_id": text_prop,
            },
            [],
        ),
        _schema(
            "adjudicate_verdicts",
            "Validate critic citations, audit sycophancy, enforce True-CEO veto coercion, and record verdict + git_state_hash",
            {
                "repo_path": text_prop,
                "workdir": text_prop,
                "git_state_hash": text_prop,
                "stage0_report": {"type": "object"},
                "critic_verdicts": {"type": "array", "minItems": 1, "items": {"type": "object"}},
                "arbiter_verdict": {"type": "object"},
                "critic_session_audits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["persona", "reliability", "session_ok"],
                        "properties": {
                            "persona": text_prop,
                            "reliability": text_prop,
                            "status": text_prop,
                            "flaws": {"type": "array", "items": text_prop},
                            "session_ok": bool_prop,
                            "stats": {"type": "object"},
                        },
                    },
                },
                "spec": text_prop,
                "action": text_prop,
                "context": text_prop,
                "panel": text_prop,
                "extra_personas": {"type": "array", "items": text_prop},
                "arbiter_profile": text_prop,
                "expected_personas": {"type": "array", "items": text_prop},
                "risk_level": text_prop,
                "record_ledger": bool_prop,
                "ui_url": text_prop,
                "session_id": text_prop,
                "verifier_result": {"type": "object"},
            },
            ["git_state_hash", "stage0_report", "critic_verdicts", "arbiter_verdict"],
        ),
    ]


def list_tool_schemas() -> list[dict[str, Any]]:
    """Schemas for the MCP surface: canonical short names, plus legacy
    ``council_*`` aliases when COUNCIL_LEGACY_TOOL_NAMES is enabled."""
    schemas = _tool_schemas_canonical()
    if _legacy_enabled():
        for s in _tool_schemas_canonical():
            legacy = dict(s)
            legacy["name"] = f"{_LEGACY_PREFIX}{s['name']}"
            legacy["description"] = s["description"] + " (deprecated alias)"
            schemas.append(legacy)
    return schemas


def _call_tool_inprocess(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Run a council tool directly in this process (no daemon).

    This is the deliberation core. It is what the daemon's workers execute and
    what the stdio adapter falls back to when the daemon is unreachable. Accepts
    canonical short names and legacy ``council_*`` aliases alike.
    """
    mapping: dict[str, Callable[..., dict[str, Any]]] = {
        "query": lambda **kw: run_council(
            kw.get("question", ""),
            mode=kw.get("mode", "standard"),
            panel=kw.get("panel"),
            preset=kw.get("preset"),
            personas=kw.get("personas"),
            peer_review=kw.get("peer_review", False),
            max_tokens=int(kw.get("max_tokens", 2000)),
            evidence_search=kw.get("evidence_search", True),
            evidence_urls=kw.get("evidence_urls"),
            verdict_only=kw.get("verdict_only", False),
            blind=kw.get("blind", False),
            stage0=kw.get("stage0", False),
            workdir=kw.get("workdir"),
            session_id=(kw.get("session_id") or "").strip(),
        ),
        "review_claim": lambda **kw: review_claim(
            kw.get("claim", ""),
            context=kw.get("context", ""),
            evidence_search=kw.get("evidence_search", True),
            mode=kw.get("mode", "deep"),
            panel=kw.get("panel"),
            stage0=kw.get("stage0", True),
            blind=kw.get("blind", True),
            workdir=kw.get("workdir"),
            record_ledger=kw.get("record_ledger", False),
            session_id=(kw.get("session_id") or "").strip(),
        ),
        "evaluate": lambda **kw: evaluate(
            kw.get("content", ""),
            question=kw.get("question", ""),
            criteria=kw.get("criteria"),
            mode=kw.get("mode", "deep"),
            panel=kw.get("panel"),
            stage0=kw.get("stage0", True),
            workdir=kw.get("workdir"),
            session_id=(kw.get("session_id") or "").strip(),
        ),
        "decision": lambda **kw: decision(
            kw.get("options", []),
            decision_context=kw.get("decision_context", ""),
            criteria=kw.get("criteria"),
            mode=kw.get("mode", "standard"),
            session_id=(kw.get("session_id") or "").strip(),
        ),
        "review_plan": lambda **kw: review_plan(
            kw.get("plan", ""),
            objective=kw.get("objective", ""),
            risk_level=kw.get("risk_level", "medium"),
            mode=kw.get("mode", "standard"),
            session_id=(kw.get("session_id") or "").strip(),
        ),
        "review_diff": lambda **kw: review_diff(
            kw.get("diff", ""),
            objective=kw.get("objective", ""),
            files=kw.get("files"),
            risk_level=kw.get("risk_level", "high"),
            mode=kw.get("mode", "deep"),
            panel=kw.get("panel"),
            extra_personas=kw.get("extra_personas"),
            arbiter_profile=kw.get("arbiter_profile", "true_ceo"),
            blind=kw.get("blind", True),
            stage0=kw.get("stage0", True),
            workdir=kw.get("workdir"),
            allow_synthetic_diff=kw.get("allow_synthetic_diff"),
            record_ledger=kw.get("record_ledger", True),
            session_id=(kw.get("session_id") or "").strip(),
            ui_url=(kw.get("ui_url") or "").strip(),
            use_v2=kw.get("use_v2"),
        ),
        "gate": lambda **kw: gate(
            kw.get("action", ""),
            context=kw.get("context", ""),
            risk_level=kw.get("risk_level", "medium"),
            verdict_only=kw.get("verdict_only", False),
            mode=kw.get("mode"),
            panel=kw.get("panel"),
            extra_personas=kw.get("extra_personas"),
            arbiter_profile=kw.get("arbiter_profile", "true_ceo"),
            peer_review=kw.get("peer_review"),
            blind=kw.get("blind", True),
            stage0=kw.get("stage0", True),
            workdir=kw.get("workdir"),
            diff=kw.get("diff", ""),
            files=kw.get("files"),
            allow_synthetic_diff=kw.get("allow_synthetic_diff"),
            record_ledger=kw.get("record_ledger", True),
            session_id=(kw.get("session_id") or "").strip(),
            ui_url=(kw.get("ui_url") or "").strip(),
            use_v2=kw.get("use_v2"),
        ),
        "preflight": lambda **kw: preflight(
            kw.get("action", ""),
            context=kw.get("context", ""),
            risk_level=kw.get("risk_level", "medium"),
            checks=kw.get("checks"),
            workdir=kw.get("workdir"),
            ui_url=(kw.get("ui_url") or "").strip(),
            session_id=(kw.get("session_id") or "").strip(),
        ),
        "prepare_blind_envelope": lambda **kw: prepare_blind_envelope(
            (kw.get("repo_path") or "").strip(),
            (kw.get("spec") or "").strip(),
            action=(kw.get("action") or "").strip(),
            workdir=(kw.get("workdir") or "").strip(),
            panel=kw.get("panel", "auto"),
            extra_personas=kw.get("extra_personas"),
            arbiter_profile=kw.get("arbiter_profile", "true_ceo"),
            context=kw.get("context", ""),
            files=kw.get("files"),
            risk_level=kw.get("risk_level", "medium"),
            blind=kw.get("blind", True),
            session_id=(kw.get("session_id") or "").strip(),
            ui_url=(kw.get("ui_url") or "").strip(),
        ),
        "adjudicate_verdicts": lambda **kw: adjudicate_verdicts(
            (kw.get("repo_path") or "").strip() or (kw.get("workdir") or "").strip(),
            kw.get("git_state_hash") or "",
            kw.get("stage0_report"),
            kw.get("critic_verdicts"),
            kw.get("arbiter_verdict"),
            critic_session_audits=kw.get("critic_session_audits"),
            workdir=(kw.get("workdir") or "").strip(),
            spec=(kw.get("spec") or "").strip() or (kw.get("action") or "").strip(),
            action=(kw.get("action") or "").strip(),
            context=(kw.get("context") or "").strip(),
            panel=kw.get("panel", "auto"),
            extra_personas=kw.get("extra_personas"),
            arbiter_profile=kw.get("arbiter_profile", "true_ceo"),
            expected_personas=kw.get("expected_personas"),
            risk_level=kw.get("risk_level", "medium"),
            record_ledger=kw.get("record_ledger", True),
            session_id=(kw.get("session_id") or "").strip(),
            ui_url=(kw.get("ui_url") or "").strip(),
            verifier_result=kw.get("verifier_result"),
        ),
    }
    canonical = _normalize_tool_name(name)
    if canonical not in mapping:
        raise KeyError(f"Unknown Council tool: {name}")
    return mapping[canonical](**args)


_WORKDIR_SCOPED_TOOLS = frozenset({
    "query",
    "gate",
    "preflight",
    "review_diff",
    "review_claim",
    "evaluate",
    "prepare_blind_envelope",
    "adjudicate_verdicts",
})
_UI_URL_SCOPED_TOOLS = frozenset({
    "gate",
    "preflight",
    "review_diff",
    "prepare_blind_envelope",
    "adjudicate_verdicts",
})


def apply_caller_env_defaults(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Forward caller-scoped env defaults and resolve relative workdirs against caller cwd."""
    canonical = _normalize_tool_name(tool)
    call_args = dict(args or {})
    if not str(call_args.get("session_id") or "").strip():
        caller_sid = (os.environ.get("COUNCIL_SESSION_ID", "") or os.environ.get("AGY_CONVERSATION_ID", "")).strip()
        if not caller_sid:
            tp = os.environ.get("AGY_TRANSCRIPT_PATH", "").strip()
            if tp:
                import re as _re
                m = _re.search(r"/brain/([0-9a-fA-F-]{8,64})/", tp)
                if m:
                    caller_sid = m.group(1)
        if caller_sid:
            call_args["session_id"] = caller_sid
    if canonical in _WORKDIR_SCOPED_TOOLS:
        if not str(call_args.get("workdir") or "").strip() and not str(call_args.get("repo_path") or "").strip():
            caller_wd = os.environ.get("COUNCIL_TARGET_WORKDIR", "").strip()
            if caller_wd:
                call_args["workdir"] = caller_wd
            elif (bool(call_args.get("stage0")) or canonical == "preflight") and os.environ.get("COUNCIL_IN_DAEMON") != "1":
                call_args["workdir"] = os.getcwd()
        for _wd_key in ("workdir", "repo_path"):
            raw_wd = str(call_args.get(_wd_key) or "").strip()
            if raw_wd:
                exp_wd = os.path.expanduser(raw_wd)
                if not os.path.isabs(exp_wd):
                    call_args[_wd_key] = os.path.abspath(exp_wd)
    if canonical in _UI_URL_SCOPED_TOOLS:
        if not str(call_args.get("ui_url") or "").strip():
            caller_ui = os.environ.get("COUNCIL_UI_URL", "").strip()
            if caller_ui:
                call_args["ui_url"] = caller_ui
    return call_args


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Adapter entry point: delegate to the durable daemon, else run in-process.

    Delegating moves the work out of this per-connection stdio process so a
    transport drop cannot orphan it, and gives single-flight dedup + durable
    re-use across the user's sessions. If the daemon is unreachable we fall
    back to the in-process core so the council never goes dark. The daemon's
    own workers set COUNCIL_IN_DAEMON=1 to avoid recursing back into delegation.

    The tool name is normalized to its canonical short form so a legacy
    ``council_*`` caller and a new short-name caller share the same daemon job
    (identical job key ⇒ dedup/cache hit).
    """
    name = _normalize_tool_name(name)
    call_args = apply_caller_env_defaults(name, args)
    if name in _INPROCESS_STATEFUL_TOOLS:
        reexec_res = _maybe_reexec_stale(name, call_args)
        if reexec_res is not None:
            return reexec_res
        return _call_tool_inprocess(name, call_args)
    if os.environ.get("COUNCIL_IN_DAEMON") != "1":
        from .daemon_client import _PER_INVOCATION_OVERRIDE_ENV, call_via_daemon

        has_override_env = any(
            k not in {"COUNCIL_PROVIDER", "COUNCIL_MODEL"} and bool(os.environ.get(k, "").strip())
            for k in _PER_INVOCATION_OVERRIDE_ENV
        )
        env_prov = os.environ.get("COUNCIL_PROVIDER", "").strip()
        env_model = os.environ.get("COUNCIL_MODEL", "").strip()
        if not has_override_env and (env_prov or env_model):
            from . import config as _cfg_mod

            _raw_cfg = _cfg_mod.load_raw_config()
            if (env_prov and env_prov != str(_raw_cfg.get("provider", "")).strip()) or (
                env_model and env_model != str(_raw_cfg.get("model", "")).strip()
            ):
                has_override_env = True
        if has_override_env:
            logger.debug("council: bypassing daemon delegation due to per-invocation env override")
        else:
            try:
                result = call_via_daemon(name, call_args)
                if result is not None:
                    return result
            except (OSError, RuntimeError, ValueError, TypeError) as exc:
                logger.warning("council: daemon delegation failed (%s), falling back in-process", exc)
    return _call_tool_inprocess(name, call_args)


def run_fastmcp(transport: str = "stdio") -> int:
    try:
        from mcp.server.fastmcp import FastMCP
    except Exception as exc:  # pragma: no cover - host may not have mcp installed
        raise SystemExit(f"MCP SDK unavailable. Install mcp or use --list-tools. Detail: {exc}")
    mcp = FastMCP("council")
    if transport in ("streamable-http", "sse"):
        host = os.environ.get("COUNCIL_HTTP_HOST", "127.0.0.1")
        if host.strip().lower() not in {"127.0.0.1", "localhost", "::1"}:
            raise SystemExit(
                f"Refusing to bind unauthenticated FastMCP {transport} server on non-loopback host {host!r}."
            )
        mcp.settings.host = host
        try:
            mcp.settings.port = int(os.environ.get("COUNCIL_HTTP_PORT", "8848"))
        except (TypeError, ValueError):
            mcp.settings.port = 8848
    _register_tools(mcp)
    mcp.run(transport=cast(Literal["stdio", "sse", "streamable-http"], transport))
    return 0


def _register_tools(mcp) -> None:
    """Register the 10 canonical short-named tools, plus legacy ``council_*``
    aliases when COUNCIL_LEGACY_TOOL_NAMES is enabled (default on)."""

    def query(
        question: str,
        mode: str = "standard",
        evidence_search: bool = True,
        evidence_urls: list[str] | None = None,
        personas: list[str] | None = None,
        panel: str | None = None,
        preset: str | None = None,
        peer_review: bool = False,
        verdict_only: bool = False,
        max_tokens: int = 2000,
        blind: bool = False,
        stage0: bool = False,
        workdir: str | None = None,
        session_id: str = "",
    ) -> str:
        return json.dumps(call_tool("query", locals()), ensure_ascii=False)

    def review_claim(
        claim: str,
        context: str = "",
        evidence_search: bool = True,
        mode: str = "deep",
        panel: str | None = None,
        stage0: bool = True,
        blind: bool = True,
        workdir: str | None = None,
        record_ledger: bool = False,
        session_id: str = "",
    ) -> str:
        return json.dumps(call_tool("review_claim", locals()), ensure_ascii=False)

    def evaluate(
        content: str,
        question: str = "",
        criteria: list[str] | None = None,
        mode: str = "deep",
        panel: str | None = None,
        stage0: bool = True,
        workdir: str | None = None,
        session_id: str = "",
    ) -> str:
        return json.dumps(call_tool("evaluate", locals()), ensure_ascii=False)

    def decision(options: list[str], decision_context: str = "", criteria: list[str] | None = None, mode: str = "standard", session_id: str = "") -> str:
        return json.dumps(call_tool("decision", locals()), ensure_ascii=False)

    def review_plan(plan: str, objective: str = "", risk_level: str = "medium", mode: str = "standard", session_id: str = "") -> str:
        return json.dumps(call_tool("review_plan", locals()), ensure_ascii=False)

    def review_diff(
        diff: str,
        objective: str = "",
        files: list[str] | None = None,
        risk_level: str = "high",
        mode: str = "deep",
        panel: str | None = None,
        extra_personas: list[str] | None = None,
        arbiter_profile: str = "true_ceo",
        blind: bool = True,
        stage0: bool = True,
        workdir: str | None = None,
        allow_synthetic_diff: bool | None = None,
        record_ledger: bool = True,
        ui_url: str = "",
        session_id: str = "",
    ) -> str:
        return json.dumps(call_tool("review_diff", locals()), ensure_ascii=False)

    def gate(
        action: str,
        context: str = "",
        risk_level: str = "medium",
        verdict_only: bool = False,
        mode: str | None = None,
        panel: str | None = None,
        extra_personas: list[str] | None = None,
        arbiter_profile: str = "true_ceo",
        peer_review: bool | None = None,
        blind: bool = True,
        stage0: bool = True,
        workdir: str | None = None,
        diff: str = "",
        files: list[str] | None = None,
        allow_synthetic_diff: bool | None = None,
        record_ledger: bool = True,
        ui_url: str = "",
        session_id: str = "",
    ) -> str:
        return json.dumps(call_tool("gate", locals()), ensure_ascii=False)

    def preflight(action: str, context: str = "", risk_level: str = "medium", checks: list[str] | None = None, ui_url: str = "", session_id: str = "", workdir: str | None = None) -> str:
        return json.dumps(call_tool("preflight", locals()), ensure_ascii=False)

    def prepare_blind_envelope_tool(
        repo_path: str = "",
        spec: str = "",
        action: str = "",
        workdir: str = "",
        panel: str = "auto",
        extra_personas: list[str] | None = None,
        arbiter_profile: str = "true_ceo",
        context: str = "",
        files: list[str] | None = None,
        risk_level: str = "medium",
        blind: bool = True,
        ui_url: str = "",
        session_id: str = "",
    ) -> str:
        return json.dumps(call_tool("prepare_blind_envelope", locals()), ensure_ascii=False)

    def adjudicate_verdicts_tool(
        git_state_hash: str,
        stage0_report: dict[str, Any],
        critic_verdicts: list[dict[str, Any]] | dict[str, Any],
        arbiter_verdict: dict[str, Any],
        critic_session_audits: list[dict[str, Any]] | None = None,
        repo_path: str = "",
        workdir: str = "",
        spec: str = "",
        action: str = "",
        context: str = "",
        panel: str = "auto",
        extra_personas: list[str] | None = None,
        arbiter_profile: str = "true_ceo",
        expected_personas: list[str] | None = None,
        risk_level: str = "medium",
        record_ledger: bool = True,
        ui_url: str = "",
        session_id: str = "",
        verifier_result: dict[str, Any] | None = None,
    ) -> str:
        return json.dumps(call_tool("adjudicate_verdicts", locals()), ensure_ascii=False)

    fns = {
        "query": query, "review_claim": review_claim, "evaluate": evaluate,
        "decision": decision, "review_plan": review_plan, "review_diff": review_diff,
        "gate": gate, "preflight": preflight,
        "prepare_blind_envelope": prepare_blind_envelope_tool,
        "adjudicate_verdicts": adjudicate_verdicts_tool,
    }
    descriptions = {s["name"]: s["description"] for s in _tool_schemas_canonical()}
    for short, fn in fns.items():
        mcp.add_tool(fn, name=short, description=descriptions.get(short))
    if _legacy_enabled():
        for short, fn in fns.items():
            mcp.add_tool(fn, name=f"{_LEGACY_PREFIX}{short}", description=f"{descriptions.get(short)} (deprecated alias)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="council-server", description="Council MCP server (stdio / http / sse) + REST API")
    parser.add_argument("--list-tools", action="store_true", help="Print tool schemas as JSON and exit")
    parser.add_argument("--call-tool", help="Call a tool by name with --args-json and exit (in-process, no daemon)")
    parser.add_argument("--args-json", default="{}")
    parser.add_argument("--daemon", action="store_true", help="Run the durable council daemon (job owner) instead of the stdio server")
    parser.add_argument("--daemon-status", action="store_true", help="Print daemon status JSON and exit")
    parser.add_argument("--http", action="store_true", help="Serve MCP over streamable HTTP (COUNCIL_HTTP_HOST/PORT)")
    parser.add_argument("--sse", action="store_true", help="Serve MCP over SSE (COUNCIL_HTTP_HOST/PORT)")
    parser.add_argument("--api", action="store_true", help="Serve the plain REST API (starlette/uvicorn) instead of MCP")
    args = parser.parse_args(argv)
    if args.daemon:
        from .daemon import main as daemon_main

        return daemon_main(argv)
    if args.daemon_status:
        from .daemon_client import ping, status

        print(json.dumps({"ping": ping(), "status": status()}, ensure_ascii=False, indent=2))
        return 0
    if args.list_tools:
        print(json.dumps(list_tool_schemas(), ensure_ascii=False, indent=2))
        return 0
    if args.call_tool:
        print(json.dumps(_call_tool_inprocess(args.call_tool, json.loads(args.args_json)), ensure_ascii=False, indent=2))
        return 0
    if args.api:
        from .api import serve as serve_api

        return serve_api()
    if args.http:
        return run_fastmcp(transport="streamable-http")
    if args.sse:
        return run_fastmcp(transport="sse")
    return run_fastmcp()


if __name__ == "__main__":
    raise SystemExit(main())
