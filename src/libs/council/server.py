from __future__ import annotations

import argparse
import json
import os
from typing import Any, Callable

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
            },
            ["content"],
        ),
        _schema("decision", "Compare options and recommend a decision", {"options": {"type": "array", "items": text_prop}, "decision_context": text_prop, "criteria": {"type": "array", "items": text_prop}, "mode": text_prop}, ["options"]),
        _schema("review_plan", "Review an implementation/execution plan", {"plan": text_prop, "objective": text_prop, "risk_level": text_prop, "mode": text_prop}, ["plan"]),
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
                "blind": bool_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "allow_synthetic_diff": bool_prop,
                "record_ledger": bool_prop,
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
                "peer_review": bool_prop,
                "blind": bool_prop,
                "stage0": bool_prop,
                "workdir": text_prop,
                "diff": text_prop,
                "files": {"type": "array", "items": text_prop},
                "allow_synthetic_diff": bool_prop,
                "record_ledger": bool_prop,
            },
            ["action"],
        ),
        _schema("preflight", "Structured risky-action preflight", {"action": text_prop, "context": text_prop, "risk_level": text_prop, "checks": {"type": "array", "items": text_prop}}, ["action"]),
        _schema(
            "prepare_blind_envelope",
            "Run Stage 0 ground truth and emit blind envelopes + persona briefs for parallel subagent reviewers",
            {
                "repo_path": text_prop,
                "spec": text_prop,
                "panel": text_prop,
                "context": text_prop,
                "files": {"type": "array", "items": text_prop},
                "risk_level": text_prop,
                "blind": bool_prop,
            },
            ["repo_path", "spec"],
        ),
        _schema(
            "adjudicate_verdicts",
            "Validate critic citations, audit sycophancy, enforce True-CEO veto coercion, and record verdict + git_state_hash",
            {
                "repo_path": text_prop,
                "git_state_hash": text_prop,
                "stage0_report": {"type": "object"},
                "critic_verdicts": {"type": "array", "items": {"type": "object"}},
                "arbiter_verdict": {"type": "object"},
                "spec": text_prop,
                "panel": text_prop,
                "risk_level": text_prop,
                "record_ledger": bool_prop,
            },
            ["repo_path", "git_state_hash", "stage0_report", "critic_verdicts", "arbiter_verdict"],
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
        ),
        "review_claim": review_claim,
        "evaluate": evaluate,
        "decision": decision,
        "review_plan": review_plan,
        "review_diff": review_diff,
        "gate": lambda **kw: gate(
            kw.get("action", ""),
            context=kw.get("context", ""),
            risk_level=kw.get("risk_level", "medium"),
            verdict_only=kw.get("verdict_only", False),
            mode=kw.get("mode"),
            panel=kw.get("panel"),
            peer_review=kw.get("peer_review"),
            blind=kw.get("blind", True),
            stage0=kw.get("stage0", True),
            workdir=kw.get("workdir"),
            diff=kw.get("diff", ""),
            files=kw.get("files"),
            allow_synthetic_diff=kw.get("allow_synthetic_diff"),
            evidence_receipts=kw.get("evidence_receipts"),
            record_ledger=kw.get("record_ledger", True),
        ),
        "preflight": preflight,
        "prepare_blind_envelope": lambda **kw: prepare_blind_envelope(
            kw["repo_path"],
            kw["spec"],
            panel=kw.get("panel", "ceo_gate"),
            context=kw.get("context", ""),
            files=kw.get("files"),
            risk_level=kw.get("risk_level", "medium"),
            blind=kw.get("blind", True),
            evidence_receipts=kw.get("evidence_receipts"),
        ),
        "adjudicate_verdicts": lambda **kw: adjudicate_verdicts(
            kw["repo_path"],
            kw["git_state_hash"],
            kw["stage0_report"],
            kw["critic_verdicts"],
            kw["arbiter_verdict"],
            spec=kw.get("spec", ""),
            panel=kw.get("panel", "ceo_gate"),
            risk_level=kw.get("risk_level", "medium"),
            record_ledger=kw.get("record_ledger", True),
        ),
    }
    canonical = _normalize_tool_name(name)
    if canonical not in mapping:
        raise KeyError(f"Unknown Council tool: {name}")
    return mapping[canonical](**args)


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
    if os.environ.get("COUNCIL_IN_DAEMON") != "1":
        try:
            from .daemon_client import call_via_daemon

            result = call_via_daemon(name, args)
            if result is not None:
                return result
        except Exception:
            pass  # any delegation failure -> in-process fallback
    return _call_tool_inprocess(name, args)


def run_fastmcp(transport: str = "stdio") -> int:
    try:
        from mcp.server.fastmcp import FastMCP
    except Exception as exc:  # pragma: no cover - host may not have mcp installed
        raise SystemExit(f"MCP SDK unavailable. Install mcp or use --list-tools. Detail: {exc}")
    mcp = FastMCP("council")
    if transport in ("streamable-http", "sse"):
        mcp.settings.host = os.environ.get("COUNCIL_HTTP_HOST", "127.0.0.1")
        try:
            mcp.settings.port = int(os.environ.get("COUNCIL_HTTP_PORT", "8848"))
        except (TypeError, ValueError):
            mcp.settings.port = 8848
    _register_tools(mcp)
    mcp.run(transport=transport)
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
    ) -> str:
        return json.dumps(call_tool("evaluate", locals()), ensure_ascii=False)

    def decision(options: list[str], decision_context: str = "", criteria: list[str] | None = None, mode: str = "standard") -> str:
        return json.dumps(call_tool("decision", locals()), ensure_ascii=False)

    def review_plan(plan: str, objective: str = "", risk_level: str = "medium", mode: str = "standard") -> str:
        return json.dumps(call_tool("review_plan", locals()), ensure_ascii=False)

    def review_diff(
        diff: str,
        objective: str = "",
        files: list[str] | None = None,
        risk_level: str = "high",
        mode: str = "deep",
        panel: str | None = None,
        blind: bool = True,
        stage0: bool = True,
        workdir: str | None = None,
        allow_synthetic_diff: bool | None = None,
        record_ledger: bool = True,
    ) -> str:
        return json.dumps(call_tool("review_diff", locals()), ensure_ascii=False)

    def gate(
        action: str,
        context: str = "",
        risk_level: str = "medium",
        verdict_only: bool = False,
        mode: str | None = None,
        panel: str | None = None,
        peer_review: bool | None = None,
        blind: bool = True,
        stage0: bool = True,
        workdir: str | None = None,
        diff: str = "",
        files: list[str] | None = None,
        allow_synthetic_diff: bool | None = None,
        record_ledger: bool = True,
    ) -> str:
        return json.dumps(call_tool("gate", locals()), ensure_ascii=False)

    def preflight(action: str, context: str = "", risk_level: str = "medium", checks: list[str] | None = None) -> str:
        return json.dumps(call_tool("preflight", locals()), ensure_ascii=False)

    def prepare_blind_envelope_tool(
        repo_path: str,
        spec: str,
        panel: str = "ceo_gate",
        context: str = "",
        files: list[str] | None = None,
        risk_level: str = "medium",
        blind: bool = True,
    ) -> str:
        return json.dumps(call_tool("prepare_blind_envelope", locals()), ensure_ascii=False)

    def adjudicate_verdicts_tool(
        repo_path: str,
        git_state_hash: str,
        stage0_report: dict[str, Any],
        critic_verdicts: list[dict[str, Any]],
        arbiter_verdict: dict[str, Any],
        spec: str = "",
        panel: str = "ceo_gate",
        risk_level: str = "medium",
        record_ledger: bool = True,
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
