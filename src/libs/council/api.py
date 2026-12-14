"""Plain REST API for Council (starlette + uvicorn).

A networked alternative to the stdio/HTTP-MCP transports for clients that just
want JSON over HTTP (web apps, CI jobs, other services). Every endpoint
delegates to :func:`council.server.call_tool`, so it inherits the durable
daemon (re-attach, single-flight dedup, self-recovery) with in-process fallback.

Run: ``council-server --api``  (host/port via COUNCIL_HTTP_HOST/PORT).
Optional bearer auth via ``COUNCIL_API_TOKEN``. Binds loopback by default; put a
TLS-terminating reverse proxy in front for remote exposure.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import evidence as _evidence
from . import git_state as _git_state

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _host_and_origin_ok(request) -> bool:
    origin = request.headers.get("origin", "").strip()
    if origin:
        try:
            origin_host = (urlparse(origin).hostname or "").lower()
        except ValueError:
            return False
        if origin_host not in _LOOPBACK_HOSTS:
            return False
    if not os.environ.get("COUNCIL_API_TOKEN", "").strip():
        host_hdr = request.headers.get("host", "").strip()
        if not host_hdr:
            return False
        try:
            host_name = (urlparse(f"http://{host_hdr}").hostname or "").lower()
        except ValueError:
            return False
        if host_name not in _LOOPBACK_HOSTS:
            return False
    return True


def _token_ok(request) -> bool:
    token = os.environ.get("COUNCIL_API_TOKEN", "").strip()
    if not token:
        return True  # no token configured -> open (loopback only by default)
    auth = request.headers.get("authorization", "")
    return hmac.compare_digest(auth.strip(), f"Bearer {token}")


def build_app():
    """Construct the Starlette app. Imported lazily so the package works without
    starlette installed (the stdio MCP path has no such dependency)."""
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from . import server as _server

    # Note: prepare_blind_envelope and adjudicate_verdicts are subagent-native
    # MCP tools (not stateless HTTP REST endpoints).
    _TOOLS = {
        "query", "gate", "preflight", "review_plan", "review_diff",
        "review_claim", "decision", "evaluate",
    }

    async def _run_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
        import anyio

        return await anyio.to_thread.run_sync(lambda: _server.call_tool(name, args))

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "service": "council", "tools": sorted(_TOOLS)})

    def _spec_path() -> "Path | None":
        from pathlib import Path

        from .paths import get_paths

        candidates = [
            get_paths().src.parent / "openapi.yaml",          # council/openapi.yaml
            Path(__file__).resolve().parents[3] / "openapi.yaml",
        ]
        for c in candidates:
            if c.exists():
                return c
        return None

    async def openapi_yaml(request: Request):
        if not _host_and_origin_ok(request):
            return JSONResponse({"error": "forbidden origin or host"}, status_code=403)
        if not _token_ok(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        from starlette.responses import PlainTextResponse

        p = _spec_path()
        if p is None:
            return JSONResponse({"error": "openapi.yaml not found"}, status_code=404)
        return PlainTextResponse(p.read_text(encoding="utf-8"), media_type="application/yaml")

    async def openapi_json(request: Request) -> JSONResponse:
        if not _host_and_origin_ok(request):
            return JSONResponse({"error": "forbidden origin or host"}, status_code=403)
        if not _token_ok(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        p = _spec_path()
        if p is None:
            return JSONResponse({"error": "openapi.yaml not found"}, status_code=404)
        try:
            import yaml  # type: ignore

            return JSONResponse(yaml.safe_load(p.read_text(encoding="utf-8")))
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"error": f"cannot render JSON (need pyyaml): {exc}"}, status_code=501)

    async def daemon_status(request: Request) -> JSONResponse:
        if not _host_and_origin_ok(request):
            return JSONResponse({"error": "forbidden origin or host"}, status_code=403)
        if not _token_ok(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        from .daemon_client import ping, status

        return JSONResponse({"ping": ping(), "status": status()})

    async def runs(request: Request) -> JSONResponse:
        if not _host_and_origin_ok(request):
            return JSONResponse({"error": "forbidden origin or host"}, status_code=403)
        if not _token_ok(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        from .daemon_client import status as _status

        st = _status() or {}
        return JSONResponse({"runs": st.get("runs", [])})

    _MAX_BODY_BYTES = 2 * 1024 * 1024

    async def call(request: Request) -> JSONResponse:
        if not _host_and_origin_ok(request):
            return JSONResponse({"error": "forbidden origin or host"}, status_code=403)
        if not _token_ok(request):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return JSONResponse({"error": "unsupported media type"}, status_code=415)
        cl_raw = request.headers.get("content-length", "").strip()
        if cl_raw:
            try:
                if int(cl_raw) > _MAX_BODY_BYTES:
                    return JSONResponse({"error": "payload too large"}, status_code=413)
            except ValueError:
                return JSONResponse({"error": "bad content-length"}, status_code=400)
        tool = _server._normalize_tool_name(request.path_params["tool"])
        if tool not in _TOOLS:
            return JSONResponse({"error": f"unknown tool: {tool}"}, status_code=404)
        try:
            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > _MAX_BODY_BYTES:
                    return JSONResponse({"error": "payload too large"}, status_code=413)
                chunks.append(chunk)
            body = b"".join(chunks)
            args = json.loads(body) if body.strip() else {}
            if not isinstance(args, dict):
                raise ValueError("body must be a JSON object")
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"error": f"bad request: {exc}"}, status_code=400)
        if "repo_path" in args and args.get("repo_path") is not None:
            return JSONResponse({"error": "repo_path is not supported on REST endpoints; use workdir"}, status_code=400)
        val = args.get("workdir")
        if val is not None and not isinstance(val, str):
            return JSONResponse({"error": "workdir must be a string"}, status_code=400)
        allowed_wd = os.environ.get("COUNCIL_API_ALLOWED_WORKDIR", "").strip()
        if allowed_wd:
            allowed_roots = [Path(p).expanduser().resolve() for p in allowed_wd.split(os.pathsep) if p.strip()]

            def _within_allowed(p: Path) -> bool:
                if not any(p.is_relative_to(root) for root in allowed_roots):
                    return False
                git_root = _git_state.resolve_git_root(p)
                if git_root is not None:
                    resolved_gr = Path(git_root).resolve()
                    if not any(resolved_gr.is_relative_to(root) for root in allowed_roots):
                        return False
                return True

            has_explicit_wd = False
            raw_wd = str(args.get("workdir") or "").strip()
            if raw_wd:
                has_explicit_wd = True
                resolved_wd = Path(raw_wd).expanduser().resolve()
                if not _within_allowed(resolved_wd):
                    return JSONResponse({"error": "workdir outside COUNCIL_API_ALLOWED_WORKDIR"}, status_code=400)
            if not has_explicit_wd and tool in _server._WORKDIR_SCOPED_TOOLS:
                default_wd = os.environ.get("COUNCIL_TARGET_WORKDIR", "").strip()
                if not default_wd:
                    return JSONResponse({"error": "workdir required when COUNCIL_API_ALLOWED_WORKDIR is set"}, status_code=400)
                resolved_default = Path(default_wd).expanduser().resolve()
                if not _within_allowed(resolved_default):
                    return JSONResponse({"error": "workdir outside COUNCIL_API_ALLOWED_WORKDIR"}, status_code=400)
        raw_ui = ""
        if "ui_url" in args and args.get("ui_url") is not None:
            if not isinstance(args["ui_url"], str):
                return JSONResponse({"error": "ui_url must be a string"}, status_code=400)
            raw_ui = args["ui_url"].strip()
        eff_ui_url = raw_ui
        if not eff_ui_url and tool in _server._UI_URL_SCOPED_TOOLS:
            eff_ui_url = os.environ.get("COUNCIL_UI_URL", "").strip()
        if eff_ui_url:
            try:
                parsed_ui = urlparse(eff_ui_url)
            except ValueError:
                return JSONResponse({"error": "invalid ui_url"}, status_code=400)
            if (parsed_ui.scheme or "").lower() not in {"http", "https"}:
                return JSONResponse({"error": "ui_url must use http or https scheme"}, status_code=400)
            if (
                os.environ.get("COUNCIL_API_TOKEN", "").strip()
                and os.environ.get("COUNCIL_API_ALLOW_LOOPBACK_UI_URL", "").strip() != "1"
            ):
                uhost = (parsed_ui.hostname or "").rstrip(".").lower()
                if not uhost or uhost in _LOOPBACK_HOSTS or uhost.endswith(".localhost"):
                    return JSONResponse({"error": "loopback/private ui_url disabled on authenticated remote API"}, status_code=400)
                try:
                    _evidence._resolve_validated_ips(eff_ui_url)
                except _evidence.BlockedURLError:
                    return JSONResponse({"error": "loopback/private ui_url disabled on authenticated remote API"}, status_code=400)
        try:
            result = await _run_tool(tool, args)
            return JSONResponse(result)
        except ValueError as exc:
            logger.warning("council api: invalid parameters for tool %s: %s", tool, exc)
            return JSONResponse({"error": "invalid parameters"}, status_code=400)
        except Exception:
            logger.exception("council api: unhandled error running tool %s", tool)
            return JSONResponse({"error": "internal server error"}, status_code=500)

    routes = [
        Route("/v1/health", health, methods=["GET"]),
        Route("/openapi.yaml", openapi_yaml, methods=["GET"]),
        Route("/openapi.json", openapi_json, methods=["GET"]),
        Route("/v1/daemon/status", daemon_status, methods=["GET"]),
        Route("/v1/runs", runs, methods=["GET"]),
        Route("/v1/council/{tool}", call, methods=["POST"]),
    ]
    return Starlette(routes=routes)


def serve() -> int:
    try:
        import uvicorn
    except Exception as exc:  # pragma: no cover
        raise SystemExit(f"REST API needs uvicorn+starlette. Detail: {exc}")
    host = os.environ.get("COUNCIL_HTTP_HOST", "127.0.0.1")
    token = os.environ.get("COUNCIL_API_TOKEN", "").strip()
    allowed_wd = os.environ.get("COUNCIL_API_ALLOWED_WORKDIR", "").strip()
    if host.strip().lower() not in _LOOPBACK_HOSTS and (not token or not allowed_wd):
        raise SystemExit(
            f"Refusing to bind non-loopback host {host!r} without COUNCIL_API_TOKEN and COUNCIL_API_ALLOWED_WORKDIR set."
        )
    try:
        port = int(os.environ.get("COUNCIL_HTTP_PORT", "8848"))
    except (TypeError, ValueError):
        port = 8848
    uvicorn.run(build_app(), host=host, port=port, log_level=os.environ.get("COUNCIL_API_LOG_LEVEL", "info"))
    return 0
