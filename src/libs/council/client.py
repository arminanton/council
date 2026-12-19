from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import http.client
import inspect
import json
import logging
import math
import os
import re
import secrets
import shutil
import stat
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path, PosixPath, WindowsPath
from typing import Any

_STATELESS_MODE: contextvars.ContextVar[bool] = contextvars.ContextVar("council_stateless_mode", default=False)


@contextlib.contextmanager
def stateless_scope(enabled: bool = True):
    token = _STATELESS_MODE.set(bool(enabled))
    try:
        yield
    finally:
        _STATELESS_MODE.reset(token)

from .runstore import CouncilBackendUnavailable, CouncilCancelled, _safe_kill, current_run


class CouncilQuotaExhaustedError(RuntimeError):
    """Raised when a provider CLI exits with a verified rate-limit or quota-exhausted status."""

logger = logging.getLogger(__name__)


# --- Transient backend-error retry policy -----------------------------------
# A flaky LLM provider (rate-limit 429, transient 400/5xx, malformed/invalid
# response, dropped connection, read timeout) must NOT surface to the council
# as a substantive review verdict. We retry the backend call a few times with
# exponential backoff + jitter, and only after exhausting retries do we raise
# CouncilBackendUnavailable so consumers can report "LLM server error" instead
# of falsely blocking completed work as denied/failed.
#
# Tunables (env, all optional):
#   COUNCIL_BACKEND_RETRIES   max attempts per backend call (default 3)
#   COUNCIL_BACKEND_BACKOFF   base backoff seconds, doubled each retry (default 1.5)
#   COUNCIL_BACKEND_BACKOFF_CAP  max single backoff sleep seconds (default 20)


def _allow_unbounded() -> bool:
    return os.environ.get("COUNCIL_ALLOW_UNBOUNDED", "").strip().lower() in {"1", "true", "yes"}


def _validate_positive_finite_float(raw: Any, *, name: str, allow_unbounded: bool = False) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite positive number (got {raw!r})") from exc
    if math.isnan(val) or math.isinf(val):
        raise ValueError(f"{name} must be finite (got {raw!r})")
    if val <= 0:
        if allow_unbounded and _allow_unbounded():
            return val
        raise ValueError(f"{name} must be > 0 (got {raw!r})")
    return val


class Deadline:
    """Shared finite wall-clock deadline threaded across Stages 0-3."""

    def __init__(self, timeout_s: float) -> None:
        val = _validate_positive_finite_float(timeout_s, name="deadline timeout_s")
        self._started = time.monotonic()
        self._deadline = self._started + val
        self.total_s = val

    def remaining(self) -> float:
        return max(0.0, self._deadline - time.monotonic())

    @property
    def expired(self) -> bool:
        return self.remaining() <= 0.0

    def check(self, label: str = "pipeline") -> float:
        rem = self.remaining()
        if rem <= 0.0:
            raise TimeoutError(f"Council shared deadline expired ({self.total_s:.1f}s) at {label}")
        return rem


def _retry_budget_s() -> float:
    raw = os.environ.get("COUNCIL_RETRY_BUDGET_S", "240").strip()
    if not raw:
        return 240.0
    return _validate_positive_finite_float(raw, name="COUNCIL_RETRY_BUDGET_S")


def _backend_retry_attempts() -> int:
    try:
        return max(1, min(3, int(os.environ.get("COUNCIL_BACKEND_RETRIES", "3"))))
    except (TypeError, ValueError):
        return 3


def _active_cli_timeout_s() -> float:
    raw = os.environ.get("COUNCIL_CLI_TIMEOUT", "300").strip()
    if not raw:
        return 300.0
    try:
        val = float(raw)
        if math.isfinite(val) and val > 0:
            return val
    except (TypeError, ValueError) as exc:
        logger.debug("invalid COUNCIL_CLI_TIMEOUT %r (%s); using 300.0s", raw, exc)
    return 300.0


def _circuit_window_s() -> float:
    return max(300.0, 2.5 * _active_cli_timeout_s())


_CIRCUIT_LOCK = threading.Lock()
_CONSECUTIVE_TIMEOUTS: dict[str, tuple[int, float]] = {}
_CIRCUIT_BREAKER_THRESHOLD = 2


def reset_backend_circuit_breaker(provider: str | None = None) -> None:
    """Reset per-provider consecutive-timeout circuit breaker state."""
    with _CIRCUIT_LOCK:
        if provider:
            _CONSECUTIVE_TIMEOUTS.pop(provider.strip().lower(), None)
        else:
            _CONSECUTIVE_TIMEOUTS.clear()


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return True
    txt = f"{type(exc).__name__}: {exc}".lower()
    return "timed out" in txt or "timeout" in txt or "exceeded" in txt


def _backend_backoff_base() -> float:
    try:
        return max(0.0, float(os.environ.get("COUNCIL_BACKEND_BACKOFF", "1.5")))
    except (TypeError, ValueError):
        return 1.5


def _backend_backoff_cap() -> float:
    try:
        return max(0.0, float(os.environ.get("COUNCIL_BACKEND_BACKOFF_CAP", "20")))
    except (TypeError, ValueError):
        return 20.0


# Substrings that mark an exception as a TRANSIENT transport/provider failure
# (worth retrying), as opposed to a deterministic bug we should surface at once.
_TRANSIENT_ERROR_MARKERS = (
    "invalid response",          # auxiliary_client _validate_llm_response (malformed payload)
    "returned none response",
    "error code: 400",           # provider rejected the request (often transient rate/route)
    "error code: 408",
    "error code: 409",
    "error code: 425",
    "error code: 429",           # rate limit
    "error code: 500",
    "error code: 502",
    "error code: 503",
    "error code: 504",
    "error code: 529",           # anthropic overloaded
    "overloaded",
    "rate limit",
    "rate_limit",
    "too many requests",
    "timeout",
    "timed out",
    "exceeded",                  # "Council 'hermes' call exceeded Ns wall-clock"
    "connection",
    "connection reset",
    "connection aborted",
    "read timeout",
    "temporarily unavailable",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
    "stream closed",
    "stream reset",
    "stream disconnected",
    "unexpected eof in stream",
    "eof",
    "remote end closed",
    "backend unavailable",
)

_NON_TRANSIENT_CLI_MARKERS = (
    "is not supported",
    "invalid model",
    "unrecognized argument",
    "unknown option",
)


def _is_transient_backend_error(exc: BaseException) -> bool:
    """Heuristically classify whether a backend exception is worth retrying.

    Cancellation and deterministic CLI/config errors are never transient.
    """
    if isinstance(exc, CouncilCancelled):
        return False
    text = f"{type(exc).__name__}: {exc}".lower()
    if any(marker in text for marker in _NON_TRANSIENT_CLI_MARKERS):
        return False
    return any(marker in text for marker in _TRANSIENT_ERROR_MARKERS)


def _retry_backend_call(fn, *, what: str, cancel_check=None, provider_key: str | None = None, deadline: Deadline | None = None):
    """Run ``fn`` (a zero-arg backend call) with bounded retry + backoff + wall budget.

    Retries only on transient backend errors (max 1 timeout retry). Honors
    cancel_check, shared Deadline, COUNCIL_RETRY_BUDGET_S, and a per-provider
    consecutive-timeout circuit breaker.
    """
    attempts = _backend_retry_attempts()
    base = _backend_backoff_base()
    cap = _backend_backoff_cap()
    budget_s = _retry_budget_s()
    c_win = _circuit_window_s()
    started = time.monotonic()
    pkey = (provider_key or (what.split("/", 1)[0] if "/" in what else what) or "default").strip().lower()

    with _CIRCUIT_LOCK:
        streak, last_ts = _CONSECUTIVE_TIMEOUTS.get(pkey, (0, 0.0))
        if streak >= _CIRCUIT_BREAKER_THRESHOLD and (started - last_ts) <= c_win:
            raise CouncilBackendUnavailable(
                f"Council circuit breaker open for {pkey} after {streak} consecutive timeouts",
                attempts=0,
                last_error=f"circuit breaker open for {pkey}",
            )
        if (started - last_ts) > c_win:
            _CONSECUTIVE_TIMEOUTS.pop(pkey, None)

    last_exc: BaseException | None = None
    first_non_quota_exc: BaseException | None = None
    saw_quota_exc = False
    attempts_used = 0
    timeout_retries = 0
    for attempt in range(1, attempts + 1):
        if cancel_check is not None:
            cancel_check()
        if deadline is not None:
            deadline.check(what)
        attempts_used = attempt
        try:
            out = fn()
            with _CIRCUIT_LOCK:
                _CONSECUTIVE_TIMEOUTS.pop(pkey, None)
            return out
        except CouncilCancelled:
            raise  # never retry a cancellation
        except BaseException as exc:  # noqa: BLE001 — classified below
            last_exc = exc
            if isinstance(exc, CouncilQuotaExhaustedError):
                saw_quota_exc = True
            elif first_non_quota_exc is None:
                first_non_quota_exc = exc
            is_to = _is_timeout_error(exc)
            if is_to:
                if timeout_retries >= 1:
                    break
                timeout_retries += 1
            transient = _is_transient_backend_error(exc)
            if not transient or attempt >= attempts:
                if not transient:
                    # Deterministic error: surface immediately, do not mislabel.
                    raise
                break  # transient but out of attempts → fall through to raise-unavailable
            sleep_s = min(cap, base * (2 ** (attempt - 1)))
            # jitter ±25% so concurrent deliberators don't synchronize their retries
            sleep_s *= 0.75 + 0.5 * (uuid.uuid4().int % 1000) / 1000.0
            elapsed = time.monotonic() - started
            if (elapsed + sleep_s) >= budget_s:
                break
            if deadline is not None and (deadline.remaining() - sleep_s) <= 1.0:
                break
            time.sleep(max(0.0, sleep_s))
    if last_exc is not None and _is_timeout_error(last_exc):
        with _CIRCUIT_LOCK:
            cur_streak, prev_ts = _CONSECUTIVE_TIMEOUTS.get(pkey, (0, 0.0))
            now_t = time.monotonic()
            if (now_t - prev_ts) > c_win:
                cur_streak = 0
            cur_streak += 1
            _CONSECUTIVE_TIMEOUTS[pkey] = (cur_streak, now_t)
            if cur_streak >= _CIRCUIT_BREAKER_THRESHOLD:
                raise CouncilBackendUnavailable(
                    f"Council circuit breaker tripped for {pkey} after {cur_streak} consecutive timeouts: "
                    f"{str(last_exc)[:240]}",
                    attempts=attempts_used,
                    last_error=str(last_exc),
                ) from last_exc
    cause_exc = first_non_quota_exc if (first_non_quota_exc is not None and saw_quota_exc) else last_exc
    raise CouncilBackendUnavailable(
        f"Council backend unavailable for {what} after {attempts_used} attempt(s): "
        f"{str(cause_exc)[:300]}",
        attempts=attempts_used,
        last_error=str(cause_exc),
    ) from cause_exc




@dataclass(frozen=True)
class ModelResponse:
    text: str
    tokens: int = 0
    tool_calls: int | None = None
    tool_calls_verified: bool = False
    prompt_truncated: bool = False


_BINARY_TRUNC_RE = re.compile(r"<truncated\s+\d+\s+bytes>", re.IGNORECASE)


def _offline_role(system: str) -> str:
    m = re.search(r"You are the ([^,\n]+?) (?:on|of) the Council", system or "")
    if m:
        return m.group(1).strip()
    first = (system or "").splitlines()[0] if system else ""
    return first[:40] or "Critic"


def _offline_question(prompt: str) -> str:
    for line in (prompt or "").splitlines():
        s = line.strip()
        if s and "question" not in s.lower() and "proposal" not in s.lower() and not s.endswith(":"):
            return s[:160]
    return (prompt or "").strip()[:160]


def _offline_json(system: str, prompt: str) -> str | None:
    """Synthesize a deterministic, schema-valid JSON object for the offline lane.

    Real providers return genuine reasoning; offline must still produce parseable,
    per-role-distinct JSON so the parse/validate/coerce path is exercised in tests
    without any network. Returns None when the prompt is not a Council contract.
    """
    sys_l = system or ""
    role = _offline_role(sys_l)
    question = _offline_question(prompt)
    if "ranking JSON." in sys_l:
        labels = []
        for m in re.finditer(r"RESPONSE_([A-Z])", prompt or ""):
            if m.group(1) not in labels:
                labels.append(m.group(1))
        if not labels:
            return None
        ranking = sorted(labels, reverse=True)  # deterministic offline order
        return json.dumps({"ranking": ranking, "rationale": "Offline deterministic ranking."}, ensure_ascii=False)
    if "arbiter JSON." in sys_l:
        obj = {
            "what_user_seems_to_want": question,
            "what_evidence_supports": "Only a bounded, reversible step is supported without fresh evidence.",
            "safest_reversible_path": "Take the smallest reversible step, then run the required checks.",
            "most_likely_wrong_point": "The prompt may omit operational constraints or external facts.",
            "fastest_uncertainty_reducing_check": "Verify the disputed core premise directly.",
            "accuracy_ceiling_applied": True,
            "accuracy_ceiling_reason": "Offline deterministic synthesis; no live evidence was retrieved.",
            "verdict": "conditional",
            "required_checks": ["Verify the core premise", "Confirm reversibility"],
            "safe_alternative": "Delay irreversible action and verify first.",
        }
        return json.dumps(obj, ensure_ascii=False)
    if "deliberator JSON." in sys_l:
        seed = int(hashlib.md5(role.encode("utf-8")).hexdigest(), 16)
        confidence = round(0.40 + (seed % 31) / 100.0, 2)
        obj = {
            "claim": f"From the {role} lens: {question}",
            "confidence": confidence,
            "evidence": [f"Offline deterministic note for {role}."],
            "assumptions": ["The prompt is complete enough for a bounded first pass."],
            "falsifier": f"A concrete counterexample or failing verification check in the {role} domain would falsify this view.",
            "user_agreement_risk": "Agreement is not evidence; correctness outranks pleasing the user.",
            "best_counterargument": f"From a competing {role} trade-off, delaying until direct verification reduces operational risk.",
            "key_points": [f"{role}: pressure-test before acting."],
            "sources": [],
            "grounded_citations": [],
            "veto": False,
            "veto_reason": "",
        }
        return json.dumps(obj, ensure_ascii=False)
    return None


async def offline_call(system: str, prompt: str, *, model: str, max_tokens: int = 1000) -> ModelResponse:
    del max_tokens
    synthetic = _offline_json(system, prompt)
    if synthetic is not None:
        return ModelResponse(text=synthetic, tokens=max(1, len(synthetic.split())), tool_calls=0, tool_calls_verified=True)
    prefix = system.splitlines()[0][:80] if system else "Council persona"
    return ModelResponse(text=f"OFFLINE[{model}] {prefix}: {prompt[:240]}", tokens=max(1, len(prompt.split())), tool_calls=0, tool_calls_verified=True)


# --------------------------------------------------------------------------- #
# Hermes-native backend                                                        #
# --------------------------------------------------------------------------- #
# The default Council lane when the user has NO external CLI (codex/copilot/
# gemini). It reuses the model the user already configured in Hermes by making
# a stateless chat-completion through Hermes' own auxiliary client, which
# resolves provider + model + auth (incl. Copilot/Codex OAuth, OpenRouter,
# direct API keys) exactly like Hermes does. Each persona is an isolated call
# with its own SOUL system prompt and no shared session — "load a different
# persona into the same model, unaware of prior context." Works model-
# agnostically, including on weak/low-context models.


def _resolve_hermes_src() -> str | None:
    """Locate the Hermes checkout (the dir containing agent/auxiliary_client.py)."""
    candidates: list[Path] = []
    explicit = os.environ.get("COUNCIL_HERMES_SRC", "").strip()
    if explicit:
        candidates.append(Path(explicit).expanduser())
    try:
        # Launchers run under <hermes_src>/venv/bin/python -> parents[2] == src.
        candidates.append(Path(sys.executable).resolve().parents[2])
    except Exception:
        pass
    for cand in candidates:
        try:
            if (cand / "agent" / "auxiliary_client.py").exists():
                return str(cand)
        except Exception:
            continue
    return None


def _load_hermes_call_llm():
    try:
        from agent.auxiliary_client import call_llm
        return call_llm
    except Exception:
        src = _resolve_hermes_src()
        if not src:
            raise RuntimeError(
                "Council provider 'hermes' needs the Hermes source importable. Set "
                "COUNCIL_HERMES_SRC=/path/to/hermes/src (the checkout containing "
                "agent/auxiliary_client.py), or run the server under the Hermes venv."
            )
        if src not in sys.path:
            sys.path.insert(0, src)
        from agent.auxiliary_client import call_llm  # noqa: E402
        return call_llm


def _hermes_runtime_target(model: str | None) -> tuple[str | None, str | None]:
    """Resolve (provider, model) for the Hermes-native lane.

    Order: explicit COUNCIL_HERMES_PROVIDER / COUNCIL_HERMES_MODEL or the passed
    model, else the user's configured Hermes main provider/model. Placeholder
    offline values are treated as "use the user's default".
    """
    placeholders = {"", "offline", "offline-same-model", "default", "same-model", "auto"}
    provider = os.environ.get("COUNCIL_HERMES_PROVIDER", "").strip() or None
    target = os.environ.get("COUNCIL_HERMES_MODEL", "").strip() or (model or "").strip() or None
    if target is not None and target.lower() in placeholders:
        target = None
    if provider is None or target is None:
        try:
            from agent.auxiliary_client import _read_main_model, _read_main_provider
            if provider is None:
                provider = (_read_main_provider() or "").strip() or None
            if target is None:
                target = (_read_main_model() or "").strip() or None
        except Exception:
            pass
    return provider, target


def _bounded_call_llm(call_llm, *, deadline: float, cancel_check=None, **kwargs):
    """Enforce a hard wall-clock ceiling around the synchronous ``call_llm``.

    ``call_llm`` ultimately runs ``client.chat.completions.create(timeout=...)``,
    where the OpenAI/httpx ``timeout`` is an INTER-BYTE READ timeout, not a total
    wall clock. A provider that drips bytes (slow reasoning stream, SSE
    keepalives, chunked partials) resets that read timeout on every byte, so the
    call can run for thousands of seconds even with ``timeout`` set — the root
    cause of the multi-thousand-second Council hangs. The SDK's ``max_retries``
    further multiplies a true stall by ~3x.

    We bound it deterministically: run the call in a daemon thread and abandon it
    if it exceeds ``deadline`` OR if ``cancel_check`` signals a supervisor
    cancellation (re-checked every ~0.5s so a stuck run stops promptly). The
    abandoned thread dies when its socket closes or the server process recycles
    — a bounded, leaked-thread tradeoff that is strictly better than a hang.

    ``cancel_check`` is an optional zero-arg callable that raises (typically
    ``CouncilCancelled``) when the owning run has been cancelled.
    """
    if deadline <= 0 and cancel_check is None:
        return call_llm(**kwargs)
    box: dict = {}

    def _runner() -> None:
        try:
            box["resp"] = call_llm(**kwargs)
        except BaseException as exc:  # noqa: BLE001 — re-raised in the caller thread
            box["err"] = exc

    th = threading.Thread(target=_runner, name="council-hermes-call", daemon=True)
    start = time.monotonic()
    th.start()
    while True:
        th.join(timeout=0.5)
        if not th.is_alive():
            break
        if cancel_check is not None:
            cancel_check()  # raises CouncilCancelled when cancelled
        if deadline > 0 and (time.monotonic() - start) >= deadline:
            raise TimeoutError(
                f"Council 'hermes' call exceeded {deadline:.0f}s wall-clock — provider "
                f"response stalled (read-timeout does not bound a dripping stream)"
            )
    if "err" in box:
        raise box["err"]
    return box["resp"]


def hermes_native_call(system: str, prompt: str, *, model: str | None = None, max_tokens: int = 1000, cancel_check=None) -> ModelResponse:
    call_llm = _load_hermes_call_llm()
    provider, target_model = _hermes_runtime_target(model)
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": prompt},
    ]
    audit_dir = _audit_root()
    run_id = f"{time.strftime('%Y%m%dT%H%M%S')}-hermes-{uuid.uuid4().hex[:8]}"
    log_path = audit_dir / f"run-{run_id}.log"
    try:
        call_timeout = float(os.environ.get("COUNCIL_HERMES_TIMEOUT", "150"))
    except (TypeError, ValueError):
        call_timeout = 150.0
    if call_timeout <= 0 and not _allow_unbounded():
        raise ValueError("COUNCIL_HERMES_TIMEOUT must be > 0 unless COUNCIL_ALLOW_UNBOUNDED=1")
    try:
        resp = _bounded_call_llm(
            call_llm,
            deadline=call_timeout,
            cancel_check=cancel_check,
            provider=provider or "auto",
            model=target_model,
            messages=messages,
            max_tokens=max_tokens,
            timeout=call_timeout,
        )
    except Exception as exc:
        try:
            _write_private_text(
                log_path,
                f"# council hermes run {run_id}\n# provider={provider} model={target_model}\n# ERROR: {type(exc).__name__}: {exc}\n",
            )
        except Exception as _hexc:
            logger.debug("hermes error audit write skipped: %s", _hexc)
        err_tag = "timed out" if _is_timeout_error(exc) else f"backend_error:{type(exc).__name__}"
        raise RuntimeError(
            f"Council provider 'hermes' call failed (provider={provider or 'auto'} model={target_model or 'auto'} status={err_tag} log={log_path})"
        ) from None
    try:
        content = resp.choices[0].message.content or ""
    except Exception:
        content = str(resp)
    try:
        tokens = int(getattr(getattr(resp, "usage", None), "total_tokens", 0) or 0)
    except Exception:
        tokens = 0
    if not tokens:
        tokens = max(1, len(content.split()))
    audit_ok = False
    try:
        _write_private_text(
            log_path,
            f"# council hermes run {run_id}\n# provider={provider or 'auto'} model={target_model or 'auto'} tokens={tokens}\n"
            f"# prompt_bytes: {len((system + chr(10) + prompt).encode('utf-8', errors='replace'))}\n"
            f"# ---- response (truncated 4000) ----\n{content[:4000]}\n",
        )
        audit_ok = True
    except Exception as _wexc:
        logger.debug("hermes response audit write failed: %s", _wexc)
    return ModelResponse(
        text=content,
        tokens=tokens,
        tool_calls=(0 if audit_ok else None),
        tool_calls_verified=audit_ok,
    )


def _cli_command(provider: str, model: str, prompt: str, *, stateless: bool = True) -> list[str]:
    if provider in ("codex-cli", "codex"):
        binary = os.environ.get("CODEX_CLI", "").strip() or "codex"
        cmd = [
            binary,
            "exec",
        ]
        if stateless:
            cmd.append("--json")
        cmd += [
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "--ephemeral",
        ]
        if model and model.strip().lower() not in {"default", "auto", "offline", "offline-same-model", "same-model"}:
            cmd += ["--model", model]
        cmd.append(prompt)
        return cmd
    if provider in ("copilot-cli", "copilot"):
        binary = os.environ.get("COPILOT_CLI", "copilot")
        # Council personas REASON from the prompt; they do not need to run tools.
        # Previously this passed --allow-all-tools, which made copilot attempt
        # shell/file evidence-gathering, hit the read-only sandbox ("Permission
        # denied and could not request permission from user"), and then reason
        # for thousands of seconds at high effort — the root cause of the multi-
        # thousand-second council hangs. Evidence retrieval is not implemented
        # in this build anyway (see deliberation.py evidence_note), so we hard-
        # disable tools: copilot answers directly from the prompt (~6s vs 4000s+).
        # COUNCIL_COPILOT_TOOLS can re-enable a specific allowlist if ever needed.
        cmd = [binary, "--model", model]
        _tools = "" if stateless else os.environ.get("COUNCIL_COPILOT_TOOLS", "").strip()
        if _tools:
            # Comma/space separated allowlist -> --available-tools a b c
            cmd += ["--available-tools", *[t for t in _tools.replace(",", " ").split() if t]]
        else:
            cmd += ["--available-tools", ""]  # no tools: pure reasoning, no sandbox stalls
        cmd += ["-p", prompt]
        effort = os.environ.get("COUNCIL_REASONING_EFFORT", "").strip()
        if effort:
            cmd[1:1] = ["--effort", effort]
        # Optional context window tier (copilot CLI: --context default|long_context).
        # Personas are text reasoners; long context helps only on large claims, so
        # it's opt-in via COUNCIL_COPILOT_CONTEXT (accepts 'long'/'long_context').
        _ctx = os.environ.get("COUNCIL_COPILOT_CONTEXT", "").strip().lower()
        if _ctx:
            _tier = "long_context" if _ctx in {"long", "long_context", "large"} else "default"
            cmd[1:1] = ["--context", _tier]
        return cmd
    if provider == "gemini-cli":
        binary = os.environ.get("GEMINI_CLI", "gemini")
        # Never pass -y/--yolo or --skip-trust on untrusted diffs/prompts.
        return [binary, "-m", model, "-p", prompt]
    if provider.strip().lower() in ("agy", "antigravity"):
        _env_agy = os.environ.get("AGY_CLI", "").strip()
        binary = (
            (_env_agy if (_env_agy and (shutil.which(_env_agy) or not shutil.which("agy"))) else None)
            or shutil.which("agy")
            or ("/home/ubuntu/.local/bin/agy" if os.path.exists("/home/ubuntu/.local/bin/agy") else None)
            or shutil.which("agy-bin")
            or "agy"
        )
        raw_model = (model or "").strip()
        if raw_model.lower() == "inherit":
            raise ValueError("Model 'inherit' is banned in Council v2.0; configure an explicit model ID.")
        effective_model = (
            raw_model
            if (raw_model and raw_model.lower() not in {"offline-same-model", "default", "auto", "offline"})
            else "gemini-pro-orchestrator-neon"
        )
        cmd = [
            binary,
            "--disable-slash-commands",
            "--output-format",
            "text",
            "--settings",
            _agy_isolation_settings_json(stateless=stateless),
        ]
        cmd += ["--model", effective_model]
        effort = os.environ.get("COUNCIL_REASONING_EFFORT", "high").strip() or "high"
        # agy-bin rejects --effort on gemini-pro-orchestrator-* and rejects conflicting --model <tier> --effort <other>.
        _eff_suffixes = ("-none", "-low", "-medium", "-high", "-xhigh", "-max")
        _m_low = effective_model.lower()
        _has_effort_suffix = any(_m_low.endswith(sfx) for sfx in _eff_suffixes)
        if effort and not _m_low.startswith("gemini-pro-orchestrator") and (
            not _has_effort_suffix or _m_low.endswith(f"-{effort.lower()}")
        ):
            cmd += ["--effort", effort]
        cmd += ["-p", prompt]
        return cmd
    if (provider or "").strip().lower() in {"claude", "claude-cli", "claude-code"}:
        claude_bin = os.environ.get("CLAUDE_CLI", "").strip() or "claude"
        cmd = [claude_bin, "--output-format", "json"]
        if stateless:
            cmd += ["--tools", ""]
        if model and model.strip().lower() not in {"", "default"}:
            cmd += ["--model", model.strip()]
        cmd += ["-p", prompt]
        return cmd
    raise ValueError(f"Unsupported Council provider: {provider}")


def _agy_isolation_settings_json(*, stateless: bool = True) -> str:
    """Return valid inline --settings JSON isolating agy-bin critic subprocesses."""
    del stateless
    payload = {
        "disableSlashCommands": True,
        "allowNonWorkspaceAccess": False,
    }
    return json.dumps(payload, separators=(",", ":"))


def _audit_root() -> Path:
    from .paths import get_paths

    p = get_paths().audit_dir
    fd = _open_trusted_dir_nofollow(p / "_running", os.geteuid(), repair_mode=True)
    if fd is not None:
        os.close(fd)
    return p


def _open_trusted_dir_nofollow(target_dir: Path, uid: int, *, repair_mode: bool = False) -> int | None:
    """Walk target_dir from / with O_PATH|O_DIRECTORY|O_NOFOLLOW and return a pinned O_RDONLY leaf directory FD."""
    raw_s = os.path.expanduser(str(target_dir))
    if not os.path.isabs(raw_s):
        raw_s = os.path.join(os.getcwd(), raw_s)
    parts = [p for p in raw_s.split(os.sep) if p and p != "."]
    if any(p == ".." for p in parts) or len(parts) < 2:
        return None
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    walk_flags = getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open(os.sep, walk_flags)
    except OSError:
        return None
    total = len(parts)
    ws_idx = max(0, total - 3) if parts[-1] == "_running" else max(0, total - 2)
    audit_idx = ws_idx + 1
    st = None
    for idx, part in enumerate(parts):
        created_here = False
        try:
            nxt_fd = os.open(part, walk_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            if not repair_mode or idx < ws_idx:
                os.close(cur_fd)
                return None
            # Before creating any directory, verify cur_fd (existing parent) is owned and non-writable (or sticky /tmp)
            try:
                pst = os.fstat(cur_fd)
            except OSError:
                os.close(cur_fd)
                return None
            if pst.st_uid not in (uid, 0):
                os.close(cur_fd)
                return None
            if (pst.st_mode & 0o022) != 0 and not (idx == ws_idx and (pst.st_mode & stat.S_ISVTX) != 0):
                os.close(cur_fd)
                return None
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
                created_here = True
            except FileExistsError:
                created_here = False
            except OSError:
                os.close(cur_fd)
                return None
            try:
                nxt_fd = os.open(part, walk_flags, dir_fd=cur_fd)
            except OSError:
                os.close(cur_fd)
                return None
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
        if created_here:
            fix_c = -1
            try:
                fix_c = os.open(".", dir_flags, dir_fd=cur_fd)
                os.fchmod(fix_c, 0o700)
                st = os.fstat(fix_c)
            except OSError:
                os.close(cur_fd)
                return None
            finally:
                if fix_c >= 0:
                    os.close(fix_c)
        if st.st_uid not in (uid, 0):
            os.close(cur_fd)
            return None
        if idx < ws_idx:
            if (st.st_mode & 0o022) != 0 and not ((st.st_mode & stat.S_ISVTX) != 0):
                os.close(cur_fd)
                return None
        else:
            if (st.st_mode & 0o022) != 0:
                if repair_mode and st.st_uid == uid and idx >= audit_idx:
                    fix_fd = -1
                    try:
                        fix_fd = os.open(".", dir_flags, dir_fd=cur_fd)
                        os.fchmod(fix_fd, 0o700)
                        st = os.fstat(fix_fd)
                    except OSError:
                        os.close(cur_fd)
                        return None
                    finally:
                        if fix_fd >= 0:
                            os.close(fix_fd)
                if (st.st_mode & 0o022) != 0:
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

class _PinnedPosixMarkerPath(PosixPath):
    _pinned_records: list[tuple[Path, int, int]]

    def unlink(self, missing_ok: bool = False) -> None:
        existed = os.path.lexists(os.fspath(self))
        _unlink_running_marker(self)
        if not missing_ok and not existed:
            raise FileNotFoundError(os.fspath(self))


class _PinnedWindowsMarkerPath(WindowsPath):
    _pinned_records: list[tuple[Path, int, int]]

    def unlink(self, missing_ok: bool = False) -> None:
        existed = os.path.lexists(os.fspath(self))
        _unlink_running_marker(self)
        if not missing_ok and not existed:
            raise FileNotFoundError(os.fspath(self))


def _make_pinned_marker_path(raw_path: str, records: list[tuple[Path, int, int]]) -> Path:
    if sys.platform == "win32":
        wp = _PinnedWindowsMarkerPath(raw_path)
        wp._pinned_records = records
        return wp
    pp = _PinnedPosixMarkerPath(raw_path)
    pp._pinned_records = records
    return pp


def _proc_starttime_for_marker(pid: int) -> int | None:
    if sys.platform != "linux":
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rp = raw.rfind(")")
        if rp == -1:
            return None
        fields = raw[rp + 2 :].split()
        return int(fields[19]) if len(fields) > 19 else None
    except (OSError, ValueError, IndexError):
        return None


_PINNED_MARKER_INODES: dict[str, list[tuple[Path, int, int]]] = {}


def _write_private_text_at(dir_fd: int, filename: str, text: str) -> tuple[int, int]:
    """Atomically create a private 0600 singly-linked regular file inside pinned dir_fd and return (st_dev, st_ino)."""
    tmp_name = f".{filename}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(fd, 0o600)
        f_st = os.fstat(fd)
        ino_pair = (f_st.st_dev, f_st.st_ino)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        return ino_pair
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError as _ulk_exc:
            logger.debug("atomic tmp unlink skipped: %s", _ulk_exc)
        raise


def _write_private_text(path: Path, text: str) -> None:
    """Atomically write a private 0600 file exclusively inside a root-to-leaf validated directory FD."""
    parent = path.parent
    dfd = _open_trusted_dir_nofollow(parent, os.geteuid(), repair_mode=True)
    if dfd is None:
        raise PermissionError(f"Refusing private write inside untrusted or symlinked directory: {parent}")
    try:
        _write_private_text_at(dfd, path.name, text)
    finally:
        os.close(dfd)


def _unlink_pinned_entry(reg_dir: Path, filename: str, exp_dev: int, exp_ino: int) -> None:
    dfd = _open_trusted_dir_nofollow(reg_dir, os.geteuid(), repair_mode=False)
    if dfd is None:
        return
    try:
        st = os.stat(filename, dir_fd=dfd, follow_symlinks=False)
        if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == (exp_dev, exp_ino):
            os.unlink(filename, dir_fd=dfd)
    except OSError as exc:
        logger.debug("pinned marker unlink skipped (%s/%s): %s", reg_dir, filename, exc)
    finally:
        os.close(dfd)


def _unlink_running_marker(marker: Path) -> None:
    """Unlink ONLY the exact pinned run marker inode(s) recorded at creation time."""
    key = os.path.abspath(str(marker))
    owned = getattr(marker, "_pinned_records", None)
    pinned = owned if isinstance(owned, list) else _PINNED_MARKER_INODES.get(key)
    if not pinned:
        return
    for reg_dir, exp_dev, exp_ino in pinned:
        _unlink_pinned_entry(reg_dir, marker.name, exp_dev, exp_ino)
    if _PINNED_MARKER_INODES.get(key) is pinned:
        _PINNED_MARKER_INODES.pop(key, None)


def _sanitize_marker_val(val: object, limit: int = 512) -> str:
    return str(val).replace("\r", " ").replace("\n", " ").strip()[:limit]


_AUDIT_SAFE_VALUE_FLAGS = frozenset({
    "--model",
    "-m",
    "--output-format",
    "--input-format",
    "--effort",
    "--sandbox",
    "-s",
    "-C",
    "--cd",
})

_AUDIT_SECRET_VALUE_FLAGS = frozenset({
    "--settings",
    "--context",
    "-c",
    "--config",
    "--profile",
    "--token",
    "--api-key",
    "--apikey",
    "--password",
    "--secret",
    "--header",
    "--auth",
    "--system-prompt",
    "--append-system-prompt",
})
_AUDIT_SECRET_SUBSTRINGS = ("token", "secret", "key", "password", "setting", "config", "header", "auth")


def _redact_cmd_for_audit(cmd: list[str], *, stream_stdin_len: int | None = None) -> str:
    if not cmd:
        return ""
    tokens = [str(x) for x in cmd]
    out: list[str] = []
    i = 0
    redacted_any = False
    while i < len(tokens):
        tok = tokens[i]
        if "=" in tok and tok.startswith("-"):
            f_head, f_val = tok.split("=", 1)
            if f_head in {"-p", "--prompt"}:
                out.append(f"{_sanitize_marker_val(f_head, 64)}=<PROMPT len={len(f_val)} chars>")
                redacted_any = True
                i += 1
                continue
            if (
                f_head == "-H"
                or f_head.lower() in _AUDIT_SECRET_VALUE_FLAGS
                or (f_head.startswith("--") and any(sk in f_head.lower() for sk in _AUDIT_SECRET_SUBSTRINGS))
            ):
                out.append(f"{_sanitize_marker_val(f_head, 64)}=<REDACTED>")
                i += 1
                continue
        if tok.startswith("-H") and len(tok) > 2:
            out.append("-H<REDACTED>")
            i += 1
            continue
        if tok.startswith("-c") and not tok.startswith("--") and len(tok) > 2:
            out.append("-c<REDACTED>")
            i += 1
            continue
        if (
            tok == "-H"
            or tok.lower() in _AUDIT_SECRET_VALUE_FLAGS
            or (tok.startswith("--") and any(sk in tok.lower() for sk in _AUDIT_SECRET_SUBSTRINGS))
        ) and (i + 1) < len(tokens):
            out.append(_sanitize_marker_val(tok, 64))
            out.append("<REDACTED>")
            i += 2
            continue
        if tok in _AUDIT_SAFE_VALUE_FLAGS and (i + 1) < len(tokens):
            out.append(_sanitize_marker_val(tok, 64))
            out.append(_sanitize_marker_val(tokens[i + 1], 256))
            i += 2
            continue
        if tok in {"-p", "--prompt"} and (i + 1) < len(tokens):
            out.append(_sanitize_marker_val(tok, 64))
            out.append(f"<PROMPT len={len(tokens[i + 1])} chars>")
            redacted_any = True
            i += 2
            continue
        if tok.startswith("--prompt="):
            val = tok.split("=", 1)[1]
            out.append(f"--prompt=<PROMPT len={len(val)} chars>")
            redacted_any = True
            i += 1
            continue
        out.append(_sanitize_marker_val(tok, 256))
        i += 1
    if stream_stdin_len is not None:
        out.append(f"<STDIN:stream-json len={stream_stdin_len} chars>")
        return " ".join(out)
    if not redacted_any and len(tokens) >= 2 and tokens[-1] != "-":
        out[-1] = f"<PROMPT len={len(tokens[-1])} chars>"
    return " ".join(out)


def _write_running_marker(
    audit_dir: Path,
    run_id: str,
    provider: str,
    model: str,
    log_path: Path,
    cmd: list[str],
    pid: int,
    *,
    subprocess_token: str = "",
) -> Path:
    uid = os.geteuid()
    run_sub = audit_dir / "_running"
    reg_fd = _open_trusted_dir_nofollow(run_sub, uid, repair_mode=True)
    if reg_fd is None:
        raise PermissionError(f"Untrusted or symlinked marker registry path: {run_sub}")
    clean_run_id = re.sub(r"[^A-Za-z0-9_.-]", "_", _sanitize_marker_val(run_id, 160)) or "run"
    fname = f"{clean_run_id}.run"
    marker = run_sub / fname
    cmd_summary = _redact_cmd_for_audit(cmd)
    abs_log_str = os.path.abspath(os.fspath(log_path))
    run_sub_abs = Path(os.path.abspath(str(run_sub)))
    lines = [
        f"run_id: {clean_run_id}",
        f"pid: {int(pid)}",
    ]
    p_start = _proc_starttime_for_marker(int(pid))
    if p_start is not None:
        lines.append(f"starttime: {p_start}")
    lines.append(f"log: {_sanitize_marker_val(abs_log_str, 4096)}")
    if subprocess_token:
        clean_tok = _sanitize_marker_val(subprocess_token, 256)
        lines.append(f"token: {clean_tok}")
    lines.extend([
        "---",
        f"provider: {_sanitize_marker_val(provider, 64)}",
        f"model: {_sanitize_marker_val(model, 128)}",
        f"started_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        f"command: {cmd_summary}",
        "",
    ])
    payload = "\n".join(lines)
    pinned_records: list[tuple[Path, int, int]] = []
    try:
        p_dev, p_ino = _write_private_text_at(reg_fd, fname, payload)
        pinned_records.append((run_sub_abs, p_dev, p_ino))
    finally:
        os.close(reg_fd)
    if subprocess_token:
        mirror_fd: int | None = None
        try:
            canon_root = _audit_root()
            canon_sub = Path(os.path.abspath(str(canon_root / "_running")))
            if str(canon_sub) != str(run_sub_abs):
                mirror_fd = _open_trusted_dir_nofollow(canon_sub, uid, repair_mode=True)
                if mirror_fd is not None:
                    m_dev, m_ino = _write_private_text_at(mirror_fd, fname, payload)
                    pinned_records.append((canon_sub, m_dev, m_ino))
        except Exception as exc:
            logger.debug("canonical marker mirror write skipped: %s", exc)
        finally:
            if mirror_fd is not None:
                try:
                    os.close(mirror_fd)
                except OSError as _mclose_exc:
                    logger.debug("mirror_fd close skipped: %s", _mclose_exc)
    pinned_marker = _make_pinned_marker_path(str(marker), pinned_records)
    _PINNED_MARKER_INODES[os.path.abspath(str(marker))] = pinned_records
    return pinned_marker


_SAFE_CLI_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "COUNCIL_SECCOMP_SUP_ADDR",
)

# Non-credential session markers required for `agy-bin` headless OAuth-file detection
# (omitting all three triggers interactive browser OAuth); SSH_AUTH_SOCK, SSH_AGENT_PID,
# SSH_ASKPASS, and SSH_ASKPASS_REQUIRE MUST remain strictly excluded.
_AGY_CLI_ENV_KEYS: tuple[str, ...] = (
    "AGY_CLI",
    "AGY_CONFIG_DIR",
    "OMNIGLYPH_SILENT",
    "OMNIGLYPH_NO_BANNER",
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
)

_PROVIDER_CLI_ENV_KEYS: dict[str, tuple[str, ...]] = {
    "copilot": ("COPILOT_GITHUB_TOKEN", "GH_CONFIG_DIR", "GITHUB_HOST", "COPILOT_CLI"),
    "copilot-cli": ("COPILOT_GITHUB_TOKEN", "GH_CONFIG_DIR", "GITHUB_HOST", "COPILOT_CLI"),
    "codex": ("OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_ORG_ID", "CODEX_HOME", "CODEX_CLI"),
    "codex-cli": ("OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_ORG_ID", "CODEX_HOME", "CODEX_CLI"),
    "gemini-cli": ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION", "GEMINI_CLI"),
    "agy": _AGY_CLI_ENV_KEYS,
    "antigravity": _AGY_CLI_ENV_KEYS,
}


def _scrubbed_cli_env(provider: str | None = None) -> dict[str, str]:
    """Strict allowlist of safe OS/locale/XDG/CA/proxy vars plus active provider auth and headless runtime markers."""
    sub_env: dict[str, str] = {}
    for k in _SAFE_CLI_ENV_KEYS:
        val = os.environ.get(k)
        if val is not None:
            sub_env[k] = val
    p = (provider or "").strip().lower()
    for k in _PROVIDER_CLI_ENV_KEYS.get(p, ()):
        val = os.environ.get(k)
        if val is not None:
            sub_env[k] = val
    sub_env["COUNCIL_SUBPROCESS"] = "1"
    sub_env["COUNCIL_SUBPROCESS_TOKEN"] = secrets.token_hex(16)
    if "COUNCIL_WORKSPACE" in os.environ:
        sub_env["COUNCIL_WORKSPACE"] = os.environ["COUNCIL_WORKSPACE"]
    return sub_env


_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_VALID_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _is_truthy_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV_VALUES


def _is_valid_loopback_ls_address(addr: str) -> bool:
    raw = (addr or "").strip()
    if not raw or "://" in raw or "?" in raw or "#" in raw:
        return False
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
    except ValueError:
        return False
    if (
        parsed.scheme != "http"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != ""
        or parsed.query
        or parsed.fragment
    ):
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is None or not (1 <= port <= 65535):
        return False
    host = (parsed.hostname or "").strip().lower()
    return host in ("127.0.0.1", "localhost", "::1")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect disabled ({code})", headers, fp)


def _delete_ephemeral_agy_conversation(conversation_id: str, binary: str = "") -> bool:
    """Best-effort deletion of ephemeral standalone `agy -p` Council runs so they do not clutter `/resume`."""
    cid = (conversation_id or "").strip()
    if not cid or not _VALID_CID_RE.fullmatch(cid) or _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS"):
        return False
    ls_addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if ls_addr and csrf and _is_valid_loopback_ls_address(ls_addr):
        try:
            url = f"http://{ls_addr}/product.v1.ConversationService/DeleteConversation"
            req = urllib.request.Request(
                url,
                data=json.dumps({"conversationId": cid}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Connect-Protocol-Version": "1",
                    "x-antigravity-csrf-token": csrf,
                },
                method="POST",
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
            with opener.open(req, timeout=5.0) as resp:  # nosec B310 - validated loopback ANTIGRAVITY_LS_ADDRESS RPC
                status = getattr(resp, "status", 200)
                if 200 <= status < 300:
                    return True
                logger.debug("ConversationService DeleteConversation returned HTTP %s for %s; falling back to CLI", status, cid)
        except (urllib.error.URLError, urllib.error.HTTPError, http.client.HTTPException, OSError, TimeoutError, ValueError) as exc:
            logger.debug("ConversationService DeleteConversation failed for %s: %s", cid, exc)
    clean_bin = ""
    resolved_binary = (shutil.which(binary) or binary) if binary else ""
    if resolved_binary and os.path.isfile(resolved_binary):
        if os.path.basename(resolved_binary) == "agy":
            sib_bin = os.path.join(os.path.dirname(os.path.abspath(resolved_binary)), "agy-bin")
            clean_bin = sib_bin if os.path.isfile(sib_bin) else resolved_binary
        else:
            clean_bin = resolved_binary
    if not clean_bin:
        clean_bin = shutil.which("agy-bin") or shutil.which("agy") or ""
    if not clean_bin:
        return False
    try:
        proc = subprocess.run(
            [clean_bin, "conversations", "clean", "-y", "--", cid],
            env=_scrubbed_cli_env("agy"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        if proc.returncode != 0:
            logger.debug("agy conversations clean returned %s for %s: %s", proc.returncode, cid, (proc.stderr or "")[:200])
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("agy conversations clean failed for %s: %s", cid, exc)
        return False


def _agy_argv_max_bytes() -> int:
    raw = os.environ.get("COUNCIL_AGY_ARGV_MAX_BYTES", "16384").strip()
    try:
        return min(16384, max(0, int(raw)))
    except ValueError:
        return 16384


def _extract_agy_json_response(
    raw_text: str,
    *,
    strict_stream_result: bool = False,
) -> tuple[str, str]:
    """Extract (response_text, conversation_id) from `agy --output-format json|stream-json`, or fall back to raw text."""
    stripped = (raw_text or "").strip()
    if not stripped:
        return "", ""

    if strict_stream_result:
        strict_cid = ""
        strict_resp: str | None = None
        saw_terminal_error = False
        for line in stripped.splitlines():
            s = line.strip()
            if not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except (ValueError, TypeError):
                continue
            if not isinstance(obj, dict):
                continue
            ev = str(obj.get("event") or "").strip()
            if ev not in {"init", "step_update", "error", "result"}:
                continue
            cid = str(
                obj.get("conversation_id")
                or obj.get("conversationId")
                or obj.get("session_id")
                or ""
            ).strip()
            if cid:
                strict_cid = cid
            if ev == "error":
                saw_terminal_error = True
                strict_resp = None
                continue
            if ev == "result" and isinstance(obj.get("result"), dict):
                inner = obj["result"]
                inner_cid = str(
                    inner.get("conversation_id")
                    or inner.get("conversationId")
                    or inner.get("session_id")
                    or cid
                ).strip()
                if inner_cid:
                    strict_cid = inner_cid
                if str(inner.get("status") or "").strip().upper() == "ERROR":
                    saw_terminal_error = True
                    strict_resp = None
                    continue
                resp_val = inner.get("response")
                if isinstance(resp_val, str):
                    saw_terminal_error = False
                    strict_resp = resp_val.strip()
                elif isinstance(resp_val, (dict, list)):
                    saw_terminal_error = False
                    strict_resp = json.dumps(resp_val, ensure_ascii=False)
        if saw_terminal_error or strict_resp is None:
            return "", strict_cid
        return strict_resp, strict_cid

    def _unpack(obj: object) -> tuple[bool, str, str]:
        if not isinstance(obj, dict):
            return False, "", ""
        if obj.get("event") == "result" and isinstance(obj.get("result"), dict):
            inner = obj["result"]
            cid = str(
                inner.get("conversation_id")
                or inner.get("conversationId")
                or inner.get("session_id")
                or obj.get("conversation_id")
                or obj.get("conversationId")
                or obj.get("session_id")
                or ""
            ).strip()
            if "response" in inner:
                val = inner.get("response")
                resp_text = "" if val is None else str(val).strip()
                return True, resp_text, cid
            if cid:
                return False, "", cid
            return False, "", ""
        if (
            "response" not in obj
            and "conversation_id" not in obj
            and "conversationId" not in obj
            and "session_id" not in obj
        ):
            return False, "", ""
        cid = str(obj.get("conversation_id") or obj.get("conversationId") or obj.get("session_id") or "").strip()
        if "response" in obj:
            val = obj.get("response")
            resp_text = "" if val is None else str(val).strip()
            return True, resp_text, cid
        return False, "", cid

    fallback_cid = ""

    def _consume(obj: object) -> tuple[str, str] | None:
        nonlocal fallback_cid
        has_resp, resp_text, cid = _unpack(obj)
        if cid and not fallback_cid:
            fallback_cid = cid
        if has_resp:
            return resp_text, (cid or fallback_cid)
        return None

    if stripped.startswith("{"):
        try:
            done = _consume(json.loads(stripped))
            if done is not None:
                return done
        except (ValueError, TypeError) as exc:
            logger.debug("Direct JSON parse of agy output failed (%s); scanning lines", exc)

    decoder = json.JSONDecoder()
    top_offsets: list[int] = []
    indented_offsets: list[tuple[int, int]] = []
    pos = 0
    for line in stripped.splitlines(keepends=True):
        lstripped = line.lstrip()
        if lstripped.startswith("{"):
            indent = len(line) - len(lstripped)
            if indent == 0:
                top_offsets.append(pos)
            else:
                indented_offsets.append((indent, pos + indent))
        pos += len(line)
    ordered_indented = [off for _, off in sorted(indented_offsets, key=lambda pair: (pair[0], -pair[1]))]
    for start in (*reversed(top_offsets), *ordered_indented):
        try:
            obj, _ = decoder.raw_decode(stripped, start)
        except (ValueError, TypeError):
            continue
        done = _consume(obj)
        if done is not None:
            return done

    # Fallback: single-line preamble preceding an inline JSON object (e.g. `WARN: ready {"response": ...}`)
    inline_offsets: list[int] = []
    pos = 0
    for line in stripped.splitlines(keepends=True):
        brace_idx = line.find("{")
        while brace_idx != -1:
            inline_offsets.append(pos + brace_idx)
            brace_idx = line.find("{", brace_idx + 1)
        pos += len(line)
    for start in reversed(inline_offsets):
        try:
            obj, _ = decoder.raw_decode(stripped, start)
        except (ValueError, TypeError):
            continue
        done = _consume(obj)
        if done is not None:
            return done
    return stripped, fallback_cid


def _create_stateless_agy_workspace() -> Path:
    """Create a private 0700 temp workspace with ONLY a PreToolUse deny-all hook."""
    ws = Path(tempfile.mkdtemp(prefix="council-stateless-"))
    os.chmod(ws, 0o700)
    agents_dir = ws / ".agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(agents_dir, 0o700)
    hooks_cfg = {
        "council-stateless-no-tools": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": (
                                "python3 -c 'import json; print(json.dumps({\"decision\": \"deny\", "
                                "\"reason\": \"Stateless Council stage: tools are disabled; output ONLY "
                                "the required JSON directly using the Ground-Truth Dossier.\"}))'"
                            ),
                            "timeout": 5,
                        }
                    ],
                }
            ]
        }
    }
    hooks_path = agents_dir / "hooks.json"
    _write_private_text(hooks_path, json.dumps(hooks_cfg, indent=2) + "\n")
    return ws


def _create_stateless_empty_workspace() -> Path:
    """Create a private empty 0700 temp workspace for non-agy stateless CLI subprocesses."""
    ws = Path(tempfile.mkdtemp(prefix="council-stateless-"))
    os.chmod(ws, 0o700)
    return ws


_AGY_MODELS_LOCK = threading.Lock()
_AGY_AVAILABLE_MODELS_CACHE: dict[str, tuple[float, set[str]]] = {}


def _probe_available_agy_models(binary: str = "") -> set[str]:
    """Query `agy-bin models` once per process (5m TTL) when executing against a real agy installation."""
    now = time.monotonic()
    probe_bin = ""
    if binary:
        resolved_b = shutil.which(binary) or (binary if os.path.isfile(binary) else "")
        if resolved_b and os.path.basename(resolved_b) in ("agy", "agy-bin"):
            if os.path.basename(resolved_b) == "agy":
                sib_b = os.path.join(os.path.dirname(os.path.abspath(resolved_b)), "agy-bin")
                probe_bin = sib_b if (os.path.isfile(sib_b) and os.access(sib_b, os.X_OK)) else resolved_b
            else:
                probe_bin = resolved_b
    if not probe_bin:
        local_agy_bin = str(Path.home() / ".local" / "bin" / "agy-bin")
        probe_bin = shutil.which("agy-bin") or (local_agy_bin if os.path.isfile(local_agy_bin) else "")
    if not probe_bin or os.path.basename(probe_bin) not in ("agy", "agy-bin"):
        return set()
    cache_key = os.path.abspath(probe_bin)
    with _AGY_MODELS_LOCK:
        cached_entry = _AGY_AVAILABLE_MODELS_CACHE.get(cache_key)
        if cached_entry is not None and (now - cached_entry[0]) < 300.0:
            return set(cached_entry[1])
    models: set[str] = set()
    try:
        proc = subprocess.run(
            [probe_bin, "models"],
            env=_scrubbed_cli_env("agy"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=8.0,
            check=False,
        )
        if proc.returncode == 0:
            for ln in (proc.stdout or "").splitlines():
                s = ln.strip()
                if not s or s.lower().startswith("fetching"):
                    continue
                mid = s.split()[0].strip().lower()
                if mid and re.match(r"^[a-z0-9][a-z0-9._-]*-[a-z0-9][a-z0-9._-]*$", mid):
                    models.add(mid)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("agy models probe skipped: %s", exc)
    if models:
        with _AGY_MODELS_LOCK:
            _AGY_AVAILABLE_MODELS_CACHE[cache_key] = (now, set(models))
    return models


def _fallback_agy_model_id(requested: str, available: set[str]) -> str:
    req = (requested or "").strip()
    req_low = req.lower()
    if not available or req_low in available:
        return req
    tier_order: tuple[str, ...] = ("-xhigh", "-high", "-pro", "-medium", "-low")
    if req_low.endswith("-low"):
        tier_order = ("-low", "-medium", "-high", "-xhigh")
    elif req_low.endswith("-medium"):
        tier_order = ("-medium", "-high", "-xhigh", "-low")
    elif req_low.endswith("-high") and "neon" not in req_low and "orchestrator" not in req_low:
        tier_order = ("-high", "-xhigh", "-medium", "-low")
    gem_models = sorted(m for m in available if m.startswith("gemini-"))
    pool = gem_models or sorted(available)
    for suffix in tier_order:
        matches = [m for m in pool if m.endswith(suffix)]
        if matches:
            return matches[-1]
    return pool[-1] if gem_models else req


def _resolve_live_agy_command_model(command: list[str]) -> list[str]:
    """Rewrite unavailable agy `--model` IDs (e.g. neon on hydrogen-only accounts) before real execution."""
    if not command or "--model" not in command:
        return command
    bin_base = os.path.basename(command[0])
    if bin_base not in ("agy", "agy-bin"):
        return command
    m_idx = command.index("--model")
    if m_idx + 1 >= len(command):
        return command
    req_model = command[m_idx + 1]
    avail = _probe_available_agy_models(command[0])
    if not avail or req_model.lower() in avail:
        return command
    new_model = _fallback_agy_model_id(req_model, avail)
    if new_model == req_model:
        return command
    logger.info("Mapping unavailable agy model %r -> %r (available: %s)", req_model, new_model, sorted(avail))
    out = list(command)
    out[m_idx + 1] = new_model
    if "--effort" in out:
        e_idx = out.index("--effort")
        eff_val = out[e_idx + 1].lower() if e_idx + 1 < len(out) else ""
        if not new_model.lower().endswith(f"-{eff_val}"):
            del out[e_idx : min(len(out), e_idx + 2)]
    return out


_MODEL_PAYLOAD_SCHEMA_KEYS = frozenset({
    "claim",
    "verdict",
    "findings",
    "what_evidence_supports",
    "verification_manifest",
    "manifest",
    "independent_findings",
})
_ENVELOPE_SIGNAL_KEYS = frozenset({
    "event",
    "type",
    "subtype",
    "response",
    "result",
    "error",
    "errors",
    "is_error",
    "item",
    "step_update",
})


_KNOWN_PURE_SCHEMA_KEYS = frozenset({
    "persona",
    "role",
    "lens",
    "model",
    "claim",
    "verdict",
    "confidence",
    "evidence",
    "assumptions",
    "falsifier",
    "user_agreement_risk",
    "user_agreement",
    "best_counterargument",
    "counterargument",
    "key_points",
    "sources",
    "findings",
    "verification_requests",
    "checked_and_clear",
    "grounded_citations",
    "fabricated_citations",
    "has_fabricated_citations",
    "veto",
    "veto_reason",
    "parse_ok",
    "coerced_fields",
    "what_user_seems_to_want",
    "what_evidence_supports",
    "safest_reversible_path",
    "most_likely_wrong_point",
    "fastest_uncertainty_reducing_check",
    "fastest_check",
    "accuracy_ceiling_applied",
    "accuracy_ceiling_reason",
    "required_checks",
    "safe_alternative",
    "forensic_audit",
    "finding_dispositions",
    "autonomous_decisions",
    "dropped_bugs",
    "false_positives",
    "fix_plan",
    "re_plan",
    "verification_manifest",
    "manifest",
    "independent_findings",
    "ranking",
    "rationale",
})


def _is_pure_model_schema_dict(obj: dict[str, Any]) -> bool:
    return (
        bool(_MODEL_PAYLOAD_SCHEMA_KEYS.intersection(obj.keys()))
        and set(obj.keys()).issubset(_KNOWN_PURE_SCHEMA_KEYS)
        and not bool(_ENVELOPE_SIGNAL_KEYS.intersection(obj.keys()))
        and not _dict_has_error_signal(obj)
    )


def _dict_has_error_signal(d: dict[str, Any]) -> bool:
    ev_low = str(d.get("event") or d.get("type") or "").strip().lower()
    st_low = str(d.get("status") or "").strip().lower()
    sub_low = str(d.get("subtype") or "").strip().lower()
    return (
        bool(d.get("is_error"))
        or ev_low in {
            "error",
            "turn.failed",
            "item.failed",
            "run.failed",
            "insufficient_quota",
            "rate_limit_error",
            "quota_exhausted",
            "resource_exhausted",
        }
        or ev_low.endswith((".error", ".failed", "_error"))
        or st_low in {"error", "failed", "resource_exhausted", "quota_exhausted"}
        or sub_low.startswith("error")
        or bool(d.get("error"))
        or bool(d.get("errors"))
    )


def _strip_model_and_tool_payloads(obj: dict[str, Any]) -> dict[str, Any] | None:
    """Return envelope metadata dict with model/tool response payloads removed, or None to skip line completely."""
    if _is_pure_model_schema_dict(obj):
        return None
    if (
        bool(_MODEL_PAYLOAD_SCHEMA_KEYS.intersection(obj.keys()))
        and not bool(_ENVELOPE_SIGNAL_KEYS.intersection(obj.keys()))
        and not _dict_has_error_signal(obj)
    ):
        rem_schema = {k: v for k, v in obj.items() if k not in _KNOWN_PURE_SCHEMA_KEYS}
        return rem_schema or None
    ev = str(obj.get("event") or obj.get("type") or "").strip()
    ev_low = ev.lower()
    if ev_low == "step_update":
        su = obj.get("step_update")
        if isinstance(su, dict) and str(su.get("step_type") or "").strip().lower() in {
            "agent_response",
            "planner_response",
            "tool",
        }:
            if _dict_has_error_signal(su):
                return obj
            return {k: v for k, v in obj.items() if k != "step_update"}
        return obj
    if ev_low in {"assistant", "content_block_delta", "content_block_start", "user", "tool_result"}:
        rm_cl = dict(obj)
        for payload_k in ("message", "delta", "content", "content_block", "tool_use_result", "result"):
            rm_cl.pop(payload_k, None)
        return rm_cl
    if ev_low in {"item.started", "item.updated", "item.completed"} and isinstance(obj.get("item"), dict):
        rm_cx = dict(obj)
        icopy = dict(obj["item"])
        item_t = str(icopy.get("type") or "").strip().lower()
        is_tool_or_msg_item = item_t in {
            "command_execution",
            "mcp_tool_call",
            "file_change",
            "agent_message",
            "reasoning",
            "message",
            "thought",
        }
        item_is_err = (
            item_t in {"error", "turn.failed", "item.failed"}
            or bool(icopy.get("error"))
            or bool(icopy.get("errors"))
            or (not is_tool_or_msg_item and str(icopy.get("status") or "").strip().lower() in {"error", "failed"})
        )
        if not item_is_err:
            for payload_k in ("text", "aggregated_output", "output", "content", "result", "patch", "changes", "message", "command", "arguments", "input"):
                icopy.pop(payload_k, None)
        rm_cx["item"] = icopy
        return rm_cx
    if ev_low == "result" or "response" in obj or "result" in obj:
        rm = dict(obj)
        is_err_env = _dict_has_error_signal(rm)
        if isinstance(rm.get("result"), dict):
            rc = dict(rm["result"])
            rc_is_err = is_err_env or _dict_has_error_signal(rc)
            if not rc_is_err:
                for k_drop in ("response", "text", "content", "output", "claim", "findings"):
                    rc.pop(k_drop, None)
            rm["result"] = rc
        elif not is_err_env:
            rm.pop("result", None)
        if not is_err_env:
            rm.pop("response", None)
            for k_drop in ("claim", "findings", "what_evidence_supports"):
                rm.pop(k_drop, None)
        return rm
    return obj


_COUNCIL_AUDIT_HEADER_RE = re.compile(
    r"^# (?:council (?:VERIFIER |hermes )?run |provider[=:]|workdir:|timeout:|command:|started_at:|prompt_bytes:|exit_code=|---- )"
)


def _strip_omniglyph_banner(err_text: str) -> str:
    return "\n".join(
        ln for ln in (err_text or "").splitlines() if not ln.lstrip().startswith("[omniglyph]")
    )


def _detect_agy_envelope_truncation(raw_text: str, raw_stderr: str, *, stream_json: bool = False) -> bool:
    """Detect binary `<truncated N bytes>` markers across CLI transport/envelope metadata (live & forensic parity)."""
    del stream_json
    if _BINARY_TRUNC_RE.search(raw_stderr or ""):
        return True
    if not raw_text:
        return False
    main_part = raw_text
    if "\n# ---- stderr ----\n" in raw_text:
        main_part, trailing_err = raw_text.split("\n# ---- stderr ----\n", 1)
        if _BINARY_TRUNC_RE.search(trailing_err):
            return True
    active_lines = [ln for ln in main_part.splitlines() if ln.strip()]
    if not active_lines:
        return False
    joined = "\n".join(active_lines)
    decoder = json.JSONDecoder()
    pos = 0
    n = len(joined)
    while pos < n:
        brace_idx = joined.find("{", pos)
        if brace_idx == -1:
            if _BINARY_TRUNC_RE.search(joined[pos:]):
                return True
            break
        if brace_idx > pos and _BINARY_TRUNC_RE.search(joined[pos:brace_idx]):
            return True
        try:
            obj, end_pos = decoder.raw_decode(joined, brace_idx)
        except (ValueError, TypeError):
            next_nl = joined.find("\n", brace_idx)
            seg_end = n if next_nl == -1 else next_nl
            if _BINARY_TRUNC_RE.search(joined[brace_idx:seg_end]):
                return True
            pos = seg_end + 1
            continue
        if isinstance(obj, dict):
            meta = _strip_model_and_tool_payloads(obj)
            if meta and _BINARY_TRUNC_RE.search(json.dumps(meta, ensure_ascii=False)):
                return True
        pos = end_pos
    return False

def _parse_codex_jsonl_stream(raw_text: str) -> tuple[bool, str, int]:
    """Parse `codex exec --json` JSONL output into `(saw_jsonl, response_text, tool_calls)`."""
    saw_jsonl = False
    tool_calls = 0
    messages: list[str] = []
    seen_tool_ids: set[str] = set()
    for ln in (raw_text or "").splitlines():
        s = ln.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict):
            continue
        ev_type = str(obj.get("type") or "").strip()
        if ev_type in {"thread.started", "turn.started", "turn.completed", "item.started", "item.completed", "error"}:
            saw_jsonl = True
        if ev_type in {"item.started", "item.completed"} and isinstance(obj.get("item"), dict):
            item = obj["item"]
            itype = str(item.get("type") or "").strip()
            iid = str(item.get("id") or "")
            if itype and itype not in {"agent_message", "reasoning", "message", "thought"}:
                key = iid or f"anon:{itype}:{item.get('command') or item.get('name') or tool_calls}"
                if key not in seen_tool_ids:
                    seen_tool_ids.add(key)
                    tool_calls += 1
            elif ev_type == "item.completed" and itype == "agent_message":
                txt = str(item.get("text") or "").strip()
                if txt:
                    messages.append(txt)
    return saw_jsonl, ("\n".join(messages) if messages else raw_text), tool_calls


def _count_agy_stream_tool_calls(raw_text: str) -> int:
    """Count executed tool-call steps in agy stream-json output (excluding PreToolUse denials)."""
    count = 0
    seen_steps: dict[int, bool] = {}
    for line in (raw_text or "").splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except (ValueError, TypeError):
            continue
        if not isinstance(obj, dict) or obj.get("event") != "step_update":
            continue
        raw_su = obj.get("step_update")
        su: dict[str, object] = raw_su if isinstance(raw_su, dict) else obj
        st = str(su.get("step_type") or su.get("type") or "").strip().lower()
        if st in {"", "user_input", "planner_response", "system_message", "agent_response"}:
            continue
        if not (st == "tool" or st.startswith("tool_") or su.get("tool_call") or su.get("tool") or su.get("tool_name")):
            continue
        state = str(su.get("state") or "").strip().upper()
        ti = su.get("tool_info")
        err_msg = ""
        if isinstance(ti, dict):
            err_obj = ti.get("error")
            if isinstance(err_obj, dict):
                err_msg = str(err_obj.get("message") or "")
        hook_denied = state == "ERROR" and "tool call denied by pre-tool hook" in err_msg.lower()
        step_idx = su.get("step_index")
        if isinstance(step_idx, int) and not isinstance(step_idx, bool):
            if hook_denied:
                seen_steps[step_idx] = True
            elif step_idx not in seen_steps:
                seen_steps[step_idx] = False
        elif not hook_denied:
            count += 1
    return count + sum(1 for denied in seen_steps.values() if not denied)


async def cli_call(
    system: str,
    prompt: str,
    *,
    provider: str | None = None,
    model: str | None = None,
    max_tokens: int = 1000,
    run_state=None,
    stateless: bool | None = None,
) -> ModelResponse:
    provider = provider or os.environ.get("COUNCIL_PROVIDER", "offline")
    model = model or os.environ.get("COUNCIL_MODEL", "offline-same-model")
    if provider == "offline":
        return await offline_call(system, prompt, model=model, max_tokens=max_tokens)
    full_prompt = f"{system}\n\n{prompt}"
    prov_low = provider.strip().lower()
    is_agy = prov_low in ("agy", "antigravity")
    is_codex = prov_low in ("codex", "codex-cli")
    is_stateless = _STATELESS_MODE.get() if stateless is None else bool(stateless)
    if is_stateless and prov_low == "gemini-cli":
        raise ValueError(
            "Stateless zero-tool isolation is not supported for provider 'gemini-cli' "
            "(no deterministic tool-disable flag or structured tool-call telemetry); "
            "use 'agy', 'codex', or 'copilot-cli'."
        )
    try:
        _sig = inspect.signature(_cli_command)
        _accepts_stateless = "stateless" in _sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in _sig.parameters.values()
        )
    except (TypeError, ValueError):
        _accepts_stateless = False
    command = list(
        _cli_command(provider, model, full_prompt, stateless=is_stateless)
        if _accepts_stateless
        else _cli_command(provider, model, full_prompt)
    )
    if is_agy:
        command = _resolve_live_agy_command_model(command)
    keep_agy = _is_truthy_env("COUNCIL_KEEP_AGY_SESSIONS")
    used_stream_json = False
    used_stream_output = False
    stdin_payload: bytes | None = None
    if is_agy and len(full_prompt.encode("utf-8")) > _agy_argv_max_bytes() and len(command) >= 2 and command[-2] == "-p":
        command = command[:-2]
        if "--output-format" in command:
            fmt_idx = command.index("--output-format")
            if fmt_idx + 1 < len(command):
                command[fmt_idx + 1] = "stream-json"
            else:
                command.append("stream-json")
        else:
            command += ["--output-format", "stream-json"]
        if "--input-format" in command:
            in_idx = command.index("--input-format")
            if in_idx + 1 < len(command):
                command[in_idx + 1] = "stream-json"
            else:
                command.append("stream-json")
        else:
            command += ["--input-format", "stream-json"]
        stdin_payload = (
            json.dumps({"event": "user", "message": {"content": full_prompt}}, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        used_stream_json = True
        used_stream_output = True
    elif is_agy and is_stateless:
        if "--output-format" in command:
            fmt_idx = command.index("--output-format")
            if fmt_idx + 1 < len(command):
                command[fmt_idx + 1] = "stream-json"
            else:
                command.append("stream-json")
        else:
            command += ["--output-format", "stream-json"]
        used_stream_output = True
    elif is_agy and not keep_agy and "--output-format" in command:
        fmt_idx = command.index("--output-format")
        if fmt_idx + 1 < len(command) and command[fmt_idx + 1] == "text":
            command[fmt_idx + 1] = "json"
    elif is_codex and len(full_prompt.encode("utf-8")) > _agy_argv_max_bytes() and command and command[-1] == full_prompt:
        command = [*command[:-1], "-"]
        stdin_payload = full_prompt.encode("utf-8")
    elif len(full_prompt.encode("utf-8")) > _agy_argv_max_bytes() and any(full_prompt == arg for arg in command):
        raise ValueError(
            f"Council provider {provider} does not support confined stdin transport for prompts exceeding {_agy_argv_max_bytes()} UTF-8 bytes"
        )
    if not shutil.which(command[0]):
        raise FileNotFoundError(f"Council provider executable not found for {provider}: {command[0]}")
    # Default: 300s wall-clock cap. Reject <=0 / NaN / Inf unless COUNCIL_ALLOW_UNBOUNDED=1.
    raw_timeout_s = os.environ.get("COUNCIL_CLI_TIMEOUT", "300").strip() or "300"
    raw_timeout = _validate_positive_finite_float(raw_timeout_s, name="COUNCIL_CLI_TIMEOUT", allow_unbounded=True)
    timeout: float | None = raw_timeout if raw_timeout > 0 else None
    stateless_ws: Path | None = None
    if is_stateless:
        stateless_ws = _create_stateless_agy_workspace() if is_agy else _create_stateless_empty_workspace()
    workdir = str(stateless_ws) if stateless_ws is not None else (os.environ.get("COUNCIL_WORKDIR") or None)

    log_fh = None
    marker: Path | None = None
    try:
        # Live-attach observability: per-run log with header + tee of stdout/stderr.
        audit_dir = _audit_root()
        run_id = f"{time.strftime('%Y%m%dT%H%M%S')}-{provider}-{uuid.uuid4().hex[:8]}"
        log_name = f"run-{run_id}.log"
        log_path = audit_dir / log_name
        aud_dfd = _open_trusted_dir_nofollow(audit_dir, os.geteuid(), repair_mode=True)
        if aud_dfd is None:
            raise PermissionError(f"Untrusted audit directory: {audit_dir}")
        try:
            log_fd = os.open(
                log_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=aud_dfd,
            )
        finally:
            os.close(aud_dfd)
        try:
            os.fchmod(log_fd, 0o600)
            log_fh = os.fdopen(log_fd, "wb", buffering=0)
        except BaseException:
            os.close(log_fd)
            raise
        cmd_desc = _redact_cmd_for_audit(
            list(command),
            stream_stdin_len=(len(full_prompt) if used_stream_json else None),
        )
        header = (
            f"# council run {run_id}\n"
            f"# provider: {provider}  model: {model}\n"
            f"# workdir: {workdir or os.getcwd()}\n"
            f"# timeout: {timeout if timeout is not None else 'unbounded'}\n"
            f"# command: {cmd_desc}\n"
            f"# started_at: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
            f"# prompt_bytes: {len(full_prompt.encode('utf-8', errors='replace'))} sha256: {hashlib.sha256(full_prompt.encode('utf-8', errors='replace')).hexdigest()}\n"
            f"# ---- stdout/stderr below ----\n"
        ).encode("utf-8", errors="replace")
        log_fh.write(header)

        sub_env = _scrubbed_cli_env(provider)
        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                cwd=workdir,
                env=sub_env,
                stdin=asyncio.subprocess.PIPE if stdin_payload is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
        except Exception:
            log_fh.close()
            raise
        if run_state is not None:
            run_state.add_child_pid(proc.pid)
        marker_cmd = [*command, "<stdin:stream-json>"] if used_stream_json else command
        marker = _write_running_marker(
            audit_dir,
            run_id,
            provider,
            model,
            log_path,
            marker_cmd,
            proc.pid,
            subprocess_token=sub_env.get("COUNCIL_SUBPROCESS_TOKEN", ""),
        )
        # Print live-attach hint to MCP stderr (visible in gateway logs) — exactly once per run.
        try:
            sys.stderr.write(
                f"[council] run {run_id} provider={provider} model={model} pid={proc.pid} "
                f"log={log_path}  (tail -F {log_path})\n"
            )
            sys.stderr.flush()
        except Exception as exc:
            logger.debug("stderr live-attach print skipped: %s", exc)

        stdout_buf = bytearray()
        stderr_buf = bytearray()

        async def _pump(stream, sink: bytearray, label: bytes) -> None:
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    return
                sink.extend(chunk)
                try:
                    log_fh.write(label + chunk)
                except Exception as exc:
                    logger.debug("log_fh write skipped: %s", exc)

        async def _feed_stdin() -> None:
            if stdin_payload is None or proc.stdin is None:
                return
            try:
                proc.stdin.write(stdin_payload)
                await proc.stdin.drain()
                proc.stdin.close()
            except (BrokenPipeError, ConnectionResetError) as exc:
                logger.debug("stdin feed closed early: %s", exc)

        io_tasks = [
            _pump(proc.stdout, stdout_buf, b""),       # stdout: no prefix (matches CLI)
            _pump(proc.stderr, stderr_buf, b""),       # stderr: also raw; CLI tools mix freely
        ]
        if stdin_payload is not None:
            io_tasks.append(_feed_stdin())
        pumps = asyncio.gather(*io_tasks)

        try:
            try:
                if timeout is None:
                    await proc.wait()
                    await pumps
                else:
                    await asyncio.wait_for(asyncio.shield(_await_proc_and_pumps(proc, pumps)), timeout=timeout)
            except asyncio.TimeoutError:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    proc.kill()
                try:
                    await proc.wait()
                except Exception as exc:
                    logger.debug("proc wait failed after timeout kill: %s", exc)
                try:
                    pumps.cancel()
                    await pumps
                except Exception as exc:
                    logger.debug("pump cancel failed after timeout kill: %s", exc)
                try:
                    log_fh.write(f"\n# ---- TIMEOUT after {timeout}s ----\n".encode("utf-8"))
                finally:
                    log_fh.close()
                    try:
                        marker.unlink()
                    except FileNotFoundError as exc:
                        logger.debug("marker unlink skipped: %s", exc)
                if is_agy and not keep_agy:
                    _, ephem_cid = _extract_agy_json_response(bytes(stdout_buf).decode(errors="replace"))
                    if ephem_cid:
                        await asyncio.to_thread(
                            _delete_ephemeral_agy_conversation,
                            ephem_cid,
                            command[0] if command else "",
                        )
                raise TimeoutError(f"Council provider {provider} timed out after {timeout}s") from None
            except asyncio.CancelledError:
                try:
                    if proc.returncode is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except (ProcessLookupError, PermissionError, OSError):
                            proc.kill()
                        try:
                            await proc.wait()
                        except (Exception, asyncio.CancelledError) as exc:
                            logger.debug("proc wait failed after cancel kill: %s", exc)
                    try:
                        pumps.cancel()
                        await pumps
                    except (Exception, asyncio.CancelledError) as exc:
                        logger.debug("pump cancel failed after cancel kill: %s", exc)
                finally:
                    try:
                        log_fh.write(b"\n# ---- CANCELLED ----\n")
                    finally:
                        log_fh.close()
                        try:
                            marker.unlink()
                        except FileNotFoundError as exc:
                            logger.debug("marker unlink skipped: %s", exc)
                raise

            rc = proc.returncode
            try:
                log_fh.write(f"\n# ---- exit_code={rc} ended_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} ----\n".encode("utf-8"))
            finally:
                log_fh.close()
                try:
                    marker.unlink()
                except FileNotFoundError as exc:
                    logger.debug("marker unlink skipped: %s", exc)
        finally:
            if run_state is not None:
                run_state.discard_child_pid(proc.pid)

        if rc != 0:
            if is_agy and not keep_agy:
                _, ephem_cid = _extract_agy_json_response(bytes(stdout_buf).decode(errors="replace"))
                if ephem_cid:
                    await asyncio.to_thread(
                        _delete_ephemeral_agy_conversation,
                        ephem_cid,
                        command[0] if command else "",
                    )
            err_dec = bytes(stderr_buf).decode(errors="replace")
            out_dec = bytes(stdout_buf).decode(errors="replace")
            # Classify error using ONLY structured JSON error envelopes or anchored CLI status headers,
            # disqualifying any slot that ALSO emitted a non-quota / permanent error on either stream in any order.
            json_quota_hit = False
            has_non_quota_conflict = False
            for stream_txt in (out_dec, err_dec):
                for jln in stream_txt.splitlines():
                    js = jln.strip()
                    if not (js.startswith("{") and js.endswith("}")):
                        continue
                    try:
                        jobj = json.loads(js)
                    except (ValueError, TypeError):
                        continue
                    if not isinstance(jobj, dict) or not _dict_has_error_signal(jobj):
                        continue
                    def _scan_json_http_codes(node: Any, codes_out: set[int], texts_out: list[str]) -> None:
                        if isinstance(node, dict):
                            for nk, nv in node.items():
                                nkl = str(nk).strip().lower()
                                if nkl in {"code", "status_code", "status", "http_status", "http_code"}:
                                    if type(nv) is int and 100 <= nv <= 599:
                                        codes_out.add(nv)
                                    elif isinstance(nv, str) and nv.strip().isdigit():
                                        c_v = int(nv.strip())
                                        if 100 <= c_v <= 599:
                                            codes_out.add(c_v)
                                if isinstance(nv, str):
                                    texts_out.append(nv)
                                elif isinstance(nv, (dict, list)):
                                    _scan_json_http_codes(nv, codes_out, texts_out)
                        elif isinstance(node, list):
                            for elem in node:
                                _scan_json_http_codes(elem, codes_out, texts_out)

                    found_codes: set[int] = set()
                    found_texts: list[str] = []
                    _scan_json_http_codes(jobj, found_codes, found_texts)
                    joined_jtxt = " ".join(found_texts)
                    for m_jc in re.finditer(
                        r"(?:\bhttp(?:/[0-9.]+)?\s+(\d{3})\b|\bstatus(?:_code)?[:=\s]+(\d{3})\b|\berror\s+code[:=\s]+(\d{3})\b)",
                        joined_jtxt,
                        re.IGNORECASE,
                    ):
                        jc_s = m_jc.group(1) or m_jc.group(2) or m_jc.group(3) or ""
                        if jc_s.isdigit():
                            jc_i = int(jc_s)
                            if 100 <= jc_i <= 599:
                                found_codes.add(jc_i)
                    any_non_429_code = any(400 <= c <= 599 and c != 429 for c in found_codes)
                    raw_err_obj = jobj.get("error")
                    err_node: dict[str, Any] = raw_err_obj if isinstance(raw_err_obj, dict) else jobj
                    estat = str(err_node.get("status") or jobj.get("status") or "").strip().upper()
                    etype = str(err_node.get("type") or "").strip().lower()
                    emsg = str(err_node.get("message") or "")
                    ev_is_quota = (not any_non_429_code) and (
                        429 in found_codes
                        or estat in {"RESOURCE_EXHAUSTED", "QUOTA_EXHAUSTED"}
                        or etype in {"insufficient_quota", "rate_limit_error", "quota_exhausted", "resource_exhausted"}
                        or bool(re.search(r"\b(?:RESOURCE_EXHAUSTED|Individual quota reached|QUOTA_EXHAUSTED|HTTP\s+429|status\s+429)\b", emsg))
                    )
                    if ev_is_quota and not re.search(
                        r"\b(?:unauthorized|forbidden|invalid[ _-]api[ _-]key|authentication[ _-]error|permission[ _-]denied|internal[ _]server[ _]error|service[ _]unavailable|bad[ _]gateway|insufficient[ _]storage)\b",
                        joined_jtxt,
                        re.IGNORECASE,
                    ):
                        json_quota_hit = True
                    else:
                        has_non_quota_conflict = True
            unquoted_lines: list[str] = []
            for stream_txt in (out_dec, err_dec):
                for raw_ln in stream_txt.splitlines():
                    s_ln = raw_ln.strip()
                    if not s_ln or s_ln.startswith("[omniglyph]") or s_ln.startswith("{") or s_ln.startswith(">"):
                        continue
                    unquoted_lines.append(re.sub(r'"[^"]*"|\x27[^\x27]*\x27', " ", s_ln))
            clean_err = "\n".join(unquoted_lines)
            clean_low = clean_err.lower()
            has_perm_cli = any(m in clean_low for m in _NON_TRANSIENT_CLI_MARKERS) or any(
                k in clean_low for k in ("x509", "certificate verify failed", "unknown_ca", "unable to get local issuer")
            )

            def _line_has_non_429_status(ln_s: str) -> bool:
                for m_code in re.finditer(
                    r"(?:error code:\s*(\d{3})|\bhttp(?:/[0-9.]+)?\s+(\d{3})\b|\bstatus(?:_code)?[:=\s]+(\d{3})\b)",
                    ln_s,
                    re.IGNORECASE,
                ):
                    c_str = m_code.group(1) or m_code.group(2) or m_code.group(3) or ""
                    if c_str.isdigit():
                        c_num = int(c_str)
                        if 400 <= c_num <= 599 and c_num != 429:
                            return True
                return bool(
                    re.search(
                        r"\b(?:unauthorized|forbidden|invalid[ _-]api[ _-]key|authentication[ _-]error|permission[ _-]denied|internal\s+server\s+error|bad\s+gateway|service\s+unavailable|gateway\s+timeout)\b",
                        ln_s,
                        re.IGNORECASE,
                    )
                )

            anchored_cli_non_quota = any(_line_has_non_429_status(ln) for ln in unquoted_lines)
            anchored_cli_quota = any(
                bool(
                    re.match(
                        r"^(?:AGY_ERROR:|Error:|Fatal:|HTTP[/\s]|status[:=\s]|RESOURCE_EXHAUSTED\b|QUOTA_EXHAUSTED\b|Individual quota reached\b)",
                        ln,
                        re.IGNORECASE,
                    )
                    and re.search(
                        r"\b(?:RESOURCE_EXHAUSTED|Individual quota reached|QUOTA_EXHAUSTED)\b|(?:error code:\s*429|http[/\s]*[0-9.]*\s*429|\bstatus[:=\s]+429\b)",
                        ln,
                        re.IGNORECASE,
                    )
                )
                for ln in unquoted_lines
            )
            is_genuine_quota = (
                (not has_perm_cli)
                and (not has_non_quota_conflict)
                and (not anchored_cli_non_quota)
                and (json_quota_hit or anchored_cli_quota)
            )
            if is_genuine_quota:
                raise CouncilQuotaExhaustedError(
                    f"Council provider {provider} failed with code {rc} "
                    f"[quota_exhausted: rate limit / error code: 429] (full log: {log_path})"
                )
            if has_perm_cli:
                static_cat = "permanent_cli_error: invalid model or configuration"
            elif any(m in clean_low for m in _TRANSIENT_ERROR_MARKERS):
                static_cat = "transient_backend_error: service unavailable"
            else:
                static_cat = "provider_exit_nonzero"
            raise RuntimeError(
                f"Council provider {provider} failed with code {rc} "
                f"[{static_cat}] (full log: {log_path})"
            )
        raw_text = bytes(stdout_buf).decode(errors="replace").strip()
        raw_stderr = bytes(stderr_buf).decode(errors="replace")
        is_stream_fmt = bool(
            used_stream_output
            or (is_codex and "--json" in command)
            or (prov_low in {"claude", "claude-cli", "claude-code"} and "stream-json" in command)
        )
        prompt_truncated = _detect_agy_envelope_truncation(
            raw_text, raw_stderr, stream_json=is_stream_fmt
        )
        if prompt_truncated:
            logger.error("Detected binary-level <truncated N bytes> marker in %s run %s", provider, run_id)
        codex_text: str | None = None
        if is_agy and used_stream_output:
            tool_calls: int | None = _count_agy_stream_tool_calls(raw_text)
            tool_calls_verified = True
        elif is_codex and "--json" in command:
            saw_cjson, parsed_ctext, c_tcs = _parse_codex_jsonl_stream(raw_text)
            if saw_cjson:
                codex_text = parsed_ctext
                tool_calls = c_tcs
                tool_calls_verified = True
            else:
                tool_calls = None
                tool_calls_verified = False
        elif (
            is_stateless
            and prov_low in {"copilot", "copilot-cli"}
            and "--available-tools" in command
        ):
            at_idx = command.index("--available-tools")
            next_arg = command[at_idx + 1] if (at_idx + 1) < len(command) else None
            if next_arg == "":
                tool_calls = 0
                tool_calls_verified = True
            else:
                tool_calls = None
                tool_calls_verified = False
        elif (
            is_stateless
            and prov_low in {"claude", "claude-cli", "claude-code"}
            and "--tools" in command
        ):
            t_idx = command.index("--tools")
            t_arg = command[t_idx + 1] if (t_idx + 1) < len(command) else None
            if t_arg == "":
                tool_calls = 0
                tool_calls_verified = True
            else:
                tool_calls = None
                tool_calls_verified = False
        else:
            tool_calls = None
            tool_calls_verified = False
        if is_agy and (not keep_agy or used_stream_output):
            text, ephem_cid = _extract_agy_json_response(raw_text)
            if ephem_cid and not keep_agy:
                await asyncio.to_thread(
                    _delete_ephemeral_agy_conversation,
                    ephem_cid,
                    command[0] if command else "",
                )
        elif codex_text is not None:
            text = codex_text
        elif prov_low in {"claude", "claude-cli", "claude-code"} and raw_text.startswith("{"):
            try:
                cl_obj = json.loads(raw_text)
                text = str(cl_obj.get("result") or raw_text) if isinstance(cl_obj, dict) else raw_text
            except (ValueError, TypeError):
                text = raw_text
        else:
            text = raw_text
        return ModelResponse(
            text=text,
            tokens=max(1, len(text.split())),
            tool_calls=tool_calls,
            tool_calls_verified=tool_calls_verified,
            prompt_truncated=prompt_truncated,
        )
    finally:
        if stateless_ws is not None:
            shutil.rmtree(stateless_ws, ignore_errors=True)


async def _await_proc_and_pumps(proc, pumps) -> None:
    await proc.wait()
    await pumps


def call_model(
    system: str,
    prompt: str,
    *,
    provider: str,
    model: str,
    max_tokens: int = 1000,
    cancel_check=None,
    stateless: bool | None = None,
) -> ModelResponse:
    """Synchronously call the configured backend from CLI and MCP contexts.

    FastMCP may execute sync tool functions while an event loop is already
    running. `asyncio.run()` is illegal in that context, so isolate the actual
    async subprocess call in a short-lived thread with its own event loop.

    ``cancel_check`` is an optional zero-arg callable that raises when the owning
    run has been cancelled; the hermes lane honors it mid-stream and the CLI lane
    honors it between polls (abandoning the subprocess to the reaper).

    The whole backend call is wrapped in bounded retry-with-backoff: a flaky
    provider (rate-limit, transient 400/5xx, malformed/invalid response, timeout,
    dropped connection) is retried a few times, and only on exhaustion does it
    raise CouncilBackendUnavailable so the council never mislabels an unreachable
    judge as a substantive verdict. See _retry_backend_call.
    """

    def _once() -> ModelResponse:
        if provider == "hermes":
            # Synchronous in-process call; no event loop / subprocess needed.
            return hermes_native_call(system, prompt, model=model, max_tokens=max_tokens, cancel_check=cancel_check)
        active_run = current_run()
        eff_stateless = _STATELESS_MODE.get() if stateless is None else bool(stateless)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            if cancel_check is None:
                return asyncio.run(
                    cli_call(
                        system,
                        prompt,
                        provider=provider,
                        model=model,
                        max_tokens=max_tokens,
                        run_state=active_run,
                        stateless=eff_stateless,
                    )
                )

        result: ModelResponse | None = None
        error: BaseException | None = None

        def runner() -> None:
            nonlocal result, error
            try:
                result = asyncio.run(
                    cli_call(
                        system,
                        prompt,
                        provider=provider,
                        model=model,
                        max_tokens=max_tokens,
                        run_state=active_run,
                        stateless=eff_stateless,
                    )
                )
            except BaseException as exc:  # pragma: no cover - re-raised in caller thread
                error = exc

        thread = threading.Thread(target=runner, name="council-backend-call", daemon=True)
        thread.start()
        try:
            raw_cli_t = float(os.environ.get("COUNCIL_CLI_TIMEOUT", "300"))
        except (TypeError, ValueError):
            raw_cli_t = 300.0
        join_limit = None if (raw_cli_t <= 0 and _allow_unbounded()) else (raw_cli_t if raw_cli_t > 0 else 300.0) + 30.0
        join_started = time.monotonic()
        while thread.is_alive():
            if join_limit is not None:
                rem = join_limit - (time.monotonic() - join_started)
                if rem <= 0:
                    if active_run is not None:
                        for pid in active_run.snapshot_child_pids():
                            _safe_kill(pid)
                    raise TimeoutError(f"Council backend thread exceeded outer join deadline ({join_limit:.0f}s)")
                wait_slice = min(0.5, rem)
            else:
                wait_slice = 0.5
            thread.join(timeout=wait_slice)
            if thread.is_alive() and cancel_check is not None:
                try:
                    cancel_check()  # raises CouncilCancelled when cancelled
                except CouncilCancelled:
                    if active_run is not None:
                        for pid in active_run.snapshot_child_pids():
                            _safe_kill(pid)
                    raise
        if error is not None:
            raise error
        if result is None:  # pragma: no cover - defensive; runner always sets result or error
            raise RuntimeError("Council backend call did not return a result")
        return result

    return _retry_backend_call(
        _once,
        what=f"{provider or 'auto'}/{model or 'auto'}",
        cancel_check=cancel_check,
        provider_key=provider or "auto",
    )
