from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .paths import bootstrap_config, get_paths
from .yamlutil import parse_yaml_subset

PER_INVOCATION_OVERRIDE_ENV: tuple[str, ...] = (
    "COUNCIL_LEDGER_DIR",
    "COUNCIL_STAGE0_AUTOCHECK",
    "COUNCIL_ALLOW_SYNTHETIC_DIFF",
    "COUNCIL_SYCOPHANCY_AUTOFORCE",
    "COUNCIL_SYCOPHANCY_THRESHOLD",
    "COUNCIL_GATE_MODE",
    "COUNCIL_GATE_PANEL",
    "COUNCIL_GATE_PEER_REVIEW",
    "COUNCIL_ARBITER_MODEL",
    "COUNCIL_ARBITER_PROVIDER",
    "COUNCIL_BUILDER_MODEL",
    "COUNCIL_DELIBERATOR_MODEL",
    "COUNCIL_VERIFIER_STRATEGY",
    "COUNCIL_MAC_SAFARI",
    "COUNCIL_EVIDENCE_SEARCH",
    "COUNCIL_MAX_PARALLEL",
    "COUNCIL_RESULT_TTL",
    "COUNCIL_STAGE0_CACHE_TTL",
    "COUNCIL_STAGE0_CHECK_TIMEOUT",
    "COUNCIL_VERDICT_TTL_SECONDS",
    "AUTOPILOT_VERIFICATION_EXEC",
    "AUTOPILOT_VERIFICATION_TIMEOUT",
    "AUTOPILOT_VERIFICATION_BUDGET",
    "AUTOPILOT_VERIFICATION_OUTPUT_CAP",
    "AUTOPILOT_VERIFICATION_WORKDIR",
    "COUNCIL_CLI_TIMEOUT",
    "COUNCIL_HERMES_TIMEOUT",
    "COUNCIL_BACKEND_RETRIES",
    "COUNCIL_BACKEND_BACKOFF",
    "COUNCIL_BACKEND_BACKOFF_CAP",
    "COUNCIL_ALLOW_UNINTERCEPTED_REMOTE_BROWSER",
    "COUNCIL_STAGE0_SANDBOX",
    "COUNCIL_STAGE0_EXTRA_RO_PATHS",
    "COUNCIL_NONGIT_MAX_FILES",
    "COUNCIL_NONGIT_MAX_BYTES",
    "COUNCIL_VERIFIER_CHECK_TIMEOUT",
    "COUNCIL_DIFF_CAP",
    "COUNCIL_VERIFIER",
    "COUNCIL_VERIFIER_TIMEOUT",
    "COUNCIL_VERIFIER_TOOLS",
    "COUNCIL_VERIFIER_EFFORT",
    "COUNCIL_VERIFIER_CONTEXT",
    "COUNCIL_VERIFIER_MODEL",
    "COUNCIL_VERIFIER_RUNNER",
    "COUNCIL_VERIFIER_HEARTBEAT_S",
    "COUNCIL_VERIFIER_STALL_S",
    "COUNCIL_VERIFIER_MAX_WALL_S",
    "COUNCIL_BUDGET_PROFILE",
    "COUNCIL_STAGE0_STATIC_CHECKS",
    "COUNCIL_LEDGER_LAYOUT",
    "COUNCIL_AUTO_REEXEC_STALE",
    "COUNCIL_EVIDENCE_TIMEOUT",
    "COUNCIL_EVIDENCE_MAX_URLS",
    "COUNCIL_EVIDENCE_MAX_BYTES",
    "COUNCIL_KEEP_AGY_SESSIONS",
)

EFFECTIVE_ENV_KEYS: tuple[str, ...] = (
    "COUNCIL_PROVIDER",
    "COUNCIL_MODEL",
    *PER_INVOCATION_OVERRIDE_ENV,
)


def load_raw_config(path: str | Path | None = None) -> dict[str, Any]:
    active = Path(path).expanduser().resolve() if path else bootstrap_config()
    return parse_yaml_subset(active.read_text(encoding="utf-8"))


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    active = Path(path).expanduser().resolve() if path else bootstrap_config()
    data = parse_yaml_subset(active.read_text(encoding="utf-8"))
    paths = get_paths()
    data.setdefault("provider", os.environ.get("COUNCIL_PROVIDER", "offline"))
    data.setdefault("model", os.environ.get("COUNCIL_MODEL", "offline-same-model"))
    audit_dir = str(data.get("audit_dir", "audit"))
    audit_path = Path(audit_dir).expanduser()
    if not audit_path.is_absolute():
        audit_path = paths.workspace / audit_path
    data["audit_dir"] = str(audit_path.resolve())
    return data


def runtime_provider(config: dict[str, Any] | None = None) -> tuple[str, str]:
    cfg = config or load_config()
    cfg_provider = str(cfg.get("provider", "offline")).strip()
    env_provider = os.environ.get("COUNCIL_PROVIDER", "").strip()
    provider = env_provider or cfg_provider or "offline"
    env_model = os.environ.get("COUNCIL_MODEL", "").strip()
    if env_model:
        model = env_model
    elif env_provider and cfg_provider and env_provider.lower() != cfg_provider.lower():
        # Never leak a foreign provider's config.yaml model when COUNCIL_PROVIDER overrides it.
        model = "offline-same-model" if provider.lower() == "offline" else "default"
    else:
        model = str(cfg.get("model", "offline-same-model"))
    return provider, model


def model_family(model: str) -> str:
    """Normalize a model string to a coarse provider/family bucket for heterogeneity checks."""
    m = (model or "").strip().lower()
    if not m or m in {"offline-same-model", "default", "auto", "offline"}:
        return m or "unknown"
    for prefix, family in (
        ("claude", "anthropic-claude"),
        ("gpt-", "openai-gpt"),
        ("o1", "openai-o"),
        ("o3", "openai-o"),
        ("o4", "openai-o"),
        ("codex", "openai-codex"),
        ("gemini", "google-gemini"),
        ("deepseek", "deepseek"),
        ("qwen", "qwen"),
        ("llama", "meta-llama"),
    ):
        if prefix in m:
            return family
    return m.split(":")[0].split("/")[0]


def builder_model_name(config: dict[str, Any] | None = None, default_model: str = "") -> str:
    cfg = config or {}
    return (
        os.environ.get("COUNCIL_BUILDER_MODEL")
        or str(cfg.get("builder_model", ""))
        or default_model
    ).strip()


_BUDGET_PROFILES: dict[str, dict[str, str]] = {
    "production": {
        "deliberator": "gemini-4-hydrogen-high",
        "verifier": "gemini-4-neon-high",
        "arbiter": "gemini-4-neon-high",
        "builder": "gemini-pro-orchestrator-neon",
    },
    "quota_saver": {
        "deliberator": "gemini-4-hydrogen-medium",
        "verifier": "gemini-4-hydrogen-xhigh",
        "arbiter": "gemini-4-hydrogen-xhigh",
        "builder": "gemini-pro-orchestrator-neon",
    },
}


def resolve_budget_profile_models(profile: str | None = None) -> dict[str, str]:
    """Return explicit direct model IDs for the active budget profile (zero 'inherit')."""
    raw = (
        (profile or "").strip().lower()
        or os.environ.get("COUNCIL_BUDGET_PROFILE", "").strip().lower()
        or "production"
    )
    if raw not in _BUDGET_PROFILES:
        raw = "production"
    return dict(_BUDGET_PROFILES[raw])
