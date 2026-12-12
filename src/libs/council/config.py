from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .paths import bootstrap_config, get_paths
from .yamlutil import parse_yaml_subset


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
    provider = os.environ.get("COUNCIL_PROVIDER") or str(cfg.get("provider", "offline"))
    model = os.environ.get("COUNCIL_MODEL") or str(cfg.get("model", "offline-same-model"))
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
