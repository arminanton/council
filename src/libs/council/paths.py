from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path


MINIMAL_SAFE_CONFIG = """version: 1
provider: offline
model: offline-same-model
mode: standard
audit_dir: audit
"""


@dataclass(frozen=True)
class CouncilPaths:
    src: Path
    workspace: Path
    libs: Path
    defaults: Path
    config: Path
    audit_dir: Path
    reports_dir: Path
    cache_dir: Path
    state_dir: Path


def _package_src() -> Path:
    # .../COUNCIL_SRC/libs/council/paths.py -> COUNCIL_SRC
    return Path(__file__).resolve().parents[2]


def _default_workspace_for(src: Path) -> Path:
    # Local maintainer wrapper convention: /.../council/src -> /.../council/workspace.
    if src.name == "src":
        return src.parent / "workspace"
    return Path.home() / ".council" / "workspace"


def get_paths() -> CouncilPaths:
    src = Path(os.environ.get("COUNCIL_SRC", str(_package_src()))).expanduser().resolve()
    raw_ws = os.path.expanduser(os.environ.get("COUNCIL_WORKSPACE", str(_default_workspace_for(src))))
    if not os.path.isabs(raw_ws):
        raw_ws = os.path.join(os.getcwd(), raw_ws)
    ws_parts = [p for p in raw_ws.split(os.sep) if p and p != "."]
    workspace = Path(os.sep + os.sep.join(ws_parts)) if ".." in ws_parts else Path(os.path.abspath(raw_ws))
    config = Path(os.environ.get("COUNCIL_CONFIG", str(workspace / "config" / "config.yaml"))).expanduser()
    if not config.is_absolute():
        config = (Path.cwd() / config).resolve()
    audit_dir = workspace / "audit"
    return CouncilPaths(
        src=src,
        workspace=workspace,
        libs=src / "libs",
        defaults=src / "defaults",
        config=config,
        audit_dir=audit_dir,
        reports_dir=workspace / "reports",
        cache_dir=workspace / "cache",
        state_dir=workspace / "state",
    )


def legacy_config_path() -> Path:
    return Path.home() / ".council" / "config.yaml"


def ensure_workspace_dirs(paths: CouncilPaths | None = None) -> None:
    paths = paths or get_paths()
    for directory in [paths.workspace / "config", paths.audit_dir, paths.reports_dir, paths.cache_dir, paths.state_dir]:
        directory.mkdir(parents=True, exist_ok=True)


def bootstrap_config() -> Path:
    """Resolve and create the active config according to INIT.md.

    Runtime writes are confined to COUNCIL_WORKSPACE. COUNCIL_SRC/defaults are
    read-only inputs.
    """
    paths = get_paths()
    explicit = "COUNCIL_CONFIG" in os.environ and os.environ.get("COUNCIL_CONFIG", "") != ""
    if explicit:
        if not paths.config.exists():
            raise FileNotFoundError(f"COUNCIL_CONFIG points to missing file: {paths.config}")
        return paths.config

    workspace_config = paths.workspace / "config" / "config.yaml"
    if workspace_config.exists():
        ensure_workspace_dirs(paths)
        return workspace_config

    ensure_workspace_dirs(paths)
    legacy = legacy_config_path()
    if legacy.exists():
        workspace_config.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(legacy, workspace_config)
        report = paths.reports_dir / "legacy-config-migration.txt"
        report.write_text(
            f"Copied legacy config from {legacy} to {workspace_config}. Legacy file left untouched.\n",
            encoding="utf-8",
        )
        return workspace_config

    default_config = paths.defaults / "config" / "config.yaml"
    workspace_config.parent.mkdir(parents=True, exist_ok=True)
    if default_config.exists():
        shutil.copyfile(default_config, workspace_config)
    else:
        workspace_config.write_text(MINIMAL_SAFE_CONFIG, encoding="utf-8")
        (paths.reports_dir / "missing-source-default-warning.txt").write_text(
            f"Source default config was missing at {default_config}; wrote built-in minimal safe config.\n",
            encoding="utf-8",
        )
    return workspace_config


def source_relative(path: Path) -> str:
    paths = get_paths()
    return path.resolve().relative_to(paths.src).as_posix()
