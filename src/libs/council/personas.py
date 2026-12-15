from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .resources import load_effective_yaml, resolve_resource_report


@dataclass(frozen=True)
class Roster:
    personas: dict[str, dict[str, Any]]
    policy_summary: list[dict[str, Any]]


@dataclass(frozen=True)
class Panels:
    panels: dict[str, dict[str, Any]]
    modes: dict[str, str]
    presets: dict[str, str]
    policy_summary: list[dict[str, Any]]


@dataclass(frozen=True)
class PanelSelection:
    name: str
    deliberators: list[str]
    arbiter: str
    second_pass: bool = False
    arbiter_profile: str = "true_ceo"


@dataclass(frozen=True)
class PanelRecommendation:
    panel: str
    deliberators: list[str]
    added_lenses: list[str]
    routing_reasons: list[str]
    arbiter: str
    arbiter_profile: str = "true_ceo"
    second_pass: bool = False


def load_effective_roster() -> Roster:
    data = load_effective_yaml("personas/persona-roster.yaml")
    report = resolve_resource_report("personas/persona-roster.yaml")
    personas = data.get("personas", {})
    if not isinstance(personas, dict):
        raise ValueError("persona roster must contain a personas mapping")
    return Roster(personas=personas, policy_summary=report.policy_summary)


def load_effective_panels() -> Panels:
    data = load_effective_yaml("panels/panels.yaml")
    report = resolve_resource_report("panels/panels.yaml")
    panels = data.get("panels", {})
    modes = data.get("modes", {})
    presets = data.get("presets", {})
    if not isinstance(panels, dict):
        raise ValueError("panels file must contain a panels mapping")
    if not isinstance(modes, dict):
        modes = {}
    if not isinstance(presets, dict):
        presets = {}
    return Panels(panels=panels, modes=modes, presets=presets, policy_summary=report.policy_summary)


def _default_arbiter(roster: Roster) -> str:
    for name, meta in roster.personas.items():
        if str(meta.get("kind", "")).lower() == "arbiter" or name == "arbiter":
            return name
    return "arbiter"


_PERSONA_ALIASES: dict[str, str] = {
    "evidenceauditor": "evidence_auditor",
    "assumptionhunter": "assumption_hunter",
    "premortemanalyst": "pre_mortem_analyst",
    "deviladvocate": "devil_advocate",
    "devilsadvocate": "devils_advocate",
    "simplicitychampion": "simplicity_champion",
    "budgethawk": "budget_hawk",
    "chiefofstaff": "chief_of_staff",
    "securityauditor": "security_auditor",
    "securityinvestigator": "security_investigator",
    "slopstubhunter": "slop_stub_hunter",
    "testintegrityauditor": "test_integrity_auditor",
    "architecturecritic": "architecture_critic",
    "uiinteractionverifier": "ui_interaction_verifier",
    "complianceofficer": "compliance_officer",
    "scalabilityarchitect": "scalability_architect",
    "maintainabilityadvocate": "maintainability_advocate",
    "dxcritic": "dx_critic",
    "useradvocate": "user_advocate",
    "designcritic": "design_critic",
    "businessstrategist": "business_strategist",
    "innovationexplorer": "innovation_explorer",
    "harshreferee": "harsh_referee",
    "sycophancyauditor": "sycophancy_auditor",
}


def _canonicalize_persona(name: str, roster: Roster) -> str:
    raw = str(name or "").strip()
    if raw in roster.personas:
        return raw
    aliased = _PERSONA_ALIASES.get(raw.lower())
    if aliased and aliased in roster.personas:
        return aliased
    return raw


def _validate_personas(names: list[str], roster: Roster) -> list[str]:
    canonical = [_canonicalize_persona(name, roster) for name in names]
    missing = [name for name in canonical if name not in roster.personas]
    if missing:
        raise ValueError(f"Unknown Council persona(s): {', '.join(missing)}. Available: {', '.join(sorted(roster.personas))}")
    return canonical


def select_panel(
    *,
    mode: str = "standard",
    personas: list[str] | None = None,
    panel: str | None = None,
    preset: str | None = None,
    arbiter_profile: str = "true_ceo",
    roster: Roster | None = None,
    panels: Panels | None = None,
) -> PanelSelection:
    roster = roster or load_effective_roster()
    panels = panels or load_effective_panels()
    if personas:
        canonical = _validate_personas(personas, roster)
        return PanelSelection(
            name="explicit",
            deliberators=canonical,
            arbiter=_default_arbiter(roster),
            second_pass=False,
            arbiter_profile=arbiter_profile,
        )

    if preset and not panel:
        resolved = panels.presets.get(preset) or (preset if preset in panels.panels else None)
        if resolved is None:
            available = sorted(set(panels.presets) | set(panels.panels))
            raise ValueError(f"Unknown Council preset {preset!r}. Available: {', '.join(available)}")
        panel = resolved

    panel_name = panel or panels.modes.get(mode, mode)
    if mode == "standard" and not panel:
        panel_name = panels.modes.get("standard", "truth")
    if panel_name not in panels.panels:
        raise ValueError(f"Unknown Council panel {panel_name!r}. Available: {', '.join(sorted(panels.panels))}")
    raw = panels.panels[panel_name]
    deliberators = list(raw.get("deliberators", []))
    if not deliberators:
        raise ValueError(f"Panel {panel_name!r} has no deliberators")
    deliberators = _validate_personas(deliberators, roster)
    arbiter = _validate_personas([str(raw.get("arbiter", _default_arbiter(roster)))], roster)[0]
    return PanelSelection(
        name=panel_name,
        deliberators=deliberators,
        arbiter=arbiter,
        second_pass=bool(raw.get("second_pass", False)),
        arbiter_profile=arbiter_profile,
    )


def recommend_panel(
    *,
    spec: str = "",
    diff_files: list[str] | None = None,
    diff_text: str = "",
    context: str = "",
    risk_level: str = "medium",
    base_panel: str | None = None,
    extra_personas: list[str] | None = None,
    max_critics: int = 10,
    roster: Roster | None = None,
    panels: Panels | None = None,
) -> PanelRecommendation:
    """Dynamically route base panel + domain-specific critic lenses from task & diff signals."""
    roster = roster or load_effective_roster()
    panels = panels or load_effective_panels()
    files_list = [str(f).strip() for f in (diff_files or []) if str(f).strip()]
    files_lower = " ".join(files_list).lower()
    text_lower = f"{spec}\n{context}\n{diff_text[:8000]}".lower()
    combined = f"{files_lower}\n{text_lower}"
    norm_risk = str(risk_level or "medium").strip().lower()

    reasons: list[str] = []
    chosen_panel = base_panel if (base_panel and base_panel in panels.panels) else None

    is_release_or_high = norm_risk in {"high", "critical", "severe", "destructive"} or any(
        kw in text_lower for kw in ("release", "ship", "deploy", "migration", "compliance", "audit", "production")
    )
    is_ui = any(
        ext in files_lower for ext in (".tsx", ".jsx", ".css", ".scss", ".html", ".vue", ".svelte")
    ) or bool(re.search(r"\b(?:ui|frontend|web|desktop|browser|playwright|applescript|mac-safari|mac_safari|screenshot|tui)\b", combined))
    is_sec = bool(re.search(r"\b(?:security|auth|oauth|token|secret|crypto|sandbox|subprocess|permission|ssrf|allowlist|symlink)\b", combined))
    is_scale = bool(re.search(r"\b(?:scale|performance|perf|concurrency|cache|sqlite|postgres|schema|db|migration)\b", combined))
    is_dx = bool(re.search(r"\b(?:cli|hook|plugin|mcp|sdk|dx|ergonomic|skill|tool_schema)\b", combined))
    is_research = bool(re.search(r"\b(?:research|benchmark|eval|stat|experiment|ablation|paper|methodology)\b", combined))
    is_product = bool(re.search(r"\b(?:product|strategy|prd|pricing|cost|budget|roadmap|launch)\b", combined))
    is_code = bool(files_list) or bool(diff_text.strip()) or any(
        kw in combined for kw in (".py", ".rs", ".ts", ".js", ".go", "diff", "commit", "refactor")
    ) or bool(re.search(r"\b(?:bug|test)\b", combined))

    if chosen_panel is None:
        if is_release_or_high and "ship_gate_audited" in panels.panels:
            chosen_panel = "ship_gate_audited"
            reasons.append(f"risk/release signal -> base panel {chosen_panel}")
        elif is_code and "ceo_gate" in panels.panels:
            chosen_panel = "ceo_gate"
            reasons.append("code/diff signal -> base panel ceo_gate")
        elif is_research and not is_code and "research_review" in panels.panels:
            chosen_panel = "research_review"
            reasons.append("non-code research signal -> base panel research_review")
        elif is_product and not is_code and "product_strategy" in panels.panels:
            chosen_panel = "product_strategy"
            reasons.append("non-code product signal -> base panel product_strategy")
        elif "architecture" in panels.panels and any(kw in combined for kw in ("architecture", "design", "refactor", "module")):
            chosen_panel = "architecture"
            reasons.append("architecture/design signal -> base panel architecture")
        else:
            chosen_panel = "truth" if "truth" in panels.panels else next(iter(panels.panels))
            reasons.append(f"default base panel -> {chosen_panel}")

    sel = select_panel(panel=chosen_panel, roster=roster, panels=panels)
    critics = list(sel.deliberators)
    added: list[str] = []

    def _add(p: str, why: str, *, force: bool = False) -> None:
        if p in roster.personas and p not in critics and (force or len(critics) < max(6, max_critics)):
            critics.append(p)
            added.append(p)
            reasons.append(f"+{p} ({why})")

    if extra_personas:
        for cp in _validate_personas(list(extra_personas), roster):
            _add(cp, "caller extra_personas", force=True)
    if is_ui:
        for p in ("ui_interaction_verifier", "design_critic", "user_advocate"):
            _add(p, "UI/browser/desktop signal")
    if is_sec:
        for p in ("security_auditor", "compliance_officer"):
            _add(p, "security/auth/sandbox/subprocess signal")
    if is_scale:
        for p in ("scalability_architect", "maintainability_advocate", "simplicity_champion"):
            _add(p, "scale/perf/cache/db/schema signal")
    if is_dx:
        _add("dx_critic", "CLI/hooks/plugin/MCP signal")
    if is_research:
        for p in ("methodologist", "harsh_referee", "evidence_auditor"):
            _add(p, "research/benchmark/eval signal")
    if is_product:
        for p in ("business_strategist", "budget_hawk", "chief_of_staff"):
            _add(p, "product/strategy/PRD/cost signal")

    return PanelRecommendation(
        panel=chosen_panel,
        deliberators=critics,
        added_lenses=added,
        routing_reasons=reasons,
        arbiter=sel.arbiter,
        arbiter_profile="true_ceo",
        second_pass=sel.second_pass,
    )
