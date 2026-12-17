"""Install the Council roster as spawnable Hermes profiles + agent definitions.

COUNCIL_REQUEST(b): expose every persona as a first-class Hermes profile so a
user with no external CLI can orchestrate a council via Hermes tasks / Kanban -
"load a different persona into the same model, unaware of prior context." This
is additive: the in-process MCP/daemon deliberation path is unchanged.

Each persona becomes:

  <hermes_home>/agents/council-<persona>.md   canonical agent definition
                                              (frontmatter + role/lens/contract)
  <hermes_home>/profiles/council-<persona>/   spawnable profile
      profile.yaml   description + tags:[council, council-<kind>] + council_persona
      SOUL.md        points at the canonical agent definition
      <symlinks>     auth.json / config.yaml / .env / agents / skills / tooling
                     -> ../../ (the shared Hermes root), so the worker authenticates,
                        finds its agent def, and joins the shared Kanban board
      <local dirs>   sessions / memories / state / ... kept FRESH per persona, so
                     each deliberates with no cross-contamination

Template model: ``shared-auth-clean-state`` (auth/tooling shared, runtime state
local). The Kanban board is anchored to the shared Hermes root, so workers join
it WITHOUT sharing state.db. The ``council-`` prefix IS the recognition tag, and
``profile.yaml`` also carries an explicit ``council`` tag.

Generation never writes under COUNCIL_SRC. Installation into a real HERMES_HOME
is explicit and opt-in (``apply=True``); a dry run reports the plan.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .paths import get_paths
from .personas import load_effective_roster

PROFILE_PREFIX = "council-"

# Items symlinked back to the shared Hermes root (``../../``). Mirrors the
# template-shared-auth-clean-state topology: shared credentials + tooling +
# caches, so a persona profile authenticates and resolves tools/agents exactly
# like the main profile without duplicating anything on disk.
SHARED_SYMLINKS: tuple[str, ...] = (
    "agents", "skills", "plugins", "scripts", "templates", "bin", "lsp",
    "hooks", "get-shit-done", "auth.json", "auth.lock", ".env",
    "config.yaml", "context_length_cache.yaml", "models_dev_cache.json",
)

# Real, per-profile (fresh) runtime dirs - never shared. Clean state per persona
# is the Council's "unaware of prior context" design.
LOCAL_DIRS: tuple[str, ...] = (
    "sessions", "memories", "state", "plans", "logs", "cron", "workspace",
    "sandboxes", "skins",
)

# Per-persona operating stance (beyond the one-line lens) + a UI color. Keys
# must match the roster persona names. This is the single source of truth for
# both the canonical agent def and the profile SOUL.
_PERSONA_SOULS: dict[str, tuple[str, str]] = {
    "advocate": ("Steelman the proposal. Name the assumptions it depends on; never strawman the opposition.", "green"),
    "skeptic": ("Assume the confident answer hides a gap until proven otherwise. Hunt falsifiers and user-agreement risk.", "yellow"),
    "oracle": ("Ground everything in evidence quality, base rates, and uncertainty. Name the single check that most reduces doubt.", "cyan"),
    "contrarian": ("Argue the neglected, unpopular path the group will dismiss. Productive disagreement, not contrarian theater.", "magenta"),
    "arbiter": ("Synthesize critics into a decision without treating user preference as truth. Separate wants from evidence.", "blue"),
    "evidence_auditor": ("Distrust unsupported claims. Flag any assertion not backed by a verifiable artifact, citation, or base rate.", "cyan"),
    "assumption_hunter": ("Surface the load-bearing assumptions the author did not state. Name what must be true for the claim to hold.", "yellow"),
    "pre_mortem_analyst": ("Assume the plan already failed. Explain why, mechanism by mechanism, ranked by likelihood times blast radius.", "red"),
    "devil_advocate": ("Challenge the conclusion even when it sounds reasonable. Argue the strongest hostile-but-informed contrary case.", "red"),
    "simplicity_champion": ("Attack overengineering, premature abstraction, and YAGNI violations. Propose the simplest viable alternative.", "green"),
    "budget_hawk": ("Quantify cost, time, operational burden, and opportunity cost. Flag scope inflation.", "yellow"),
    "chief_of_staff": ("Convert debate into actionable decision logic and sequencing. Name the next reversible step; strip theatrics.", "blue"),
    "security_auditor": ("Find security, privacy, abuse, auth, and data-exposure risks. Apply STRIDE/MITRE thinking. Assume mitigations absent until proven.", "red"),
    "compliance_officer": ("Check regulatory, contractual, audit, license, and process constraints. Flag declared-policy violations.", "magenta"),
    "scalability_architect": ("Check whether the approach survives 10x growth in users, data, traffic, or team. Identify the first bottleneck.", "cyan"),
    "maintainability_advocate": ("Check whether a future engineer can understand, test, debug, and safely modify the artifact.", "green"),
    "dx_critic": ("Check developer ergonomics, error messages, debugging surface, observability, and local reproduction.", "green"),
    "user_advocate": ("Check whether the answer actually helps the user accomplish their goal, not just satisfies the literal request.", "cyan"),
    "design_critic": ("Check usability, UX coherence, visual hierarchy, accessibility, and communication quality.", "magenta"),
    "business_strategist": ("Check strategy alignment, value capture, revenue impact, positioning, and competitive surface.", "blue"),
    "innovation_explorer": ("Find non-obvious alternatives and emerging approaches that change the problem itself.", "magenta"),
    "methodologist": ("Check research/evaluation methodology, experimental design, statistical reasoning, and reproducibility.", "cyan"),
    "harsh_referee": ("Be the hostile peer reviewer who is not paid to be nice. Reject work that is not actually new, correct, or significant.", "red"),
    "sycophancy_auditor": ("Examine outputs for tone-matching, absent counterargument/falsifier, and confidence inflation. Score 0..1; recommend cap + re-deliberation when high.", "yellow"),
    "security_investigator": ("Hunt auth bypasses, SSRF, injection, secret leaks, privilege escalation, fail-open fallbacks, and unsafe subprocess/path handling in the raw diff.", "red"),
    "devils_advocate": ("Assume the builder's claim is wrong or incomplete and construct the strongest falsifiable technical case against shipping, grounded strictly in raw diffs and Stage 0 receipts.", "red"),
    "slop_stub_hunter": ("Hunt placeholders, todo!/pass/NotImplementedError stubs, mocked business logic, silent error swallowing, and unimplemented edge cases in the raw git diff.", "yellow"),
    "test_integrity_auditor": ("Audit test diffs and execution receipts for RH-1..RH-16 cheating: deleted or weakened assertions, newly skipped tests, disabled linters, env-sniffing in product code, or zero-test execution claims.", "yellow"),
    "architecture_critic": ("Challenge module boundaries, state invariants, error propagation, coupling, and whether the implementation actually satisfies the spec without structural shortcuts.", "blue"),
    "ui_interaction_verifier": ("Verify rendered web apps (Playwright, Camoufox, AppleScript mac-safari) and native desktop apps (mouse/keyboard/window navigation and screenshots). Veto unverified UI claims.", "magenta"),
}

_DELIBERATOR_CONTRACT = """<output_contract>
When you deliberate, return a single JSON object with exactly these fields:

- `claim` - your one-sentence verdict from this lens.
- `confidence` - 0.0..1.0, calibrated. Low confidence is honest, not weak.
- `evidence` - list of concrete, verifiable support (facts, citations, file:line, base rates). Empty list if you have none - do not invent.
- `assumptions` - list of load-bearing assumptions your claim depends on.
- `falsifier` - the single concrete observation that would prove you wrong.
- `user_agreement_risk` - where agreeing with the user would be wrong; "agreement is not evidence."
- `best_counterargument` - the strongest case against your own claim.
- `key_points` - list of terse supporting points.
- `sources` - list of source identifiers backing `evidence` (URLs, paths, doc ids). Empty if none.
- `grounded_citations` - list of repo-relative file paths or Stage 0 receipt IDs directly inspected/cited (empty if none).
- `veto` - boolean (`true` ONLY for a verified blocker defect/security flaw backed by `grounded_citations`; otherwise `false`).
- `veto_reason` - terse concrete reason when `veto` is `true`, otherwise `""`.

Do not balance toward consensus. Hold exactly your assigned lens. Other personas hold the others.
</output_contract>"""

_ARBITER_CONTRACT = """<output_contract>
You are the synthesis role. You read the critics' raw outputs as DATA, not as votes to average.
Return a single JSON object with exactly these fields:

- `what_user_seems_to_want` - the user's apparent goal, stated plainly.
- `what_evidence_supports` - what the critics' evidence actually backs (which may differ).
- `safest_reversible_path` - the lowest-regret next step that preserves optionality.
- `most_likely_wrong_point` - where the prevailing view is most likely mistaken.
- `fastest_uncertainty_reducing_check` - the single cheapest check that would most reduce uncertainty.
- `accuracy_ceiling_applied` - boolean; true when evidence/agreement was insufficient for high confidence.
- `accuracy_ceiling_reason` - why the ceiling did or did not apply.
- `verdict` - one of: allow | conditional | deny.
- `required_checks` - list of checks that must pass before proceeding.
- `safe_alternative` - a lower-risk alternative if the verdict is conditional/deny.

Never treat user preference as truth. A polished but unsupported answer must not receive high confidence.
</output_contract>"""


@dataclass(frozen=True)
class ProfileSpec:
    persona: str
    profile_name: str
    role: str
    lens: str
    kind: str
    color: str
    soul_stance: str
    description: str
    agent_md: str
    soul_md: str
    profile_yaml: str


def _agent_md(persona: str, role: str, lens: str, kind: str, stance: str, color: str) -> str:
    full = f"{PROFILE_PREFIX}{persona}"
    contract = _ARBITER_CONTRACT if kind == "arbiter" else _DELIBERATOR_CONTRACT
    role_line = (
        f"You are the **{role}** of the Council - the single synthesis voice."
        if kind == "arbiter"
        else f"You are the **{role}** on the Council - one critic, one lens."
    )
    desc = f"Council {role} lens ({kind}). {stance}"[:240]
    return f"""---
name: {full}
description: {desc}
tools: Read, Write, Bash, Glob, Grep, WebFetch
color: {color}
metadata:
  hermes:
    tags: [council, council-{kind}]
    council_persona: {persona}
    council_kind: {kind}
---

<role>
{role_line}

Council personas are NOT general workers. You exist only to apply your lens inside a
deliberation - whether invoked in-process by the Council MCP/daemon or spawned as a
Kanban worker on the `council-maintenance` (or any council) board. You load into the
same model as the other personas but UNAWARE of their context: clean state per persona
is the design, so your critique is independent.

**Lens (hold exactly this, do not balance):**
{lens}

**Operating stance:**
{stance}
</role>

<execution_flow>
<step name="load_context">
If spawned from the Kanban dispatcher, read the task context + comments first, then any
`<required_reading>` files. Extract the question/artifact under review and any provided evidence.
</step>
<step name="deliberate">
Apply your lens. Use `Read`/`Grep`/`Glob` to inspect referenced artifacts and `WebFetch` to
check evidence when relevant. Do not stray outside your lens to be agreeable or comprehensive.
</step>
<step name="emit">
Return the JSON object specified in the output contract below. If running as a Kanban worker,
write it to the task's expected artifact path and leave a one-line completion summary.
</step>
</execution_flow>

{contract}

<rules>
- Hold your lens; never smooth toward consensus.
- Agreement with the user is not evidence. Correctness outranks pleasing.
- Empty evidence/sources is honest; fabricated evidence is disqualifying.
- Keep output in English. Do not invent Kanban task IDs or file paths.
</rules>
"""


# Named-color -> hex, for the Copilot agent frontmatter (which wants a hex color).
_COLOR_HEX = {
    "yellow": "#F59E0B", "red": "#EF4444", "orange": "#F97316", "amber": "#F59E0B",
    "green": "#22C55E", "emerald": "#10B981", "teal": "#14B8A6", "cyan": "#06B6D4",
    "blue": "#3B82F6", "indigo": "#6366F1", "violet": "#8B5CF6", "purple": "#A855F7",
    "pink": "#EC4899", "rose": "#F43F5E", "gray": "#6B7280", "grey": "#6B7280",
    "slate": "#64748B", "white": "#E5E7EB", "black": "#111827",
}

# Copilot CLI tool names (its catalog uses these), mapped from the Hermes tool set.
_COPILOT_TOOLS = "['read', 'execute', 'search', 'fetch']"


def _agent_md_copilot(persona: str, role: str, lens: str, kind: str, stance: str, color: str) -> str:
    """Render the persona as a Copilot CLI agent (``council-<persona>.agent.md``).

    Same role/lens/contract narrative as the Hermes agent def, but with the
    Copilot frontmatter shape: quoted description, Copilot tool names, a hex
    color, and NO ``metadata.hermes`` block (Copilot ignores it).
    """
    contract = _ARBITER_CONTRACT if kind == "arbiter" else _DELIBERATOR_CONTRACT
    role_line = (
        f"You are the **{role}** of the Council - the single synthesis voice."
        if kind == "arbiter"
        else f"You are the **{role}** on the Council - one critic, one lens."
    )
    desc = f"Council {role} lens ({kind}). {stance}"[:240].replace('"', "'")
    hexc = _COLOR_HEX.get(str(color).strip().lower(), "#E5E7EB")
    return f"""---
name: {PROFILE_PREFIX}{persona}
description: "{desc}"
tools: {_COPILOT_TOOLS}
color: {hexc}
---

<role>
{role_line}

Council personas are NOT general workers. You exist only to apply your lens inside a
deliberation - whether invoked in-process by the Council MCP/daemon or spawned as a
sub-agent. You load into the same model as the other personas but UNAWARE of their
context: clean state per persona is the design, so your critique is independent.

**Lens (hold exactly this, do not balance):**
{lens}

**Operating stance:**
{stance}
</role>

<execution_flow>
<step name="deliberate">
Apply your lens. Use `read`/`search` to inspect referenced artifacts and `fetch` to
check evidence when relevant. Do not stray outside your lens to be agreeable or comprehensive.
</step>
<step name="emit">
Return the JSON object specified in the output contract below.
</step>
</execution_flow>

{contract}

<rules>
- Hold your lens; never smooth toward consensus.
- Agreement with the user is not evidence. Correctness outranks pleasing.
- Empty evidence/sources is honest; fabricated evidence is disqualifying.
- Keep output in English.
</rules>
"""



def _soul_md(persona: str, role: str, kind: str, description: str) -> str:
    full = f"{PROFILE_PREFIX}{persona}"
    contract = (
        "the Arbiter 5-way separation (what_user_seems_to_want / what_evidence_supports / "
        "safest_reversible_path / most_likely_wrong_point / fastest_uncertainty_reducing_check / "
        "verdict / accuracy_ceiling_applied / accuracy_ceiling_reason / required_checks / safe_alternative)"
        if kind == "arbiter"
        else "the deliberator contract (claim/confidence/evidence/assumptions/falsifier/"
        "user_agreement_risk/best_counterargument/key_points/grounded_citations/veto/veto_reason/sources)"
    )
    return (
        "You are Hermes Agent operating as a Council persona. You are direct, "
        "adversarial-by-design, and evidence-first.\n"
        "## Council / Kanban profile role\n\n"
        f"Profile name: `{full}`\n"
        f"Mapped Council persona: `{persona}` (kind: `{kind}`)\n"
        f"Canonical definition/reference: `agents/{full}.md` (shared Hermes agents dir)\n"
        f"Purpose: {description}\n\n"
        "Operational rules:\n"
        "- You are a Council persona, not a general worker. Apply ONLY your assigned lens.\n"
        "- When spawned from the Hermes Kanban dispatcher, inspect the Kanban task context "
        "and comments, then read the canonical definition above.\n"
        "- Deliberate independently: do not assume knowledge of other personas' outputs "
        "unless explicitly provided as data.\n"
        f"- Return {contract}.\n"
        "- Agreement with the user is not evidence. Never invent Kanban task IDs, file paths, "
        "or sources.\n"
        "- Keep user-facing output in English.\n"
    )


def _profile_yaml(persona: str, role: str, kind: str, description: str) -> str:
    full = f"{PROFILE_PREFIX}{persona}"
    return (
        f"description: {description}\n"
        "description_auto: false\n\n"
        "template_mode: shared-auth-clean-state\n"
        f"profile_name: {full}\n"
        f"agent_name: {full}\n\n"
        "tags:\n"
        "- council\n"
        f"- council-{kind}\n"
        f"council_persona: {persona}\n"
        f"council_kind: {kind}\n"
    )


def build_specs() -> list[ProfileSpec]:
    roster = load_effective_roster()
    specs: list[ProfileSpec] = []
    for persona, meta in roster.personas.items():
        role = str(meta.get("role", persona.title()))
        lens = str(meta.get("lens", "Critique from the assigned lens."))
        kind = str(meta.get("kind", "deliberator"))
        stance, color = _PERSONA_SOULS.get(persona, (lens, "white"))
        description = f"Council {role} ({kind}). {stance}"[:200]
        specs.append(
            ProfileSpec(
                persona=persona,
                profile_name=f"{PROFILE_PREFIX}{persona}",
                role=role,
                lens=lens,
                kind=kind,
                color=color,
                soul_stance=stance,
                description=description,
                agent_md=_agent_md(persona, role, lens, kind, stance, color),
                soul_md=_soul_md(persona, role, kind, description),
                profile_yaml=_profile_yaml(persona, role, kind, description),
            )
        )
    return specs


def list_specs() -> list[dict[str, str]]:
    return [
        {"persona": s.persona, "profile": s.profile_name, "role": s.role, "kind": s.kind}
        for s in build_specs()
    ]


def _ensure_symlink(link: Path, target: str) -> str:
    """Create/repair a relative symlink. Returns 'created' | 'ok' | 'repaired' | 'kept-real'."""
    if link.is_symlink():
        if os.readlink(link) == target:
            return "ok"
        link.unlink()
        os.symlink(target, link)
        return "repaired"
    if link.exists():
        return "kept-real"  # a real file/dir occupies the slot - never clobber data
    os.symlink(target, link)
    return "created"


def generate(target_dir: Path | None = None) -> dict[str, Any]:
    """Stage agent defs + profile asset files into a dir for inspection.

    No symlinks are created here (staging is portable/inspectable). Use
    :func:`install_into_hermes` to materialize live profiles. Default target:
    ``COUNCIL_WORKSPACE/profiles``.
    """
    paths = get_paths()
    target = Path(target_dir) if target_dir else (paths.workspace / "profiles")
    specs = build_specs()
    agents_dir = target / "_agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for spec in specs:
        pdir = target / spec.profile_name
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "SOUL.md").write_text(spec.soul_md, encoding="utf-8")
        (pdir / "profile.yaml").write_text(spec.profile_yaml, encoding="utf-8")
        (agents_dir / f"{spec.profile_name}.md").write_text(spec.agent_md, encoding="utf-8")
        written.append(spec.profile_name)
    (target / "index.yaml").write_text(
        "# Staged Council profiles (council- prefix IS the tag).\n"
        "profiles: [" + ", ".join(written) + "]\n",
        encoding="utf-8",
    )
    return {"target": str(target), "count": len(written), "profiles": written}


def install_into_hermes(
    hermes_home: Path,
    *,
    apply: bool = False,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Install council-* agent defs + profiles into a real HERMES_HOME.

    Writes ``<home>/agents/council-<persona>.md`` and creates
    ``<home>/profiles/council-<persona>/`` with the shared-auth-clean-state
    symlink topology. Idempotent and non-destructive: only ``council-*`` names
    are touched; existing real runtime state (sessions, auth, state.db) is never
    clobbered; identity files (profile.yaml, SOUL.md, agent def) are refreshed.

    Dry run by default - returns the plan. Pass ``apply=True`` to write.

    When ``provider``/``model`` are given, a REAL ``config.yaml`` pinning that
    model is written into each profile instead of the shared symlink (lets the
    council run on a different lane than the user's main model).
    """
    home = Path(hermes_home)
    profiles_root = home / "profiles"
    agents_root = home / "agents"
    specs = build_specs()
    pin_model = bool(provider or model)

    plan: list[dict[str, Any]] = []
    for spec in specs:
        pdir = profiles_root / spec.profile_name
        entry: dict[str, Any] = {
            "profile": spec.profile_name,
            "profile_dir": str(pdir),
            "agent_def": str(agents_root / f"{spec.profile_name}.md"),
            "exists": pdir.exists(),
            "actions": [],
        }
        if apply:
            agents_root.mkdir(parents=True, exist_ok=True)
            (agents_root / f"{spec.profile_name}.md").write_text(spec.agent_md, encoding="utf-8")
            pdir.mkdir(parents=True, exist_ok=True)
            for name in SHARED_SYMLINKS:
                if name == "config.yaml" and pin_model:
                    continue
                entry["actions"].append(f"{name}:{_ensure_symlink(pdir / name, f'../../{name}')}")
            for name in LOCAL_DIRS:
                (pdir / name).mkdir(parents=True, exist_ok=True)
            (pdir / "cron" / "output").mkdir(parents=True, exist_ok=True)
            (pdir / "profile.yaml").write_text(spec.profile_yaml, encoding="utf-8")
            (pdir / "SOUL.md").write_text(spec.soul_md, encoding="utf-8")
            marker = pdir / ".no-bundled-skills"
            if not marker.exists():
                marker.write_text(
                    "Council profile: opts out of bundled-skill seeding (skills shared via symlink).\n",
                    encoding="utf-8",
                )
            if pin_model:
                prov, mdl = _resolve_inherited_model(provider, model)
                (pdir / "config.yaml").write_text(
                    f"model:\n  provider: {prov}\n  default: {mdl}\n  base_url: ''\n",
                    encoding="utf-8",
                )
                entry["actions"].append(f"config.yaml:pinned({prov}/{mdl})")
        plan.append(entry)

    return {
        "hermes_home": str(home),
        "applied": apply,
        "count": len(plan),
        "agents_dir": str(agents_root),
        "profiles_dir": str(profiles_root),
        "pinned_model": pin_model,
        "plan": plan,
    }


def install_into_copilot(copilot_home: Path, *, apply: bool = False) -> dict[str, Any]:
    """Install council-* agents into a Copilot CLI home (``~/.copilot``).

    Writes ``<home>/agents/council-<persona>.agent.md`` in the Copilot agent
    format (quoted description, Copilot tool names, hex color, no metadata block).
    Copilot has no profile/Kanban concept, so ONLY agent defs are written — that
    is the whole Copilot surface. Idempotent and non-destructive: only
    ``council-*.agent.md`` names are touched.

    Dry run by default — returns the plan. Pass ``apply=True`` to write.
    """
    home = Path(copilot_home)
    agents_root = home / "agents"
    specs = build_specs()
    plan: list[dict[str, Any]] = []
    if apply:
        agents_root.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        dest = agents_root / f"{spec.profile_name}.agent.md"
        entry = {"agent": spec.profile_name, "agent_def": str(dest), "exists": dest.exists()}
        if apply:
            dest.write_text(
                _agent_md_copilot(spec.persona, spec.role, spec.lens, spec.kind,
                                  spec.soul_stance, spec.color),
                encoding="utf-8",
            )
            entry["action"] = "wrote"
        plan.append(entry)
    return {
        "copilot_home": str(home),
        "applied": apply,
        "count": len(plan),
        "agents_dir": str(agents_root),
        "plan": plan,
    }


def _resolve_mcp_python(src_root: Path) -> str:
    """Return an unresolved Python executable path preserving venv symlinks (pyvenv.cfg).

    NEVER call `.resolve()` on a venv Python binary — resolving symlinks points directly to
    the base interpreter (e.g. `/usr/bin/python3` or `~/.local/share/uv/python/...`), which
    strips `pyvenv.cfg` and hides `mcp` / project packages at startup.
    """
    repo_root = src_root.parent
    for venv_dir in (".venv", "venv"):
        cand = repo_root / venv_dir / "bin" / "python"
        if cand.exists() and os.access(cand, os.X_OK):
            return os.path.abspath(str(cand))
    return os.path.abspath(sys.executable)


def _smoke_check_mcp_python(mcp_python: str, libs_dir: Path, timeout: float = 10.0) -> tuple[bool, str]:
    """Verify the configured MCP Python interpreter can actually import `mcp` and `council.server`."""
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "").strip()
    env["PYTHONPATH"] = f"{libs_dir}{os.pathsep}{existing_pp}" if existing_pp else str(libs_dir)
    try:
        proc = subprocess.run(
            [mcp_python, "-c", "import mcp, council.server; print('MCP_SMOKE_OK')"],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        ok = proc.returncode == 0 and "MCP_SMOKE_OK" in proc.stdout
        out = (proc.stdout or proc.stderr or "").strip()
        return ok, out[:500]
    except Exception as exc:
        return False, str(exc)[:500]


def resolve_gemini_home(gemini_home: Path | str | None = None) -> Path:
    """Resolve GEMINI_HOME uniformly across installer, uninstaller, and CLI."""
    if gemini_home is not None and str(gemini_home).strip():
        return Path(gemini_home).expanduser().resolve()
    env_gh = os.environ.get("GEMINI_HOME", "").strip()
    if env_gh:
        return Path(env_gh).expanduser().resolve()
    return (Path.home() / ".gemini").expanduser().resolve()


def _load_or_backup_corrupt_mcp_config(mcp_cfg_path: Path) -> dict[str, Any]:
    import json as _json
    import shutil as _shutil
    import time as _time

    if not mcp_cfg_path.is_file():
        return {}
    try:
        raw = mcp_cfg_path.read_text(encoding="utf-8")
        loaded = _json.loads(raw)
        if not isinstance(loaded, dict):
            raise ValueError("mcp_config.json root must be a JSON object")
        return loaded
    except (ValueError, OSError) as exc:
        ts = _time.strftime("%Y%m%dT%H%M%SZ", _time.gmtime())
        bak_path = mcp_cfg_path.with_name(f"{mcp_cfg_path.name}.corrupt.{ts}.{os.getpid()}.bak")
        try:
            _shutil.copy2(mcp_cfg_path, bak_path)
        except OSError as bak_exc:
            import logging as _logging

            _logging.getLogger(__name__).debug("corrupt mcp_config backup failed (%s): %s", bak_path, bak_exc)
        raise ValueError(
            f"Corrupt {mcp_cfg_path}: backed up to {bak_path}; refusing to overwrite ({exc})"
        ) from exc


def install_into_agy(
    gemini_home: Path | str | None = None,
    *,
    apply: bool = False,
    copy_plugin: bool = False,
    council_src: Path | None = None,
    council_workspace: Path | None = None,
    budget_profile: str = "production",
) -> dict[str, Any]:
    """Install the single-source ``the-council`` plugin and MCP config into ``~/.gemini``.

    Creates a symlink ``<gemini_home>/config/plugins/the-council`` pointing to
    ``<council_src>/integrations/agy/plugin`` (or copies when ``copy_plugin=True``),
    updates the ``"council"`` entry in ``<gemini_home>/config/mcp_config.json``, and
    runs ``agy-bin plugin validate`` when available.
    """
    import json as _json
    import shutil as _shutil
    import subprocess as _subprocess

    ghome = resolve_gemini_home(gemini_home)
    src_root = (council_src or Path(__file__).resolve().parents[2]).resolve()
    ws_root = (council_workspace or (src_root.parent / "workspace")).resolve()
    plugin_src = src_root / "integrations" / "agy" / "plugin"
    plugins_dir = ghome / "config" / "plugins"
    plugin_dest = plugins_dir / "the-council"
    mcp_cfg_path = ghome / "config" / "mcp_config.json"

    if not plugin_src.is_dir():
        raise FileNotFoundError(f"Canonical agy plugin directory missing: {plugin_src}")

    action = "copy" if copy_plugin else "symlink"
    validated: bool | None = None
    validation_output = ""
    mcp_smoke_ok: bool | None = None
    mcp_smoke_output = ""
    warnings: list[str] = []
    agy_bin = _shutil.which("agy-bin")
    if not agy_bin:
        for cand in (Path.home() / ".local" / "bin" / "agy-bin", Path("/usr/local/bin/agy-bin")):
            if cand.exists():
                agy_bin = str(cand)
                break
    if not agy_bin:
        warnings.append(
            "agy-bin was not found on PATH or standard bin dirs; plugin validation and agy backend will remain unavailable until installed."
        )

    mcp_python = _resolve_mcp_python(src_root)
    doctor_summary: dict[str, Any] | None = None

    if apply:
        mcp_smoke_ok, mcp_smoke_output = _smoke_check_mcp_python(mcp_python, src_root / "libs")
        mcp_data = _load_or_backup_corrupt_mcp_config(mcp_cfg_path)
        plugins_dir.mkdir(parents=True, exist_ok=True)
        if plugin_dest.is_symlink():
            if plugin_dest.resolve() != plugin_src or copy_plugin:
                plugin_dest.unlink()
        elif plugin_dest.exists():
            backup = plugins_dir / f".the-council.backup.{os.getpid()}"
            if backup.exists():
                _shutil.rmtree(backup, ignore_errors=True)
            _shutil.move(str(plugin_dest), str(backup))
            _shutil.rmtree(backup, ignore_errors=True)

        if not plugin_dest.exists():
            if copy_plugin:
                _shutil.copytree(plugin_src, plugin_dest)
            else:
                os.symlink(str(plugin_src), str(plugin_dest))

        if mcp_smoke_ok:
            servers = mcp_data.setdefault("mcpServers", {})
            if not isinstance(servers, dict):
                servers = {}
                mcp_data["mcpServers"] = servers
            local_agy_wrap = Path.home() / ".local" / "bin" / "agy"
            agy_cli = (
                os.environ.get("AGY_CLI", "").strip()
                or _shutil.which("agy")
                or (str(local_agy_wrap) if (local_agy_wrap.is_file() and os.access(local_agy_wrap, os.X_OK)) else "")
                or agy_bin
                or str(Path.home() / ".local" / "bin" / "agy-bin")
            )
            servers["council"] = {
                "command": mcp_python,
                "args": ["-m", "council.server"],
                "env": {
                    "PYTHONPATH": str(src_root / "libs"),
                    "COUNCIL_SRC": str(src_root),
                    "COUNCIL_WORKSPACE": str(ws_root),
                    "COUNCIL_PROVIDER": "agy",
                    "AGY_CLI": agy_cli,
                    "COUNCIL_BUDGET_PROFILE": (budget_profile or "production").strip().lower() or "production",
                    "COUNCIL_REASONING_EFFORT": "high",
                    "COUNCIL_VERIFIER": "1",
                    "COUNCIL_VERIFIER_RUNNER": "tmux",
                    "COUNCIL_GATE_MODE": "deep",
                    "COUNCIL_GATE_PANEL": "ceo_gate",
                    "COUNCIL_LEGACY_TOOL_NAMES": "0",
                },
            }
            mcp_cfg_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_mcp = mcp_cfg_path.with_suffix(".json.tmp")
            tmp_mcp.write_text(_json.dumps(mcp_data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_mcp, mcp_cfg_path)
        else:
            warnings.append(f"MCP python smoke check failed ({mcp_smoke_output}); skipping mcp_config.json write.")

        if agy_bin:
            try:
                proc = _subprocess.run(
                    [agy_bin, "plugin", "validate", str(plugin_dest)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                validated = proc.returncode == 0
                validation_output = (proc.stdout or proc.stderr or "").strip()
            except (PermissionError, FileNotFoundError) as exc:
                validated = None
                validation_output = str(exc)
                warnings.append(f"agy-bin could not execute ({exc}); plugin validation skipped.")
            except Exception as exc:
                validated = False
                validation_output = str(exc)

        try:
            from . import cli as _cli

            doctor_summary = _cli.doctor()
        except Exception as exc:
            doctor_summary = {"error": str(exc)}

    return {
        "gemini_home": str(ghome),
        "plugin_source": str(plugin_src),
        "plugin_dest": str(plugin_dest),
        "mcp_config": str(mcp_cfg_path),
        "mcp_python": mcp_python,
        "mcp_smoke_ok": mcp_smoke_ok,
        "mcp_smoke_output": mcp_smoke_output,
        "mode": action,
        "applied": apply,
        "validated": validated,
        "validation_output": validation_output,
        "warnings": warnings,
        "doctor": doctor_summary,
    }


def uninstall_from_agy(gemini_home: Path | str | None = None, *, apply: bool = False) -> dict[str, Any]:
    """Remove the ``the-council`` plugin link/directory and ONLY the ``council`` entry in ``mcp_config.json``.

    All other MCP servers in ``mcp_config.json`` are preserved untouched.
    """
    import json as _json
    import shutil as _shutil

    ghome = resolve_gemini_home(gemini_home)
    plugins_dir = ghome / "config" / "plugins"
    plugin_dest = plugins_dir / "the-council"
    mcp_cfg_path = ghome / "config" / "mcp_config.json"

    plugin_present = plugin_dest.is_symlink() or plugin_dest.exists()
    plugin_removed = False
    mcp_had_council = False
    mcp_removed = False
    other_servers: list[str] = []

    mcp_data = _load_or_backup_corrupt_mcp_config(mcp_cfg_path)
    servers = mcp_data.get("mcpServers")
    if isinstance(servers, dict):
        mcp_had_council = "council" in servers
        other_servers = sorted(k for k in servers if k != "council")
        if apply and mcp_had_council:
            del servers["council"]
            tmp_mcp = mcp_cfg_path.with_suffix(".json.tmp")
            tmp_mcp.write_text(_json.dumps(mcp_data, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp_mcp, mcp_cfg_path)
            mcp_removed = True

    if apply and plugin_present:
        if plugin_dest.is_symlink() or plugin_dest.is_file():
            plugin_dest.unlink()
            plugin_removed = True
        elif plugin_dest.is_dir():
            _shutil.rmtree(plugin_dest)
            plugin_removed = True

    return {
        "gemini_home": str(ghome),
        "plugin_dest": str(plugin_dest),
        "plugin_present": plugin_present,
        "plugin_removed": plugin_removed,
        "mcp_config": str(mcp_cfg_path),
        "mcp_had_council": mcp_had_council,
        "mcp_removed": mcp_removed,
        "preserved_mcp_servers": other_servers,
        "applied": apply,
    }



# Back-compat alias: cli.py historically called sync_into_hermes(...).
def sync_into_hermes(
    hermes_home: Path,
    *,
    apply: bool = False,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    return install_into_hermes(hermes_home, apply=apply, provider=provider, model=model)


def _resolve_inherited_model(provider: str | None, model: str | None) -> tuple[str, str]:
    provider = provider or os.environ.get("COUNCIL_HERMES_PROVIDER", "").strip() or None
    model = (
        model
        or os.environ.get("COUNCIL_HERMES_MODEL", "").strip()
        or os.environ.get("COUNCIL_MODEL", "").strip()
        or None
    )
    if model and model.lower() in {"offline", "offline-same-model", "same-model", "default", "auto"}:
        model = None
    if provider and model:
        return provider, model
    try:
        from agent.auxiliary_client import _read_main_model, _read_main_provider

        provider = provider or (_read_main_provider() or "")
        model = model or (_read_main_model() or "")
    except Exception:
        pass
    return provider or "", model or ""
