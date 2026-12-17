import asyncio
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest


REQUIRED_DELIBERATOR_KEYS = {
    "claim",
    "confidence",
    "evidence",
    "assumptions",
    "falsifier",
    "user_agreement_risk",
    "best_counterargument",
    "key_points",
    "sources",
}

REQUIRED_ARBITER_KEYS = {
    "what_user_seems_to_want",
    "what_evidence_supports",
    "safest_reversible_path",
    "most_likely_wrong_point",
    "fastest_uncertainty_reducing_check",
    "accuracy_ceiling_applied",
    "accuracy_ceiling_reason",
    "verdict",
    "required_checks",
    "safe_alternative",
}


def write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def sha_tree(root: Path) -> dict[str, str]:
    digest: dict[str, str] = {}
    if not root.exists():
        return digest
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if rel.startswith(".git/"):
            continue
        digest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest


def seed_source(src: Path) -> None:
    write(src / "defaults/config/config.yaml", """
version: 1
provider: offline
model: same-model
mode: standard
audit_dir: audit
""".lstrip())
    write(src / "defaults/personas/persona-roster.yaml", """
personas:
  advocate:
    role: Advocate
    lens: Argue the strongest useful case for the proposal.
    kind: deliberator
  skeptic:
    role: Skeptic
    lens: Find falsifiers, hidden assumptions, and weak evidence.
    kind: deliberator
  oracle:
    role: Oracle
    lens: Ground the discussion in evidence and uncertainty.
    kind: deliberator
  contrarian:
    role: Contrarian
    lens: Explore unpopular or non-obvious alternatives.
    kind: deliberator
  arbiter:
    role: Arbiter
    lens: Synthesize without sycophancy.
    kind: arbiter
""".lstrip())
    write(src / "defaults/panels/panels.yaml", """
panels:
  truth:
    deliberators: [skeptic, oracle, advocate]
    arbiter: arbiter
  fast:
    deliberators: [skeptic]
    arbiter: arbiter
  deep:
    deliberators: [skeptic, oracle, advocate, contrarian]
    arbiter: arbiter
    second_pass: true
modes:
  standard: truth
  fast: fast
  deep: deep
""".lstrip())
    write(src / "defaults/profiles/index.yaml", """
profiles:
  default:
    provider: offline
    model: same-model
""".lstrip())
    write(src / ".custom", "*: replace\n")


@pytest.fixture()
def roots(tmp_path, monkeypatch):
    src = tmp_path / "src"
    workspace = tmp_path / "workspace"
    seed_source(src)
    monkeypatch.setenv("COUNCIL_SRC", str(src))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(workspace))
    monkeypatch.delenv("COUNCIL_CONFIG", raising=False)
    monkeypatch.delenv("COUNCIL_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return src, workspace


def test_bootstrap_creates_workspace_config_from_source_without_mutating_source(roots):
    from council.config import load_config
    from council.paths import bootstrap_config, get_paths

    src, workspace = roots
    before = sha_tree(src)

    active = bootstrap_config()
    cfg = load_config()

    assert active == workspace / "config/config.yaml"
    assert active.exists()
    assert cfg["provider"] == "offline"
    assert cfg["audit_dir"] == str(workspace / "audit")
    assert get_paths().audit_dir == workspace / "audit"
    assert sha_tree(src) == before


def test_explicit_missing_council_config_is_error_and_no_surprise_workspace_file(roots, monkeypatch):
    from council.paths import bootstrap_config

    _src, workspace = roots
    missing = workspace / "missing.yaml"
    monkeypatch.setenv("COUNCIL_CONFIG", str(missing))

    with pytest.raises(FileNotFoundError, match="COUNCIL_CONFIG"):
        bootstrap_config()

    assert not (workspace / "config/config.yaml").exists()


def test_legacy_config_is_copied_once_and_left_untouched(roots):
    from council.paths import bootstrap_config

    _src, workspace = roots
    legacy = Path(os.environ["HOME"]) / ".council/config.yaml"
    write(legacy, "provider: offline\nmodel: legacy-model\n")
    legacy_hash = hashlib.sha256(legacy.read_bytes()).hexdigest()

    active = bootstrap_config()

    assert active == workspace / "config/config.yaml"
    assert active.read_text(encoding="utf-8") == legacy.read_text(encoding="utf-8")
    assert hashlib.sha256(legacy.read_bytes()).hexdigest() == legacy_hash


def test_custom_policy_replace_append_prepend_and_forced_override_diagnostics(roots):
    from council.resources import load_effective_resource, resolve_resource_report

    src, workspace = roots
    write(src / "defaults/notes/base.txt", "source\n")
    write(workspace / "notes/base.txt", "workspace\n")

    assert load_effective_resource("notes/base.txt") == "workspace\n"

    write(workspace / ".custom", "*: replace\nnotes/base.txt: append\n")
    assert load_effective_resource("notes/base.txt") == "source\n\n--- workspace overlay: notes/base.txt ---\nworkspace\n"

    write(workspace / ".custom", "*: replace\nnotes/base.txt: prepend\n")
    assert load_effective_resource("notes/base.txt") == "workspace\n\n--- source default: notes/base.txt ---\nsource\n"

    write(src / ".custom", "*: replace\nforce notes/base.txt: replace when=workspace_schema<2.0 reason=\"incompatible schema\"\n")
    write(workspace / ".custom", "*: replace\nnotes/base.txt: append\n")
    report = resolve_resource_report("notes/base.txt", workspace_schema="1.0", source_version="2.0")

    assert report.mode == "replace"
    assert report.forced is True
    assert "incompatible schema" in report.warnings[0]
    assert load_effective_resource("notes/base.txt", workspace_schema="1.0") == "workspace\n"


def test_effective_roster_and_panels_are_bounded_even_with_many_workspace_personas(roots):
    from council.personas import load_effective_panels, load_effective_roster, select_panel

    _src, workspace = roots
    extra = [
        f"  custom_{i}:\n    role: Custom {i}\n    lens: Extra lens {i}.\n    kind: deliberator"
        for i in range(20)
    ]
    write(workspace / ".custom", "*: replace\npersonas/persona-roster.yaml: append\npanels/panels.yaml: prepend\n")
    write(workspace / "personas/persona-roster.yaml", "personas:\n" + "\n".join(extra) + "\n")
    write(workspace / "panels/panels.yaml", "panels:\n  custom_panel:\n    deliberators: [custom_1, skeptic]\n    arbiter: arbiter\n")

    roster = load_effective_roster()
    panels = load_effective_panels()
    standard = select_panel(mode="standard", roster=roster, panels=panels)
    fast = select_panel(mode="fast", roster=roster, panels=panels)
    explicit = select_panel(mode="standard", personas=["custom_1", "custom_2"], roster=roster, panels=panels)

    assert "custom_19" in roster.personas
    assert standard.name == "truth"
    assert standard.deliberators == ["skeptic", "oracle", "advocate"]
    assert len(standard.deliberators) < len(roster.personas)
    assert fast.deliberators == ["skeptic"]
    assert explicit.deliberators == ["custom_1", "custom_2"]


def test_offline_same_model_council_enforces_deliberator_and_arbiter_contracts(roots, monkeypatch):
    from council.deliberation import run_council

    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "same-model")

    result = run_council("Should we ship without tests?", mode="standard", evidence_search=False)

    assert result["meta"]["provider"] == "offline"
    assert result["meta"]["model"] == "same-model"
    assert result["meta"]["panel"] == "truth"
    assert len(result["deliberations"]) == 3
    assert {d["persona"] for d in result["deliberations"]} == {"skeptic", "oracle", "advocate"}
    assert {d["model"] for d in result["deliberations"]} == {"same-model"}
    for item in result["deliberations"]:
        assert REQUIRED_DELIBERATOR_KEYS <= set(item)
        # Real parse path: offline emits schema-valid JSON, so it must parse.
        assert item["parse_ok"] is True
        assert item["user_agreement_risk"].strip()
    # Anti-hollowness: distinct personas must NOT collapse to identical canned
    # output — claims and confidences vary by lens.
    claims = [d["claim"] for d in result["deliberations"]]
    assert len(set(claims)) == len(claims)
    assert len({d["confidence"] for d in result["deliberations"]}) >= 2
    assert REQUIRED_ARBITER_KEYS <= set(result["arbiter"])
    assert result["arbiter"]["accuracy_ceiling_applied"] is True


def test_council_invokes_configured_backend_for_each_deliberator_and_arbiter(roots, monkeypatch):
    import council.deliberation as deliberation
    from council.client import ModelResponse

    calls = []

    def fake_call(system, prompt, *, provider, model, max_tokens=1000):
        calls.append({"system": system, "prompt": prompt, "provider": provider, "model": model, "max_tokens": max_tokens})
        return ModelResponse(text=f"backend response {len(calls)}", tokens=7)

    monkeypatch.setenv("COUNCIL_PROVIDER", "codex-cli")
    monkeypatch.setenv("COUNCIL_MODEL", "gpt-5.3-codex")
    monkeypatch.setattr(deliberation, "call_model", fake_call)

    result = deliberation.run_council("Should this call the backend?", mode="standard", evidence_search=False, max_tokens=321)

    assert len(calls) == 4
    assert {c["provider"] for c in calls} == {"codex-cli"}
    assert {c["model"] for c in calls} == {"gpt-5.3-codex"}
    assert {c["max_tokens"] for c in calls} == {321}
    assert result["meta"]["backend_calls"] == 4


def test_codex_cli_command_is_noninteractive_ephemeral_and_not_git_trust_bound(monkeypatch):
    from council.client import _cli_command

    monkeypatch.setenv("CODEX_CLI", "/opt/codex/bin/codex")

    command = _cli_command("codex-cli", "gpt-5.3-codex", "prompt text")

    assert command[:2] == ["/opt/codex/bin/codex", "exec"]
    assert "--skip-git-repo-check" in command
    assert command[command.index("--sandbox") + 1] == "read-only"
    assert "--ephemeral" in command
    assert command[command.index("--model") + 1] == "gpt-5.3-codex"
    assert command[-1] == "prompt text"


def test_call_model_works_when_fastmcp_already_has_a_running_event_loop(monkeypatch):
    from council.client import call_model

    async def invoke():
        return call_model("system", "prompt", provider="offline", model="same-model")

    result = asyncio.run(invoke())

    assert result.text.startswith("OFFLINE[same-model]")


def test_cli_backend_subprocess_never_inherits_mcp_stdio(monkeypatch):
    import council.client as client

    captured = {}

    class FakeStream:
        def __init__(self, chunks: list[bytes]):
            self._chunks = list(chunks)

        async def read(self, _n: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

    class DummyProc:
        # Hardened cli_call streams stdout/stderr via _pump, writes a running
        # marker keyed on proc.pid, and awaits proc.wait(); emulate that
        # interface (the old communicate()-only mock predated the rewrite).
        pid = 4242
        returncode = 0

        def __init__(self):
            self.stdout = FakeStream([b"backend ok"])
            self.stderr = FakeStream([])

        async def wait(self) -> int:
            return self.returncode

        def kill(self) -> None:  # pragma: no cover - timeout path only
            pass

    async def fake_create_subprocess_exec(*command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return DummyProc()

    monkeypatch.setattr(client.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(client.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    result = asyncio.run(client.cli_call("system", "prompt", provider="codex-cli", model="gpt-5.3-codex"))

    assert result.text == "backend ok"
    assert captured["kwargs"]["stdin"] is asyncio.subprocess.DEVNULL
    assert captured["kwargs"]["stdout"] is asyncio.subprocess.PIPE
    assert captured["kwargs"]["stderr"] is asyncio.subprocess.PIPE


def test_evidence_search_does_not_fabricate_sources_or_lift_accuracy_ceiling(roots, monkeypatch):
    from council.deliberation import run_council

    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    result = run_council("Needs evidence", mode="fast", evidence_search=True)

    assert all(item["sources"] == [] for item in result["deliberations"])
    assert result["arbiter"]["accuracy_ceiling_applied"] is True
    # Ceiling is enforced because no critic attached verifiable sources — the
    # engine never fabricates evidence to lift confidence.
    reason = result["arbiter"]["accuracy_ceiling_reason"].lower()
    assert "source" in reason or "evidence" in reason
    assert result["confidence"] <= result["arbiter"]["confidence_cap"]


def test_gate_risk_levels_fail_safe(roots):
    from council.deliberation import gate

    assert gate("low-risk read", risk_level="low")["gate"] == "allow"
    assert gate("high-risk write", risk_level="HIGH")["gate"] == "conditional"
    assert gate("critical production mutation", risk_level="critical")["gate"] == "deny"
    assert gate("ambiguous", risk_level="mystery")["gate"] == "conditional"


def test_doctor_exposes_effective_resource_resolution(roots):
    from council.cli import doctor

    data = doctor()

    assert "resources" in data
    for key in ["personas/persona-roster.yaml", "panels/panels.yaml", "profiles/index.yaml"]:
        report = data["resources"][key]
        assert {"mode", "source_path", "workspace_path", "forced", "warnings"} <= set(report)


def test_forced_policy_specificity_prefers_more_specific_rule(roots):
    from council.resources import resolve_resource_report

    src, _workspace = roots
    write(src / ".custom", """
*: replace
force *: replace reason="global fallback"
force notes/base.txt: append reason="specific resource rule"
""".lstrip())

    report = resolve_resource_report("notes/base.txt")

    assert report.forced is True
    assert report.mode == "append"
    assert "specific resource rule" in report.warnings[0]


def test_source_tree_not_modified_by_bootstrap_or_offline_runtime(roots, monkeypatch):
    from council.deliberation import run_council
    from council.paths import bootstrap_config

    src, _workspace = roots
    before = sha_tree(src)
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    bootstrap_config()
    run_council("Boundary check", mode="fast", evidence_search=False)

    assert sha_tree(src) == before


def test_mcp_tool_contract_is_explicit_and_uses_council_schemas():
    from council.server import list_tool_schemas

    names = {tool["name"] for tool in list_tool_schemas()}

    assert {
        "council_query",
        "council_review_claim",
        "council_evaluate",
        "council_decision",
        "council_review_plan",
        "council_review_diff",
        "council_gate",
        "council_preflight",
    } <= names


def test_cli_help_and_doctor_do_not_require_package_install_or_write_source(roots):
    src, workspace = roots
    launcher = Path(os.environ.get("COUNCIL_REAL_LAUNCHER", Path(__file__).resolve().parents[1] / "bin/council"))
    if not launcher.exists():
        pytest.fail(f"launcher missing: {launcher}")
    before = sha_tree(src)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(src / "libs")
    env["TMPDIR"] = "/mnt/devvm/custom/tmp"

    help_run = subprocess.run([str(launcher), "--help"], env=env, text=True, capture_output=True, timeout=20)
    doctor_run = subprocess.run([str(launcher), "doctor", "--json"], env=env, text=True, capture_output=True, timeout=20)

    assert help_run.returncode == 0, help_run.stderr
    assert "Council" in help_run.stdout
    assert doctor_run.returncode == 0, doctor_run.stderr
    doctor = json.loads(doctor_run.stdout)
    assert doctor["paths"]["src"] == str(src)
    assert doctor["paths"]["workspace"] == str(workspace)
    assert doctor["source_write_check"] == "clean"
    assert sha_tree(src) == before
