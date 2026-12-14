"""Tests for the Council -> Hermes profile + agent-def installer."""

import os
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    monkeypatch.setenv("COUNCIL_SRC", str(SRC))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(workspace))
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.delenv("COUNCIL_CONFIG", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return workspace


def test_specs_cover_roster_with_council_prefix_and_tags(env):
    from council import profiles

    specs = profiles.build_specs()
    assert len(specs) >= 20
    for spec in specs:
        assert spec.profile_name.startswith("council-")
        assert "- council\n" in spec.profile_yaml
        assert f"council-{spec.kind}" in spec.profile_yaml
        # The agent def carries the canonical frontmatter + an output contract.
        assert spec.agent_md.startswith("---\nname: council-")
        assert "<output_contract>" in spec.agent_md
    names = {s.profile_name for s in specs}
    assert {"council-skeptic", "council-arbiter"} <= names


def test_install_into_copilot_writes_agent_md_format(env, tmp_path):
    from council import profiles

    chome = tmp_path / "copilot"
    res = profiles.install_into_copilot(chome, apply=True)
    assert res["count"] >= 20
    agents = list((chome / "agents").glob("*.agent.md"))
    assert len(agents) == res["count"]
    sample = agents[0].read_text(encoding="utf-8")
    # Copilot frontmatter shape (distinct from the Hermes agent def; read-only tools)
    assert "tools: ['read', 'execute', 'search', 'fetch']" in sample
    assert "color: #" in sample                 # hex color, not a named color
    assert "metadata:" not in sample            # no metadata.hermes block for copilot
    # de-branded persona identity, in lockstep with the parsing regex
    assert "on the Council" in sample or "of the Council" in sample
    assert "Hermes Council" not in sample


def test_install_into_copilot_dry_run_writes_nothing(env, tmp_path):
    from council import profiles

    chome = tmp_path / "copilot"
    res = profiles.install_into_copilot(chome, apply=False)
    assert res["applied"] is False
    assert not (chome / "agents").exists()      # dry run must not create files
    assert res["count"] >= 20                    # but still reports the plan


def test_arbiter_uses_synthesis_contract(env):
    from council import profiles

    specs = profiles.build_specs()
    arbiter = next(s for s in specs if s.persona == "arbiter")
    deliberator = next(s for s in specs if s.persona == "skeptic")
    assert "what_user_seems_to_want" in arbiter.agent_md
    assert "best_counterargument" in deliberator.agent_md
    assert "what_user_seems_to_want" not in deliberator.agent_md


def test_generate_stages_profiles_and_agent_defs(env):
    from council import profiles

    result = profiles.generate()
    target = Path(result["target"])
    assert result["count"] == len(profiles.build_specs())
    pdir = target / "council-skeptic"
    assert (pdir / "SOUL.md").exists()
    assert (pdir / "profile.yaml").exists()
    assert (target / "_agents" / "council-skeptic.md").exists()
    assert (target / "index.yaml").exists()


def test_install_dry_run_does_not_write(env, tmp_path):
    from council import profiles

    fake_home = tmp_path / "hermes_home"
    fake_home.mkdir()
    result = profiles.install_into_hermes(fake_home, apply=False)
    assert result["applied"] is False
    assert result["count"] >= 20
    assert not (fake_home / "profiles" / "council-skeptic").exists()
    assert not (fake_home / "agents" / "council-skeptic.md").exists()


def test_install_creates_symlink_topology_and_agent_defs(env, tmp_path):
    from council import profiles

    fake_home = tmp_path / "hermes_home"
    (fake_home / "profiles").mkdir(parents=True)
    for name in ("auth.json", "config.yaml", ".env"):
        (fake_home / name).write_text("shared", encoding="utf-8")
    (fake_home / "agents").mkdir()

    profiles.install_into_hermes(fake_home, apply=True)

    pdir = fake_home / "profiles" / "council-skeptic"
    assert (pdir / "SOUL.md").exists()
    assert (pdir / "profile.yaml").exists()
    assert (fake_home / "agents" / "council-skeptic.md").exists()
    assert (pdir / "auth.json").is_symlink()
    assert os.readlink(pdir / "auth.json") == "../../auth.json"
    assert (pdir / "config.yaml").is_symlink()
    assert (pdir / "sessions").is_dir() and not (pdir / "sessions").is_symlink()


def test_install_is_idempotent_and_nondestructive(env, tmp_path):
    from council import profiles

    fake_home = tmp_path / "hermes_home"
    (fake_home / "profiles").mkdir(parents=True)
    for name in ("auth.json", "config.yaml", ".env"):
        (fake_home / name).write_text("shared", encoding="utf-8")

    profiles.install_into_hermes(fake_home, apply=True)
    keep = fake_home / "profiles" / "council-skeptic" / "sessions" / "keep.txt"
    keep.write_text("mine", encoding="utf-8")

    result = profiles.install_into_hermes(fake_home, apply=True)
    actions = {a.split(":", 1)[1] for p in result["plan"] for a in p["actions"]}
    assert actions == {"ok"}
    assert keep.read_text() == "mine"


def test_install_only_touches_council_profiles(env, tmp_path):
    from council import profiles

    fake_home = tmp_path / "hermes_home"
    (fake_home / "profiles" / "myrealprofile").mkdir(parents=True)
    (fake_home / "profiles" / "myrealprofile" / "SOUL.md").write_text("mine", encoding="utf-8")

    profiles.install_into_hermes(fake_home, apply=True)

    assert (fake_home / "profiles" / "council-skeptic" / "SOUL.md").exists()
    assert (fake_home / "profiles" / "myrealprofile" / "SOUL.md").read_text() == "mine"


def test_install_pins_model_with_real_config(env, tmp_path):
    from council import profiles

    fake_home = tmp_path / "hermes_home"
    (fake_home / "profiles").mkdir(parents=True)
    for name in ("auth.json", ".env"):
        (fake_home / name).write_text("shared", encoding="utf-8")

    profiles.install_into_hermes(fake_home, apply=True, provider="copilot", model="claude-opus-4.7")

    cfg = fake_home / "profiles" / "council-skeptic" / "config.yaml"
    assert cfg.is_file() and not cfg.is_symlink()
    assert "claude-opus-4.7" in cfg.read_text()
