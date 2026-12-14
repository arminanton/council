"""Behavior tests for the real deliberation engine (offline, hermetic).

These guard against regression to the old "hollow" engine that returned
identical canned schema fields. They run against the SHIPPED src defaults
(24-persona roster, named panels) with the deterministic offline provider, so
they need no network and double as a coherence check on the defaults.
"""

import json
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
    monkeypatch.setenv("COUNCIL_MODEL", "same-model")
    monkeypatch.delenv("COUNCIL_CONFIG", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return workspace


def test_default_roster_and_panels_are_coherent(env):
    from council.personas import load_effective_panels, load_effective_roster

    roster = load_effective_roster()
    panels = load_effective_panels()
    # Every persona named in every panel must exist in the roster.
    for name, raw in panels.panels.items():
        for persona in list(raw.get("deliberators", [])) + [raw.get("arbiter", "arbiter")]:
            assert persona in roster.personas, f"panel {name} references unknown persona {persona}"
    # Presets must resolve to real panels.
    for preset, panel in panels.presets.items():
        assert panel in panels.panels, f"preset {preset} -> unknown panel {panel}"


def test_standard_mode_stays_bounded_with_large_roster(env):
    from council.deliberation import run_council

    result = run_council("Should we proceed?", mode="standard", evidence_search=False)
    # 30-persona roster, and standard must run the 7-person truth panel (>=6 floor).
    assert result["meta"]["panel"] == "truth"
    assert len(result["deliberations"]) == 7


def test_personas_produce_distinct_parsed_output_not_canned(env):
    from council.deliberation import run_council

    result = run_council("Ship the migration tonight?", mode="standard", evidence_search=False)
    claims = [d["claim"] for d in result["deliberations"]]
    confs = [d["confidence"] for d in result["deliberations"]]
    assert len(set(claims)) == len(claims), "claims collapsed to identical canned text"
    assert len(set(confs)) >= 2, "confidence is a constant (hollow engine)"
    assert all(d["parse_ok"] for d in result["deliberations"])


def test_accuracy_ceiling_caps_confidence_without_sources(env):
    from council.deliberation import run_council

    result = run_council("No sources available", mode="fast", evidence_search=False)
    assert result["arbiter"]["accuracy_ceiling_applied"] is True
    assert result["confidence"] <= result["arbiter"]["confidence_cap"]
    assert result["confidence"] <= 0.7


def test_deep_mode_runs_second_arbiter_pass(env):
    from council.deliberation import run_council

    result = run_council("Deep check", mode="deep", evidence_search=False)
    assert result["meta"]["second_pass"] is True
    # 7 deliberators + 2 arbiter passes == 9 backend calls (no peer review).
    assert result["meta"]["backend_calls"] == 9
    assert "first_pass_verdict" in result["arbiter"]


def test_peer_review_produces_valid_borda_ballots(env):
    from council.deliberation import run_council

    result = run_council("Rank the critics", mode="deep", peer_review=True, evidence_search=False)
    peer = result["peer_review"]
    assert peer["total_ballots"] == 7
    assert peer["valid_ballots"] == 7  # offline ranking is well-formed
    assert len(peer["aggregate_ranking"]) == 7
    assert result["meta"]["peer_review"] is True


def test_one_deliberator_failure_degrades_not_aborts(env, monkeypatch):
    import council.deliberation as deliberation
    from council.client import ModelResponse

    calls = {"n": 0}
    real = deliberation.call_model

    def flaky(system, prompt, *, provider, model, max_tokens=1000):
        calls["n"] += 1
        if calls["n"] == 1:  # first deliberator blows up
            raise RuntimeError("backend exploded")
        return real(system, prompt, provider="offline", model=model, max_tokens=max_tokens)

    monkeypatch.setattr(deliberation, "call_model", flaky)
    result = run_council_safe()
    assert result["meta"]["parse_health"]["deliberator_failures"] == 1
    assert any(d.get("error") for d in result["deliberations"])
    # The council still reaches a verdict from the survivors.
    assert result["verdict"]


def run_council_safe():
    from council.deliberation import run_council

    return run_council("Resilience check", mode="standard", evidence_search=False)


def test_all_deliberators_failing_raises(env, monkeypatch):
    import council.deliberation as deliberation

    def boom(system, prompt, *, provider, model, max_tokens=1000):
        raise RuntimeError("total outage")

    monkeypatch.setattr(deliberation, "call_model", boom)
    with pytest.raises(RuntimeError, match="All Council deliberators failed"):
        run_council_safe()


def test_preset_selects_named_panel(env):
    from council.personas import load_effective_panels, load_effective_roster, select_panel

    roster = load_effective_roster()
    panels = load_effective_panels()
    selection = select_panel(preset="adversarial", roster=roster, panels=panels)
    assert selection.name == "anti_sycophancy"
    assert "devil_advocate" in selection.deliberators
    # A panel name also works as a preset (forgiving resolution).
    assert select_panel(preset="architecture", roster=roster, panels=panels).name == "architecture"
    with pytest.raises(ValueError, match="Unknown Council preset"):
        select_panel(preset="does-not-exist", roster=roster, panels=panels)


# --- Unit tests for the sycophancy auditor (engine-enforced) ---------------


def test_sycophancy_flags_absent_counterargument_and_caps():
    from council.sycophancy import audit_sycophancy

    flagged = audit_sycophancy(
        [
            {"persona": "advocate", "confidence": 0.9, "best_counterargument": "", "falsifier": "x" * 30, "sources": [], "evidence": ["a"]},
        ]
    )
    assert flagged["overall"] >= flagged["threshold"]
    assert flagged["confidence_cap"] is not None


def test_sycophancy_passes_well_formed_panel():
    from council.sycophancy import audit_sycophancy

    ok = audit_sycophancy(
        [
            {
                "persona": "skeptic",
                "confidence": 0.55,
                "best_counterargument": "A strong, specific contrary case exists here.",
                "falsifier": "A concrete contradicting observation would falsify this.",
                "sources": ["doc"],
                "evidence": ["e1", "e2"],
            }
        ]
    )
    assert ok["overall"] < ok["threshold"]
    assert ok["confidence_cap"] is None
    assert ok["forced_redeliberation"] is False


# --- Unit tests for JSON extraction/coercion --------------------------------


def test_extract_json_handles_fences_and_prose():
    from council.parsing import extract_json_object

    assert extract_json_object('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json_object('Here it is: {"verdict": "deny"} done') == {"verdict": "deny"}
    assert extract_json_object("not json at all") is None


def test_confidence_coercion_clamps_and_parses_words():
    from council.parsing import as_confidence

    assert as_confidence(85) == 0.85  # percent form
    assert as_confidence("high") == 0.75
    assert as_confidence(150) == 1.0  # >100 clamps to 1.0
    assert as_confidence(0.9) == 0.9
    assert as_confidence(-1) == 0.0


def test_hermes_runtime_target_respects_overrides(monkeypatch):
    from council.client import _hermes_runtime_target

    monkeypatch.setenv("COUNCIL_HERMES_PROVIDER", "copilot")
    monkeypatch.setenv("COUNCIL_HERMES_MODEL", "claude-opus-4.7")
    assert _hermes_runtime_target(None) == ("copilot", "claude-opus-4.7")
    monkeypatch.delenv("COUNCIL_HERMES_MODEL")
    # Placeholder model values are treated as "use the user's default".
    prov, model = _hermes_runtime_target("offline-same-model")
    assert prov == "copilot"
    assert model is None or isinstance(model, str)
