"""Tests for the two-pass verification subsystem (verifier_agent + deliberation wiring).

Covers William's design: personas surface what they cannot confirm -> ONE unbiased
verifier gathers it as first-class evidence -> personas re-decide, with each persona
seeing findings for ITS OWN concerns (no cross-persona contamination). All offline /
no-network: the tool-using agent path is exercised via the strategy selector + brief
logic, not a live CLI.
"""
import sys
from pathlib import Path

_LIBS = Path(__file__).resolve().parents[1] / "libs"
if str(_LIBS) not in sys.path:
    sys.path.insert(0, str(_LIBS))

from council import verifier_agent as va  # noqa: E402


# --- brief building + attribution ------------------------------------------ #
def _delibs():
    return [
        {"persona": "skeptic", "role": "Skeptic",
         "falsifier": "the deploy log shows an error",
         "assumptions": ["port 3011 is listening"],
         "best_counterargument": "maybe the cache is stale"},
        {"persona": "optimist", "role": "Optimist",
         "falsifier": "the deploy log shows an error",
         "assumptions": ["the healthcheck returns 200"]},
    ]


def test_build_brief_dedupes_shared_items():
    brief = va.build_brief("is deploy healthy?", _delibs())
    # falsifier is shared -> appears once; two distinct assumptions -> 3 total.
    assert "the deploy log shows an error" in brief
    assert "port 3011 is listening" in brief
    assert "the healthcheck returns 200" in brief
    assert len(brief) == len(set(b.lower() for b in brief))  # deduped


def test_build_brief_attributed_tracks_personas():
    attr = va.build_brief_attributed("is deploy healthy?", _delibs())
    by_item = {a["item"]: a for a in attr}
    # shared falsifier -> both personas
    shared = by_item["the deploy log shows an error"]
    assert set(shared["personas"]) == {"skeptic", "optimist"}
    # private assumptions -> only their own persona
    assert by_item["port 3011 is listening"]["personas"] == ["skeptic"]
    assert by_item["the healthcheck returns 200"]["personas"] == ["optimist"]


def test_attribute_findings_and_per_persona_routing():
    attr = va.build_brief_attributed("q", _delibs())
    res = {"findings": [
        {"label": "the deploy log shows an error", "status": "fail", "detail": "ERROR at line 5"},
        {"label": "port 3011 is listening", "status": "pass", "detail": "LISTEN 3011"},
        {"label": "the healthcheck returns 200", "status": "pass", "detail": "curl 200"},
    ]}
    va._attribute_findings(res, attr)
    # each finding carries the personas that asked for it
    tags = {f["label"]: set(f["personas"]) for f in res["findings"]}
    assert tags["port 3011 is listening"] == {"skeptic"}
    assert tags["the healthcheck returns 200"] == {"optimist"}
    # per-persona routing: skeptic sees the shared + its own, NOT optimist's private
    skeptic = [f["label"] for f in va.findings_for_persona(res, "skeptic")]
    assert "port 3011 is listening" in skeptic
    assert "the healthcheck returns 200" not in skeptic
    optimist = [f["label"] for f in va.findings_for_persona(res, "optimist")]
    assert "the healthcheck returns 200" in optimist
    assert "port 3011 is listening" not in optimist


# --- gating + strategy ------------------------------------------------------ #
def test_verification_enabled_gates(monkeypatch):
    monkeypatch.delenv("COUNCIL_VERIFIER", raising=False)
    # general capability: on for standard, any provider
    assert va.verification_enabled("copilot", "standard") is True
    assert va.verification_enabled("hermes", "standard") is True
    # off in fast mode (speed lane preserved)
    assert va.verification_enabled("copilot", "fast") is False
    # kill switch
    monkeypatch.setenv("COUNCIL_VERIFIER", "0")
    assert va.verification_enabled("copilot", "standard") is False


def test_choose_strategy(monkeypatch):
    # hermes/offline/gemini -> universal web-search strategy
    assert va.choose_strategy("hermes") == "search"
    assert va.choose_strategy("offline") == "search"
    # copilot -> agent strategy IF the CLI is on PATH; force a known-present binary
    monkeypatch.setenv("COPILOT_CLI", "sh")  # 'sh' is always on PATH -> agent
    assert va.choose_strategy("copilot") == "agent"
    monkeypatch.setenv("COPILOT_CLI", "definitely-not-a-real-binary-xyz")
    assert va.choose_strategy("copilot") == "search"  # falls back when CLI absent


def test_empty_brief_skips_verification():
    # personas with no falsifier/assumptions -> nothing to verify -> ran False
    res = va.run_verification("q", [{"persona": "x", "claim": "hi"}],
                              provider="hermes", model="m")
    assert res["ran"] is False
    assert res["brief"] == []


def test_parse_findings_tolerant():
    text = 'prose before [{"label":"x","status":"pass","detail":"ok"}] junk after'
    out = va._parse_findings(text)
    assert out and out[0]["status"] == "pass" and out[0]["label"] == "x"


def test_search_strategy_degrades_without_network(monkeypatch):
    # With no registered backend and search returning nothing, run stays safe.
    import council.evidence as ev
    monkeypatch.setattr(ev, "_run_search", lambda q, timeout, limit: ([], "none"))
    res = va.run_verification("is the sky blue?",
                              [{"persona": "s", "falsifier": "the sky is not blue at noon"}],
                              provider="hermes", model="m")
    # ran False (no usable evidence) but never raised
    assert res["strategy"] == "search"
    assert res["ran"] is False


# --- verifier agent command: effort + context tier ------------------------- #
def test_agent_command_default_effort_medium(monkeypatch):
    monkeypatch.delenv("COUNCIL_VERIFIER_EFFORT", raising=False)
    monkeypatch.delenv("COUNCIL_REASONING_EFFORT", raising=False)
    monkeypatch.delenv("COUNCIL_VERIFIER_CONTEXT", raising=False)
    cmd = va._agent_command("copilot", "claude-opus-4.8", "check this")
    assert cmd is not None
    # default effort medium is applied
    assert "--effort" in cmd and cmd[cmd.index("--effort") + 1] == "medium"
    # bounded tool allowlist present, NOT --allow-all-tools
    assert "--allow-tool" in cmd
    assert "--allow-all-tools" not in cmd
    # no context flag unless requested
    assert "--context" not in cmd


def test_agent_command_effort_and_context_overrides(monkeypatch):
    monkeypatch.setenv("COUNCIL_VERIFIER_EFFORT", "high")
    monkeypatch.setenv("COUNCIL_VERIFIER_CONTEXT", "long")
    cmd = va._agent_command("copilot", "m", "p")
    assert cmd[cmd.index("--effort") + 1] == "high"
    assert cmd[cmd.index("--context") + 1] == "long_context"


def test_agent_command_effort_can_be_disabled(monkeypatch):
    monkeypatch.setenv("COUNCIL_VERIFIER_EFFORT", "")  # explicit empty disables
    cmd = va._agent_command("copilot", "m", "p")
    assert "--effort" not in cmd


def test_agent_command_codex_readonly(monkeypatch):
    cmd = va._agent_command("codex", "gpt-5.3-codex", "check")
    assert cmd is not None
    assert "exec" in cmd and "read-only" in cmd


def test_agent_command_agy_effort_suffix_conflict(monkeypatch):
    monkeypatch.delenv("COUNCIL_VERIFIER_MODEL", raising=False)
    monkeypatch.delenv("COUNCIL_VERIFIER_EFFORT", raising=False)
    cmd_xhigh = va._agent_command("agy", "gemini-4-hydrogen-xhigh", "check")
    assert cmd_xhigh is not None
    assert cmd_xhigh[cmd_xhigh.index("--model") + 1] == "gemini-4-hydrogen-xhigh"
    assert "--effort" not in cmd_xhigh
    cmd_high = va._agent_command("agy", "gemini-4-hydrogen-high", "check")
    assert cmd_high is not None
    assert cmd_high[cmd_high.index("--effort") + 1] == "high"
