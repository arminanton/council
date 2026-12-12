"""Tests for native agy integration, subagent-native Council MCP tools, git_state_hash freshness, and stop_stage0."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SRC = Path(__file__).resolve().parents[1]
LIBS = SRC / "libs"
if str(LIBS) not in sys.path:
    sys.path.insert(0, str(LIBS))

STOP_HOOK_PATH = Path("/home/ubuntu/.gemini/config/plugins/council-ceo/scripts/stop_stage0.py")


def _load_stop_stage0():
    spec = importlib.util.spec_from_file_location("council_ceo_stop_stage0", STOP_HOOK_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)


@pytest.fixture(autouse=True)
def _isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("COUNCIL_SRC", str(SRC))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger"))
    monkeypatch.setenv("COUNCIL_DAEMON", "0")
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "offline-same-model")
    monkeypatch.setenv("COUNCIL_ALLOW_SYNTHETIC_DIFF", "0")
    monkeypatch.delenv("COUNCIL_SUBPROCESS", raising=False)


# ---------------------------------------------------------------------------
# 1. agy provider CLI flags, model fallback, and --settings isolation
# ---------------------------------------------------------------------------


def test_agy_cli_command_and_isolation_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from council import client

    fake_bin = tmp_path / "agy-bin"
    fake_bin.write_text("#!/bin/sh\nexit 0\n")
    fake_bin.chmod(0o755)

    monkeypatch.setenv("AGY_CLI", str(fake_bin))
    monkeypatch.delenv("COUNCIL_REASONING_EFFORT", raising=False)

    cmd = client._cli_command("agy", "offline-same-model", "hello")
    assert cmd[0] == str(fake_bin)

    # Default (when AGY_CLI is unset) prefers OmniGlyph `agy` wrapper over `agy-bin`
    monkeypatch.delenv("AGY_CLI", raising=False)
    fake_agy = tmp_path / "agy"
    fake_agy.write_text("#!/bin/sh\nexit 0\n")
    fake_agy.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ.get('PATH', '')}")
    cmd_default = client._cli_command("agy", "offline-same-model", "hello")
    assert cmd_default[0] == str(fake_agy)
    monkeypatch.setenv("AGY_CLI", str(fake_bin))
    assert "--disable-slash-commands" in cmd
    assert "--output-format" in cmd and cmd[cmd.index("--output-format") + 1] == "text"
    assert "--model" in cmd and cmd[cmd.index("--model") + 1] == "gemini-pro-orchestrator-neon"
    # gemini-pro-orchestrator-* does not accept --effort in agy-bin
    assert "--effort" not in cmd
    assert "--settings" in cmd
    settings_obj = json.loads(cmd[cmd.index("--settings") + 1])
    assert settings_obj == {"disableSlashCommands": True, "allowNonWorkspaceAccess": False}
    assert cmd[-2:] == ["-p", "hello"]

    # Effort-capable model gets default --effort high and supports override
    cmd_effort = client._cli_command("antigravity", "gemini-4-neon-high", "hi")
    assert cmd_effort[cmd_effort.index("--model") + 1] == "gemini-4-neon-high"
    assert cmd_effort[cmd_effort.index("--effort") + 1] == "high"

    monkeypatch.setenv("COUNCIL_REASONING_EFFORT", "medium")
    cmd2 = client._cli_command("antigravity", "claude-sonnet-5-5", "hi")
    assert cmd2[cmd2.index("--model") + 1] == "claude-sonnet-5-5"
    assert cmd2[cmd2.index("--effort") + 1] == "medium"


def test_agy_call_cli_sets_council_subprocess_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from council import client

    fake_bin = tmp_path / "agy"
    fake_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        "sys.stderr.write('[omniglyph] warp proxy -> http://127.0.0.1:12345 (child only)\\n')\n"
        "print(f\"{os.environ.get('COUNCIL_SUBPROCESS', '')}:{os.environ.get('OMNIGLYPH_AGY_DEBUG', 'unset')}\")\n"
    )
    fake_bin.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_bin))
    monkeypatch.setenv("OMNIGLYPH_AGY_DEBUG", "1")
    monkeypatch.setenv("COUNCIL_WORKDIR", str(tmp_path))

    resp = asyncio.run(client.cli_call("sys", "prompt", provider="agy", model="default"))
    assert resp.text.strip() == "1:unset"


# ---------------------------------------------------------------------------
# 2. Subagent-native workflow: prepare_blind_envelope + adjudicate_verdicts
# ---------------------------------------------------------------------------


def test_prepare_blind_envelope_and_adjudicate_verdicts_roundtrip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from council import deliberation, git_state, ledger, server

    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:{os.environ.get('PATH', '')}")
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "pyproject.toml").write_text("[tool.pytest.ini_options]\n")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
    (repo / "test_app.py").write_text("from app import add\ndef test_add():\n    assert add(1, 2) == 3\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    # Modify file (uncommitted diff)
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n")
    expected_hash = git_state.compute_git_state_hash(repo)
    assert expected_hash

    prep = server._call_tool_inprocess(
        "prepare_blind_envelope",
        {"repo_path": str(repo), "spec": "Refactor add cleanly", "panel": "ceo_gate"},
    )
    assert prep["git_state_hash"] == expected_hash
    assert prep["stage0_report"]["stage0_all_passed"] is True
    assert len(prep["persona_briefs"]) >= 3
    assert "system_prompt" in prep["arbiter_brief"]
    assert "arbiter_contract_instructions" in prep["arbiter_brief"]

    critic_verdicts = [
        {
            "persona": pb["persona"],
            "role": pb["role"],
            "claim": "Clean diff, tests pass.",
            "confidence": 0.85,
            "evidence": ["app.py diff verified", "pytest passed"],
            "assumptions": ["tests cover add"],
            "falsifier": "Edge overflow if not int",
            "user_agreement_risk": "Low",
            "best_counterargument": "Could add explicit type test.",
            "key_points": ["Clean change"],
            "sources": ["app.py"],
            "grounded_citations": ["app.py"],
            "veto": False,
            "veto_reason": "",
        }
        for pb in prep["persona_briefs"]
    ]
    arbiter_verdict = {
        "what_user_seems_to_want": "Ship refactor",
        "what_evidence_supports": "app.py diff and test_app.py pass",
        "safest_reversible_path": "Merge",
        "most_likely_wrong_point": "None",
        "fastest_uncertainty_reducing_check": "pytest",
        "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "",
        "verdict": "allow",
        "required_checks": [],
        "safe_alternative": "",
    }

    adj = server._call_tool_inprocess(
        "adjudicate_verdicts",
        {
            "repo_path": str(repo),
            "git_state_hash": expected_hash,
            "stage0_report": prep["stage0_report"],
            "critic_verdicts": critic_verdicts,
            "arbiter_verdict": arbiter_verdict,
            "spec": "Refactor add cleanly",
            "panel": "ceo_gate",
        },
    )
    assert adj["verdict"] == "allow"
    assert adj["git_state_hash"] == expected_hash
    assert adj["meta"]["ledger"]["git_state_hash"] == expected_hash
    assert ledger.has_fresh_verdict(expected_hash) is not None

    # Grounded critic veto overrides optimistic arbiter allow
    veto_critics = list(critic_verdicts)
    veto_critics[0] = {
        **veto_critics[0],
        "veto": True,
        "veto_reason": "Auth bypass introduced in app.py",
        "grounded_citations": ["app.py"],
    }
    adj_veto_med = deliberation.adjudicate_verdicts(
        str(repo),
        expected_hash,
        prep["stage0_report"],
        veto_critics,
        arbiter_verdict,
        risk_level="medium",
        record_ledger=False,
    )
    assert adj_veto_med["verdict"] == "conditional"
    assert "Grounded critic veto" in adj_veto_med["meta"]["ceo_override_reason"]

    adj_veto = deliberation.adjudicate_verdicts(
        str(repo),
        expected_hash,
        prep["stage0_report"],
        veto_critics,
        arbiter_verdict,
        risk_level="high",
        record_ledger=False,
    )
    assert adj_veto["verdict"] == "deny"
    assert "Grounded critic veto" in adj_veto["meta"]["ceo_override_reason"]


def test_ledger_migration_and_gate_git_state_hash(tmp_path: Path):
    from council import deliberation, git_state, ledger

    # Idempotent migration on legacy DB missing git_state_hash
    legacy_dir = tmp_path / "legacy_ledger"
    legacy_dir.mkdir()
    db_path = legacy_dir / "ledger.db"
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """CREATE TABLE decisions (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, tool TEXT NOT NULL,
                project_root TEXT NOT NULL, objective TEXT NOT NULL, verdict TEXT NOT NULL,
                confidence REAL NOT NULL, risk_level TEXT NOT NULL, mode TEXT NOT NULL,
                panel TEXT NOT NULL, evidence_hash TEXT NOT NULL, diff_hash TEXT NOT NULL,
                stage0_status TEXT NOT NULL, ceo_override_reason TEXT NOT NULL,
                rationale TEXT NOT NULL, adr_path TEXT NOT NULL, ledger_path TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )"""
        )
        conn.commit()
    ledger._init_db(db_path)
    with sqlite3.connect(str(db_path)) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(decisions)").fetchall()}
    assert "git_state_hash" in cols

    repo = tmp_path / "repo2"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "lib.py").write_text("def greet():\n    return 'hi'\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    g_hash = git_state.compute_git_state_hash(repo)
    res = deliberation.gate(action="Ship greet", workdir=str(repo), risk_level="low")
    assert res["meta"]["ledger"]["git_state_hash"] == g_hash
    assert ledger.has_fresh_verdict(g_hash) is not None

    # Editing file invalidates freshness
    (repo / "lib.py").write_text("def greet():\n    return 'hello'\n")
    new_hash = git_state.compute_git_state_hash(repo)
    assert new_hash != g_hash
    assert ledger.has_fresh_verdict(new_hash) is None

    # A newer deny on the same git_state_hash invalidates an older allow
    ledger.record_decision(
        tool="gate",
        objective="Deny greet",
        result={"verdict": "deny", "confidence": 0.9, "meta": {"panel": "ceo_gate"}},
        project_root=str(repo),
        git_state_hash=g_hash,
    )
    assert ledger.has_fresh_verdict(g_hash, project_root=str(repo)) is None


# ---------------------------------------------------------------------------
# 3. stop_stage0.py discovery, recent commits, slop blocking, and verdict gating
# ---------------------------------------------------------------------------


def test_stop_stage0_subprocess_and_loop_guards(monkeypatch: pytest.MonkeyPatch):
    stop = _load_stop_stage0()

    monkeypatch.setenv("COUNCIL_SUBPROCESS", "1")
    assert stop.evaluate_stop({"workspacePaths": ["/tmp"]}) == {"decision": "allow"}
    monkeypatch.delenv("COUNCIL_SUBPROCESS", raising=False)

    assert stop.evaluate_stop({"continuationActive": True}) == {"decision": "allow"}
    assert stop.evaluate_stop({"executionNum": 2}) == {"decision": "allow"}
    assert stop.evaluate_stop({"terminationReason": "ERROR"}) == {"decision": "allow"}


def test_stop_stage0_discovers_parent_and_transcript_repos_and_checks_freshness(tmp_path: Path):
    from council import git_state, ledger

    stop = _load_stop_stage0()

    # Repo A: parent of workspacePaths[0], recently committed (<10m), clean tree
    repo_a = tmp_path / "repo_a"
    sub_ws = repo_a / "packages" / "sub"
    sub_ws.mkdir(parents=True)
    _init_git_repo(repo_a)
    (repo_a / "main.py").write_text("def run():\n    return 1\n")
    subprocess.run(["git", "add", "."], cwd=repo_a, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "add main"], cwd=repo_a, check=True, capture_output=True)

    # Repo B: outside workspacePaths, touched via transcript run_command cd + edit_file
    repo_b = tmp_path / "repo_b"
    repo_b.mkdir()
    _init_git_repo(repo_b)
    (repo_b / "mod.py").write_text("def ok():\n    return True\n")
    subprocess.run(["git", "add", "."], cwd=repo_b, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init b"], cwd=repo_b, check=True, capture_output=True)
    (repo_b / "mod.py").write_text("def ok():\n    return False\n")

    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        json.dumps({"type": "USER_INPUT", "content": "Edit both repos"}) + "\n"
        + json.dumps({
            "tool_calls": [
                {"name": "run_command", "arguments": {"CommandLine": f"cd {repo_b} && pytest"}},
                {"name": "edit_file", "arguments": {"Path": str(repo_b / "mod.py")}},
            ]
        }) + "\n"
    )

    payload = {
        "executionNum": 1,
        "terminationReason": "NO_TOOL_CALL",
        "workspacePaths": [str(sub_ws)],
        "transcriptPath": str(transcript),
    }

    repos = stop.discover_touched_repos(payload)
    assert str(repo_a.resolve()) in repos
    assert str(repo_b.resolve()) in repos

    # Neither has a fresh verdict yet -> must block (continue)
    res1 = stop.evaluate_stop(payload)
    assert res1["decision"] == "continue"
    assert "no fresh Council True-CEO verdict" in res1["reason"]

    # Record verdict for repo_a only -> still blocks on repo_b
    hash_a = git_state.compute_git_state_hash(repo_a)
    hash_b = git_state.compute_git_state_hash(repo_b)
    ledger.record_decision(
        tool="gate",
        objective="Test A",
        result={"verdict": "allow", "confidence": 0.9, "meta": {"panel": "ceo_gate"}},
        project_root=str(repo_a),
        git_state_hash=hash_a,
    )
    res2 = stop.evaluate_stop(payload)
    assert res2["decision"] == "continue"
    assert str(repo_b.resolve()) in res2["reason"]

    # Record deny for repo_b -> still blocks (must be allow or conditional)
    ledger.record_decision(
        tool="gate",
        objective="Test B deny",
        result={"verdict": "deny", "confidence": 0.9, "meta": {"panel": "ceo_gate"}},
        project_root=str(repo_b),
        git_state_hash=hash_b,
    )
    assert stop.evaluate_stop(payload)["decision"] == "continue"

    # Record conditional for repo_b -> both repos fresh -> allow!
    ledger.record_decision(
        tool="gate",
        objective="Test B ok",
        result={"verdict": "conditional", "confidence": 0.85, "meta": {"panel": "ceo_gate"}},
        project_root=str(repo_b),
        git_state_hash=hash_b,
    )
    assert stop.evaluate_stop(payload) == {"decision": "allow"}

    # Now introduce Stage 0 slop into repo_b -> immediately blocks on slop
    slop_stmt = "raise " + "NotImplementedError('todo')"
    (repo_b / "mod.py").write_text(f"def ok():\n    {slop_stmt}\n")
    res_slop = stop.evaluate_stop(payload)
    assert res_slop["decision"] == "continue"
    assert "slop/anti-cheat hit" in res_slop["reason"]


def test_validate_grounded_citations_accepts_criterion_ids() -> None:
    from council import parsing

    valid, fabricated = parsing.validate_grounded_citations(
        ["app.py:4-5", "stage0_test", "r1", "fake_receipt", "R99"],
        valid_receipt_ids={"R1", "stage0_test"},
        diff_files={"app.py"},
    )
    assert valid == ["app.py:4-5", "stage0_test", "R1"]
    assert fabricated == ["fake_receipt", "R99"]
