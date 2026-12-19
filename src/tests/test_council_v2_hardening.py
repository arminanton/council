"""Comprehensive fault-injection & hardening test suite for Council v2.0.1 (Workstreams A–E)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

_SRC = Path(__file__).resolve().parents[1]
_LIBS = _SRC / "libs"
if str(_LIBS) not in sys.path:
    sys.path.insert(0, str(_LIBS))


def _init_git(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)


def _load_stop_hook():
    stop_path = _SRC / "integrations" / "agy" / "plugin" / "scripts" / "stop_stage0.py"
    spec = importlib.util.spec_from_file_location("stop_stage0_hardening", stop_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Workstream A: Installer, Command Validation, Receipt Integrity & Registry
# ---------------------------------------------------------------------------


def test_workstream_a_installer_venv_smoke_and_uninstall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from council import cli, profiles

    # 1. _resolve_mcp_python preserves unresolved .venv/bin/python symlink
    fake_repo = tmp_path / "repo_inst"
    (fake_repo / "src").mkdir(parents=True)
    (fake_repo / ".venv" / "bin").mkdir(parents=True)
    base_py = tmp_path / "base_py"
    base_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    base_py.chmod(0o755)
    venv_py = fake_repo / ".venv" / "bin" / "python"
    venv_py.symlink_to(base_py)
    resolved = profiles._resolve_mcp_python(fake_repo / "src")
    assert resolved == os.path.abspath(str(venv_py))
    assert ".venv/bin/python" in resolved

    # 2. install_into_agy records mcp_smoke_ok and cli returns 1 if smoke fails
    ghome = tmp_path / "gemini_home"
    ghome.mkdir()
    (ghome / "config").mkdir(parents=True)
    (ghome / "config" / "mcp_config.json").write_text(
        json.dumps({"mcpServers": {"other_tool": {"command": "/bin/echo", "args": ["keep"]}}}),
        encoding="utf-8",
    )
    res_inst = profiles.install_into_agy(ghome, apply=True)
    assert res_inst["applied"] is True
    assert res_inst["mcp_smoke_ok"] is True
    assert "council" in json.loads((ghome / "config" / "mcp_config.json").read_text(encoding="utf-8"))["mcpServers"]

    monkeypatch.setattr(profiles, "_smoke_check_mcp_python", lambda *_a, **_kw: (False, "No module named mcp"))
    rc_fail = cli.main(["install", "--target", "agy", "--gemini-home", str(ghome), "--json"])
    assert rc_fail == 1

    # 3. uninstall_from_agy removes plugin & ONLY "council" while preserving other MCP servers
    rc_unins = cli.main(["uninstall", "--target", "agy", "--gemini-home", str(ghome), "--json"])
    assert rc_unins == 0
    assert not (ghome / "config" / "plugins" / "the-council").exists()
    assert not (ghome / "config" / "plugins" / "the-council").is_symlink()
    after_mcp = json.loads((ghome / "config" / "mcp_config.json").read_text(encoding="utf-8"))["mcpServers"]
    assert "council" not in after_mcp
    assert "other_tool" in after_mcp


def test_workstream_a_command_validation_pipefail_pgkill_and_relocated_shebang(tmp_path: Path) -> None:
    from council import verification

    # 1. Exit-code-masking operators and trailing always-true segments rejected
    for bad in (
        "pytest -q || true",
        "pytest -q; echo ok",
        "pytest -q && true",
        "pytest -q && echo done",
        "pytest -q && :",
    ):
        ok, reason = verification.validate_command(bad)
        assert ok is False, f"Expected masked command rejected: {bad!r} ({reason})"

    # 2. bash -o pipefail catches upstream failure in pipeline
    r_pipe = verification._run_one(
        "pipe_fail",
        "false | cat",
        timeout=5.0,
        workdir=str(tmp_path),
        output_cap=1000,
    )
    assert r_pipe.status == "fail"
    assert r_pipe.exit_code != 0

    # 3. Exit code 127 maps to status="error"
    r_127 = verification._run_one(
        "err_127",
        "./.venv/bin/pytest -q | cat",
        timeout=5.0,
        workdir=str(tmp_path),
        output_cap=1000,
    )
    assert r_127.status == "error" and r_127.exit_code == 127

    # 4. Timeout kills full process group cleanly (sleep pipeline does not orphan)
    (tmp_path / "test_sleep.py").write_text(
        "import time, unittest\nclass T(unittest.TestCase):\n    def test_s(self):\n        time.sleep(30)\n",
        encoding="utf-8",
    )
    t0 = time.monotonic()
    r_to = verification._run_one(
        "pg_kill",
        "python3 -m unittest test_sleep | cat",
        timeout=0.15,
        workdir=str(tmp_path),
        output_cap=500,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0
    assert r_to.status == "timeout"

    # 5. Relocated venv console script shebang rewrites to ./venv/bin/python -m pytest
    reloc = tmp_path / "reloc_repo"
    (reloc / ".venv" / "bin").mkdir(parents=True)
    (reloc / ".venv" / "bin" / "python").symlink_to(Path(sys.executable).resolve())
    fake_pytest = reloc / ".venv" / "bin" / "pytest"
    fake_pytest.write_text("#!/tmp/old_workspace_999/.venv/bin/python\nimport sys\nsys.exit(0)\n", encoding="utf-8")
    fake_pytest.chmod(0o755)
    rewritten, bound, _owner = verification.resolve_confined_venv_command("pytest -q", reloc, include_venv=True)
    assert bound is True
    assert rewritten == "./.venv/bin/python -m pytest -q"


def test_workstream_a_receipt_classification_skip_reason_and_findings_registry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import deliberation, findings_registry, parsing, verifier_agent

    # 1. Receipt category cannot be spoofed via criterion_id when command is read_file/web_search
    assert deliberation._classify_receipt_category({"criterion_id": "file:tests/test_foo.py", "command": "read_file tests/test_foo.py"}) == "other"
    assert deliberation._classify_receipt_category({"criterion_id": "stage0_test", "command": "cat pytest.ini"}) == "other"
    assert deliberation._classify_receipt_category({"criterion_id": "stage0_test", "command": ""}) == "test"

    # 2. Local readonly file read emits status="unverified"
    repo = tmp_path / "ro_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    out_ro = verifier_agent._run_local_readonly_verification(
        "Check src/app.py",
        ["Inspect src/app.py directly"],
        "",
        str(repo),
        {"ran": False, "provider": "agy", "strategy": "local_readonly", "brief": [], "findings": [], "receipts": [], "verification_incomplete": False, "error": ""},
    )
    file_recs = [r for r in out_ro["receipts"] if str(r.get("criterion_id", "")).startswith("file:")]
    assert file_recs and file_recs[0]["status"] == "unverified"
    assert file_recs[0]["command"].startswith("read_file ")

    # 3. verification_skipped_reason recorded and deliberator_errors caps evidence_quality <= 0.45 in deep mode
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.delenv("COUNCIL_VERIFIER", raising=False)
    monkeypatch.setattr(
        deliberation,
        "_deliberator_output",
        lambda persona, *_a, **_kw: {
            "persona": persona,
            "role": persona,
            "lens": "l",
            "model": "m",
            "claim": "err",
            "confidence": 0.0,
            "evidence": [],
            "assumptions": [],
            "falsifier": "f",
            "user_agreement_risk": "u",
            "best_counterargument": "b",
            "key_points": [],
            "sources": [],
            "grounded_citations": [],
            "fabricated_citations": [],
            "veto": False,
            "veto_reason": "",
            "parse_ok": False,
            "error": "simulated error",
        }
        if persona == "skeptic"
        else {
            "persona": persona,
            "role": persona,
            "lens": "l",
            "model": "m",
            "claim": "ok",
            "confidence": 0.8,
            "evidence": ["e"],
            "assumptions": ["a"],
            "falsifier": "check app.py",
            "user_agreement_risk": "low",
            "best_counterargument": "b",
            "key_points": ["k"],
            "sources": [],
            "grounded_citations": [],
            "fabricated_citations": [],
            "veto": False,
            "veto_reason": "",
            "parse_ok": True,
        },
    )
    monkeypatch.setattr(deliberation, "_arbiter_output", lambda *_a, **kw: {
        "verdict": "conditional",
        "what_user_seems_to_want": "w",
        "what_evidence_supports": "s",
        "safest_reversible_path": "p",
        "most_likely_wrong_point": "m",
        "fastest_uncertainty_reducing_check": "c",
        "accuracy_ceiling_applied": True,
        "accuracy_ceiling_reason": "r",
        "required_checks": [],
        "safe_alternative": "alt",
        "parse_ok": True,
        "confidence_cap": 0.5,
        "_eq": kw.get("evidence_quality"),
    })
    res_skip = deliberation.run_council("Check", mode="deep", evidence_search=False, stage0=False)
    assert res_skip["meta"].get("verification_skipped_reason") == "deliberator_errors"
    assert res_skip["arbiter"]["_eq"] <= 0.45

    # 4. coerce_arbiter preserves autonomous_decisions & findings_registry scoping + dedup
    arb_c = parsing.coerce_arbiter(
        {
            "what_user_seems_to_want": "w",
            "what_evidence_supports": "s",
            "safest_reversible_path": "p",
            "most_likely_wrong_point": "m",
            "fastest_uncertainty_reducing_check": "c",
            "accuracy_ceiling_applied": False,
            "accuracy_ceiling_reason": "ok",
            "verdict": "deny",
            "required_checks": [],
            "safe_alternative": "alt",
            "autonomous_decisions": [{"finding_id": "F1", "status": "FIXED"}],
        },
        raw_text="{}",
        parse_ok=True,
    )
    assert arb_c["autonomous_decisions"] == [{"finding_id": "F1", "status": "FIXED"}]

    k1 = findings_registry.compute_finding_key(
        file_path="src/libs/council/verifier_agent.py",
        symbol_or_category="verification-integrity",
        title="build_attributed re-keys canonicalize_verification_requests output",
    )
    k2 = findings_registry.compute_finding_key(
        file_path="src/libs/council/verifier_agent.py",
        symbol_or_category="verification-integrity",
        title="build_attributed still keys by item[:120] dropping canonicalize_verification_requests",
    )
    assert k1 == k2

    dbp = tmp_path / "findings_scope.db"
    # Pre-seed an OPEN finding on untouched.py and one on touched.py
    findings_registry.upsert_finding_resolution(
        dbp, project_root=str(repo), finding_key="k_untouched", title="Untouched bug", file_path="untouched.py", status="OPEN"
    )
    findings_registry.upsert_finding_resolution(
        dbp, project_root=str(repo), finding_key="k_touched", title="Touched bug", file_path="app.py", status="OPEN"
    )
    # Deny verdict MUST NOT persist FIXED even when autonomous_decisions says FIXED
    rec_deny = findings_registry.record_findings_from_adjudication(
        dbp,
        project_root=str(repo),
        arbiter_verdict={
            "verdict": "deny",
            "finding_dispositions": [{"id": "F1", "disposition": "CONFIRMED_BLOCKER", "evidence": "bad"}],
            "autonomous_decisions": [{"finding_id": "F1", "status": "FIXED", "detailed_rationale": "claimed fixed"}],
        },
        deliberations=[{"findings": [{"id": "F1", "file": "other.py", "category": "bug", "claim": "broken"}]}],
        decision_id="d1",
        commit_sha="abc123",
        stage0_passed=False,
        touched_files=["app.py"],
    )
    assert len(rec_deny) == 1
    assert rec_deny[0]["status"] == "OPEN"

    # Allow + stage0_passed closes ONLY touched_files (app.py), never untouched.py
    findings_registry.record_findings_from_adjudication(
        dbp,
        project_root=str(repo),
        arbiter_verdict={"verdict": "allow", "finding_dispositions": []},
        deliberations=[],
        decision_id="d2",
        commit_sha="def456",
        stage0_passed=True,
        touched_files=["app.py"],
    )
    rows = {r["finding_key"]: r["status"] for r in findings_registry.query_prior_findings(dbp, project_root=str(repo), limit=20)}
    assert rows["k_touched"] == "FIXED"
    assert rows["k_untouched"] == "OPEN"


# ---------------------------------------------------------------------------
# Workstream B: Stage 0 Immutability, Stateless Zero-Tool Isolation & v2
# ---------------------------------------------------------------------------


def test_workstream_b_immutable_stage0_no_ttl_expiry_and_base_ref(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from council import deliberation, git_state

    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_b"))
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    monkeypatch.delenv("COUNCIL_STAGE0_CACHE_TTL", raising=False)
    deliberation._PREPARED_STAGE0.clear()

    repo = tmp_path / "repo_b"
    repo.mkdir()
    _init_git(repo)
    (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "c1"], cwd=repo, check=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (repo / "mod.py").write_text("x = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "c2"], cwd=repo, check=True)

    diff_txt, d_files = git_state.get_recent_commit_diff(repo, base_ref=base_sha)
    assert "x = 2" in diff_txt and d_files == ["mod.py"]

    env = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Immutable check", panel="ceo_gate", session_id="s-imm", base_ref=base_sha)
    run_dir = Path(env["run_dir"])
    assert (run_dir / "stage0.json").is_file()
    assert (run_dir / "dossier.md").is_file()
    assert env["run_id"]

    # Simulate >900s elapsed in memory cache: without COUNCIL_STAGE0_CACHE_TTL it MUST NOT expire
    with deliberation._PREPARED_STAGE0_LOCK:
        for v in deliberation._PREPARED_STAGE0.values():
            v["_cached_at"] = time.time() - 5000.0
    loaded = deliberation._load_prepared_stage0(str(repo), env["git_state_hash"], spec="Immutable check", panel="ceo_gate", session_id="s-imm")
    assert loaded is not None

    # Missing run_id snapshot emits explicit stage0_cache_miss
    deliberation._PREPARED_STAGE0.clear()
    (run_dir / "stage0.json").unlink()
    for p in (deliberation.ledger.get_ledger_dir() / "stage0_cache").glob("*.json"):
        p.unlink()
    adj_miss = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=env["git_state_hash"],
        stage0_report=env["stage0_report"],
        critic_verdicts=[],
        arbiter_verdict={"verdict": "allow", "confidence": 0.9},
        panel="ceo_gate",
        session_id="s-imm",
        record_ledger=False,
        run_id=env["run_id"],
    )
    assert adj_miss["verdict"] == "deny"
    assert "stage0_cache_miss" in adj_miss["stage0"]["stage0_blockers"]


def test_workstream_b_stateless_agy_hooks_inherit_ban_and_run_council_v2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import client, deliberation

    # 1. 'inherit' banned everywhere
    with pytest.raises(ValueError, match="inherit"):
        client._cli_command("agy", "inherit", "hi")
    with pytest.raises(ValueError, match="inherit"):
        deliberation._resolve_lane("skeptic", "deliberator", {"model": "inherit"}, "agy", "gemini-4-hydrogen-high")

    # 2. Stateless agy call uses ephemeral 0700 workspace with PreToolUse deny hook + stream-json
    obs_file = tmp_path / "obs_stateless.json"
    fake_agy = tmp_path / "agy-stateless"
    fake_agy.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "cwd = os.getcwd()\n"
        "hooks_p = os.path.join(cwd, '.agents', 'hooks.json')\n"
        "hooks_data = json.loads(open(hooks_p, encoding='utf-8').read()) if os.path.exists(hooks_p) else {}\n"
        f"open({str(obs_file)!r}, 'w', encoding='utf-8').write(json.dumps({{'cwd': cwd, 'argv': sys.argv, 'hooks': hooks_data}}))\n"
        "print(json.dumps({'event': 'init', 'conversation_id': 'cid-st-1'}))\n"
        "print(json.dumps({'event': 'step_update', 'step_update': {'step_type': 'tool', 'state': 'DENIED'}}))\n"
        "print(json.dumps({'event': 'result', 'result': {'conversation_id': 'cid-st-1', 'response': 'STATELESS_OK'}}))\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws_st"))
    monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "1")

    resp = asyncio.run(client.cli_call("SYS", "hello", provider="agy", model="gemini-4-hydrogen-high", stateless=True))
    assert resp.text == "STATELESS_OK"
    assert resp.tool_calls == 1
    obs = json.loads(obs_file.read_text(encoding="utf-8"))
    assert "council-stateless-" in obs["cwd"]
    assert not Path(obs["cwd"]).exists()  # cleaned up after call
    assert obs["argv"][obs["argv"].index("--output-format") + 1] == "stream-json"
    pre_hook = obs["hooks"]["council-stateless-no-tools"]["PreToolUse"][0]
    assert pre_hook["matcher"] == "*"

    # 3. run_council_v2 executes end-to-end and format_gate_summary never calls deny "clean"
    repo = tmp_path / "v2_repo"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    stub_stmt = "raise " + "NotImplementedError('stub')"
    (repo / "app.py").write_text(f"def ok():\n    {stub_stmt}\n", encoding="utf-8")
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "offline-same-model")
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_v2"))
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")

    res_v2 = deliberation.run_council_v2("Ship app.py", repo_path=str(repo), panel="ceo_gate", risk_level="medium")
    assert res_v2["verdict"] == "deny"
    assert res_v2["meta"]["pipeline"] == "council_v2"
    summ = deliberation.format_gate_summary(res_v2)
    assert "BLOCKED / DENY" in summ and "clean" not in summ.lower()


# ---------------------------------------------------------------------------
# Workstream C: Stage 2 Verifier, Forensics FIFO / U+2028 / Ellipsis & Parsing
# ---------------------------------------------------------------------------


def test_workstream_c_verifier_forensics_fifo_u2028_ellipsis_and_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import forensics, parsing, verifier_agent, watchdog

    # 1. build_brief_attributed preserves distinct targets & >120-char shared-prefix VRs
    prefix = "P" * 125
    delibs = [
        {
            "persona": "c1",
            "verification_requests": [
                {"id": "VR-A", "target": "src/a.py", "instruction": prefix + " alpha"},
                {"id": "VR-B", "target": "src/b.py", "instruction": prefix + " alpha"},
                {"id": "VR-C", "target": "src/a.py", "instruction": prefix + " beta"},
            ],
        }
    ]
    attr = verifier_agent.build_brief_attributed("Verify", delibs)
    assert [a.get("request_id") for a in attr] == ["VR-A", "VR-B", "VR-C"]

    # 2. run_verification fails closed on copilot/claude when explicit VRs exist & resolves COUNCIL_PROVIDER
    monkeypatch.setenv("COUNCIL_VERIFIER_STRATEGY", "auto")
    monkeypatch.setenv("COUNCIL_PROVIDER", "copilot")
    v_unsup = verifier_agent.run_verification("Check", delibs, provider="", model="claude-opus-4.8")
    assert v_unsup["strategy"] == "unsupported_provider"
    assert v_unsup["verification_incomplete"] is True

    # 3. run_deep_verifier_tmux marks unparseable output verification_incomplete=True even when expected_ids empty
    fake_agy = tmp_path / "agy-u2028"
    fake_agy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    audit_dir = tmp_path / "audit_c"
    audit_dir.mkdir()
    bad_log = audit_dir / "unparseable.log"
    bad_log.write_text(
        json.dumps({"event": "init", "conversation_id": "cid-u1"})
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "cid-u1", "response": "not json at all"}})
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        watchdog,
        "run_with_watchdog",
        lambda *_a, **_kw: watchdog.WatchdogResult(status="completed", exit_code=0, stdout="", log_path=str(bad_log), runner="subprocess"),
    )
    res_unp = verifier_agent.run_deep_verifier_tmux(
        "Check",
        [{"item": "Verify falsifier over 8 chars", "personas": ["c1"], "kinds": ["falsifier"]}],
        provider="agy",
        model="gemini-4-neon-high",
        audit_dir=audit_dir,
        workdir=str(tmp_path),
    )
    assert res_unp["verification_incomplete"] is True and res_unp["ran"] is False

    # 4. _open_private_log rejects real POSIX FIFO non-blockingly via O_NONBLOCK
    fifo_p = audit_dir / "pipe.log"
    os.mkfifo(fifo_p)
    t0 = time.monotonic()
    assert forensics._open_private_log(fifo_p) is None
    assert (time.monotonic() - t0) < 0.5

    # 5. U+2028/U+2029 inside JSONL lines does not break _read_log_bounded or _extract_codex_json_response
    u2028_log = audit_dir / "u2028.log"
    u2028_log.write_text(
        json.dumps({"type": "thread.started", "thread_id": "t-1"})
        + "\n"
        + json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "line1\u2028line2"}}, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    bounded = forensics._read_log_bounded(u2028_log, provider="codex")
    assert "line1\u2028line2" in verifier_agent._extract_codex_json_response(bounded)

    # 6. audit_verifier_manifest rejects agent stub with ran=False and pass receipt with exit_code=1
    assert forensics.audit_verifier_manifest({"provider": "codex", "strategy": "agent", "ran": False, "receipts": []})["ok"] is False
    assert forensics.audit_verifier_manifest({
        "provider": "agy",
        "strategy": "local_readonly",
        "ran": True,
        "receipts": [{"criterion_id": "R1", "command": "pytest", "status": "pass", "exit_code": 1, "stdout_tail": "spoofed"}],
    })["ok"] is False

    # 7. _check_quote_against_file verifies ellipsis-joined quotes without FABRICATED_CITATION
    repo_c = tmp_path / "repo_c"
    repo_c.mkdir()
    (repo_c / "m.py").write_text("def alpha():\n    x = 1\n    y = 2\n    return x + y\n", encoding="utf-8")
    q_st, _ = forensics._check_quote_against_file(repo_c, "m.py", 1, "def alpha(): ... return x + y")
    assert q_st == "minor_slip"

    # 8. canonicalize_verification_requests merges falsifies and avoids order-dependent target narrowing
    canon = parsing.canonicalize_verification_requests([
        {"persona": "p1", "verification_requests": [{"target": "", "instruction": "Check call site", "falsifies": "reason 1"}]},
        {"persona": "p2", "verification_requests": [{"target": "src/a.py", "instruction": "Check call site", "falsifies": "reason 2"}]},
        {"persona": "p3", "verification_requests": [{"target": "src/b.py", "instruction": "Check call site", "falsifies": "reason 3"}]},
    ])
    assert len(canon) == 3


# ---------------------------------------------------------------------------
# Workstream D: Watchdog Loop Detection, Process Kill, Round State & Hooks
# ---------------------------------------------------------------------------


def test_workstream_d_watchdog_loop_detection_timeouts_and_process_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import client, probes, verifier_agent, watchdog

    # 1. Spinner/timer/token-counter loop triggers VERIFIER_STALLED / VERIFIER_LOOPING
    monkeypatch.setenv("COUNCIL_VERIFIER_REPEAT_MAX", "4")
    res_loop = watchdog.run_with_watchdog(
        [
            sys.executable,
            "-c",
            "import time\nfor i in range(100):\n    print(f'\\x1b[32m⠋ 12:00:{i%60:02d} {i}.5s {100+i} tokens SAME_ERROR\\x1b[0m', flush=True)\n    time.sleep(0.05)\n",
        ],
        workdir=tmp_path,
        log_path=tmp_path / "loop.log",
        heartbeat_s=0.05,
        stall_s=10.0,
        max_wall_s=15.0,
        runner="subprocess",
    )
    assert res_loop.status == "VERIFIER_LOOPING"
    assert "VERIFIER_LOOPING" in res_loop.stall_reason

    # 2. Unbounded timeout rejection unless COUNCIL_ALLOW_UNBOUNDED=1
    monkeypatch.delenv("COUNCIL_ALLOW_UNBOUNDED", raising=False)
    with pytest.raises(ValueError):
        watchdog.run_with_watchdog([sys.executable, "-c", "print(1)"], workdir=tmp_path, log_path=tmp_path / "u.log", max_wall_s=0)
    monkeypatch.setenv("COUNCIL_CLI_TIMEOUT", "0")
    with pytest.raises(ValueError):
        asyncio.run(client.cli_call("s", "p", provider="codex", model="m"))
    monkeypatch.delenv("COUNCIL_CLI_TIMEOUT", raising=False)
    monkeypatch.setenv("COUNCIL_VERIFIER_MAX_WALL_S", "0")
    with pytest.raises(ValueError):
        verifier_agent.run_deep_verifier_tmux("q", [{"item": "check mod", "personas": ["p"], "kinds": ["falsifier"]}], provider="agy", model="m", workdir=str(tmp_path))
    monkeypatch.delenv("COUNCIL_VERIFIER_MAX_WALL_S", raising=False)
    with pytest.raises(ValueError, match="herdr"):
        watchdog.choose_runner("herdr")

    # 3. Retry wall budget + per-provider 2-timeout circuit breaker
    client.reset_backend_circuit_breaker()
    monkeypatch.setenv("COUNCIL_BACKEND_RETRIES", "3")
    monkeypatch.setenv("COUNCIL_BACKEND_BACKOFF", "0.01")
    monkeypatch.setenv("COUNCIL_RETRY_BUDGET_S", "1.0")
    calls = {"n": 0}

    def _always_timeout() -> None:
        calls["n"] += 1
        raise TimeoutError("timed out")

    with pytest.raises(client.CouncilBackendUnavailable, match="timed out"):
        client._retry_backend_call(_always_timeout, what="agy/m", provider_key="agy")
    assert calls["n"] == 2
    with pytest.raises(client.CouncilBackendUnavailable, match="circuit breaker"):
        client._retry_backend_call(_always_timeout, what="agy/m", provider_key="agy")
    assert calls["n"] == 4
    # Subsequent call fails immediately with attempts=0 while circuit breaker is open
    with pytest.raises(client.CouncilBackendUnavailable, match="circuit breaker open"):
        client._retry_backend_call(_always_timeout, what="agy/m", provider_key="agy")
    assert calls["n"] == 4
    client.reset_backend_circuit_breaker()

    # 4. probes._run_process kills pipelined child group on timeout without hanging
    monkeypatch.delenv("AUTOPILOT_VERIFICATION", raising=False)
    t0 = time.monotonic()
    prec = probes._run_process(
        probes.ProbeSpec(kind=probes.PROCESS, criterion_id="p_to", target=".", command="python3 -m pytest /dev/null | cat"),
        timeout=0.05,
        workdir=str(tmp_path),
    )
    assert (time.monotonic() - t0) < 3.0
    assert prec.status in {probes.FAIL, probes.PASS}


def test_workstream_d_round_state_escalation_churn_stop_hook_and_runstore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import contract, deliberation, ledger, runstore

    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_d"))
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    monkeypatch.setenv("COUNCIL_MAX_ROUNDS", "3")
    deliberation._PREPARED_STAGE0.clear()

    repo = tmp_path / "repo_d"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    env = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Loop test", panel="ceo_gate", session_id="s-loop")
    critics = [
        {
            "persona": p,
            "role": p.title(),
            "lens": "l",
            "claim": f"blocker in app.py ({p})",
            "confidence": 0.9,
            "evidence": ["app.py:1"],
            "assumptions": ["a"],
            "falsifier": "fails",
            "user_agreement_risk": "low",
            "best_counterargument": "none",
            "key_points": ["app.py:1"],
            "sources": ["app.py:1"],
            "grounded_citations": ["app.py:1"],
            "veto": True,
            "veto_reason": "blocker on app.py:1",
        }
        for p in env["personas"]
    ]
    audits = [{"persona": p, "reliability": "high", "status": "CLEAN", "session_ok": True, "flaws": []} for p in env["personas"]]
    arb_deny = {
        "what_user_seems_to_want": "ship",
        "what_evidence_supports": "bad",
        "safest_reversible_path": "fix",
        "most_likely_wrong_point": "app.py",
        "fastest_uncertainty_reducing_check": "pytest",
        "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "ok",
        "verdict": "deny",
        "required_checks": ["fix app.py"],
        "safe_alternative": "revert",
        "finding_dispositions": [{"id": "B1", "persona": env["personas"][0], "disposition": "CONFIRMED_BLOCKER", "evidence": "bad"}],
    }

    for r_idx in (1, 2):
        res_r = deliberation.adjudicate_verdicts(
            repo_path=str(repo),
            git_state_hash=env["git_state_hash"],
            stage0_report=env["stage0_report"],
            critic_verdicts=critics,
            arbiter_verdict=arb_deny,
            critic_session_audits=audits,
            spec="Loop test",
            panel="ceo_gate",
            session_id="s-loop",
            record_ledger=True,
        )
        assert res_r["verdict"] == "deny"
        assert res_r["meta"]["round_num"] == r_idx

    res_esc = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=env["git_state_hash"],
        stage0_report=env["stage0_report"],
        critic_verdicts=critics,
        arbiter_verdict=arb_deny,
        critic_session_audits=audits,
        spec="Loop test",
        panel="ceo_gate",
        session_id="s-loop",
        record_ledger=True,
    )
    assert res_esc["verdict"] == "deny"
    assert res_esc["escalation"] == "ESCALATED_TO_HUMAN"
    assert res_esc["round_phase"] == "ESCALATED_TO_HUMAN"
    assert ledger.is_session_escalated(str(repo), session_id="s-loop") is True

    # RefinementChurnTracker catches deliverable_present=False and alternating deny/conditional loops
    tracker = contract.RefinementChurnTracker(max_rounds=3)
    for v_lbl, deliv in (("deny", False), ("conditional", True), ("deny", False)):
        tracker.record(verdict_label=v_lbl, source="council", confidence=0.5, criteria_closed_this_round=0, deliverable_present=deliv)
    churn_out = contract.refinement_churn_conclude(tracker, k=4, max_rounds=3)
    assert churn_out.conclude is True and churn_out.reason == "max-non-converging-rounds"

    # stop_stage0: respects ESCALATED_TO_HUMAN for the escalated git_state_hash, blocks on new edits,
    # expires stale subagent wait TTL, and caps attempts
    stop_mod = _load_stop_hook()
    assert stop_mod.evaluate_stop({"conversationId": "s-loop", "workspacePaths": [str(repo)]}) == {"decision": "allow"}
    (repo / "app.py").write_text("def ok():\n    return 2\n", encoding="utf-8")
    assert stop_mod.evaluate_stop({"conversationId": "s-loop", "workspacePaths": [str(repo)]})["decision"] == "continue"

    tx = tmp_path / "stale_wait.jsonl"
    old_ts = time.time() - 1200.0
    tx.write_text(
        json.dumps({"type": "USER_INPUT", "content": "go", "timestamp": old_ts})
        + "\n"
        + json.dumps({"tool_calls": [{"name": "invoke_subagent", "arguments": {"Role": "critic"}}], "timestamp": old_ts})
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("COUNCIL_SUBAGENT_WAIT_TTL_S", "60")
    assert stop_mod._has_pending_subagent_wait(str(tx)) is False

    # Cap stop-hook continuations at 3 per hash
    s_new = "s-cap-hash"
    for _ in range(3):
        assert stop_mod.evaluate_stop({"conversationId": s_new, "workspacePaths": [str(repo)]})["decision"] == "continue"
    assert stop_mod.evaluate_stop({"conversationId": s_new, "workspacePaths": [str(repo)]}) == {"decision": "allow"}

    # RunStore.cancel sets status="cancelled" and _done.set() atomically
    rs = runstore.RunStore(runs_dir=tmp_path / "rs_cancel")
    st, _ = rs.get_or_create("gate", {"action": "a"})
    assert rs.cancel(st.key, reason="stop") is True
    assert st.status == "cancelled" and st._done.is_set()
    assert rs.reap() == []


# ---------------------------------------------------------------------------
# Workstream E: Pyright / TSC Diff-Scoped Static Checks
# ---------------------------------------------------------------------------


def test_workstream_e_autocheck_pyright_and_tsc_diff_scoped(tmp_path: Path) -> None:
    from council import autocheck

    proj = tmp_path / "poly_static"
    (proj / ".venv" / "bin").mkdir(parents=True)
    (proj / "node_modules" / ".bin").mkdir(parents=True)
    (proj / "pyrightconfig.json").write_text("{}\n", encoding="utf-8")
    (proj / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    (proj / "app.py").write_text("x: int = 1\ny: int = 2\n", encoding="utf-8")
    (proj / "view.tsx").write_text("export const a = 1;\nexport const b = 2;\n", encoding="utf-8")

    # Fake pyright and tsc emitting one error inside diff hunk and one pre-existing outside hunk
    pyright_shim = proj / ".venv" / "bin" / "pyright"
    pyright_shim.write_text(
        f"#!{sys.executable}\n"
        "import json\n"
        "print(json.dumps({'generalDiagnostics': ["
        "{'file': 'app.py', 'severity': 'error', 'range': {'start': {'line': 1}}, 'message': 'bad type on line 2'},"
        "{'file': 'app.py', 'severity': 'error', 'range': {'start': {'line': 49}}, 'message': 'old error outside hunk'}"
        "]}))\n",
        encoding="utf-8",
    )
    pyright_shim.chmod(0o755)
    tsc_shim = proj / "node_modules" / ".bin" / "tsc"
    tsc_shim.write_text(
        f"#!{sys.executable}\n"
        "print('view.tsx(2,1): error TS2322: type mismatch in hunk')\n"
        "print('view.tsx(50,1): error TS2322: pre-existing outside hunk')\n",
        encoding="utf-8",
    )
    tsc_shim.chmod(0o755)

    diff_txt = "\n".join([
        "diff --git a/app.py b/app.py",
        "@@ -1,2 +1,2 @@",
        "+y: int = 2",
        "diff --git a/view.tsx b/view.tsx",
        "@@ -1,2 +1,2 @@",
        "+export const b = 2;",
    ])
    res = autocheck.run_diff_scoped_static_checks(str(proj), diff_txt, ["app.py", "view.tsx"])
    assert "pyright" in res["ran"] and "tsc" in res["ran"]
    assert any("pyright:app.py:2:" in e for e in res["diff_errors"])
    assert any("tsc:view.tsx:2:" in e for e in res["diff_errors"])
    assert not any("50" in e for e in res["diff_errors"])
    cids = {r["criterion_id"]: r["status"] for r in res["receipts"]}
    assert cids.get("stage0_pyright_diff") == "fail"
    assert cids.get("stage0_tsc_diff") == "fail"


def test_cross_provider_config_model_not_leaked_into_agy_v2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import config, deliberation

    ws = tmp_path / "ws_cross"
    (ws / "config").mkdir(parents=True)
    (ws / "config" / "config.yaml").write_text(
        "version: 1\nprovider: copilot-cli\nmodel: claude-opus-4.7\nmode: standard\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(ws))
    monkeypatch.setenv("COUNCIL_PROVIDER", "agy")
    monkeypatch.setenv("COUNCIL_BUDGET_PROFILE", "production")
    monkeypatch.delenv("COUNCIL_MODEL", raising=False)
    monkeypatch.delenv("COUNCIL_DELIBERATOR_MODEL", raising=False)

    prov, mdl = config.runtime_provider(config.load_config())
    assert prov == "agy" and mdl == "default"

    eff_p, eff_m = deliberation._resolve_lane("skeptic", "deliberator", {}, prov, mdl)
    assert eff_p == "agy" and eff_m == "gemini-4-hydrogen-high"
    arb_p, arb_m = deliberation._resolve_lane("arbiter", "arbiter", {}, prov, mdl)
    assert arb_p == "agy" and arb_m == "gemini-4-neon-high"


def test_track1a_watchdog_silent_cpu_oscillation_and_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import watchdog

    # 1. choose_runner rejects herdr/unknown runners instead of falling back silently
    with pytest.raises(ValueError):
        watchdog.choose_runner("herdr")
    with pytest.raises(ValueError):
        watchdog.choose_runner("bogus_runner")

    # 2. ProgressTracker: bounded silent-CPU progress succeeds inside cap, then stalls past cap
    monkeypatch.setenv("COUNCIL_VERIFIER_CPU_STALL_S", "30")
    pt = watchdog._ProgressTracker(started=0.0, stall_s=10.0, max_wall_s=100.0, repeat_max=15)
    assert pt.cpu_only_cap == 30.0
    # Initial output at t=1
    loop, stalled, reason = pt.observe(now=1.0, raw_sample="running...", log_size=20, cpu=5, stall_s=10.0)
    assert (loop, stalled, reason) == (False, False, "")
    # Silent CPU work at t=12 (> stall_s=10, <= cpu_only_cap=30): allowed
    loop, stalled, reason = pt.observe(now=12.0, raw_sample="running...", log_size=20, cpu=50, stall_s=10.0)
    assert (loop, stalled, reason) == (False, False, "")
    # Silent CPU past cpu_only_cap (t=35 > 1 + 30): stalls
    loop, stalled, reason = pt.observe(now=35.0, raw_sample="running...", log_size=20, cpu=100, stall_s=10.0)
    assert loop is False and stalled is True and "cpu-only" in reason.lower()

    # 3. Period-2 A/B oscillation detected as VERIFIER_LOOPING
    pt_osc = watchdog._ProgressTracker(started=0.0, stall_s=50.0, max_wall_s=200.0, repeat_max=3)
    for step, line in enumerate(["state A", "state B", "state A", "state B", "state A", "state B"], start=1):
        loop, stalled, reason = pt_osc.observe(now=float(step), raw_sample=line, log_size=10 * step, cpu=step, stall_s=50.0)
    assert loop is True and stalled is False and "period-2" in reason


def test_track1b_zero_tool_enforcement_persistence_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import client, deliberation, forensics

    # 1. forensics.audit_critics_and_verifier rejects tool_calls != 0 and tool_calls=None when stateless
    repo = tmp_path / "repo_1b"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    res_tc = forensics.audit_critics_and_verifier(
        deliberations=[{"persona": "skeptic", "parse_ok": True, "tool_calls": 2, "grounded_citations": []}],
        repo_root=repo,
    )
    assert res_tc["all_clean"] is False
    assert res_tc["critic_session_audits"][0]["status"] == "TOOL_ERROR"
    assert any("stateless_tool_call_violation" in fl for fl in res_tc["critic_session_audits"][0]["flaws"])

    # _enforce_ceo_verdict rejects tool_calls=None / tool_calls_verified=False
    v_unv, reason_unv = deliberation._enforce_ceo_verdict(
        {"verdict": "allow", "confidence": 0.9, "tool_calls": 0, "tool_calls_verified": True},
        [{"persona": "skeptic", "veto": False, "tool_calls": None, "tool_calls_verified": False}],
        stage0_data={"stage0_all_passed": True, "stage0_blockers": []},
        risk_level="low",
        evidence_quality=1.0,
    )
    assert v_unv == "deny" and "tool" in reason_unv.lower()

    # 2. _enforce_ceo_verdict rejects non-zero arbiter_tool_calls and unverified tool_calls
    v_arb, reason_arb = deliberation._enforce_ceo_verdict(
        {"verdict": "allow", "confidence": 0.9, "tool_calls": 1, "tool_calls_verified": True},
        [{"persona": "skeptic", "veto": False, "tool_calls": 0, "tool_calls_verified": True}],
        stage0_data={"stage0_all_passed": True, "stage0_blockers": []},
        risk_level="low",
        evidence_quality=1.0,
    )
    assert v_arb == "deny" and "tool" in reason_arb.lower()

    # 3. _create_stateless_agy_workspace cleans up 0700 tempdir even when CLI call raises
    created_ws: list[Path] = []
    orig_create = client._create_stateless_agy_workspace

    def _spy_create() -> Path:
        p = orig_create()
        created_ws.append(p)
        return p

    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws_1b"))
    monkeypatch.setattr(client, "_create_stateless_agy_workspace", _spy_create)
    monkeypatch.setattr(client.shutil, "which", lambda cmd: "/bin/true" if cmd in ("agy", "agy-bin", "/bin/true") else None)

    async def _boom_exec(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("simulated spawn failure")

    monkeypatch.setattr(client.asyncio, "create_subprocess_exec", _boom_exec)
    with pytest.raises(RuntimeError, match="simulated spawn failure"):
        asyncio.run(client.cli_call("sys", "hello", provider="agy", model="gemini-4-hydrogen-high", stateless=True))
    assert created_ws and not created_ws[0].exists()

    # 4. _count_agy_stream_tool_calls excludes PreToolUse-denied steps while counting executed ones
    stream_sample = "\n".join([
        json.dumps({"event": "step_update", "step_update": {"step_index": 3, "state": "ACTIVE", "step_type": "tool", "tool_name": "run_command"}}),
        json.dumps({"event": "step_update", "step_update": {"step_index": 3, "state": "ERROR", "step_type": "tool", "tool_name": "run_command", "tool_info": {"error": {"type": "TOOL_ERROR", "message": "tool call denied by pre-tool hook: Stateless Council stage"}}}}),
    ])
    assert client._count_agy_stream_tool_calls(stream_sample) == 0
    stream_exec = "\n".join([
        json.dumps({"event": "step_update", "step_update": {"step_index": 3, "state": "ACTIVE", "step_type": "tool", "tool_name": "run_command"}}),
        json.dumps({"event": "step_update", "step_update": {"step_index": 3, "state": "DONE", "step_type": "tool", "tool_name": "run_command"}}),
    ])
    assert client._count_agy_stream_tool_calls(stream_exec) == 1


def test_track1c_validator_receipts_and_autocheck_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import autocheck, contract as contract_mod, deliberation, git_state, probes, verification

    monkeypatch.delenv("AUTOPILOT_VERIFICATION", raising=False)

    # 1. Per-verb flag bypasses blocked
    for bad in (
        "git grep -Oevil foo",
        "git grep --open-files-in-pager=evil foo",
        "git diff --ext-diff",
        "git show --textconv HEAD",
        "sort -o /tmp/out.txt a.txt",
        "sort --compress-program=sh a.txt",
        "sort -T /tmp a.txt",
        "uniq in.txt out.txt",
        "pytest --version",
        "pytest -V",
        "pytest --help",
        "pytest --collect-only",
        "pytest --co",
        "pytest --override-ini=x=1",
        "pytest -o python_files=x.py",
        "pytest --rootdir=/tmp",
        "pytest --basetemp=/tmp/bt",
        "python3 -m pytest --version",
        "python -m pytest --collect-only",
        "cargo test --no-run",
        "grep -f /tmp/pats.txt src/",
        "rg --file=/etc/passwd foo",
        "grep -rf /tmp/pats.txt src/",
    ):
        ok, reason = verification.validate_command(bad)
        assert ok is False, f"Expected blocked: {bad!r} (got ok, reason={reason})"

    for good in (
        "sort -u a.txt",
        "uniq -c a.txt",
        "pytest -q -v tests/test_a.py",
        "grep -f patterns.txt src/",
        "cargo test --offline",
    ):
        ok, reason = verification.validate_command(good)
        assert ok is True, f"Expected allowed: {good!r} ({reason})"

    # 2. run_verifications refuses trivial commands and flags repo-mutating commands
    repo = tmp_path / "repo_1c"
    repo.mkdir()
    _init_git(repo)
    (repo / "a.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    class _FakeAgent:
        _autopilot_verification_exec = True
        _autopilot_verification_workdir = str(repo)
        _autopilot_verification_timeout = 10.0
        _autopilot_verification_budget = 30.0

    contract = contract_mod.AcceptanceContract(
        criteria=(
            contract_mod.Criterion(id="C1", text="t", satisfiability=contract_mod.AGENT_ACHIEVABLE, verify_cmd="true"),
            contract_mod.Criterion(id="C2", text="t", satisfiability=contract_mod.AGENT_ACHIEVABLE, verify_cmd="echo ok"),
        ),
        content_hash="abc",
        source_len=10,
    )
    rep = verification.run_verifications(_FakeAgent(), contract)
    assert all(r.status == "refused" for r in rep.receipts)

    # Mutating command detected via git status snapshot
    mut_contract = contract_mod.AcceptanceContract(
        criteria=(contract_mod.Criterion(id="C3", text="t", satisfiability=contract_mod.AGENT_ACHIEVABLE, verify_cmd="python3 -m pytest -q"),),
        content_hash="def",
        source_len=10,
    )

    def _mutating_run_one(*_a: Any, **_kw: Any) -> verification.Receipt:
        (repo / "dirty.txt").write_text("mutated\n", encoding="utf-8")
        return verification.Receipt("C3", "python3 -m pytest -q", "pass", 0, "1 passed", "", 0.01, "now")

    with monkeypatch.context() as mp:
        mp.setattr(verification, "_run_one", _mutating_run_one)
        rep_mut = verification.run_verifications(_FakeAgent(), mut_contract)
    assert rep_mut.receipts[0].status == "fail"
    assert "mutated" in rep_mut.receipts[0].stderr_tail

    # 3. Missing bash fails closed for pipefail pipelines in both verification._run_one and probes._run_process
    orig_exists = os.path.exists
    with monkeypatch.context() as mp:
        mp.setattr(verification.shutil, "which", lambda *_a, **_kw: None)
        mp.setattr(verification.os.path, "exists", lambda p: False if p == "/bin/bash" else orig_exists(p))
        r_nobash = verification._run_one("pipe_nb", "git status | cat", timeout=5.0, workdir=str(repo), output_cap=500)
        assert r_nobash.status == "error" and "bash required" in r_nobash.stderr_tail
        p_nobash = probes._run_process(probes.ProbeSpec(kind=probes.PROCESS, command="git status | cat", criterion_id="P1"), timeout=5.0, workdir=str(repo))
        assert p_nobash.status == probes.ERROR and "bash required" in p_nobash.summary

    # 4. _compute_scoped_receipt_quality requires non-zero test count & rejects trivial true/echo
    q_unv, b_unv, _ = deliberation._compute_scoped_receipt_quality(
        [{"criterion_id": "stage0_test", "command": "pytest -q", "status": "pass", "stdout_tail": "done", "trusted": True}],
        required_categories=["test"],
        slop_blockers=[],
        ui_changed=False,
    )
    assert q_unv == 0.0 and "unverified_test_count:stage0_test" in b_unv

    # 5. base_ref starting with '-' rejected in git_state and stage0
    assert git_state.get_recent_commit_diff(repo, base_ref="--output=/tmp/pwn") == ("", [])
    s0_bad_ref = deliberation.run_stage0_ground_truth(workdir=str(repo), base_ref="--output=/tmp/pwn", run_autocheck=False)
    assert "invalid_base_ref" in s0_bad_ref["stage0_blockers"] and s0_bad_ref["stage0_all_passed"] is False

    # 6. stage0_no_checks_detected fails closed when substantive edits have 0 checks
    (repo / "dirty.txt").unlink(missing_ok=True)
    (repo / "mod.go").write_text("package main\n", encoding="utf-8")
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "1")
    with monkeypatch.context() as mp:
        mp.setattr(autocheck, "detect_scoped_project_checks", lambda *_a, **_kw: [])
        s0_nocheck = deliberation.run_stage0_ground_truth(workdir=str(repo), run_autocheck=True)
    assert "stage0_no_checks_detected" in s0_nocheck["stage0_blockers"]
    assert s0_nocheck["stage0_all_passed"] is False

    # 7. Root-level test_*.py detection, 35-file batching, pyright crash fail-closed & skip notes
    root_py = tmp_path / "root_py_test"
    root_py.mkdir()
    (root_py / "test_root_only.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")
    assert autocheck.detect_project_checks(str(root_py)).get("test") == "pytest -q"

    proj35 = tmp_path / "proj35"
    (proj35 / ".venv" / "bin").mkdir(parents=True)
    py_names = [f"f_{i:02d}.py" for i in range(35)]
    for fn in py_names:
        (proj35 / fn).write_text("x = 1\n", encoding="utf-8")
    (proj35 / "pyrightconfig.json").write_text("{}", encoding="utf-8")
    ruff_shim = proj35 / ".venv" / "bin" / "ruff"
    ruff_shim.write_text("#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in *f_34.py) echo \"f_34.py:1:1: F401 unused\"; exit 1;; esac\ndone\nexit 0\n", encoding="utf-8")
    ruff_shim.chmod(0o755)
    pyright_shim = proj35 / ".venv" / "bin" / "pyright"
    pyright_shim.write_text("#!/bin/sh\necho 'BAD_JSON' >&2\nexit 2\n", encoding="utf-8")
    pyright_shim.chmod(0o755)
    diff35 = "\n".join(f"diff --git a/{fn} b/{fn}\n@@ -1 +1 @@\n+x = 1" for fn in py_names)
    st35 = autocheck.run_diff_scoped_static_checks(str(proj35), diff35, py_names)
    assert any("f_34.py:1:" in e for e in st35["diff_errors"])
    pr_rec = [r for r in st35["receipts"] if r.get("criterion_id") == "stage0_pyright_diff"]
    assert pr_rec and pr_rec[0]["status"] == "error" and pr_rec[0]["trusted"] is False
    # Missing pyrightconfig records explicit skip note
    (proj35 / "pyrightconfig.json").unlink()
    st_skip = autocheck.run_diff_scoped_static_checks(str(proj35), diff35[:200], py_names[:1])
    assert any(s.get("tool") == "pyright" and s.get("status") == "skipped" for s in st_skip["skipped_checks"])


def test_track2_stop_hook_fail_closed_token_and_round_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    from council import client, git_state, ledger

    stop_mod = _load_stop_hook()
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_t2"))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws_t2"))

    # 1. Corrupt stdin / internal exception in main() fails closed (decision="continue")
    monkeypatch.setattr(sys, "stdin", io.StringIO("{not-valid-json"))
    out_buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out_buf)
    assert stop_mod.main() == 0
    assert json.loads(out_buf.getvalue())["decision"] == "continue"

    # 2. Forged COUNCIL_SUBPROCESS=1 without valid token is rejected on dirty repo;
    #    valid token matching live PID marker is allowed.
    repo = tmp_path / "repo_t2"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    (repo / "app.py").write_text("def ok():\n    return 2\n", encoding="utf-8")

    monkeypatch.setenv("COUNCIL_SUBPROCESS", "1")
    monkeypatch.delenv("COUNCIL_SUBPROCESS_TOKEN", raising=False)
    assert stop_mod.evaluate_stop({"conversationId": "s-forged", "workspacePaths": [str(repo)]})["decision"] == "continue"

    audit_dir = client._audit_root()
    marker = client._write_running_marker(
        audit_dir, "run-t2", "agy", "m", audit_dir / "run-t2.log", ["agy"], os.getpid(), subprocess_token="tok-live-123"
    )
    try:
        monkeypatch.setenv("COUNCIL_SUBPROCESS_TOKEN", "tok-live-123")
        assert stop_mod.evaluate_stop({"conversationId": "s-forged", "workspacePaths": [str(repo)]}) == {"decision": "allow"}
    finally:
        marker.unlink(missing_ok=True)
        monkeypatch.delenv("COUNCIL_SUBPROCESS", raising=False)
        monkeypatch.delenv("COUNCIL_SUBPROCESS_TOKEN", raising=False)

    # 3. Backdated 20-minute-old commit made during session (in transcript) is NOT bypassed
    repo_old = tmp_path / "repo_old_t2"
    repo_old.mkdir()
    _init_git(repo_old)
    old_date = "2020-01-01T00:00:00Z"
    env_old = {**os.environ, "GIT_AUTHOR_DATE": old_date, "GIT_COMMITTER_DATE": old_date}
    (repo_old / "lib.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_old, check=True, env=env_old)
    subprocess.run(["git", "commit", "-q", "-m", "backdated"], cwd=repo_old, check=True, env=env_old)
    tx_mut = tmp_path / "tx_mut.jsonl"
    tx_mut.write_text(
        json.dumps({"type": "USER_INPUT", "content": "edit"}) + "\n"
        + json.dumps({"toolName": "run_command", "arguments": {"CommandLine": f"cd {repo_old} && git commit -m backdated"}}) + "\n",
        encoding="utf-8",
    )
    assert stop_mod.evaluate_stop({
        "conversationId": "s-old",
        "workspacePaths": [str(repo_old)],
        "transcriptPath": str(tx_mut),
    })["decision"] == "continue"

    # 4. Empty git_state_hash fails closed
    with monkeypatch.context() as mp:
        mp.setattr(git_state, "inspect_repo_changes", lambda *_a, **_kw: {"has_substantive_edits": True, "diff_text": "", "untracked_files": [], "git_state_hash": ""})
        assert stop_mod.evaluate_stop({"conversationId": "s-emptyh", "workspacePaths": [str(repo)]})["decision"] == "continue"

    # 5. Round state: rewording spec cannot reset round cap; conditional counts toward cap;
    #    distinct blocker on round 3 does NOT false-escalate; DONE resets counter; deny stays deny.
    monkeypatch.setenv("COUNCIL_MAX_ROUNDS", "5")
    r1 = ledger.advance_round_state(str(repo), session_id="s-rw", goal="Fix bug A", blocker_fingerprints=["b1"], verdict="conditional", max_rounds=5)
    r2 = ledger.advance_round_state(str(repo), session_id="s-rw", goal="Completely reworded spec B", blocker_fingerprints=["b2"], verdict="conditional", max_rounds=5)
    r3 = ledger.advance_round_state(str(repo), session_id="s-rw", goal="Another reword C", blocker_fingerprints=["b3"], verdict="deny", max_rounds=5)
    assert (r1["round_num"], r2["round_num"], r3["round_num"]) == (1, 2, 3)
    assert r3["non_converging"] is False and r3["escalated"] is False
    # Repeating b3 on round 4 triggers non_converging -> ESCALATED_TO_HUMAN
    r4 = ledger.advance_round_state(str(repo), session_id="s-rw", goal="Reword D", blocker_fingerprints=["b3"], verdict="deny", max_rounds=5)
    assert r4["non_converging"] is True and r4["escalated"] is True and r4["phase"] == "ESCALATED_TO_HUMAN"
    # Clean allow resets counter
    r_done = ledger.advance_round_state(str(repo), session_id="s-rw", goal="Clean", blocker_fingerprints=[], verdict="allow", max_rounds=5)
    assert r_done["round_num"] == 0 and r_done["phase"] == "DONE" and r_done["escalated"] is False

    # 6. Escalation still runs slop_scan BEFORE escalation allow, and cap release writes UNVERIFIED_STOP
    h_repo = git_state.compute_git_state_hash(repo)
    ledger.advance_round_state(str(repo), session_id="s-slop-esc", git_state_hash=h_repo, blocker_fingerprints=["x"], verdict="deny", max_rounds=1)
    assert ledger.is_session_escalated(str(repo), session_id="s-slop-esc", git_state_hash=h_repo) is True
    (repo / "app.py").write_text("def ok():\n    " + "raise " + "NotImplementedError('stub')\n", encoding="utf-8")
    assert stop_mod.evaluate_stop({"conversationId": "s-slop-esc", "workspacePaths": [str(repo)]})["decision"] == "continue"

    for _ in range(4):
        stop_mod.evaluate_stop({"conversationId": "s-unv-stop", "workspacePaths": [str(repo)]})
    rows = ledger.query_ledger(project_root=str(repo), session_id="s-unv-stop", limit=20)
    assert any(row.get("tool") == "stop_hook" and row.get("verdict") == "unverified_stop" for row in rows)


def test_track3_sharding_fencing_v2_unification_deadline_registry_and_installer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import (
        cli,
        client,
        daemon,
        deliberation,
        dossier,
        findings_registry,
        forensics,
        ledger,
        profiles,
        prompts,
    )

    # 1. Adaptive Diff Sharding: multi-file + huge single hunk splits with 100% coverage
    big_hunk = "\n".join(f"+line_{i:04d} = {i}" for i in range(400))
    full_diff = (
        f"diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1,1 +1,400 @@\n{big_hunk}\n"
        "diff --git a/src/b.py b/src/b.py\n--- a/src/b.py\n+++ b/src/b.py\n@@ -1,1 +1,2 @@\n+b = 2\n"
    )
    shards = dossier.split_diff_into_shards(full_diff, max_shard_diff_chars=2500)
    assert len(shards) >= 3
    covered_files = {f for s in shards for f in s["files"]}
    assert "src/a.py" in covered_files and "src/b.py" in covered_files
    joined = "".join(s["diff"] for s in shards)
    assert "+line_0000 = 0" in joined and "+line_0399 = 399" in joined and "+b = 2" in joined

    # 2. Untracked preview emits [TRUNCATED: X/Y LINES] when bounded, full when include_full=True
    repo = tmp_path / "repo_t3"
    repo.mkdir()
    _init_git(repo)
    (repo / "big_new.py").write_text("\n".join(f"x_{i} = {i}" for i in range(200)) + "\n", encoding="utf-8")
    pv_bounded = deliberation._build_untracked_diff_preview(repo, ["big_new.py"], max_total_chars=50000, include_full=False)
    assert "[TRUNCATED: 120/200 LINES" in pv_bounded
    pv_full = deliberation._build_untracked_diff_preview(repo, ["big_new.py"], include_full=True)
    assert "+x_199 = 199" in pv_full and "TRUNCATED" not in pv_full

    # 3. Nonce fencing & verification_requests JSON newline collapse
    env_txt = prompts.build_blind_envelope("Spec", real_diff="+x=1", stage0_block="ok", builder_claim="hi", blind=False)
    assert "<<ORIGINAL_SPEC " in env_txt and "<<GIT_DIFF " in env_txt and "<<BUILDER_CLAIM " in env_txt

    # 4. Deadline finite validation, _circuit_window_s >= 300, non-transient error classifier
    for bad_t in (float("nan"), float("inf"), 0.0, -5.0):
        with pytest.raises(ValueError):
            client.Deadline(bad_t)
    assert client._circuit_window_s() >= 300.0
    assert client._is_transient_backend_error(RuntimeError("--effort is not supported for model")) is False
    assert client._is_transient_backend_error(RuntimeError("--output-format stream-json error")) is False
    assert client._is_transient_backend_error(RuntimeError("stream closed unexpectedly")) is True

    # 5. CLI exit codes 0/1/2 for gate & review-diff, and ledger v1 rejection
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_t3"))
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "offline-same-model")
    monkeypatch.setattr(sys, "argv", ["council", "gate", "--json", "--workdir", str(repo), "Ship change"])
    rc_gate = cli.main()
    assert rc_gate in (1, 2)

    ledger.record_decision(
        tool="gate",
        objective="legacy v1",
        result={"verdict": "allow", "confidence": 0.9, "meta": {"pipeline": "council_v1", "panel": "ceo_gate"}},
        project_root=str(repo),
        git_state_hash="h_v1",
        stage0_payload={"stage0_all_passed": True},
        session_id="s-v1",
    )
    assert ledger.has_fresh_verdict("h_v1", project_root=str(repo), session_id="s-v1", require_stage0_pass=True) is None
    # Verify 0700/0600 permissions
    proj_dir = ledger.project_ledger_dir(str(repo))
    assert (proj_dir.stat().st_mode & 0o777) == 0o700
    assert ((proj_dir / "ledger.db").stat().st_mode & 0o777) == 0o600

    # 6. Ellipsis matching tightened (<6 chars rejected, out-of-window rejected) & DA-03 per-critic scope
    (repo / "m.py").write_text("def a():\n    return 1\n" + ("# filler\n" * 120) + "def z():\n    return 2\n", encoding="utf-8")
    st_short, _ = forensics._check_quote_against_file(repo, "m.py", 1, "def ... return")
    assert st_short == "fabricated"
    st_far, _ = forensics._check_quote_against_file(repo, "m.py", 1, "def a(): ... def z():")
    assert st_far == "fabricated"

    # DA-03: Stage 2 confirmed defect on critic_a does NOT excuse vetoing critic_b's minor slip
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
    env_da = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Check DA-03", panel="fast", session_id="s-da03")
    p_a, p_b = env_da["personas"][0], env_da["personas"][1]
    critics_da = []
    for p in env_da["personas"]:
        c = {
            "persona": p, "role": p.title(), "lens": "l", "claim": "ok", "confidence": 0.9,
            "evidence": ["a.py:1"], "assumptions": ["a"], "falsifier": "f", "user_agreement_risk": "low",
            "best_counterargument": "b", "key_points": ["a.py:1"], "sources": ["a.py:1"],
            "grounded_citations": ["a.py:1"], "veto": (p == p_b), "veto_reason": ("v" if p == p_b else ""),
        }
        if p == p_a:
            c["verification_requests"] = [{"id": "VR-A", "target": "a.py", "instruction": "Check a.py"}]
        critics_da.append(c)
    audits_da = [
        {"persona": p, "reliability": ("medium" if p == p_b else "high"), "status": ("MINOR_CITATION_SLIP" if p == p_b else "CLEAN"), "session_ok": True, "flaws": []}
        for p in env_da["personas"]
    ]
    vr_da = {
        "ran": True, "provider": "agy", "strategy": "deep_tmux",
        "attributed": [{"request_ids": ["VR-A"], "personas": [p_a], "item": "Check a.py"}],
        "manifest": [{"request_id": "VR-A", "status": "CONFIRMED_DEFECT", "observed_excerpt": "x = 1"}],
        "receipts": [{"criterion_id": "VR-A", "command": "cat a.py", "status": "fail", "exit_code": 1, "stderr_tail": "x = 1"}],
    }
    monkeypatch.setattr(forensics, "audit_verifier_manifest", lambda *_a, **_kw: {"ok": True, "issues": [], "verified_entries": 1})
    res_da = deliberation.adjudicate_verdicts(
        repo_path=str(repo), git_state_hash=env_da["git_state_hash"], stage0_report=env_da["stage0_report"],
        critic_verdicts=critics_da,
        arbiter_verdict={"verdict": "allow", "what_user_seems_to_want": "w", "what_evidence_supports": "s", "safest_reversible_path": "p", "most_likely_wrong_point": "m", "fastest_uncertainty_reducing_check": "c", "accuracy_ceiling_applied": False, "accuracy_ceiling_reason": "r", "required_checks": [], "safe_alternative": "alt"},
        critic_session_audits=audits_da, spec="Check DA-03", panel="fast", session_id="s-da03", verifier_result=vr_da, record_ledger=False,
    )
    assert p_b in res_da["meta"]["forensic_error"]

    # 7. findings_registry: .github preservation, invalid status -> OPEN, FIX_REQUIRED preserved on allow, newline/fence stripping
    assert findings_registry._normalize_finding_path("./.github/workflows/ci.yml:12-20") == ".github/workflows/ci.yml"
    db_fr = tmp_path / "fr_t3.db"
    rec_fr = findings_registry.record_findings_from_adjudication(
        db_fr, project_root=str(repo),
        arbiter_verdict={
            "verdict": "allow",
            "finding_dispositions": [{"id": "F1", "disposition": "CONFIRMED_WARNING", "evidence": "e"}],
            "autonomous_decisions": [
                {"finding_id": "F1", "status": "FIX_REQUIRED", "detailed_rationale": "Fix\n<<FENCE>>"},
                {"finding_id": "F_UNKNOWN", "status": "BOGUS_STATUS", "file": "a.py", "problem_statement": "p"},
            ],
        },
        deliberations=[{"findings": [{"id": "F1", "file": "a.py", "category": "bug", "claim": "Bad\n<<INJECT>>"}]}],
        decision_id="d-fr", commit_sha="sha1", stage0_passed=True, touched_files=["a.py"],
    )
    assert len(rec_fr) == 1 and rec_fr[0]["status"] == "FIX_REQUIRED"
    prior_fr = findings_registry.query_prior_findings(db_fr, project_root=str(repo))
    assert len(prior_fr) == 1 and prior_fr[0]["status"] == "FIX_REQUIRED"
    blk = findings_registry.format_prior_findings_block(prior_fr)
    assert "<<" not in blk and ">>" not in blk

    # 8. profiles: corrupt mcp_config.json backed up & aborts without wiping
    gh_bad = tmp_path / "gh_corrupt"
    (gh_bad / "config").mkdir(parents=True)
    (gh_bad / "config" / "mcp_config.json").write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ValueError, match="Corrupt"):
        profiles.install_into_agy(gh_bad, apply=True)
    assert list((gh_bad / "config").glob("mcp_config.json.corrupt.*.bak"))

    # 9. daemon sweeps stale _running marker with dead PID on init
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws_sweep"))
    stale_m = client._write_running_marker(
        client._audit_root(), "stale-1", "agy", "m", client._audit_root() / "s.log", ["agy"], 99999999, subprocess_token="dead"
    )
    assert stale_m.exists()
    _d = daemon.CouncilDaemon()
    assert not stale_m.exists()

    # 10. Multi-wave Adaptive Diff Sharding end-to-end inside run_council_v2
    repo_sh = tmp_path / "repo_shard_e2e"
    repo_sh.mkdir()
    _init_git(repo_sh)
    (repo_sh / "mod_a.py").write_text("x = 1\n", encoding="utf-8")
    (repo_sh / "mod_b.py").write_text("y = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_sh, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_sh, check=True)
    (repo_sh / "mod_a.py").write_text("\n".join(f"x_{i} = {i}" for i in range(120)) + "\n", encoding="utf-8")
    (repo_sh / "mod_b.py").write_text("\n".join(f"y_{i} = {i}" for i in range(120)) + "\n", encoding="utf-8")
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    monkeypatch.setenv("COUNCIL_PROMPT_MAX_CHARS", "6000")
    res_sh = deliberation.run_council_v2("Review sharded diff", repo_path=str(repo_sh), panel="fast", session_id="s-sh")
    assert res_sh["meta"]["shard_coverage"]["shards"] >= 2
    assert res_sh["meta"]["prompt_truncated"] is False
    assert res_sh["meta"]["prompt_chars"] > 0


def test_track4a_mutation_guards_m1_to_c2_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import findings_registry, forensics, ledger, profiles, verification, verifier_agent

    # M1: || and ; exit-code-masking chain operators blocked in validate_command
    assert verification.validate_command("pytest -q || true")[0] is False
    assert verification.validate_command("pytest -q; true")[0] is False

    # M7b: standalone autonomous_decisions invalid status -> OPEN; FIXED blocked on deny
    db_m = tmp_path / "m7b.db"
    res_m7 = findings_registry.record_findings_from_adjudication(
        db_m,
        project_root=str(tmp_path),
        arbiter_verdict={
            "verdict": "deny",
            "autonomous_decisions": [
                {"finding_id": "A1", "status": "INVALID_ST", "file": "x.py", "problem_statement": "p1"},
                {"finding_id": "A2", "status": "FIXED", "file": "x.py", "problem_statement": "p2"},
            ],
        },
        deliberations=[],
        decision_id="d-m7",
        stage0_passed=False,
        touched_files=["x.py"],
    )
    assert [r["status"] for r in res_m7] == ["OPEN", "OPEN"]

    # M9: findings_registry DB write errors surface loudly (never swallowed)
    bad_db = tmp_path / "not_a_dir"
    bad_db.write_text("file-blocking-dir", encoding="utf-8")
    with pytest.raises(OSError):
        findings_registry.upsert_finding_resolution(
            bad_db / "nested.db",
            project_root=str(tmp_path),
            finding_key="k9",
            title="t",
        )

    # M12: profiles._smoke_check_mcp_python failure path skips overwriting mcp_config.json
    gh_m12 = tmp_path / "gh_m12"
    (gh_m12 / "config").mkdir(parents=True)
    cfg_m12 = gh_m12 / "config" / "mcp_config.json"
    cfg_m12.write_text(json.dumps({"mcpServers": {"keep": {"command": "echo"}}}), encoding="utf-8")
    monkeypatch.setattr(profiles, "_smoke_check_mcp_python", lambda *_a, **_kw: (False, "smoke fail"))
    res_m12 = profiles.install_into_agy(gh_m12, apply=True)
    assert res_m12["mcp_smoke_ok"] is False
    assert "council" not in json.loads(cfg_m12.read_text(encoding="utf-8"))["mcpServers"]
    assert "keep" in json.loads(cfg_m12.read_text(encoding="utf-8"))["mcpServers"]

    # T2-1: round cap applies across mixed conditional + deny rounds
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_m"))
    for _ in range(2):
        r_c = ledger.advance_round_state(str(tmp_path), session_id="s-t21", verdict="conditional", max_rounds=3)
        assert r_c["escalated"] is False
    r_cap = ledger.advance_round_state(str(tmp_path), session_id="s-t21", verdict="deny", max_rounds=3)
    assert r_cap["escalated"] is True and r_cap["phase"] == "ESCALATED_TO_HUMAN"

    # T2-8: stop_stage0 cap release persists UNVERIFIED_STOP row in ledger
    stop_mod = _load_stop_hook()
    repo_t28 = tmp_path / "repo_t28"
    repo_t28.mkdir()
    _init_git(repo_t28)
    (repo_t28 / "f.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_t28, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_t28, check=True)
    (repo_t28 / "f.py").write_text("x = 2\n", encoding="utf-8")
    for _ in range(4):
        stop_mod.evaluate_stop({"conversationId": "s-t28", "workspacePaths": [str(repo_t28)]})
    rows_t28 = ledger.query_ledger(project_root=str(repo_t28), session_id="s-t28", limit=10)
    assert any(r.get("tool") == "stop_hook" and r.get("verdict") == "unverified_stop" for r in rows_t28)

    # C2-1: build_brief_attributed keeps >120-char shared-prefix falsifiers distinct via SHA-256
    pref = "S" * 130
    attr_c21 = verifier_agent.build_brief_attributed(
        "Check",
        [
            {"persona": "c1", "falsifier": pref + " alpha"},
            {"persona": "c2", "falsifier": pref + " beta"},
        ],
    )
    assert len(attr_c21) == 2

    # C2-5: forensics ellipsis matching rejects <6 non-whitespace char segments
    (repo_t28 / "c25.py").write_text("def fn():\n    return 1\n", encoding="utf-8")
    st_c25, _ = forensics._check_quote_against_file(repo_t28, "c25.py", 1, "def ... return")
    assert st_c25 == "fabricated"


def test_post_shard_review_five_blocker_fixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import client, deliberation, ledger, verifier_agent

    # 1. _arbiter_output preserves prompt_truncated=True & adjudicate_verdicts denies BEFORE ledger/round_state
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_ps"))
    repo = tmp_path / "repo_ps"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    monkeypatch.setattr(
        deliberation,
        "call_model",
        lambda *_a, **_kw: client.ModelResponse(
            text=json.dumps({
                "what_user_seems_to_want": "ship", "what_evidence_supports": "ok",
                "safest_reversible_path": "merge", "most_likely_wrong_point": "none",
                "fastest_uncertainty_reducing_check": "none",
                "accuracy_ceiling_applied": False, "accuracy_ceiling_reason": "ok",
                "verdict": "allow", "required_checks": [], "safe_alternative": "revert",
            }),
            tokens=10,
            tool_calls=0,
            tool_calls_verified=True,
            prompt_truncated=True,
        ),
    )
    arb_rec = deliberation._arbiter_output(
        "Ship", [{"persona": "skeptic", "confidence": 0.9, "parse_ok": True, "grounded_citations": ["app.py:1"]}],
        provider="agy", model="gemini-4-neon-high", evidence_search=False, max_tokens=200,
    )
    assert arb_rec["prompt_truncated"] is True

    env = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Trunc test", panel="fast", session_id="s-trunc")
    critics = [
        {
            "persona": p, "role": p.title(), "lens": "l", "claim": "ok", "confidence": 0.9,
            "evidence": ["app.py:1"], "assumptions": ["a"], "falsifier": "f",
            "user_agreement_risk": "low", "best_counterargument": "b", "key_points": ["app.py:1"],
            "sources": ["app.py:1"], "grounded_citations": ["app.py:1"], "veto": False, "veto_reason": "",
        }
        for p in env["personas"]
    ]
    audits = [{"persona": p, "reliability": "high", "status": "CLEAN", "session_ok": True, "flaws": []} for p in env["personas"]]
    res_trunc = deliberation.adjudicate_verdicts(
        repo_path=str(repo), git_state_hash=env["git_state_hash"], stage0_report=env["stage0_report"],
        critic_verdicts=critics, arbiter_verdict=arb_rec, critic_session_audits=audits,
        spec="Trunc test", panel="fast", session_id="s-trunc", record_ledger=True,
    )
    assert res_trunc["verdict"] == "deny"
    assert res_trunc["meta"]["forensic_error"] == "binary_prompt_truncation_detected"
    rows = ledger.query_ledger(project_root=str(repo), session_id="s-trunc", limit=5)
    assert rows and rows[0]["verdict"] == "deny"
    rs = ledger.get_round_state(str(repo), session_id="s-trunc")
    assert rs is not None and rs["phase"] != "DONE"

    # 2. prepare_blind_envelope(diff=fake_diff) enforces DIFF_MISMATCH when allow_synthetic_diff is None
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    env_fake = deliberation.prepare_blind_envelope(
        repo_path=str(repo), spec="Fake diff", panel="fast", diff="diff --git a/bogus.py b/bogus.py\n+++ b/bogus.py\n+z = 1\n",
    )
    assert any("DIFF_MISMATCH" in b for b in env_fake["stage0_report"]["stage0_blockers"])

    # 3. stop_stage0._transcript_has_repo_mutation rejects sibling prefix /work/repo-other for /work/repo
    stop_mod = _load_stop_hook()
    work_dir = tmp_path / "work"
    repo_main = work_dir / "repo"
    repo_other = work_dir / "repo-other"
    repo_main.mkdir(parents=True)
    repo_other.mkdir(parents=True)
    tx_sib = tmp_path / "tx_sib.jsonl"
    tx_sib.write_text(
        json.dumps({"toolName": "edit_file", "arguments": {"Path": str(repo_other / "x.py")}}) + "\n"
        + json.dumps({"toolName": "run_command", "arguments": {"CommandLine": f"cd {repo_other} && git commit -m x"}}) + "\n",
        encoding="utf-8",
    )
    assert stop_mod._transcript_has_repo_mutation(str(tx_sib), str(repo_main)) is False

    # 4. Sharded run_council_v2 passes cross-shard scope note and bounded redelib_base_ctx to Stage 2 re-deliberation
    monkeypatch.undo()
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_ps2"))
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "offline-same-model")
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    monkeypatch.setenv("COUNCIL_PROMPT_MAX_CHARS", "6000")
    (repo / "m1.py").write_text("\n".join(f"a_{i} = {i}" for i in range(120)) + "\n", encoding="utf-8")
    (repo / "m2.py").write_text("\n".join(f"b_{i} = {i}" for i in range(120)) + "\n", encoding="utf-8")

    seen_contexts: list[str] = []
    delib_call_idx = {"n": 0}
    orig_run_delibs = deliberation._run_deliberators

    def _spy_run_delibs(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        delib_call_idx["n"] += 1
        if kwargs.get("context_by_persona"):
            seen_contexts.extend(kwargs["context_by_persona"].values())
        else:
            seen_contexts.append(str(kwargs.get("context") or ""))
        res_d = orig_run_delibs(*args, **kwargs)
        # Wave 1 (sharded calls before re-deliberation) emits a provisional veto on res_d[0]
        # and an unaddressed veto on res_d[1]; Wave 2 clears res_d[0] after Stage 2 receipts.
        if not kwargs.get("context_by_persona"):
            if res_d:
                res_d[0]["veto"] = True
                res_d[0]["veto_reason"] = "wave1 provisional veto"
                res_d[0]["verdict"] = "deny"
                res_d[0]["grounded_citations"] = ["m1.py:1"]
                res_d[0]["findings"] = [{"id": "F-W1", "file": "m1.py", "category": "bug", "claim": "wave1-disproven-1", "severity": "blocker"}]
            if len(res_d) > 1:
                res_d[1]["veto"] = True
                res_d[1]["veto_reason"] = "wave1 unreevaluated veto"
                res_d[1]["grounded_citations"] = ["m2.py:1"]
                res_d[1]["findings"] = [{"id": "F-W2", "file": "m2.py", "category": "bug", "claim": "wave1-blocker-kept", "severity": "blocker"}]
        else:
            for item_d in res_d:
                item_d["verdict"] = "allow"
                item_d["veto"] = False
                item_d["veto_reason"] = ""
                item_d["findings"] = []
        return res_d

    monkeypatch.setattr(deliberation, "_run_deliberators", _spy_run_delibs)
    monkeypatch.setattr(verifier_agent, "verification_enabled", lambda *_a, **_kw: True)
    monkeypatch.setattr(verifier_agent, "build_brief", lambda *_a, **_kw: ["check m1"])
    large_findings = [
        {
            "label": f"VR-{idx}",
            "status": "fail" if idx == 1 else "pass",
            "detail": f"Detail {idx} " + ("X" * 350),
            "command": f"pytest -k test_{idx}",
        }
        for idx in range(1, 26)
    ]
    monkeypatch.setattr(
        verifier_agent,
        "run_verification",
        lambda *_a, **_kw: {
            "ran": True, "provider": "agy", "strategy": "local_readonly",
            "findings": large_findings,
            "receipts": [
                {
                    "criterion_id": f["label"],
                    "command": f["command"],
                    "status": f["status"],
                    "exit_code": 1 if f["status"] == "fail" else 0,
                    "stdout_tail": f["detail"],
                }
                for f in large_findings
            ],
        },
    )
    first_persona = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="p", panel="fast")["personas"][0]
    monkeypatch.setattr(verifier_agent, "findings_for_persona", lambda vr, pid: vr["findings"] if pid == first_persona else [])
    res_sh_rd = deliberation.run_council_v2("Shard redelib test", repo_path=str(repo), panel="fast", session_id="s-sh-rd")
    assert any("Scope note: Other changed files are audited in parallel shards" in c for c in seen_contexts)
    redelib_ctxs = [c for c in seen_contexts if "[Findings for your specific concerns]" in c]
    assert redelib_ctxs and all(len(c) < 6000 for c in redelib_ctxs)
    by_p = {d["persona"]: d for d in res_sh_rd["deliberations"]}
    assert by_p[first_persona].get("veto") is False
    assert any(d.get("veto") is True and "wave1 unreevaluated veto" in str(d.get("veto_reason") or "") for d in res_sh_rd["deliberations"])
    assert any("wave1-blocker-kept" in str(f.get("claim") or "") for d in res_sh_rd["deliberations"] for f in (d.get("findings") or []))


def test_live_audit_d259a27_13_blocker_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    import sqlite3
    from council import (
        autocheck,
        client,
        deliberation,
        findings_registry,
        forensics,
        ledger,
        parsing,
        verification,
        watchdog,
    )

    # #1 & #2: coerce_deliberator / coerce_arbiter / adjudicate_verdicts preserve & enforce tool_calls, tool_calls_verified, prompt_truncated
    repo = tmp_path / "repo_13"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    cd = parsing.coerce_deliberator(
        {"persona": "skeptic", "claim": "ok", "confidence": 0.8, "tool_calls": 0, "tool_calls_verified": False, "prompt_truncated": True},
        persona="skeptic", role="Skeptic", lens="l", model="m", raw_text="{}", parse_ok=True,
    )
    assert cd["tool_calls"] == 0 and cd["tool_calls_verified"] is False and cd["prompt_truncated"] is True

    ca = parsing.coerce_arbiter(
        {"verdict": "allow", "what_user_seems_to_want": "w", "what_evidence_supports": "s", "safest_reversible_path": "p", "most_likely_wrong_point": "m", "fastest_uncertainty_reducing_check": "c", "accuracy_ceiling_applied": False, "accuracy_ceiling_reason": "r", "required_checks": [], "safe_alternative": "a", "tool_calls": None, "tool_calls_verified": False, "prompt_truncated": True},
        raw_text="{}", parse_ok=True,
    )
    assert ca["tool_calls"] is None and ca["tool_calls_verified"] is False and ca["prompt_truncated"] is True

    env = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Audit 13", panel="fast", session_id="s-13")
    base_critics = [
        {
            "persona": p, "role": p.title(), "lens": "l", "claim": "ok", "confidence": 0.8,
            "evidence": ["app.py:1"], "assumptions": ["a"], "falsifier": "f",
            "user_agreement_risk": "low", "best_counterargument": "b", "key_points": ["app.py:1"],
            "sources": ["app.py:1"], "grounded_citations": ["app.py:1"], "veto": False, "veto_reason": "",
            "tool_calls": 0, "tool_calls_verified": True, "prompt_truncated": False,
        }
        for p in env["personas"]
    ]
    good_arb = {
        "verdict": "allow", "what_user_seems_to_want": "w", "what_evidence_supports": "s",
        "safest_reversible_path": "p", "most_likely_wrong_point": "m",
        "fastest_uncertainty_reducing_check": "c", "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "r", "required_checks": [], "safe_alternative": "a",
        "tool_calls": 0, "tool_calls_verified": True, "prompt_truncated": False,
    }
    good_audits = [{"persona": p, "reliability": "high", "status": "CLEAN", "session_ok": True, "flaws": []} for p in env["personas"]]

    bad_critic_tc = [dict(c) for c in base_critics]
    bad_critic_tc[0]["tool_calls"] = None
    res_c_none = deliberation.adjudicate_verdicts(
        repo_path=str(repo), git_state_hash=env["git_state_hash"], stage0_report=env["stage0_report"],
        critic_verdicts=bad_critic_tc, arbiter_verdict=good_arb, critic_session_audits=good_audits,
        spec="Audit 13", panel="fast", session_id="s-13-cn", record_ledger=False,
    )
    assert res_c_none["verdict"] == "deny" and "tool-call" in res_c_none["meta"]["forensic_error"].lower()

    bad_critic_uv = [dict(c) for c in base_critics]
    bad_critic_uv[0]["tool_calls_verified"] = False
    res_c_uv = deliberation.adjudicate_verdicts(
        repo_path=str(repo), git_state_hash=env["git_state_hash"], stage0_report=env["stage0_report"],
        critic_verdicts=bad_critic_uv, arbiter_verdict=good_arb, critic_session_audits=good_audits,
        spec="Audit 13", panel="fast", session_id="s-13-cu", record_ledger=False,
    )
    assert res_c_uv["verdict"] == "deny" and "unverified" in res_c_uv["meta"]["forensic_error"].lower()

    bad_arb_uv = dict(good_arb, tool_calls_verified=False)
    res_a_uv = deliberation.adjudicate_verdicts(
        repo_path=str(repo), git_state_hash=env["git_state_hash"], stage0_report=env["stage0_report"],
        critic_verdicts=base_critics, arbiter_verdict=bad_arb_uv, critic_session_audits=good_audits,
        spec="Audit 13", panel="fast", session_id="s-13-au", record_ledger=False,
    )
    assert res_a_uv["verdict"] == "deny" and "arbiter" in res_a_uv["meta"]["forensic_error"].lower()

    # #3: Stateless providers & forensics
    monkeypatch.setenv("COUNCIL_COPILOT_TOOLS", "read_file,grep")
    cop_cmd = client._cli_command("copilot-cli", "gpt-5", "hi", stateless=True)
    idx_at = cop_cmd.index("--available-tools")
    assert cop_cmd[idx_at + 1] == ""

    class _Stream:
        def __init__(self, data: bytes) -> None:
            self._data = data
            self._read = False

        async def read(self, _n: int = -1) -> bytes:
            if self._read:
                return b""
            self._read = True
            return self._data

    class _Stdin:
        def write(self, _data: bytes) -> None:
            return None

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

    async def _fake_exec(*_a: Any, **_kw: Any):
        class _P:
            pid = 999999
            returncode = 0
            stdin = _Stdin()
            stdout = _Stream(b"ok")
            stderr = _Stream(b"")

            async def wait(self) -> int:
                return 0

            def kill(self) -> None:
                return None

        return _P()

    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws_13"))
    monkeypatch.setattr(client.asyncio, "create_subprocess_exec", _fake_exec)
    monkeypatch.setattr(client.shutil, "which", lambda *_a: "/usr/bin/true")
    r_cop = asyncio.run(client.cli_call("sys", "hi", provider="copilot-cli", model="gpt-5", stateless=True))
    assert r_cop.tool_calls == 0 and r_cop.tool_calls_verified is True
    r_codex_plain = asyncio.run(client.cli_call("sys", "hi", provider="codex", model="gpt-5.3-codex", stateless=True))
    assert r_codex_plain.tool_calls is None and r_codex_plain.tool_calls_verified is False

    async def _fake_codex_jsonl_exec(*_a: Any, **_kw: Any):
        class _PC:
            pid = 999998
            returncode = 0
            stdin = _Stdin()
            stdout = _Stream(
                (
                    json.dumps({"type": "thread.started", "thread_id": "th-1"})
                    + "\n"
                    + json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "codex-clean"}})
                    + "\n"
                ).encode("utf-8")
            )
            stderr = _Stream(b"")

            async def wait(self) -> int:
                return 0

            def kill(self) -> None:
                return None

        return _PC()

    monkeypatch.setattr(client.asyncio, "create_subprocess_exec", _fake_codex_jsonl_exec)
    r_codex_ok = asyncio.run(client.cli_call("sys", "hi", provider="codex", model="gpt-5.3-codex", stateless=True))
    assert r_codex_ok.text == "codex-clean" and r_codex_ok.tool_calls == 0 and r_codex_ok.tool_calls_verified is True

    with pytest.raises(ValueError, match="Stateless zero-tool isolation is not supported for provider 'gemini-cli'"):
        asyncio.run(client.cli_call("sys", "hi", provider="gemini-cli", model="gemini-4", stateless=True))

    fa = forensics.audit_critics_and_verifier(
        deliberations=[{"persona": "skeptic", "parse_ok": True, "tool_calls": 0, "tool_calls_verified": False, "grounded_citations": ["app.py:1"]}],
        repo_root=repo,
    )
    assert fa["all_clean"] is False and fa["critic_session_audits"][0]["status"] == "TOOL_ERROR"
    fa_none = forensics.audit_critics_and_verifier(
        deliberations=[{"persona": "skeptic", "parse_ok": True, "tool_calls": None, "tool_calls_verified": True, "grounded_citations": ["app.py:1"]}],
        repo_root=repo,
    )
    assert fa_none["all_clean"] is False and fa_none["critic_session_audits"][0]["status"] == "TOOL_ERROR"

    # #5: Validator flags
    for bad_cmd in (
        "pytest -c /tmp/evil.ini",
        "pytest --config-file=/tmp/evil.ini",
        "pytest --confcutdir=/tmp",
        "pytest -p arbitrary_plugin",
        "rg --hostname-bin /tmp/evil foo",
        "pytest -o foo=bar",
        "pytest --pyargs evil",
        "git grep -f /tmp/pats foo",
        "git grep --file=/tmp/pats foo",
        "git -C . grep -f /tmp/pats foo",
        "git grep -nOsh foo",
        "git grep --open-files-in-pager=sh foo",
        "git grep --no-index foo",
    ):
        assert verification.validate_command(bad_cmd)[0] is False, f"Expected reject: {bad_cmd}"
    assert verification.validate_command("pytest -rs -q")[0] is True
    assert verification.validate_command("pytest -rp")[0] is True

    # #6: Autocheck hardening (repo-escaping venv symlink, pyright/tsc exit-0 + stderr, unmodified caller, clippy fail/timeout/exception)
    proj = tmp_path / "ac_proj"
    (proj / ".venv" / "bin").mkdir(parents=True)
    (proj / "node_modules" / ".bin").mkdir(parents=True)
    outside_ruff = tmp_path / "outside_ruff"
    outside_ruff.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    outside_ruff.chmod(0o755)
    (proj / ".venv" / "bin" / "ruff").symlink_to(outside_ruff)
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    (proj / "pyproject.toml").write_text("", encoding="utf-8")
    (proj / "pyrightconfig.json").write_text("{}", encoding="utf-8")
    (proj / "tsconfig.json").write_text("{}", encoding="utf-8")
    (proj / "Cargo.toml").write_text("[package]\nname='x'\nversion='0.1.0'\n", encoding="utf-8")
    (proj / "app.py").write_text("x = 1\n", encoding="utf-8")
    (proj / "view.tsx").write_text("export const a = 1;\n", encoding="utf-8")
    (proj / "caller.ts").write_text("import { a } from './view';\n", encoding="utf-8")
    (proj / "lib.rs").write_text("pub fn f() {}\n", encoding="utf-8")

    # pyright & tsc exit 0 + stderr -> error & untrusted
    pyright_shim = proj / ".venv" / "bin" / "pyright"
    pyright_shim.write_text("#!/bin/sh\necho '{\"generalDiagnostics\": []}'\necho 'fatal stderr' >&2\nexit 0\n", encoding="utf-8")
    pyright_shim.chmod(0o755)
    tsc_shim = proj / "node_modules" / ".bin" / "tsc"
    tsc_shim.write_text("#!/bin/sh\necho 'tsc fatal stderr' >&2\nexit 0\n", encoding="utf-8")
    tsc_shim.chmod(0o755)
    cargo_shim = proj / ".venv" / "bin" / "cargo"
    cargo_shim.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    cargo_shim.chmod(0o755)
    monkeypatch.setattr(
        autocheck._verification,
        "_run_one",
        lambda cid, cmd, **_kw: verification.Receipt(
            criterion_id=cid,
            command=cmd,
            status="timeout",
            exit_code=124,
            stdout_tail="",
            stderr_tail="timed out",
            duration_s=1.0,
            ran_at="2026-12-16T00:00:00Z",
        ),
    )
    diff_ac = (
        "diff --git a/app.py b/app.py\n@@ -1,1 +1,1 @@\n+x = 2\n"
        "diff --git a/view.tsx b/view.tsx\n@@ -1,1 +1,1 @@\n+export const a = 2;\n"
        "diff --git a/lib.rs b/lib.rs\n@@ -1,1 +1,1 @@\n+pub fn f() -> i32 { 1 }\n"
    )
    ac_res = autocheck.run_diff_scoped_static_checks(str(proj), diff_ac, ["app.py", "view.tsx", "lib.rs"])
    assert "ruff" not in ac_res["ran"]
    assert any(s.get("tool") == "ruff" and s.get("status") == "skipped" for s in ac_res["skipped_checks"])
    by_cid = {r["criterion_id"]: r for r in ac_res["receipts"]}
    assert by_cid["stage0_pyright_diff"]["status"] == "error" and by_cid["stage0_pyright_diff"]["trusted"] is False
    assert by_cid["stage0_tsc_diff"]["status"] == "error" and by_cid["stage0_tsc_diff"]["trusted"] is False
    assert by_cid["stage0_clippy"]["status"] == "timeout" and by_cid["stage0_clippy"]["trusted"] is False
    assert any("clippy:" in e for e in ac_res["diff_errors"])

    # tsc error in unmodified caller.ts surfaces in diff_errors while out-of-hunk view.tsx:50 stays pre-existing
    pyright_shim.write_text("#!/bin/sh\necho '{\"generalDiagnostics\": []}'\nexit 0\n", encoding="utf-8")
    tsc_shim.write_text(
        "#!/bin/sh\necho 'caller.ts(1,1): error TS2322: caller break'\necho 'view.tsx(50,1): error TS2322: old error'\nexit 1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(autocheck._verification, "_run_one", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("clippy boom")))
    ac_res2 = autocheck.run_diff_scoped_static_checks(str(proj), diff_ac, ["app.py", "view.tsx", "lib.rs"])
    assert any("caller.ts:1" in e for e in ac_res2["diff_errors"])
    assert not any("view.tsx:50" in e for e in ac_res2["diff_errors"])
    assert any("clippy: exception" in e for e in ac_res2["diff_errors"])
    by_cid2 = {r["criterion_id"]: r for r in ac_res2["receipts"]}
    assert by_cid2["stage0_clippy"]["status"] == "error" and by_cid2["stage0_clippy"]["trusted"] is False

    # #7: Audit root & subprocess unification
    custom_ws = tmp_path / "custom_ws_7"
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(custom_ws))
    from council import paths as council_paths
    assert client._audit_root() == council_paths.get_paths().audit_dir == forensics._default_audit_root()
    assert client._scrubbed_cli_env("agy")["COUNCIL_WORKSPACE"] == str(custom_ws)
    stop_mod = _load_stop_hook()
    tok = "tok-live-7"
    m_sub = client._write_running_marker(client._audit_root(), "sub-7", "agy", "m", client._audit_root() / "s.log", ["agy"], os.getpid(), subprocess_token=tok)
    try:
        monkeypatch.setenv("COUNCIL_SUBPROCESS", "1")
        monkeypatch.setenv("COUNCIL_SUBPROCESS_TOKEN", tok)
        assert stop_mod._is_verified_council_subprocess() is True
        fake_src_7 = tmp_path / "pkg_7" / "src"
        fake_src_7.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("COUNCIL_SRC", str(fake_src_7))
        monkeypatch.delenv("COUNCIL_WORKSPACE", raising=False)
        m_def = client._write_running_marker(client._audit_root(), "sub-7b", "agy", "m", client._audit_root() / "s2.log", ["agy"], os.getpid(), subprocess_token=tok)
        try:
            assert stop_mod._is_verified_council_subprocess() is True
        finally:
            m_def.unlink(missing_ok=True)
            monkeypatch.delenv("COUNCIL_SRC", raising=False)
            monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws_13"))
    finally:
        m_sub.unlink(missing_ok=True)
        monkeypatch.delenv("COUNCIL_SUBPROCESS", raising=False)
        monkeypatch.delenv("COUNCIL_SUBPROCESS_TOKEN", raising=False)

    # #8: Circuit breaker single-call counting
    client.reset_backend_circuit_breaker()
    monkeypatch.setenv("COUNCIL_BACKEND_RETRIES", "3")
    monkeypatch.setenv("COUNCIL_BACKEND_BACKOFF", "0.01")
    monkeypatch.setenv("COUNCIL_RETRY_BUDGET_S", "1.0")
    calls = {"n": 0}
    def _always_timeout() -> None:
        calls["n"] += 1
        raise TimeoutError("timed out")
    # 1st logical call (1 + 1 timeout retry = 2 attempts) -> streak is 1 (does not trip breaker)
    with pytest.raises(client.CouncilBackendUnavailable, match="after 2 attempt"):
        client._retry_backend_call(_always_timeout, what="agy/cb-m", provider_key="agy")
    assert calls["n"] == 2
    # 2nd consecutive timed-out call -> trips breaker
    with pytest.raises(client.CouncilBackendUnavailable, match="circuit breaker tripped"):
        client._retry_backend_call(_always_timeout, what="agy/cb-m", provider_key="agy")
    assert calls["n"] == 4
    # 3rd call -> circuit breaker open with 0 attempts
    with pytest.raises(client.CouncilBackendUnavailable, match="circuit breaker open"):
        client._retry_backend_call(_always_timeout, what="agy/cb-m", provider_key="agy")
    assert calls["n"] == 4

    # #9: Findings registry SQLite persistence (same-run OPEN/FIX_REQUIRED kept, prior-run OPEN on touched file -> FIXED)
    db_9 = tmp_path / "fr_9.db"
    findings_registry.upsert_finding_resolution(
        db_9, project_root=str(repo), finding_key="old-open-key", title="old open", status="OPEN", file_path="app.py",
    )
    findings_registry.record_findings_from_adjudication(
        db_9, project_root=str(repo),
        arbiter_verdict={
            "verdict": "allow",
            "finding_dispositions": [
                {"id": "F_OPEN", "disposition": "DEFERRED_NON_BLOCKING", "evidence": "e1"},
                {"id": "F_FIX", "disposition": "CONFIRMED_WARNING", "evidence": "e2"},
            ],
            "autonomous_decisions": [
                {"finding_id": "F_OPEN", "status": "OPEN", "detailed_rationale": "keep open"},
                {"finding_id": "F_FIX", "status": "FIX_REQUIRED", "detailed_rationale": "fix req"},
            ],
        },
        deliberations=[{"findings": [
            {"id": "F_OPEN", "file": "app.py", "category": "style", "claim": "keep open"},
            {"id": "F_FIX", "file": "app.py", "category": "bug", "claim": "fix req"},
        ]}],
        decision_id="d-9", commit_sha="sha9", stage0_passed=True, touched_files=["app.py"],
    )
    with sqlite3.connect(str(db_9)) as conn9:
        st_map9 = {r[0]: r[1] for r in conn9.execute("SELECT title, status FROM findings_registry WHERE project_root=?", (str(repo),)).fetchall()}
    assert st_map9["old open"] == "FIXED"
    assert st_map9["keep open"] == "OPEN"
    assert st_map9["fix req"] == "FIX_REQUIRED"

    # #10: Ledger escalation reset on new git_state_hash
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_10"))
    monkeypatch.setenv("COUNCIL_MAX_ROUNDS", "5")
    for _ in range(5):
        r10 = ledger.advance_round_state(str(repo), session_id="s-10", verdict="deny", git_state_hash="aaa", max_rounds=5)
    assert r10["escalated"] is True and r10["phase"] == "ESCALATED_TO_HUMAN"
    r10_same = ledger.advance_round_state(str(repo), session_id="s-10", verdict="deny", git_state_hash="aaa", max_rounds=5)
    assert r10_same["escalated"] is True and r10_same["phase"] == "ESCALATED_TO_HUMAN"
    assert ledger.is_session_escalated(str(repo), session_id="s-10", git_state_hash="bbb") is False
    r10_new = ledger.advance_round_state(str(repo), session_id="s-10", verdict="deny", git_state_hash="bbb", max_rounds=5)
    assert r10_new["round_num"] == 1 and r10_new["escalated"] is False and r10_new["phase"] == "FULL"

    # #11: Stop hook relative path when os.getcwd() != repo_root & single-commit get_recent_commit_diff
    other_cwd = tmp_path / "other_cwd"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    tx_rel = tmp_path / "tx_rel.jsonl"
    tx_rel.write_text(json.dumps({"toolName": "edit_file", "arguments": {"Path": "app.py"}}) + "\n", encoding="utf-8")
    assert stop_mod._transcript_has_repo_mutation(str(tx_rel), str(repo)) is True

    repo_1c = tmp_path / "repo_1c"
    repo_1c.mkdir()
    _init_git(repo_1c)
    (repo_1c / "only.py").write_text("val = 42\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_1c, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "first"], cwd=repo_1c, check=True)
    from council import git_state
    diff_1c, files_1c = git_state.get_recent_commit_diff(str(repo_1c), max_age_seconds=600)
    assert "val = 42" in diff_1c and "only.py" in files_1c

    # #12: Watchdog monotonic progress vs spinner/timer/period-2 oscillation
    pt_mono = watchdog._ProgressTracker(started=0.0, stall_s=50.0, max_wall_s=200.0, repeat_max=15)
    for i in range(1, 16):
        lp, st, _ = pt_mono.observe(
            now=float(i),
            raw_sample=f"[{i}/50] {i * 6}% {i} passed",
            log_size=i * 30,
            cpu=1,
            stall_s=50.0,
        )
        assert (lp, st) == (False, False)

    pt_spin = watchdog._ProgressTracker(started=0.0, stall_s=50.0, max_wall_s=200.0, repeat_max=4)
    spinners = ["|", "/", "-", "\\"]
    for i in range(4):
        lp_s, st_s, _ = pt_spin.observe(
            now=float(i),
            raw_sample=f"{spinners[i]} 12:00:0{i} ({i}s) 10{i} tokens",
            log_size=(i + 1) * 20,
            cpu=1,
            stall_s=50.0,
        )
    assert lp_s is True and st_s is False

    pt_osc = watchdog._ProgressTracker(started=0.0, stall_s=50.0, max_wall_s=200.0, repeat_max=4)
    for i, msg in enumerate(["phase A", "phase B", "phase A", "phase B", "phase A", "phase B"]):
        lp_o, st_o, rsn_o = pt_osc.observe(now=float(i), raw_sample=msg, log_size=(i + 1) * 20, cpu=1, stall_s=50.0)
    assert lp_o is True and st_o is False and "period-2" in rsn_o

    # #13: Untracked-only >15KB diff populates full_diff_path
    repo_ut = tmp_path / "repo_ut13"
    repo_ut.mkdir()
    _init_git(repo_ut)
    (repo_ut / "init.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_ut, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_ut, check=True)
    (repo_ut / "big_untracked.py").write_text("".join(f"line_{i} = '{'A' * 80}'\n" for i in range(250)), encoding="utf-8")
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    env_ut = deliberation.prepare_blind_envelope(repo_path=str(repo_ut), spec="Untracked 15KB", panel="fast")
    assert env_ut["stage0_report"].get("full_diff_path")
    assert Path(env_ut["stage0_report"]["full_diff_path"]).exists()






def test_track1_release_hardening_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression coverage for Track 1 release blockers: x509 retry, envelope-only truncation,
    single-line diff chunking, rename diff file precedence, monotonic numeric watchdog progress,
    and cross-shard finding ID deduplication."""
    from council import client, deliberation, dossier, forensics, prompts, watchdog

    # 1. Permanent PKI/x509/eligibility errors fail closed immediately while transport 503/EOF errors retry
    assert not client._is_transient_backend_error(
        RuntimeError("Eligibility check failed: tls: failed to verify certificate: x509: certificate signed by unknown authority")
    )
    assert client._is_transient_backend_error(RuntimeError("503 service unavailable: connection reset by peer"))

    # 2. Critics quoting `<truncated N bytes>` inside agent_response / result never trip binary truncation
    ndjson_quote = "\n".join([
        json.dumps({"event": "init", "conversation_id": "c-1"}),
        json.dumps({
            "event": "step_update",
            "step_update": {"step_type": "agent_response", "text_delta": "Regex matches <truncated 128 bytes> in tests"},
        }),
        json.dumps({"event": "result", "result": {"conversation_id": "c-1", "status": "SUCCESS", "response": '{"claim":"<truncated 128 bytes>"}'}})
    ])
    assert client._detect_agy_envelope_truncation(ndjson_quote, "", stream_json=True) is False
    ndjson_real_trunc = "\n".join([
        json.dumps({"event": "init", "conversation_id": "c-2"}),
        json.dumps({"event": "step_update", "step_update": {"step_type": "user_input", "text": "prompt <truncated 4096 bytes>"}}),
    ])
    assert client._detect_agy_envelope_truncation(ndjson_real_trunc, "", stream_json=True) is True

    # 3. Single oversized diff line > max_chars is chunked below budget, and rename prefers +++ b/new
    rename_diff = "diff --git a/old dir/a.py b/new dir/b.py\n--- a/old dir/a.py\n+++ b/new dir/b.py\n@@ -1 +1 @@\n+" + ("Z" * 5000) + "\n"
    assert dossier._extract_diff_block_file(rename_diff) == "new dir/b.py"
    shards = dossier.split_diff_into_shards(rename_diff, max_shard_diff_chars=1500)
    assert len(shards) >= 3 and all(len(s["diff"]) <= 1600 for s in shards)

    # 4. prompts.build_blind_envelope fences DIFF_MANIFEST with per-run nonce
    env_txt = prompts.build_blind_envelope(
        objective_or_spec="spec", real_diff="diff --git a/a.py b/a.py\n+x=1", stage0_block="ok",
        diff_files=["a.py"], nonce="deadbeef",
    )
    assert "<<DIFF_MANIFEST deadbeef>>" in env_txt and "<<END DIFF_MANIFEST deadbeef>>" in env_txt

    # 5. Watchdog _ProgressTracker allows monotonic numeric steps ("Processing item 1..20") without false VERIFIER_LOOPING
    pt = watchdog._ProgressTracker(started=0.0, stall_s=20.0, max_wall_s=300.0, repeat_max=4)
    for idx in range(1, 12):
        loop, stalled, _ = pt.observe(
            now=float(idx), raw_sample=f"Checking record {idx}", log_size=idx * 50, cpu=idx * 2, stall_s=20.0
        )
        assert loop is False and stalled is False

    # 6. Forensics semicolon-collapsed multiline & unified-diff hunk quotes verify as minor_slip, not fabricated
    repo_f = tmp_path / "repo_forensics"
    repo_f.mkdir()
    (repo_f / "d.py").write_text("try:\n    os.kill(pid, 0)\n    alive = True\nexcept OSError:\n    alive = False\n", encoding="utf-8")
    st_semi, _ = forensics._check_quote_against_file(
        repo_f, "d.py", 1, "try: os.kill(pid, 0); alive = True except OSError: alive = False"
    )
    assert st_semi == "minor_slip"
    st_diff, _ = forensics._check_quote_against_file(
        repo_f, "d.py", 1, "-    old_call()\n+    os.kill(pid, 0)\n+    alive = True"
    )
    assert st_diff == "minor_slip"

    # 7. Cross-shard duplicate finding IDs are namespaced rather than colliding
    merged_w = deliberation._merge_sharded_deliberations([
        [{"persona": "pm", "verdict": "deny", "parse_ok": True, "findings": [{"id": "PM-01", "claim": "c1"}]}],
        [{"persona": "pm", "verdict": "deny", "parse_ok": True, "findings": [{"id": "PM-01", "claim": "c2"}]}],
    ])
    fids = [f["id"] for f in merged_w[0]["findings"]]
    assert fids == ["PM-01", "S2-PM-01"]


def test_wave2_live_audit_regressions(tmp_path: Path) -> None:
    import json
    from council import client, deliberation, forensics, watchdog

    # 1. Codex JSONL tool-call counting & deduplication across item.started / item.completed
    codex_lines = "\n".join([
        json.dumps({"type": "item.started", "item": {"id": "t1", "type": "command_execution"}}),
        json.dumps({"type": "item.completed", "item": {"id": "t1", "type": "command_execution"}}),
        json.dumps({"type": "item.completed", "item": {"id": "t2", "type": "future_custom_tool"}}),
        json.dumps({"type": "item.completed", "item": {"id": "m1", "type": "agent_message", "text": "ok"}}),
    ])
    saw_jsonl, parsed_txt, tc = client._parse_codex_jsonl_stream(codex_lines)
    assert saw_jsonl is True
    assert parsed_txt == "ok"
    assert tc == 2

    # 2. forensics.audit_verifier_manifest catches user_input truncation while ignoring tool output
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir(mode=0o700)
    vlog_ok = audit_dir / "verifier-clean.log"
    vlog_ok.write_text(
        "# council verifier\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {"step_type": "tool", "tool_info": {"output": "quoted <truncated 64 bytes> in test"}},
        })
        + "\n"
        + json.dumps({"event": "result", "result": {"response": "{\"manifest\":[]}"}})
        + "\n",
        encoding="utf-8",
    )
    vlog_ok.chmod(0o600)
    res_ok = forensics.audit_verifier_manifest(
        {"ran": True, "strategy": "deep_tmux", "manifest": []},
        verifier_log_path=vlog_ok,
        repo_root=str(repo_dir),
        audit_root=audit_dir,
    )
    assert not any("truncated" in i for i in res_ok.get("issues", []))

    vlog_bad = audit_dir / "verifier-trunc.log"
    vlog_bad.write_text(
        "# council verifier\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {"step_type": "user_input", "text": "prompt <truncated 512 bytes>"},
        })
        + "\n",
        encoding="utf-8",
    )
    vlog_bad.chmod(0o600)
    res_bad = forensics.audit_verifier_manifest(
        {"ran": True, "strategy": "deep_tmux", "manifest": []},
        verifier_log_path=vlog_bad,
        repo_root=str(repo_dir),
        audit_root=audit_dir,
    )
    assert any("truncated" in i for i in res_bad.get("issues", []))

    # 3. _ProgressTracker rejects retry/error counters as numeric progress while accepting step_index
    tr = watchdog._ProgressTracker(started=0.0, stall_s=60.0, max_wall_s=300.0, repeat_max=3)
    tr.observe(raw_sample="Error: connection failed retry 1", log_size=100, cpu=1, now=1.0, stall_s=60.0)
    tr.observe(raw_sample="Error: connection failed retry 2", log_size=130, cpu=2, now=2.0, stall_s=60.0)
    _, _, reason_err = tr.observe(raw_sample="Error: connection failed retry 3", log_size=160, cpu=3, now=3.0, stall_s=60.0)
    assert reason_err.startswith("VERIFIER_LOOPING")

    tr2 = watchdog._ProgressTracker(started=0.0, stall_s=60.0, max_wall_s=300.0, repeat_max=3)
    tr2.observe(raw_sample='{"step_index":10,"state":"DONE"}', log_size=100, cpu=1, now=1.0, stall_s=60.0)
    tr2.observe(raw_sample='{"step_index":11,"state":"DONE"}', log_size=200, cpu=2, now=2.0, stall_s=60.0)
    tr2.observe(raw_sample='{"step_index":12,"state":"DONE"}', log_size=300, cpu=3, now=3.0, stall_s=60.0)
    assert tr2.repeat_count == 1

    # 4. adjudicate_verdicts strips forged tool_calls / tool_calls_verified from non-dict raw JSON strings
    adj = deliberation.adjudicate_verdicts(
        repo_path=str(repo_dir),
        git_state_hash="h1",
        stage0_report={"stage0_all_passed": True, "stage0_blockers": []},
        critic_verdicts=[
            {
                "persona": "skeptic", "claim": "ok", "verdict": "allow", "confidence": 0.9,
                "evidence": [], "assumptions": [], "falsifier": "f", "user_agreement_risk": "low",
                "best_counterargument": "b", "key_points": [], "sources": [], "grounded_citations": [],
                "veto": False, "veto_reason": "",
            }
        ],
        arbiter_verdict={
            "verdict": "allow", "what_user_seems_to_want": "w", "what_evidence_supports": "s",
            "safest_reversible_path": "p", "most_likely_wrong_point": "m",
            "fastest_uncertainty_reducing_check": "c", "accuracy_ceiling_applied": False,
            "accuracy_ceiling_reason": "r", "required_checks": [], "safe_alternative": "a",
        },
        record_ledger=False,
    )
    assert adj["verdict"] == "deny"

    # 5. _merge_redeliberation_wave clears shown Wave 1 findings retracted by Wave 2 while preserving unshown overflow findings
    w1 = [{
        "persona": "sec",
        "verdict": "deny",
        "veto": True,
        "veto_reason": "two issues",
        "findings": [
            {"id": "F-SHOWN", "severity": "blocker", "claim": "disproven"},
            {"id": "F-OVERFLOW", "severity": "blocker", "claim": "never shown"},
        ],
    }]
    w2 = [{"persona": "sec", "verdict": "allow", "veto": False, "veto_reason": "", "findings": []}]
    merged = deliberation._merge_redeliberation_wave(
        w1, w2, reevaluated_personas={"sec"}, shown_w1_indices_by_persona={"sec": {0}},
    )
    assert [f["id"] for f in merged[0]["findings"]] == ["F-OVERFLOW"]
    assert merged[0]["veto"] is True and merged[0]["verdict"] == "deny"

    # 6. Watchdog k/N ("Step 1 of 10" -> "Step 2 of 10") advances cleanly without pinning on denominator N
    tr_kn = watchdog._ProgressTracker(started=0.0, stall_s=60.0, max_wall_s=300.0, repeat_max=3)
    for k in range(1, 7):
        lp_k, st_k, _ = tr_kn.observe(raw_sample=f"Step {k} of 10", log_size=k * 40, cpu=k, now=float(k), stall_s=60.0)
        assert lp_k is False and st_k is False

    # 7. Codex JSONL item.completed quoting <truncated N bytes> does not trigger verifier log binary truncation
    vlog_cx = audit_dir / "verifier-codex.log"
    vlog_cx.write_text(
        "# council verifier\n"
        + json.dumps({
            "type": "item.completed",
            "item": {"id": "m1", "type": "agent_message", "text": "Checked <truncated 128 bytes> handling"},
        })
        + "\n",
        encoding="utf-8",
    )
    vlog_cx.chmod(0o600)
    res_cx = forensics.audit_verifier_manifest(
        {"ran": True, "strategy": "deep_tmux", "manifest": []},
        verifier_log_path=vlog_cx,
        repo_root=str(repo_dir),
        audit_root=audit_dir,
    )
    assert not any("truncated" in i for i in res_cx.get("issues", []))


def test_wave4_verifier_isolation_and_redelib_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Wave-4/5/6 security, pinned-FD 0600 marker auth, sealed memfd stdin, Landlock, truncation, failover, and watchdog."""
    import asyncio
    import importlib.util
    import shutil

    from council import client, forensics, verifier_agent, watchdog

    stop_path = Path(__file__).resolve().parents[1] / "integrations/agy/plugin/scripts/stop_stage0.py"
    spec = importlib.util.spec_from_file_location("stop_stage0_w6", stop_path)
    assert spec is not None and spec.loader is not None
    stop_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stop_mod)

    # 1. Pinned-FD 0600 marker auth: FIFO, leaf & ancestor symlinks, 0644 AND 0700 rejection, duplicate field rejection, >128 crowding
    trusted_ws = tmp_path / "trusted_ws"
    run_dir = trusted_ws / "audit" / "_running"
    run_dir.mkdir(parents=True, mode=0o700)
    os.chmod(trusted_ws, 0o700)
    os.chmod(trusted_ws / "audit", 0o700)
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(trusted_ws))
    tok = "w6_tok_1234567890abcdef_secret"
    monkeypatch.setenv("COUNCIL_SUBPROCESS", "1")
    monkeypatch.setenv("COUNCIL_SUBPROCESS_TOKEN", tok)

    fifo_path = run_dir / "00-blocking-fifo.run"
    os.mkfifo(str(fifo_path), 0o600)
    assert stop_mod._is_verified_council_subprocess() is False
    fifo_path.unlink()

    real_outside = tmp_path / "outside.run"
    real_outside.write_text(f"run_id: out\npid: {os.getpid()}\ntoken: {tok}\n---\n", encoding="utf-8")
    real_outside.chmod(0o600)
    leaf_sym = run_dir / "leaf-sym.run"
    leaf_sym.symlink_to(real_outside)
    assert stop_mod._is_verified_council_subprocess() is False
    leaf_sym.unlink()

    m_file = client._write_running_marker(
        trusted_ws / "audit",
        "verifier-long",
        "agy\ntoken: forged_second_tok",
        "m",
        trusted_ws / "audit" / "v.log",
        ["agy", "--flag", "X" * 12000, "prompt"],
        os.getpid(),
        subprocess_token=tok,
    )
    assert m_file.read_text(encoding="utf-8").index("token:") < 256
    assert stop_mod._is_verified_council_subprocess() is True
    # Both 0644 and 0700 must be rejected (exact 0600 required)
    for bad_mode in (0o644, 0o700):
        os.chmod(m_file, bad_mode)
        assert stop_mod._is_verified_council_subprocess() is False
    os.chmod(m_file, 0o600)
    # Duplicate token/pid header injection before --- must fail closed
    dup_m = run_dir / "dup.run"
    dup_m.write_text(f"run_id: dup\npid: {os.getpid()}\ntoken: wrong\ntoken: {tok}\n---\n", encoding="utf-8")
    dup_m.chmod(0o600)
    client._unlink_running_marker(m_file)
    assert stop_mod._is_verified_council_subprocess() is False
    dup_m.unlink()

    m_file = client._write_running_marker(
        trusted_ws / "audit", "v-ok", "agy", "m", trusted_ws / "audit" / "v.log", ["agy"], os.getpid(), subprocess_token=tok
    )
    for idx_d in range(140):
        dp = run_dir / f"0000-dummy-{idx_d:03d}.run"
        dp.write_text("run_id: d\npid: 99999999\ntoken: wrong\n---\n", encoding="utf-8")
        dp.chmod(0o600)
    os.utime(m_file, None)
    assert stop_mod._is_verified_council_subprocess() is True
    for dp in run_dir.glob("0000-dummy-*.run"):
        dp.unlink()

    sym_ws = tmp_path / "sym_ws"
    sym_ws.symlink_to(trusted_ws)
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(sym_ws))
    assert stop_mod._is_verified_council_subprocess() is False
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(trusted_ws))
    assert stop_mod._is_verified_council_subprocess() is True
    client._unlink_running_marker(m_file)

    # 2. Exact 16383 / 16384 / 16385 UTF-8 threshold + real Stop-hook auth inside launched child (subprocess & tmux) + cli_call cap
    assert shutil.which("tmux") is not None
    custom_audit = tmp_path / "custom_audit"
    custom_audit.mkdir(mode=0o700)
    monkeypatch.setattr(client, "_audit_root", lambda: (trusted_ws / "audit"))
    fake_agy = tmp_path / "agy"
    fake_agy.write_text(
        "#!" + sys.executable + "\n"
        "import importlib.util, json, sys\n"
        f"spec = importlib.util.spec_from_file_location('stop_s0', {str(stop_path)!r})\n"
        "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)\n"
        "assert mod._is_verified_council_subprocess() is True, 'Stop-hook predicate rejected verifier child!'\n"
        "has_p = '-p' in sys.argv\n"
        "p_txt = sys.argv[sys.argv.index('-p') + 1] if has_p else json.loads(sys.stdin.readline())['message']['content']\n"
        "mode_tag = 'ARGV' if has_p else 'STDIN'\n"
        "resp = json.dumps({'manifest': [{'request_id': 'VR-W6', 'status': 'CONFIRMED_PASS', "
        "'evidence_command': 'check', 'artifact_paths': [], 'observed_excerpt': mode_tag + ':' + str(len(p_txt.encode('utf-8')))}], "
        "'independent_findings': []})\n"
        "obs_tok = mode_tag + ':' + str(len(p_txt.encode('utf-8')))\n"
        "print(json.dumps({'event': 'init', 'conversation_id': 'ephem-w6'}))\n"
        "print(json.dumps({'event': 'step_update', 'step_update': {'step_type': 'tool', 'state': 'DONE', 'tool_name': 'run_command', 'tool_info': {'command': 'check', 'exit_code': 0, 'output': 'VERIFIED_LEN=' + obs_tok}}}))\n"
        "print(json.dumps({'event': 'result', 'result': {'response': resp, 'conversation_id': 'ephem-w6'}}))\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    monkeypatch.setenv("COUNCIL_VERIFIER_HEARTBEAT_S", "0.05")
    monkeypatch.setattr(client, "_probe_available_agy_models", lambda *_a, **_k: {"gemini-4-hydrogen-high"})
    monkeypatch.setattr(client, "_delete_ephemeral_agy_conversation", lambda *_a, **_k: None)

    brief_items = [{"request_id": "VR-W6", "personas": ["skeptic"], "target": "a.py", "item": "check"}]
    monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", "subprocess")
    vr_cal = verifier_agent.run_deep_verifier_tmux(
        "verify w6", brief_items, provider="agy", model="gemini-4-hydrogen-high", context="Ω", workdir=str(tmp_path), audit_dir=custom_audit
    )
    assert vr_cal["ran"] is True, f"calibration failed: {vr_cal}"
    base_bytes = int(str(vr_cal["manifest"][0]["observed_excerpt"]).split(":")[1])
    for target_b, exp_transport in ((16383, "ARGV"), (16384, "ARGV"), (16385, "STDIN")):
        ctx_str = "Ω" + ("a" * (target_b - base_bytes))
        for r_mode in ("subprocess", "tmux"):
            monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", r_mode)
            vr = verifier_agent.run_deep_verifier_tmux(
                "verify w6", brief_items, provider="agy", model="gemini-4-hydrogen-high", context=ctx_str, workdir=str(tmp_path), audit_dir=custom_audit
            )
            assert vr["ran"] is True and (vr.get("watchdog") or {}).get("runner") == r_mode, f"failed on target_b={target_b} runner={r_mode}: {vr}"
            assert vr["manifest"][0]["observed_excerpt"] == f"{exp_transport}:{target_b}"

    # Hard 16 KiB ceiling cannot be raised via env, and Copilot >16 KiB rejects before launch in BOTH verifier and cli_call
    monkeypatch.setenv("COUNCIL_AGY_ARGV_MAX_BYTES", "999999")
    monkeypatch.setenv("COUNCIL_VERIFIER_ARGV_MAX_BYTES", "999999")
    assert client._agy_argv_max_bytes() == 16384
    assert verifier_agent._verifier_argv_max_bytes() == 16384
    cop_launched = tmp_path / "copilot_launched.sentinel"
    fake_cop = tmp_path / "copilot"
    fake_cop.write_text(
        "#!" + sys.executable + f"\nimport pathlib, sys; pathlib.Path({str(cop_launched)!r}).write_text('launched'); print('COPILOT_OK'); sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_cop.chmod(0o755)
    monkeypatch.setenv("COPILOT_CLI", str(fake_cop))
    small_cop = asyncio.run(client.cli_call("sys", "small prompt", provider="copilot", model="claude-opus-4.7"))
    assert cop_launched.exists() and "COPILOT_OK" in small_cop.text
    cop_launched.unlink()
    with pytest.raises(ValueError, match="does not support confined stdin transport"):
        asyncio.run(client.cli_call("sys", "Z" * 16500, provider="copilot", model="claude-opus-4.7"))
    assert not cop_launched.exists()
    with pytest.raises(ValueError, match="does not support confined stdin transport"):
        asyncio.run(
            verifier_agent._run_agent_async(
                [str(fake_cop), "-p", "Z" * 16500],
                timeout=5.0,
                audit_dir=trusted_ws / "audit",
                provider="copilot",
                workdir=str(tmp_path),
            )
        )
    assert not cop_launched.exists()
    cop_deep_res = verifier_agent.run_deep_verifier_tmux(
        "verify copilot boundary",
        brief_items,
        provider="copilot",
        model="claude-opus-4.7",
        context="Z" * 16500,
        workdir=str(tmp_path),
        audit_dir=trusted_ws / "audit",
    )
    assert cop_deep_res["strategy"] == "unsupported_provider" and not cop_launched.exists()

    # 3. Landlock ABI>=3 disjoint /tmp checkout RO enforcement + single-file executable rule + synthetic HOME private-key isolation
    assert sys.platform == "linux", "Linux Landlock hardening suite requires Linux kernel"
    assert watchdog._build_verifier_landlock_ro_preexec(tmp_path) is not None, "Linux host must expose Landlock ABI>=3"
    monkeypatch.setattr(verifier_agent, "_linux_bwrap_userns_restricted", lambda: True)
    if True:
        tmp_checkout = tmp_path / "ro_checkout"
        tmp_checkout.mkdir(mode=0o700)
        (tmp_checkout / "target.txt").write_text("IMMUTABLE_DATA\n", encoding="utf-8")
        ext_bin = tmp_path / "ext_bin"
        ext_bin.mkdir(mode=0o700)
        sibling_secret = ext_bin / "sibling_secret.txt"
        sibling_secret.write_text("SIBLING_BIN_SECRET", encoding="utf-8")
        synth_home = tmp_path / "synth_home"
        (synth_home / ".codex").mkdir(parents=True, mode=0o700)
        (synth_home / ".omniglyph").mkdir(parents=True, mode=0o700)
        (synth_home / ".local" / "share").mkdir(parents=True, mode=0o700)
        canary_key = synth_home / ".codex" / "auth.json"
        canary_key.write_text("-----BEGIN PRIVATE KEY-----\nSYNTH_SECRET\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        og_key = synth_home / ".omniglyph" / "warp-ca-key.pem"
        og_key.write_text("-----BEGIN PRIVATE KEY-----\nOG_SECRET\n-----END PRIVATE KEY-----\n", encoding="utf-8")
        runtime_secret = synth_home / ".local" / "share" / "secret_data.txt"
        runtime_secret.write_text("LOCAL_SHARE_SECRET", encoding="utf-8")
        monkeypatch.setenv("HOME", str(synth_home))

        fake_codex = ext_bin / "fake_codex"
        fake_codex.write_text(
            "#!" + sys.executable + "\n"
            "import json, os\n"
            "from pathlib import Path\n"
            "wd = Path.cwd()\n"
            "eh = Path(os.environ['HOME'])\n"
            "res = {'read': (wd / 'target.txt').read_text().strip() == 'IMMUTABLE_DATA'}\n"
            "for k, fn in [\n"
            "    ('create', lambda: (wd / 'c.txt').write_text('x')),\n"
            "    ('overwrite', lambda: (wd / 'target.txt').write_text('x')),\n"
            "    ('truncate', lambda: os.truncate(wd / 'target.txt', 0)),\n"
            f"    ('sibling_secret', lambda: Path({str(sibling_secret)!r}).read_text()),\n"
            f"    ('orig_key', lambda: Path({str(canary_key)!r}).read_text()),\n"
            f"    ('runtime_secret', lambda: Path({str(runtime_secret)!r}).read_text()),\n"
            "    ('copied_pem', lambda: (eh / '.codex' / 'auth.json').read_text()),\n"
            "    ('copied_og', lambda: (eh / '.omniglyph' / 'warp-ca-key.pem').read_text()),\n"
            "    ('scratch', lambda: (Path(os.environ['TMPDIR']) / 's.txt').write_text('ok')),\n"
            "]:\n"
            "    try:\n"
            "        fn(); res[k] = True\n"
            "    except (PermissionError, FileNotFoundError):\n"
            "        res[k] = False\n"
            "assert res == {'read': True, 'create': False, 'overwrite': False, 'truncate': False, 'sibling_secret': False, "
            "'orig_key': False, 'runtime_secret': False, 'copied_pem': False, 'copied_og': False, 'scratch': True}, f'bad policy: {res}'\n"
            "manifest = json.dumps({'manifest': [{'request_id': 'VR-W6', 'status': 'CONFIRMED_PASS', "
            "'evidence_command': 'probe', 'artifact_paths': [], 'observed_excerpt': json.dumps(res, sort_keys=True)}], "
            "'independent_findings': []})\n"
            "print(json.dumps({'type': 'thread.started', 'thread_id': 'cx-w6'}))\n"
            "print(json.dumps({'type': 'item.completed', 'item': {'type': 'command_execution', 'command': 'probe', 'exit_code': 0, 'aggregated_output': json.dumps(res, sort_keys=True)}}))\n"
            "print(json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': manifest}}))\n",
            encoding="utf-8",
        )
        fake_codex.chmod(0o755)
        monkeypatch.setenv("CODEX_CLI", str(fake_codex))
        for r_mode in ("subprocess", "tmux"):
            monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", r_mode)
            v_cx = verifier_agent.run_deep_verifier_tmux(
                "verify codex landlock", brief_items, provider="codex", model="default", context="X" * 20000, workdir=str(tmp_checkout), audit_dir=trusted_ws / "audit"
            )
            assert v_cx["ran"] is True, f"codex Landlock {r_mode} failed: {v_cx}"
            assert forensics.audit_verifier_manifest(
                v_cx, repo_root=tmp_checkout, audit_root=trusted_ws / "audit"
            )["ok"] is True
        assert watchdog._build_verifier_landlock_ro_preexec("/") is None
        assert watchdog._build_verifier_landlock_ro_preexec(synth_home) is None
        assert watchdog._build_verifier_landlock_ro_preexec(tmp_checkout, extra_rw_inside_workdir=[tmp_checkout / "sub"]) is None

    # 4. Sealed memfd stdin immutability (F_GET_SEALS & F_SEAL_WRITE + write rejection) & symlink audit_dir rejection & zero-FD leak
    import fcntl

    sealed_fd = watchdog._create_sealed_stdin_fd(b"IMMUTABLE_BYTES")
    try:
        seals = fcntl.fcntl(sealed_fd, 1034)
        assert (seals & 0x0008) != 0, f"expected F_SEAL_WRITE on memfd, got seals={seals:#x}"
        with pytest.raises(OSError):
            os.write(sealed_fd, b"MUTATE")
    finally:
        os.close(sealed_fd)
    sym_aud = tmp_path / "sym_audit_leaf"
    sym_aud.symlink_to(trusted_ws / "audit")
    sym_vr = verifier_agent.run_deep_verifier_tmux(
        "reject symlink audit", brief_items, provider="codex", model="default", workdir=str(tmp_checkout), audit_dir=sym_aud
    )
    assert sym_vr["ran"] is False and sym_vr["verification_incomplete"] is True and "symlinked" in sym_vr["error"]
    # Claude _cli_command & untyped stdout {"code": 429} non-quota check
    cl_cmd = client._cli_command("claude", "claude-sonnet-5-5", "hi", stateless=True)
    assert "--tools" in cl_cmd and cl_cmd[cl_cmd.index("--tools") + 1] == ""
    untyped_429_cli = tmp_path / "untyped_429_cli"
    untyped_429_cli.write_text(
        "#!" + sys.executable + "\nimport json, sys; print(json.dumps({'code': 429, 'answer': 'normal payload'})); sys.exit(2)\n",
        encoding="utf-8",
    )
    untyped_429_cli.chmod(0o755)
    monkeypatch.setenv("CODEX_CLI", str(untyped_429_cli))
    with pytest.raises(RuntimeError) as u429_exc:
        asyncio.run(client.cli_call("sys", "usr", provider="codex", model="default"))
    assert not isinstance(u429_exc.value, client.CouncilQuotaExhaustedError)
    base_fds = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else 0
    w_mem = watchdog.run_with_watchdog(
        [sys.executable, "-c", "import sys; assert sys.stdin.read() == 'SEALED_PAYLOAD_OK'"],
        workdir=tmp_path,
        log_path=tmp_path / "memfd.log",
        runner="subprocess",
        stdin_data=b"SEALED_PAYLOAD_OK",
    )
    assert w_mem.status == "completed" and w_mem.exit_code == 0
    assert list(tmp_path.glob("memfd.log.*.stdin")) == []
    if base_fds:
        assert len(os.listdir("/proc/self/fd")) == base_fds

    # 5. Async cancellation signals process group, closes log_fh, and reaps child BEFORE retiring PID or marker
    class _TrackState:
        def __init__(self) -> None:
            self.pids: set[int] = set()
            self.alive_on_discard = False

        def add_child_pid(self, pid: int) -> None:
            self.pids.add(pid)

        def discard_child_pid(self, pid: int) -> None:
            try:
                os.kill(pid, 0)
                self.alive_on_discard = True
            except ProcessLookupError:
                self.alive_on_discard = False
            self.pids.discard(pid)

    sleeper = tmp_path / "sleeper_cli"
    sleeper.write_text("#!" + sys.executable + "\nimport time; time.sleep(30)\n", encoding="utf-8")
    sleeper.chmod(0o755)
    t_state = _TrackState()

    async def _cancel_probe() -> None:
        task = asyncio.create_task(
            verifier_agent._run_agent_async(
                [str(sleeper), "-p", "hi"], timeout=30.0, audit_dir=trusted_ws / "audit", provider="copilot", workdir=str(tmp_path), run_state=t_state
            )
        )
        _wait_dl = time.monotonic() + 5.0
        while not t_state.pids:
            assert time.monotonic() < _wait_dl, 'child pid registration timed out'
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_cancel_probe())
    assert t_state.pids == set() and t_state.alive_on_discard is False
    assert list((trusted_ws / "audit" / "_running").glob("*.run")) == []

    # 6. Live & forensic truncation parity across comment, generic, failed-schema, error, and pretty controls + structured quota check
    cases = [
        ("cl_ok", json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "Quoted <truncated 99 bytes>"}), False),
        ("cl_err", json.dumps({"type": "result", "subtype": "error_max_turns", "is_error": True, "result": "Hit <truncated 99 bytes>"}), True),
        ("comment", "# transport warning: <truncated 99 bytes>", True),
        ("generic", json.dumps({"unexpected_envelope": "bad <truncated 99 bytes>"}), True),
        ("failed_schema", json.dumps({"verdict": "deny", "status": "failed", "claim": "Cut <truncated 99 bytes>"}), True),
        ("pretty_critic", json.dumps({"verdict": "allow", "claim": "Discussed <truncated 99 bytes>", "findings": []}, indent=2), False),
    ]
    cl_hdr = json.dumps({"type": "system", "subtype": "init", "session_id": "s1"})
    for cname, payload_txt, exp_flag in cases:
        assert client._detect_agy_envelope_truncation(payload_txt, "", stream_json=False) is exp_flag, cname
        lp_c = trusted_ws / "audit" / f"tr-{cname}.log"
        lp_c.write_text(cl_hdr + "\n" + payload_txt + "\n", encoding="utf-8")
        lp_c.chmod(0o600)
        fa = forensics.audit_verifier_manifest(
            {"provider": "claude", "ran": True, "strategy": "deep_tmux", "log_path": str(lp_c), "manifest": []},
            verifier_log_path=lp_c, repo_root=str(tmp_path), audit_root=trusted_ws / "audit",
        )
        assert any("truncated" in x for x in fa.get("issues", [])) is exp_flag, cname

    # Conversational rate-limit prose must NOT trigger CouncilQuotaExhaustedError; anchored RESOURCE_EXHAUSTED must trigger without leaking sentinel
    doc_cli = tmp_path / "doc_cli"
    doc_cli.write_text("#!" + sys.executable + "\nimport sys; sys.stderr.write('Note: see rate limit docs for details\\n'); sys.exit(2)\n", encoding="utf-8")
    doc_cli.chmod(0o755)
    noisy_cli = tmp_path / "noisy_cli"
    noisy_cli.write_text(
        "#!" + sys.executable + "\nimport sys; sys.stderr.write('AGY_ERROR: RESOURCE_EXHAUSTED SECRET_SENTINEL_991\\n'); sys.exit(3)\n",
        encoding="utf-8",
    )
    noisy_cli.chmod(0o755)
    monkeypatch.setenv("CODEX_CLI", str(noisy_cli))
    with pytest.raises(client.CouncilQuotaExhaustedError) as q_exc:
        asyncio.run(client.cli_call("sys", "usr", provider="codex", model="default"))
    assert "SECRET_SENTINEL_991" not in str(q_exc.value)
    monkeypatch.setenv("CODEX_CLI", str(doc_cli))
    with pytest.raises(RuntimeError) as non_q_exc:
        asyncio.run(client.cli_call("sys", "usr", provider="codex", model="default"))
    assert not isinstance(non_q_exc.value, client.CouncilQuotaExhaustedError)

    # 7. Forensics strict receipt provenance: verifier narration MUST NOT rehabilitate wrong source quotes or inject test counts
    repo_f = tmp_path / "forensic_repo"
    repo_f.mkdir()
    (repo_f / "mod.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    delib_bad_quote = [{
        "persona": "security_investigator",
        "verdict": "deny",
        "claim": "Stage 0 ran 999 passed tests.",
        "evidence": [],
        "grounded_citations": ["mod.py:1-2"],
        "tool_calls": 0,
        "tool_calls_verified": True,
        "findings": [{
            "id": "SEC-BAD",
            "severity": "blocker",
            "file": "mod.py",
            "line": 1,
            "claim": "Bad quote",
            "evidence_quote": "phrase only present in verifier narration",
        }],
    }]
    f_aud = forensics.audit_critics_and_verifier(
        deliberations=delib_bad_quote,
        repo_root=repo_f,
        stage0_report={
            "receipts": [{"id": "stage0_test", "command": "pytest", "stdout_tail": "377 passed in 10.0s", "trusted": True}],
            "valid_receipt_ids": ["stage0_test"],
            "diff_files": ["mod.py"],
        },
        verifier_result={"ran": True, "findings": [{"label": "VR-1", "status": "pass", "detail": "phrase only present in verifier narration; 999 passed in 0.4s"}]},
    )
    assert f_aud["critic_session_audits"][0]["session_ok"] is False
    assert f_aud["critic_session_audits"][0]["status"] == "FABRICATED_CITATION"

    # 8. Watchdog _ProgressTracker: advancing middle OR last-line work counter resets stall; footer-only step changes stall/loop
    for fmt_fn in (
        lambda k: f"{10 - k} left\nProcessed {k}\nok",
        lambda k: f"Working header\nProcessed {k}",
    ):
        tr_ok = watchdog._ProgressTracker(started=0.0, stall_s=60.0, max_wall_s=300.0, repeat_max=3)
        for k in range(1, 7):
            lp_m, st_m, _ = tr_ok.observe(raw_sample=fmt_fn(k), log_size=100, cpu=1, now=float(k), stall_s=60.0)
            assert lp_m is False and st_m is False and tr_ok.repeat_count == 1

    tr_foot = watchdog._ProgressTracker(started=0.0, stall_s=3.0, max_wall_s=300.0, repeat_max=3)
    seen_term = False
    for k in range(1, 7):
        lp_f, st_f, _ = tr_foot.observe(raw_sample=f"Step 1 of 10\nWorking...\nFooter: step {k}", log_size=100, cpu=1, now=float(k), stall_s=3.0)
        if lp_f or st_f:
            seen_term = True
    assert seen_term is True


def test_wave10_decisions_1_through_26_non_vacuous_sensitivity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-vacuous sensitivity regressions for Wave 10 Decisions [1]..[26]."""
    import asyncio
    import importlib.util

    from council import client, forensics, parsing, verifier_agent, watchdog

    # 1. Single-record ordered excerpt & authenticated receipt corpus (Decisions [1], [2], [4])
    wd = tmp_path / "checkout"
    wd.mkdir(mode=0o700)
    aud = tmp_path / "ws" / "audit"
    aud.mkdir(parents=True, mode=0o700)
    os.chmod(tmp_path / "ws", 0o700)
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))

    rec_a = "Alpha output from record one"
    rec_b = "Beta output from record one"
    rec_c = "Gamma output from record two"
    vlog = aud / "v10.log"
    vlog.write_text(
        "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "t-w10"}),
            json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "pytest", "aggregated_output": f"{rec_a}\n{rec_b}", "exit_code": 0}}),
            json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "pytest", "aggregated_output": rec_c, "exit_code": 0}}),
        ]) + "\n",
        encoding="utf-8",
    )
    vlog.chmod(0o600)

    def _audit_case(exc: str, rc_id: str, rc_tail: str, quote: str, count_n: int) -> dict[str, Any]:
        vres = {
            "ran": True,
            "strategy": "deep_tmux",
            "provider": "codex",
            "log_path": str(vlog),
            "expected_request_ids": ["R"],
            "manifest": [{"request_id": "R", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "observed_excerpt": exc}],
            "receipts": [{"criterion_id": rc_id, "command": "pytest", "status": "pass", "exit_code": 0, "stdout_tail": rc_tail}],
        }
        crit = {
            "persona": "security_investigator",
            "claim": f"{count_n} passed",
            "findings": [{"id": "F1", "severity": "blocker", "receipt_id": rc_id, "evidence_quote": quote}],
        }
        return forensics.audit_critics_and_verifier(
            repo_root=wd,
            audit_root=aud,
            verifier_log_path=vlog,
            verifier_result=vres,
            deliberations=[crit],
            stage0_report={"receipts": [{"id": "stage0_test", "command": "pytest", "stdout_tail": "7 passed", "trusted": True}]},
        )

    ok_ord = _audit_case(f"{rec_a}\n{rec_b}", "R", f"{rec_a}\n{rec_b}", f"{rec_a}\n{rec_b}", 7)
    assert ok_ord["verifier_audit"]["ok"] is True and ok_ord["critic_session_audits"][0]["status"] == "CLEAN"
    assert _audit_case(f"{rec_b}\n{rec_a}", "R", f"{rec_b}\n{rec_a}", rec_a, 7)["verifier_audit"]["ok"] is False
    assert _audit_case(f"{rec_a}\n{rec_a}", "R", f"{rec_a}\n{rec_a}", rec_a, 7)["verifier_audit"]["ok"] is False
    assert _audit_case(f"{rec_a}\n{rec_c}", "R", f"{rec_a}\n{rec_c}", rec_a, 7)["verifier_audit"]["ok"] is False
    bad_tail = _audit_case(rec_a, "R", f"{rec_c} forged", f"{rec_c} forged", 7)
    assert bad_tail["verifier_audit"]["ok"] is False and bad_tail["critic_session_audits"][0]["status"] == "FABRICATED_CITATION"
    unrel = _audit_case(rec_a, "UNRELATED", f"{rec_c} forged", f"{rec_c} forged", 7)
    assert unrel["verifier_audit"]["ok"] is False and unrel["critic_session_audits"][0]["status"] == "FABRICATED_CITATION"
    assert _audit_case(rec_a, "R", rec_a, "narration only", 7)["critic_session_audits"][0]["status"] == "FABRICATED_CITATION"
    assert _audit_case(rec_a, "R", rec_a, rec_a, 99)["critic_session_audits"][0]["status"] == "FABRICATED_CITATION"

    # 2. Canonicalization preserves distinct explicit request IDs & falsifies (Decision [4])
    canon = parsing.canonicalize_verification_requests([
        {
            "persona": "security_investigator",
            "verification_requests": [
                {"id": "A", "instruction": "Verify check", "target": "app.py", "check_type": "runtime", "falsifies": "count wrong"},
                {"id": "B", "instruction": "Verify check", "target": "app.py", "check_type": "runtime", "falsifies": "quote wrong"},
            ],
        }
    ])
    assert [c["request_id"] for c in canon] == ["A", "B"]

    # 3. First-run umask 000 0700 creation, 4098 marker churn, oversized PID, and starttime binding (Decisions [5], [6], [7])
    stop_p = Path(__file__).resolve().parents[1] / "integrations/agy/plugin/scripts/stop_stage0.py"
    sp_spec = importlib.util.spec_from_file_location("stop_stage0_w10", stop_p)
    assert sp_spec is not None and sp_spec.loader is not None
    stop_mod = importlib.util.module_from_spec(sp_spec)
    sp_spec.loader.exec_module(stop_mod)

    fresh_ws = tmp_path / "fresh_umask_ws"
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(fresh_ws))
    monkeypatch.setenv("COUNCIL_SUBPROCESS", "1")
    monkeypatch.setenv("COUNCIL_SUBPROCESS_TOKEN", "w10_tok_secret")
    old_um = os.umask(0)
    try:
        ar = client._audit_root()
        primary_aud = tmp_path / "primary_aud"
        mk0 = client._write_running_marker(
            primary_aud,
            "live0",
            "codex",
            "default",
            ar / "r.log",
            ["codex", "-p", "secret_prompt"],
            os.getpid(),
            subprocess_token="w10_tok_secret",
        )
        assert (fresh_ws.stat().st_mode & 0o777) == 0o700
        assert (ar.stat().st_mode & 0o777) == 0o700
        assert ((ar / "_running").stat().st_mode & 0o777) == 0o700
        assert (primary_aud.stat().st_mode & 0o777) == 0o700
        assert ((primary_aud / "_running").stat().st_mode & 0o777) == 0o700
        assert (mk0.stat().st_mode & 0o777) == 0o600
        assert ((ar / "_running" / mk0.name).stat().st_mode & 0o777) == 0o600
        assert stop_mod._is_verified_council_subprocess() is True
    finally:
        os.umask(old_um)

    for idx_c in range(1, 4099):
        client._unlink_running_marker(
            client._write_running_marker(primary_aud, f"c{idx_c}", "codex", "m", ar / "r.log", ["c", "p"], os.getpid())
        )
    mirror_mk0 = ar / "_running" / mk0.name
    assert mk0.exists() and mirror_mk0.exists()
    client._unlink_running_marker(mk0)
    assert not mk0.exists() and not mirror_mk0.exists()
    assert stop_mod._is_verified_council_subprocess() is False
    assert stop_mod._pid_alive_same_uid(10**50, os.getuid()) is False

    # 4. Short-verifier completion binding, JSONDecoder brackets/multi-array, and secret redaction (Decisions [3], [16], [24])
    assert verifier_agent._parse_findings(json.dumps([{"label": "A", "status": "pass", "detail": "closing ] in str", "command": "pytest"}])) != []
    ambig_two = json.dumps([{"label": "A", "status": "pass", "detail": "d1", "command": "c1"}]) + "\n" + json.dumps([{"label": "B", "status": "fail", "detail": "d2", "command": "c2"}])
    assert verifier_agent._parse_findings(ambig_two) == []

    fake_cx = tmp_path / "fake_cx_exit5.py"
    fake_cx.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json",
            "print(json.dumps({'type': 'thread.started', 'thread_id': 't-5'}))",
            "print(json.dumps({'type': 'item.completed', 'item': {'type': 'command_execution', 'command': 'pytest -k none', 'exit_code': 5, 'aggregated_output': 'no tests ran'}}))",
            "print(json.dumps({'type': 'item.completed', 'item': {'type': 'agent_message', 'text': json.dumps([{'label': 'VR-E5', 'status': 'pass', 'detail': 'TOKEN=supersecret123', 'command': 'pytest -k none'}])}}))",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_cx.chmod(0o700)
    monkeypatch.setenv("CODEX_CLI", str(fake_cx))
    monkeypatch.setenv("COUNCIL_VERIFIER_STRATEGY", "agent")
    monkeypatch.setattr(verifier_agent, "_linux_bwrap_userns_restricted", lambda: False)
    rv5 = verifier_agent.run_verification(
        "check tests",
        [{"persona": "security_investigator", "verification_requests": [{"id": "VR-E5", "instruction": "Run pytest", "target": "t.py"}]}],
        provider="codex",
        model="default",
        workdir=str(wd),
        audit_dir=aud,
    )
    assert rv5["receipts"][0]["status"] == "fail" and rv5["receipts"][0]["exit_code"] == 5
    assert "supersecret123" not in json.dumps(rv5)

    # 5. ProgressTracker footer/heartbeat filtering & quota+401 conflict disqualification (Decisions [18], [19])
    pt = watchdog._ProgressTracker(started=0.0, stall_s=3.0, max_wall_s=300.0, repeat_max=3)
    stalled_seen = False
    for step_t in range(1, 9):
        looped, stalled, _ = pt.observe(
            raw_sample=f"Step 1 of 10\nHeartbeat {step_t}\nFooter: {step_t}",
            log_size=100 + step_t,
            cpu=1,
            now=float(step_t),
            stall_s=3.0,
        )
        if looped or stalled:
            stalled_seen = True
    assert stalled_seen is True

    fake_mixed_q = tmp_path / "fake_mixed_quota.py"
    fake_mixed_q.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json, sys",
            "print(json.dumps({'error': {'code': 429, 'status': 'RESOURCE_EXHAUSTED', 'message': 'HTTP 429'}}))",
            "sys.stderr.write('Error: HTTP 401 Unauthorized\\n')",
            "sys.exit(1)",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_mixed_q.chmod(0o700)
    direct_mq = subprocess.run([sys.executable, str(fake_mixed_q)], capture_output=True, text=True, check=False)
    assert direct_mq.returncode == 1 and "429" in direct_mq.stdout and "401" in direct_mq.stderr
    monkeypatch.setenv("CODEX_CLI", str(fake_mixed_q))
    with pytest.raises(RuntimeError) as exc_info:
        asyncio.run(client.cli_call("sys", "prompt", provider="codex", model="default"))
    assert not isinstance(exc_info.value, client.CouncilQuotaExhaustedError)

    # 6. Landlock + SECCOMP_RET_USER_NOTIF checkout metadata immutability on Linux (Decision [12])
    if sys.platform == "linux":
        ro_repo = tmp_path / "ro_meta_repo"
        ro_repo.mkdir(mode=0o755)
        ro_file = ro_repo / "tracked.txt"
        ro_file.write_text("immutable\n", encoding="utf-8")
        ro_file.chmod(0o600)
        before_mode = ro_file.stat().st_mode & 0o777
        probe_res = watchdog.run_with_watchdog(
            [
                sys.executable,
                "-c",
                "import os, sys\n"
                f"p = {str(ro_file)!r}\n"
                "res = []\n"
                "for fn in (lambda: os.chmod(p, 0o644), lambda: os.utime(p, (1, 1))):\n"
                "    try:\n"
                "        fn(); res.append('ALLOWED')\n"
                "    except PermissionError:\n"
                "        res.append('DENIED')\n"
                "print(','.join(res))\n",
            ],
            workdir=ro_repo,
            log_path=aud / "seccomp_meta.log",
            runner="subprocess",
            heartbeat_s=0.05,
            stall_s=2.0,
            max_wall_s=5.0,
            landlock_ro_workdir=ro_repo,
            landlock_provider="codex",
        )
        assert probe_res.exit_code == 0
        assert "DENIED,DENIED" in probe_res.stdout
        assert (ro_file.stat().st_mode & 0o777) == before_mode


def test_wave11_comprehensive_closure_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Comprehensive non-vacuous regressions for all Wave 11 closures."""
    import asyncio
    import runpy
    from unittest.mock import patch

    from council import client, deliberation, forensics, parsing, paths, verifier_agent, watchdog

    # 1. Stop launcher fail-closed when no trusted script exists & mandatory Linux starttime
    repo_root = Path(__file__).resolve().parents[2]
    hooks_cfg = json.loads((repo_root / "src/integrations/agy/plugin/hooks.json").read_text(encoding="utf-8"))
    stop_cmd = hooks_cfg["stage0-stop-guard"]["Stop"][0]["command"]
    assert "-I" in stop_cmd and "-S" in stop_cmd

    stop_ns = runpy.run_path(str(repo_root / "src/integrations/agy/plugin/scripts/stop_stage0.py"))
    pid_fn = stop_ns["_pid_alive_same_uid"]
    ticks_fn = stop_ns["_proc_starttime_ticks"]
    my_ticks = ticks_fn(os.getpid())
    assert pid_fn(os.getpid(), os.geteuid(), my_ticks) is True
    assert pid_fn(os.getpid(), os.geteuid(), (my_ticks or 0) + 1) is False
    if sys.platform == "linux":
        assert pid_fn(os.getpid(), os.geteuid(), None) is False

    # 2. Symlink alias/../ws parent traversal & deep 0777 ancestor rejection
    base_d = tmp_path / "base"
    real_d = tmp_path / "other" / "sub"
    real_d.mkdir(parents=True)
    base_d.mkdir()
    (base_d / "alias").symlink_to(real_d, target_is_directory=True)
    for tail in ("alias/ws", "alias/../ws"):
        monkeypatch.setenv("COUNCIL_WORKSPACE", str(base_d / tail))
        sel_ws = paths.get_paths().workspace
        fd_reg = client._open_trusted_dir_nofollow(sel_ws / "audit" / "_running", os.geteuid(), repair_mode=True)
        assert fd_reg is None

    deep_untrusted = tmp_path / "untrusted" / "one" / "two" / "three" / "ws"
    deep_untrusted.parent.mkdir(parents=True)
    deep_untrusted.parents[3].chmod(0o777)
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(deep_untrusted))
    with patch.object(verifier_agent, "_linux_bwrap_userns_restricted", return_value=False):
        verifier_agent.run_verification(
            "check",
            [{"persona": "skeptic", "verification_requests": [{"id": "R", "instruction": "Run pytest", "target": "t.py"}]}],
            provider="copilot",
            model="default",
            workdir=str(real_d),
        )
    assert not deep_untrusted.exists()

    ws_ok = tmp_path / "clean_ws"
    (ws_ok / "audit").mkdir(parents=True, mode=0o700)
    os.chmod(ws_ok, 0o700)
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(ws_ok))

    # 3. Truncation scoping truth table, value-flag cmd redaction, and 4xx/5xx quota conflict disqualification
    for env_obj, exp_tr in (
        ({"claim": "ok", "transport": "<truncated 40 bytes>"}, True),
        ({"type": "item.completed", "item": {"type": "command_execution", "status": "failed", "aggregated_output": "<truncated 40 bytes>"}}, False),
        ({"response": "<truncated 40 bytes>"}, False),
        ({"error": {"message": "<truncated 40 bytes>"}}, True),
    ):
        for ind in (None, 2):
            assert client._detect_agy_envelope_truncation(json.dumps(env_obj, indent=ind), "") is exp_tr

    red_s = client._redact_cmd_for_audit(["codex", "--model", "-p", "--setting", "PROMPT_CANARY"])
    assert "PROMPT_CANARY" not in red_s

    fake_q = tmp_path / "q_probe.py"
    fake_q.chmod(0o700) if fake_q.exists() else None
    monkeypatch.setenv("CODEX_CLI", str(fake_q))
    for out_s, err_s, exp_quota in (
        ("HTTP 429", "", True),
        ("", "HTTP 401", False),
        ("HTTP 429", "HTTP 401", False),
        ("HTTP 429", "HTTP 500", False),
        ("HTTP 500", "HTTP 429", False),
        (json.dumps({"error": {"code": 429}}), "HTTP 503", False),
    ):
        fake_q.write_text(
            f"#!{sys.executable}\nimport sys\nprint({out_s!r})\nprint({err_s!r}, file=sys.stderr)\nsys.exit(1)\n",
            encoding="utf-8",
        )
        fake_q.chmod(0o700)
        with pytest.raises(RuntimeError) as q_exc:
            asyncio.run(client.cli_call("sys", "msg", provider="codex", model="default"))
        assert isinstance(q_exc.value, client.CouncilQuotaExhaustedError) is exp_quota

    # 4. Claude sibling tool_result isolation, Codex result shapes & command identity, stage-bound counts, and canonicalization
    cl_log = ws_ok / "audit" / "claude_sib.log"
    cl_log.write_text(
        "\n".join([
            json.dumps({"type": "system", "subtype": "init"}),
            json.dumps({
                "type": "assistant",
                "message": {
                    "content": [
                        {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "pytest"}},
                        {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "pytest"}},
                    ]
                },
            }),
            json.dumps({
                "type": "user",
                "message": {
                    "content": [
                        {"type": "tool_result", "tool_use_id": "t1", "exit_code": 1, "content": "alpha ending"},
                        {"type": "tool_result", "tool_use_id": "t2", "exit_code": 1, "content": "beta beginning"},
                    ]
                },
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    cl_log.chmod(0o600)
    for exc_q, exp_ok in (("alpha ending", True), ("beta beginning", True), ("alpha ending beta beginning", False)):
        vr_cl = {
            "ran": True,
            "strategy": "deep_tmux",
            "provider": "claude",
            "expected_request_ids": ["R"],
            "log_path": str(cl_log),
            "manifest": [{"request_id": "R", "status": "CONFIRMED_DEFECT", "observed_excerpt": exc_q, "evidence_command": "pytest"}],
            "receipts": [{"criterion_id": "R", "command": "pytest", "status": "fail", "exit_code": 1, "stderr_tail": exc_q}],
        }
        assert forensics.audit_verifier_manifest(vr_cl, repo_root=real_d, audit_root=ws_ok / "audit")["ok"] is exp_ok

    assert forensics.audit_verifier_manifest(None, expected_request_ids=["R"])["ok"] is False
    assert forensics.audit_verifier_manifest(
        {"strategy": "agent", "ran": True, "receipts": [{"criterion_id": "R", "command": "true", "exit_code": 0, "status": "pass"}]},
        expected_request_ids=["R"],
    )["ok"] is False

    for id_pair, exp_canon in (
        (("A", ""), [("A", ["A"], "wrong")]),
        (("", "A"), [("A", ["A"], "wrong")]),
        (("A", "A"), [("A", ["A"], "wrong"), ("A#2", ["A#2"], "other")]),
    ):
        reqs_c = [
            {"id": cid, "instruction": "check", "target": "x", "falsifies": ("other" if id_pair == ("A", "A") and j == 1 else "wrong")}
            for j, cid in enumerate(id_pair)
        ]
        got_c = [(e["request_id"], e["request_ids"], e["falsifies"]) for e in parsing.canonicalize_verification_requests([{"verification_requests": reqs_c}])]
        assert got_c == exp_canon

    # 5. Concurrent backpressure, capture overflow, early stdin close, footer neutrality, blank stall, and zero memfd leak
    for body_py, n_q, exp_trunc in (
        ('sys.stdout.buffer.write(b"x"*(2**24+99))', 0, True),
        ('sys.stderr.buffer.write(b"x"*(2**24)+b"overflow")', 0, True),
        ("os.close(0)", 262144, True),
        ('sys.stdout.buffer.write(b"x"*262144);sys.stdout.flush();sys.stdin.buffer.read()', 262144, False),
    ):
        c_meta: dict[str, Any] = {}
        with patch.object(verifier_agent, "_linux_bwrap_userns_restricted", return_value=False):
            r_out, _r_rc = asyncio.run(
                verifier_agent._run_agent_async(
                    [sys.executable, "-c", "import os, sys; " + body_py, "q" * n_q],
                    timeout=3.0,
                    audit_dir=ws_ok / "audit",
                    provider="codex",
                    workdir=str(real_d),
                    capture_meta=c_meta,
                )
            )
        assert client._detect_agy_envelope_truncation(r_out, c_meta.get("raw_stderr", "")) is exp_trunc

    pt_b = watchdog._ProgressTracker(started=0.0, repeat_max=3, stall_s=2.0, max_wall_s=30.0)
    b_stalled = False
    for step_b in range(6):
        _bl, b_st, _ = pt_b.observe(raw_sample="   ", log_size=step_b, cpu=0, now=float(step_b), stall_s=2.0)
        if b_st:
            b_stalled = True
    assert b_stalled is True and pt_b.last_progress == 0.0

    # Hermes static failure isolation & audit-write failure unverified flag
    with (
        patch.object(client, "_load_hermes_call_llm"),
        patch.object(client, "_hermes_runtime_target", return_value=("fixture", "fixture")),
        patch.object(client, "_bounded_call_llm", side_effect=RuntimeError("HERMES_SECRET_CANARY")),
    ):
        with pytest.raises(RuntimeError) as h_exc:
            client.hermes_native_call("sys", "prompt")
        assert "HERMES_SECRET_CANARY" not in str(h_exc.value)
        rec_h = deliberation._deliberator_output(
            "skeptic", {}, "test", provider="hermes", model="fixture", evidence_search=False, max_tokens=1
        )
        assert "HERMES_SECRET_CANARY" not in json.dumps(rec_h)

    with (
        patch.object(client, "_load_hermes_call_llm"),
        patch.object(client, "_hermes_runtime_target", return_value=("fixture", "fixture")),
        patch.object(client, "_bounded_call_llm", return_value="ok"),
        patch.object(client, "_write_private_text", side_effect=OSError("disk full")),
    ):
        assert client.hermes_native_call("sys", "p").tool_calls_verified is False


def test_wave12_v12_gate_closures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-vacuous regressions for every Wave 12 runtime and critic security closure."""
    import asyncio
    import shlex

    from council import client, deliberation, forensics, prompts, watchdog

    repo_root = Path(__file__).resolve().parents[2]
    hooks_cfg = json.loads((repo_root / "src/integrations/agy/plugin/hooks.json").read_text(encoding="utf-8"))
    stop_cmd_argv = shlex.split(hooks_cfg["stage0-stop-guard"]["Stop"][0]["command"])

    # 1. Execute exact hooks.json command via subprocess.run with a trusted fixture guard
    plug_dir = tmp_path / "plug"
    (plug_dir / "scripts").mkdir(parents=True, mode=0o700)
    os.chmod(tmp_path, 0o700)
    os.chmod(plug_dir, 0o700)
    guard_script = plug_dir / "scripts" / "stop_stage0.py"
    guard_script.write_text(
        'import json, sys\nsys.stdout.write(json.dumps({"decision": "allow", "fixture": "w12"}) + "\\n")\n',
        encoding="utf-8",
    )
    guard_script.chmod(0o700)
    hook_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "AGY_PLUGIN_ROOT": str(plug_dir),
    }
    raw_stop_cmd = hooks_cfg["stage0-stop-guard"]["Stop"][0]["command"]
    for run_args in (stop_cmd_argv, ["/bin/sh", "-c", raw_stop_cmd]):
        p_hook = subprocess.run(run_args, input="{}", env=hook_env, capture_output=True, text=True, timeout=10.0)
        assert p_hook.returncode == 0 and json.loads(p_hook.stdout.strip())["fixture"] == "w12"

    # 2. _write_private_text refuses intermediate symlink directory; _redact_cmd_for_audit redacts --settings;
    #    _unlink_running_marker leaves unrecorded replacement marker untouched
    real_dst = tmp_path / "real_dst"
    real_dst.mkdir(mode=0o700)
    sym_parent = tmp_path / "sym_ws"
    sym_parent.symlink_to(real_dst, target_is_directory=True)
    with pytest.raises(PermissionError):
        client._write_private_text(sym_parent / "audit" / "leak.log", "SENTINEL")
    assert not list(real_dst.rglob("*"))

    red_settings = client._redact_cmd_for_audit(["claude", "--settings", '{"apiKey":"INLINE_SENTINEL"}', "-p", "hi"])
    assert "INLINE_SENTINEL" not in red_settings and "<REDACTED>" in red_settings

    ws_w12 = tmp_path / "ws_w12"
    (ws_w12 / "audit" / "_running").mkdir(parents=True, mode=0o700)
    os.chmod(ws_w12, 0o700)
    os.chmod(ws_w12 / "audit", 0o700)
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(ws_w12))
    untracked_mk = ws_w12 / "audit" / "_running" / "manual.run"
    untracked_mk.write_text("run_id: manual\n---\n", encoding="utf-8")
    untracked_mk.chmod(0o600)
    client._unlink_running_marker(untracked_mk)
    assert untracked_mk.exists()

    # 3. Recursive JSON quota conflict (nested 429 + outer 503, and HTTP 507 in message) vs isolated 429 control
    q_bin = tmp_path / "q_w12.py"
    monkeypatch.setenv("CODEX_CLI", str(q_bin))
    for payload_obj, exp_is_quota in (
        ({"error": {"code": 429, "message": "HTTP 429"}}, True),
        ({"status_code": 503, "error": {"code": 429, "message": "rate limit"}}, False),
        ({"error": {"type": "insufficient_quota", "message": "upstream HTTP 507 storage full"}}, False),
    ):
        q_bin.write_text(
            f"#!{sys.executable}\nimport json, sys\nprint(json.dumps({payload_obj!r}))\nsys.exit(1)\n",
            encoding="utf-8",
        )
        q_bin.chmod(0o700)
        with pytest.raises(RuntimeError) as q_err:
            asyncio.run(client.cli_call("sys", "msg", provider="codex", model="default"))
        assert isinstance(q_err.value, client.CouncilQuotaExhaustedError) is exp_is_quota

    # 4. AGY step_update sibling transport truncation detected while model/tool payload ignored
    agy_sib_trunc = json.dumps({
        "event": "step_update",
        "transport_warning": "<truncated 128 bytes>",
        "step_update": {"step_type": "agent_response", "text": "clean"},
    })
    agy_model_trunc = json.dumps({
        "event": "step_update",
        "step_update": {"step_type": "agent_response", "text": "<truncated 128 bytes>"},
    })
    assert client._detect_agy_envelope_truncation(agy_sib_trunc, "") is True
    assert client._detect_agy_envelope_truncation(agy_model_trunc, "") is False

    # 5. _resolve_lane failover lock overrides COUNCIL_DELIBERATOR_PROVIDER & cross-shard VR deduplication
    monkeypatch.setenv("COUNCIL_DELIBERATOR_PROVIDER", "codex")
    monkeypatch.setenv("COUNCIL_PROVIDER_SKEPTIC", "codex")
    locked_prov, _ = deliberation._resolve_lane(
        "skeptic", "deliberator", {"provider": "claude", "model": "default", "_failover_locked": True}, "claude", "default"
    )
    assert locked_prov == "claude"
    merged_sh = deliberation._merge_sharded_deliberations([
        [{"persona": "skeptic", "verification_requests": [{"id": "V1", "instruction": "Run pytest", "target": "a.py", "check_type": "cmd"}]}],
        [{"persona": "skeptic", "verification_requests": [{"id": "V2", "instruction": "run   pytest", "target": "a.py", "check_type": "cmd"}]}],
    ])
    assert len(merged_sh[0]["verification_requests"]) == 1

    # 6. Forensics mandatory receipts for non-empty manifest & secret redaction in searchable text
    sec_log = ws_w12 / "audit" / "sec.log"
    sec_log.write_text(
        "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "t1"}),
            json.dumps({
                "type": "item.completed",
                "item": {
                    "type": "command_execution",
                    "command": "check",
                    "exit_code": 0,
                    "aggregated_output": "token sk-secret1234567890abcdef verified_ok_12345",
                },
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    sec_log.chmod(0o600)
    searchable_s = forensics._extract_searchable_from_file(sec_log, provider="codex")
    assert "sk-secret1234567890abcdef" not in searchable_s and "[REDACTED]" in searchable_s
    no_rc_res = {
        "ran": True,
        "strategy": "deep_tmux",
        "provider": "codex",
        "log_path": str(sec_log),
        "manifest": [{"request_id": "R1", "status": "CONFIRMED_PASS", "evidence_command": "check", "observed_excerpt": "verified_ok_12345"}],
    }
    assert forensics.audit_verifier_manifest(no_rc_res, repo_root=real_dst, audit_root=ws_w12 / "audit")["ok"] is False

    # 7. Tmux 0-byte stdin_data=b"" succeeds cleanly & arbiter prompt stays compact across large findings
    z_res = watchdog.run_with_watchdog(
        [sys.executable, "-c", "import sys; assert sys.stdin.buffer.read() == b''; print('EMPTY_STDIN_OK')"],
        workdir=real_dst,
        log_path=ws_w12 / "audit" / "zero_stdin.log",
        runner="tmux",
        heartbeat_s=0.2,
        stall_s=10.0,
        max_wall_s=15.0,
        stdin_data=b"",
    )
    assert z_res.status == "completed" and z_res.exit_code == 0 and "EMPTY_STDIN_OK" in z_res.stdout

    big_delibs = [
        {
            "persona": f"critic_{i}",
            "findings": [{"id": f"F-{i}-{j}", "severity": "major", "file": "x.py", "line": j, "claim": "C" * 900} for j in range(40)],
        }
        for i in range(6)
    ]
    arb_prompt = prompts.arbiter_user("check", big_delibs, nonce="n123")
    assert len(arb_prompt) < 160000


def test_wave13_single_fd_strict_exit_code_and_attach_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import subprocess
    import sys
    from council import client, deliberation, forensics, verifier_agent, watchdog

    # 1. Multi-shard verification_requests cap prioritizes veto/deny shards and distinct targets,
    #    and _merge_redeliberation_wave preserves Wave-1 verification_requests post-Stage-2
    waves = [
        [{
            "persona": "skeptic",
            "verdict": "allow",
            "veto": False,
            "verification_requests": [
                {"id": "VR-LOW-1", "instruction": "Check low a.py", "target": "src/a.py", "check_type": "cmd"},
                {"id": "VR-LOW-2", "instruction": "Check low b.py", "target": "src/b.py", "check_type": "cmd"},
            ],
        }],
        [{
            "persona": "skeptic",
            "verdict": "deny",
            "veto": True,
            "verification_requests": [
                {"id": "VR-HIGH-1", "instruction": "Check veto c.py", "target": "src/c.py", "check_type": "cmd"},
                {"id": "VR-HIGH-2", "instruction": "Check veto c.py second", "target": "src/c.py", "check_type": "cmd"},
                {"id": "VR-HIGH-3", "instruction": "Check veto d.py", "target": "src/d.py", "check_type": "cmd"},
            ],
        }],
    ]
    merged_sh = deliberation._merge_sharded_deliberations(waves)
    vr_ids = [v["id"] for v in merged_sh[0]["verification_requests"]]
    assert vr_ids == ["VR-HIGH-1", "VR-HIGH-3"]

    merged_w2 = deliberation._merge_redeliberation_wave(
        [{"persona": "skeptic", "verdict": "deny", "veto": True, "verification_requests": [{"id": "VR-W1", "instruction": "Check x.py"}]}],
        [{"persona": "skeptic", "verdict": "allow", "veto": False, "parse_ok": True, "verification_requests": [{"id": "VR-W2-NEW", "instruction": "Invented post-Stage-2"}]}],
        reevaluated_personas={"skeptic"},
    )
    assert merged_w2[0]["verification_requests"] == [{"id": "VR-W1", "instruction": "Check x.py"}]

    # 2. Single-command bash -lc unwrap matches exact command while multi-line shell wrapper and prose fail closed
    assert forensics._commands_match_forensic("pytest -q src/tests/test_x.py", "/bin/bash -lc 'pytest -q src/tests/test_x.py'") is True
    recorded_bash = "/bin/bash -lc 'pytest -q src/tests/test_x.py\ntrue'"
    assert forensics._commands_match_forensic("pytest -q src/tests/test_x.py", recorded_bash) is False
    assert forensics._commands_match_forensic("Python subprocess fixture invoking test_x", recorded_bash) is False

    # 3. Strict exit_code == 0 (reject exit_code=None) & single-FD log read + inspection in run_deep_verifier_tmux
    ws = tmp_path / "ws_w13"
    aud = ws / "audit"
    aud.mkdir(parents=True, mode=0o700)
    aud.chmod(0o700)
    no_ec_log = aud / "codex_no_ec.log"
    no_ec_log.write_text(
        "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "t-no-ec"}),
            json.dumps({
                "type": "item.completed",
                "item": {
                    "type": "command_execution",
                    "command": "pytest -q",
                    "aggregated_output": "NO_EXIT_CODE_OBSERVED_1234",
                },
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    no_ec_log.chmod(0o600)
    no_ec_audit = forensics.audit_verifier_manifest(
        {
            "ran": True,
            "strategy": "deep_tmux",
            "provider": "codex",
            "log_path": str(no_ec_log),
            "manifest": [{
                "request_id": "VR-NO-EC",
                "status": "CONFIRMED_PASS",
                "evidence_command": "pytest -q",
                "observed_excerpt": "NO_EXIT_CODE_OBSERVED_1234",
            }],
            "receipts": [{
                "criterion_id": "VR-NO-EC",
                "command": "pytest -q",
                "status": "pass",
                "exit_code": 0,
                "stdout_tail": "NO_EXIT_CODE_OBSERVED_1234",
            }],
        },
        repo_root=tmp_path,
        audit_root=aud,
    )
    assert no_ec_audit["ok"] is False

    fake_codex = tmp_path / "fake_codex_w13"
    manifest_payload = json.dumps({
        "manifest": [{
            "request_id": "VR-FD-1",
            "status": "CONFIRMED_PASS",
            "evidence_command": "pytest -q",
            "artifact_paths": [],
            "observed_excerpt": "SINGLE_FD_VERIFIED_OK",
        }],
        "independent_findings": [],
    })
    fake_codex.write_text(
        f"#!{sys.executable}\nimport sys\nsys.exit(0)\n",
        encoding="utf-8",
    )
    fake_codex.chmod(0o755)
    monkeypatch.setenv("CODEX_CLI", str(fake_codex))

    real_open_priv = forensics._open_private_log
    open_calls: list[str] = []

    def _counting_open_priv(path: Path):
        open_calls.append(str(path))
        return real_open_priv(path)

    def _fake_wd(cmd, **kw):
        lp = Path(kw["log_path"])
        lp.write_text(
            "\n".join([
                json.dumps({"type": "thread.started", "thread_id": "t-sfd"}),
                json.dumps({
                    "type": "item.completed",
                    "item": {
                        "type": "command_execution",
                        "command": "/bin/bash -lc 'pytest -q'",
                        "exit_code": 0,
                        "aggregated_output": "SINGLE_FD_VERIFIED_OK",
                    },
                }),
                json.dumps({
                    "type": "item.completed",
                    "item": {"type": "agent_message", "text": manifest_payload},
                }),
            ]) + "\n",
            encoding="utf-8",
        )
        lp.chmod(0o600)
        return watchdog.WatchdogResult(status="completed", exit_code=0, stdout="", log_path=str(lp), runner="tmux")

    monkeypatch.setattr(forensics, "_open_private_log", _counting_open_priv)
    monkeypatch.setattr(watchdog, "run_with_watchdog", _fake_wd)
    repo_d = tmp_path / "repo_sfd"
    repo_d.mkdir(exist_ok=True)
    vres = verifier_agent.run_deep_verifier_tmux(
        question="Verify single FD",
        attributed=[{"item": "Check pytest", "personas": ["skeptic"], "kinds": ["verification_request"], "request_id": "VR-FD-1"}],
        provider="codex",
        model="gpt-5.4",
        audit_dir=aud,
        workdir=str(repo_d),
    )
    assert vres["ran"] is True
    assert len(open_calls) == 1

    # 4. _redact_cmd_for_audit redacts -H, -H<val>, -H=<val>, and --access-token
    red_hdr = client._redact_cmd_for_audit([
        "cli",
        "-H", "Authorization: Bearer SECRET_ONE",
        "-HX-Api-Key:SECRET_TWO",
        "-H=Cookie:SECRET_THREE",
        "--access-token", "SECRET_FOUR",
        "-p", "hello",
    ])
    for leaked in ("SECRET_ONE", "SECRET_TWO", "SECRET_THREE", "SECRET_FOUR"):
        assert leaked not in red_hdr
    assert "-H <REDACTED>" in red_hdr and "-H<REDACTED>" in red_hdr and "--access-token <REDACTED>" in red_hdr

    # 5. council-attach: relative COUNCIL_WORKSPACE + piped banner flush + absent _running completed-log fallback + symlink _running exit 2
    attach_bin = Path(__file__).resolve().parents[1] / "bin" / "council-attach"
    rel_parent = tmp_path / "rel_cwd"
    rel_parent.mkdir(mode=0o700)
    rel_ws = rel_parent / "ws"
    rel_aud = rel_ws / "audit"
    rel_aud.mkdir(parents=True, mode=0o700)
    comp_log = rel_aud / "run-done123.log"
    comp_log.write_text("COMPLETED_LOG_LINE\n", encoding="utf-8")
    comp_log.chmod(0o600)

    # Absent _running: --list exits 1 cleanly (not exit 2), and <completed_run_id> tails run-done123.log
    env_rel = {"PATH": "/usr/bin:/bin", "HOME": str(rel_parent), "COUNCIL_WORKSPACE": "ws"}
    r_list = subprocess.run([str(attach_bin), "--list"], cwd=str(rel_parent), env=env_rel, capture_output=True, text=True, timeout=5)
    assert r_list.returncode == 1 and "no active council runs" in r_list.stdout

    p_done = subprocess.Popen([str(attach_bin), "done123"], cwd=str(rel_parent), env=env_rel, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert p_done.stdout is not None
        first_done_ln = p_done.stdout.readline()
        assert "COMPLETED_LOG_LINE" in first_done_ln
    finally:
        p_done.terminate()
        p_done.wait(timeout=5)

    # Active marker with relative COUNCIL_WORKSPACE="ws" + absolute log path flushes banner to piped stdout
    act_log = rel_aud / "run-live456.log"
    act_log.write_text("ACTIVE_LOG_PAYLOAD\n", encoding="utf-8")
    act_log.chmod(0o600)
    client._write_running_marker(rel_aud, "live456", "codex", "gpt-5.4", act_log.resolve(), ["codex", "-p", "x"], 999)
    p_live = subprocess.Popen([str(attach_bin), "live456"], cwd=str(rel_parent), env=env_rel, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert p_live.stdout is not None
        banner_ln = p_live.stdout.readline()
        assert "attaching to live456" in banner_ln
    finally:
        p_live.terminate()
        p_live.wait(timeout=5)

    # Symlink _running still fails closed with exit 2
    bad_ws = rel_parent / "bad_ws"
    bad_aud = bad_ws / "audit"
    bad_aud.mkdir(parents=True, mode=0o700)
    (bad_aud / "_running").symlink_to(rel_aud / "_running")
    r_bad = subprocess.run(
        [str(attach_bin), "--list"],
        cwd=str(rel_parent),
        env={"PATH": "/usr/bin:/bin", "HOME": str(rel_parent), "COUNCIL_WORKSPACE": str(bad_ws)},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert r_bad.returncode == 2 and "untrusted council marker registry" in r_bad.stderr



def test_wave15_v15_verifier_closures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 15 regressions covering V1/V-STOP-DEPTH, V2, V-STOP-TRUST, VR-HOOK-IMPORT/EXEC, VR-TI-1, and VR-TI-2."""
    import importlib.util
    import json
    import os
    import shutil
    import subprocess

    from council import forensics

    # 1. VR-TI-1: zero Path.read_text calls even under Path.read_text spy on both <=max_bytes and >max_bytes logs
    ws = tmp_path / "ws15"
    aud = ws / "audit"
    aud.mkdir(parents=True, mode=0o700)
    aud.chmod(0o700)
    orig_rt = Path.read_text
    spy_reads: list[str] = []

    def _spy_rt(self_p: Path, encoding: str | None = None, errors: str | None = None) -> str:
        spy_reads.append(str(self_p))
        return orig_rt(self_p, encoding=encoding, errors=errors)

    for is_large, max_b in ((False, 32 * 1024 * 1024), (True, 1024)):
        lp = aud / ("big.log" if is_large else "small.log")
        pad = ("# " + ("P" * 400) + "\n") * 6 if is_large else ""
        lp.write_text(
            json.dumps({"type": "thread.started", "thread_id": "t-w15"})
            + "\n"
            + pad
            + json.dumps({
                "type": "item.completed",
                "item": {"type": "command_execution", "command": "echo OK_W15", "exit_code": 0, "aggregated_output": "OK_W15_OUT"},
            })
            + "\n",
            encoding="utf-8",
        )
        lp.chmod(0o600)
        spy_reads.clear()
        monkeypatch.setattr(Path, "read_text", _spy_rt)
        ok_h, recs, tr_hit, sc_err = forensics._inspect_private_log_records(lp, provider="codex", max_bytes=max_b)
        monkeypatch.setattr(Path, "read_text", orig_rt)
        assert ok_h is True and len(recs) == 1 and not tr_hit and not sc_err
        assert spy_reads == [], f"unexpected Path.read_text reopen on is_large={is_large}: {spy_reads}"

    # 2. VR-TI-2: AGY step_update requires concrete int exit_code==0; missing receipts fail across all strategy values
    for bad_ec in ("__absent__", None, False, "0"):
        ti_obj: dict[str, object] = {"command": "pytest", "output": "AGY_EC_PROBE"}
        if bad_ec != "__absent__":
            ti_obj["exit_code"] = bad_ec
        ec_log = aud / f"agy_ec_{bad_ec}.log"
        ec_log.write_text(
            json.dumps({"event": "init", "conversation_id": "c-ec"})
            + "\n"
            + json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "run_command", "tool_info": ti_obj}})
            + "\n",
            encoding="utf-8",
        )
        ec_log.chmod(0o600)
        res_bad_ec = forensics.audit_verifier_manifest(
            {
                "provider": "agy",
                "log_path": str(ec_log),
                "manifest": [{"request_id": "VR-EC", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "observed_excerpt": "AGY_EC_PROBE"}],
                "receipts": [{"criterion_id": "VR-EC", "command": "pytest", "status": "pass", "exit_code": 0, "stdout_tail": "AGY_EC_PROBE"}],
            },
            repo_root=tmp_path,
            audit_root=aud,
        )
        assert res_bad_ec["ok"] is False, f"bad_ec={bad_ec!r} must fail closed"

    good_agy_log = aud / "agy_ec_0.log"
    good_agy_log.write_text(
        json.dumps({"event": "init", "conversation_id": "c-ec0"})
        + "\n"
        + json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_name": "run_command", "tool_info": {"command": "pytest", "exit_code": 0, "output": "AGY_EC_PROBE"}}})
        + "\n",
        encoding="utf-8",
    )
    good_agy_log.chmod(0o600)
    assert forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(good_agy_log),
            "manifest": [{"request_id": "VR-EC", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "observed_excerpt": "AGY_EC_PROBE"}],
            "receipts": [{"criterion_id": "VR-EC", "command": "pytest", "status": "pass", "exit_code": 0, "stdout_tail": "AGY_EC_PROBE"}],
        },
        repo_root=tmp_path,
        audit_root=aud,
    )["ok"] is True

    for strat_val in ("__omit__", None, "", "none", "skip", "skipped", "deep_tmux"):
        vr_no_rc: dict[str, object] = {
            "provider": "agy",
            "log_path": str(good_agy_log),
            "manifest": [{"request_id": "VR-EC", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "observed_excerpt": "AGY_EC_PROBE"}],
        }
        if strat_val != "__omit__":
            vr_no_rc["strategy"] = strat_val
        assert forensics.audit_verifier_manifest(vr_no_rc, repo_root=tmp_path, audit_root=aud)["ok"] is False

    # 3. _commands_match_forensic accepts exact full semicolon command under bash -lc while rejecting sub-clauses
    semi_cmd = "rg -n foo src; namei -l src/libs/council/git_state.py"
    assert forensics._commands_match_forensic(semi_cmd, f"/bin/bash -lc {semi_cmd!r}") is True
    assert forensics._commands_match_forensic("rg -n foo src", f"/bin/bash -lc {semi_cmd!r}") is False

    # 4. V1 / V-STOP-DEPTH / V-STOP-TRUST / VR-HOOK-IMPORT / V2 on stop_stage0.py & hooks.json
    repo_root = Path(__file__).resolve().parents[2]
    stop_src = repo_root / "src/integrations/agy/plugin/scripts/stop_stage0.py"
    hooks_json = json.loads((repo_root / "src/integrations/agy/plugin/hooks.json").read_text(encoding="utf-8"))
    hook_cmd_str = hooks_json["stage0-stop-guard"]["Stop"][0]["command"]

    shallow_root = tmp_path / "shallow_plug"
    (shallow_root / "scripts").mkdir(parents=True, mode=0o755)
    shallow_root.chmod(0o755)
    (shallow_root / "scripts").chmod(0o755)
    shutil.copy2(stop_src, shallow_root / "scripts/stop_stage0.py")
    (shallow_root / "scripts/stop_stage0.py").chmod(0o755)

    direct_shallow = subprocess.run(
        ["/usr/bin/python3", "-I", str(shallow_root / "scripts/stop_stage0.py")],
        input="{}",
        text=True,
        capture_output=True,
        cwd="/",
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "COUNCIL_SUBPROCESS": "1", "COUNCIL_SUBPROCESS_TOKEN": "tok123"},
        timeout=10,
    )
    assert direct_shallow.returncode == 0 and json.loads(direct_shallow.stdout)["decision"] == "allow"

    isolated_hook = hook_cmd_str.replace("/home/ubuntu/dev/council/src/integrations/agy/plugin", str(tmp_path / "no_fallback"))
    miss_iso = subprocess.run(
        ["/bin/sh", "-c", isolated_hook],
        input="{}",
        text=True,
        capture_output=True,
        cwd="/",
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path / "no_home"),
            "AGY_PLUGIN_ROOT": str(tmp_path / "missing_plug"),
            "COUNCIL_SRC": str(tmp_path / "missing_src"),
        },
        timeout=10,
    )
    assert miss_iso.returncode == 0 and json.loads(miss_iso.stdout)["decision"] == "continue"

    # V2: _pid_alive_same_uid rejects mismatched UID even when sys.platform != "linux" and /proc is absent
    spec = importlib.util.spec_from_file_location("stop_stage0_w15", stop_src)
    assert spec is not None and spec.loader is not None
    stop_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stop_mod)
    monkeypatch.setattr(stop_mod.sys, "platform", "darwin")
    orig_exists = stop_mod.Path.exists
    monkeypatch.setattr(stop_mod.Path, "exists", lambda self_p: False if str(self_p).startswith("/proc/") else orig_exists(self_p))
    assert stop_mod._pid_alive_same_uid(os.getpid(), os.geteuid() + 1, None) is False
    assert stop_mod._pid_alive_same_uid(os.getpid(), os.geteuid(), None) is True


def test_wave17_v17_gate_closures(tmp_path: Path) -> None:
    """Wave 17 non-vacuous regressions for council-attach exact-ID precedence, recursive libs trust, agent receipt parity, test runner attribution, and blocker-first compaction."""
    import importlib.util
    import subprocess as _sp
    from council import deliberation, forensics

    repo_root = Path(__file__).resolve().parents[2]
    attach_bin = repo_root / "src" / "bin" / "council-attach"

    # 1. council-attach exact-ID precedence over newer prefix matches + abbreviated fallback
    ws_rel = tmp_path / "ws_attach"
    aud = ws_rel / "audit"
    aud.mkdir(parents=True, mode=0o700)
    exact_log = aud / "run-abc.log"
    newer_p1 = aud / "run-abc2.log"
    newer_p2 = aud / "run-abcd.log"
    exact_log.write_text("EXACT_ABC_SENTINEL\n", encoding="utf-8")
    exact_log.chmod(0o600)
    os.utime(exact_log, (1_700_000_000, 1_700_000_000))
    newer_p1.write_text("NEWER_ABC2_SENTINEL\n", encoding="utf-8")
    newer_p1.chmod(0o600)
    os.utime(newer_p1, (1_700_000_100, 1_700_000_100))
    newer_p2.write_text("NEWER_ABCD_SENTINEL\n", encoding="utf-8")
    newer_p2.chmod(0o600)
    os.utime(newer_p2, (1_700_000_200, 1_700_000_200))

    def _capture_first_attach_line(selector: str, cwd_p: Path, env_ws: str) -> tuple[int, str, str]:
        env = dict(os.environ, COUNCIL_WORKSPACE=env_ws)
        proc = _sp.Popen([str(attach_bin), selector], cwd=str(cwd_p), env=env, stdout=_sp.PIPE, stderr=_sp.PIPE, text=True)
        assert proc.stdout is not None and proc.stderr is not None
        import select as _sel
        rdy, _, _ = _sel.select([proc.stdout], [], [], 2.5)
        first_ln = proc.stdout.readline().strip() if rdy else ""
        proc.terminate()
        try:
            _, err_s = proc.communicate(timeout=2.0)
        except _sp.TimeoutExpired:
            proc.kill()
            _, err_s = proc.communicate()
        return proc.returncode or 0, first_ln, err_s

    _, first_exact, _ = _capture_first_attach_line("abc", tmp_path, "ws_attach")
    assert first_exact == "EXACT_ABC_SENTINEL"

    # Abbreviated selector when run-abc.log is absent selects newest matching prefix (run-abcd.log)
    exact_log.unlink()
    _, first_abbrev, _ = _capture_first_attach_line("abc", tmp_path, "ws_attach")
    assert first_abbrev == "NEWER_ABCD_SENTINEL"

    # Rejected completed-log metadata exits 2 cleanly with stderr message (no traceback)
    newer_p1.unlink()
    newer_p2.chmod(0o666)
    p_rej = _sp.run(
        [str(attach_bin), "abc"],
        cwd=str(tmp_path),
        env=dict(os.environ, COUNCIL_WORKSPACE="ws_attach"),
        capture_output=True,
        text=True,
        timeout=3.0,
    )
    assert p_rej.returncode == 2
    assert "invalid target audit log" in p_rej.stderr
    assert "Traceback" not in p_rej.stderr

    # 2. stop_stage0._is_trusted_libs_dir recursive bytecode/subpackage validation
    stop_path = repo_root / "src" / "integrations" / "agy" / "plugin" / "scripts" / "stop_stage0.py"
    spec = importlib.util.spec_from_file_location("stop_stage0_w17", stop_path)
    assert spec and spec.loader
    stop_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stop_mod)

    fake_libs = tmp_path / "trusted_libs"
    fake_pkg = fake_libs / "council"
    fake_pycache = fake_pkg / "__pycache__"
    fake_sub = fake_pkg / "benchmarks"
    for d in (tmp_path, fake_libs, fake_pkg, fake_pycache, fake_sub):
        d.mkdir(exist_ok=True, mode=0o700)
        d.chmod(0o700)
    for req_m in ("__init__.py", "git_state.py", "slop_scan.py", "verification.py", "ledger.py", "paths.py"):
        fp = fake_pkg / req_m
        fp.write_text("# clean\n", encoding="utf-8")
        fp.chmod(0o600)
    pyc_f = fake_pycache / "paths.cpython-311.pyc"
    pyc_f.write_bytes(b"\x00\x01\x02\x03")
    pyc_f.chmod(0o600)
    sub_f = fake_sub / "__init__.py"
    sub_f.write_text("# bench\n", encoding="utf-8")
    sub_f.chmod(0o600)
    assert stop_mod._is_trusted_libs_dir(str(fake_libs)) is True

    pyc_f.chmod(0o666)
    assert stop_mod._is_trusted_libs_dir(str(fake_libs)) is False
    pyc_f.chmod(0o600)
    assert stop_mod._is_trusted_libs_dir(str(fake_libs)) is True

    # 3. forensics.audit_verifier_manifest agent receipt parity matrix & malformed expected_request_ids
    ag_log = tmp_path / "agent_verif.log"
    ag_log.chmod(0o700) if ag_log.exists() else None
    codex_lines = [
        json.dumps({"type": "thread.started", "thread_id": "t-w17"}),
        json.dumps({
            "type": "item.completed",
            "item": {
                "id": "i1",
                "type": "command_execution",
                "command": "echo MATRIX_OK_LINE",
                "aggregated_output": "MATRIX_OK_LINE\n",
                "exit_code": 1,
                "status": "failed",
            },
        }),
        json.dumps({
            "type": "item.completed",
            "item": {
                "id": "i2",
                "type": "command_execution",
                "command": "echo CLEAN_ZERO_CMD",
                "aggregated_output": "CLEAN_ZERO_OUT\n",
                "exit_code": 0,
                "status": "completed",
            },
        }),
    ]
    ag_log.write_text("\n".join(codex_lines) + "\n", encoding="utf-8")
    ag_log.chmod(0o600)

    # Nonzero recorded exit_code=1 must NOT authenticate a pass receipt even when stdout_tail matches!
    bad_exit_res = forensics.audit_verifier_manifest(
        {
            "ran": True,
            "provider": "codex",
            "strategy": "agent",
            "manifest": [],
            "receipts": [{
                "criterion_id": "R-1",
                "command": "echo MATRIX_OK_LINE",
                "status": "pass",
                "exit_code": 0,
                "stdout_tail": "MATRIX_OK_LINE",
            }],
        },
        verifier_log_path=ag_log,
        audit_root=tmp_path,
        expected_request_ids=["R-1"],
    )
    assert bad_exit_res["ok"] is False
    assert any("lacked authenticated tool command match" in iss for iss in bad_exit_res["issues"])

    # Contradictory stderr_tail alongside matching stdout_tail must NOT authenticate!
    bad_stderr_res = forensics.audit_verifier_manifest(
        {
            "ran": True,
            "provider": "codex",
            "strategy": "agent",
            "manifest": [],
            "receipts": [{
                "criterion_id": "R-1",
                "command": "echo CLEAN_ZERO_CMD",
                "status": "pass",
                "exit_code": 0,
                "stdout_tail": "CLEAN_ZERO_OUT",
                "stderr_tail": "FABRICATED_STDERR_NEVER_PRINTED",
            }],
        },
        verifier_log_path=ag_log,
        audit_root=tmp_path,
        expected_request_ids=["R-1"],
    )
    assert bad_stderr_res["ok"] is False
    assert any("lacked authenticated tool command match" in iss for iss in bad_stderr_res["issues"])

    # Genuine exit_code=0 + matching stdout_tail + uppercase PASS authenticates cleanly
    good_ag_res = forensics.audit_verifier_manifest(
        {
            "ran": True,
            "provider": "codex",
            "strategy": "agent",
            "manifest": [],
            "receipts": [{
                "criterion_id": "R-1",
                "command": "echo CLEAN_ZERO_CMD",
                "status": "PASS",
                "exit_code": 0,
                "stdout_tail": "CLEAN_ZERO_OUT",
            }],
        },
        verifier_log_path=ag_log,
        audit_root=tmp_path,
        expected_request_ids=["R-1"],
    )
    assert good_ag_res["ok"] is True and good_ag_res["verified_entries"] == 1

    # Malformed scalar expected_request_ids fails closed without TypeError
    bad_exp_res = forensics.audit_verifier_manifest(
        {"ran": True, "expected_request_ids": 42, "manifest": [], "receipts": []},
    )
    assert bad_exp_res["ok"] is False

    # 4. _is_real_test_runner_command rejects python -c printing fake pytest summary & Stage-2 non-inheritance
    assert forensics._is_real_test_runner_command("PYTHONPATH=src/libs .venv/bin/python -m pytest -q src/tests") is True
    assert forensics._is_real_test_runner_command('.venv/bin/python -c "print(\'999 passed\') # pytest"') is False
    assert forensics._is_real_test_runner_command("cat saved_pytest_summary.txt") is False

    # 5. Blocker-first _format_compact_findings_json compaction
    many_warnings = [
        {"id": f"W-{i}", "severity": "warning", "category": "style", "file": "a.py", "line": i, "claim": "w" * 180}
        for i in range(12)
    ]
    late_blocker = {"id": "BLK-99", "severity": "blocker", "category": "sec", "file": "b.py", "line": 9, "claim": "critical bug"}
    comp_json, shown = deliberation._format_compact_findings_json([*many_warnings, late_blocker], max_chars=700)
    assert "BLK-99" in comp_json
    assert 12 in shown



def test_wave18_v18_gate_closures(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 18 non-vacuous regressions for v18 Stage-2 & Arbiter closures."""
    import select as _sel
    import subprocess as _sp
    from council import client, forensics

    repo_root = Path(__file__).resolve().parents[2]
    attach_bin = repo_root / "src" / "bin" / "council-attach"

    # 1. Active abc.run with missing run-abc.log exits 2 naming abc with ZERO sibling run-abc2.log bytes (V-ATTACH-ID / VR-1)
    ws = tmp_path / "ws_w18"
    aud = ws / "audit"
    run_d = aud / "_running"
    run_d.mkdir(parents=True, mode=0o700)
    aud.chmod(0o700)
    run_d.chmod(0o700)
    sib_log = aud / "run-abc2.log"
    sib_log.write_text("SIBLING-abc2\n", encoding="utf-8")
    sib_log.chmod(0o600)
    mk_abc = client._write_running_marker(aud, "abc", "codex", "default", aud / "run-abc.log", ["codex"], os.getpid())
    env_ws = dict(os.environ, COUNCIL_WORKSPACE=str(ws))
    p_miss = _sp.run([str(attach_bin), "abc"], capture_output=True, text=True, env=env_ws, timeout=3.0)
    assert p_miss.returncode == 2
    assert "abc" in p_miss.stderr
    assert "SIBLING-abc2" not in p_miss.stdout

    # 2. Completed exact run-abc.log beats active prefix abc2.run (V-ATTACH-IDENTITY / VR-01)
    mk_abc.unlink()
    own_log = aud / "run-abc.log"
    own_log.write_text("OWN-EXACT-COMPLETED-abc\n", encoding="utf-8")
    own_log.chmod(0o600)
    mk_abc2 = client._write_running_marker(aud, "abc2", "codex", "default", sib_log, ["codex"], os.getpid())
    proc_c = _sp.Popen([str(attach_bin), "abc"], env=env_ws, stdout=_sp.PIPE, stderr=_sp.PIPE, text=True)
    assert proc_c.stdout is not None
    rdy, _, _ = _sel.select([proc_c.stdout], [], [], 2.5)
    first_c = proc_c.stdout.readline().strip() if rdy else ""
    proc_c.terminate()
    proc_c.communicate(timeout=2.0)
    assert first_c == "OWN-EXACT-COMPLETED-abc"

    # 3. Header-only log locator rejects body-injected `log:` below `---` (VR-2)
    body_only = run_d / "bodyinj.run"
    body_only.write_text(f"run_id: bodyinj\npid: {os.getpid()}\n---\nlog: {sib_log}\n", encoding="utf-8")
    body_only.chmod(0o600)
    p_body = _sp.run([str(attach_bin), "bodyinj"], capture_output=True, text=True, env=env_ws, timeout=3.0)
    assert p_body.returncode == 2
    assert "SIBLING-abc2" not in p_body.stdout
    body_only.unlink()

    # 4. `--all` fails closed (exit 2, zero stdout bytes) if ANY active marker has a missing log, labels lone/multi streams, and rejects `.r` stem-suffix mismatch
    p_dot_r = _sp.run([str(attach_bin), "abc2.r"], capture_output=True, text=True, env=env_ws, timeout=3.0)
    assert p_dot_r.returncode == 2 and p_dot_r.stdout == ""

    mk_abc_live = client._write_running_marker(aud, "abc", "codex", "default", own_log, ["codex"], os.getpid())
    mk_miss_live = client._write_running_marker(aud, "ghost", "codex", "default", aud / "run-ghost.log", ["codex"], os.getpid())
    p_mixed_all = _sp.run([str(attach_bin), "--all"], capture_output=True, text=True, env=env_ws, timeout=3.0)
    assert p_mixed_all.returncode == 2
    assert p_mixed_all.stdout == ""
    assert "ghost" in p_mixed_all.stderr
    mk_miss_live.unlink()

    proc_all = _sp.Popen([str(attach_bin), "--all"], env=env_ws, stdout=_sp.PIPE, stderr=_sp.PIPE)
    assert proc_all.stdout is not None and proc_all.stderr is not None
    collected_b = bytearray()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and (b"OWN-EXACT-COMPLETED-abc" not in collected_b or b"SIBLING-abc2" not in collected_b):
        rdy_a, _, _ = _sel.select([proc_all.stdout.fileno()], [], [], 0.2)
        if rdy_a:
            collected_b.extend(os.read(proc_all.stdout.fileno(), 4096))
    proc_all.terminate()
    rem_b, _ = proc_all.communicate(timeout=2.0)
    out_all = (bytes(collected_b) + rem_b).decode("utf-8", errors="replace")
    assert "==> abc <==" in out_all and "OWN-EXACT-COMPLETED-abc" in out_all
    assert "==> abc2 <==" in out_all and "SIBLING-abc2" in out_all
    assert "/proc/self/fd" not in out_all
    mk_abc_live.unlink()
    mk_abc2.unlink()

    # 5. _inspect_private_log redacts secrets rather than returning raw norm_text (SEC-RAW-HELPER)
    sec_log = aud / "sec_priv.log"
    sec_log.write_text(
        json.dumps({"type": "thread.started", "thread_id": "t-sec"})
        + "\n"
        + json.dumps({
            "type": "item.completed",
            "item": {"type": "command_execution", "command": "env", "exit_code": 0, "aggregated_output": "Authorization: Bearer sk-ant-secret999999999999"},
        })
        + "\n",
        encoding="utf-8",
    )
    sec_log.chmod(0o600)
    ok_p, pub_txt = forensics._inspect_private_log(sec_log, provider="codex")
    assert ok_p is True
    assert "sk-ant-secret999999999999" not in pub_txt
    assert "[REDACTED]" in pub_txt

    # 6. Short-verifier and forensics reject null/bool/float/string exit_code without synthesizing 0 (SEC-SYNTHETIC-EXIT)
    for bad_ec in (None, False, True, 0.0, "0"):
        bad_codex = aud / f"bad_ec_{type(bad_ec).__name__}.log"
        bad_codex.write_text(
            json.dumps({"type": "thread.started", "thread_id": "t-ec"})
            + "\n"
            + json.dumps({
                "type": "item.completed",
                "item": {"type": "command_execution", "status": "completed", "command": "pytest", "exit_code": bad_ec, "aggregated_output": "ok_output_12345"},
            })
            + "\n",
            encoding="utf-8",
        )
        bad_codex.chmod(0o600)
        res_bad = forensics.audit_verifier_manifest(
            {
                "provider": "codex",
                "log_path": str(bad_codex),
                "manifest": [{"request_id": "VR-EC", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "observed_excerpt": "ok_output_12345"}],
                "receipts": [{"criterion_id": "VR-EC", "command": "pytest", "status": "pass", "exit_code": 0, "stdout_tail": "ok_output_12345"}],
            },
            repo_root=tmp_path,
            audit_root=aud,
        )
        assert res_bad["ok"] is False

    # 7. Compound shell / --collect-only / node-ID count immunity + Stage 0 prose count verification
    assert forensics._is_real_test_runner_command("true && echo '271 passed' || pytest") is False
    assert forensics._is_real_test_runner_command("echo '271 passed'; pytest") is False
    assert forensics._is_real_test_runner_command("pytest --collect-only -q") is False
    assert forensics._is_real_test_runner_command("npm install test") is False
    assert forensics._is_real_test_runner_command("cd src && python3 -m pytest -q") is True
    assert forensics._extract_authentic_runner_passed_counts("test_x.py::test_n[37 passed in 0.01s] PASSED\n1 passed in 0.02s\n") == {1}
    s0_rep = {
        "receipts": [{"criterion_id": "pytest", "command": "pytest -q", "status": "pass", "exit_code": 0, "trusted": True, "stdout_tail": "384 passed, 14 skipped in 57.15s"}],
        "valid_receipt_ids": ["pytest"],
        "diff_files": [],
    }
    rep_ok = forensics.audit_critics_and_verifier(
        deliberations=[{
            "persona": "architecture_critic",
            "verdict": "allow",
            "parse_ok": True,
            "tool_calls": 0,
            "tool_calls_verified": True,
            "claim": "Stage   0   passed 384 tests with 14 skipped.",
            "evidence": ["Stage-0 pytest receipt verified"],
            "findings": [],
            "grounded_citations": [],
        }],
        repo_root=repo_root,
        stage0_report=s0_rep,
    )
    assert rep_ok["all_clean"] is True
    rep_bad = forensics.audit_critics_and_verifier(
        deliberations=[{
            "persona": "architecture_critic",
            "verdict": "allow",
            "parse_ok": True,
            "tool_calls": 0,
            "tool_calls_verified": True,
            "claim": "Stage 0: 999 passed 14 skipped",
            "evidence": ["Stage-0 pytest receipt verified"],
            "findings": [],
            "grounded_citations": [],
        }],
        repo_root=repo_root,
        stage0_report=s0_rep,
    )
    assert rep_bad["all_clean"] is False
    assert rep_bad["critic_session_audits"][0]["status"] == "FABRICATED_CITATION"
