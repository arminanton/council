"""Comprehensive test suite for Council v2.0 architecture and P1-P4 hardening."""
from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest


def _init_git(repo: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "v2@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CouncilV2"], cwd=repo, check=True, capture_output=True)


def test_p1_to_p4_hardening_and_json_inline_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from council import client, verification

    # P1: redundant slashes, dot normalization, bare '/', and expanded read/lint verbs
    for bad in (
        "cat ///etc/hostname",
        "cat //etc//passwd",
        "cat /etc/./passwd",
        "ls /",
        "cut -f1 /etc/hosts",
        "shellcheck /etc/profile",
        "git -C ///etc status",
        "git status /",
    ):
        ok, reason = verification.validate_command(bad)
        assert ok is False, f"Expected rejection for {bad!r} (got ok, reason={reason})"

    # P1: git -C inside valid repo stays allowed
    assert verification.validate_command("git -C /home/ubuntu/dev/council diff --stat")[0] is True

    # P2: cargo fmt -- --check allowed while dangerous cargo flags stay blocked
    assert verification.validate_command("cargo fmt -- --check")[0] is True
    assert verification.validate_command("cargo fmt -- --check --color=always")[0] is True
    assert verification.validate_command("cargo fmt -- --emit=asm")[0] is False
    assert verification.validate_command("cargo fmt --config /tmp/c.toml -- --check")[0] is False
    assert verification.validate_command("cargo fmt")[0] is False

    # P2: multi-segment resolve_confined_venv_command + run_verifications repo_wd + python3-only Landlock
    repo = tmp_path / "v2_repo"
    sub = repo / "sub"
    (repo / ".venv" / "bin").mkdir(parents=True)
    sub.mkdir(parents=True)
    sys_py = next((Path(d) / "python3" for d in ("/usr/bin", "/bin") if (Path(d) / "python3").is_file()), None)
    assert sys_py is not None
    # Intentionally ONLY python3 (no bin/python)
    (repo / ".venv" / "bin" / "python3").symlink_to(sys_py)

    multi_cmd, bound, vroot = verification.resolve_confined_venv_command(
        "true && python3 -V", sub, repo_wd=repo
    )
    assert bound is True
    assert vroot == repo
    assert multi_cmd == "true && ../.venv/bin/python3 -V"

    # Verify _build_landlock_preexec probes python3 when bin/python is absent
    ep = tmp_path / "eph_py3"
    ep.mkdir()
    preexec, abi = verification._build_landlock_preexec(sub, ep, venv_root=repo)
    if verification._detect_landlock_abi() >= 1:
        assert abi >= 1 and preexec is not None
        probe = subprocess.run(
            ["../.venv/bin/python3", "-c", "print('PY3_OK')"],
            cwd=sub,
            preexec_fn=preexec,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert probe.returncode == 0 and "PY3_OK" in probe.stdout

    # P3: single-line preamble preceding inline JSON object
    inline_raw = 'WARNING: initializing mcp {"conversation_id": "cid-inline", "response": "READY"}'
    t_out, cid_out = client._extract_agy_json_response(inline_raw)
    assert t_out == "READY" and cid_out == "cid-inline"


def test_ground_truth_dossier_ast_callers_and_priority(tmp_path: Path) -> None:
    from council import dossier

    repo = tmp_path / "dossier_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "core.py").write_text(
        "def helper_fn(x: int) -> int:\n"
        "    return x + 1\n\n"
        "def compute_total(val: int) -> int:\n"
        "    return helper_fn(val) * 2\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "caller.py").write_text(
        "from pkg.core import compute_total\n\n"
        "def run_job() -> int:\n"
        "    return compute_total(21)\n",
        encoding="utf-8",
    )
    diff = (
        "diff --git a/pkg/core.py b/pkg/core.py\n"
        "+++ b/pkg/core.py\n"
        "@@ -4,2 +4,2 @@\n"
        " def compute_total(val: int) -> int:\n"
        "-    return helper_fn(val)\n"
        "+    return helper_fn(val) * 2\n"
    )
    res = dossier.build_ground_truth_dossier(
        repo_root=repo,
        diff_text=diff,
        diff_files=["pkg/core.py"],
        stage0_block="CHANGED FILES (1): pkg/core.py\nstage0_test: PASS",
        prior_findings_block="[PRIOR FINDINGS & RESOLUTIONS REGISTRY]\n- [FIXED] pkg/core.py: old bug",
        max_chars=2500,
    )
    txt = res["text"]
    assert "CHANGED FILES (1): pkg/core.py" in txt
    assert "[PRIOR FINDINGS & RESOLUTIONS REGISTRY]" in txt
    assert "compute_total" in res["symbols"]
    assert "pkg/caller.py:4: return compute_total(21)" in txt or "compute_total(21)" in txt


def test_explicit_budget_profiles_and_no_inherit(monkeypatch: pytest.MonkeyPatch) -> None:
    from council import client, config, deliberation, personas

    monkeypatch.setenv("COUNCIL_BUDGET_PROFILE", "production")
    prod = config.resolve_budget_profile_models()
    assert prod["deliberator"] == "gemini-4-hydrogen-high"
    assert prod["verifier"] == "gemini-4-neon-high"
    assert prod["arbiter"] == "gemini-4-neon-high"

    monkeypatch.setenv("COUNCIL_BUDGET_PROFILE", "quota_saver")
    qs = config.resolve_budget_profile_models()
    assert qs["deliberator"] == "gemini-4-hydrogen-medium"
    assert qs["verifier"] == "gemini-4-hydrogen-xhigh"

    # Reject 'inherit' in both _resolve_lane and _cli_command
    with pytest.raises(ValueError, match="inherit") as exc_lane:
        deliberation._resolve_lane("security_investigator", "deliberator", {"model": "inherit"}, "agy", "inherit")
    assert "banned" in str(exc_lane.value).lower()

    with pytest.raises(ValueError, match="inherit") as exc_cmd:
        client._cli_command("agy", "inherit", "hello")
    assert "banned" in str(exc_cmd.value).lower()

    # snake_case aliases
    roster = personas.load_effective_roster()
    assert personas._canonicalize_persona("devilsadvocate", roster) == "devils_advocate"
    assert personas._canonicalize_persona("securityinvestigator", roster) == "security_investigator"


def test_watchdog_progress_and_stall_detection(tmp_path: Path) -> None:
    from council import watchdog

    # 1. Active progress survives past stall_s (runner='subprocess')
    log_ok = tmp_path / "ok.log"
    res_ok = watchdog.run_with_watchdog(
        [sys.executable, "-c", "import time; [print(i, flush=True) or time.sleep(0.15) for i in range(4)]"],
        workdir=tmp_path,
        log_path=log_ok,
        heartbeat_s=0.05,
        stall_s=0.35,
        max_wall_s=10.0,
        runner="subprocess",
    )
    assert res_ok.status == "completed" and res_ok.exit_code == 0
    assert "3" in res_ok.stdout

    # 2. Truly frozen process gets terminated cleanly with VERIFIER_STALLED
    log_stall = tmp_path / "stall.log"
    res_stall = watchdog.run_with_watchdog(
        [sys.executable, "-c", "import time; print('STUCK_HERE', flush=True); time.sleep(10)"],
        workdir=tmp_path,
        log_path=log_stall,
        heartbeat_s=0.05,
        stall_s=0.25,
        max_wall_s=10.0,
        runner="subprocess",
    )
    assert res_stall.status == "VERIFIER_STALLED"
    assert "STUCK_HERE" in res_stall.pane_tail

    # 3. Real tmux runner test when tmux binary is available
    if shutil.which("tmux"):
        log_tmux = tmp_path / "tmux.log"
        res_tmux = watchdog.run_with_watchdog(
            [sys.executable, "-c", "print('TMUX_HEARTBEAT_OK', flush=True)"],
            workdir=tmp_path,
            log_path=log_tmux,
            heartbeat_s=0.05,
            stall_s=2.0,
            max_wall_s=10.0,
            runner="tmux",
        )
        assert res_tmux.runner == "tmux"
        assert res_tmux.status == "completed"
        assert "TMUX_HEARTBEAT_OK" in res_tmux.stdout


def test_verification_manifest_completeness_and_zero_token_forensics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import forensics, verifier_agent

    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path))
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir(exist_ok=True)
    repo = tmp_path / "for_repo"
    repo.mkdir()
    (repo / "mod.py").write_text(
        "def foo():\n    return 42\n" + ("\n" * 20) + "def bar():\n    return foo()\n",
        encoding="utf-8",
    )

    # Manifest completeness fails closed on omitted request ID
    raw_m = json.dumps({
        "manifest": [
            {"request_id": "VR1", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "artifact_paths": [], "observed_excerpt": "10 passed"},
        ],
        "independent_findings": [],
    })
    manifest, _ind, missing = verifier_agent.parse_verification_manifest(raw_m, expected_request_ids=["VR1", "VR2"])
    assert len(manifest) == 1 and missing == ["VR2"]

    stage0_report = {
        "valid_receipt_ids": ["R1", "stage0_test"],
        "diff_files": ["mod.py"],
        "receipts": [{"criterion_id": "stage0_test", "status": "pass", "stdout_tail": "10 passed, 1 skipped in 0.1s", "trusted": True}],
    }
    delibs = [
        {
            "persona": "security_investigator",
            "claim": "Verified 10 passed and checked mod.py.",
            "evidence": ["mod.py:1"],
            "grounded_citations": ["mod.py:1-2", "stage0_test"],
            "findings": [{"id": "F1", "severity": "warning", "file": "mod.py", "line": 2, "evidence_quote": "return 42"}],
            "parse_ok": True,
        },
        {
            "persona": "devils_advocate",
            "claim": "Whitespace slip on mod.py.",
            "evidence": ["mod.py:4"],
            "grounded_citations": ["mod.py:4-5"],
            "findings": [{"id": "F2", "severity": "warning", "file": "mod.py", "line": 1, "evidence_quote": "return foo()"}],
            "parse_ok": True,
        },
        {
            "persona": "test_integrity_auditor",
            "claim": "Saw 99 passed tests in suite.",
            "evidence": ["99 passed"],
            "grounded_citations": ["mod.py:1"],
            "findings": [{"id": "F3", "severity": "blocker", "file": "mod.py", "line": 1, "evidence_quote": "NONEXISTENT_LINE_XYZ"}],
            "parse_ok": True,
        },
    ]
    vlog = audit_dir / "verifier.log"
    vlog.write_text(
        json.dumps({"event": "init", "conversation_id": "cid-z0"})
        + "\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "tool",
                "state": "DONE",
                "tool_name": "run_command",
                "tool_info": {"command": "pytest", "exit_code": 0, "output": "Running pytest... 10 passed\n"},
            },
        })
        + "\n",
        encoding="utf-8",
    )
    f_res = forensics.audit_critics_and_verifier(
        deliberations=delibs,
        repo_root=repo,
        stage0_report=stage0_report,
        verifier_result={
            "provider": "agy",
            "manifest": manifest,
            "receipts": [{"criterion_id": "VR1", "command": "pytest", "status": "pass", "exit_code": 0, "stdout_tail": "10 passed"}],
            "log_path": str(vlog),
        },
        verifier_log_path=vlog,
    )
    by_p = {a["persona"]: a for a in f_res["critic_session_audits"]}
    assert by_p["security_investigator"]["status"] == "CLEAN" and by_p["security_investigator"]["session_ok"] is True
    assert by_p["devils_advocate"]["status"] == "MINOR_CITATION_SLIP" and by_p["devils_advocate"]["reliability"] == "medium"
    assert by_p["test_integrity_auditor"]["status"] == "FABRICATED_CITATION" and by_p["test_integrity_auditor"]["session_ok"] is False
    assert f_res["verifier_audit"]["ok"] is True


def test_per_project_ledger_findings_registry_and_5_section_adr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from council import findings_registry, ledger

    ldir = tmp_path / "council_home"
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(ldir))
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    repo_a.mkdir()
    repo_b.mkdir()
    _init_git(repo_a)
    _init_git(repo_b)
    (repo_a / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo_b / "b.py").write_text("y = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_a, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_a, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo_b, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_b, check=True, capture_output=True)

    run_dir = ledger.create_run_artifact_dir(str(repo_a), session_id="sess-v2", run_id="r1", ledger_dir=ldir)
    assert run_dir.is_dir() and "runs/sess-v2/" in str(run_dir)

    arb = {
        "verdict": "allow",
        "safest_reversible_path": "Keep per-project SQLite WAL.",
        "most_likely_wrong_point": "Legacy path mismatch.",
        "required_checks": [],
        "safe_alternative": "Fallback to legacy DB.",
        "finding_dispositions": [{"id": "F1", "persona": "security_investigator", "disposition": "CONFIRMED_WARNING", "evidence": "verified"}],
        "autonomous_decisions": [
            {
                "finding_id": "F1",
                "status": "ACCEPTED_TRADEOFF",
                "problem_statement": "Cold CARGO_TARGET_DIR rebuilds can exceed 60s.",
                "options_available": ["Shared target cache", "Ephemeral CARGO_TARGET_DIR with configurable timeout"],
                "option_chosen": "Ephemeral CARGO_TARGET_DIR with configurable timeout",
                "detailed_rationale": "Preserves strict cross-run build isolation.",
                "why_others_rejected": "Shared cache risks cross-run build contamination.",
            }
        ],
    }
    rec_a = ledger.record_decision(
        tool="adjudicate_verdicts",
        objective="Test per-project storage",
        result={
            "verdict": "allow",
            "confidence": 0.92,
            "meta": {"panel": "ceo_gate"},
            "arbiter": arb,
            "deliberations": [{"persona": "security_investigator", "findings": [{"id": "F1", "severity": "warning", "category": "reliability", "file": "a.py", "line": 1, "claim": "Cold timeout"}]}],
        },
        project_root=str(repo_a),
        git_state_hash=ledger.compute_git_state_hash(repo_a),
        stage0_payload={"stage0_all_passed": True, "stage0_blockers": []},
        session_id="sess-v2",
        ledger_dir=ldir,
    )
    rec_b = ledger.record_decision(
        tool="gate",
        objective="Repo B check",
        result={"verdict": "allow", "confidence": 0.9, "meta": {"panel": "ceo_gate"}},
        project_root=str(repo_b),
        git_state_hash=ledger.compute_git_state_hash(repo_b),
        stage0_payload={"stage0_all_passed": True, "stage0_blockers": []},
        session_id="sess-v2",
        ledger_dir=ldir,
    )
    assert rec_a["db_path"] != rec_b["db_path"]
    assert Path(rec_a["db_path"]).is_file() and Path(rec_b["db_path"]).is_file()
    assert (ldir / "index.json").is_file()

    adr_md = Path(rec_a["adr_path"]).read_text(encoding="utf-8")
    assert "## Autonomous Decisions (5-Section ADR)" in adr_md
    assert "Problem Statement:" in adr_md and "Why Other Options Were Rejected:" in adr_md

    prior = findings_registry.query_prior_findings(Path(rec_a["db_path"]), project_root=str(repo_a))
    assert any(p["status"] == "ACCEPTED_TRADEOFF" for p in prior)
    block = findings_registry.format_prior_findings_block(prior)
    assert "[PRIOR FINDINGS & RESOLUTIONS REGISTRY]" in block and "ACCEPTED_TRADEOFF" in block

    # Legacy ledger.db read fallback works seamlessly
    legacy_db = ldir / "ledger.db"
    ledger._init_db(legacy_db)
    with sqlite3.connect(str(legacy_db)) as conn:
        conn.execute(
            "INSERT INTO decisions (id, created_at, tool, project_root, objective, verdict, confidence, risk_level, mode, panel, evidence_hash, diff_hash, git_state_hash, session_id, stage0_status, ceo_override_reason, rationale, adr_path, ledger_path, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("legacy1", "2026-12-01T00:00:00+00:00", "gate", str(repo_a), "old", "allow", 0.9, "low", "deep", "ceo_gate", "eh", "dh", "oldhash", "sess-v2", "checked", "", "ok", "", "", "{}"),
        )
        conn.commit()
    rows = ledger.query_ledger(project_root=str(repo_a), ledger_dir=ldir, limit=10)
    assert {r["id"] for r in rows} >= {rec_a["decision_id"], "legacy1"}


def test_adjudicate_verdicts_dict_critics_auto_forensics_and_install_agy(tmp_path: Path) -> None:
    from council import cli, deliberation, profiles

    repo = tmp_path / "adj_repo"
    repo.mkdir()
    _init_git(repo)
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("def ok():\n    return 2\n", encoding="utf-8")
    gh = deliberation.compute_git_state_hash(repo)

    # dict-keyed critics + 'approve' verdict + omitted critic_session_audits -> auto 0-token forensics!
    critics_dict = {
        p: {
            "claim": "Checked app.py",
            "verdict": "approve",
            "confidence": 0.9,
            "evidence": ["app.py:2"],
            "assumptions": ["none beyond unit behavior"],
            "falsifier": "if return value is wrong",
            "user_agreement_risk": "low",
            "best_counterargument": "caller expects 1",
            "key_points": ["app.py:2"],
            "grounded_citations": ["app.py:1-2"],
            "veto": False,
            "veto_reason": "",
            "sources": ["app.py"],
        }
        for p in ("security_investigator", "slop_stub_hunter", "test_integrity_auditor", "devils_advocate", "architecture_critic", "pre_mortem_analyst")
    }
    res = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=gh,
        stage0_report={"stage0_all_passed": True, "receipt_quality": 1.0, "stage0_blockers": [], "diff_files": ["app.py"]},
        critic_verdicts=critics_dict,
        arbiter_verdict={
            "what_user_seems_to_want": "Ship",
            "what_evidence_supports": "app.py:2",
            "safest_reversible_path": "Revert",
            "most_likely_wrong_point": "None",
            "fastest_uncertainty_reducing_check": "pytest",
            "accuracy_ceiling_applied": False,
            "accuracy_ceiling_reason": "clean",
            "verdict": "approve",
            "required_checks": [],
            "safe_alternative": "revert",
        },
        critic_session_audits=None,
        panel="ceo_gate",
        record_ledger=False,
    )
    assert res["meta"].get("panel_error") == ""
    assert res["meta"].get("forensic_error") == ""
    assert len(res["meta"].get("critic_session_audits", [])) == 6

    # install_into_agy dry-run + symlink apply + copy mode
    ghome = tmp_path / "gemini_home"
    dry = profiles.install_into_agy(ghome, apply=False)
    assert dry["applied"] is False and not (ghome / "config/plugins/the-council").exists()
    live = profiles.install_into_agy(ghome, apply=True)
    pdest = ghome / "config/plugins/the-council"
    assert live["applied"] is True and pdest.is_symlink()
    assert pdest.resolve() == Path(live["plugin_source"]).resolve()
    mcp_cfg = json.loads((ghome / "config/mcp_config.json").read_text(encoding="utf-8"))
    assert "council" in mcp_cfg["mcpServers"]
    assert mcp_cfg["mcpServers"]["council"]["env"]["COUNCIL_BUDGET_PROFILE"] == "production"

    # CLI parser accepts --target agy --gemini-home
    rc = cli.main(["install", "--target", "agy", "--gemini-home", str(ghome), "--copy", "--json"])
    assert rc == 0 and pdest.is_dir() and not pdest.is_symlink()


def test_extract_agy_stream_json_and_large_prompt_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from council import client

    # 1. NDJSON stream-json unpacking: full stream and partial timeout recovery
    stream_raw = "\n".join([
        json.dumps({"event": "init", "conversation_id": "cid-stream-1"}),
        json.dumps({"event": "step_update", "step_type": "agent_response", "text_delta": "hi"}),
        json.dumps({"event": "result", "result": {"conversation_id": "cid-stream-1", "status": "SUCCESS", "response": '{"ok": true}'}}),
    ])
    resp_text, cid = client._extract_agy_json_response(stream_raw)
    assert resp_text == '{"ok": true}'
    assert cid == "cid-stream-1"

    partial_raw = "\n".join([
        json.dumps({"event": "init", "conversation_id": "cid-partial-9"}),
        json.dumps({"event": "step_update", "conversation_id": "cid-partial-9", "text_delta": "..."}),
    ])
    partial_resp, partial_cid = client._extract_agy_json_response(partial_raw)
    assert partial_cid == "cid-partial-9"
    assert "cid-partial-9" in partial_resp

    # 2. Large prompt (>140 KB, exceeding Linux MAX_ARG_STRLEN) routes cleanly via stdin stream-json
    fake_agy = tmp_path / "agy"
    deleted_log = tmp_path / "deleted.log"
    argv_log = tmp_path / "argv.log"
    stdin_log = tmp_path / "stdin.log"
    fake_agy.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"deleted_log = {str(deleted_log)!r}\n"
        f"argv_log = {str(argv_log)!r}\n"
        f"stdin_log = {str(stdin_log)!r}\n"
        "args = sys.argv[1:]\n"
        "if args[:2] in (['conversations', 'clean'], ['conversations', 'delete']):\n"
        "    with open(deleted_log, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(args[-1] + '\\n')\n"
        "    sys.exit(0)\n"
        "with open(argv_log, 'w', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(args))\n"
        "raw_in = sys.stdin.read()\n"
        "with open(stdin_log, 'w', encoding='utf-8') as fh:\n"
        "    fh.write(raw_in)\n"
        "msg = json.loads(raw_in.strip())\n"
        "prompt_text = msg['message']['content']\n"
        "print(json.dumps({'event': 'init', 'conversation_id': 'cid-huge-1'}))\n"
        "print(json.dumps({'event': 'result', 'result': {'conversation_id': 'cid-huge-1', 'response': f'len={len(prompt_text)}'}}))\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.delenv("ANTIGRAVITY_LS_ADDRESS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_CSRF_TOKEN", raising=False)

    huge_prompt = "X" * 145000
    monkeypatch.delenv("COUNCIL_KEEP_AGY_SESSIONS", raising=False)
    out = asyncio.run(client.cli_call("SYS", huge_prompt, provider="agy", model="gemini-4-hydrogen-high"))
    assert out.text == f"len={len('SYS') + 2 + len(huge_prompt)}"
    seen_args = json.loads(argv_log.read_text(encoding="utf-8"))
    assert "-p" not in seen_args
    assert seen_args[seen_args.index("--input-format") + 1] == "stream-json"
    assert seen_args[seen_args.index("--output-format") + 1] == "stream-json"
    assert deleted_log.read_text(encoding="utf-8").strip().splitlines() == ["cid-huge-1"]

    # When COUNCIL_KEEP_AGY_SESSIONS=1, stream-json still unpacks response text but skips delete
    deleted_log.unlink()
    monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "1")
    out2 = asyncio.run(client.cli_call("SYS", huge_prompt, provider="agy", model="gemini-4-hydrogen-high"))
    assert out2.text == f"len={len('SYS') + 2 + len(huge_prompt)}"
    assert not deleted_log.exists()


def test_scrubbed_cli_env_agy_preserves_ssh_headless_markers_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    from council import client

    monkeypatch.setenv("SSH_CLIENT", "10.0.0.1 12345 22")
    monkeypatch.setenv("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
    monkeypatch.setenv("SSH_TTY", "/dev/pts/0")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
    monkeypatch.setenv("SSH_AGENT_PID", "99999")
    monkeypatch.setenv("SSH_ASKPASS", "/usr/bin/ssh-askpass")
    monkeypatch.setenv("SSH_ASKPASS_REQUIRE", "force")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("GH_TOKEN", "ghp-secret")

    for provider in ("agy", "antigravity"):
        env = client._scrubbed_cli_env(provider)
        assert env["SSH_CLIENT"] == "10.0.0.1 12345 22"
        assert env["SSH_CONNECTION"] == "10.0.0.1 12345 10.0.0.2 22"
        assert env["SSH_TTY"] == "/dev/pts/0"
        for blocked in (
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GH_TOKEN",
        ):
            assert blocked not in env

    codex_env = client._scrubbed_cli_env("codex")
    assert "SSH_CLIENT" not in codex_env
    assert "SSH_CONNECTION" not in codex_env
    assert "SSH_TTY" not in codex_env
    assert "SSH_AUTH_SOCK" not in codex_env
    assert "SSH_AGENT_PID" not in codex_env
    assert "SSH_ASKPASS" not in codex_env
    assert "SSH_ASKPASS_REQUIRE" not in codex_env

    # End-to-end client.cli_call subprocess env propagation test for agy / antigravity
    fake_agy = tmp_path / "agy"
    env_dump = tmp_path / "child_env.json"
    fake_agy.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"with open({str(env_dump)!r}, 'w', encoding='utf-8') as fh:\n"
        "    json.dump(dict(os.environ), fh)\n"
        "if sys.argv[1:3] == ['conversations', 'delete']:\n"
        "    sys.exit(0)\n"
        "if 'stream-json' in sys.argv:\n"
        "    print(json.dumps({'event': 'init', 'conversation_id': 'cid-env-1'}))\n"
        "    print(json.dumps({'event': 'result', 'result': {'conversation_id': 'cid-env-1', 'response': 'ok'}}))\n"
        "elif 'json' in sys.argv:\n"
        "    print(json.dumps({'conversation_id': 'cid-env-1', 'response': 'ok'}))\n"
        "else:\n"
        "    print('ok')\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "1")

    for provider in ("agy", "antigravity"):
        env_dump.unlink(missing_ok=True)
        resp = asyncio.run(client.cli_call("SYS", "hello", provider=provider, model="gemini-4-hydrogen-high"))
        assert resp.text == "ok"
        child_env = json.loads(env_dump.read_text(encoding="utf-8"))
        assert child_env["SSH_CLIENT"] == "10.0.0.1 12345 22"
        assert child_env["SSH_CONNECTION"] == "10.0.0.1 12345 10.0.0.2 22"
        assert child_env["SSH_TTY"] == "/dev/pts/0"
        assert child_env["COUNCIL_SUBPROCESS"] == "1"
        for blocked in (
            "SSH_AUTH_SOCK",
            "SSH_AGENT_PID",
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
        ):
            assert blocked not in child_env


def test_verifier_stream_json_watchdog_env_i_and_forensics_multiline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uuid

    from council import forensics, verification, verifier_agent, watchdog

    scrubbed = verification._scrubbed_env(tmp_path, ephemeral_root=tmp_path)
    assert scrubbed["TMUX_TMPDIR"] == str(tmp_path / "tmp")
    assert (tmp_path / "tmp").is_dir()

    # 1. Verifier agent command uses stream-json for agy
    cmd = verifier_agent._agent_command("agy", "gemini-4-neon-high", "check")
    assert cmd is not None
    fmt_idx = cmd.index("--output-format")
    assert cmd[fmt_idx + 1] == "stream-json"

    # 2. tmux watchdog isolates env cleanly on an isolated tmux socket (-L) without leaking secrets in argv
    if shutil.which("tmux"):
        import tempfile

        sock = f"council-test-{uuid.uuid4().hex[:8]}"
        tmux_tmp = Path(tempfile.mkdtemp(prefix="tm-"))
        monkeypatch.setenv("TMUX_TMPDIR", str(tmux_tmp))
        monkeypatch.setenv("COUNCIL_TMUX_SOCKET", sock)
        monkeypatch.setenv("COUNCIL_TEST_LEAKED_SECRET", "leak")
        try:
            keeper = subprocess.run(
                ["tmux", "-L", sock, "new-session", "-d", "-s", "keeper", "sleep 30"],
                check=False,
                capture_output=True,
            )
            assert keeper.returncode == 0
            assert not (keeper.stderr or b"").strip()
            set_env = subprocess.run(
                ["tmux", "-L", sock, "set-environment", "-g", "COUNCIL_TEST_LEAKED_SECRET", "leak"],
                check=False,
                capture_output=True,
            )
            assert set_env.returncode == 0
            tmux_log = tmp_path / "tmux_env_iso.log"
            out_json = tmp_path / "tmux_env_out.json"
            probe_script = (
                "import json, os, pathlib; "
                "cmdline = pathlib.Path('/proc/self/cmdline').read_bytes().decode('utf-8', 'replace'); "
                f"open({str(out_json)!r}, 'w').write(json.dumps({{'env': dict(os.environ), 'cmdline': cmdline}}))"
            )
            res = watchdog.run_with_watchdog(
                [sys.executable, "-c", probe_script],
                workdir=tmp_path,
                log_path=tmux_log,
                heartbeat_s=0.05,
                stall_s=2.0,
                max_wall_s=10.0,
                # Deliberately omit PATH to verify fallback; pass secret to verify no argv leak
                env={"CUSTOM_ALLOWED": "ok", "OPENAI_API_KEY": "sk-secret-test-999"},
                runner="tmux",
            )
            assert res.runner == "tmux"
            assert res.status == "completed"
            probe_data = json.loads(out_json.read_text(encoding="utf-8"))
            tmux_child_env = probe_data["env"]
            assert tmux_child_env.get("CUSTOM_ALLOWED") == "ok"
            assert tmux_child_env.get("OPENAI_API_KEY") == "sk-secret-test-999"
            assert tmux_child_env.get("PATH")
            assert "COUNCIL_TEST_LEAKED_SECRET" not in tmux_child_env
            assert "sk-secret-test-999" not in probe_data["cmdline"]
            assert (Path(res.log_path).stat().st_mode & 0o777) == 0o600
            for leftover in tmp_path.glob(f"{tmux_log.name}.*"):
                assert not leftover.name.endswith((".env.json", ".run.py"))
            assert not tmux_log.with_suffix(".rc").exists()
            assert not tmux_log.with_suffix(".stdout").exists()
            assert not tmux_log.with_suffix(".run.sh").exists()
        finally:
            subprocess.run(["tmux", "-L", sock, "kill-server"], check=False, capture_output=True)
            shutil.rmtree(tmux_tmp, ignore_errors=True)

    # 3. forensics._check_quote_against_file tolerates multiline + trailing comma, rejects string-literal mutation
    repo = tmp_path / "forensics_multiline"
    repo.mkdir()
    (repo / "sample.py").write_text(
        "import subprocess\n\nsubprocess.run(\n    [\n        \"tmux\",\n        \"new-session\",\n    ],\n)\nx = \"a(b)\"\n",
        encoding="utf-8",
    )
    status_slip, _detail_slip = forensics._check_quote_against_file(
        repo, "sample.py", 3, 'subprocess.run(["tmux", "new-session"])'
    )
    assert status_slip == "minor_slip"

    status_str_mut, _ = forensics._check_quote_against_file(
        repo, "sample.py", 9, 'x = "a ( b )"'
    )
    assert status_str_mut == "fabricated"

    status_fab, _detail_fab = forensics._check_quote_against_file(
        repo, "sample.py", 3, 'subprocess.run(["totally", "invented"])'
    )
    assert status_fab == "fabricated"

    # 4. audit_verifier_manifest matches real depth-2 agy NDJSON tool output and blocks self-attestation
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path))
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir(exist_ok=True)
    ndjson_log = audit_dir / "verifier_stream.log"
    inner_resp = json.dumps({
        "manifest": [
            {
                "request_id": "VR-1",
                "status": "CONFIRMED_PASS",
                "observed_excerpt": 'line1 "quoted"\nline2 checked',
            }
        ]
    })
    ndjson_log.write_text(
        json.dumps({"event": "init", "conversation_id": "cid-v"})
        + "\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "tool",
                "state": "DONE",
                "tool_name": "run_command",
                "tool_info": {"command": "check", "exit_code": 0, "output": 'line1 "quoted"\nline2 checked'},
            },
        })
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "cid-v", "response": inner_resp}})
        + "\n",
        encoding="utf-8",
    )
    ok_audit = forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(ndjson_log),
            "manifest": [
                {
                    "request_id": "VR-1",
                    "status": "CONFIRMED_PASS",
                    "observed_excerpt": 'line1 "quoted"\nline2 checked',
                }
            ],
            "receipts": [
                {
                    "criterion_id": "VR-1",
                    "command": "check",
                    "status": "pass",
                    "exit_code": 0,
                    "stdout_tail": 'line1 "quoted"\nline2 checked',
                }
            ],
        },
        repo_root=repo,
    )
    assert ok_audit["ok"] is True
    assert ok_audit["verified_entries"] == 1

    # Result-only zero-tool NDJSON cannot self-attest
    self_only_log = audit_dir / "verifier_self_only.log"
    self_only_log.write_text(
        json.dumps({"event": "init", "conversation_id": "cid-self"})
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "cid-self", "response": inner_resp}})
        + "\n",
        encoding="utf-8",
    )
    self_audit = forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(self_only_log),
            "manifest": [
                {
                    "request_id": "VR-1",
                    "status": "CONFIRMED_PASS",
                    "observed_excerpt": 'line1 "quoted"\nline2 checked',
                }
            ],
        },
        repo_root=repo,
    )
    assert self_audit["ok"] is False
    assert self_audit["verified_entries"] == 0
    assert not any("outside trusted audit root" in iss for iss in self_audit["issues"])
    assert any("no tool-output evidence" in iss for iss in self_audit["issues"])

    # Blank excerpt and missing log fail closed
    blank_audit = forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(ndjson_log),
            "manifest": [{"request_id": "VR-B", "status": "CONFIRMED_PASS", "observed_excerpt": ""}],
        },
        repo_root=repo,
    )
    assert blank_audit["ok"] is False
    assert blank_audit["verified_entries"] == 0

    missing_log_audit = forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(tmp_path / "missing.log"),
            "manifest": [{"request_id": "VR-M", "status": "CONFIRMED_PASS", "observed_excerpt": "ok"}],
        },
        repo_root=repo,
    )
    assert missing_log_audit["ok"] is False
    assert missing_log_audit["verified_entries"] == 0

    bad_audit = forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(ndjson_log),
            "manifest": [
                {
                    "request_id": "VR-2",
                    "status": "CONFIRMED_PASS",
                    "observed_excerpt": "not present anywhere in stream log",
                }
            ],
        },
        repo_root=repo,
    )
    assert bad_audit["ok"] is False
    assert any("VR-2" in issue for issue in bad_audit["issues"])


def test_verifier_agent_run_verification_agy_and_deep_tmux_large_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import forensics, verifier_agent

    deleted_log = tmp_path / "deleted_cids.log"
    fake_agy = tmp_path / "fake_agy.py"
    huge_tool_out = "TOOL_OUTPUT_ANCHOR_42 " + ("Z" * 225_000)
    agent_findings_json = json.dumps([
        {"label": "VR-A", "status": "pass", "detail": "verified", "command": "pytest"}
    ])
    deep_manifest_json = json.dumps({
        "manifest": [
            {
                "request_id": "VR-1",
                "status": "CONFIRMED_PASS",
                "evidence_command": "pytest",
                "artifact_paths": ["mod.py"],
                "observed_excerpt": "TOOL_OUTPUT_ANCHOR_42",
            }
        ],
        "independent_findings": [],
    })
    fake_agy.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json, sys",
            f"del_log = {str(deleted_log)!r}",
            "args = sys.argv[1:]",
            "if args[:2] in (['conversations', 'clean'], ['conversations', 'delete']) or (args and args[0] == 'clean'):",
            "    with open(del_log, 'a', encoding='utf-8') as fh:",
            "        fh.write(args[-1] + '\\n')",
            "    sys.exit(0)",
            "prompt = args[args.index('-p') + 1] if '-p' in args else ''",
            "if 'Stage 2 DEEP VERIFIER' in prompt:",
            "    cid = 'cid-deep-big'",
            "    print(json.dumps({'event': 'init', 'conversation_id': cid}))",
            f"    print(json.dumps({{'event': 'step_update', 'step_update': {{'step_type': 'tool', 'state': 'DONE', 'tool_name': 'run_command', 'tool_info': {{'command': 'pytest', 'exit_code': 0, 'output': {huge_tool_out!r}}}}}}}))",
            f"    print(json.dumps({{'event': 'result', 'result': {{'conversation_id': cid, 'response': {deep_manifest_json!r}}}}}))",
            "else:",
            "    cid = 'cid-agent-1'",
            "    print(json.dumps({'event': 'init', 'conversation_id': cid}))",
            "    print(json.dumps({'event': 'step_update', 'step_update': {'step_type': 'tool', 'state': 'DONE', 'tool_name': 'run_command', 'tool_info': {'command': 'pytest', 'exit_code': 0, 'output': 'pytest ok'}}}))",
            f"    print(json.dumps({{'event': 'result', 'result': {{'conversation_id': cid, 'response': {agent_findings_json!r}}}}}))",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    repo_big = tmp_path / "repo_big"
    repo_big.mkdir(exist_ok=True)
    (repo_big / "mod.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.delenv("COUNCIL_KEEP_AGY_SESSIONS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_LS_ADDRESS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_CSRF_TOKEN", raising=False)

    # 1. run_verification(strategy='agent', provider='agy') unwraps depth-2 NDJSON & deletes session
    monkeypatch.setenv("COUNCIL_VERIFIER_STRATEGY", "agent")
    delibs = [
        {
            "persona": "security_investigator",
            "verification_requests": [{"id": "VR-A", "instruction": "Check mod.py", "target": "mod.py"}],
        }
    ]
    res_agent = verifier_agent.run_verification(
        "Verify mod.py",
        delibs,
        provider="agy",
        model="gemini-4-neon-high",
        workdir=str(repo_big),
    )
    assert res_agent["ran"] is True
    assert res_agent["findings"] and res_agent["findings"][0]["label"] == "VR-A"
    assert "cid-agent-1" in deleted_log.read_text(encoding="utf-8").splitlines()

    # 2. run_deep_verifier_tmux reads full >220 KB log_path (not truncated 200 KB stdout tail)
    monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", "subprocess")
    res_deep = verifier_agent.run_deep_verifier_tmux(
        question="Verify mod.py",
        attributed=[{"request_ids": ["VR-1"], "personas": ["security_investigator"], "item": "Verify mod.py", "target": "mod.py"}],
        provider="agy",
        model="gemini-4-neon-high",
        workdir=str(repo_big),
    )
    assert res_deep["ran"] is True
    assert res_deep["missing_request_ids"] == []
    assert "cid-deep-big" in deleted_log.read_text(encoding="utf-8").splitlines()
    audit = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": res_deep["log_path"], "manifest": res_deep["manifest"], "receipts": res_deep["receipts"]},
        repo_root=repo_big,
    )
    assert audit["ok"] is True
    assert audit["verified_entries"] == 1


def test_tmux_foreign_server_isolation_fast_exit_stalled_tail_and_large_deep_verifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not shutil.which("tmux"):
        return
    import os
    import tempfile
    import uuid

    from council import forensics, verifier_agent, watchdog

    tmux_tmp = Path(tempfile.mkdtemp(prefix="tm-"))
    foreign_sock = f"f-{uuid.uuid4().hex[:6]}"
    isolated_sock = f"c-{uuid.uuid4().hex[:6]}"
    monkeypatch.setenv("TMUX_TMPDIR", str(tmux_tmp))
    monkeypatch.delenv("COUNCIL_TMUX_SOCKET", raising=False)

    try:
        # 1. Foreign $TMUX isolation with COUNCIL_TMUX_SOCKET unset (DA-1)
        foreign = subprocess.run(
            ["tmux", "-L", foreign_sock, "new-session", "-d", "-s", "foreign", "sleep 30"],
            check=False,
            capture_output=True,
        )
        assert foreign.returncode == 0
        foreign_sock_path = tmux_tmp / f"tmux-{os.getuid()}" / foreign_sock
        monkeypatch.setenv("TMUX", f"{foreign_sock_path},1,0")

        fast_log = tmp_path / "fast_exit.log"
        res_fast = watchdog.run_with_watchdog(
            [sys.executable, "-c", "print('FAST_EXIT_OK')"],
            workdir=tmp_path,
            log_path=fast_log,
            heartbeat_s=0.05,
            stall_s=2.0,
            max_wall_s=10.0,
            env={"OPENAI_API_KEY": "sk-parent-secret-777"},
            runner="tmux",
        )
        assert res_fast.runner == "tmux"
        assert res_fast.status == "completed"
        assert res_fast.exit_code == 0
        assert "FAST_EXIT_OK" in res_fast.stdout
        for leftover in tmp_path.glob(f"{fast_log.name}.*"):
            assert not leftover.name.endswith((".rc", ".rc.tmp", ".env.json", ".run.py"))

        # Check secret is absent from both child and parent /proc/<pid>/cmdline
        ppid_probe = tmp_path / "ppid_probe.json"
        probe_cmd = (
            "import json, os, pathlib; "
            "self_cmd = pathlib.Path('/proc/self/cmdline').read_bytes().decode('utf-8', 'replace'); "
            "ppid_cmd = pathlib.Path(f'/proc/{os.getppid()}/cmdline').read_bytes().decode('utf-8', 'replace'); "
            f"open({str(ppid_probe)!r}, 'w').write(json.dumps({{'self': self_cmd, 'ppid': ppid_cmd}}))"
        )
        res_probe = watchdog.run_with_watchdog(
            [sys.executable, "-c", probe_cmd],
            workdir=tmp_path,
            log_path=tmp_path / "ppid_probe.log",
            heartbeat_s=0.05,
            stall_s=2.0,
            max_wall_s=10.0,
            env={"OPENAI_API_KEY": "sk-parent-secret-777"},
            runner="tmux",
        )
        assert res_probe.status == "completed"
        probe_txt = ppid_probe.read_text(encoding="utf-8")
        assert "sk-parent-secret-777" not in probe_txt

        # Verify foreign server still has only its own session (no split-brain leak)
        ls_foreign = subprocess.run(
            ["tmux", "-L", foreign_sock, "list-sessions"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert "foreign:" in ls_foreign.stdout
        assert len(ls_foreign.stdout.strip().splitlines()) == 1

        # 2. Blank-pane VERIFIER_STALLED falls back to stdout tail (ARCH-02)
        monkeypatch.setenv("COUNCIL_TMUX_SOCKET", isolated_sock)
        stall_log = tmp_path / "stall_tail.log"
        res_stall = watchdog.run_with_watchdog(
            [sys.executable, "-c", "import time; print('SILENT_LOG_TAIL_MARKER', flush=True); time.sleep(10)"],
            workdir=tmp_path,
            log_path=stall_log,
            heartbeat_s=0.05,
            stall_s=0.25,
            max_wall_s=5.0,
            env={},
            runner="tmux",
        )
        assert res_stall.runner == "tmux"
        assert res_stall.status == "VERIFIER_STALLED"
        assert "SILENT_LOG_TAIL_MARKER" in res_stall.pane_tail

        # 3. Large >220 KB run_deep_verifier_tmux under real runner='tmux' (TIA-2)
        fake_agy = tmp_path / "fake_agy_tmux.py"
        huge_tool_out = "TMUX_DEEP_ANCHOR_99 " + ("Q" * 225_000)
        deep_manifest_json = json.dumps({
            "manifest": [
                {
                    "request_id": "VR-T1",
                    "status": "CONFIRMED_PASS",
                    "evidence_command": "pytest",
                    "artifact_paths": ["mod.py"],
                    "observed_excerpt": "TMUX_DEEP_ANCHOR_99",
                }
            ],
            "independent_findings": [],
        })
        fake_agy.write_text(
            "\n".join([
                f"#!{sys.executable}",
                "import json, sys",
                "args = sys.argv[1:]",
                "if args[:2] in (['conversations', 'clean'], ['conversations', 'delete']) or (args and args[0] == 'clean'):",
                "    sys.exit(0)",
                "print(json.dumps({'event': 'init', 'conversation_id': 'cid-tmux-big'}))",
                f"print(json.dumps({{'event': 'step_update', 'step_update': {{'step_type': 'tool', 'state': 'DONE', 'tool_name': 'run_command', 'tool_info': {{'command': 'pytest', 'exit_code': 0, 'output': {huge_tool_out!r}}}}}}}))",
                f"print(json.dumps({{'event': 'result', 'result': {{'conversation_id': 'cid-tmux-big', 'response': {deep_manifest_json!r}}}}}))",
            ]) + "\n",
            encoding="utf-8",
        )
        fake_agy.chmod(0o755)
        repo_tmux = tmp_path / "repo_tmux"
        repo_tmux.mkdir(exist_ok=True)
        (repo_tmux / "mod.py").write_text("x = 1\n", encoding="utf-8")
        monkeypatch.setenv("AGY_CLI", str(fake_agy))
        monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
        monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", "tmux")
        res_deep_tmux = verifier_agent.run_deep_verifier_tmux(
            question="Verify mod.py",
            attributed=[{"request_ids": ["VR-T1"], "personas": ["security_investigator"], "item": "Verify mod.py", "target": "mod.py"}],
            provider="agy",
            model="gemini-4-neon-high",
            workdir=str(repo_tmux),
        )
        assert res_deep_tmux["ran"] is True
        assert res_deep_tmux["watchdog"]["runner"] == "tmux"
        audit_tmux = forensics.audit_verifier_manifest(
            {"provider": "agy", "log_path": res_deep_tmux["log_path"], "manifest": res_deep_tmux["manifest"], "receipts": res_deep_tmux["receipts"]},
            repo_root=repo_tmux,
        )
        assert audit_tmux["ok"] is True
        assert audit_tmux["verified_entries"] == 1
    finally:
        subprocess.run(["tmux", "-L", foreign_sock, "kill-server"], check=False, capture_output=True)
        subprocess.run(["tmux", "-L", isolated_sock, "kill-server"], check=False, capture_output=True)
        shutil.rmtree(tmux_tmp, ignore_errors=True)


def test_watchdog_payload_cleanup_on_shim_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import watchdog

    orig_write = watchdog._write_private_file

    def _fail_on_shim(path: Path, content: str, mode: int = 0o600) -> tuple[int, int]:
        if path.name.endswith(".run.py"):
            raise OSError("simulated shim write failure")
        return orig_write(path, content, mode)

    monkeypatch.setattr(watchdog, "_write_private_file", _fail_on_shim)
    log_p = tmp_path / "shim_fail.log"
    with pytest.raises(OSError, match="simulated shim write failure"):
        watchdog._run_tmux_watchdog(
            [sys.executable, "-c", "print(1)"],
            wd=str(tmp_path),
            log_path=log_p,
            session="fail-sess",
            heartbeat_s=0.05,
            stall_s=1.0,
            max_wall_s=5.0,
            env={"OPENAI_API_KEY": "sk-should-be-unlinked"},
        )
    assert list(tmp_path.glob("*.env.json")) == []
    assert list(tmp_path.glob("*.run.py")) == []


def test_forensics_tool_only_multi_provider_and_comment_apostrophe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import forensics

    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path))
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir(exist_ok=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "# don't collapse this comment apostrophe\nfoo(\n    a,\n    b,\n)\n"
        'doc = """triple\n\'quote\'"""\nx = "a(b)"\n',
        encoding="utf-8",
    )

    # Comment apostrophe does not break multiline normalization; string literal mutation stays fabricated
    slip_st, _ = forensics._check_quote_against_file(repo, "app.py", 2, "foo(a, b)")
    assert slip_st == "minor_slip"
    str_st, _ = forensics._check_quote_against_file(repo, "app.py", 8, 'x = "a ( b )"')
    assert str_st == "fabricated"

    # 1. agy DONE tool event with token ONLY in command/parameters -> fail closed
    agy_cmd_only = audit_dir / "agy_cmd_only.log"
    agy_cmd_only.write_text(
        json.dumps({"event": "init", "conversation_id": "c1"})
        + "\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "tool",
                "state": "DONE",
                "tool_name": "run_command",
                "tool_info": {"command": "echo FABRICATED_TOKEN", "output": "command not found"},
            },
        })
        + "\n",
        encoding="utf-8",
    )
    res_cmd = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(agy_cmd_only), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "FABRICATED_TOKEN"}]},
        repo_root=repo,
    )
    assert res_cmd["ok"] is False
    assert res_cmd["verified_entries"] == 0
    assert not any("outside trusted audit root" in iss for iss in res_cmd["issues"])

    # 2. agy ACTIVE-only tool event -> fail closed
    agy_active = audit_dir / "agy_active.log"
    agy_active.write_text(
        json.dumps({"event": "init", "conversation_id": "c2"})
        + "\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {
                "step_type": "tool",
                "state": "ACTIVE",
                "tool_name": "run_command",
                "tool_info": {"output": "UNEXECUTED_TOKEN"},
            },
        })
        + "\n",
        encoding="utf-8",
    )
    res_active = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(agy_active), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "UNEXECUTED_TOKEN"}]},
        repo_root=repo,
    )
    assert res_active["ok"] is False
    assert res_active["verified_entries"] == 0
    assert not any("outside trusted audit root" in iss for iss in res_active["issues"])

    # 3. Zero-tool Codex JSONL, Claude JSONL, Gemini JSON, and bare JSON manifest -> fail closed
    for name, prov, content in (
        (
            "codex_zero.log",
            "codex",
            json.dumps({"type": "thread.started", "thread_id": "t1"})
            + "\n"
            + json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "SELF_TOKEN"}})
            + "\n",
        ),
        (
            "claude_zero.log",
            "claude",
            json.dumps({"type": "system", "subtype": "init"})
            + "\n"
            + json.dumps({"type": "result", "result": json.dumps({"manifest": [{"request_id": "VR-1", "observed_excerpt": "SELF_TOKEN"}]})})
            + "\n",
        ),
        (
            "gemini_zero.log",
            "gemini",
            json.dumps({"response": json.dumps({"manifest": [{"request_id": "VR-1", "observed_excerpt": "SELF_TOKEN"}]})}),
        ),
        (
            "bare_manifest.log",
            "agy",
            json.dumps({"manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "SELF_TOKEN"}]}),
        ),
    ):
        lp = audit_dir / name
        lp.write_text(content, encoding="utf-8")
        r = forensics.audit_verifier_manifest(
            {"provider": prov, "log_path": str(lp), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "SELF_TOKEN"}]},
            repo_root=repo,
        )
        assert r["ok"] is False, f"{name} should not self-attest"
        assert r["verified_entries"] == 0
        assert not any("outside trusted audit root" in iss for iss in r["issues"])

    # 4. Real Codex command_execution (aggregated_output) & Claude tool_result pass; Codex command-only fails
    codex_ok = audit_dir / "codex_ok.log"
    codex_ok.write_text(
        json.dumps({"type": "thread.started", "thread_id": "t2"})
        + "\n"
        + json.dumps({
            "type": "item.completed",
            "item": {"type": "command_execution", "command": "echo CMD_ONLY", "exit_code": 0, "aggregated_output": "REAL_CODEX_OUT"},
        })
        + "\n",
        encoding="utf-8",
    )
    assert forensics.audit_verifier_manifest(
        {"provider": "codex", "log_path": str(codex_ok), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CODEX_OUT"}], "receipts": [{"criterion_id": "VR-1", "command": "echo CMD_ONLY", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_CODEX_OUT"}]},
        repo_root=repo,
    )["ok"] is True
    assert forensics.audit_verifier_manifest(
        {"provider": "codex", "log_path": str(codex_ok), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "CMD_ONLY"}]},
        repo_root=repo,
    )["ok"] is False

    claude_ok = audit_dir / "claude_ok.log"
    claude_ok.write_text(
        json.dumps({"type": "system", "subtype": "init"})
        + "\n"
        + json.dumps({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu-1", "name": "Bash", "input": {"command": "check"}}]}})
        + "\n"
        + json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu-1", "exit_code": 0, "content": "REAL_CLAUDE_OUT"}]}})
        + "\n",
        encoding="utf-8",
    )
    assert forensics.audit_verifier_manifest(
        {"provider": "claude", "log_path": str(claude_ok), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "evidence_command": "check", "observed_excerpt": "REAL_CLAUDE_OUT"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_CLAUDE_OUT"}]},
        repo_root=repo,
    )["ok"] is True
    claude_no_ec = audit_dir / "claude_no_ec.log"
    claude_no_ec.write_text(
        json.dumps({"type": "system", "subtype": "init"})
        + "\n"
        + json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "REAL_CLAUDE_OUT"}]}})
        + "\n",
        encoding="utf-8",
    )
    assert forensics.audit_verifier_manifest(
        {"provider": "claude", "log_path": str(claude_no_ec), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CLAUDE_OUT"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_CLAUDE_OUT"}]},
        repo_root=repo,
    )["ok"] is False

    # 5. All zero-tool non-stream vectors & copilot spoofed JSONL fail closed (ok=False, verified_entries=0)
    for name, content, extra in (
        (
            "gemini_stderr_pretty.log",
            "stderr: deprecation notice\n{\n  \"response\": \"{\\\"manifest\\\": [{\\\"observed_excerpt\\\": \\\"ZERO_VEC\\\"}]}\"\n}\n",
            {"provider": "agy"},
        ),
        (
            "markdown_fenced_multiline.log",
            "```json\n{\n  \"manifest\": [{\"request_id\": \"VR-1\", \"observed_excerpt\": \"ZERO_VEC\"}]\n}\n```\n",
            {"provider": "agy"},
        ),
        (
            "prose_plus_compact.log",
            "I verified the codebase:\n{\"manifest\": [{\"request_id\": \"VR-1\", \"observed_excerpt\": \"ZERO_VEC\"}]}\n",
            {"provider": "agy"},
        ),
        (
            "plaintext_tool_output_event.log",
            "warning: starting\n" + json.dumps({"event": "tool_output", "output": "ZERO_VEC"}) + "\n",
            {"provider": "agy"},
        ),
        (
            "single_line_indep.log",
            json.dumps({"independent_findings": [{"label": "L1", "detail": "ZERO_VEC"}]}) + "\n",
            {"provider": "agy"},
        ),
        (
            "copilot_spoofed.log",
            json.dumps({"event": "init", "conversation_id": "c-cop"})
            + "\n"
            + json.dumps({
                "event": "step_update",
                "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"output": "ZERO_VEC"}},
            }),
            {"provider": "copilot"},
        ),
    ):
        vp = audit_dir / name
        vp.write_text(content, encoding="utf-8")
        vr = forensics.audit_verifier_manifest(
            {**extra, "log_path": str(vp), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "ZERO_VEC"}]},
            repo_root=repo,
        )
        assert vr["ok"] is False, f"{name} must fail closed"
        assert vr["verified_entries"] == 0
        assert not any("outside trusted audit root" in iss for iss in vr["issues"])

    # 6. AGY step_update with omitted/empty state & omitted/empty/whitespace provider fail closed
    agy_no_state = audit_dir / "agy_no_state.log"
    agy_no_state.write_text(
        json.dumps({"event": "init", "conversation_id": "c-ns"})
        + "\n"
        + json.dumps({
            "event": "step_update",
            "step_update": {"step_type": "tool", "tool_name": "run_command", "tool_info": {"output": "NO_STATE_TOK"}},
        })
        + "\n",
        encoding="utf-8",
    )
    ns_audit = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(agy_no_state), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "NO_STATE_TOK"}]},
        repo_root=repo,
    )
    assert ns_audit["ok"] is False
    assert ns_audit["verified_entries"] == 0
    assert not any("outside trusted audit root" in iss for iss in ns_audit["issues"])

    for bad_prov in (None, "", "   "):
        p_payload: dict[str, object] = {
            "log_path": str(codex_ok),
            "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CODEX_OUT"}],
        }
        if bad_prov is not None:
            p_payload["provider"] = bad_prov
        p_audit = forensics.audit_verifier_manifest(p_payload, repo_root=repo)
        assert p_audit["ok"] is False
        assert p_audit["verified_entries"] == 0
        assert forensics._extract_log_searchable_text(codex_ok.read_text(encoding="utf-8"), provider=bad_prov or "") == ""


def test_normalize_code_ws_short_triple_quoted_strings(tmp_path: Path) -> None:
    from council import forensics

    repo = tmp_path / "tq_repo"
    repo.mkdir()
    for idx, literal in enumerate(('""""""', '"""x"""', '"""ok"""', '"""abcd"""', "'''ok'''"), start=1):
        fname = f"tq_{idx}.py"
        (repo / fname).write_text(
            f"s = {literal}\nfoo(\n    a,\n    b,\n)\ny = \"a(b)\"\n",
            encoding="utf-8",
        )
        slip_st, _ = forensics._check_quote_against_file(repo, fname, 2, "foo(a, b)")
        assert slip_st == "minor_slip", f"literal {literal} inverted quote polarity"
        mut_st, _ = forensics._check_quote_against_file(repo, fname, 6, 'y = "a ( b )"')
        assert mut_st == "fabricated", f"literal {literal} failed string mutation check"


def test_verifier_agent_codex_json_failed_receipt_raw_ndjson_clear_and_bounded_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import forensics, verifier_agent, watchdog

    # 1. codex _agent_command includes --json
    codex_cmd = verifier_agent._agent_command("codex", "gpt-5.3-codex", "verify")
    assert codex_cmd is not None
    assert "--json" in codex_cmd

    # 2. run_deep_verifier_tmux unwraps Codex --json agent_message
    fake_codex = tmp_path / "fake_codex.py"
    codex_manifest = json.dumps({
        "manifest": [
            {
                "request_id": "VR-C1",
                "status": "CONFIRMED_PASS",
                "evidence_command": "pytest",
                "artifact_paths": ["mod.py"],
                "observed_excerpt": "CODEX_REAL_OUT",
            }
        ],
        "independent_findings": [],
    })
    fake_codex.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json, sys",
            "print(json.dumps({'type': 'thread.started', 'thread_id': 'th-1'}))",
            "print(json.dumps({'type': 'item.completed', 'item': {'type': 'command_execution', 'command': 'pytest', 'exit_code': 0, 'aggregated_output': 'CODEX_REAL_OUT'}}))",
            f"print(json.dumps({{'type': 'item.completed', 'item': {{'type': 'agent_message', 'text': {codex_manifest!r}}}}}))",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_codex.chmod(0o755)
    repo_codex = tmp_path / "repo_codex"
    repo_codex.mkdir(exist_ok=True)
    (repo_codex / "mod.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("CODEX_CLI", str(fake_codex))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", "subprocess")
    res_codex = verifier_agent.run_deep_verifier_tmux(
        question="Verify mod.py",
        attributed=[{"request_ids": ["VR-C1"], "personas": ["devils_advocate"], "item": "Verify mod.py", "target": "mod.py"}],
        provider="codex",
        model="gpt-5.3-codex",
        workdir=str(repo_codex),
    )
    assert res_codex["ran"] is True
    assert res_codex["missing_request_ids"] == []
    codex_audit = forensics.audit_verifier_manifest(res_codex, repo_root=repo_codex)
    assert codex_audit["ok"] is True
    assert codex_audit["verified_entries"] == 1

    # 3. wres.status == 'failed' with empty manifest emits verifier_watchdog error receipt
    #    and clears raw NDJSON when extracted_text is empty
    def _fake_failed_watchdog(*_args, **kwargs):
        lp = Path(kwargs["log_path"])
        decoy_manifest = {
            "manifest": [{"request_id": "VR-F1", "status": "CONFIRMED_PASS", "observed_excerpt": "DECOY"}],
        }
        lp.write_text(
            json.dumps(decoy_manifest)
            + "\n"
            + json.dumps({"event": "init", "conversation_id": "cid-fail-raw"})
            + "\n",
            encoding="utf-8",
        )
        return watchdog.WatchdogResult(
            status="failed",
            exit_code=2,
            stdout="",
            log_path=str(lp),
            pane_tail="non-zero exit",
            runner="subprocess",
        )

    monkeypatch.setattr(watchdog, "run_with_watchdog", _fake_failed_watchdog)
    fake_agy = tmp_path / "fake_agy_stub.py"
    fake_agy.write_text(f"#!{sys.executable}\nimport sys; sys.exit(0)\n", encoding="utf-8")
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    res_fail = verifier_agent.run_deep_verifier_tmux(
        question="Verify mod.py",
        attributed=[{"request_ids": ["VR-F1"], "personas": ["security_investigator"], "item": "Verify mod.py", "target": "mod.py"}],
        provider="agy",
        model="gemini-4-neon-high",
        workdir=str(tmp_path),
    )
    assert res_fail["ran"] is False
    assert res_fail["verification_incomplete"] is True
    assert "exited with code 2" in res_fail["error"]
    assert res_fail["receipts"] and res_fail["receipts"][0]["criterion_id"] == "verifier_watchdog"
    assert res_fail["receipts"][0]["status"] == "error"

    # 3b. Direct unit tests for client._extract_agy_json_response(..., strict_stream_result=True)
    from council import client as _client

    assert _client._extract_agy_json_response(
        json.dumps({"manifest": [{"request_id": "X"}]}), strict_stream_result=True
    ) == ("", "")
    assert _client._extract_agy_json_response(
        json.dumps({"event": "init", "conversation_id": "c-s1"})
        + "\n"
        + json.dumps({"event": "step_update", "step_update": {"tool_info": {"response": "FAKE_NESTED"}}}),
        strict_stream_result=True,
    ) == ("", "c-s1")
    assert _client._extract_agy_json_response(
        'WARN {"response": "FAKE_INLINE"}', strict_stream_result=True
    ) == ("", "")
    assert _client._extract_agy_json_response(
        json.dumps({"event": "init", "conversation_id": "c-s2"})
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "c-s2", "response": '{"ok": true}'}}),
        strict_stream_result=True,
    ) == ('{"ok": true}', "c-s2")
    assert _client._extract_agy_json_response(
        json.dumps({"conversation_id": "non-event-cid", "manifest": []})
        + "\n"
        + json.dumps({"event": "init", "conversation_id": "c-s3"})
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "c-s3", "response": {"manifest": []}}})
        + "\n"
        + json.dumps({"event": "error", "error": "stream failed"}),
        strict_stream_result=True,
    ) == ("", "c-s3")
    assert _client._extract_agy_json_response(
        json.dumps({"event": "init", "conversation_id": "c-s4"})
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "c-s4", "response": {"manifest": [{"id": "X"}]}}}),
        strict_stream_result=True,
    ) == ('{"manifest": [{"id": "X"}]}', "c-s4")
    assert _client._extract_agy_json_response(
        json.dumps({"event": "init", "conversation_id": "c-s5"})
        + "\n"
        + json.dumps({"event": "result", "result": {"conversation_id": "c-s5", "status": "ERROR", "response": "SHOULD_CLEAR"}}),
        strict_stream_result=True,
    ) == ("", "c-s5")

    # 4. _read_log_bounded preserves leading init line and discards truncated partial first line
    big_log = tmp_path / "big.log"
    init_line = json.dumps({"event": "init", "conversation_id": "cid-head-keep"})
    mid_lines = ("X" * 300 + "\n") * 10
    tail_line = json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"output": "END_MARK"}}})
    big_log.write_text(f"{init_line}\n{mid_lines}{tail_line}\n", encoding="utf-8")
    bounded = verifier_agent._read_log_bounded(big_log, max_bytes=len(tail_line) + 120, provider="agy")
    b_lines = bounded.splitlines()
    assert b_lines[0] == init_line
    assert "END_MARK" in b_lines[-1]
    for ln in b_lines[1:-1]:
        assert len(ln) == 300

    # 5. _extract_codex_json_response edge cases & run_verification(provider='codex')
    assert verifier_agent._extract_codex_json_response(
        json.dumps({"type": "thread.started", "thread_id": "t-empty"})
        + "\n"
        + json.dumps({"type": "turn.completed"})
    ) == ""
    assert verifier_agent._extract_codex_json_response("PLAIN_FALLBACK_TEXT") == "PLAIN_FALLBACK_TEXT"
    monkeypatch.setenv("COUNCIL_VERIFIER_STRATEGY", "agent")
    fake_codex_agent = tmp_path / "fake_codex_agent.py"
    codex_findings = json.dumps([
        {"label": "VR-CA1", "status": "pass", "detail": "codex ok", "command": "pytest"}
    ])
    # Without completed command_execution event, structured Codex stream fails closed (ran=False)
    fake_codex_agent.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json",
            "print(json.dumps({'type': 'thread.started', 'thread_id': 'th-ag-notool'}))",
            f"print(json.dumps({{'type': 'item.completed', 'item': {{'type': 'agent_message', 'text': {codex_findings!r}}}}}))",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_codex_agent.chmod(0o755)
    monkeypatch.setenv("CODEX_CLI", str(fake_codex_agent))
    res_codex_notool = verifier_agent.run_verification(
        "Verify mod.py",
        [{"persona": "security_investigator", "verification_requests": [{"id": "VR-CA1", "instruction": "Check mod.py", "target": "mod.py"}]}],
        provider="codex",
        model="gpt-5.3-codex",
        workdir=str(tmp_path),
    )
    assert res_codex_notool["ran"] is False
    assert res_codex_notool["verification_incomplete"] is True

    # With engine-observed completed command_execution event (exit_code=0), run_verification credits VR-CA1
    fake_codex_agent.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json",
            "print(json.dumps({'type': 'thread.started', 'thread_id': 'th-ag'}))",
            "print(json.dumps({'type': 'item.completed', 'item': {'type': 'command_execution', 'command': 'pytest', 'exit_code': 0, 'aggregated_output': 'codex ok'}}))",
            f"print(json.dumps({{'type': 'item.completed', 'item': {{'type': 'agent_message', 'text': {codex_findings!r}}}}}))",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_codex_agent.chmod(0o755)
    monkeypatch.setenv("CODEX_CLI", str(fake_codex_agent))
    res_codex_agent = verifier_agent.run_verification(
        "Verify mod.py",
        [{"persona": "security_investigator", "verification_requests": [{"id": "VR-CA1", "instruction": "Check mod.py", "target": "mod.py"}]}],
        provider="codex",
        model="gpt-5.3-codex",
        workdir=str(tmp_path),
    )
    assert res_codex_agent["ran"] is True
    assert res_codex_agent["findings"] and res_codex_agent["findings"][0]["label"] == "VR-CA1"


def test_forensics_provider_bound_allowlist_and_bounded_log_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from council import forensics

    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path))
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir(exist_ok=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")

    # 1. Cross-provider smuggling & stderr AGY-init DoS
    codex_mixed = audit_dir / "codex_mixed.log"
    codex_mixed.write_text(
        json.dumps({"event": "init", "conversation_id": "stderr-agy"})
        + "\n"
        + json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"output": "SPOOFED_AGY_OUT"}}})
        + "\n"
        + json.dumps({"type": "thread.started", "thread_id": "th-real"})
        + "\n"
        + json.dumps({"type": "system", "message": "noise"})
        + "\n"
        + json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "SPOOFED_CLAUDE_IN_CODEX"}]}})
        + "\n"
        + json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "check", "exit_code": 0, "aggregated_output": "REAL_CODEX_OUT"}})
        + "\n",
        encoding="utf-8",
    )
    assert forensics.audit_verifier_manifest(
        {"provider": "codex", "log_path": str(codex_mixed), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CODEX_OUT"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_CODEX_OUT"}]},
        repo_root=repo,
    )["ok"] is True
    assert forensics.audit_verifier_manifest(
        {"provider": "codex", "log_path": str(codex_mixed), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CODEX_OUT"}], "receipts": [{"criterion_id": "VR-1", "command": "mismatched_cmd", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_CODEX_OUT"}]},
        repo_root=repo,
    )["ok"] is False
    for spoof in ("SPOOFED_AGY_OUT", "SPOOFED_CLAUDE_IN_CODEX"):
        assert forensics.audit_verifier_manifest(
            {"provider": "codex", "log_path": str(codex_mixed), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": spoof}]},
            repo_root=repo,
        )["ok"] is False

    claude_mixed = audit_dir / "claude_mixed.log"
    claude_mixed.write_text(
        json.dumps({"event": "init", "conversation_id": "stderr-agy"})
        + "\n"
        + json.dumps({"type": "system", "subtype": "init", "session_id": "cl-1"})
        + "\n"
        + json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "command": "check", "exit_code": 0, "content": "REAL_CLAUDE_OUT"}]}})
        + "\n",
        encoding="utf-8",
    )
    assert forensics.audit_verifier_manifest(
        {"provider": "claude", "log_path": str(claude_mixed), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CLAUDE_OUT"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_CLAUDE_OUT"}]},
        repo_root=repo,
    )["ok"] is True
    assert forensics.audit_verifier_manifest(
        {"provider": "unknown_cli", "log_path": str(claude_mixed), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_CLAUDE_OUT"}]},
        repo_root=repo,
    )["ok"] is False

    # 2. _read_log_bounded with pre-init event line, >64 KiB Claude init line, and oversized final line
    pre_init_log = tmp_path / "pre_init.log"
    pre_init_evt = json.dumps({"event": "log", "msg": "boot"})
    real_init = json.dumps({"event": "init", "conversation_id": "cid-real"})
    mid = ("M" * 400 + "\n") * 8
    tail_step = json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"command": "check", "exit_code": 0, "output": "FINAL_OK"}}})
    pre_init_log.write_text(f"{pre_init_evt}\n{real_init}\n{mid}{tail_step}\n", encoding="utf-8")
    bounded_agy = forensics._read_log_bounded(pre_init_log, max_bytes=len(tail_step) + 150, provider="agy")
    assert bounded_agy.splitlines()[0] == real_init
    assert "FINAL_OK" in bounded_agy

    big_claude = tmp_path / "big_claude.log"
    huge_init = json.dumps({"type": "system", "subtype": "init", "tools": ["t"] * 20_000})
    assert len(huge_init) > 65536
    cl_tool = json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "content": "CL_70K_OK"}]}})
    big_claude.write_text(f"{huge_init}\n{mid}{cl_tool}\n", encoding="utf-8")
    bounded_cl = forensics._read_log_bounded(big_claude, max_bytes=len(cl_tool) + 150, provider="claude")
    assert bounded_cl.splitlines()[0] == huge_init
    assert "CL_70K_OK" in forensics._extract_log_searchable_text(bounded_cl, provider="claude")

    oversized_tail = audit_dir / "oversized_tail.log"
    big_result = json.dumps({"event": "result", "result": {"response": "B" * 2048}})
    oversized_tail.write_text(f"{real_init}\n{tail_step}\n{big_result}\n", encoding="utf-8")
    bounded_tail = forensics._read_log_bounded(oversized_tail, max_bytes=512, provider="agy")
    bt_lines = [ln for ln in bounded_tail.splitlines() if ln.strip()]
    assert bt_lines and bt_lines[0] == real_init
    for ln in bt_lines:
        assert isinstance(json.loads(ln), dict)
    assert "FINAL_OK" in forensics._extract_log_searchable_text(bounded_tail, provider="agy")
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(oversized_tail), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "FINAL_OK"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "FINAL_OK"}]},
        repo_root=repo,
    )["ok"] is True

    # 3. Rolling tail window preserves late-session outputs on oversized >max_chars logs
    rolling_log = tmp_path / "rolling_late.log"
    early_steps = "\n".join([
        json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"output": "EARLY_" + ("X" * 600)}}})
        for _ in range(6)
    ])
    late_step = json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"output": "LATE_VERIFIER_OK"}}})
    rolling_log.write_text(f"{real_init}\n{early_steps}\n{late_step}\n", encoding="utf-8")
    extracted_rolling = forensics._extract_searchable_from_file(rolling_log, provider="agy", max_bytes=1200, max_chars=512)
    assert "LATE_VERIFIER_OK" in extracted_rolling
    assert "EARLY_" not in extracted_rolling


def test_verifier_agent_eff_provider_propagation_and_copilot_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from council import deliberation, forensics, verifier_agent, watchdog

    monkeypatch.setenv("COUNCIL_VERIFIER_HEARTBEAT_S", "0.05")
    fake_agy = tmp_path / "fake_agy.py"
    agy_manifest = json.dumps({
        "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "evidence_command": "pytest", "artifact_paths": [], "observed_excerpt": "OK_PROP"}],
        "independent_findings": [],
    })
    fake_agy.write_text(
        "\n".join([
            f"#!{sys.executable}",
            "import json",
            "print(json.dumps({'event': 'init', 'conversation_id': 'cid-prop'}))",
            "print(json.dumps({'event': 'step_update', 'step_update': {'step_type': 'tool', 'state': 'DONE', 'tool_info': {'command': 'pytest', 'exit_code': 0, 'output': 'OK_PROP'}}}))",
            f"print(json.dumps({{'event': 'result', 'result': {{'conversation_id': 'cid-prop', 'response': {agy_manifest!r}}}}}))",
        ]) + "\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_VERIFIER_RUNNER", "subprocess")

    res_empty_p = verifier_agent.run_deep_verifier_tmux(
        question="Verify",
        attributed=[{"request_ids": ["VR-1"], "personas": ["security_investigator"], "item": "Verify", "target": ""}],
        provider="",
        model="gemini-4-neon-high",
        workdir=str(tmp_path),
    )
    assert res_empty_p["provider"] == "agy"
    assert res_empty_p["ran"] is True

    # COPILOT in run_deep_verifier_tmux fails loudly as unsupported_provider without running watchdog
    def _fail_watchdog(*_a, **_kw):
        raise AssertionError("unsupported provider should not invoke watchdog")

    monkeypatch.setattr(watchdog, "run_with_watchdog", _fail_watchdog)
    repo_eff = tmp_path / "repo_eff"
    repo_eff.mkdir(exist_ok=True)
    (repo_eff / "pkg").mkdir(exist_ok=True)
    (repo_eff / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    res_cop = verifier_agent.run_deep_verifier_tmux(
        question="Verify pkg/mod.py",
        attributed=[{"request_ids": ["VR-1"], "personas": ["security_investigator"], "item": "Check pkg/mod.py", "target": "pkg/mod.py"}],
        provider="COPILOT",
        model="claude-opus-4.8",
        workdir=str(repo_eff),
    )
    assert res_cop["provider"] == "copilot"
    assert res_cop["strategy"] == "unsupported_provider"
    assert res_cop["verification_incomplete"] is True
    assert res_cop["receipts"] and res_cop["receipts"][0]["criterion_id"] == "verifier_provider"

    # choose_strategy & _AGENT_PROVIDERS symmetry on copilot; run_verification redirects safely to local_readonly
    monkeypatch.setenv("COUNCIL_VERIFIER_STRATEGY", "agent")
    monkeypatch.setenv("COPILOT_CLI", "sh")
    assert verifier_agent.choose_strategy("copilot", workdir=str(repo_eff)) == "agent"
    assert verifier_agent.choose_strategy("copilot") == "agent"
    monkeypatch.delenv("COUNCIL_VERIFIER_STRATEGY", raising=False)
    assert verifier_agent.choose_strategy("copilot", workdir=str(repo_eff)) == "local_readonly"
    res_cop_agent = verifier_agent.run_verification(
        "Verify pkg/mod.py",
        [{"persona": "security_investigator", "falsifier": "Check pkg/mod.py"}],
        provider="copilot",
        model="claude-opus-4.8",
        workdir=str(repo_eff),
    )
    assert res_cop_agent["strategy"] == "local_readonly"
    assert res_cop_agent["ran"] is True

    # Missing CLI fallback on deep_tmux fails closed (never silent local_readonly)
    monkeypatch.setenv("AGY_CLI", str(tmp_path / "nonexistent_agy_bin"))
    monkeypatch.setattr(verifier_agent.shutil, "which", lambda _cmd: None)
    res_missing_cli = verifier_agent.run_deep_verifier_tmux(
        question="Verify pkg/mod.py",
        attributed=[{"request_ids": ["VR-1"], "personas": ["security_investigator"], "item": "Check pkg/mod.py", "target": "pkg/mod.py"}],
        provider="agy",
        model="gemini-4-neon-high",
        workdir=str(repo_eff),
    )
    assert res_missing_cli["verification_incomplete"] is True
    assert res_missing_cli["ran"] is False
    assert res_missing_cli["receipts"] and res_missing_cli["receipts"][0]["criterion_id"] == "verifier_cli_missing"
    monkeypatch.undo()
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_VERIFIER_HEARTBEAT_S", "0.05")

    # Non-structured providers (claude, gemini, hermes) preserve out['provider'] & fail loudly in run_deep_verifier_tmux
    monkeypatch.setattr(watchdog, "run_with_watchdog", _fail_watchdog)
    for non_struct in ("claude", "gemini", "hermes"):
        res_ns = verifier_agent.run_deep_verifier_tmux(
            question="Verify pkg/mod.py",
            attributed=[{"request_ids": ["VR-1"], "personas": ["security_investigator"], "item": "Check pkg/mod.py", "target": "pkg/mod.py"}],
            provider=non_struct,
            model="claude-opus-4.8",
            workdir=str(repo_eff),
        )
        assert res_ns["provider"] == non_struct
        assert res_ns["strategy"] == "unsupported_provider"
        assert res_ns["verification_incomplete"] is True
        assert res_ns["receipts"] and res_ns["receipts"][0]["criterion_id"] == "verifier_provider"

    # Relative audit_dir resolves to absolute path in run_deep_verifier_tmux
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        watchdog,
        "run_with_watchdog",
        lambda *_a, **kw: watchdog.WatchdogResult(
            status="completed", exit_code=0, stdout="", log_path=str(kw["log_path"]), runner="subprocess"
        ),
    )
    res_rel_audit = verifier_agent.run_deep_verifier_tmux(
        question="Verify pkg/mod.py",
        attributed=[{"request_ids": ["VR-1"], "personas": ["security_investigator"], "item": "Check pkg/mod.py", "target": "pkg/mod.py"}],
        provider="agy",
        model="gemini-4-neon-high",
        audit_dir=Path("rel_audit"),
        workdir=str(repo_eff),
    )
    assert Path(res_rel_audit["log_path"]).is_absolute()
    assert str((tmp_path / "rel_audit").resolve()) in res_rel_audit["log_path"]

    # audit_verifier_manifest fail-closed cases + clean local_readonly allow
    audit_ws_dir = tmp_path / "ws" / "audit"
    audit_ws_dir.mkdir(parents=True, exist_ok=True)
    valid_audit_log = audit_ws_dir / "valid_audit.log"
    valid_audit_log.write_text(
        json.dumps({"event": "init", "conversation_id": "c-aud"})
        + "\n"
        + json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"command": "check", "exit_code": 0, "output": "REAL_OUT_LONG R E"}}})
        + "\n",
        encoding="utf-8",
    )
    repo_forged_log = repo_eff / "pkg" / "forged.log"
    repo_forged_log.write_text(valid_audit_log.read_text(encoding="utf-8"), encoding="utf-8")
    symlink_log = audit_ws_dir / "sym_audit.log"
    symlink_log.symlink_to(valid_audit_log)

    for bad_vr in (
        {},
        {"provider": "agy", "strategy": "deep_tmux", "manifest": []},
        {"provider": "agy", "strategy": "local_readonly", "ran": False, "receipts": [], "manifest": []},
        {"provider": "agy", "strategy": "search", "ran": False, "receipts": [], "manifest": []},
        {"provider": "agy", "verification_incomplete": True, "error": "timed out", "manifest": []},
        {"provider": "agy", "missing_request_ids": ["VR-9"], "manifest": []},
        {"provider": "agy", "error": "crash", "manifest": []},
        {"provider": "agy", "stall_status": "max_wall_exceeded", "manifest": []},
        {"provider": "agy", "watchdog": {"status": "cancelled"}, "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        {"provider": "agy", "watchdog": "bad_type", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        {"provider": "agy", "manifest": "bad_type"},
        {"provider": "agy", "missing_request_ids": "bad_type", "manifest": []},
        {"provider": "agy", "log_path": 123, "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        {"provider": "agy", "log_path": str(repo_forged_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        {"provider": "agy", "log_path": str(symlink_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        {"provider": "agy", "manifest": [{"request_id": "VR-1", "status": "BOGUS_STATUS"}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "UNVERIFIABLE_WITH_REASON", "observed_excerpt": "reason"}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "e"}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "E       "}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "R    E"}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG", "artifact_paths": 123}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG", "artifact_paths": "pkg/mod.py"}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": ["not-a-dict"]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}, {"request_id": "VR-2", "status": "UNVERIFIABLE_WITH_REASON", "observed_excerpt": ""}]},
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "UNVERIFIABLE_WITH_REASON", "observed_excerpt": "no log"}]},
        {"provider": "agy", "strategy": "local_readonly", "ran": True, "receipts": [{"status": "pass"}], "manifest": []},
        {"provider": "agy", "strategy": "local_readonly", "ran": True, "receipts": [{"criterion_id": "c1", "command": "git status", "status": "pass", "exit_code": False, "stdout_tail": "", "stderr_tail": ""}], "manifest": []},
        {"provider": "agy", "strategy": "local_readonly", "ran": True, "receipts": [{"criterion_id": "c1", "command": "git status", "status": "fail", "exit_code": 0, "stdout_tail": "", "stderr_tail": ""}], "manifest": []},
    ):
        assert forensics.audit_verifier_manifest(bad_vr, repo_root=repo_eff)["ok"] is False

    # Intentional no-op (ran=False, brief=[], manifest=[]) returns ok=True when expected_request_ids is empty
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "ran": False, "brief": [], "manifest": []},
        repo_root=repo_eff,
    )["ok"] is True

    # Hardlink & world-writable log files rejected by _open_private_log; \u2028 in JSONL preserved
    hardlink_log = audit_ws_dir / "hardlink.log"
    os.link(valid_audit_log, hardlink_log)
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(hardlink_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        repo_root=repo_eff,
    )["ok"] is False
    hardlink_log.unlink()

    ww_log = audit_ws_dir / "world_writable.log"
    ww_log.write_text(valid_audit_log.read_text(encoding="utf-8"), encoding="utf-8")
    ww_log.chmod(0o602)
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(ww_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        repo_root=repo_eff,
    )["ok"] is False
    ww_log.unlink()

    ls_log = audit_ws_dir / "line_sep.log"
    ls_log.write_text(
        json.dumps({"event": "init", "conversation_id": "c-ls"})
        + "\n"
        + json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"command": "check", "exit_code": 0, "output": "BEFORE_LS\u2028AFTER_LS"}}})
        + "\n",
        encoding="utf-8",
    )
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(ls_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "BEFORE_LS AFTER_LS"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "BEFORE_LS AFTER_LS"}]},
        repo_root=repo_eff,
    )["ok"] is True

    # Unrequested CONFIRMED_PASS cannot mask expected UNVERIFIABLE_WITH_REASON
    assert forensics.audit_verifier_manifest(
        {
            "provider": "agy",
            "log_path": str(valid_audit_log),
            "manifest": [
                {"request_id": "VR-EXTRA", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"},
                {"request_id": "VR-1", "status": "UNVERIFIABLE_WITH_REASON", "observed_excerpt": "blocked"},
            ],
        },
        repo_root=repo_eff,
        expected_request_ids=["VR-1"],
    )["ok"] is False

    # External artifact_paths do not leak host path existence
    ext_real = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG", "artifact_paths": ["/etc/passwd"]}]},
        repo_root=repo_eff,
    )
    ext_fake = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG", "artifact_paths": ["/nonexistent_probe_xyz"]}]},
        repo_root=repo_eff,
    )
    assert ext_real["ok"] is False and ext_fake["ok"] is False
    assert "artifact_path outside allowed roots" in ext_real["issues"][0]
    assert "artifact_path outside allowed roots" in ext_fake["issues"][0]

    # Partial VR-1 only & bare local_readonly stub both fail when expected_request_ids=['VR-1', 'VR-2']
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(valid_audit_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        repo_root=repo_eff,
        expected_request_ids=["VR-1", "VR-2"],
    )["ok"] is False
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "strategy": "local_readonly", "ran": True, "receipts": [{"criterion_id": "c1", "command": "pytest", "status": "pass", "stdout_tail": "ok"}], "manifest": []},
        repo_root=repo_eff,
        expected_request_ids=["VR-1", "VR-2"],
    )["ok"] is False

    # Exit-0 empty-stdout local_readonly receipt passes when expected_request_ids is empty
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "strategy": "local_readonly", "ran": True, "receipts": [{"criterion_id": "local_git_status", "command": "git status --short", "status": "pass", "exit_code": 0, "stdout_tail": "", "stderr_tail": ""}], "manifest": []},
        repo_root=repo_eff,
    )["ok"] is True

    # Symlinked COUNCIL_WORKSPACE ancestor is accepted; self_sym, ext_sym, .. traversal, and eff_audit_root==repo_root are rejected
    real_ws = tmp_path / "real_ws"
    (real_ws / "audit").mkdir(parents=True, exist_ok=True)
    sym_ws = tmp_path / "sym_ws"
    sym_ws.symlink_to(real_ws)
    sym_ws_log = sym_ws / "audit" / "verifier-anc.log"
    sym_ws_log.write_text(valid_audit_log.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(sym_ws))
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(sym_ws_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}], "receipts": [{"criterion_id": "VR-1", "command": "check", "status": "pass", "exit_code": 0, "stdout_tail": "REAL_OUT_LONG"}]},
        repo_root=repo_eff,
    )["ok"] is True
    (real_ws / "audit" / "sub_real").mkdir(exist_ok=True)
    (real_ws / "audit" / "sub_real" / "v.log").write_text(valid_audit_log.read_text(encoding="utf-8"), encoding="utf-8")
    (real_ws / "audit" / "sub_sym").symlink_to(real_ws / "audit" / "sub_real")
    (real_ws / "audit" / "self_sym").symlink_to(real_ws / "audit")
    ext_sym = tmp_path / "ext_sym"
    ext_sym.symlink_to(real_ws / "audit")
    for bad_sym_path in (
        sym_ws / "audit" / "sub_sym" / "v.log",
        sym_ws / "audit" / "self_sym" / "verifier-anc.log",
        ext_sym / "verifier-anc.log",
        sym_ws / "audit" / "sub_real" / ".." / "verifier-anc.log",
    ):
        assert forensics.audit_verifier_manifest(
            {"provider": "agy", "log_path": str(bad_sym_path), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
            repo_root=repo_eff,
        )["ok"] is False
    # eff_audit_root == repo_root rejected via eff_reject_root
    assert forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": str(sym_ws_log), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        repo_root=sym_ws / "audit",
        audit_root=sym_ws / "audit",
    )["ok"] is False
    # Explicit verifier_log_path still read when raw_log_path is non-string (audit fails on invalid raw_log_path type, not missing log)
    inv_raw_res = forensics.audit_verifier_manifest(
        {"provider": "agy", "log_path": 123, "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "REAL_OUT_LONG"}]},
        verifier_log_path=sym_ws_log,
        repo_root=repo_eff,
    )
    assert inv_raw_res["ok"] is False and inv_raw_res["verified_entries"] == 1
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path))

    # Unified verification_requests canonicalization across parsing, verifier_agent, and forensics
    assert forensics._extract_expected_request_ids([{"verification_requests": 123}]) == []
    assert forensics._extract_expected_request_ids([
        {"verification_requests": ["Verify foo.py behavior"]},
        {"verification_requests": [{"instruction": "Run pytest on bar.py"}]},
    ]) == ["REQ-1", "REQ-2"]
    assert forensics._extract_expected_request_ids([
        {"verification_requests": [{"instruction": "Run pytest on bar.py"}]},
        {"verification_requests": [{"id": "VR-2", "instruction": "Run pytest on bar.py"}]},
    ]) == ["VR-2"]
    mixed_delibs = json.loads(json.dumps([
        {"verification_requests": [{"id": "VR-1", "instruction": ""}, {"id": "?", "instruction": "Check baz.py"}]},
        {"verification_requests": [{"id": "VR-1", "instruction": "Different check"}, {"id": "REQ-1", "instruction": "Explicit REQ-1"}]},
        {"verification_requests": ["short"]},
        "not-a-dict",
    ]))
    assert forensics._extract_expected_request_ids(mixed_delibs) == ["VR-1", "REQ-2", "VR-1#2", "REQ-1", "REQ-3"]
    fifteen_reqs = [{"id": f"VR-{i}", "instruction": f"Check module_{i}.py carefully"} for i in range(1, 16)]
    assert len(forensics._extract_expected_request_ids([{"verification_requests": fifteen_reqs}])) == 15
    assert len(verifier_agent.build_brief_attributed("Check", [{"verification_requests": fifteen_reqs}], max_items=12)) == 15

    # Distinct targets, >120-char shared prefix, whitespace fallback, metadata backfill, and #N collision avoidance
    from council import parsing as _parsing

    canon_complex = _parsing.canonicalize_verification_requests([
        {"persona": "c1", "verification_requests": [
            {"id": "  ", "target": "src/a.py", "instruction": "   "},
            {"id": "VR-A", "target": "src/a.py", "instruction": ("P" * 125) + " alpha"},
            {"id": "VR-B", "target": "src/b.py", "instruction": ("P" * 125) + " alpha"},
            {"id": "VR-1#2", "target": "src/c.py", "instruction": "Explicit hash suffix"},
            {"id": "VR-X", "instruction": "Shared backfill check"},
        ]},
        {"persona": "c2", "verification_requests": [
            {"id": "VR-C", "target": "src/a.py", "instruction": ("P" * 125) + " beta"},
            {"id": "VR-X", "target": "src/x.py", "check_type": "unit", "falsifies": "fails", "instruction": "Shared backfill check"},
            {"id": "VR-1#2", "target": "src/d.py", "instruction": "Collides with explicit hash"},
        ]},
    ])
    assert [e["request_id"] for e in canon_complex] == ["REQ-1", "VR-A", "VR-B", "VR-1#2", "VR-X", "VR-C", "VR-1#2#2"]
    assert canon_complex[0]["item"] == "Verify src/a.py"
    by_cid = {e["request_id"]: e for e in canon_complex}
    assert by_cid["VR-X"]["target"] == "src/x.py" and by_cid["VR-X"]["check_type"] == "unit" and by_cid["VR-X"]["falsifies"] == "fails"

    # Falsifier entries get BRIEF-{n} (not REQ-{n}) and never shadow explicit REQ-2 in run_deep_verifier_tmux
    monkeypatch.setenv("AGY_CLI", str(fake_agy))
    seen_prompts: list[str] = []

    def _capture_prompt_watchdog(cmd, **_kw):
        seen_prompts.append(cmd[cmd.index("-p") + 1])
        return watchdog.WatchdogResult(
            status="completed", exit_code=0, stdout="", log_path=str(valid_audit_log), runner="subprocess"
        )

    monkeypatch.setattr(watchdog, "run_with_watchdog", _capture_prompt_watchdog)
    mixed_attr = verifier_agent.build_brief_attributed(
        "Verify",
        [
            {"persona": "p1", "falsifier": "Falsifier claim over 8 chars"},
            {"persona": "p2", "verification_requests": [{"instruction": "Explicit un-IDed check"}]},
        ],
    )
    res_brief_tags = verifier_agent.run_deep_verifier_tmux(
        question="Verify",
        attributed=mixed_attr,
        provider="agy",
        model="gemini-4-neon-high",
        audit_dir=audit_ws_dir,
        workdir=str(repo_eff),
    )
    assert seen_prompts and "[BRIEF-1]" in seen_prompts[-1] and "[REQ-1]" in seen_prompts[-1]
    assert res_brief_tags["missing_request_ids"] == ["REQ-1"]

    # run_verification routes explicit verification_requests on agy/codex to deep_tmux
    monkeypatch.delenv("COUNCIL_VERIFIER_STRATEGY", raising=False)
    res_auto_deep = verifier_agent.run_verification(
        "Verify pkg/mod.py",
        [{"persona": "p1", "verification_requests": [{"id": "VR-AUTO", "instruction": "Check pkg/mod.py"}]}],
        provider="agy",
        model="gemini-4-neon-high",
        audit_dir=audit_ws_dir,
        workdir=str(repo_eff),
    )
    assert res_auto_deep["strategy"] == "deep_tmux"

    # _read_tail_complete_lines 513B + trailing 1024B line & 100B+413B + trailing 1024B line
    l1024 = b'{"z":"' + b"z" * (1024 - 9) + b'"}\n'
    l513 = b'{"a":"' + b"x" * (513 - 9) + b'"}\n'
    assert len(l513) == 513 and len(l1024) == 1024
    p513 = tmp_path / "l513.bin"
    p513.write_bytes(l513 + l1024)
    with p513.open("rb") as fh513:
        assert forensics._read_tail_complete_lines(fh513, len(l513) + len(l1024), 512) == b""

    la = b'{"a":"' + b"x" * (100 - 9) + b'"}\n'
    lb = b'{"b":"' + b"y" * (413 - 9) + b'"}\n'
    assert len(la) == 100 and len(lb) == 413
    p513_2 = tmp_path / "l513_two.bin"
    p513_2.write_bytes(la + lb + l1024)
    with p513_2.open("rb") as fh2:
        assert forensics._read_tail_complete_lines(fh2, len(la) + len(lb) + len(l1024), 512) == lb

    # _read_tail_complete_lines exact max_bytes (512-byte) line & two consecutive >max_bytes lines
    exact_log = tmp_path / "exact_512.log"
    init_e = json.dumps({"event": "init", "conversation_id": "c-512"})
    step_prefix = '{"event":"step_update","step_update":{"step_type":"tool","state":"DONE","tool_info":{"output":"EXACT_'
    step_suffix = '"}}}'
    pad_len = 511 - len(step_prefix) - len(step_suffix)
    exact_step = step_prefix + ("A" * pad_len) + step_suffix
    assert len(exact_step.encode("utf-8")) + 1 == 512
    exact_log.write_text(f"{init_e}\n{exact_step}\n", encoding="utf-8")
    bounded_exact = forensics._read_log_bounded(exact_log, max_bytes=512, provider="agy")
    assert ("EXACT_" + ("A" * pad_len)) in bounded_exact

    consec_log = tmp_path / "consec_1024.log"
    good_step = json.dumps({"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "tool_info": {"output": "RECOVERED_PRE_1024"}}})
    big_1 = json.dumps({"event": "result", "result": {"response": "X" * 1024}})
    big_2 = json.dumps({"event": "result", "result": {"response": "Y" * 1024}})
    consec_log.write_text(f"{init_e}\n{good_step}\n{big_1}\n{big_2}\n", encoding="utf-8")
    bounded_consec = forensics._read_log_bounded(consec_log, max_bytes=512, provider="agy")
    assert "RECOVERED_PRE_1024" in forensics._extract_log_searchable_text(bounded_consec, provider="agy")

    # MCP server.call_tool("adjudicate_verdicts", ..., verifier_result=...) wiring & true_ceo ver_reqs gate
    from council import server as _server

    repo_d = tmp_path / "delib_repo"
    repo_d.mkdir()
    _init_git(repo_d)
    (repo_d / "a.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_d, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_d, check=True, capture_output=True)
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger"))
    fake_vlog = audit_ws_dir / "fake_v.log"
    fake_vlog.write_text("not structured\n", encoding="utf-8")
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    env_d = deliberation.prepare_blind_envelope(repo_path=str(repo_d), panel="ceo_gate", arbiter_profile="true_ceo")
    critics_d = [
        {"persona": p, "verdict": "allow", "confidence": 0.9, "claim": "ok", "evidence": [], "findings": [], "grounded_citations": []}
        for p in env_d["personas"]
    ]
    audits_d = [{"persona": p, "status": "CLEAN", "reliability": "high", "session_ok": True, "flaws": []} for p in env_d["personas"]]
    adj_mcp = _server.call_tool(
        "adjudicate_verdicts",
        {
            "repo_path": str(repo_d),
            "git_state_hash": env_d["git_state_hash"],
            "stage0_report": env_d["stage0_report"],
            "critic_verdicts": critics_d,
            "arbiter_verdict": {"verdict": "allow", "confidence": 0.9, "finding_dispositions": []},
            "critic_session_audits": audits_d,
            "panel": "ceo_gate",
            "arbiter_profile": "true_ceo",
            "record_ledger": False,
            "verifier_result": {"provider": "agy", "log_path": str(fake_vlog), "manifest": [{"request_id": "VR-1", "status": "CONFIRMED_PASS", "observed_excerpt": "FAKE"}]},
        },
    )
    assert adj_mcp["verdict"] == "deny"
    assert "verifier forensic audit failed" in (adj_mcp["meta"].get("forensic_error") or "")
    assert "outside trusted audit root" not in (adj_mcp["meta"].get("forensic_error") or "")

    for idless_vr in (
        [{"target": "a.py", "instruction": "Check a.py callers"}],
        ["Check a.py callers directly"],
    ):
        critics_idless = [
            {**c, **({"verification_requests": idless_vr} if idx == 0 else {})}
            for idx, c in enumerate(critics_d)
        ]
        adj_idless = deliberation.adjudicate_verdicts(
            repo_path=str(repo_d),
            git_state_hash=env_d["git_state_hash"],
            stage0_report=env_d["stage0_report"],
            critic_verdicts=critics_idless,
            arbiter_verdict={"verdict": "allow", "confidence": 0.9, "finding_dispositions": []},
            critic_session_audits=audits_d,
            panel="ceo_gate",
            arbiter_profile="true_ceo",
            record_ledger=False,
            verifier_result=None,
        )
        assert adj_idless["verdict"] == "deny"
        assert "Missing mandatory Stage 2 verifier_result" in (adj_idless["meta"].get("forensic_error") or "")

    critics_with_req = [
        {**c, **({"verification_requests": [{"id": "VR-1", "instruction": "Check a.py"}]} if idx == 0 else {})}
        for idx, c in enumerate(critics_d)
    ]
    adj_missing_vr = deliberation.adjudicate_verdicts(
        repo_path=str(repo_d),
        git_state_hash=env_d["git_state_hash"],
        stage0_report=env_d["stage0_report"],
        critic_verdicts=critics_with_req,
        arbiter_verdict={"verdict": "allow", "confidence": 0.9, "finding_dispositions": []},
        critic_session_audits=audits_d,
        panel="ceo_gate",
        arbiter_profile="true_ceo",
        record_ledger=False,
        verifier_result=None,
    )
    assert adj_missing_vr["verdict"] == "deny"
    assert "Missing mandatory Stage 2 verifier_result" in (adj_missing_vr["meta"].get("forensic_error") or "")


def test_watchdog_remain_on_exit_teardown_no_pid_kill_and_symlink_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from council import watchdog

    # 1. Symlink rejection in _ensure_private_dir, _read_private_rc_checked, and _proc_start_time guard
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir(mode=0o755)
    real_dir.chmod(0o755)
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    watchdog._ensure_private_dir(link_dir)
    assert (real_dir.stat().st_mode & 0o777) == 0o755

    real_rc = tmp_path / "real.rc"
    real_rc.write_text("0\n", encoding="utf-8")
    link_rc = tmp_path / "link.rc"
    link_rc.symlink_to(real_rc)
    assert watchdog._read_private_rc(link_rc) is None
    assert watchdog._read_private_rc_checked(link_rc) == ("invalid", None)

    killed_pids: list[int] = []
    monkeypatch.setattr(watchdog.os, "killpg", lambda pgid, sig: killed_pids.append(pgid))
    monkeypatch.setattr(watchdog.os, "kill", lambda pid, sig: killed_pids.append(pid))
    watchdog._kill_process_tree(os.getpid(), expected_start_time=-1)
    assert killed_pids == []
    monkeypatch.undo()

    # 2. _run_subprocess_watchdog kills subprocess and closes fh when cancel_check raises
    import signal
    from contextlib import suppress

    sub_kills: list[int] = []

    def _spy_and_kill(pid: int, **_kw) -> None:
        sub_kills.append(pid)
        with suppress(OSError):
            os.kill(pid, signal.SIGKILL)

    monkeypatch.setattr(watchdog, "_kill_process_tree", _spy_and_kill)

    class _CancelNow(RuntimeError):
        pass

    with pytest.raises(_CancelNow):
        watchdog._run_subprocess_watchdog(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            wd=str(tmp_path),
            log_path=tmp_path / "cancel_sub.log",
            heartbeat_s=0.05,
            stall_s=5.0,
            max_wall_s=10.0,
            env={},
            cancel_check=lambda: (_ for _ in ()).throw(_CancelNow("abort")),
        )
    assert len(sub_kills) == 1
    monkeypatch.undo()

    # 3. _run_subprocess_watchdog _proc_start_time->None killpg fallback
    killpg_calls: list[int] = []
    monkeypatch.setattr(watchdog, "_proc_start_time", lambda _pid: None)

    def _spy_killpg(pgid: int, sig: int) -> None:
        killpg_calls.append(pgid)
        with suppress(OSError):
            os.kill(pgid, sig)

    monkeypatch.setattr(watchdog.os, "killpg", _spy_killpg)
    res_none_st = watchdog._run_subprocess_watchdog(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        wd=str(tmp_path),
        log_path=tmp_path / "none_st_sub.log",
        heartbeat_s=0.05,
        stall_s=0.15,
        max_wall_s=5.0,
        env={},
    )
    assert res_none_st.status == "VERIFIER_STALLED"
    assert len(killpg_calls) == 1

    # 3b. os.killpg OSError falls back to proc.kill()
    proc_kills: list[int] = []
    orig_popen = watchdog.subprocess.Popen

    class _KillSpyPopen:
        def __init__(self, *a, **kw):
            self._p = orig_popen(*a, **kw)
            self.pid = self._p.pid

        def poll(self):
            return self._p.poll()

        def kill(self):
            proc_kills.append(self.pid)
            self._p.kill()

        def wait(self, timeout=None):
            return self._p.wait(timeout=timeout)

    monkeypatch.setattr(watchdog.subprocess, "Popen", _KillSpyPopen)
    monkeypatch.setattr(watchdog.os, "killpg", lambda _pgid, _sig: (_ for _ in ()).throw(PermissionError("deny")))
    res_kfb = watchdog._run_subprocess_watchdog(
        [sys.executable, "-c", "import time; time.sleep(10)"],
        wd=str(tmp_path),
        log_path=tmp_path / "kfb_sub.log",
        heartbeat_s=0.05,
        stall_s=0.15,
        max_wall_s=5.0,
        env={},
    )
    assert res_kfb.status == "VERIFIER_STALLED"
    assert len(proc_kills) == 1
    monkeypatch.undo()

    # 4. End-to-end _run_tmux_watchdog invalid rc_file immediate abort
    monkeypatch.setattr(
        watchdog,
        "_read_private_rc_checked",
        lambda _p: ("invalid", None),
    )
    monkeypatch.setenv("COUNCIL_TMUX_SOCKET", "unused-in-test")
    if shutil.which("tmux"):
        import tempfile
        import uuid

        inv_tmp = Path(tempfile.mkdtemp(prefix="tm-"))
        inv_sock = f"iv-{uuid.uuid4().hex[:6]}"
        monkeypatch.setenv("TMUX_TMPDIR", str(inv_tmp))
        monkeypatch.setenv("COUNCIL_TMUX_SOCKET", inv_sock)
        try:
            res_inv = watchdog.run_with_watchdog(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                workdir=tmp_path,
                log_path=tmp_path / "invalid_rc.log",
                heartbeat_s=0.05,
                stall_s=5.0,
                max_wall_s=10.0,
                env={},
                runner="tmux",
            )
            assert res_inv.status == "failed"
            assert "rc_file integrity check failed" in res_inv.stall_reason
        finally:
            subprocess.run(["tmux", "-f", "/dev/null", "-L", inv_sock, "kill-server"], check=False, capture_output=True)
            shutil.rmtree(inv_tmp, ignore_errors=True)
    monkeypatch.undo()

    if not shutil.which("tmux"):
        return

    import tempfile
    import uuid

    tmux_tmp = Path(tempfile.mkdtemp(prefix="tm-"))
    sock = f"r-{uuid.uuid4().hex[:6]}"
    monkeypatch.setenv("TMUX_TMPDIR", str(tmux_tmp))
    monkeypatch.setenv("COUNCIL_TMUX_SOCKET", sock)
    kill_calls: list[int] = []
    monkeypatch.setattr(watchdog, "_kill_process_tree", lambda pid, **_kw: kill_calls.append(pid))

    try:
        # Start server with remain-on-exit=on and verify normal fast exit still tears down session
        # without invoking _kill_process_tree on exited PID
        keeper = subprocess.run(
            ["tmux", "-f", "/dev/null", "-L", sock, "new-session", "-d", "-s", "keeper", "sleep 30"],
            check=False,
            capture_output=True,
        )
        assert keeper.returncode == 0
        subprocess.run(
            ["tmux", "-f", "/dev/null", "-L", sock, "set-option", "-g", "remain-on-exit", "on"],
            check=True,
            capture_output=True,
        )
        res = watchdog.run_with_watchdog(
            [sys.executable, "-c", "print('REMAIN_ON_EXIT_OK')"],
            workdir=tmp_path,
            log_path=tmp_path / "roe.log",
            session_name="no-leak-fast-sess",
            heartbeat_s=0.05,
            stall_s=2.0,
            max_wall_s=10.0,
            env={},
            runner="tmux",
        )
        assert res.status == "completed"
        assert res.exit_code == 0
        assert kill_calls == []
        ls = subprocess.run(
            ["tmux", "-f", "/dev/null", "-L", sock, "list-sessions"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert "no-leak-fast-sess" not in ls.stdout
    finally:
        subprocess.run(["tmux", "-f", "/dev/null", "-L", sock, "kill-server"], check=False, capture_output=True)
        shutil.rmtree(tmux_tmp, ignore_errors=True)
