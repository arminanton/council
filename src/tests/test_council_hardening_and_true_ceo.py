"""Comprehensive verification tests for Council 1.2.0 hardening and True-CEO upgrades.

Covers Part A (daemon env fingerprinting, API/OpenAPI parity, SSRF-hardened browser
probes + dynamic Playwright discovery, Landlock ABI 1..N + ephemeral $HOME Stage 0
isolation, unlimited non-git hashing, timeouts/diff cap/CLI/provenance) and Part B
(structured findings, forensic audit statuses, YAML parity across 30 personas / 10 panels,
sycophancy boilerplate/rubber-stamp checks, and lossless >50KB JSON+Markdown ADR dossiers).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SRC = Path(__file__).resolve().parents[1]
LIBS = SRC / "libs"
if str(LIBS) not in sys.path:
    sys.path.insert(0, str(LIBS))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from test_senses_probes import _browser_only

from council import (
    api,
    cli,
    daemon,
    daemon_client,
    deliberation,
    git_state,
    ledger,
    parsing,
    probes,
    prompts,
    provenance,
    runstore,
    schemas,
    server,
    slop_scan,
    sycophancy,
    verification,
)


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)


# ---------------------------------------------------------------------------
# Part A: Daemon / Runstore, API / OpenAPI, Probes, Landlock, GitState, Timeouts
# ---------------------------------------------------------------------------


def test_daemon_effective_env_and_runstore_job_key_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    env_a = {"COUNCIL_PROVIDER": "codex", "COUNCIL_ARBITER_MODEL": "m1", "COUNCIL_SESSION_ID": "s1"}
    env_b = {"COUNCIL_PROVIDER": "codex", "COUNCIL_ARBITER_MODEL": "m2", "COUNCIL_SESSION_ID": "s2"}
    fp_a = daemon._effective_env_fingerprint(daemon._EFFECTIVE_ENV_KEYS, env_a)
    fp_b = daemon._effective_env_fingerprint(daemon._EFFECTIVE_ENV_KEYS, env_b)
    assert fp_a != fp_b
    # Spawn-stripped session ID alone must not drift daemon env fingerprint
    env_c = {"COUNCIL_PROVIDER": "codex", "COUNCIL_ARBITER_MODEL": "m1", "COUNCIL_SESSION_ID": "s999"}
    assert daemon._effective_env_fingerprint(daemon._EFFECTIVE_ENV_KEYS, env_c) == fp_a

    # Mismatched effective_env on healthy ping triggers stale daemon recycle
    assert daemon_client._is_stale_daemon({
        "ok": True,
        "code_fingerprint": daemon._code_fingerprint(),
        "effective_env": "0" * 64,
    }) is True
    stripped_now = {k: v for k, v in os.environ.items() if k not in daemon_client._SPAWN_STRIP_ENV}
    assert daemon_client._is_stale_daemon({
        "ok": True,
        "code_fingerprint": daemon._code_fingerprint(),
        "effective_env": daemon_client._effective_env_fingerprint(env=stripped_now),
    }) is False

    monkeypatch.setenv("COUNCIL_ARBITER_MODEL", "arb-1")
    k1 = runstore.job_key("gate", {"action": "ship"})
    monkeypatch.setenv("COUNCIL_ARBITER_MODEL", "arb-2")
    k2 = runstore.job_key("gate", {"action": "ship"})
    assert k1 != k2


def test_api_workdir_ui_url_and_openapi_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from starlette.testclient import TestClient

    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    monkeypatch.delenv("COUNCIL_API_TOKEN", raising=False)
    monkeypatch.setenv("COUNCIL_API_ALLOWED_WORKDIR", str(allowed))
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_API_ALLOW_LOOPBACK_UI_URL", "0")

    client = TestClient(api.build_app())
    hdrs = {"host": "127.0.0.1"}
    r_bad_wd = client.post("/v1/council/gate", json={"action": "check", "workdir": str(outside)}, headers=hdrs)
    assert r_bad_wd.status_code == 400
    assert "COUNCIL_API_ALLOWED_WORKDIR" in r_bad_wd.json()["error"]
    r_bad_rp = client.post("/v1/council/query", json={"question": "hi", "repo_path": str(outside)}, headers=hdrs)
    assert r_bad_rp.status_code == 400
    # Loopback ui_url blocked with 400 on authenticated remote API when COUNCIL_API_ALLOW_LOOPBACK_UI_URL=0
    monkeypatch.setenv("COUNCIL_API_TOKEN", "tok-test")
    r_bad_ui = client.post(
        "/v1/council/gate",
        json={"action": "check", "workdir": str(allowed), "ui_url": "http://127.0.0.1:3000/"},
        headers={"authorization": "Bearer tok-test"},
    )
    assert r_bad_ui.status_code == 400

    spec = yaml.safe_load((ROOT / "openapi.yaml").read_text(encoding="utf-8"))
    comp = spec["components"]["schemas"]
    assert "ceo_gate" in comp["Panel"]["enum"]
    assert "ship_gate_audited" in comp["Panel"]["enum"]
    for field in ("workdir", "ui_url", "stage0", "blind", "session_id"):
        assert field in comp["GateArgs"]["properties"]
    assert "git_state_hash" in comp["CouncilResult"]["properties"]
    assert "veto" in comp["Deliberation"]["properties"]


def test_browser_probe_js_loopback_and_dynamic_playwright_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Dynamic semver NVM Playwright discovery picks highest available NVM version
    fake_home = tmp_path / "home"
    old_idx = fake_home / ".nvm/versions/node/v20.1.0/lib/node_modules/playwright/index.js"
    new_idx = fake_home / ".nvm/versions/node/v24.9.0/lib/node_modules/playwright/index.js"
    old_idx.parent.mkdir(parents=True)
    new_idx.parent.mkdir(parents=True)
    old_idx.write_text("// v20\n", encoding="utf-8")
    new_idx.write_text("// v24\n", encoding="utf-8")
    monkeypatch.delenv("PLAYWRIGHT_INDEX_PATH", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr(probes.shutil, "which", lambda _cmd: None)
    assert probes._playwright_index() == str(new_idx)
    monkeypatch.undo()

    # Check SSRF browser route rules inside _BROWSER_JS directly
    assert "isLoopbackHost" in probes._BROWSER_JS
    assert "isTargetOrigin && isTargetLoopback" in probes._BROWSER_JS
    node = probes._node_bin()
    assert node, "node binary required to test extracted _BROWSER_JS loopback rules"
    # Extract the actual isLoopbackHost function from probes._BROWSER_JS and verify it via Node
    m_fn = re.search(r"function isLoopbackHost\(ip\)\s*\{[^}]+\}", probes._BROWSER_JS)
    assert m_fn is not None
    js_harness = (
        m_fn.group(0)
        + "\n"
        + r"""
const targetUrl = new URL('http://127.0.0.1:3000/');
const isTargetLoopback = isLoopbackHost(targetUrl.hostname);
function classify(reqUrl) {
  const u = new URL(reqUrl);
  const reqHost = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const isTargetOrigin = u.hostname.toLowerCase() === targetUrl.hostname.toLowerCase() && u.port === targetUrl.port && u.protocol === targetUrl.protocol;
  if (isTargetOrigin && isTargetLoopback) return 'allow';
  if (isLoopbackHost(reqHost)) return 'block_cross_origin_loopback';
  return 'allow_public';
}
console.log(JSON.stringify({
  same: classify('http://127.0.0.1:3000/api'),
  otherPort: classify('http://127.0.0.1:8080/admin'),
  otherHost: classify('http://localhost:3000/admin'),
  ipv6: isLoopbackHost('[::1]'),
}));
"""
    )
    res = subprocess.run([node, "-e", js_harness], capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)
    assert out["same"] == "allow"
    assert out["otherPort"] == "block_cross_origin_loopback"
    assert out["otherHost"] == "block_cross_origin_loopback"
    assert out["ipv6"] is True


def test_stage0_landlock_ephemeral_home_and_user_isolation(tmp_path: Path) -> None:
    repo = tmp_path / "sandbox_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    real_home = str(Path.home())
    (repo / "test_sandbox.py").write_text(
        f"""import os
from pathlib import Path

def test_env_and_landlock():
    home_val = os.environ.get("HOME", "")
    assert home_val != {real_home!r}
    assert "USER" not in os.environ
    assert "LOGNAME" not in os.environ
    assert "USERNAME" not in os.environ
    assert "SSH_AUTH_SOCK" not in os.environ
    (Path(home_val) / "eph_marker").write_text("1", encoding="utf-8")
    (Path.cwd() / "wd_marker").write_text("1", encoding="utf-8")
    print("HOME_PATH=" + home_val)
""",
        encoding="utf-8",
    )
    env_probe = verification._run_one(
        "pytest",
        "pytest -q -s test_sandbox.py",
        timeout=20.0,
        workdir=str(repo),
        output_cap=2000,
    )
    assert env_probe.status == "pass"
    assert (repo / "wd_marker").is_file()
    # Ephemeral HOME is removed after command exits
    home_line = [ln for ln in env_probe.stdout_tail.splitlines() if ln.startswith("HOME_PATH=")][0]
    eph_home = Path(home_line.split("=", 1)[1])
    assert not eph_home.exists()

    if verification._detect_landlock_abi() >= 1:
        # /etc/passwd and real home directory / dotfiles must be kernel-blocked with PermissionError
        (repo / "test_landlock_block.py").write_text(
            f"""import os
import pytest

def test_blocked_paths():
    for target in ("/etc/passwd", {real_home!r}):
        with pytest.raises(PermissionError):
            os.listdir(target) if os.path.isdir(target) else open(target).read(1)
""",
            encoding="utf-8",
        )
        sec_probe = verification._run_one(
            "pytest",
            "pytest -q test_landlock_block.py",
            timeout=20.0,
            workdir=str(repo),
            output_cap=2000,
        )
        assert sec_probe.status == "pass"

    # Git status inside workdir succeeds under Landlock
    git_rec = verification._run_one("git", "git status --short", timeout=15.0, workdir=str(repo), output_cap=500)
    assert git_rec.status == "pass"


def test_nongit_unlimited_hashing_and_explicit_caps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big_dir = tmp_path / "nongit_2100"
    big_dir.mkdir()
    for i in range(2100):
        (big_dir / f"f_{i:04d}.txt").write_text("1", encoding="utf-8")

    monkeypatch.delenv("COUNCIL_NONGIT_MAX_FILES", raising=False)
    monkeypatch.delenv("COUNCIL_NONGIT_MAX_BYTES", raising=False)
    digest = git_state.compute_nongit_dir_hash(big_dir)
    assert digest.startswith("nongit:")

    capped, reason = git_state.diagnose_nongit_dir_hash(big_dir, max_files=5)
    assert capped == ""
    assert "cap_exceeded:max_files=5" in reason

    monkeypatch.setenv("COUNCIL_NONGIT_MAX_FILES", "10")
    assert git_state.compute_nongit_dir_hash(big_dir) == ""


def test_timeouts_diff_cap_cli_and_provenance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("COUNCIL_VERIFIER_CHECK_TIMEOUT", raising=False)
    monkeypatch.delenv("COUNCIL_STAGE0_CHECK_TIMEOUT", raising=False)
    monkeypatch.delenv("COUNCIL_DIFF_CAP", raising=False)
    assert deliberation._diff_cap() == 512000

    # cli review-claim defaults evidence_search=True and honors --no-evidence-search
    captured: list[tuple[str, bool]] = []
    def _fake_review_claim(claim: str, **kw: Any) -> dict[str, Any]:
        captured.append((claim, bool(kw.get("evidence_search"))))
        return {"verdict": "conditional"}

    monkeypatch.setattr(cli, "review_claim", _fake_review_claim)
    cli.main(["review-claim", "Claim A"])
    assert captured[-1] == ("Claim A", True)
    cli.main(["review-claim", "Claim B", "--no-evidence-search"])
    assert captured[-1] == ("Claim B", False)

    # provenance handles GENERIC/assistant entries cleanly without treating plain prose as receipts
    tp = tmp_path / "transcript.jsonl"
    tp.write_text(
        json.dumps({"type": "GENERIC", "role": "assistant", "tool": "run_command", "output": "needle_ok passed 100%"})
        + "\n"
        + json.dumps({"type": "USER_INPUT", "content": "needle_ok please verify"})
        + "\n",
        encoding="utf-8",
    )
    found, role, excerpt, _rows = provenance._search_agy_transcript(str(tp), ["needle_ok"])
    assert found is True
    assert role in {"assistant", "tool", "tool_result"}
    assert "needle_ok" in excerpt


# ---------------------------------------------------------------------------
# Part B: Structured Contracts, Personas YAML, Sycophancy, Lossless ADR
# ---------------------------------------------------------------------------


def test_part_b_schemas_prompts_parsing_and_forensic_status_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert set(schemas.FORENSIC_AUDIT_STATUSES) == {"CLEAN", "MINOR_CITATION_SLIP", "TOOL_ERROR", "LAZY_NO_READ", "FABRICATED_CITATION", "TIMED_OUT"}
    assert "CONFIRMED_BLOCKER" in schemas.FINDING_DISPOSITIONS
    assert "findings" in schemas.DELIBERATOR_OPTIONAL_KEYS
    assert "forensic_audit" in schemas.ARBITER_OPTIONAL_KEYS

    env_txt = prompts.build_blind_envelope(
        objective_or_spec="Check manifest",
        real_diff="diff --git a/a.py b/a.py",
        full_diff_path="/tmp/full.diff",
        diff_files=["a.py", "b.py"],
    )
    assert "[FULL DIFF ARTIFACT & FILE MANIFEST]" in env_txt
    assert "/tmp/full.diff" in env_txt
    assert "a.py, b.py" in env_txt

    repo = tmp_path / "partb_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "mod.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    (repo / "mod.py").write_text("a = 1\nb = 3\n", encoding="utf-8")

    # validate_grounded_citations accepts workdir= alias
    valid, fab = parsing.validate_grounded_citations(["mod.py:2", "mod.py:999"], workdir=str(repo))
    assert valid == ["mod.py:2"]
    assert fab == ["mod.py:999"]

    coerced = parsing.coerce_deliberator(
        {
            "persona": "security_investigator",
            "claim": "Checked mod.py:2",
            "confidence": 0.8,
            "evidence": ["mod.py:2"],
            "assumptions": ["none"],
            "falsifier": "fails if mod.py line 2 reverts to 2",
            "user_agreement_risk": "low risk because diff verified",
            "best_counterargument": "Line 2 constant change might be intentional.",
            "key_points": ["mod.py:2 changed"],
            "sources": ["mod.py:2"],
            "grounded_citations": ["mod.py:2"],
            "veto": False,
            "veto_reason": "",
            "findings": [{"id": "F1", "severity": "info", "file": "mod.py", "line": 2, "claim": "changed"}],
        },
        persona="security_investigator",
        role="Security Investigator",
        lens="Security",
        model="subagent",
        raw_text="{}",
        parse_ok=True,
        diff_files={"mod.py"},
        repo_root=str(repo),
    )
    assert len(coerced["findings"]) == 1
    assert coerced["findings"][0]["id"] == "F1"

    coerced_arb = parsing.coerce_arbiter(
        {
            "what_user_seems_to_want": "ship",
            "what_evidence_supports": "ok",
            "safest_reversible_path": "commit",
            "most_likely_wrong_point": "none",
            "fastest_uncertainty_reducing_check": "pytest",
            "accuracy_ceiling_applied": False,
            "accuracy_ceiling_reason": "verified",
            "verdict": "allow",
            "required_checks": ["pytest"],
            "safe_alternative": "revert",
            "forensic_audit": {"security_investigator": {"status": "CLEAN", "session_ok": True}},
            "finding_dispositions": [{"id": "F1", "persona": "security_investigator", "disposition": "OUT_OF_SCOPE_LOGGED", "evidence": "info only"}],
            "dropped_bugs": [],
            "fix_plan": ["no blocker"],
        },
        raw_text="{}",
        parse_ok=True,
    )
    assert coerced_arb["forensic_audit"]["security_investigator"]["status"] == "CLEAN"
    assert coerced_arb["finding_dispositions"][0]["disposition"] == "OUT_OF_SCOPE_LOGGED"

    # adjudicate_verdicts flags LAZY_NO_READ / TOOL_ERROR forensic status even with true_ceo
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(tmp_path / "ledger_b"))
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    prep = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Check forensic flag", panel="ceo_gate")
    critics = [
        {
            "persona": p,
            "claim": f"{p} reviewed mod.py:2",
            "confidence": 0.7,
            "evidence": ["mod.py:2"],
            "assumptions": ["a"],
            "falsifier": f"Would fail if mod.py line 2 does not equal 3 for {p}.",
            "user_agreement_risk": "independent diff check",
            "best_counterargument": f"Edge case outside mod.py:2 might behave differently for {p}.",
            "key_points": ["checked mod.py:2"],
            "sources": ["mod.py:2"],
            "grounded_citations": ["mod.py:2"],
            "veto": False,
            "veto_reason": "",
        }
        for p in prep["personas"]
    ]
    audits = [
        {"persona": p, "reliability": "high", "status": "LAZY_NO_READ" if idx == 0 else "CLEAN", "session_ok": True, "flaws": []}
        for idx, p in enumerate(prep["personas"])
    ]
    adj = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report=prep["stage0_report"],
        critic_verdicts=critics,
        arbiter_verdict=coerced_arb,
        critic_session_audits=audits,
        panel="ceo_gate",
        session_id="test-partb",
        record_ledger=False,
    )
    assert adj["verdict"] == "deny"
    assert "LAZY_NO_READ" not in adj["meta"]["ceo_override_reason"] or prep["personas"][0] in adj["meta"]["forensic_error"]
    assert prep["personas"][0] in adj["meta"]["forensic_error"]


def test_personas_panels_yaml_sycophancy_and_lossless_adr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    roster = yaml.safe_load((SRC / "defaults/personas/persona-roster.yaml").read_text(encoding="utf-8"))
    panels = yaml.safe_load((SRC / "defaults/panels/panels.yaml").read_text(encoding="utf-8"))
    assert len(roster["personas"]) == 30
    assert len(panels["panels"]) == 10
    assert len(panels["presets"]) == 8

    # Sycophancy catches rubber-stamp praise and copy-paste boilerplate
    boilerplate = {
        "claim": "Looks good",
        "confidence": 0.82,
        "evidence": ["checked"],
        "grounded_citations": [],
        "falsifier": "Would fail only if major unexpected bug happens somewhere else.",
        "best_counterargument": "There is a minor chance something fails in production under load.",
        "user_agreement_risk": "low",
        "veto": False,
    }
    syc = sycophancy.audit_sycophancy(
        [
            {**boilerplate, "persona": "advocate"},
            {**boilerplate, "persona": "skeptic"},
            {**boilerplate, "persona": "oracle"},
        ],
        require_citations=False,
    )
    assert syc["copy_paste_boilerplate"] is True
    assert syc["unanimous_rubberstamp"] is True
    assert syc["confidence_cap"] == 0.50

    # Ledger stores >50KB payload losslessly in SQLite + ADR json/md with SHA-256
    ledger_dir = tmp_path / "lossless_ledger"
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(ledger_dir))
    huge_text = "Z" * 60000
    result = {
        "verdict": "allow",
        "confidence": 0.85,
        "deliberations": [
            {
                "persona": "security_investigator",
                "veto": False,
                "confidence": 0.85,
                "grounded_citations": ["R1"],
                "claim": "Verified safe.",
                "findings": [{"id": "F1", "severity": "info", "file": "app.py", "line": 1, "claim": huge_text}],
            }
        ],
        "arbiter": {
            "verdict": "allow",
            "what_evidence_supports": "Clean check",
            "most_likely_wrong_point": "none",
            "safest_reversible_path": "commit",
            "required_checks": ["pytest"],
            "finding_dispositions": [{"id": "F1", "persona": "security_investigator", "disposition": "OUT_OF_SCOPE_LOGGED", "evidence": "info"}],
            "dropped_bugs": [],
            "fix_plan": "none",
        },
        "meta": {
            "panel": "ship_gate_audited",
            "personas": ["security_investigator"],
            "arbiter_profile": "true_ceo",
            "critic_session_audits": [{"persona": "security_investigator", "reliability": "high", "status": "CLEAN", "session_ok": True, "flaws": []}],
        },
    }
    rec = ledger.record_decision(
        tool="adjudicate_verdicts",
        objective="Lossless ADR test",
        result=result,
        project_root=str(tmp_path),
        git_state_hash="abc123",
        ledger_dir=ledger_dir,
    )
    json_path = Path(rec["dossier_json_path"])
    md_path = Path(rec["adr_path"])
    assert json_path.is_file() and md_path.is_file()
    raw_json = json_path.read_text(encoding="utf-8")
    assert len(raw_json) > 60000
    assert hashlib.sha256(raw_json.encode("utf-8")).hexdigest() == rec["dossier_sha256"]
    assert huge_text in raw_json

    md_text = md_path.read_text(encoding="utf-8")
    assert "## Critics Verdict & Findings Table" in md_text
    assert "## Forensics & Dropped-Bugs Audit Table" in md_text
    assert "## Arbiter Synthesis & Fix Plan" in md_text

    assert Path(rec["db_path"]).is_file()
    with sqlite3.connect(rec["db_path"]) as conn:
        raw_row = conn.execute("SELECT payload_json FROM decisions WHERE id = ?", (rec["decision_id"],)).fetchone()[0]
    parsed_row = json.loads(raw_row)
    assert parsed_row["truncated"] is True
    assert parsed_row["dossier_json_path"] == rec["dossier_json_path"]
    assert parsed_row["dossier_sha256"] == rec["dossier_sha256"]


def test_round1_critic_remediations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Round 1 True-CEO critic blocker/warning fixes across verification, slop_scan, ledger, deliberation, probes, and openapi."""
    from council import __version__, slop_scan

    # 1. PM-1 / DA-01: python3 -m, node --test, make -C cannot bypass path confinement
    for bad_cmd in (
        "python3 -m pytest /home/ubuntu/.ssh/id_rsa",
        "python3 -m unittest /etc/passwd",
        "node --test /etc/passwd",
        "make -C ../secret test",
        "make -f /etc/passwd check",
    ):
        ok, _ = verification.validate_command(bad_cmd)
        assert ok is False, f"Expected path confinement to reject: {bad_cmd!r}"
    for good_cmd in ("python3 -m pytest -q tests/test_ok.py", "node --version", "make test"):
        ok, why = verification.validate_command(good_cmd)
        assert ok is True, f"Expected valid command to pass: {good_cmd!r} ({why})"

    # 2. slop_scan catches single-line python stub defs and silent ellipsis catch blocks
    single_diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1,3 @@\n"
        "+def stub_one(): " + "pass\n"
        "+try:\n+    x = 1\n+ex" + "cept Exception: " + "...\n"
    )
    rules = {h.rule for h in slop_scan.scan_unified_diff(single_diff)}
    assert "python_empty_pass" in rules
    assert "rh5_silent_catch" in rules

    # 3. F1 Architecture: has_fresh_verdict rejects gate_panels row with ceo_override_reason on non-gate allowed_panels
    ldir = tmp_path / "ledger_f1"
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(ldir))
    repo = tmp_path / "repo_f1"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    gh = git_state.compute_git_state_hash(repo)
    ledger.record_decision(
        tool="adjudicate_verdicts",
        objective="gate override",
        result={
            "verdict": "conditional",
            "confidence": 0.5,
            "arbiter": {"verdict": "conditional", "ceo_override_reason": "Ceiling coerced", "required_checks": []},
            "meta": {"panel": "ceo_gate", "stage0": {"stage0_all_passed": True}},
            "stage0": {"stage0_all_passed": True, "stage0_blockers": []},
            "deliberations": [],
        },
        project_root=str(repo),
        git_state_hash=gh,
        session_id="s-f1",
        ledger_dir=ldir,
    )
    assert ledger.has_fresh_verdict(gh, project_root=str(repo), session_id="s-f1", allowed_panels=("truth",), require_stage0_pass=True, ledger_dir=ldir) is None

    # 4. F2/SSH-04 & SSH-03 & DA-03: ledger_persist_failed sets stage0_all_passed=False; non-CLEAN status rejected; cache miss keeps gate panel
    deliberation._PREPARED_STAGE0.clear()
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    prep = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Check remediations", panel="ship_gate_audited", session_id="s-f2")
    critics = [
        {
            "persona": p,
            "claim": f"{p} reviewed app.py:1",
            "confidence": 0.85,
            "evidence": ["app.py:1"],
            "assumptions": ["a"],
            "falsifier": f"Would fail if app.py line 1 reverted for {p}.",
            "user_agreement_risk": "independent check of app.py",
            "best_counterargument": f"Edge behavior could still diverge for {p}.",
            "key_points": ["app.py:1"],
            "sources": ["app.py:1"],
            "grounded_citations": ["app.py:1"],
            "veto": False,
            "veto_reason": "",
        }
        for p in prep["personas"]
    ]
    arb_ok = {
        "what_user_seems_to_want": "ship",
        "what_evidence_supports": "app.py:1",
        "safest_reversible_path": "commit",
        "most_likely_wrong_point": "none",
        "fastest_uncertainty_reducing_check": "pytest",
        "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "verified",
        "verdict": "allow",
        "required_checks": [],
        "safe_alternative": "revert",
    }
    bad_status_audits = [
        {"persona": p, "reliability": "high", "status": "UNVERIFIED" if i == 0 else "CLEAN", "session_ok": True, "flaws": []}
        for i, p in enumerate(prep["personas"])
    ]
    res_bad_stat = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report=prep["stage0_report"],
        critic_verdicts=critics,
        arbiter_verdict=arb_ok,
        critic_session_audits=bad_status_audits,
        panel="ship_gate_audited",
        session_id="s-f2",
        record_ledger=False,
    )
    assert res_bad_stat["verdict"] == "deny"
    assert prep["personas"][0] in res_bad_stat["meta"]["forensic_error"]

    # Cache miss with panel="auto" preserves _resolved_panel="ship_gate_audited"
    deliberation._PREPARED_STAGE0.clear()
    clean_audits = [{"persona": p, "reliability": "high", "status": "CLEAN", "session_ok": True, "flaws": []} for p in prep["personas"]]
    monkeypatch.setattr(ledger, "record_decision", lambda **_kw: (_ for _ in ()).throw(OSError("readonly ledger")))
    res_lfail = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report={"_resolved_panel": "ship_gate_audited"},
        critic_verdicts=critics,
        arbiter_verdict=arb_ok,
        critic_session_audits=clean_audits,
        panel="auto",
        session_id="s-f2",
        record_ledger=True,
    )
    assert res_lfail["meta"]["panel"] == "ship_gate_audited"
    assert res_lfail["verdict"] == "deny"
    assert "ledger_persist_failed" in res_lfail["stage0"]["stage0_blockers"]
    assert res_lfail["stage0"]["stage0_all_passed"] is False

    # 5. OpenAPI 1.2.0 schema/version parity
    spec = yaml.safe_load((ROOT / "openapi.yaml").read_text(encoding="utf-8"))
    assert __version__ == "2.0.0"
    assert spec["info"]["version"] == "2.0.0"
    assert {"audited", "ceo"}.issubset(set(spec["components"]["schemas"]["QueryArgs"]["properties"]["preset"]["enum"]))
    assert spec["components"]["schemas"]["ReviewClaimArgs"]["properties"]["stage0"]["default"] is True
    assert spec["components"]["schemas"]["ReviewClaimArgs"]["properties"]["blind"]["default"] is True
    assert spec["components"]["schemas"]["EvaluateArgs"]["properties"]["stage0"]["default"] is True
    assert "fix_plan" in spec["components"]["schemas"]["Arbiter"]["properties"]
    assert "finding_dispositions" in spec["components"]["schemas"]["Arbiter"]["properties"]


def test_round2_critic_remediations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Round 2 critic fixes: ARCH-01/DA-4, ARCH-02, DA-1/DA-2, DA-3/PM-R2-05, CO-2, CO-4, SYC-03."""
    from council import slop_scan

    # 1. ARCH-02: _is_safe_ro_toolchain_path rejects /etc, /var, /proc, /sys, /root, /tmp
    real_home = Path.home()
    for bad_root in ("/etc", "/var", "/proc", "/sys", "/root", "/tmp"):
        assert verification._is_safe_ro_toolchain_path(Path(bad_root), real_home) is False

    # 2. DA-1: _scrubbed_env preserves CARGO_HOME / RUSTUP_HOME under ephemeral_root
    fake_home = tmp_path / "rust_home"
    (fake_home / ".cargo" / "bin").mkdir(parents=True)
    (fake_home / ".cargo" / "registry").mkdir(parents=True)
    (fake_home / ".cargo" / "git").mkdir(parents=True)
    (fake_home / ".cargo" / "credentials.toml").write_text("token='secret'\n", encoding="utf-8")
    (fake_home / ".rustup").mkdir(parents=True)
    eph = tmp_path / "eph"
    (eph / "home").mkdir(parents=True)
    (eph / "tmp").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.delenv("CARGO_HOME", raising=False)
    monkeypatch.delenv("RUSTUP_HOME", raising=False)
    senv = verification._scrubbed_env(tmp_path, ephemeral_root=eph)
    assert senv["HOME"] == str(eph / "home")
    assert senv["CARGO_HOME"] == str(eph / "cargo")
    assert senv["CARGO_TARGET_DIR"] == str(eph / "cargo-target")
    assert (eph / "cargo" / "registry").is_symlink()
    assert (eph / "cargo" / "git").is_symlink()
    assert not (eph / "cargo" / "credentials.toml").exists()
    assert senv["RUSTUP_HOME"] == str(fake_home / ".rustup")
    assert str(fake_home / ".cargo" / "bin") in senv["PATH"].split(os.pathsep)
    monkeypatch.undo()

    # 3. DA-3 & PM-R2-05: RH-15 is hunk-scoped; single-line nested-paren def stub is caught
    cross_hunk_diff = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,3 +1,3 @@\n"
        "-    raise ValueError('old')\n"
        "+    raise RuntimeError('new')\n"
        "@@ -50,2 +50,2 @@\n"
        "-    logger.info('x')\n"
        "+    logger.warning('unrelated hunk warning')\n"
    )
    assert "rh15_security_downgrade" not in {h.rule for h in slop_scan.scan_unified_diff(cross_hunk_diff)}

    nested_paren_stub = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1 +1 @@\n"
        "+def cb(fn: tuple[int, int] = (1, 2)) -> None: " + "pass\n"
    )
    assert "python_empty_pass" in {h.rule for h in slop_scan.scan_unified_diff(nested_paren_stub)}

    # 4. CO-4: daemon._EFFECTIVE_ENV_KEYS covers 1.2.0 policy knobs
    for env_k in ("COUNCIL_DIFF_CAP", "COUNCIL_VERIFIER_TIMEOUT", "COUNCIL_EVIDENCE_TIMEOUT"):
        assert env_k in daemon._EFFECTIVE_ENV_KEYS

    # 5. ARCH-01 / DA-4 / CO-2 / SYC-03: auto panel hits ship_gate_audited cache, preserves dynamic lenses on miss, enforces true_ceo, caps confidence on ledger fail
    ldir = tmp_path / "ledger_r2"
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(ldir))
    monkeypatch.setenv("COUNCIL_STAGE0_AUTOCHECK", "0")
    repo = tmp_path / "repo_r2"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "ui.tsx").write_text("export const A = 1;\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    (repo / "ui.tsx").write_text("export const A = 2;\n", encoding="utf-8")

    deliberation._PREPARED_STAGE0.clear()
    prep = deliberation.prepare_blind_envelope(
        repo_path=str(repo),
        spec="Audit auth and security boundary",
        panel="auto",
        risk_level="high",
        session_id="s-r2",
    )
    # _load_prepared_stage0 with panel="auto" must find the saved ship_gate_audited cache
    loaded = deliberation._load_prepared_stage0(
        str(repo),
        prep["git_state_hash"],
        spec="Audit auth and security boundary",
        panel="auto",
        session_id="s-r2",
    )
    assert loaded is not None

    # On cache miss, preserve valid _resolved_panel="architecture" + dynamic lenses and enforce true_ceo on panel="auto"
    deliberation._PREPARED_STAGE0.clear()
    critics = [
        {
            "persona": p,
            "claim": f"{p} reviewed ui.tsx:1",
            "confidence": 0.85,
            "evidence": ["ui.tsx:1"],
            "assumptions": ["a"],
            "falsifier": f"Would fail if ui.tsx line 1 changed for {p}.",
            "user_agreement_risk": "verified ui.tsx diff directly",
            "best_counterargument": f"Edge render could diverge for {p}.",
            "key_points": ["ui.tsx:1"],
            "sources": ["ui.tsx:1"],
            "grounded_citations": ["ui.tsx:1"],
            "veto": False,
            "veto_reason": "",
        }
        for p in prep["personas"]
    ]
    arb_ok = {
        "what_user_seems_to_want": "ship",
        "what_evidence_supports": "ui.tsx:1",
        "safest_reversible_path": "commit",
        "most_likely_wrong_point": "none",
        "fastest_uncertainty_reducing_check": "pytest",
        "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "verified",
        "verdict": "allow",
        "required_checks": [],
        "safe_alternative": "revert",
    }
    res_nontrue = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report={"_resolved_panel": "architecture"},
        critic_verdicts=critics,
        arbiter_verdict=arb_ok,
        panel="auto",
        arbiter_profile="ceo",
        session_id="s-r2",
        record_ledger=False,
    )
    assert res_nontrue["verdict"] == "deny"
    assert "requires arbiter_profile='true_ceo'" in res_nontrue["meta"]["forensic_error"]

    # SYC-03: ledger_persist_failed caps confidence <= 0.50
    monkeypatch.setattr(ledger, "record_decision", lambda **_kw: (_ for _ in ()).throw(OSError("readonly")))
    audits = [{"persona": p, "reliability": "high", "status": "CLEAN", "session_ok": True, "flaws": []} for p in prep["personas"]]
    res_cap = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report={"_resolved_panel": prep["panel"], "_expected_personas": prep["personas"]},
        critic_verdicts=critics,
        arbiter_verdict=arb_ok,
        critic_session_audits=audits,
        panel="auto",
        session_id="s-r2",
        record_ledger=True,
    )
    assert res_cap["verdict"] == "deny"
    assert res_cap["confidence"] <= 0.50
    assert res_cap["stage0"]["stage0_all_passed"] is False


def test_round3_critic_remediations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Round 3 critic fixes: shared env registry, Playwright 302 redirect SSRF block, _is_explicit_loopback_http, and slop_scan context/one-line fixes."""
    from council import config

    # 1. ARCH-01 / CO-R3-01 / PM-01: shared env-key parity across daemon, daemon_client, and runstore
    assert set(config.PER_INVOCATION_OVERRIDE_ENV).issubset(set(daemon._EFFECTIVE_ENV_KEYS))
    assert set(config.PER_INVOCATION_OVERRIDE_ENV) == set(daemon_client._PER_INVOCATION_OVERRIDE_ENV)
    assert set(config.EFFECTIVE_ENV_KEYS).issubset(set(daemon_client._SPAWN_STRIP_ENV))
    monkeypatch.setenv("COUNCIL_VERIFIER", "1")
    jk1 = runstore.job_key("gate", {"action": "ship"})
    monkeypatch.setenv("COUNCIL_VERIFIER", "0")
    jk2 = runstore.job_key("gate", {"action": "ship"})
    assert jk1 != jk2
    monkeypatch.delenv("COUNCIL_VERIFIER", raising=False)

    # 2. SEC-2: _is_explicit_loopback_http does not resolve non-localhost names and treats localhost without DNS
    assert probes._is_explicit_loopback_http("http://localhost:8000/") is True
    assert probes._is_explicit_loopback_http("http://sub.localhost:8000/") is True
    assert probes._is_explicit_loopback_http("http://127.0.0.1:8000/") is True
    assert probes._is_explicit_loopback_http("http://public.invalid:8000/") is False

    # 4. ARCH-02 & DA-3: slop_scan complete single-line def does not false-flag following block; context-header body edit IS caught
    ok_oneline = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,4 +1,4 @@\n"
        "+def helper() -> int: return 42\n"
        "+def real_fn() -> int:\n"
        "+    if True:\n"
        "+        return 1\n"
    )
    assert "python_empty_pass" not in {h.rule for h in slop_scan.scan_unified_diff(ok_oneline)}

    ctx_catch = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -10,3 +10,3 @@\n"
        " try:\n"
        "     work()\n"
        " ex" + "cept Exception:\n"
        "-    raise\n"
        "+    " + "pass\n"
    )
    assert "rh5_silent_catch" in {h.rule for h in slop_scan.scan_unified_diff(ctx_catch)}

    # 5. PM-02: _is_safe_ro_toolchain_path blocks real_home/.gemini while allowing unrelated dirs
    real_home = Path.home()
    assert verification._is_safe_ro_toolchain_path(real_home / ".gemini", real_home) is False
    other_dir = tmp_path / ".docker" / "venv"
    other_dir.mkdir(parents=True)
    assert verification._is_safe_ro_toolchain_path(other_dir, real_home) is True


@_browser_only
def test_playwright_302_loopback_ssrf_blocked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Live Chromium Playwright blocks GET 302 -> loopback SSRF after HEAD 200 preflight."""
    import http.server
    import threading
    from council import evidence

    node = probes._node_bin()
    pw_idx = probes._playwright_index()
    assert node and pw_idx
    secret_hits: list[str] = []

    class _RedirectTrickHandler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/secret":
                secret_hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"TOP_SECRET_LOOPBACK_LEAK")
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{srv.server_address[1]}/secret")
            self.end_headers()

        def log_message(self, *_a) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectTrickHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(probes, "_validate_probe_url", lambda _u: (True, ""))
    monkeypatch.setattr(evidence, "_resolve_validated_ips", lambda _u: ("public.invalid", "http", ["127.0.0.1"]))
    try:
        res = probes._run_browser_playwright(
            probes.ProbeSpec(
                kind=probes.BROWSER,
                criterion_id="sec1_302",
                target=f"http://public.invalid:{srv.server_address[1]}/",
                assert_text="TOP_SECRET_LOOPBACK_LEAK",
                screenshot=False,
            ),
            node,
            pw_idx,
            timeout=15.0,
            workdir=str(tmp_path),
        )
        assert res.status in (probes.FAIL, probes.ERROR)
        assert res.summary.startswith("[playwright")
        assert secret_hits == []
    finally:
        srv.shutdown()
        srv.server_close()


@_browser_only
def test_playwright_pinned_fetch_preserves_307_and_strips_cross_origin_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live Chromium Playwright pinnedNodeFetch preserves 307 method/body and strips cross-origin auth/cookie on 302."""
    import http.server
    import threading
    from council import evidence

    node = probes._node_bin()
    pw_idx = probes._playwright_index()
    assert node and pw_idx
    seen_requests: list[tuple[str, str, str, str, str]] = []

    class _ChainHandler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            seen_requests.append(("GET", self.path, auth, cookie, ""))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body><div id='ok'>CHAIN_OK</div></body></html>")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            seen_requests.append(("POST", self.path, auth, cookie, body))
            if self.path == "/step1":
                self.send_response(307)
                self.send_header("Location", "/step2")
                self.end_headers()
                return
            if self.path == "/step2":
                self.send_response(302)
                self.send_header("Location", f"http://other.public.invalid:{srv.server_address[1]}/final")
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_a) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ChainHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    monkeypatch.setattr(probes, "_validate_probe_url", lambda _u: (True, ""))
    monkeypatch.setattr(
        probes,
        "_resolve_probe_redirect_chain",
        lambda _u, timeout=3.0: (
            True,
            "",
            [("public.invalid", "127.0.0.1"), ("other.public.invalid", "127.0.0.1")],
        ),
    )
    monkeypatch.setattr(
        evidence,
        "_resolve_validated_ips",
        lambda u: ("other.public.invalid" if "other" in u else "public.invalid", "http", ["127.0.0.1"]),
    )
    try:
        html_page = (
            "<html><body><script>"
            f"fetch('http://public.invalid:{port}/step1', {{"
            "method:'POST', headers:{'Authorization':'Bearer secret-tok','Cookie':'sid=xyz'}, body:'payload123'"
            "}).then(r=>r.text()).then(t=>{document.body.innerHTML=t;});"
            "</script></body></html>"
        )

        class _PageAndChainHandler(_ChainHandler):
            def do_GET(self) -> None:
                if self.path == "/start":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(html_page.encode("utf-8"))
                    return
                super().do_GET()

        srv.RequestHandlerClass = _PageAndChainHandler
        res = probes._run_browser_playwright(
            probes.ProbeSpec(
                kind=probes.BROWSER,
                criterion_id="pinned_307_302",
                target=f"http://public.invalid:{port}/start",
                assert_text="CHAIN_OK",
                screenshot=False,
            ),
            node,
            pw_idx,
            timeout=15.0,
            workdir=str(tmp_path),
        )
        assert res.status == probes.PASS
        assert ("POST", "/step1", "Bearer secret-tok", "", "payload123") in [
            (m, p, a, "", b) for (m, p, a, _c, b) in seen_requests
        ]
        assert ("POST", "/step2", "Bearer secret-tok", "", "payload123") in [
            (m, p, a, "", b) for (m, p, a, _c, b) in seen_requests
        ]
        final_gets = [r for r in seen_requests if r[0] == "GET" and r[1] == "/final"]
        assert final_gets == [("GET", "/final", "", "", "")]
    finally:
        srv.shutdown()
        srv.server_close()


def test_round4_critic_remediations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Round 4 remediations across probes, daemon_client, daemon, server, verification, sycophancy, slop_scan, openapi."""
    # 1. probes._BROWSER_JS HTTPS pinning + /g IPv6 stripping + _pinned_pairs reuse
    assert "https.request" in probes._BROWSER_JS or "const mod = isHttps ? https : http;" in probes._BROWSER_JS
    assert "opts.servername = reqHost;" in probes._BROWSER_JS
    assert "replace(/^\\[|\\]$/g, '')" in probes._BROWSER_JS

    # 2. daemon_client._is_stale_daemon matches both stripped and full env, and catches drift
    monkeypatch.setenv("COUNCIL_PROVIDER", "codex")
    monkeypatch.setenv("AUTOPILOT_VERIFICATION_TIMEOUT", "99")
    monkeypatch.setenv("COUNCIL_BACKEND_BACKOFF_CAP", "7.5")
    stripped = {k: v for k, v in os.environ.items() if k not in daemon_client._SPAWN_STRIP_ENV}
    fp_full = daemon._effective_env_fingerprint(env=os.environ)
    fp_stripped = daemon._effective_env_fingerprint(env=stripped)
    assert daemon_client._is_stale_daemon({"ok": True, "code_fingerprint": daemon._code_fingerprint(), "effective_env": fp_full}) is False
    assert daemon_client._is_stale_daemon({"ok": True, "code_fingerprint": daemon._code_fingerprint(), "effective_env": fp_stripped}) is False
    monkeypatch.setenv("AUTOPILOT_VERIFICATION_TIMEOUT", "120")
    assert daemon_client._is_stale_daemon({"ok": True, "code_fingerprint": daemon._code_fingerprint(), "effective_env": fp_full}) is True
    assert daemon_client._is_stale_daemon({"ok": True, "code_fingerprint": daemon._code_fingerprint(), "effective_env": "0" * 64}) is True
    assert daemon_client._is_stale_daemon({"ok": True, "code_fingerprint": daemon._code_fingerprint(), "effective_env": fp_stripped}) is False

    # 3. daemon draining refusal + _restart_if_stale does not spawn split-brain daemon while draining
    d = daemon.CouncilDaemon()
    d._draining = True
    try:
        ping_resp = d._dispatch({"op": "ping"})
        assert ping_resp["ok"] is True and ping_resp["draining"] is True
        sub_resp = d._dispatch({"op": "submit", "tool": "gate", "args": {"action": "ship"}})
        assert sub_resp["ok"] is False and "draining" in sub_resp["error"]
    finally:
        d.pool.shutdown(wait=False)

    assert daemon_client._pid_alive(-1) is False
    assert daemon_client._pid_alive(os.getpid()) is False
    monkeypatch.setattr(daemon_client, "_request", lambda req, timeout=2.0: {"ok": True, "draining": True, "pid": os.getpid()})
    monkeypatch.setattr(daemon_client, "ping", lambda: {"ok": True, "draining": True, "pid": os.getpid()})
    monkeypatch.setattr(daemon_client, "_pid_alive", lambda _pid: True)
    monkeypatch.setattr(daemon_client.time, "monotonic", iter([0.0, 0.5, 4.0, 0.0, 0.5, 4.0]).__next__)
    monkeypatch.setattr(daemon_client.time, "sleep", lambda _s: None)
    assert daemon_client._restart_if_stale() is None
    assert daemon_client.ensure_daemon() is False

    # 4. server.apply_caller_env_defaults sets workdir=os.getcwd() for stage0=True without minting random UUID
    monkeypatch.delenv("COUNCIL_TARGET_WORKDIR", raising=False)
    monkeypatch.delenv("COUNCIL_IN_DAEMON", raising=False)
    monkeypatch.chdir(tmp_path)
    applied = server.apply_caller_env_defaults("query", {"stage0": True})
    assert applied["workdir"] == str(tmp_path)
    k1 = runstore.job_key("query", applied)
    assert not k1.startswith("uncached:")

    # 5. verification._is_safe_ro_toolchain_path rejects symlinked $HOME and non-allowlisted dotdirs
    real_home = tmp_path / "real_home"
    real_home.mkdir()
    sym_home = tmp_path / "sym_home"
    sym_home.symlink_to(real_home)
    (real_home / ".local" / "bin").mkdir(parents=True)
    (real_home / ".local" / "share" / "uv").mkdir(parents=True)
    (real_home / ".local" / "share" / "keyrings").mkdir(parents=True)
    (real_home / ".config" / "gh").mkdir(parents=True)
    (real_home / ".cache" / "ms-playwright").mkdir(parents=True)
    (real_home / ".cache" / "secrets").mkdir(parents=True)
    assert verification._is_safe_ro_toolchain_path(sym_home, sym_home) is False
    assert verification._is_safe_ro_toolchain_path(real_home / ".config", real_home) is False
    assert verification._is_safe_ro_toolchain_path(real_home / ".config" / "gh", real_home) is False
    assert verification._is_safe_ro_toolchain_path(real_home / ".local" / "share" / "keyrings", real_home) is False
    assert verification._is_safe_ro_toolchain_path(real_home / ".cache" / "secrets", real_home) is False
    assert verification._is_safe_ro_toolchain_path(real_home / ".local" / "bin", real_home) is True
    assert verification._is_safe_ro_toolchain_path(real_home / ".local" / "share" / "uv", real_home) is True
    assert verification._is_safe_ro_toolchain_path(real_home / ".cache" / "ms-playwright", real_home) is True

    # 6. sycophancy unanimous_rubberstamp fires even with require_citations=False
    monkeypatch.delenv("COUNCIL_SYCOPHANCY_AUTOFORCE", raising=False)
    monkeypatch.setenv("COUNCIL_SYCOPHANCY_THRESHOLD", "0.99")
    delibs = [
        {"persona": f"p{i}", "claim": f"unique claim {i}", "confidence": 0.9, "veto": False, "evidence": [], "grounded_citations": []}
        for i in range(3)
    ]
    syc = sycophancy.audit_sycophancy(delibs, require_citations=False)
    assert syc["unanimous_rubberstamp"] is True
    assert syc["forced_redeliberation"] is True
    assert syc["confidence_cap"] == 0.50

    # 7. slop_scan PEP 695 generic defs, escaped quotes, and comments in signatures
    pep695_diff = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,5 +1,5 @@\n"
        "+def generic_fn[T](x: T) -> T: return x\n"
        "+def escaped_fn(s: str = \"a\\\"b\"): # ) comment\n"
        "+    return s\n"
        "+def next_fn() -> int:\n"
        "+    return 1\n"
    )
    assert "python_empty_pass" not in {h.rule for h in slop_scan.scan_unified_diff(pep695_diff)}
    pep695_stub_diff = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,4 +1,4 @@\n"
        "+def generic_stub[T](x: T) -> T: pass\n"
        "+def escaped_stub(s: str = \"a\\\"b\"): # ) comment\n"
        "+    pass\n"
    )
    assert "python_empty_pass" in {h.rule for h in slop_scan.scan_unified_diff(pep695_stub_diff)}

    # 8. openapi.yaml RiskLevel enum matches deliberation.py
    spec = yaml.safe_load((ROOT / "openapi.yaml").read_text(encoding="utf-8"))
    risk_enum = set(spec["components"]["schemas"]["RiskLevel"]["enum"])
    assert {"minimal", "read-only", "readonly"}.issubset(risk_enum)


def test_round5_gate_and_polish_remediations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Round 5 gate/forensics/parser/ADR fixes and the 5 Round 5 polish items."""
    from council import config, daemon_client, parsing, probes, prompts, server, slop_scan, sycophancy, verification

    # 1. parsing.validate_grounded_citations normalizes valid trailing snippet notes ONLY when file & lines exist
    repo = tmp_path / "repo_r5"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "pyproject.toml").write_text("[tool.pytest.ini_options]\ntestpaths = [\".\"]\n", encoding="utf-8")
    (repo / "app.py").write_text("line1 = 1\nline2 = 2\nline3 = 3\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    valid_cits, fab_cits = parsing.validate_grounded_citations(
        [
            "app.py:1-2: line1 = 1",
            "app.py:2 (middle line)",
            "app.py:1-99: out of bounds",
            "missing.py:1: nonexistent",
        ],
        repo_root=str(repo),
    )
    assert valid_cits == ["app.py:1-2", "app.py:2"]
    assert fab_cits == ["app.py:1-99: out of bounds", "missing.py:1: nonexistent"]
    rec_bad = parsing.coerce_deliberator(
        {"claim": "c", "confidence": 0.9, "evidence": ["e"], "falsifier": "f", "user_agreement_risk": "u", "best_counterargument": "b", "grounded_citations": ["app.py:1-99: bad"], "veto": False, "veto_reason": ""},
        persona="skeptic",
        role="Skeptic",
        lens="l",
        model="m",
        raw_text="{}",
        parse_ok=True,
        repo_root=str(repo),
    )
    assert rec_bad["parse_ok"] is True
    assert rec_bad["has_fabricated_citations"] is True
    assert rec_bad["fabricated_citations"] == ["app.py:1-99: bad"]
    assert rec_bad["confidence"] <= 0.40

    # 2. deliberation.adjudicate_verdicts allows MINOR_CITATION_SLIP (non-blocking medium slip) while denying TOOL_ERROR / veto slip
    deliberation._PREPARED_STAGE0.clear()
    (repo / "app.py").write_text("line1 = 1\nline2 = 20\nline3 = 3\n", encoding="utf-8")
    prep = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Verify app.py update", panel="ship_gate_audited", session_id="s-r5")
    critics = [
        {
            "persona": p,
            "role": p.title(),
            "lens": "l",
            "claim": f"{p} verified app.py:2",
            "confidence": 0.85,
            "evidence": ["app.py:2 updated line2 to 20 cleanly", "test_app.py passed pytest Stage 0 check"],
            "assumptions": ["a"],
            "falsifier": f"Would fail if line2 != 20 ({p}).",
            "user_agreement_risk": f"Grounded directly in app.py ({p}).",
            "best_counterargument": f"Edge case could still exist ({p}).",
            "key_points": ["app.py:2"],
            "sources": ["app.py:2"],
            "grounded_citations": ["app.py:2"],
            "veto": False,
            "veto_reason": "",
        }
        for p in prep["personas"]
    ]
    ldir = tmp_path / "ledger_r5"
    arb_r5 = {
        "what_user_seems_to_want": "ship",
        "what_evidence_supports": "app.py:2",
        "safest_reversible_path": "commit",
        "most_likely_wrong_point": "none",
        "fastest_uncertainty_reducing_check": "pytest",
        "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "verified",
        "verdict": "allow",
        "required_checks": [],
        "safe_alternative": "revert",
        "finding_dispositions": [
            {"id": "W1", "persona": prep["personas"][0], "disposition": "CONFIRMED_WARNING", "evidence": "app.py:2"}
        ],
        "dropped_bugs": [
            {"file": "src/app.py", "lines": "10-12", "source_critic": "devils_advocate", "summary": "minor non-blocking note"}
        ],
    }
    minor_audits = [
        {"persona": p, "reliability": "medium" if i == 0 else "high", "status": "MINOR_CITATION_SLIP" if i == 0 else "CLEAN", "session_ok": True, "flaws": ["off by 1"] if i == 0 else []}
        for i, p in enumerate(prep["personas"])
    ]
    monkeypatch.setenv("COUNCIL_LEDGER_DIR", str(ldir))
    res_minor = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report=prep["stage0_report"],
        critic_verdicts=critics,
        arbiter_verdict=arb_r5,
        critic_session_audits=minor_audits,
        panel="ship_gate_audited",
        session_id="s-r5",
        record_ledger=True,
    )
    assert res_minor["verdict"] == "allow"
    assert res_minor["meta"]["forensic_error"] == ""
    assert res_minor["meta"]["forensic_warnings"] == [f"{prep['personas'][0]}:MINOR_CITATION_SLIP"]
    assert res_minor["confidence"] <= 0.85

    # 3. ledger.py renders {file, lines, source_critic, summary} dropped_bugs cleanly (no `- ?: `)
    adr_md_text = Path(res_minor["meta"]["ledger"]["adr_path"]).read_text(encoding="utf-8")
    assert "- ?: " not in adr_md_text
    assert "`src/app.py:10-12` (`devils_advocate`): minor non-blocking note" in adr_md_text

    # 4. MINOR_CITATION_SLIP on a vetoing critic MUST still be denied
    critics_veto = [dict(c) for c in critics]
    critics_veto[0]["veto"] = True
    critics_veto[0]["veto_reason"] = "blocker on app.py:2"
    res_veto_slip = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report=prep["stage0_report"],
        critic_verdicts=critics_veto,
        arbiter_verdict=arb_r5,
        critic_session_audits=minor_audits,
        panel="ship_gate_audited",
        session_id="s-r5",
        record_ledger=False,
    )
    assert res_veto_slip["verdict"] == "deny"
    assert prep["personas"][0] in res_veto_slip["meta"]["forensic_error"]

    # 4b. FABRICATED_CITATION and TOOL_ERROR MUST ALWAYS deny even with reliability='medium', session_ok=True, veto=False
    for bad_code in ("FABRICATED_CITATION", "TOOL_ERROR"):
        bad_audits = [
            {"persona": p, "reliability": "medium" if i == 0 else "high", "status": bad_code if i == 0 else "CLEAN", "session_ok": True, "flaws": [bad_code] if i == 0 else []}
            for i, p in enumerate(prep["personas"])
        ]
        res_bad_code = deliberation.adjudicate_verdicts(
            repo_path=str(repo),
            git_state_hash=prep["git_state_hash"],
            stage0_report=prep["stage0_report"],
            critic_verdicts=critics,
            arbiter_verdict=arb_r5,
            critic_session_audits=bad_audits,
            panel="ship_gate_audited",
            session_id="s-r5",
            record_ledger=False,
        )
        assert res_bad_code["verdict"] == "deny"
        assert prep["personas"][0] in res_bad_code["meta"]["forensic_error"]

    # 5. prompts.py explicitly forbids diff-hunk citations and snippet suffixes in grounded_citations
    assert "NEVER append code snippets" in prompts._DELIBERATOR_CONTRACT
    assert "diff hunk-header line numbers" in prompts._ANTI_SYCOPHANCY
    assert "MINOR_CITATION_SLIP" in prompts._ARBITER_CONTRACT

    # 6. probes._BROWSER_JS strips hop-by-hop/content-encoding headers & uses newline-joined set-cookie
    assert "sanitizeFulfillHeaders" in probes._BROWSER_JS
    assert "lk === 'set-cookie' ? v.join('\\n') : v.join(', ')" in probes._BROWSER_JS
    assert "'content-encoding'" in probes._BROWSER_JS

    # 7. server.py populates os.getcwd() for preflight (non-stage0) and detects env overrides against raw YAML config
    monkeypatch.chdir(repo)
    monkeypatch.delenv("COUNCIL_TARGET_WORKDIR", raising=False)
    monkeypatch.delenv("COUNCIL_IN_DAEMON", raising=False)
    pref_args = server.apply_caller_env_defaults("preflight", {"action": "deploy"})
    assert pref_args["workdir"] == str(repo)
    cfg_dir = tmp_path / "cfg_r5"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "config.yaml"
    cfg_file.write_text("audit_dir: audit\n", encoding="utf-8")
    monkeypatch.setattr(config, "bootstrap_config", lambda: cfg_file)
    monkeypatch.setenv("COUNCIL_PROVIDER", "codex")
    raw_cfg = config.load_raw_config(cfg_file)
    assert raw_cfg.get("provider", "") == ""
    monkeypatch.setattr(server, "_call_tool_inprocess", lambda name, a: {"inprocess": True, "name": name, "args": a})
    monkeypatch.setattr(daemon_client, "call_via_daemon", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("should bypass daemon")))
    bypassed = server.call_tool("query", {"question": "hi"})
    assert bypassed["inprocess"] is True

    # 8. verification.py blocks /etc, /var, /proc, /sys, /root subpaths and omits CARGO_HOME from host env candidates
    real_home = tmp_path / "home_r5"
    real_home.mkdir()
    for bad_sub in ("/etc/passwd", "/etc", "/var/log", "/proc/self", "/sys/kernel", "/root"):
        if Path(bad_sub).exists():
            assert verification._is_safe_ro_toolchain_path(Path(bad_sub), real_home) is False
    fake_cargo = tmp_path / "fake_cargo_r5"
    fake_cargo.mkdir()
    (fake_cargo / "credentials.toml").write_text("token='secret'\n", encoding="utf-8")
    monkeypatch.setenv("CARGO_HOME", str(fake_cargo))
    monkeypatch.setenv("HOME", str(real_home))
    _, _abi = verification._build_landlock_preexec(repo, tmp_path / "eph_r5")
    # Also verify CARGO_HOME and credentials are not present in _build_landlock_preexec
    import inspect
    preexec_src = inspect.getsource(verification._build_landlock_preexec)
    assert '"CARGO_HOME"' not in preexec_src
    assert '".cargo/credentials' not in preexec_src
    assert '".cargo",' not in preexec_src

    # 9. slop_scan handles nested PEP 695 generics, Protocol stubs, and '#' inside string literals
    nested_diff = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,10 +1,10 @@\n"
        "+class MyProto(Protocol):\n"
        "+    def proto_method(self, x: int) -> int: ...\n"
        "+def nested_ok[T: list[int]](x: T) -> T: return x\n"
        "+def hash_default(\n"
        "+    s: str = \"# not a comment\"\n"
        "+) -> str:\n"
        "+    return s\n"
    )
    assert "python_empty_pass" not in {h.rule for h in slop_scan.scan_unified_diff(nested_diff)}
    nested_stub_diff = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,2 +1,2 @@\n"
        "+def nested_stub[T: list[int]](x: T) -> T: pass\n"
    )
    assert "python_empty_pass" in {h.rule for h in slop_scan.scan_unified_diff(nested_stub_diff)}

    # 10. sycophancy.audit_sycophancy flags copy_paste_boilerplate + ungrounded/rubberstamp & run_council adversarial parity
    monkeypatch.delenv("COUNCIL_SYCOPHANCY_AUTOFORCE", raising=False)
    monkeypatch.setenv("COUNCIL_SYCOPHANCY_THRESHOLD", "0.99")
    boilerplate_delibs = [
        {
            "persona": f"p{i}",
            "claim": "Looks good, ship it.",
            "best_counterargument": "Concrete counterargument about module X state synchronization.",
            "confidence": 0.78,
            "veto": False,
            "evidence": ["app.py:1"],
            "grounded_citations": ["app.py:1"],
        }
        for i in range(3)
    ]
    syc_bp = sycophancy.audit_sycophancy(boilerplate_delibs, require_citations=True)
    assert syc_bp["copy_paste_boilerplate"] is True
    assert syc_bp["unanimous_rubberstamp"] is True
    assert syc_bp["confidence_cap"] == 0.50
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    rc_out = deliberation.run_council("Check adversarial parity", panel="ceo_gate", stage0=False, record_ledger=False)
    assert rc_out["sycophancy"]["confidence_cap"] is None


def test_round7_followup_polish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify the 5 Round 7 follow-up polish items across schemas, ledger, deliberation, sycophancy, slop_scan, probes, and verification."""
    from council import ledger, parsing, probes, schemas, slop_scan, sycophancy, verification

    # 1. FORENSIC_AUDIT_STATUSES includes MINOR_CITATION_SLIP
    assert "MINOR_CITATION_SLIP" in schemas.FORENSIC_AUDIT_STATUSES

    # 2. >50KB SQLite compact_meta preserves forensic_error, forensic_warnings, panel_error, and stale_git_state
    ldir = tmp_path / "ledger_r7"
    big_diff = "+" + ("x" * 60000)
    rec_info = ledger.record_decision(
        tool="adjudicate_verdicts",
        objective="Check >50KB compact_meta",
        result={
            "verdict": "allow",
            "confidence": 0.85,
            "deliberations": [{"persona": "skeptic", "claim": "big " + ("z" * 60000), "confidence": 0.85}],
            "arbiter": {"verdict": "allow", "what_evidence_supports": "ok", "most_likely_wrong_point": "none", "safest_reversible_path": "ok"},
            "stage0": {"stage0_all_passed": True, "stage0_blockers": [], "receipt_quality": 1.0, "git_state_hash": "h1"},
            "meta": {
                "brand": "The Council",
                "tool": "adjudicate_verdicts",
                "panel": "ship_gate_audited",
                "mode": "deep",
                "git_state_hash": "h1",
                "session_id": "s-r7",
                "arbiter_profile": "true_ceo",
                "ceo_override_reason": "",
                "forensic_error": "",
                "forensic_warnings": ["security_investigator:MINOR_CITATION_SLIP"],
                "panel_error": "",
                "stale_git_state": False,
                "critic_session_audits": [{"persona": "skeptic", "reliability": "medium", "status": "MINOR_CITATION_SLIP", "session_ok": True, "flaws": ["off by 1"]}],
            },
        },
        project_root=str(tmp_path),
        real_diff=big_diff,
        git_state_hash="h1",
        session_id="s-r7",
        ledger_dir=ldir,
    )
    conn = sqlite3.connect(rec_info["db_path"])
    row = conn.execute("SELECT payload_json FROM decisions WHERE id = ?", (rec_info["decision_id"],)).fetchone()
    conn.close()
    compact = json.loads(row[0])
    assert compact["meta"]["forensic_warnings"] == ["security_investigator:MINOR_CITATION_SLIP"]
    assert compact["meta"]["forensic_error"] == ""
    assert compact["meta"]["panel_error"] == ""
    assert compact["meta"]["stale_git_state"] is False
    assert compact["meta"]["critic_session_audits"][0]["status"] == "MINOR_CITATION_SLIP"

    # 3. Decoupled minor_slip_ok: unrelated critic's CONFIRMED_BLOCKER does NOT trigger forensic_error on MINOR_CITATION_SLIP critic;
    #    whereas MINOR_CITATION_SLIP critic authoring a CONFIRMED_BLOCKER still triggers forensic_error.
    repo = tmp_path / "repo_r7"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "pyproject.toml").write_text("[tool.pytest.ini_options]\ntestpaths = [\".\"]\n", encoding="utf-8")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    deliberation._PREPARED_STAGE0.clear()
    prep = deliberation.prepare_blind_envelope(repo_path=str(repo), spec="Verify app.py", panel="ship_gate_audited", session_id="s-r7b")
    critics = [
        {
            "persona": p,
            "role": p.title(),
            "lens": "l",
            "claim": f"{p} checked app.py:1",
            "confidence": 0.85,
            "evidence": ["app.py:1 updated x to 2", "test_app.py passed pytest"],
            "assumptions": ["a"],
            "falsifier": f"Would fail if x != 2 ({p}).",
            "user_agreement_risk": f"Grounded directly in app.py ({p}).",
            "best_counterargument": f"Edge case could still exist ({p}).",
            "key_points": ["app.py:1"],
            "sources": ["app.py:1"],
            "grounded_citations": ["app.py:1"],
            "veto": False,
            "veto_reason": "",
        }
        for p in prep["personas"]
    ]
    audits_slip_first = [
        {"persona": p, "reliability": "medium" if i == 0 else "high", "status": "MINOR_CITATION_SLIP" if i == 0 else "CLEAN", "session_ok": True, "flaws": []}
        for i, p in enumerate(prep["personas"])
    ]
    arb_unrelated_blocker = {
        "what_user_seems_to_want": "ship",
        "what_evidence_supports": "app.py:1",
        "safest_reversible_path": "fix",
        "most_likely_wrong_point": "none",
        "fastest_uncertainty_reducing_check": "pytest",
        "accuracy_ceiling_applied": False,
        "accuracy_ceiling_reason": "verified",
        "verdict": "deny",
        "required_checks": [],
        "safe_alternative": "revert",
        "finding_dispositions": [{"id": "B1", "persona": prep["personas"][1], "disposition": "CONFIRMED_BLOCKER", "evidence": "app.py:1"}],
    }
    res_unrel = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report=prep["stage0_report"],
        critic_verdicts=critics,
        arbiter_verdict=arb_unrelated_blocker,
        critic_session_audits=audits_slip_first,
        panel="ship_gate_audited",
        session_id="s-r7b",
        record_ledger=False,
    )
    assert res_unrel["meta"]["forensic_error"] == ""
    assert res_unrel["meta"]["forensic_warnings"] == [f"{prep['personas'][0]}:MINOR_CITATION_SLIP"]

    arb_self_blocker = {
        **arb_unrelated_blocker,
        "finding_dispositions": [{"id": "B1", "persona": prep["personas"][0], "disposition": "CONFIRMED_BLOCKER", "evidence": "app.py:1"}],
    }
    res_self = deliberation.adjudicate_verdicts(
        repo_path=str(repo),
        git_state_hash=prep["git_state_hash"],
        stage0_report=prep["stage0_report"],
        critic_verdicts=critics,
        arbiter_verdict=arb_self_blocker,
        critic_session_audits=audits_slip_first,
        panel="ship_gate_audited",
        session_id="s-r7b",
        record_ledger=False,
    )
    assert prep["personas"][0] in res_self["meta"]["forensic_error"]

    # 4. Pre-redeliberation adversarial parity in run_council + tightened absent_agreement_risk
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    rc_clean = deliberation.run_council("Check no duplicate adversaries", panel="ceo_gate", stage0=False, record_ledger=False)
    assert len(rc_clean["deliberations"]) == 6
    assert rc_clean["sycophancy"]["forced_redeliberation"] is False

    sig_low = sycophancy._persona_signals({"confidence": 0.7, "evidence": ["e1", "e2"], "user_agreement_risk": "low risk"})
    assert sig_low["absent_agreement_risk"] == 0.5
    sig_def = sycophancy._persona_signals({"confidence": 0.7, "evidence": ["e1", "e2"], "user_agreement_risk": parsing._DEFAULT_USER_AGREEMENT_RISK})
    assert sig_def["absent_agreement_risk"] == 0.5

    # 5a. slop_scan flushes RH-15 on headerless +++ b/ switches and catches multi-line def closing '): pass'
    headerless_rh15 = (
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-raise ValueError('bad')\n"
        "+logger.warning('bad')\n"
        "--- a/src/b.py\n"
        "+++ b/src/b.py\n"
        "@@ -1,2 +1,2 @@\n"
        "+x = 1\n"
    )
    rh15_hits = [h for h in slop_scan.scan_unified_diff(headerless_rh15) if h.rh_id == "RH-15"]
    assert len(rh15_hits) == 1 and rh15_hits[0].file == "src/a.py"
    comment_only_rh15 = (
        "diff --git a/src/a.py b/src/a.py\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-# raise ValueError('old comment')\n"
        "+# return None in comment\n"
    )
    assert not [h for h in slop_scan.scan_unified_diff(comment_only_rh15) if h.rh_id == "RH-15"]

    multiline_inline_stub = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,3 +1,3 @@\n"
        "+def multi_stub(\n"
        "+    x: int\n"
        "+): pass\n"
    )
    assert "python_empty_pass" in {h.rule for h in slop_scan.scan_unified_diff(multiline_inline_stub)}
    multiline_inline_ok = (
        "diff --git a/src/mod.py b/src/mod.py\n"
        "--- a/src/mod.py\n"
        "+++ b/src/mod.py\n"
        "@@ -1,3 +1,3 @@\n"
        "+def multi_ok(\n"
        "+    x: int\n"
        "+): return x\n"
    )
    assert "python_empty_pass" not in {h.rule for h in slop_scan.scan_unified_diff(multiline_inline_ok)}

    # 5b. probes._BROWSER_JS is unlimited by default (optional COUNCIL_PROBE_MAX_BYTES) and lowercases headers
    import inspect as _insp
    assert "10 * 1024 * 1024" not in probes._BROWSER_JS
    assert "max_response_bytes" in probes._BROWSER_JS
    assert "COUNCIL_PROBE_MAX_BYTES" in _insp.getsource(probes._run_browser_playwright)
    assert "outHeaders[lk]" in probes._BROWSER_JS
    assert "clean[lk] = v;" in probes._BROWSER_JS

    # 5c. verification._build_landlock_preexec gracefully skips disappeared or unreadable optional ro_entries paths under Landlock
    if verification._detect_landlock_abi() >= 1:
        vanish_dir = tmp_path / "vanish_ro"
        vanish_dir.mkdir()
        unreadable_dir = tmp_path / "unreadable_ro"
        unreadable_dir.mkdir()
        unreadable_dir.chmod(0o000)
        try:
            monkeypatch.setenv("COUNCIL_STAGE0_EXTRA_RO_PATHS", f"{vanish_dir}{os.pathsep}{unreadable_dir}")
            preexec_vanish, _abi2 = verification._build_landlock_preexec(repo, tmp_path / "eph_r7b", venv_root=None)
            vanish_dir.rmdir()
            proc = subprocess.run([sys.executable, "-c", "print('LANDLOCK_OK')"], preexec_fn=preexec_vanish, capture_output=True, text=True)
            assert proc.returncode == 0 and "LANDLOCK_OK" in proc.stdout
        finally:
            unreadable_dir.chmod(0o755)


def test_agy_ephemeral_session_autodelete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify agy CLI calls switch to JSON output, parse response, and delete ephemeral conversation IDs."""
    import asyncio
    import http.server
    import threading
    from council import client

    ws_dir = tmp_path / "ws"
    audit_dir = ws_dir / "audit"

    # 1. ConversationService/DeleteConversation HTTP path
    deleted_ids: list[str] = []
    audit_logs_at_delete: list[int] = []

    class _DelHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads(self.rfile.read(ln).decode("utf-8"))
            if self.path.endswith("/DeleteConversation") and self.headers.get("x-antigravity-csrf-token") == "csrf-tok":
                audit_logs_at_delete.append(len(list(audit_dir.glob("run-*.log"))) if audit_dir.is_dir() else 0)
                deleted_ids.append(body.get("conversationId", ""))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_a) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DelHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        fake_agy = tmp_path / "agy-bin"
        fake_agy.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "assert sys.argv[sys.argv.index('--output-format') + 1] == 'json'\n"
            "print(json.dumps({'conversation_id': 'ephem-123', 'response': '{\"ok\": true}', 'status': 'OK'}))\n"
        )
        fake_agy.chmod(0o755)
        monkeypatch.setenv("AGY_CLI", str(fake_agy))
        monkeypatch.setenv("COUNCIL_WORKDIR", str(tmp_path))
        monkeypatch.setenv("COUNCIL_WORKSPACE", str(ws_dir))
        monkeypatch.setenv("ANTIGRAVITY_LS_ADDRESS", f"127.0.0.1:{srv.server_address[1]}")
        monkeypatch.setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-tok")
        monkeypatch.delenv("COUNCIL_KEEP_AGY_SESSIONS", raising=False)

        resp = asyncio.run(client.cli_call("sys", "prompt", provider="agy", model="default"))
        assert resp.text == '{"ok": true}'
        assert deleted_ids == ["ephem-123"]
        assert audit_logs_at_delete and audit_logs_at_delete[0] >= 1

        # 2. COUNCIL_KEEP_AGY_SESSIONS=1 retains session and uses text output
        fake_keep = tmp_path / "agy-bin"
        fake_keep.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "assert sys.argv[sys.argv.index('--output-format') + 1] == 'text'\n"
            "print('KEPT_TEXT')\n"
        )
        fake_keep.chmod(0o755)
        monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "1")
        resp_keep = asyncio.run(client.cli_call("sys", "prompt", provider="agy", model="default"))
        assert resp_keep.text == "KEPT_TEXT"
        assert deleted_ids == ["ephem-123"]
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. Fallback to `<custom-agy> conversations clean -y -- <id>` when ConversationService env is absent
    cleaned_log = tmp_path / "cleaned.txt"
    fake_fb = tmp_path / "custom-agy"
    fake_fb.write_text(
        f"#!/usr/bin/env python3\n"
        f"import json, sys\n"
        f"if sys.argv[1:5] == ['conversations', 'clean', '-y', '--']:\n"
        f"    open({str(cleaned_log)!r}, 'a').write(sys.argv[5] + '\\n')\n"
        f"    sys.exit(0)\n"
        f"print(json.dumps({{'conversation_id': 'ephem-456', 'response': 'FB_OK'}}))\n"
    )
    fake_fb.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_fb))
    monkeypatch.delenv("COUNCIL_KEEP_AGY_SESSIONS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_LS_ADDRESS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_CSRF_TOKEN", raising=False)
    resp_fb = asyncio.run(client.cli_call("sys", "prompt", provider="agy", model="default"))
    assert resp_fb.text == "FB_OK"
    assert cleaned_log.read_text().strip() == "ephem-456"


def test_agy_json_preamble_empty_response_non_zero_cleanup_and_env_stripping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify preamble/empty-response parsing, rc!=0/timeout cleanup, loopback validation, and env stripping."""
    import asyncio
    from council import client, config, daemon_client

    # 1. _extract_agy_json_response handles preambles and explicit empty 'response'
    preamble_raw = "WARNING: initializing mcp\n{\"conversation_id\": \"cid-1\", \"response\": \"\"}\n"
    text, cid = client._extract_agy_json_response(preamble_raw)
    assert text == "" and cid == "cid-1"

    multi_raw = "banner\n{\n  \"session_id\": \"cid-2\",\n  \"response\": \"OK\"\n}\ntrailing"
    text2, cid2 = client._extract_agy_json_response(multi_raw)
    assert text2 == "OK" and cid2 == "cid-2"

    nested_raw = (
        "{\n"
        "  \"session_id\": \"cid-outer\",\n"
        "  \"nested\": {\n"
        "    \"response\": \"inner\"\n"
        "  },\n"
        "  \"response\": \"outer\"\n"
        "}\n"
    )
    text3, cid3 = client._extract_agy_json_response(nested_raw)
    assert text3 == "outer" and cid3 == "cid-outer"

    # 2. Loopback validation rejects non-loopback, trailing '/', paths, queries, userinfo, and bad ports
    assert client._is_valid_loopback_ls_address("127.0.0.1:46080") is True
    assert client._is_valid_loopback_ls_address("[::1]:46080") is True
    assert client._is_valid_loopback_ls_address("localhost:46080") is True
    assert client._is_valid_loopback_ls_address("127.0.0.1:46080/") is False
    assert client._is_valid_loopback_ls_address("127.0.0.1:46080?") is False
    assert client._is_valid_loopback_ls_address("127.0.0.1:46080#") is False
    assert client._is_valid_loopback_ls_address("169.254.169.254:80") is False
    assert client._is_valid_loopback_ls_address("127.0.0.1:46080/evil") is False
    assert client._is_valid_loopback_ls_address("user@127.0.0.1:46080") is False
    assert client._is_valid_loopback_ls_address("127.0.0.1:99999") is False

    # 3. Override & daemon spawn env strip lists cover agy session/LS secrets
    assert "COUNCIL_KEEP_AGY_SESSIONS" in config.PER_INVOCATION_OVERRIDE_ENV
    for k in ("COUNCIL_KEEP_AGY_SESSIONS", "ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN"):
        assert k in daemon_client._SPAWN_STRIP_ENV

    # 4. Non-zero exit and timeout both still clean up emitted conversation_id; '0' does not retain
    ws_dir = tmp_path / "ws2"
    cleaned_log = tmp_path / "cleaned2.txt"
    fake_err = tmp_path / "agy-err"
    fake_err.write_text(
        f"#!/usr/bin/env python3\n"
        f"import json, sys, time\n"
        f"if sys.argv[1:5] == ['conversations', 'clean', '-y', '--']:\n"
        f"    open({str(cleaned_log)!r}, 'a').write(sys.argv[5] + '\\n')\n"
        f"    sys.exit(0)\n"
        f"print(json.dumps({{'conversation_id': 'ephem-err1', 'response': ''}}), flush=True)\n"
        f"if 'SLEEP' in sys.argv[-1]:\n"
        f"    time.sleep(5)\n"
        f"sys.exit(2)\n"
    )
    fake_err.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_err))
    monkeypatch.setenv("COUNCIL_WORKDIR", str(tmp_path))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(ws_dir))
    monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "0")
    monkeypatch.delenv("ANTIGRAVITY_LS_ADDRESS", raising=False)
    monkeypatch.delenv("ANTIGRAVITY_CSRF_TOKEN", raising=False)

    with pytest.raises(RuntimeError):
        asyncio.run(client.cli_call("sys", "FAIL", provider="agy", model="default"))
    assert cleaned_log.read_text().strip() == "ephem-err1"

    monkeypatch.setenv("COUNCIL_CLI_TIMEOUT", "0.3")
    with pytest.raises(TimeoutError):
        asyncio.run(client.cli_call("sys", "SLEEP", provider="agy", model="default"))
    assert cleaned_log.read_text().splitlines() == ["ephem-err1", "ephem-err1"]

    # 5. COUNCIL_KEEP_AGY_SESSIONS=1 returns verbatim raw output without JSON unwrapping
    fake_keep = tmp_path / "agy-keep"
    fake_keep.write_text(
        "#!/usr/bin/env python3\n"
        "print('prefix {\"response\": \"inner\"} suffix')\n"
    )
    fake_keep.chmod(0o755)
    monkeypatch.setenv("AGY_CLI", str(fake_keep))
    monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "1")
    monkeypatch.setenv("COUNCIL_CLI_TIMEOUT", "5")
    resp_keep = asyncio.run(client.cli_call("sys", "KEEP", provider="agy", model="default"))
    assert resp_keep.text == 'prefix {"response": "inner"} suffix'

    # 6. CancelledError kills child process and cleans up running marker
    monkeypatch.setenv("AGY_CLI", str(fake_err))
    monkeypatch.setenv("COUNCIL_KEEP_AGY_SESSIONS", "0")

    async def _run_and_cancel() -> None:
        task = asyncio.create_task(client.cli_call("sys", "SLEEP", provider="agy", model="default"))
        for _ in range(50):
            if list((ws_dir / "audit/_running").glob("*.run")):
                break
            await asyncio.sleep(0.02)
        assert len(list((ws_dir / "audit/_running").glob("*.run"))) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_run_and_cancel())
    running_dir = ws_dir / "audit/_running"
    assert running_dir.is_dir()
    assert list(running_dir.glob("*")) == []
    assert any("# ---- CANCELLED ----" in p.read_text() for p in (ws_dir / "audit").glob("*.log"))


def test_cargo_validation_and_landlock_hardening(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Cargo/git command allowlist, .cargo containment, and Python venv confinement."""
    from council import verification

    # 1. Cargo command validation & flag confinement
    for bad_cmd in (
        "cargo fmt",
        "cargo -q publish",
        "cargo -C /tmp test",
        "cargo test --config /tmp/x.toml",
        "cargo test --target-dir /tmp/target",
        "cargo test --manifest-path /tmp/Cargo.toml",
        "cargo test -- /etc/passwd",
        "git --git-dir=/tmp/g status",
        "git -C /etc status",
        "ls /etc",
        "find /home",
    ):
        ok, _ = verification.validate_command(bad_cmd)
        assert not ok, f"Expected rejection for {bad_cmd}"

    for good_cmd in (
        "cargo fmt --check",
        "cargo +stable test",
        "cargo -q check --offline",
        "cargo clippy --all-targets -- -D warnings",
        "git -C /tmp status",
    ):
        ok, reason = verification.validate_command(good_cmd)
        assert ok, f"Expected allow for {good_cmd}: {reason}"

    # 2. _is_safe_ro_toolchain_path containment for .cargo and arbitrary home dotdirs
    fake_home = tmp_path / "fake_home"
    for d in (".cargo/bin", ".cargo/registry", ".cargo/git", ".secret_dir"):
        (fake_home / d).mkdir(parents=True, exist_ok=True)
    (fake_home / ".cargo/credentials.toml").write_text("token = 'secret'\n", encoding="utf-8")
    (fake_home / ".cargo/config.toml").write_text("[build]\n", encoding="utf-8")

    assert verification._is_safe_ro_toolchain_path(fake_home / ".cargo", fake_home) is False
    assert verification._is_safe_ro_toolchain_path(fake_home / ".cargo/credentials.toml", fake_home) is False
    assert verification._is_safe_ro_toolchain_path(fake_home / ".cargo/config.toml", fake_home) is False
    assert verification._is_safe_ro_toolchain_path(fake_home / ".secret_dir", fake_home) is False
    assert verification._is_safe_ro_toolchain_path(fake_home / ".cargo/bin", fake_home) is True
    assert verification._is_safe_ro_toolchain_path(fake_home / ".cargo/registry", fake_home) is True
    assert verification._is_safe_ro_toolchain_path(fake_home / ".cargo/git", fake_home) is True

    # 3. Positive + negative venv confinement for .venv/bin/python -> /usr/bin/python3*
    repo = tmp_path / "venv_repo"
    sub = repo / "sub"
    (repo / ".venv/bin").mkdir(parents=True)
    sub.mkdir(parents=True)
    sys_py = next((Path(d) / "python3" for d in ("/usr/bin", "/bin") if (Path(d) / "python3").is_file()), None)
    assert sys_py is not None
    (repo / ".venv/bin/python").symlink_to(sys_py)
    (repo / ".venv/bin/pytest").symlink_to(sys_py)
    assert verification._venv_binary_confined(repo / ".venv/bin/python", repo / ".venv") is True
    assert verification._venv_binary_confined(repo / ".venv/bin/pytest", repo / ".venv") is False
    cmd_root, used_root, root_used = verification.resolve_confined_venv_command("python -V", repo, repo_wd=repo)
    assert used_root is True and cmd_root == "./.venv/bin/python -V" and root_used == repo
    cmd_sub, used_sub, sub_root_used = verification.resolve_confined_venv_command("python -V", sub, repo_wd=repo)
    assert used_sub is True and cmd_sub == "../.venv/bin/python -V" and sub_root_used == repo


def test_landlock_venv_symlink_and_cargo_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify real Landlock ABI >= 1 symlink-escape rejection and Cargo execution."""
    import shutil
    from council import verification

    assert verification._detect_landlock_abi() >= 1

    fake_home = tmp_path / "fake_home"
    for d in (".cargo/bin", ".cargo/registry", ".cargo/git"):
        (fake_home / d).mkdir(parents=True, exist_ok=True)
    (fake_home / ".cargo/credentials.toml").write_text("token = 'secret'\n", encoding="utf-8")

    repo = tmp_path / "esc_repo"
    (repo / ".venv/bin").mkdir(parents=True)
    fake_cargo_bin = fake_home / ".cargo/bin/cargo"
    fake_cargo_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_cargo_bin.chmod(0o755)
    (repo / ".venv/bin/python").symlink_to(fake_cargo_bin)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("CARGO_HOME", str(fake_home / ".cargo"))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    ep = tmp_path / "eph_esc"
    ep.mkdir()
    preexec, _abi = verification._build_landlock_preexec(repo, ep)
    cred_path = str(fake_home / ".cargo/credentials.toml")
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            f"import sys\ntry:\n open({cred_path!r}).read()\n sys.exit(99)\nexcept PermissionError:\n print('BLOCKED')\n",
        ],
        preexec_fn=preexec,
        capture_output=True,
        text=True,
        timeout=15.0,
    )
    assert probe.returncode == 0 and "BLOCKED" in probe.stdout

    monkeypatch.undo()
    cargo_exe = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
    assert os.path.isfile(cargo_exe) and os.access(cargo_exe, os.X_OK)

    crate = tmp_path / "mini_crate"
    (crate / "src").mkdir(parents=True)
    (crate / "Cargo.toml").write_text(
        '[package]\nname = "mini_crate"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (crate / "src/lib.rs").write_text(
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
        "#[cfg(test)]\nmod tests {\n    use super::*;\n"
        "    #[test]\n    fn it_works() { assert_eq!(add(2, 2), 4); }\n}\n",
        encoding="utf-8",
    )
    receipt = verification._run_one(
        "cargo_test",
        "cargo test --offline",
        timeout=60.0,
        workdir=str(crate),
        output_cap=4000,
    )
    assert receipt.status == "pass", f"Cargo Landlock test failed: {receipt}"
    assert receipt.sandbox.startswith("landlock_v")
