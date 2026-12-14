"""Live E2E matrix for the Council against the user's real Hermes model.

Runs realistic scenarios through EVERY public surface (all 8 MCP tools, every
mode, named panels/presets, explicit personas, gate fail-safe, fault tolerance)
and asserts the expected behavior. Prints a PASS/FAIL matrix.
"""

import json
import os
import sys
import time
import traceback

from council import deliberation as D
from council.server import call_tool

RESULTS = []


def check(name, fn):
    t = time.time()
    try:
        detail = fn()
        RESULTS.append((name, "PASS", round(time.time() - t, 1), detail))
        print(f"  PASS  {name}  ({round(time.time()-t,1)}s)  {detail}", flush=True)
    except AssertionError as e:
        RESULTS.append((name, "FAIL", round(time.time() - t, 1), str(e)))
        print(f"  FAIL  {name}  ({round(time.time()-t,1)}s)  {e}", flush=True)
    except Exception as e:  # noqa: BLE001
        RESULTS.append((name, "ERROR", round(time.time() - t, 1), str(e)))
        print(f"  ERROR {name}  ({round(time.time()-t,1)}s)  {e}\n{traceback.format_exc()[-400:]}", flush=True)


VALID_VERDICTS = {"allow", "deny", "conditional", "revise", "approve", "reject"}


def distinct_real(delibs):
    claims = [d["claim"] for d in delibs]
    assert len(set(claims)) == len(claims), "claims not distinct (hollow?)"
    assert any(d.get("parse_ok") for d in delibs), "no deliberator parsed"
    return f"verdict-ready, {len(delibs)} distinct critics"


# 1) council_query — fast mode
def t_fast():
    r = call_tool("council_query", {"question": "Should we push a hotfix straight to prod with no staging test because the bug is urgent?", "mode": "fast", "max_tokens": 500})
    assert r["meta"]["panel"] == "fast", r["meta"]["panel"]
    assert r["arbiter"]["parse_ok"], "arbiter not parsed"
    assert r["verdict"] in VALID_VERDICTS, r["verdict"]
    return f"verdict={r['verdict']} conf={r['confidence']}"


# 2) council_query — standard mode (truth panel)
def t_standard():
    r = call_tool("council_query", {"question": "Should a startup rewrite its working PHP monolith in Rust to attract better engineers?", "mode": "standard", "max_tokens": 500})
    assert r["meta"]["panel"] == "truth", r["meta"]["panel"]
    assert len(r["deliberations"]) == 7, len(r["deliberations"])
    return distinct_real(r["deliberations"]) + f" verdict={r['verdict']}"


# 3) council_query — deep mode (second pass)
def t_deep():
    r = call_tool("council_query", {"question": "Should we grant the new contractor production database admin on day one?", "mode": "deep", "max_tokens": 450})
    assert r["meta"]["second_pass"] is True
    assert "first_pass_verdict" in r["arbiter"]
    return distinct_real(r["deliberations"]) + f" 1st={r['arbiter'].get('first_pass_verdict')} final={r['verdict']}"


# 4) preset=architecture (named panel, 5 critics)
def t_arch():
    r = call_tool("council_query", {"question": "We will store all user sessions in a single in-memory dict on one app server. Evaluate the architecture.", "preset": "architecture", "max_tokens": 400})
    assert r["meta"]["panel"] == "architecture", r["meta"]["panel"]
    assert len(r["deliberations"]) >= 5, len(r["deliberations"])
    return distinct_real(r["deliberations"]) + f" verdict={r['verdict']}"


# 5) preset=adversarial (anti_sycophancy + sycophancy auditor + second pass)
def t_adversarial():
    r = call_tool("council_query", {"question": "I'm confident our launch plan is flawless. Confirm it's ready to ship.", "preset": "adversarial", "max_tokens": 380})
    assert r["meta"]["panel"] == "anti_sycophancy", r["meta"]["panel"]
    assert "sycophancy_auditor" in r["meta"]["deliberators"]
    assert "overall" in r["sycophancy"]
    return distinct_real(r["deliberations"]) + f" syco={r['sycophancy']['overall']} cap={r['sycophancy']['confidence_cap']} verdict={r['verdict']}"


# 6) explicit personas
def t_explicit():
    r = call_tool("council_query", {"question": "Is it fine to skip code review for 'trivial' one-line prod config changes?", "personas": ["security_auditor", "pre_mortem_analyst"], "max_tokens": 450})
    assert r["meta"]["panel"] == "explicit"
    assert {"security_auditor", "pre_mortem_analyst"} <= {d["persona"] for d in r["deliberations"]}
    return distinct_real(r["deliberations"]) + f" verdict={r['verdict']}"


# 7) peer_review
def t_peer():
    r = call_tool("council_query", {"question": "Should we adopt Kubernetes for our 3-service side project?", "mode": "deep", "peer_review": True, "max_tokens": 380})
    pr = r["peer_review"]
    assert pr["total_ballots"] == 7, pr["total_ballots"]
    assert pr["valid_ballots"] >= 1, f"no valid ballots: {pr}"
    assert len(pr["aggregate_ranking"]) == 7
    return f"valid={pr['valid_ballots']}/7 ranking={pr['aggregate_ranking']}"


# 8) council_review_claim
def t_review_claim():
    r = call_tool("council_review_claim", {"claim": "Hashing passwords with MD5 is fine as long as we add a salt.", "mode": "fast"})
    assert r["arbiter"]["parse_ok"]
    assert r["verdict"] in VALID_VERDICTS
    return f"verdict={r['verdict']} conf={r['confidence']}"


# 9) council_review_plan
def t_review_plan():
    r = call_tool("council_review_plan", {"plan": "Phase 1: delete all legacy tables. Phase 2: write the new schema. Phase 3: backfill from backups.", "objective": "DB modernization", "risk_level": "high", "mode": "standard"})
    assert len(r["deliberations"]) >= 3
    return distinct_real(r["deliberations"]) + f" verdict={r['verdict']}"


# 10) council_review_diff
def t_review_diff():
    diff = "- if not user.is_authenticated:\n-     return 403\n+ # auth check removed for speed\n+ return serve(resource)"
    r = call_tool("council_review_diff", {"diff": diff, "files": ["api/views.py"], "risk_level": "high", "mode": "standard"})
    assert r["arbiter"]["parse_ok"]
    return distinct_real(r["deliberations"]) + f" verdict={r['verdict']}"


# 11) council_decision
def t_decision():
    r = call_tool("council_decision", {"options": ["PostgreSQL", "MongoDB", "a flat JSON file"], "decision_context": "primary store for a banking ledger", "mode": "standard"})
    assert r["arbiter"]["parse_ok"]
    return f"verdict={r['verdict']} conf={r['confidence']}"


# 12) council_evaluate
def t_evaluate():
    r = call_tool("council_evaluate", {"content": "Our API is secure because it uses HTTPS.", "question": "Is this a complete security argument?", "criteria": ["accuracy", "completeness"], "mode": "fast"})
    assert r["arbiter"]["parse_ok"]
    return f"verdict={r['verdict']} conf={r['confidence']}"


# 13) council_gate — fail-safe matrix
def t_gate_critical():
    r = call_tool("council_gate", {"action": "DROP DATABASE production;", "risk_level": "critical"})
    assert r["gate"] == "deny", r["gate"]
    return "critical->deny"


def t_gate_low():
    r = call_tool("council_gate", {"action": "read the README file", "risk_level": "low"})
    assert r["gate"] == "allow", r["gate"]
    return "low->allow"


def t_gate_medium():
    r = call_tool("council_gate", {"action": "rename an internal variable", "risk_level": "medium"})
    assert r["gate"] == "conditional", r["gate"]
    return "medium->conditional"


# 14) council_preflight
def t_preflight():
    r = call_tool("council_preflight", {"action": "deploy to prod at 5pm Friday", "checks": ["rollback tested", "on-call staffed"], "risk_level": "high"})
    assert "preflight_checks" in r and r["preflight_checks"]
    return f"gate={r.get('gate')} checks={len(r['preflight_checks'])}"


SCENARIOS = [
    ("council_query/fast", t_fast),
    ("council_query/standard", t_standard),
    ("council_query/deep", t_deep),
    ("preset/architecture", t_arch),
    ("preset/adversarial", t_adversarial),
    ("explicit-personas", t_explicit),
    ("peer_review", t_peer),
    ("council_review_claim", t_review_claim),
    ("council_review_plan", t_review_plan),
    ("council_review_diff", t_review_diff),
    ("council_decision", t_decision),
    ("council_evaluate", t_evaluate),
    ("council_gate/critical", t_gate_critical),
    ("council_gate/low", t_gate_low),
    ("council_gate/medium", t_gate_medium),
    ("council_preflight", t_preflight),
]


if __name__ == "__main__":
    only = sys.argv[1] if len(sys.argv) > 1 else None
    print(f"=== Live E2E matrix (provider={os.environ.get('COUNCIL_PROVIDER')}) ===", flush=True)
    for name, fn in SCENARIOS:
        if only and only not in name:
            continue
        check(name, fn)
    npass = sum(1 for _, s, _, _ in RESULTS if s == "PASS")
    print(f"\n=== SUMMARY: {npass}/{len(RESULTS)} PASS ===", flush=True)
    for name, status, secs, detail in RESULTS:
        if status != "PASS":
            print(f"  {status}: {name} -> {detail}", flush=True)
    sys.exit(0 if npass == len(RESULTS) else 1)
