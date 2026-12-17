"""Offline tests for the RL/DPO evaluator (F1)."""

from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("COUNCIL_SRC", str(SRC))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "offline-same-model")
    monkeypatch.setenv("COUNCIL_DAEMON", "0")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


def test_reward_sign_mapping(env):
    from council.rl import CouncilEvaluator

    ev = CouncilEvaluator()
    allow = ev.normalized_reward({"verdict": "allow", "confidence": 0.9})
    deny = ev.normalized_reward({"verdict": "deny", "confidence": 0.9})
    cond = ev.normalized_reward({"verdict": "conditional", "confidence": 0.5})
    assert allow > 0 and deny < 0 and abs(cond) < 0.2
    assert -1.0 <= deny <= allow <= 1.0


def test_reward_damped_by_ceiling(env):
    from council.rl import CouncilEvaluator

    ev = CouncilEvaluator()
    base = ev.normalized_reward({"verdict": "allow", "confidence": 0.9})
    capped = ev.normalized_reward({"verdict": "allow", "confidence": 0.9, "arbiter": {"accuracy_ceiling_applied": True}})
    assert capped < base


def test_evaluate_offline_produces_verdict(env):
    from council.rl import CouncilEvaluator

    ev = CouncilEvaluator(mode="standard", peer_review=True)
    v = ev.evaluate(content="Ship after tests pass.", question="Safe to deploy?", criteria=["safety", "rollback"])
    assert v.verdict
    assert 0.0 <= v.confidence_score <= 1.0
    assert set(v.criteria_scores.keys()) == {"safety", "rollback"}
    assert -1.0 <= ev.normalized_reward(v) <= 1.0


def test_dpo_pairs_from_peer_review(env):
    from council.rl import CouncilEvaluator

    ev = CouncilEvaluator(mode="standard", peer_review=True)
    v = ev.evaluate(content="Some content to judge.", question="Is it good?")
    pairs = ev.dpo_pairs(v.raw)
    assert isinstance(pairs, list)
    for p in pairs:
        assert {"prompt", "chosen", "rejected", "margin"} <= set(p)
        assert p["chosen"] and p["rejected"] and p["chosen"] != p["rejected"]
