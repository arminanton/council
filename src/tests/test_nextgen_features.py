"""Offline tests for tool naming (F0), verdict_only (F6), REST API (F5),
benchmark harness (F7), and audit/stats (F9)."""

import json
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("COUNCIL_SRC", str(SRC))
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws"))
    monkeypatch.setenv("COUNCIL_PROVIDER", "offline")
    monkeypatch.setenv("COUNCIL_MODEL", "offline-same-model")
    monkeypatch.setenv("COUNCIL_DAEMON", "0")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


# -- F0 naming -------------------------------------------------------------- #
def test_canonical_and_legacy_names(monkeypatch):
    from council import server

    monkeypatch.setenv("COUNCIL_LEGACY_TOOL_NAMES", "1")
    names = [s["name"] for s in server.list_tool_schemas()]
    assert "query" in names and "gate" in names
    assert "council_query" in names  # legacy alias present
    assert server._normalize_tool_name("council_query") == "query"
    assert server._normalize_tool_name("query") == "query"


def test_legacy_disabled_gives_clean_surface(monkeypatch):
    from council import server

    monkeypatch.setenv("COUNCIL_LEGACY_TOOL_NAMES", "0")
    names = [s["name"] for s in server.list_tool_schemas()]
    assert len(names) == len(server._CANONICAL) == 10
    assert "prepare_blind_envelope" in names and "adjudicate_verdicts" in names
    assert not any(n.startswith("council_") for n in names)


def test_both_names_dispatch_identically():
    from council import server

    a = server._call_tool_inprocess("gate", {"action": "x", "risk_level": "low"})
    b = server._call_tool_inprocess("council_gate", {"action": "x", "risk_level": "low"})
    assert a.get("gate") == b.get("gate") == "allow"


# -- F6 verdict_only -------------------------------------------------------- #
def test_verdict_only_is_compact():
    from council import server

    full = server._call_tool_inprocess("gate", {"action": "x", "risk_level": "low"})
    vo = server._call_tool_inprocess("gate", {"action": "x", "risk_level": "low", "verdict_only": True})
    assert "deliberations" in full and "deliberations" not in vo
    assert vo["verdict_only"] is True
    assert vo.get("gate") == "allow"


# -- F5 REST API ------------------------------------------------------------ #
def test_rest_api_offline():
    pytest.importorskip("starlette")
    from starlette.testclient import TestClient

    from council.api import build_app

    c = TestClient(build_app(), base_url="http://127.0.0.1")
    assert c.get("/v1/health").json()["ok"] is True
    g = c.post(
        "/v1/council/gate",
        content='{"action":"deploy","risk_level":"critical"}',
        headers={"Content-Type": "application/json"},
    )
    assert g.status_code == 200 and g.json()["gate"] == "deny"
    # legacy name normalizes through the API too
    assert c.post(
        "/v1/council/council_gate",
        content='{"action":"x","risk_level":"low"}',
        headers={"Content-Type": "application/json"},
    ).json()["gate"] == "allow"
    assert c.post(
        "/v1/council/bogus",
        content="{}",
        headers={"Content-Type": "application/json"},
    ).status_code == 404


def test_rest_api_bearer_token(monkeypatch):
    pytest.importorskip("starlette")
    from starlette.testclient import TestClient

    from council.api import build_app

    monkeypatch.setenv("COUNCIL_API_TOKEN", "secret")
    c = TestClient(build_app(), base_url="http://127.0.0.1")
    # health is open; protected route requires the token
    assert c.get("/v1/daemon/status").status_code == 401
    ok = c.get("/v1/daemon/status", headers={"Authorization": "Bearer secret"})
    assert ok.status_code == 200


# -- F7 benchmark ----------------------------------------------------------- #
def test_benchmark_harness_runs_offline():
    from council.benchmarks.run_benchmark import run

    report = run(mode="fast")
    assert report["summary"]["items"] >= 5
    assert 0.0 <= report["summary"]["council_catch_rate"] <= 1.0
    assert len(report["rows"]) == report["summary"]["items"]


# -- F9 audit / stats ------------------------------------------------------- #
def test_audit_stats_over_run_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("COUNCIL_WORKSPACE", str(tmp_path / "ws2"))
    import importlib

    import council.paths as P
    import council.runstore as R
    import council.audit as A
    importlib.reload(P)
    importlib.reload(R)
    importlib.reload(A)

    store = R.RunStore()
    st, _ = store.get_or_create("gate", {"action": "x", "risk_level": "low", "mode": "fast"})
    store.complete(st, result={"verdict": "allow", "confidence": 0.8, "meta": {"mode": "fast", "accuracy_ceiling_applied": False}})

    stats = A.run_stats()
    assert stats["total_runs"] == 1
    assert stats["by_verdict"].get("allow") == 1
    rec = A.show_run(st.key)
    assert rec and rec["result"]["verdict"] == "allow"


# -- per-persona model lanes ------------------------------------------------ #
def test_per_persona_model_lanes(monkeypatch):
    from council.deliberation import run_council

    monkeypatch.setenv("COUNCIL_ARBITER_MODEL", "big-model")
    monkeypatch.setenv("COUNCIL_DELIBERATOR_MODEL", "small-model")
    monkeypatch.setenv("COUNCIL_MODEL_SKEPTIC", "skeptic-special")
    r = run_council("lane test", mode="standard", evidence_search=False)
    lanes = r["meta"]["lanes"]
    assert lanes.get("skeptic") == "skeptic-special"
    # other deliberators take the deliberator lane
    assert any(v == "small-model" for k, v in lanes.items() if k != "skeptic" and not k.startswith("arbiter"))
    # arbiter takes the arbiter lane
    assert any(v == "big-model" for k, v in lanes.items() if k.startswith("arbiter"))
    assert "big-model" in r["meta"]["distinct_models"]


# -- OpenAPI spec (F5 docs) ------------------------------------------------- #
def test_openapi_served_and_valid():
    pytest.importorskip("starlette")
    pytest.importorskip("yaml")
    from starlette.testclient import TestClient

    from council.api import build_app

    c = TestClient(build_app(), base_url="http://127.0.0.1")
    j = c.get("/openapi.json")
    assert j.status_code == 200
    spec = j.json()
    assert spec["openapi"].startswith("3.1")
    assert "/v1/council/{tool}" in spec["paths"]
    assert c.get("/openapi.yaml").status_code == 200


def test_feature_matrix_offline_runs():
    from council.benchmarks.feature_matrix import run

    report = run()
    assert report["scenarios"] >= 12
    # call counts grow with breadth: fast < standard < deep
    by = {r["feature"]: r for r in report["rows"] if r.get("ok")}
    assert by["fast"]["backend_calls"] < by["standard"]["backend_calls"] < by["deep"]["backend_calls"]
    assert by["verdict_only"]["compact"] is True
