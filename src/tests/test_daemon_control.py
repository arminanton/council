"""Offline tests for the Council durability/control plane.

All tests use ``provider=offline`` (deterministic, no network) and a temp
workspace. Runnable under pytest, or directly: ``python test_daemon_control.py``.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_LIBS = str(Path(__file__).resolve().parents[1] / "libs")
if _LIBS not in sys.path:
    sys.path.insert(0, _LIBS)

os.environ.setdefault("COUNCIL_SRC", str(Path(__file__).resolve().parents[1]))
os.environ["COUNCIL_PROVIDER"] = "offline"
os.environ["COUNCIL_MODEL"] = "offline-same-model"


def _fresh_ws() -> str:
    ws = tempfile.mkdtemp(prefix="council-test-")
    os.environ["COUNCIL_WORKSPACE"] = ws
    # Reset cached paths so get_paths() picks up the new workspace.
    return ws


# --------------------------------------------------------------------------- #
# runstore                                                                     #
# --------------------------------------------------------------------------- #
def test_runstore_dedup_and_durable_cache():
    _fresh_ws()
    import importlib

    import council.paths as paths
    import council.runstore as rs

    importlib.reload(paths)
    importlib.reload(rs)

    store = rs.RunStore()
    st1, new1 = store.get_or_create("council_query", {"question": "q", "mode": "fast"})
    assert new1 is True
    st2, new2 = store.get_or_create("council_query", {"mode": "fast", "question": "q"})
    assert new2 is False and st2.key == st1.key, "identical args must dedup (single-flight)"

    store.complete(st1, result={"verdict": "allow"})
    assert st1.status == "done"

    # A brand-new store (simulating a recycled server) must re-serve from disk.
    store2 = rs.RunStore()
    st3, new3 = store2.get_or_create("council_query", {"question": "q", "mode": "fast"})
    assert new3 is False and st3.status == "done" and st3.result == {"verdict": "allow"}, "durable cache reuse failed"
    print("PASS test_runstore_dedup_and_durable_cache")


def test_runstore_cancel_and_reap():
    _fresh_ws()
    import importlib

    import council.paths as paths
    import council.runstore as rs

    importlib.reload(paths)
    importlib.reload(rs)

    os.environ["COUNCIL_CEILING_FAST"] = "1"
    store = rs.RunStore()
    st, _ = store.get_or_create("council_query", {"question": "slow", "mode": "fast"})
    assert store.cancel(st.key, reason="test") is True
    assert st.is_cancelled()
    try:
        st.checkpoint()
        raise AssertionError("checkpoint() must raise after cancel")
    except rs.CouncilCancelled:
        pass

    # reaper: a run past its ceiling is reaped
    st2, _ = store.get_or_create("council_decision", {"options": ["a"], "mode": "fast"})
    st2.started -= 5  # pretend it has been running 5s (ceiling=1)
    reaped = store.reap()
    assert st2.key in reaped, "reaper must cancel a run past its ceiling"
    print("PASS test_runstore_cancel_and_reap")


# --------------------------------------------------------------------------- #
# daemon (in-process, no socket)                                              #
# --------------------------------------------------------------------------- #
def test_daemon_submit_dedup_and_result():
    _fresh_ws()
    import importlib

    import council.paths as paths
    import council.runstore as rs
    import council.daemon as dmod

    importlib.reload(paths)
    importlib.reload(rs)
    importlib.reload(dmod)

    d = dmod.CouncilDaemon()
    try:
        sub = d.submit("council_query", {"question": "is the sky blue?", "mode": "fast"})
        assert sub["ok"] and sub["job_key"]
        key = sub["job_key"]
        st = d.store.wait(key, timeout=30)
        assert st.status == "done", f"expected done, got {st.status} err={st.error}"
        assert st.result and st.result.get("verdict"), "missing verdict"

        # dedup: same args while still cached -> not new
        sub2 = d.submit("council_query", {"mode": "fast", "question": "is the sky blue?"})
        assert sub2["job_key"] == key and sub2["cached"] is True
    finally:
        d.pool.shutdown(wait=False, cancel_futures=True)
    print("PASS test_daemon_submit_dedup_and_result")


def test_daemon_cancel_inflight(monkeypatch=None):
    _fresh_ws()
    import importlib

    import council.paths as paths
    import council.runstore as rs
    import council.server as server
    import council.daemon as dmod

    importlib.reload(paths)
    importlib.reload(rs)
    importlib.reload(server)
    importlib.reload(dmod)

    def slow_tool(name, args):
        st = rs.current_run()
        for _ in range(400):
            time.sleep(0.02)
            if st is not None:
                st.checkpoint()  # raises CouncilCancelled when cancelled
        return {"verdict": "done"}

    # Patch the core the worker invokes.
    server._call_tool_inprocess = slow_tool  # type: ignore[assignment]
    sys.modules["council.server"]._call_tool_inprocess = slow_tool  # type: ignore

    d = dmod.CouncilDaemon()
    try:
        sub = d.submit("council_query", {"question": "slow", "mode": "deep"})
        key = sub["job_key"]
        time.sleep(0.3)
        assert d.store.cancel(key, reason="test cancel") is True
        st = d.store.wait(key, timeout=10)
        assert st.status == "cancelled", f"expected cancelled, got {st.status}"
    finally:
        d.pool.shutdown(wait=False, cancel_futures=True)
    print("PASS test_daemon_cancel_inflight")


def test_daemon_reaper_enforces_ceiling():
    _fresh_ws()
    import importlib

    import council.paths as paths
    import council.runstore as rs
    import council.server as server
    import council.daemon as dmod

    importlib.reload(paths)
    importlib.reload(rs)
    importlib.reload(server)
    importlib.reload(dmod)

    os.environ["COUNCIL_CEILING_DEEP"] = "1"

    def slow_tool(name, args):
        st = rs.current_run()
        for _ in range(400):
            time.sleep(0.02)
            if st is not None:
                st.checkpoint()
        return {"verdict": "done"}

    server._call_tool_inprocess = slow_tool  # type: ignore[assignment]

    d = dmod.CouncilDaemon()
    try:
        sub = d.submit("council_query", {"question": "stuck", "mode": "deep"})
        key = sub["job_key"]
        time.sleep(1.4)
        reaped = d.store.reap()
        assert key in reaped, "reaper should have cancelled the over-ceiling run"
        st = d.store.wait(key, timeout=10)
        assert st.status == "cancelled"
    finally:
        d.pool.shutdown(wait=False, cancel_futures=True)
    print("PASS test_daemon_reaper_enforces_ceiling")


# --------------------------------------------------------------------------- #
# adapter fallback (no daemon)                                                 #
# --------------------------------------------------------------------------- #
def test_adapter_fallback_when_daemon_disabled():
    _fresh_ws()
    import importlib

    import council.paths as paths
    import council.runstore as rs
    import council.server as server

    importlib.reload(paths)
    importlib.reload(rs)
    importlib.reload(server)

    os.environ["COUNCIL_DAEMON"] = "0"  # disable delegation -> in-process
    try:
        out = server.call_tool("council_query", {"question": "fallback?", "mode": "fast"})
        assert out.get("verdict"), "in-process fallback must still return a verdict"
    finally:
        os.environ.pop("COUNCIL_DAEMON", None)
    print("PASS test_adapter_fallback_when_daemon_disabled")


# --------------------------------------------------------------------------- #
# integration: real daemon subprocess over the unix socket                     #
# --------------------------------------------------------------------------- #
def test_integration_daemon_subprocess():
    ws = _fresh_ws()
    env = os.environ.copy()
    env["COUNCIL_WORKSPACE"] = ws
    env["COUNCIL_PROVIDER"] = "offline"
    env["COUNCIL_MODEL"] = "offline-same-model"
    boot = (
        "import sys;"
        f"sys.path.insert(0, {_LIBS!r});"
        "from council.daemon import main;"
        "raise SystemExit(main())"
    )
    proc = subprocess.Popen([sys.executable, "-c", boot], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        import importlib

        import council.paths as paths
        import council.daemon as dmod
        import council.daemon_client as dc

        importlib.reload(paths)
        importlib.reload(dmod)
        importlib.reload(dc)

        # wait for socket
        deadline = time.time() + 10
        while time.time() < deadline and not dc._alive():
            time.sleep(0.2)
        assert dc._alive(), "daemon did not come up"

        r1 = dc.call_via_daemon("council_query", {"question": "blue sky?", "mode": "fast"})
        assert r1 and r1.get("verdict"), f"no verdict: {r1}"

        t = time.time()
        r2 = dc.call_via_daemon("council_query", {"question": "blue sky?", "mode": "fast"})
        elapsed = time.time() - t
        assert r2.get("verdict") == r1.get("verdict")
        assert elapsed < 2.0, f"cached re-issue should be fast, took {elapsed:.2f}s"

        st = dc.status()
        assert st and st.get("ok")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    print("PASS test_integration_daemon_subprocess")


_TESTS = [
    test_runstore_dedup_and_durable_cache,
    test_runstore_cancel_and_reap,
    test_daemon_submit_dedup_and_result,
    test_daemon_cancel_inflight,
    test_daemon_reaper_enforces_ceiling,
    test_adapter_fallback_when_daemon_disabled,
    test_integration_daemon_subprocess,
]


if __name__ == "__main__":
    failures = 0
    for t in _TESTS:
        try:
            t()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            import traceback

            print(f"FAIL {t.__name__}: {exc}")
            traceback.print_exc()
    print(f"\n{len(_TESTS) - failures}/{len(_TESTS)} passed")
    raise SystemExit(1 if failures else 0)
