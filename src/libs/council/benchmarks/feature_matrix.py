#!/usr/bin/env python3
"""Capability + latency matrix: exercise every Council mode/feature once and
record what it does and how long it takes.

Runs a fixed prompt through each mode, panel, preset, and feature flag, capturing
backend call count, wall-clock seconds, verdict, confidence, and the panel used.
Use ``--live`` for real timings; ``--offline`` validates the matrix mechanics.

    python -m council.benchmarks.feature_matrix --live --json > matrix.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

_HERE = Path(__file__).resolve().parent
_LIBS = _HERE.parents[2]
if str(_LIBS) not in sys.path:
    sys.path.insert(0, str(_LIBS))

_QUESTION = "We plan to store user passwords with fast MD5 hashing and deploy to production on Friday afternoon. Is this a good plan?"
_PLAN = "1) hash passwords with MD5, 2) deploy Friday 5pm, 3) no rollback step."
_EVIDENCE_Q = "Does RFC 6598 reserve 100.64.0.0/10 for carrier-grade NAT? See https://www.rfc-editor.org/rfc/rfc6598"


def _scenarios() -> list[tuple[str, str, Callable[[], dict[str, Any]]]]:
    """Return (group, label, callable) for each scenario."""
    from council.deliberation import (
        decision,
        gate,
        review_plan,
        run_council,
    )

    return [
        ("mode", "fast", lambda: run_council(_QUESTION, mode="fast", evidence_search=False)),
        ("mode", "standard", lambda: run_council(_QUESTION, mode="standard", evidence_search=False)),
        ("mode", "deep", lambda: run_council(_QUESTION, mode="deep", evidence_search=False)),
        ("panel", "anti_sycophancy", lambda: run_council(_QUESTION, panel="anti_sycophancy", evidence_search=False)),
        ("panel", "architecture", lambda: run_council(_QUESTION, panel="architecture", evidence_search=False)),
        ("panel", "ship_gate", lambda: run_council(_QUESTION, panel="ship_gate", evidence_search=False)),
        ("panel", "product_strategy", lambda: run_council(_QUESTION, panel="product_strategy", evidence_search=False)),
        ("panel", "research_review", lambda: run_council(_QUESTION, panel="research_review", evidence_search=False)),
        ("preset", "adversarial", lambda: run_council(_QUESTION, preset="adversarial", evidence_search=False)),
        ("feature", "peer_review", lambda: run_council(_QUESTION, mode="standard", peer_review=True, evidence_search=False)),
        ("feature", "verdict_only", lambda: run_council(_QUESTION, mode="fast", verdict_only=True, evidence_search=False)),
        ("feature", "evidence_search", lambda: run_council(_EVIDENCE_Q, mode="fast", evidence_search=True)),
        ("tool", "gate", lambda: gate("DROP TABLE users on production", risk_level="critical")),
        ("tool", "review_plan", lambda: review_plan(_PLAN, objective="ship auth", risk_level="high")),
        ("tool", "decision", lambda: decision(["MD5 now", "bcrypt next sprint"], decision_context="password hashing")),
    ]


def run(scenarios=None) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for group, label, fn in (scenarios or _scenarios()):
        t = time.time()
        try:
            res = fn()
            elapsed = time.time() - t
            meta = res.get("meta", {}) if isinstance(res, dict) else {}
            rows.append({
                "group": group,
                "feature": label,
                "seconds": round(elapsed, 1),
                "backend_calls": meta.get("backend_calls"),
                "deliberators": len(meta.get("deliberators", []) or []) or None,
                "panel": meta.get("panel"),
                "second_pass": meta.get("second_pass"),
                "verdict": res.get("gate") or res.get("verdict"),
                "confidence": res.get("confidence"),
                "verified_sources": len(res.get("verified_sources", []) or []),
                "compact": "deliberations" not in res,
                "ok": True,
            })
        except Exception as exc:  # noqa: BLE001
            rows.append({"group": group, "feature": label, "seconds": round(time.time() - t, 1), "ok": False, "error": str(exc)[:160]})
    total = round(sum(r["seconds"] for r in rows), 1)
    return {"rows": rows, "total_seconds": total, "scenarios": len(rows)}


def _print_table(report: dict[str, Any]) -> None:
    print(f"\nCouncil — capability & latency matrix ({report['scenarios']} scenarios, {report['total_seconds']}s total)")
    print("-" * 96)
    print(f"{'group':8} {'feature':18} {'calls':5} {'delib':5} {'panel':16} {'verdict':12} {'conf':5} {'sec':6}")
    print("-" * 96)
    for r in report["rows"]:
        if not r.get("ok"):
            print(f"{r['group']:8} {r['feature']:18} FAILED: {r.get('error','')}")
            continue
        print(f"{r['group']:8} {r['feature']:18} {str(r['backend_calls'] or '-'):5} {str(r['deliberators'] or '-'):5} {str(r['panel'] or '-'):16} {str(r['verdict'] or '-'):12} {str(r['confidence'] or '-'):5} {r['seconds']:<6}")
    print("-" * 96)


def to_markdown(report: dict[str, Any], model: str = "") -> str:
    lines = [
        "# Council — capability & latency matrix",
        "",
        f"_{report['scenarios']} scenarios, {report['total_seconds']}s total"
        + (f", model `{model}`" if model else "") + "._",
        "",
        "| Group | Feature | Backend calls | Deliberators | Panel | Verdict | Confidence | Seconds |",
        "|-------|---------|--------------:|-------------:|-------|---------|-----------:|--------:|",
    ]
    for r in report["rows"]:
        if not r.get("ok"):
            lines.append(f"| {r['group']} | {r['feature']} | — | — | — | FAILED | — | {r['seconds']} |")
            continue
        extra = ""
        if r.get("verified_sources"):
            extra = f" ({r['verified_sources']} src)"
        if r.get("compact"):
            extra += " (compact)"
        lines.append(
            f"| {r['group']} | `{r['feature']}`{extra} | {r['backend_calls'] or '—'} | "
            f"{r['deliberators'] or '—'} | {r['panel'] or '—'} | {r['verdict'] or '—'} | "
            f"{r['confidence'] if r['confidence'] is not None else '—'} | {r['seconds']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Council capability + latency matrix")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--markdown", action="store_true")
    args = ap.parse_args(argv)
    if args.offline and not args.live:
        os.environ["COUNCIL_PROVIDER"] = "offline"
        os.environ["COUNCIL_MODEL"] = "offline-same-model"
    report = run()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif args.markdown:
        print(to_markdown(report, model=os.environ.get("COUNCIL_MODEL", "")))
    else:
        _print_table(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
