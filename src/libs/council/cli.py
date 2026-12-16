from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .deliberation import decision, evaluate, format_gate_summary, gate, preflight, review_claim, review_diff, review_plan, run_council
from .paths import bootstrap_config, get_paths
from .resources import resolve_resource_report


def _sha_tree(root: Path) -> dict[str, str]:
    digest: dict[str, str] = {}
    if not root.exists():
        return digest
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if rel.startswith(".git/"):
            continue
        digest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest


def doctor() -> dict[str, Any]:
    paths = get_paths()
    before = _sha_tree(paths.src)
    active_config = bootstrap_config()
    after = _sha_tree(paths.src)
    resources = {}
    for rel in ["personas/persona-roster.yaml", "panels/panels.yaml", "profiles/index.yaml", "skills/council"]:
        report = resolve_resource_report(rel)
        resources[rel] = {
            "mode": report.mode,
            "source_path": report.source_path,
            "workspace_path": report.workspace_path,
            "source_exists": report.source_exists,
            "workspace_exists": report.workspace_exists,
            "forced": report.forced,
            "warnings": report.warnings,
        }
    return {
        "version": __version__,
        "paths": {
            "src": str(paths.src),
            "workspace": str(paths.workspace),
            "libs": str(paths.libs),
            "config": str(active_config),
            "audit": str(paths.audit_dir),
        },
        "source_write_check": "clean" if before == after else "dirty",
        "import_root": str(Path(__file__).resolve().parents[1]),
        "package_file": __file__,
        "resources": resources,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="council", description="Council persona-first deliberation runtime")
    parser.add_argument("--version", action="version", version=f"Council {__version__}")
    sub = parser.add_subparsers(dest="command")

    d = sub.add_parser("doctor", help="Show path/config/source-boundary diagnostics")
    d.add_argument("--json", action="store_true")

    q = sub.add_parser("query", help="Run a Council query")
    q.add_argument("question")
    q.add_argument("--mode", default="standard")
    q.add_argument("--panel")
    q.add_argument("--preset", help="Named preset alias (e.g. security, architecture, adversarial)")
    q.add_argument("--personas", help="Comma-separated explicit persona names")
    q.add_argument("--peer-review", action="store_true")
    q.add_argument("--max-tokens", type=int, default=2000)
    q.add_argument("--no-evidence-search", action="store_true")
    q.add_argument("--session-id", default="", help="Optional session ID for cross-session isolation")
    q.add_argument("--json", action="store_true")

    for name in ["review-claim", "evaluate", "decision", "review-plan", "review-diff", "gate", "preflight"]:
        sp = sub.add_parser(name, help=f"Run {name}")
        sp.add_argument("text", nargs="*")
        sp.add_argument("--json", action="store_true")
        if name in {"review-claim", "evaluate", "decision", "review-plan", "review-diff", "gate"}:
            sp.add_argument("--mode", default="deep" if name in {"review-claim", "evaluate", "review-diff", "gate"} else "standard")
        if name in {"review-plan", "review-diff", "gate", "preflight"}:
            sp.add_argument("--risk-level", default="high" if name == "review-diff" else "medium")
        if name in {"review-claim", "evaluate", "review-diff", "gate"}:
            sp.add_argument("--panel")
        if name == "review-claim":
            sp.add_argument("--no-evidence-search", action="store_true")
        if name in {"review-claim", "evaluate", "review-diff", "gate", "preflight"}:
            sp.add_argument("--workdir")
        if name in {"review-claim", "review-diff", "gate"}:
            sp.add_argument("--blind", action="store_true", default=True)
            sp.add_argument("--no-blind", dest="blind", action="store_false")
        if name in {"review-claim", "evaluate", "review-diff", "gate"}:
            sp.add_argument("--stage0", action="store_true", default=True)
            sp.add_argument("--no-stage0", dest="stage0", action="store_false")
        if name in {"review-diff", "gate"}:
            sp.add_argument("--allow-synthetic-diff", action="store_true", default=None)
        sp.add_argument("--session-id", default="", help="Optional session ID for cross-session isolation")
        if name in {"review-diff", "gate", "preflight"}:
            sp.add_argument("--ui-url", default="", help="Optional UI URL for Stage 0 browser/UI verification")

    pr = sub.add_parser("profiles", help="Generate/sync council-* Hermes profiles + agent defs")
    pr.add_argument("action", choices=["list", "generate", "sync"], help="list | generate (stage) | sync (into HERMES_HOME)")
    pr.add_argument("--out", help="Target dir for generate (default COUNCIL_WORKSPACE/profiles)")
    pr.add_argument("--into", help="HERMES_HOME for sync (default $HERMES_HOME or ~/.hermes)")
    pr.add_argument("--apply", action="store_true", help="sync: actually write (default dry-run)")
    pr.add_argument("--provider", help="Pin model provider (writes real config.yaml instead of symlink)")
    pr.add_argument("--model", help="Pin model (writes real config.yaml instead of symlink)")
    pr.add_argument("--json", action="store_true")

    ins = sub.add_parser("install", help="Install council into a host (Hermes, Copilot CLI, or agy)")
    ins.add_argument("--target", choices=["hermes", "copilot", "agy", "both", "all"], help="Install target host (omit for an interactive prompt)")
    ins.add_argument("--into", help="HERMES_HOME (default $HERMES_HOME or ~/.hermes)")
    ins.add_argument("--copilot-home", help="Copilot home (default $COPILOT_HOME or ~/.copilot)")
    ins.add_argument("--gemini-home", help="Gemini/agy home (default ~/.gemini)")
    ins.add_argument("--copy", dest="copy_plugin", action="store_true", help="Copy agy plugin instead of symlinking")
    ins.add_argument("--budget-profile", default="production", choices=["production", "quota_saver"], help="Default Council v2.0 budget profile (agy target)")
    ins.add_argument("--dry-run", action="store_true", help="Show the plan without writing")
    ins.add_argument("--provider", help="Pin model provider for all council profiles (hermes target)")
    ins.add_argument("--model", help="Pin model for all council profiles (hermes target)")
    ins.add_argument("--json", action="store_true")

    unins = sub.add_parser("uninstall", help="Uninstall council from a host (agy)")
    unins.add_argument("--target", choices=["agy"], default="agy", help="Uninstall target host")
    unins.add_argument("--gemini-home", help="Gemini/agy home (default $GEMINI_HOME or ~/.gemini)")
    unins.add_argument("--dry-run", action="store_true", help="Show the uninstall plan without modifying files")
    unins.add_argument("--json", action="store_true")

    au = sub.add_parser("audit", help="Inspect the durable run cache (past verdicts)")
    au.add_argument("action", choices=["list", "show"], help="list recent runs | show <key>")
    au.add_argument("key", nargs="?", help="run key (or prefix) for show")
    au.add_argument("--limit", type=int, default=20)
    au.add_argument("--json", action="store_true")

    lg = sub.add_parser("ledger", help="Inspect the persistent ADR + Goal Ledger (~/.gemini/council/)")
    lg.add_argument("action", nargs="?", default="list", choices=["list"], help="list recorded decisions")
    lg.add_argument("--project-root", help="Filter by project root path")
    lg.add_argument("--session-id", default="", help="Filter by session ID")
    lg.add_argument("--limit", type=int, default=20)
    lg.add_argument("--json", action="store_true")

    st = sub.add_parser("stats", help="Calibration/usage stats over the run cache")
    st.add_argument("--json", action="store_true")

    sm = sub.add_parser("smoke", help="Live smoke: run a gate + query through the configured lane")
    sm.add_argument("--json", action="store_true")
    return parser


def _emit(result: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(result.get("gate") or result.get("verdict") or result.get("arbiter", {}).get("verdict", "conditional"))
        print(format_gate_summary(result))
        print(json.dumps(result.get("meta", {}), ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "doctor":
        data = doctor()
        print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else data)
        return 0
    if args.command == "profiles":
        import os as _os

        from . import profiles as _profiles

        if args.action == "list":
            data = {"profiles": _profiles.list_specs()}
        elif args.action == "generate":
            data = _profiles.generate(Path(args.out) if args.out else None)
        else:  # sync
            home = args.into or _os.environ.get("HERMES_HOME") or str(Path.home() / ".hermes")
            data = _profiles.install_into_hermes(
                Path(home), apply=args.apply, provider=args.provider, model=args.model
            )
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    if args.command == "install":
        import os as _os
        import sys as _sys

        from . import profiles as _profiles

        # Resolve the target host. If not given, OFFER a choice (interactive TTY),
        # else default to hermes for non-interactive/backward-compatible use.
        target = args.target
        if not target:
            if _sys.stdin.isatty():
                print("Install The Council into which host?")
                print("  1) hermes   (~/.hermes: agent defs + spawnable profiles)")
                print("  2) copilot  (~/.copilot: agent defs)")
                print("  3) agy      (~/.gemini: symlinked the-council plugin + mcp_config.json)")
                print("  4) all")
                choice = input("Choose [1/2/3/4] (default 1): ").strip() or "1"
                target = {"1": "hermes", "2": "copilot", "3": "agy", "4": "all"}.get(choice, "hermes")
            else:
                target = "hermes"

        apply = not args.dry_run
        results: dict[str, Any] = {}
        if target in ("hermes", "both", "all"):
            home = args.into or _os.environ.get("HERMES_HOME") or str(Path.home() / ".hermes")
            results["hermes"] = _profiles.install_into_hermes(
                Path(home), apply=apply, provider=args.provider, model=args.model
            )
        if target in ("copilot", "both", "all"):
            chome = args.copilot_home or _os.environ.get("COPILOT_HOME") or str(Path.home() / ".copilot")
            results["copilot"] = _profiles.install_into_copilot(Path(chome), apply=apply)
        if target in ("agy", "all"):
            ghome = _profiles.resolve_gemini_home(args.gemini_home)
            try:
                results["agy"] = _profiles.install_into_agy(
                    ghome,
                    apply=apply,
                    copy_plugin=bool(args.copy_plugin),
                    budget_profile=args.budget_profile,
                )
            except ValueError as exc:
                if args.json:
                    print(json.dumps({"error": str(exc)}, ensure_ascii=False))
                else:
                    print(f"error: {exc}", file=_sys.stderr)
                return 1

        if args.json:
            print(json.dumps(results, ensure_ascii=False, indent=2))
            if "agy" in results:
                agy_res = results["agy"]
                if agy_res.get("mcp_smoke_ok") is False or agy_res.get("validated") is False:
                    return 1
            return 0
        else:
            verb = "Would install" if args.dry_run else "Installed"
            if "hermes" in results:
                d = results["hermes"]
                print(f"{verb} {d['count']} council-* profiles + agent defs into {d['hermes_home']}")
                print(f"  agents:   {d['agents_dir']}")
                print(f"  profiles: {d['profiles_dir']}")
                print("  model:    " + ("pinned via per-profile config.yaml" if d["pinned_model"]
                                         else "inherited from main config.yaml (shared symlink)"))
            if "copilot" in results:
                d = results["copilot"]
                print(f"{verb} {d['count']} council-* agent defs into {d['copilot_home']}")
                print(f"  agents:   {d['agents_dir']}")
            if "agy" in results:
                d = results["agy"]
                print(f"{verb} agy plugin ({d['mode']}) at {d['plugin_dest']} -> {d['plugin_source']}")
                print(f"  mcp_config: {d['mcp_config']} (python: {d.get('mcp_python')})")
                if d.get("mcp_smoke_ok") is not None:
                    print(f"  mcp_smoke:  {'PASS' if d['mcp_smoke_ok'] else 'FAIL'} {d.get('mcp_smoke_output', '')[:120]}")
                if d["validated"] is not None:
                    print(f"  plugin validate: {'PASS' if d['validated'] else 'FAIL'}")
                for w in d.get("warnings") or []:
                    print(f"  warning: {w}")
            if args.dry_run:
                print("  (dry run - re-run without --dry-run to apply)")
                return 0
        if "agy" in results:
            agy_res = results["agy"]
            if agy_res.get("mcp_smoke_ok") is False or agy_res.get("validated") is False:
                return 1
        return 0
    if args.command == "uninstall":
        import os as _os

        from . import profiles as _profiles

        apply = not args.dry_run
        ghome = _profiles.resolve_gemini_home(args.gemini_home)
        try:
            res = _profiles.uninstall_from_agy(ghome, apply=apply)
        except ValueError as exc:
            if args.json:
                print(json.dumps({"error": str(exc)}, ensure_ascii=False))
            else:
                print(f"error: {exc}", file=_sys.stderr)
            return 1
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            verb = "Would uninstall" if args.dry_run else "Uninstalled"
            print(f"{verb} agy plugin at {res['plugin_dest']} (removed={res['plugin_removed']})")
            print(f"  mcp_config: {res['mcp_config']} (council_removed={res['mcp_removed']}, preserved={res['preserved_mcp_servers']})")
        return 0
    if args.command == "stats":
        from . import audit as _audit

        print(json.dumps(_audit.run_stats(), ensure_ascii=False, indent=2))
        return 0
    if args.command == "smoke":
        import time as _time

        from . import config as _config

        provider, model = _config.runtime_provider()
        checks = []
        ok = True
        for label, fn in (("gate", lambda: gate("read a file", risk_level="low")),
                          ("query", lambda: run_council("Is 2+2=4?", mode="fast", evidence_search=False))):
            t = _time.time()
            try:
                res = fn()
                verdict = res.get("gate") or res.get("verdict")
                checks.append({"check": label, "ok": True, "verdict": verdict, "seconds": round(_time.time() - t, 1)})
            except Exception as exc:  # noqa: BLE001
                ok = False
                checks.append({"check": label, "ok": False, "error": str(exc)[:200], "seconds": round(_time.time() - t, 1)})
        report = {"ok": ok, "provider": provider, "model": model, "checks": checks}
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"Council smoke — provider={provider} model={model}")
            for c in checks:
                status = "OK " if c["ok"] else "FAIL"
                print(f"  [{status}] {c['check']:6} {c.get('verdict') or c.get('error','')} ({c['seconds']}s)")
            print("RESULT:", "PASS" if ok else "FAIL")
        return 0 if ok else 1
    if args.command == "audit":
        from . import audit as _audit

        if args.action == "show":
            if not args.key:
                parser.error("audit show requires a <key>")
            rec = _audit.show_run(args.key)
            if rec is None:
                print(json.dumps({"error": f"no run found for key: {args.key}"}))
                return 1
            print(json.dumps(rec, ensure_ascii=False, indent=2))
        else:  # list
            runs = _audit.load_runs()[: args.limit]
            if args.json:
                print(json.dumps(runs, ensure_ascii=False, indent=2))
            else:
                for r in runs:
                    res = r.get("result") or {}
                    verdict = res.get("verdict", res.get("gate", "?")) if isinstance(res, dict) else "?"
                    print(f"{r.get('key','?'):26} {str(r.get('tool','?')):14} {str(r.get('mode','?')):9} {r.get('status','?'):8} {verdict}")
                if not runs:
                    print("(no cached runs yet)")
        return 0
    if args.command == "ledger":
        from . import ledger as _ledger

        rows = _ledger.query_ledger(project_root=args.project_root, session_id=args.session_id or None, limit=args.limit)
        if args.json:
            print(json.dumps({"ledger_dir": str(_ledger.get_ledger_dir()), "decisions": rows}, ensure_ascii=False, indent=2))
        else:
            for r in rows:
                print(f"{r.get('created_at','?'):25} {r.get('id', r.get('decision_id','?')):12} {r.get('tool','?'):12} {r.get('verdict','?'):11} {r.get('confidence',0.0):.2f} {r.get('objective','')[:60]}")
            if not rows:
                print("(no ledger decisions recorded yet)")
        return 0
    if args.command == "query":
        explicit_personas = [p.strip() for p in (args.personas or "").split(",") if p.strip()] or None
        _emit(run_council(args.question, mode=args.mode, panel=args.panel, preset=args.preset, personas=explicit_personas, peer_review=args.peer_review, max_tokens=args.max_tokens, evidence_search=not args.no_evidence_search, session_id=args.session_id), args.json)
        return 0
    text = " ".join(getattr(args, "text", [])).strip()
    if args.command == "review-claim":
        _emit(review_claim(text, evidence_search=not args.no_evidence_search, mode=args.mode, panel=args.panel, stage0=args.stage0, blind=args.blind, workdir=args.workdir, session_id=args.session_id), args.json)
    elif args.command == "evaluate":
        _emit(evaluate(text, mode=args.mode, panel=args.panel, stage0=args.stage0, workdir=args.workdir, session_id=args.session_id), args.json)
    elif args.command == "decision":
        _emit(decision([part.strip() for part in text.split("|") if part.strip()], mode=args.mode, session_id=args.session_id), args.json)
    elif args.command == "review-plan":
        _emit(review_plan(text, mode=args.mode, risk_level=args.risk_level, session_id=args.session_id), args.json)
    elif args.command == "review-diff":
        res_rd = review_diff(text, risk_level=args.risk_level, mode=args.mode, panel=args.panel, blind=args.blind, stage0=args.stage0, workdir=args.workdir, allow_synthetic_diff=args.allow_synthetic_diff, session_id=args.session_id, ui_url=args.ui_url)
        _emit(res_rd, args.json)
        v_rd = str(res_rd.get("verdict") or "conditional").strip().lower()
        return 0 if v_rd == "allow" else (1 if v_rd == "deny" else 2)
    elif args.command == "gate":
        res_g = gate(text, risk_level=args.risk_level, mode=args.mode, panel=args.panel, blind=args.blind, stage0=args.stage0, workdir=args.workdir, allow_synthetic_diff=args.allow_synthetic_diff, session_id=args.session_id, ui_url=args.ui_url)
        _emit(res_g, args.json)
        v_g = str(res_g.get("gate") or res_g.get("verdict") or "conditional").strip().lower()
        return 0 if v_g == "allow" else (1 if v_g == "deny" else 2)
    elif args.command == "preflight":
        _emit(preflight(text, risk_level=args.risk_level, workdir=args.workdir, ui_url=args.ui_url, session_id=args.session_id), args.json)
    else:
        parser.error(f"unknown command {args.command}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
