---
name: the-council
description: Use when running The Council v2.0 (30-persona True-CEO adversarial deliberation, Ground-Truth Dossier, tmux+watchdog deep Verifier, 0-token deterministic forensics, autonomous Findings Registry & 5-section ADRs, and per-project ledger persistence).
---

# The Council v2.0 (Single-Verifier + Stateless Critics True-CEO Gate)

Run **The Council** as an autonomous, zero-sycophancy adversarial verification and decision engine with single-source plugin installation (`council install --target agy`).

## Architecture (v2.0)

1. **Stage 0 & Shared Ground-Truth Dossier (`0` tokens):**
   - `slop_scan` catches stubs and `RH-1..RH-16` anti-cheating patterns.
   - `autocheck` runs `pytest`/`cargo test` inside Landlock ABI 1..N + ephemeral `$HOME` (`verification.py`) plus diff-scoped `ruff`/`mypy`/`cargo clippy` (`run_diff_scoped_static_checks`).
   - `dossier.py` assembles one numbered dossier (diff, enclosing AST/signature bodies, direct callers, Stage 0 receipts, and prior `findings_registry` entries).

2. **Stage 1 (Stateless Zero-Omission Critics, `snake_case` lenses):**
   - All 30 personas (`src/defaults/personas/persona-roster.yaml`) and 10 panels (`>= 6` critics, `panel="auto"` routing via `recommend_panel`) operate under a production-release contract: emit every visible defect in `findings[]` (never downgrade concrete bugs into `assumptions`), emit falsifiable live checks in `verification_requests[]`, and list only dossier-verified invariants in `checked_and_clear[]`.
   - **Never use `Model="inherit"`**. Explicit lanes resolve via `COUNCIL_BUDGET_PROFILE` (`production` | `quota_saver`) or `COUNCIL_MODEL_<PERSONA>` / `COUNCIL_DELIBERATOR_MODEL` / `COUNCIL_VERIFIER_MODEL` / `COUNCIL_ARBITER_MODEL`.

3. **Stage 2 (ONE Deep Verifier with `tmux` + Heartbeat Watchdog, `watchdog.py`):**
   - Runs in an isolated `tmux` session (`COUNCIL_VERIFIER_RUNNER=tmux|herdr|subprocess`) monitored by `HeartbeatWatchdog` (`COUNCIL_VERIFIER_HEARTBEAT_S=20`, `COUNCIL_VERIFIER_STALL_S=120`, `COUNCIL_VERIFIER_MAX_WALL_S=3600`). Healthy tests, Playwright/Camoufox UI navigation, or desktop/TUI visual verification runs never get cut off by an arbitrary 180s timer.
   - Enforces 100% completeness over Stage 1 `verification_requests[]` via the Mandatory Verification Manifest (`CONFIRMED_PASS` | `CONFIRMED_DEFECT` | `UNVERIFIABLE_WITH_REASON`) plus independent audit checks.

4. **0-Token Deterministic Forensics (`forensics.py`) + Stage 3 + True-CEO Arbiter:**
   - Programmatically verifies `file:line`, `evidence_quote`, Stage 0 receipt counts, and Verifier log/artifact provenance without spawning LLM forensic-reader subagents.
   - Stage 3 feeds each critic `findings_for_persona()` first (`verifier_agent.py`), runs Borda peer review + sycophancy audit, and sends all inputs to the **True-CEO Arbiter** (`second_pass=true`), which makes autonomous human-replacement decisions recorded in 5-section ADRs.
   - Standalone `agy -p` runs auto-delete ephemeral sessions after audit logging (`COUNCIL_KEEP_AGY_SESSIONS=1` to keep) so `/resume` stays clean.

5. **Per-Project Ledger, Findings Registry & Single-Source Plugin (`ledger.py`, `findings_registry.py`):**
   - Per-project SQLite WAL DB (`~/.gemini/council/projects/<project-slug>-<hash>/ledger.db`, `busy_timeout=15000`, `BEGIN IMMEDIATE`) eliminates cross-project contention, paired with lock-free `runs/<session-id>/<datetime>-<run-id>/` artifact dirs, immutable `adr/ADR-*.md/.json`, and `findings.json` + `~/.gemini/council/index.json` (with legacy `~/.gemini/council/ledger.db` read fallback).
   - Install or update the symlinked `agy` plugin + `mcp_config.json` on any host via `council install --target agy`.

## MCP Tools (`ServerName="council"`)

Always pass **`ServerName="council"`** and **`session_id=<conversation-id>`**. Canonical tools (plus `council_*` aliases):
- `prepare_blind_envelope` / `adjudicate_verdicts`
- `gate` / `review_diff` / `review_claim` / `evaluate` / `query` / `decision` / `review_plan` / `preflight`

```bash
PYTHONPATH=/home/ubuntu/dev/council/src/libs /home/ubuntu/dev/council/.venv/bin/python -m council.cli ledger list --json
PYTHONPATH=/home/ubuntu/dev/council/src/libs /home/ubuntu/dev/council/.venv/bin/python -m council.cli install --target agy
```
