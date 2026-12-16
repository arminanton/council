---
trigger: always_on
---

# The Council v2.0 (True-CEO Adversarial Gate)

Before finishing any non-trivial code edit, architecture change, specification, migration, UI verification, or risky operation, ensure a fresh **The Council** True-CEO verdict is recorded for the current `git_state_hash`:

- **CRITICAL MCP Server Name:** Always pass `ServerName="council"` on every `call_mcp_tool` call (`prepare_blind_envelope`, `adjudicate_verdicts`, `gate`, `review_diff`, `review_claim`, `evaluate`, `query`, `decision`, `review_plan`, `preflight`). **NEVER** pass `"the-council"` or `"council-ceo"` as `ServerName` (`the-council` is the plugin name; `council` is the registered MCP server name).

1. **Primary Mode (v2.0 Durable CLI / Daemon + Single Deep `tmux` Verifier, Explicit Model Lanes):**
   - **Ban `Model="inherit"`:** Never spawn Council critics/verifiers/arbiters with `Model="inherit"` (which leaks Neon/Opus/Sonnet across N subagents). Use explicit direct model IDs via `COUNCIL_BUDGET_PROFILE` (`production` default or `quota_saver`) or `COUNCIL_DELIBERATOR_MODEL` / `COUNCIL_VERIFIER_MODEL` / `COUNCIL_ARBITER_MODEL` / `COUNCIL_MODEL_<PERSONA>`.
   - **Strict Session Isolation:** Always pass `"session_id": "<conversation-id>"` so Stage 0 caches, per-project `runs/<session-id>/<datetime>-<run-id>/` artifacts, and ledger rows stay isolated across parallel sessions. Never use shared `/tmp/council_*` paths; store temporary scratch files strictly inside `<appDataDir>/brain/<conversation-id>/scratch/council-<run>/` and remove immediately after `adjudicate_verdicts`.
   - **v2.0 Four-Stage Pipeline:**
     1. **Stage 0 (0 tokens):** Engine runs `pytest`/`cargo test`, diff-scoped `ruff`/`mypy`/`clippy`, `slop_scan`, `deception`, and probes, and builds the shared **Ground-Truth Dossier** (`dossier.py`: diff, numbered enclosing AST bodies, direct callers, receipts, and prior entries from `findings_registry`).
     2. **Stage 1 (Stateless Zero-Omission Critics):** 6 to 8+ `snake_case` critics run as fast pure-text calls over the Ground-Truth Dossier with production-release finality (no omitting or downgrading defects into `assumptions`), outputting `findings[]`, `verification_requests[]`, and `checked_and_clear[]`.
     3. **Stage 2 (1 Deep Tool-Using Verifier in `tmux` + Heartbeat Watchdog):** One Verifier answers 100% of `verification_requests[]` plus an independent deep audit (tests, Playwright/Camoufox UI flows, desktop/TUI screenshots, caller tracing, test-vacuity checks) with active progress monitoring (kills only on true stall `VERIFIER_STALLED`, never arbitrary 180s cutoffs).
     4. **0-Token Forensics + Stage 3 + True-CEO Arbiter:** Deterministic `forensics.py` verifies every `file:line`, `evidence_quote`, Stage 0 count, and Verifier log/artifact claim at 0 tokens; critics re-decide on `findings_for_persona()`; True-CEO Arbiter issues autonomous human-replacement decisions (`FIXED` | `ACCEPTED_TRADEOFF` | `NOT_APPLICABLE` | `DEFERRED_NON_BLOCKING`), 5-section Decision ADRs, and updates per-project `~/.gemini/council/projects/<slug>/ledger.db` + `findings.json`.

2. **Mandatory Hardened Single-Shot Fix & Live Chat Reporting:**
   - **No "Second Try" Mindset:** Before applying fixes, map every finding to root causes, callers, type contracts, and error paths; apply all fixes and regression tests atomically; prove `ruff`/`mypy`/tests pass (host + Landlock) and prove every new test fails if the fix is reverted; capture fresh UI screenshots when UI files changed.
   - **Anti-Eternal-Loop & Churn Protection:** Hard cap `COUNCIL_MAX_ROUNDS` (default `5`) and non-converging blocker fingerprinting in `ledger.round_state` transition repeated non-allow blocks to `ESCALATED_TO_HUMAN` (preserving `verdict="deny"` intact), and never swallow `CONFIRMED_BLOCKER` defects.
   - **Mandatory Immediate 3-Table Chat Output:** Immediately after every Council run completes (never deferred across plan handoffs), print directly in chat: (1) **Critics Verdict & Verification Requests Table**, (2) **Deterministic Forensics & Verifier Manifest Table**, and (3) **Arbiter Synthesis & 5-Section Decision/Fix Table**.

Never conclude substantive code changes with unresolved Stage 0 blockers, grounded vetoes, or without a fresh `allow` / non-veto `conditional` verdict matching the repository's `git_state_hash`.
