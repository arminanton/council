# 📜 Changelog

All notable changes to Council. Newest first.

## 🛡️ 2.0.1 — Unified v2.0 Pipeline, True Zero-Tool Isolation & Anti-Eternal-Loop Hardening

### Pipeline & Zero-Tool Isolation
- **Unified `run_council_v2()` (`deliberation.py`, `server.py`, `cli.py`):** First-class 4-stage pipeline executing Stage 0 (`prepare_blind_envelope`) -> Stage 1 (stateless critics) -> Stage 2 (single deep Verifier) -> Stage 2.5 (0-token forensics) -> Stage 3 (stateless True-CEO Arbiter + `adjudicate_verdicts`), wired cleanly into `gate()` and `review_diff()` with honest `format_gate_summary()` output.
- **True Stateless Zero-Tool Isolation (`client.py`, `prompts.py`, `deliberation.py`):** Stage 1 critics and Stage 3 Arbiter now execute `agy-bin` inside an ephemeral `0700` temp workspace containing a `PreToolUse` deny-all hook and `--output-format stream-json`, counting `tool_calls` on `ModelResponse` and explicitly raising `ValueError` on banned `model="inherit"`.
- **Immutable Stage 0 Snapshots (`deliberation.py`, `git_state.py`, `parsing.py`):** Persists `runs/<session-id>/<datetime>-<run-id>/stage0.json` and `dossier.md` keyed by `git_state_hash` (removing arbitrary 900s mid-run expiry), raises default `COUNCIL_RECENT_COMMIT_WINDOW` to `3600`s with optional `base_ref`, and decouples citation validity (`has_fabricated_citations`) from structural JSON validity (`parse_ok`).

### Verification, Forensics, Packaging & Findings Integrity
- **Installer & Uninstall (`profiles.py`, `cli.py`):** Preserves unresolved `.venv/bin/python` symlinks (`pyvenv.cfg`) in `mcp_config.json`, runs a post-install `import mcp, council.server` smoke check (non-zero exit on failure), warns when `agy-bin` is absent, and adds `council uninstall --target agy`.
- **Fail-Open Verification & Receipt Fixes (`verification.py`, `deliberation.py`, `verifier_agent.py`):** Rejects exit-code-masking `||`/`;` and trailing `true`/`echo`/`:`, runs pipelines with `bash -o pipefail -c` and single commands with `shell=False` + process-group timeout kills, handles relocated venv console script shebangs, classifies receipt categories strictly by executed command argv, marks file reads `unverified`, and records `verification_skipped_reason`.
- **Stage 2 Verifier & Forensics (`verifier_agent.py`, `forensics.py`, `parsing.py`):** Fixes `build_brief_attributed` 120-char VR key collisions, unifies `COUNCIL_PROVIDER` + `COUNCIL_VERIFIER_STRATEGY` routing with fail-closed behavior for non-structured providers, adds `O_NONBLOCK` FIFO protection and `\n`-only JSONL splitting (U+2028/U+2029 safe), replaces `is_intentional_noop` denylist with explicit allowlist, requires strict integer `exit_code == 0` for fallback pass receipts, and supports ellipsis-joined quote verification without false `FABRICATED_CITATION` escalation.
- **Autonomous Decisions & Scoped Findings Registry (`parsing.py`, `findings_registry.py`, `ledger.py`):** Preserves `autonomous_decisions` in `coerce_arbiter()`, adds `FIX_REQUIRED`, prevents persisting `FIXED` on `deny` verdicts, scopes auto-close strictly to touched diff files with non-empty `commit_sha`, and stabilizes `compute_finding_key()` deduplication.

### Anti-Eternal-Loop, Watchdog, Hooks & Static Checks
- **Normalized Loop Watchdog (`watchdog.py`, `probes.py`, `client.py`, `verifier_agent.py`):** Strips ANSI escapes, spinners, timestamps, elapsed timers, and token counters to detect `VERIFIER_LOOPING` (`COUNCIL_VERIFIER_REPEAT_MAX=15`), adds 1s interruptible sleep loops, lowers default `COUNCIL_VERIFIER_MAX_WALL_S` to `1200`s, enforces process-group cleanup (`start_new_session=True` / `os.killpg`), rejects `<= 0` timeouts unless `COUNCIL_ALLOW_UNBOUNDED=1`, enforces outer thread join deadlines, and adds `COUNCIL_RETRY_BUDGET_S=240` + per-provider consecutive-timeout circuit breaker.
- **Persistent Round State & Stop-Hook Caps (`ledger.py`, `deliberation.py`, `contract.py`, `stop_stage0.py`, `hooks.json`):** Adds `round_state` table enforcing `COUNCIL_MAX_ROUNDS=5` and non-converging blocker fingerprinting -> `ESCALATED_TO_HUMAN`, fixes `RefinementChurnTracker`, raises stop-hook timeout to `15`s with `3`-per-hash / `8`-per-session caps and `900`s `COUNCIL_SUBAGENT_WAIT_TTL_S`, fixes `RunStore.cancel()` atomicity, and closes sockets via context manager in `daemon_client.py`.
- **Diff-Scoped `pyright` & `tsc` (`autocheck.py`):** Adds diff-hunk-scoped `pyright --outputjson` and `tsc --noEmit` checks alongside `ruff`, `mypy`, and `cargo clippy`.

## 🏛️ 2.0.0 — Single Deep Verifier, Stateless Critics, 0-Token Forensics & Per-Project Ledgers

### Architecture & Quota Efficiency
- **Ground-Truth Dossier (`dossier.py`, `autocheck.py`):** Stage 0 now builds a shared numbered dossier containing the unified diff, enclosing AST/signature bodies, direct callers, diff-scoped `ruff`/`mypy`/`cargo clippy` receipts, `slop_scan`, and prior `findings_registry` entries.
- **Stateless Zero-Omission Critics (`prompts.py`, `schemas.py`, `parsing.py`):** Critics run as fast pure-text calls over the Ground-Truth Dossier under a production-release finality contract (`findings[]`, `verification_requests[]`, `checked_and_clear[]`), banning silent downgrading of concrete defects into `assumptions`.
- **Single Deep Verifier in `tmux` + Heartbeat Watchdog (`watchdog.py`, `verifier_agent.py`):** Replaced the rigid 180s cutoff with an isolated `tmux` (or `herdr`/`subprocess`) session monitored by active pane/log/CPU heartbeats (`VERIFIER_STALLED` only on true freezes) and a 100% Verification Manifest completeness check.
- **0-Token Deterministic Forensics (`forensics.py`):** Replaced 3–5 LLM forensic-auditor subagents with deterministic quote, line-range, Stage 0 receipt count, and Verifier log/artifact provenance verification.
- **Explicit Model Lanes (`config.py`, `client.py`, `deliberation.py`):** Added `COUNCIL_BUDGET_PROFILE` (`production` | `quota_saver`), `COUNCIL_VERIFIER_MODEL`, and explicit direct model IDs while rejecting `"inherit"`.

### Storage, Plumbing & Host Installation
- **Per-Project SQLite WAL Ledgers & Findings Registry (`ledger.py`, `findings_registry.py`):** Isolated SQLite DBs per project (`~/.gemini/council/projects/<slug>/ledger.db`, `busy_timeout=15000`, `BEGIN IMMEDIATE`) + lock-free `runs/<session-id>/<datetime>-<run-id>/` artifact dirs + `index.json` + legacy `ledger.db` read fallback + autonomous 5-section Decision ADRs + cross-run `findings_registry`.
- **Plumbing & Stale-Server Resilience (`server.py`, `deliberation.py`):** Normalized `dict` vs `list[dict]` `critic_verdicts` and `"approve"`/`"reject"` aliases, auto-invoked 0-token forensics when `critic_session_audits` is omitted, and added `_council_code_fingerprint` auto-reexec when the live stdio MCP server is stale.
- **Single-Source `agy` Plugin & One-Command Installer (`src/integrations/agy/plugin/`, `profiles.py`, `cli.py`):** Canonical plugin assets live in-repo and install via `council install --target agy` (symlinking `~/.gemini/config/plugins/the-council`, configuring `mcp_config.json`, and validating via `agy-bin plugin validate`).
- **P1–P4 Verification & Client Hardening (`verification.py`, `client.py`):** Added path normalization (`///etc/passwd`, bare `/`), expanded `_READ_PATH_CONFINED_VERBS`, `cargo fmt -- --check` support, multi-segment `resolve_confined_venv_command`, `run_verifications` `repo_wd`, `python3`-only venv Landlock probing, and single-line inline `{` JSON extraction.

## 🛡️ 1.2.0: True-CEO Hardening, Kernel Sandbox Isolation & Lossless Forensic Dossiers

### Security & Sandbox Hardening
- **Daemon & Runstore (`daemon.py`, `daemon_client.py`, `server.py`, `runstore.py`):** Added `effective_env` drift detection (excluding spawn-stripped vars), narrow explicit exception logging, and expanded `job_key` isolation across arbiter/verifier/builder/model/sandbox/non-git env overrides.
- **REST API & SSRF-Pinned Fetch (`api.py`, `evidence.py`, `openapi.yaml`):** Enforced `COUNCIL_API_ALLOWED_WORKDIR` across `workdir` and `repo_path`, validated `ui_url` against private/loopback bypasses, and synced OpenAPI 3.1 schema with `api.py` routes & panels (`ceo_gate`, `ship_gate_audited`, `workdir`, `ui_url`, `stage0`, `blind`, `session_id`, `veto`, `git_state_hash`).
- **Browser Probes (`probes.py`, `browser_backends.py`, `derail_repro.py`):** Replaced hardcoded NVM Node v22 paths with semver-sorted dynamic discovery, added `isLocalhost` + `isTargetOrigin && isTargetLoopback` same-origin loopback allowance while blocking cross-origin loopback/private subrequests, and confined `file://` probes strictly to non-hidden files inside `workdir`.
- **Kernel Stage 0 Sandbox (`verification.py`):** Implemented Landlock ABI 1..N + ephemeral `$HOME` + scrubbed env isolation inside `_build_landlock_preexec`, stripping `USER`/`LOGNAME`/`USERNAME`/`SSH_AUTH_SOCK` and blocking real `$HOME`, `/etc/passwd`, `~/.gemini/council/ledger.db`, and hidden dotfiles with kernel `EACCES`.
- **Non-Git Hashing & Timeouts (`git_state.py`, `verifier_agent.py`, `cli.py`, `provenance.py`, `deliberation.py`):** Changed non-git hashing to unlimited by default with explicit env-overridable caps and diagnostics, raised `COUNCIL_VERIFIER_CHECK_TIMEOUT` and `COUNCIL_STAGE0_CHECK_TIMEOUT` defaults to 300s (`COUNCIL_VERIFIER_TIMEOUT` remains 180s) and `COUNCIL_DIFF_CAP` to 512KiB with full untracked diff pointer, added `--no-evidence-search` (`evidence_search=True` default on `review-claim`), and preserved `GENERIC`/`assistant` tool entries in provenance transcripts.

### True-CEO Forensic Engine & Dossiers
- **Contracts & Schemas (`prompts.py`, `schemas.py`, `parsing.py`, `deliberation.py`):** Added structured `findings` arrays on deliberator outputs, explicit `forensic_audit` status classification (`CLEAN | TOOL_ERROR | LAZY_NO_READ | FABRICATED_CITATION | TIMED_OUT`), `finding_dispositions`, `dropped_bugs`, and `fix_plan` on True-CEO Arbiter outputs, and file manifests in `build_blind_envelope`.
- **Personas, Panels & Sycophancy (`persona-roster.yaml`, `sycophancy.py`):** Fixed `persona-roster.yaml` YAML syntax for standard `yaml.safe_load` compatibility across all 30 personas / 10 panels / 8 presets, and added generic rubber-stamp + cross-critic copy-paste boilerplate detection.
- **Lossless ADR Dossiers (`ledger.py`):** Removed 50KB silent payload truncation; now writes full lossless JSON (`ADR-*.json` + SHA-256) and complete Markdown tables (Critics Verdict & Findings, Forensics & Dropped-Bugs Audit, Arbiter Synthesis & Fix Plan, Stage 0 Ground Truth).

## 🚀 1.1.1 — Harness-agnostic decoupling + tool-using verification

Council is decoupled from any single host. It runs on its **own venv** (bundles
its own `mcp`, `openai`, and a vendored `pysqlite3` for FTS5/trigram), so it works
under Hermes, the Copilot CLI, Codex, or any orchestrator.

### Added
- **Two/three-pass tool-using verification** (`verifier_agent.py`): personas
  surface what they cannot confirm (falsifiers/assumptions); the engine runs ONE
  unbiased verifier over them — a real tool-using `copilot`/`codex` agent (bounded
  allowlist + hard timeout) or universal web-search on text lanes — then the
  personas re-decide, each seeing findings for **its own** concerns (no
  cross-persona contamination). General across all providers; skipped in `fast`
  mode; `COUNCIL_VERIFIER=0` disables. Knobs: `COUNCIL_VERIFIER_TIMEOUT` /
  `_TOOLS` / `_EFFORT` (default `medium`) / `_CONTEXT`.
- **`council install --target hermes|copilot|both`** with an interactive host
  prompt; `install_into_copilot` writes `council-*.agent.md` for the Copilot CLI.

### Changed
- **Renamed** package `hermes_council` → `council`; binaries
  `hermes-council-server` → `council-server`, `hermes-council` → `council`,
  `hermes-council-attach` → `council-attach` (old names kept as symlinks; a
  `hermes_council` import shim remains for back-compat).
- **Self-contained `hermes` provider lane** — runs on Council's own venv (only
  extra dep is `openai`); auth is still fully inherited from the host's
  `auxiliary_client` (Council never handles auth).
- Default workspace `~/.hermes/council/workspace` → `~/.council/workspace`; legacy
  config path `~/.hermes-council/config.yaml` → `~/.council/config.yaml`.
- Docs and skills de-branded to the harness-neutral name **Council**.

## 🎚️ 1.1.0 — Opt-in anti-sycophancy rigor for gate-class tools

Adds env-controlled rigor knobs to the `gate` and `preflight` tools so an
operator (or an autopilot's terminal gate) can dial up anti-sycophancy strength
for the decisions that matter most, without making routine high-frequency gates
slower or more expensive. Backward compatible: defaults are unchanged.

### Added
- **`COUNCIL_GATE_MODE`** (`fast`/`standard`/`deep`, default `fast`): deliberation
  depth for gate-class calls. `deep` adds the contrarian lens and a second
  Arbiter pass that rechecks agreement bias.
- **`COUNCIL_GATE_PEER_REVIEW`** (`0`/`1`, default `0`): adds the anonymous Borda
  peer-ranking pass to gate-class calls — the structural anti-sycophancy lever.
- **`COUNCIL_GATE_PANEL`** (default unset): run a named panel for gate-class
  calls, e.g. `ship_gate_audited` (security/compliance/pre-mortem/oracle/evidence
  + sycophancy auditor, second pass, accuracy ceiling).
- Recommended strong terminal gate:
  `COUNCIL_GATE_MODE=deep COUNCIL_GATE_PEER_REVIEW=1 COUNCIL_GATE_PANEL=ship_gate_audited`.

### Notes
- Defaults preserve the original behavior exactly (`mode=fast`, no peer review,
  no panel), so existing callers are unaffected.
- A configured `COUNCIL_GATE_PANEL` that the running config has not loaded
  degrades to mode-only rigor instead of raising — the gate stays fail-safe.
- `verdict_only=true` still forces the compact low-latency path and overrides
  the rigor opt-in.

## 🎉 1.0.0 — First public release

First public, installable release. Built on the adversarial-council concept from
[NousResearch/hermes-agent #848](https://github.com/NousResearch/hermes-agent/pull/848)
and the original [Ridwannurudeen/hermes-council](https://github.com/Ridwannurudeen/hermes-council)
(v0.1.1) — a substantially rewritten and extended engine.

### Packaging
- Self-contained project layout (`./src` updatable runtime + `./workspace`
  durable user state); ships with an empty workspace skeleton.
- Portable launchers deriving all paths from their own location; `LICENSE` (MIT)
  preserving the original copyright notice. Offline pytest suite runs from a
  fresh clone with no provider key.

### Carried forward (from the 0.2.x–0.4.x rebuild line)
- Real persona deliberation engine (no hollow/canned verdicts).
- Host-native backend reusing the user's configured provider/model/auth; plus
  codex-cli / copilot-cli / gemini-cli / offline lanes and per-persona model lanes.
- Durable, re-attachable run daemon: single-flight dedup, result cache,
  self-recovery reaper, hard wall-clock bounds.
- Curated 24-persona roster, 9 bounded panels (incl. `ship_gate_audited`), 6 presets.
- Anonymous peer review (Borda), engine-enforced accuracy ceiling, sycophancy auditing.
- SSRF-guarded evidence fetch/search with citation-quality scoring.
- stdio + streamable-HTTP + SSE MCP transports and a REST API.
- RL/DPO signals (`CouncilEvaluator`), council-vs-single benchmark harness.
- 24 spawnable `council-*` profiles + agent defs for Kanban orchestration.

## 🧠 0.3.0 — Real persona deliberation

The deliberation engine previously called the model and then discarded its
reasoning, emitting identical hardcoded schema fields ("hollow council"). 0.3.0
makes the council actually deliberate.

### Added
- **Hermes-native backend** (`COUNCIL_PROVIDER=hermes`): stateless chat-completion
  through Hermes' `auxiliary_client`, reusing the user's configured provider+model
  +auth (incl. Copilot/Codex OAuth). Council now runs on the model the user already
  has, with no external CLI. `COUNCIL_HERMES_SRC` / `COUNCIL_HERMES_PROVIDER` /
  `COUNCIL_HERMES_MODEL` / `COUNCIL_HERMES_TIMEOUT`.
- **Structured persona output**: SOUL system prompts + strict JSON contracts;
  robust JSON extraction/coercion; honest degradation (`parse_ok`) instead of
  silent canned output.
- **Engine-enforced accuracy ceiling** from sources/confidence/disagreement/parse
  health (not model self-report).
- **Sycophancy auditor**: deterministic agreement-bias scoring -> confidence cap +
  optional forced Devil's-Advocate pass.
- **Anonymous peer review** (`peer_review=true`): Response A/B/C -> invalid-ballot
  rejection -> Borda aggregate -> fed to the Arbiter.
- **Deep-mode second arbiter pass**.
- **Fault tolerance**: one critic failing degrades and continues; all-failed raises.
- **Curated 24-persona roster + named panels** (`anti_sycophancy`, `architecture`,
  `ship_gate`, `product_strategy`, `research_review`) + **presets** promoted into
  source defaults. `preset=` across engine/MCP/CLI.
- **Council -> Hermes profile generator** (`council profiles
  list|generate|sync`): `council<name>` profiles with SOUL.md + tags, opt-in sync.
- **Skills**: `council-verify`, `council-review`, `council-gate`; tightened
  `multi-perspective-analysis`.

### Changed
- `standard` stays bounded (`truth`, 3 critics) even with the 24-persona roster.
- Real verdicts (`allow`/`deny`/`conditional`) and per-persona confidence replace
  the constant `conditional` / `0.5x` placeholders.

### Fixed
- Obsolete `DummyProc` test (streaming subprocess interface) — suite was red.
- Source tree cleaned (removed `.bak` cruft; ignore future backups).

## 🌱 0.2.0 — INIT-governed bootstrap
- Pristine `COUNCIL_SRC` / durable `COUNCIL_WORKSPACE` split, config bootstrap,
  `.custom` overlay resolver, bounded panel selection, MCP/CLI surfaces, CLI
  provider lanes (codex/copilot/gemini), audit logging.
