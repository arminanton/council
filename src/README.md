<div align="center">

# 🏛️ Council

**A persona-first adversarial deliberation runtime for autonomous agents.**

Convene a panel of independent single-lens critics plus a separate Arbiter to
pressure-test a question, claim, plan, or diff, and get back a verdict whose
confidence is *capped by evidence*, not by how agreeable the answer is.

</div>

---

> 💡 **The core idea: diversity comes from personas, not providers.** The same
> model the user already has wears each persona via an isolated, stateless call
> ("load a different SOUL into the model, unaware of prior context"). You do
> **not** need several paid subscriptions. Multiple CLIs/providers are an
> optional escalation, never a prerequisite.

## 🎯 Why it exists

LLMs tend to agree with the user. Council attacks that directly:

- 🔍 **One lens per critic.** Each deliberator argues only from its assigned lens
  and is told *not* to balance or synthesize, that is the Arbiter's job.
- 📑 **Structured anti-sycophancy contract.** Every critic must return `claim`,
  `confidence`, `evidence`, `assumptions`, `falsifier`, `user_agreement_risk`,
  `best_counterargument`, `key_points`, `sources`.
- 🧭 **Engine-enforced accuracy ceiling.** Confidence is capped when no verifiable
  sources are attached, critic confidence is low, critics disagree sharply, or a
  pass fails to return structured output, regardless of what the model claims.
- 🪞 **Engine-enforced sycophancy auditor.** Deterministically scores
  agreement-bias signals and can force a Devil's-Advocate pass and cap
  confidence, works the same on strong and weak models.
- 🗳️ **Optional anonymous peer review.** Critics' answers are anonymized (Response
  A/B/C), ranked, invalid ballots rejected, aggregated with Borda scoring, and
  the ranking is handed to the Arbiter as data.

## ⚡ Quick start

```bash
export COUNCIL_SRC=/path/to/council/src
export COUNCIL_WORKSPACE=/path/to/council/workspace

# Antigravity (agy): symlink src/integrations/agy/plugin -> ~/.gemini/config/plugins/the-council & configure MCP
PYTHONPATH=$COUNCIL_SRC/libs python -m council.cli install --target agy
# Cleanly uninstall agy plugin + only the "council" MCP entry (preserving all other MCP servers)
PYTHONPATH=$COUNCIL_SRC/libs python -m council.cli uninstall --target agy

# Hermes / diagnostics / query
$COUNCIL_SRC/bin/council doctor --json
$COUNCIL_SRC/bin/council query "Should we auto-merge any PR that passes CI?" --mode deep --peer-review --json
```

## 🏛️ Council v2.0 Architecture

```mermaid
flowchart LR
    S0["Stage 0: Ground-Truth Dossier\nLandlock tests + ruff/mypy/pyright/tsc/clippy\nslop_scan + Findings Registry\nImmutable runs/<sid>/<ts>-<run-id>/stage0.json"]
    S1["Stage 1: Stateless Critics\nZero-tool 0700 temp workspace\nPreToolUse deny-all hook\nExplicit budget profile lanes"]
    S2["Stage 2: Single Deep Verifier\nIsolated tmux + Heartbeat Watchdog\nNormalized spinner/loop detection\n100% Verification Manifest"]
    S25["Stage 2.5: 0-Token Forensics\nVerbatim/ellipsis quote check\nO_NONBLOCK + U+2028 JSONL\nAllowlisted noop & receipt audit"]
    S3["Stage 3: True-CEO Arbiter\nStateless synthesis + 5-section ADR\nPer-project SQLite WAL ledger\nround_state + findings_registry"]
    S0 --> S1 --> S2 --> S25 --> S3
```

### Anti-Eternal-Loop State Machine

```mermaid
stateDiagram-v2
    [*] --> FULL: Round 1 (base_sha snapshot)
    FULL --> DONE: allow + stage0_all_passed
    FULL --> DELTA_VERIFY: deny (round < COUNCIL_MAX_ROUNDS)
    DELTA_VERIFY --> DONE: allow + stage0_all_passed
    DELTA_VERIFY --> DELTA_VERIFY: deny with shrinking blockers (round < cap)
    DELTA_VERIFY --> ESCALATED_TO_HUMAN: round >= COUNCIL_MAX_ROUNDS or non-converging blockers (round >= 3)
    ESCALATED_TO_HUMAN --> [*]: verdict=conditional + unclosed_blockers (stop hook allows)
    DONE --> [*]
```

- **Stage 0 & Ground-Truth Dossier (`dossier.py`, `autocheck.py`):** Runs tests inside Landlock ABI 1..N + diff-scoped `ruff`/`mypy`/`pyright`/`tsc`/`cargo clippy` + `slop_scan` + `deception`, and persists immutable `runs/<session-id>/<datetime>-<run-id>/stage0.json` + `dossier.md` keyed by `git_state_hash` (no mid-run 900s expiry).
- **Stateless Zero-Omission Critics (`prompts.py`, `config.py`, `client.py`):** 6 to 8+ `snake_case` critics run inside an ephemeral `0700` workspace with a `PreToolUse` deny-all hook over explicit model lanes (`COUNCIL_BUDGET_PROFILE=production|quota_saver`; `Model="inherit"` raises `ValueError`), emitting `findings[]` and `verification_requests[]`.
- **Single Deep Verifier (`watchdog.py`, `verifier_agent.py`):** Runs in an isolated `tmux` session monitored by a normalized progress heartbeat watchdog (`COUNCIL_VERIFIER_REPEAT_MAX=15`, `COUNCIL_VERIFIER_MAX_WALL_S=1200`), killing stalled or spinner-looping runs with `VERIFIER_STALLED` / `VERIFIER_LOOPING` and enforcing a 100% Verification Manifest.
- **0-Token Forensics, Round State & Per-Project Ledgers (`forensics.py`, `ledger.py`, `findings_registry.py`, `deliberation.py`):** Programmatically verifies quotes, line numbers, receipt counts, and Verifier logs; enforces `COUNCIL_MAX_ROUNDS` (default `5`), `COUNCIL_RETRY_BUDGET_S` (default `240`s), and non-convergence escalation (`ESCALATED_TO_HUMAN`); stores decisions, `round_state`, `findings_registry`, and 5-section ADRs in `~/.gemini/council/projects/<slug>/ledger.db` (SQLite WAL + `BEGIN IMMEDIATE`).

## 🔌 Providers (backends)

| `COUNCIL_PROVIDER` | Behavior |
|---|---|
| ⭐ `hermes` (recommended) | Stateless chat-completion through Hermes' own `auxiliary_client`, reuses the user's configured provider+model+auth (incl. Copilot/Codex OAuth, OpenRouter, direct keys). No external CLI required. |
| 🧩 `codex-cli` / `copilot-cli` / `gemini-cli` | Optional escalation lanes via installed CLIs. |
| 🧪 `offline` | Deterministic schema-valid stub for tests/CI. No network. |

> For `hermes`: set `COUNCIL_HERMES_SRC` (or run under the Hermes venv). Override
> the target with `COUNCIL_HERMES_PROVIDER` / `COUNCIL_HERMES_MODEL`; otherwise
> the user's Hermes main provider+model is used. Tune with
> `COUNCIL_HERMES_TIMEOUT`.

## 🎛️ Modes, panels, presets

- **Modes:** `standard` → `truth` (7 critics), `fast` → `fast` (6 critics),
  `deep` → `deep` (7 critics + a second arbiter pass).
- **Named panels (10 total, all >= 6 critics):** `truth`, `fast`, `deep`,
  `anti_sycophancy`, `architecture`, `ship_gate`, `ship_gate_audited`, `ceo_gate`,
  `product_strategy`, `research_review`.
- **Presets (8 aliases via `--preset` / `preset=`):** `balanced`, `security`,
  `audited`, `ceo`, `arch`, `product`, `research`, `adversarial`.
- **Explicit:** `--personas a,b,c` or `--panel <name>`.

> ⚖️ Default mode is **bounded**: `standard` runs the bounded `truth` panel,
> never every registered persona, even though the roster ships 30 personas.

## 🎭 Roster

**5 core personas** (advocate, skeptic, oracle, contrarian, arbiter) plus **25
curated anti-sycophancy, code-gate, and UI/desktop verification lenses**.

<details>
<summary><b>See the full 30-persona roster</b></summary>

<br/>

Evidence auditor · assumption hunter · pre-mortem analyst · devil's advocate
(general + code-gate) · simplicity champion · budget hawk · chief of staff ·
security auditor · compliance officer · scalability architect · maintainability
advocate · DX critic · user advocate · design critic · business strategist ·
innovation explorer · methodologist · harsh referee · sycophancy auditor ·
security investigator · slop & stub hunter · test integrity auditor ·
architecture critic · UI & desktop interaction verifier.

Full lens definitions live in `defaults/personas/persona-roster.yaml`; the main
[README](../README.md#-the-personas) documents what each one catches.

</details>

## 🧰 MCP tools

`council_query`, `council_review_claim`, `council_evaluate`, `council_decision`,
`council_review_plan`, `council_review_diff`, `council_gate`, `council_preflight`.
Register via `integrations/hermes/mcp-config.example.yaml`.

## 🤖 Hermes profiles

`council profiles {list,generate,sync}` turns each persona into a `council<name>`
Hermes profile (`SOUL.md` + `profile.yaml` tagged `[council, <kind>]` + a minimal
`config.yaml` that inherits the user's model), so personas can be orchestrated as
Hermes tasks / Kanban workers. Sync into `HERMES_HOME` only with explicit
`--apply`; non-council profiles are never touched.

## 📦 Runtime contract

- `COUNCIL_SRC`: pristine, upgradeable source clone (`libs/`, `bin/`, `defaults/`,
  `integrations/`, `tests/`). **Runtime never writes here.** Do not put local
  personas, panels, profile mappings, logs, cache, or config in this tree.
- `COUNCIL_WORKSPACE`: durable local state + overlays (config, audit, reports,
  cache, and your persona/panel/profile/skill customizations).
- `COUNCIL_CONFIG`: explicit config override; a missing explicit file is an error.

### 🧩 Customization overlay

User overrides live in `COUNCIL_WORKSPACE` and merge with source defaults via
`.custom` policy (`replace` / `append` / `prepend`, with maintainer-forced
overrides for incompatible schema changes). Run `council doctor` to see the
effective resolution of every resource.

The launcher injects `src/libs` onto `PYTHONPATH`; Council is not pip-installed as
the source of truth.
