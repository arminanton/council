<div align="center">

<img src="assets/council-logo.svg" alt="Council" width="150" height="150" />

# Council

### 🏛️ A dedicated judgment layer for autonomous agents

**Before your agent ships a plan, changes code, accepts a claim, or runs a risky
command, Council convenes a panel of independent critic personas that argue,
dissent, verify with real tools, and return a calibrated, structured verdict —
not another confident chain-of-thought.**

<br/>

[![License: MIT](https://img.shields.io/badge/License-MIT-8b5cf6.svg?style=flat-square)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.0.0-2dd4bf.svg?style=flat-square)](src/CHANGELOG.md)
[![Tests](https://img.shields.io/badge/tests-offline%20verified-22c55e.svg?style=flat-square)](src/tests)
[![Personas](https://img.shields.io/badge/personas-30-f59e0b.svg?style=flat-square)](#-the-personas)
[![MCP](https://img.shields.io/badge/MCP-stdio%20%C2%B7%20HTTP%20%C2%B7%20SSE-6366f1.svg?style=flat-square)](#-tools)
[![Harness](https://img.shields.io/badge/harness-agnostic-0ea5e9.svg?style=flat-square)](#-tools)

<br/>

**Harness-agnostic** — runs as an MCP server (stdio / HTTP / SSE) or a REST API,
so any host (Copilot CLI, Claude, Codex, Cursor, Gemini, or your own orchestrator)
can call it. Single-subscription friendly: the diversity comes from *personas*,
not from paying for many providers.

[Why it exists](#-why-it-exists) · [Personas](#-the-personas) · [Tools](#-tools) · [Verification](#-tool-using-verification-twothree-pass) · [Quickstart](#-quickstart) · [Docs](#-documentation--examples)

</div>

---

## 💡 Why It Exists

Autonomous agents fail not on syntax but on **judgment**: an overconfident plan,
a weak claim accepted because it sounded authoritative, an unsafe command, a diff
that looks plausible but breaks a boundary. A single model reviewing its own work
tends to **agree with itself**.

Council forces **structured disagreement** — multiple lenses explicitly told *not*
to balance — and a separate Arbiter that reads their raw outputs as data and
refuses to treat user preference as truth. When being *confidently wrong* is
expensive, you convene the Council.

<div align="center">

| Without Council | With Council |
|:--|:--|
| 🤖 One model grades its own homework | 🎭 30 independent lenses argue and dissent |
| 📝 A confident essay | 📊 A calibrated verdict + confidence capped by evidence |
| 🤝 Agreement bias goes unchecked | 🪞 A sycophancy auditor forces a counter-pass |
| 💬 "Looks fine to me" | 🔎 A tool-using verifier actually checks the claim |
| ❓ No clear next step | ✅ `required_checks` + a safe reversible alternative |

</div>

---

## ✨ Headline Features

<details>
<summary><b>What Council does — click to expand</b></summary>

<br/>

<div align="center">

| | Feature | What it does |
|:--:|:--|:--|
| 🛫 | **Preflight risky actions** | Review deploys, migrations, file ops, and public messages *before* execution. Returns a verdict, the blocking risks, the required checks, and a safer alternative. |
| 🔍 | **Review plans & diffs** | Stress-test implementation plans and code diffs for bugs, missing tests, integration failures, security regressions, and weak assumptions. |
| ✅ | **Stress-test claims & decisions** | Fact-check a claim or compare options against explicit criteria, and get one recommended path with its risks and gaps. |
| 🎭 | **Adversarial deliberation** | 30 lenses across 10 curated panels expose disagreement; the Arbiter synthesizes a calibrated verdict instead of an essay. |
| 🗳️ | **Anonymous peer review** | Personas rank each other's anonymized outputs (Borda); the Arbiter receives the aggregate ranking and a disagreement map. |
| ♻️ | **Durable & re-attachable** | Runs are owned by a long-lived daemon, so a dropped connection never orphans work; an identical re-issue re-attaches or reuses the cached verdict. |
| 🔎 | **Tool-using verification** | Stateless critics emit `verification_requests[]` over the Ground-Truth Dossier; **ONE** deep Verifier in an isolated `tmux` session with a progress heartbeat watchdog checks everything with real tools (tests, Playwright/Camoufox UI, desktop/TUI screenshots); 0-token `forensics.py` verifies every quote/line/log claim; critics re-decide on their own concerns. |
| 💾 | **Per-project Ledger & Findings Registry** | Each repository stores its own SQLite WAL `ledger.db`, immutable 5-section ADRs, lock-free `runs/<session-id>/` artifacts, `round_state` anti-eternal-loop circuit breaker (`COUNCIL_MAX_ROUNDS=5` -> `ESCALATED_TO_HUMAN`), and `findings_registry` (`OPEN` / `FIX_REQUIRED` / `FIXED` / `ACCEPTED_TRADEOFF` / `NOT_APPLICABLE` / `DEFERRED_NON_BLOCKING`). Manage Antigravity installation with `council install --target agy` and `council uninstall --target agy`. |
| 🧩 | **Persona profiles** | Every persona is also a spawnable `council-*` profile + agent definition for Kanban / task orchestration. |

</div>

</details>

---

## 🚀 What Makes This Version Different

<details>
<summary><b>Feature-by-feature comparison vs. the original 5-persona council</b></summary>

<br/>

<div align="center">

| | Capability | Original | 🏛️ Council (this build) |
|:--:|:--|:--|:--|
| 🎭 | **Personas** | 5 | **30** — 5 core + 19 anti-sycophancy lenses + 6 True-CEO code/UI gate specialists |
| 🧩 | **Bounded panels** | ❌ | **10** — truth · anti_sycophancy · architecture · ship_gate(+audited) · ceo_gate · product_strategy · research_review · fast · deep |
| 🎚️ | **Presets** | ❌ | **8** — balanced · security · audited · ceo · arch · product · research · adversarial |
| 🗳️ | **Anonymous peer review** | ❌ | **✅ Borda** aggregate + disagreement map |
| 🧭 | **Accuracy ceiling** | ❌ | **✅ Engine-enforced** — caps confidence when evidence is thin or critics disagree |
| 🔎 | **Tool-using verification** | ❌ | **✅ Two/three-pass** — one unbiased verifier agent checks open items with real tools (or web search), personas re-decide |
| 🪞 | **Sycophancy audit** | ❌ | **✅** scores agreement bias, can force a Devil's-Advocate re-deliberation |
| 🔌 | **Provider lanes** | OpenRouter/OpenAI | **hermes / in-process** (host-native) · codex-cli · copilot-cli · gemini-cli · offline |
| ♻️ | **Durability** | dies with the connection | **✅ Daemon owns the run** — re-attach · single-flight dedup · self-recovery reaper |
| ⏱️ | **Wall-clock safety** | read-timeout only | **✅ Hard wall-clock bound** per backend call (kills dripping-stream hangs) |
| 🤖 | **Persona orchestration** | ❌ | **30 spawnable `council-*` profiles** + agent defs for Kanban |
| 🧠 | **RL / DPO signals** | pairs + rewards | **✅ `CouncilEvaluator`** — normalized rewards, DPO pairs from peer-ranking |
| 🌐 | **Evidence retrieval** | URL fetch + search | **✅ SSRF-guarded** fetch + search **+ citation-quality scoring** that relaxes the ceiling |
| 📡 | **Transport** | stdio | **stdio + streamable-HTTP + SSE MCP + REST API** |
| ⚡ | **Low-latency gate** | ❌ | **✅ `verdict_only`** compact mode |
| 📊 | **Benchmarks** | roadmap | **✅ Council-vs-single-model harness** + planted-flaw dataset |
| 🏷️ | **Tool names** | `mcp_council_council_*` | **`mcp_council_*`** (clean) + legacy aliases |
| 📦 | **Layout** | pip package | **`./src`** (updatable) + **`./workspace`** (durable user state) |

</div>

</details>

---

## 🎭 The Personas

**30 critics, each holding exactly one lens.** The same model wears every persona
through an isolated, stateless call, so diversity comes from *role + lens + the
deliberation contract*, not from juggling providers. Every critic is told **not
to balance** (balancing is the Arbiter's job), so nobody softens their finding to
sound reasonable. A curated **panel** decides which lenses fire for a given
question; the `standard` council never wakes all 30 at once.

### ⭐ The Core Five

The original council. Present in the default `truth`/`deep` panels.

| | Persona | The one job it holds |
|:--:|---|---|
| 📣 | **Advocate** | Steelman the proposal, argue its strongest *useful* case and name the assumptions it rests on. Never strawmans the opposition. |
| 🔍 | **Skeptic** | Hunt falsifiers, hidden assumptions, weak or missing evidence, and user-agreement risk. Assumes the confident answer hides a gap until proven otherwise. |
| 🔮 | **Oracle** | Ground everything in evidence quality, base rates, and uncertainty. Names what is known, what is unknown, and the single check that most reduces doubt. |
| ♟️ | **Contrarian** | Argue the neglected, unpopular, non-obvious path the group is most likely to dismiss. |
| ⚖️ | **Arbiter** | Synthesize the critics into one verdict *without* treating user preference as truth. Separates what the user wants from what the evidence supports. |

### 🛡️ The 25 specialist lenses

The anti-sycophancy, code-gate, and UI/desktop verification roster. Each is a domain expert with a single sharp question.

<details>
<summary><b>🔬 Truth &amp; assumptions</b> — 4 lenses that attack the reasoning itself</summary>

<br/>

| | Lens | What it catches |
|:--:|---|---|
| 📑 | **Evidence Auditor** | Factual support, citations, base rates, source quality. Distrusts any assertion not backed by a verifiable artifact, and says so. |
| 🕵️ | **Assumption Hunter** | The hidden, load-bearing assumptions. States exactly what must be true for the claim to hold. |
| ⏳ | **Pre-mortem Analyst** | Assumes the plan already failed six months out and explains why, mechanism by mechanism, ranked by likelihood × blast radius. |
| 😈 | **Devil's Advocate** | Argues the strongest contrary case from a hostile-but-informed position, even when the conclusion sounds reasonable. Disagrees productively. |

</details>

<details>
<summary><b>🏗️ Engineering &amp; architecture</b> — 5 lenses that pressure-test the build</summary>

<br/>

| | Lens | What it catches |
|:--:|---|---|
| 🔐 | **Security Auditor** | Security, privacy, abuse, auth, secret-handling, data exposure. Applies STRIDE/MITRE thinking and assumes an adversary is reading. |
| ✂️ | **Simplicity Champion** | Overengineering, unnecessary complexity, premature abstraction, YAGNI violations. Proposes the simplest viable alternative. |
| 📈 | **Scalability Architect** | Whether the approach survives 10× growth in users, data, traffic, or team, and names the first bottleneck to break. |
| 🔧 | **Maintainability Advocate** | Whether a future engineer can understand, test, debug, and safely modify this. Flags knowledge silos and irreversible coupling. |
| 🧰 | **DX Critic** | Developer ergonomics, error messages, debugging surface, observability, ease of local reproduction. |

</details>

<details>
<summary><b>💰 Cost, delivery &amp; compliance</b> — 3 lenses that keep it shippable and legal</summary>

<br/>

| | Lens | What it catches |
|:--:|---|---|
| 🦅 | **Budget Hawk** | Cost, time, operational burden, opportunity cost. Quantifies where possible; flags scope inflation and hidden recurring costs. |
| 🗂️ | **Chief of Staff** | Converts debate into actionable decision logic and sequencing. Names the next reversible step and strips the theatrics. |
| 📜 | **Compliance Officer** | Regulatory, contractual, audit, license, and process constraints. Flags anything that violates declared policy or creates legal exposure. |

</details>

<details>
<summary><b>🎨 Product, users &amp; research</b> — 6 lenses that check it helps a real human</summary>

<br/>

| | Lens | What it catches |
|:--:|---|---|
| 🙋 | **User Advocate** | Whether the proposal helps the user's *real* goal, not just the literal request. Surfaces unstated needs. |
| 🖼️ | **Design Critic** | Usability, UX coherence, visual hierarchy, accessibility, communication quality. |
| 📊 | **Business Strategist** | Strategy alignment, value capture, revenue impact, positioning, competitive surface. |
| 💡 | **Innovation Explorer** | Non-obvious alternatives, relevant recent art the author may not know, emerging approaches that reframe the problem. |
| 🧪 | **Methodologist** | Research and evaluation methodology, experimental design, statistical reasoning, reproducibility. |
| 📝 | **Harsh Referee** | The hostile peer reviewer who is not paid to be nice. Rejects unless the work is actually new, correct, and significant. |

</details>

### 🪞 The meta-lens: Sycophancy Auditor

One persona does not judge the *proposal*, it judges the **panel**. The Sycophancy
Auditor inspects the other critics for agreement bias: tone-matching, an absent
counterargument, a missing falsifier, confidence inflation. When the council is
just telling the user what they want to hear, it **forces a Devil's-Advocate
re-deliberation** and demands the confidence be lowered before synthesis. It is
the reason a friendly panel cannot quietly rubber-stamp a bad idea.

### 🧩 Which lenses each panel fires

A panel is a bounded bundle of lenses plus the Arbiter. Pass `panel=` (or the
friendly `preset=` alias). Every panel below also runs the **Arbiter**; a ✅ in
*2nd pass* means a second Arbiter synthesis re-checks the panel for agreement bias.

| Panel (`preset`) | Lenses it convenes | 2nd pass |
|---|---|:--:|
| 🎯 `truth` (`balanced`) | Skeptic · Oracle · Advocate · Contrarian · Evidence Auditor · Assumption Hunter · Pre-mortem Analyst | — |
| ⚡ `fast` | Skeptic · Oracle · Devil's Advocate (Code-Gate) · Evidence Auditor · Assumption Hunter · Pre-mortem Analyst | — |
| 🌊 `deep` | Skeptic · Oracle · Advocate · Contrarian · Devil's Advocate · Evidence Auditor · Pre-mortem Analyst | ✅ |
| 🥊 `anti_sycophancy` (`adversarial`) | Skeptic · Devil's Advocate · Assumption Hunter · Evidence Auditor · Pre-mortem Analyst · Sycophancy Auditor | ✅ |
| 🏛️ `architecture` (`arch`) | Security Auditor · Simplicity Champion · Scalability Architect · Maintainability Advocate · DX Critic · Architecture Critic | ✅ |
| 🚢 `ship_gate` (`security`) | Security Auditor · Compliance Officer · Pre-mortem Analyst · Oracle · Sycophancy Auditor · Devil's Advocate (Code-Gate) | ✅ |
| 🔒 `ship_gate_audited` (`audited`) | Security Investigator · Slop & Stub Hunter · Test Integrity Auditor · Devil's Advocate (Code-Gate) · Architecture Critic · Pre-mortem Analyst · Compliance Officer · Sycophancy Auditor | ✅ |
| ⚖️ `ceo_gate` (`ceo`) | Security Investigator · Slop & Stub Hunter · Test Integrity Auditor · Devil's Advocate (Code-Gate) · Architecture Critic · Pre-mortem Analyst | ✅ |
| 📦 `product_strategy` (`product`) | Business Strategist · User Advocate · Design Critic · Innovation Explorer · Budget Hawk · Chief of Staff | — |
| 🔬 `research_review` (`research`) | Methodologist · Harsh Referee · Evidence Auditor · Assumption Hunter · Oracle · Contrarian | ✅ |

> 🛠️ **Make them yours.** Add or override any persona in
> `workspace/personas/persona-roster.yaml` and any panel in
> `workspace/panels/panels.yaml`. Workspace overrides never touch `./src`, so an
> update never clobbers your roster.

---

## 🧰 Tools

Tool names are short; under the `council` server they surface as `mcp_council_query`
etc. (legacy `council_*` aliases also work).

| Tool | Purpose | Best use |
|------|---------|----------|
| 🧠 `query` | General adversarial deliberation | Complex questions with no obvious answer |
| 🚦 `gate` | Fast safety decision | `allow` / `conditional` / `deny` before an action |
| 🛫 `preflight` | Gate with explicit checks | Deploy, migration, irreversible command |
| 📋 `review_plan` | Plan review | Implementation plan before coding |
| 🔬 `review_diff` | Diff review | Code changes before commit or PR |
| ✅ `review_claim` | Claim review | Fact-check / stress-test a statement |
| ⚖️ `decision` | Option comparison | Pick one path from several |
| 📐 `evaluate` | Content quality critique | Specs, research, generated answers |

`query` and `gate` also accept `verdict_only=true` → a compact
`{verdict, confidence, required_checks, safe_alternative, ...}` (no raw
deliberations) for low-latency gating. `query` accepts `evidence_search=true`
(+ optional `evidence_urls`) to fetch and cite verified sources.

### Modes (breadth ↔ cost)

| Mode | Deliberators | Use |
|------|-------------|-----|
| ⚡ `fast` | 6 critics + Arbiter | Bounded fast gate |
| 🎯 `standard` | 7 critics + Arbiter | Default review (`truth`) |
| 🌊 `deep` | 7 critics + second Arbiter pass | High-stakes or contentious decisions |

Panels keep runs **bounded** — `standard` council never accidentally invokes all
30 personas. For a hard decision, add `peer_review=true`.

---

## 🔎 Tool-using verification (Council v2.0 4-Stage Pipeline)

Council personas are **stateless text reasoners** — they run inside an ephemeral `0700` temp workspace with a `PreToolUse` deny-all hook so they cannot burn quota running parallel tool loops. Instead, Stage 0 assembles an immutable **Ground-Truth Dossier** (`dossier.py`: diff, enclosing AST bodies, callers, tests, diff-scoped `ruff`/`mypy`/`pyright`/`tsc`/`clippy`, `slop_scan`, and prior `findings_registry` entries saved to `runs/<session-id>/<datetime>-<run-id>/stage0.json`), critics emit `findings[]` and `verification_requests[]`, and **ONE** deep Verifier executes live checks in an isolated `tmux` session guarded by a normalized progress heartbeat watchdog (`COUNCIL_VERIFIER_REPEAT_MAX=15`, `COUNCIL_MAX_ROUNDS=5` -> `ESCALATED_TO_HUMAN`, `COUNCIL_RETRY_BUDGET_S=240`):

```mermaid
flowchart LR
    subgraph S0["⓪ Stage 0 · Ground-Truth Dossier (0 tokens)"]
        direction TB
        S0A["🧪 pytest/cargo + diff-scoped ruff/mypy/clippy<br/>+ slop_scan + deception + probes"] --> S0B["📄 Numbered enclosing AST bodies<br/>+ direct callers + Findings Registry"]
    end
    subgraph P1["① Stage 1 · Stateless Critics (6–8+ lenses)"]
        direction TB
        A["🎭 Production-release zero-omission contract"] --> B["🚩 Emit findings[] +<br/>verification_requests[]"]
    end
    subgraph V["② Stage 2 · ONE Deep Verifier (tmux + Watchdog)"]
        direction TB
        C["🧾 build_brief_attributed<br/>100% request ID manifest"] --> D{runner?}
        D -->|tmux / agy / agent| E["🛠️ Isolated tmux + Heartbeat Watchdog<br/>tests · Playwright/Camoufox UI · desktop/TUI screenshots<br/><i>kills ONLY on true stall (VERIFIER_STALLED)</i>"]
        D -->|local_readonly / search| F["🔒 Landlock local_readonly /<br/>SSRF-guarded search"]
    end
    subgraph FP["③ 0-Token Forensics & Stage 3 Synthesis"]
        direction TB
        G["🔍 forensics.py: check every file:line,<br/>quote, Stage 0 count & tmux log"] --> H["⚖️ Attributed re-decision +<br/>True-CEO Arbiter (5-section ADR + per-project DB)"]
    end
    S0 ==> P1 ==> V ==> FP

    style S0 fill:#0f172a,stroke:#64748b,stroke-width:2px,color:#e2e8f0
    style P1 fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#e2e8f0
    style V fill:#292524,stroke:#f59e0b,stroke-width:2px,color:#e2e8f0
    style FP fill:#14532d,stroke:#22c55e,stroke-width:2px,color:#e2e8f0
```

The findings are surfaced in the result (`result["verification"]` with `strategy`,
`brief`, and per-finding `status`/`detail`/`personas`) and relax the accuracy
ceiling exactly like a verified citation. Verification is a **general capability**
across every provider and every entry point (MCP tool call, autopilot auto-review),
gated by cost: it is skipped in `fast` mode and can be disabled with
`COUNCIL_VERIFIER=0`.

---

## ⚡ Quickstart

<details>
<summary><b>Register the MCP server, run the daemon, install personas &amp; skills</b></summary>

<br/>

This build ships as a self-contained project, not a pip package — `./src` holds
the updatable runtime, `./workspace` holds durable user state that survives updates.

### 1. Point your agent at the council MCP server

Add to your host's MCP config (Copilot CLI, Claude, Cursor, Codex, Gemini, Hermes,
… — see [`examples/integrations.md`](examples/integrations.md) for every client):

```yaml
mcp_servers:
  council:
    command: /path/to/council/src/bin/council-server
    env:
      COUNCIL_SRC: /path/to/council/src
      COUNCIL_WORKSPACE: /path/to/council/workspace
      COUNCIL_PROVIDER: hermes          # reuse your host's configured model
      COUNCIL_HERMES_TIMEOUT: "180"     # per-call wall-clock bound (seconds)
      COUNCIL_MAX_PARALLEL: "3"
```

`COUNCIL_PROVIDER=hermes` reuses whatever model/provider/auth your host already
has (Copilot, Codex, OpenRouter, direct keys). To use an external CLI lane
instead, set `COUNCIL_PROVIDER` to `codex-cli`, `copilot-cli`, or `gemini-cli`.

Then reload MCP (e.g. `/reload-mcp` or restart). Tools appear with clean names —
`mcp_council_query`, `mcp_council_gate`, and so on (the legacy
`mcp_council_council_*` aliases remain for back-compat; set
`COUNCIL_LEGACY_TOOL_NAMES=0` to hide them).

### 2. (Optional) Run the durable daemon

The adapter auto-starts the daemon on first use, but for always-warm, self-healing
operation run it under a supervisor:

```bash
council/run-daemon.sh                                   # one-off
systemctl --user enable --now council-daemon.service    # or as a user service
council/src/bin/council-server --daemon-status          # status
```

### 3. Install into a host (`agy`, `hermes`, `copilot`)

Single-command host setup (keeps `~/.gemini/config/plugins/the-council` symlinked directly to `src/integrations/agy/plugin/` so `git pull` updates engine and plugin together):

```bash
# Antigravity (agy): symlinks plugin + writes ~/.gemini/config/mcp_config.json + runs agy-bin plugin validate
PYTHONPATH=src/libs .venv/bin/python -m council.cli install --target agy

# Hermes / Copilot CLI / all hosts
council install --target hermes          # ~/.hermes: agent defs + spawnable profiles
council install --target copilot         # ~/.copilot: council-*.agent.md agent defs
council install --target all             # hermes + copilot + agy
```

> Fresh host setup from scratch: `git clone ... && cd council && uv venv .venv && uv pip install --python .venv/bin/python -r src/requirements.txt && PYTHONPATH=src/libs .venv/bin/python -m council.cli install --target agy`.

### 4. (Optional) Install the usage skills

The packaged skills (including `using-council`, which teaches an agent how to
drive every tool/mode/panel) live under `src/defaults/skills/council/`. Sync them
into your host's skills directory through your normal skill-install step.

</details>

---

## 🧪 Verification

<details>
<summary><b>Run the offline suite + smoke a live verdict</b></summary>

<br/>

```bash
# offline, deterministic — no network, no provider key
COUNCIL_SRC=$PWD/src COUNCIL_WORKSPACE=$PWD/workspace PYTHONPATH=$PWD/src/libs \
  python -m pytest src/tests/ -q
python src/tests/test_daemon_control.py    # daemon: dedup, cache, cancel, reaper, fallback

# smoke a real verdict (uses your configured lane)
src/bin/council-server --call-tool gate \
  --args-json '{"action":"deploy","risk_level":"low"}'
```

</details>

---

## ⚙️ Configuration

<details>
<summary><b>Full environment-variable reference</b> — sensible defaults ship out of the box</summary>

<br/>

Set in the MCP server `env` block (or the environment):

| Variable | Description | Default |
|---|---|---|
| `COUNCIL_PROVIDER` | Backend lane: `hermes`, `codex-cli`, `copilot-cli`, `gemini-cli`, `offline` | `offline` |
| `COUNCIL_MODEL` | Model for persona calls | provider default |
| `COUNCIL_HERMES_TIMEOUT` | Per-call wall-clock bound (s) for the `hermes` lane | `150` |
| `COUNCIL_MAX_PARALLEL` | Max parallel deliberators | `3` |
| `COUNCIL_SRC` | Path to the updatable source tree | auto |
| `COUNCIL_WORKSPACE` | Path to durable user state | `<src>/../workspace` |
| `COUNCIL_DAEMON` | `0` disables daemon delegation (always in-process) | `1` |
| `COUNCIL_DAEMON_MAX_JOBS` | Daemon worker concurrency | `4` |
| `COUNCIL_RESULT_TTL` | Cached-verdict reuse window (s) | `900` |
| `COUNCIL_CEILING_FAST` / `_STANDARD` / `_DEEP` | Reaper wall-clock ceilings (s) | `420` / `900` / `1500` |
| `COUNCIL_ARBITER_MODEL` / `COUNCIL_DELIBERATOR_MODEL` | Per-role model lane override | run default |
| `COUNCIL_MODEL_<PERSONA>` | Per-persona model lane (e.g. `COUNCIL_MODEL_SKEPTIC`) | per-role/default |
| `COUNCIL_BUDGET_PROFILE` | Explicit direct-model budget profile (`production` or `quota_saver`; never uses `inherit`) | `production` |
| `COUNCIL_VERIFIER_MODEL` | Explicit model override for the Stage 2 Verifier | per profile |
| `COUNCIL_VERIFIER_RUNNER` | Stage 2 Verifier runner (`tmux`, `herdr`, or `subprocess`) | `tmux` |
| `COUNCIL_VERIFIER_HEARTBEAT_S` | Progress watchdog poll interval (s) | `20` |
| `COUNCIL_VERIFIER_STALL_S` | Stall window (s) with zero pane/log/CPU progress before `VERIFIER_STALLED` | `120` |
| `COUNCIL_VERIFIER_MAX_WALL_S` | Extreme runaway safety ceiling (s) for `tmux` Verifier | `3600` |
| `COUNCIL_STAGE0_STATIC_CHECKS` | Run diff-scoped `ruff`/`mypy`/`cargo clippy` in Stage 0 (`1`/`0`) | `1` |
| `COUNCIL_LEDGER_LAYOUT` | Ledger directory layout (`per_project` or `legacy`) | `per_project` |
| `COUNCIL_AUTO_REEXEC_STALE` | Auto-reexec MCP stateful tools if running stdio server code fingerprint is stale (`1`/`0`) | `1` |
| `COUNCIL_EVIDENCE_SEARCH` | Enable DuckDuckGo evidence search | `0` |
| `COUNCIL_VERIFIER` | Enable the two/three-pass tool-using verification (skipped in `fast` mode regardless) | `1` |
| `COUNCIL_VERIFIER_TIMEOUT` | Hard wall-clock bound (s) for the verifier agent | `180` |
| `COUNCIL_VERIFIER_CHECK_TIMEOUT` | Per-check command timeout (s) inside local read-only verification | `300` |
| `COUNCIL_STAGE0_CHECK_TIMEOUT` | Per-check command timeout (s) inside Stage 0 autocheck | `300` |
| `COUNCIL_STAGE0_SANDBOX` | Stage 0 Landlock + ephemeral `$HOME` isolation (`1`/`0`/`off`) | `1` |
| `COUNCIL_STAGE0_EXTRA_RO_PATHS` | Additional colon-separated safe read-only paths for Landlock | unset |
| `COUNCIL_DIFF_CAP` | Envelope diff char cap before external artifact pointer | `512000` |
| `COUNCIL_NONGIT_MAX_FILES` / `_BYTES` | Optional file/byte caps for non-git dir hashing (`0` = unlimited) | unlimited |
| `COUNCIL_VERDICT_TTL_SECONDS` | Fresh ledger verdict max age (s) for Stop gate | `86400` |
| `COUNCIL_VERIFIER_TOOLS` | Bounded tool allowlist for the copilot/codex verifier | `shell,read,fetch` |
| `COUNCIL_VERIFIER_EFFORT` | Reasoning effort for the verifier agent (falls back to `COUNCIL_REASONING_EFFORT`) | `medium` |
| `COUNCIL_VERIFIER_CONTEXT` | Verifier context window tier (`long`/`long_context` for large reads) | CLI default |
| `COUNCIL_GATE_MODE` | Rigor of `gate`/`preflight` deliberation: `fast`/`standard`/`deep` | `fast` |
| `COUNCIL_GATE_PEER_REVIEW` | Add anonymous peer review to gate-class calls | `0` |
| `COUNCIL_GATE_PANEL` | Named panel for gate-class calls (e.g. `ship_gate_audited`) | unset |
| `COUNCIL_LEGACY_TOOL_NAMES` | Expose `council_*` tool aliases | `1` |
| `COUNCIL_HTTP_HOST` / `COUNCIL_HTTP_PORT` | Bind for `--http`/`--sse`/`--api` | `127.0.0.1` / `8848` |
| `COUNCIL_API_TOKEN` | Bearer token for the REST API | unset (open on loopback) |
| `COUNCIL_API_ALLOWED_WORKDIR` | Colon-separated root(s) restricting REST `workdir` | unset (required for non-loopback) |
| `COUNCIL_API_ALLOW_LOOPBACK_UI_URL` | Allow loopback `ui_url` on authenticated remote REST API (`1`/`0`) | `0` |

### Per-persona model lanes

Run different personas on different models — e.g. a strong Arbiter over cheap
critics, or a code-specialized model for the security lens:

```bash
COUNCIL_ARBITER_MODEL=claude-opus-4.7 \
COUNCIL_DELIBERATOR_MODEL=claude-haiku-4.5 \
COUNCIL_MODEL_SECURITY_AUDITOR=gpt-5.3-codex \
  council-server
```

Resolution order per persona: roster `provider`/`model` field → `COUNCIL_*_<PERSONA>`
→ `COUNCIL_ARBITER_*` / `COUNCIL_DELIBERATOR_*` → run default. Each result's
`meta.lanes` / `meta.distinct_models` report exactly what every persona used.

</details>

---

## 📚 Documentation & Examples

- [`examples/integrations.md`](examples/integrations.md) — register the MCP in
  Claude Desktop/Code, GitHub Copilot, VS Code, Cursor, Gemini CLI, Codex CLI,
  Antigravity (agy), Zed, IntelliJ/JetBrains, and over HTTP/SSE.
- [`examples/api_usage.md`](examples/api_usage.md) + [`openapi.yaml`](openapi.yaml)
  (served at `/openapi.json` and `/openapi.yaml`) — REST API: curl, Python,
  in-process, and HTTP/SSE MCP.
- [`examples/benchmark_matrix.md`](examples/benchmark_matrix.md) — measured
  capability + latency matrix across every mode/panel/preset/feature.
- [`examples/plan_review.md`](examples/plan_review.md),
  [`diff_review.md`](examples/diff_review.md),
  [`gate_and_evidence.md`](examples/gate_and_evidence.md) — task-shaped walkthroughs.

Regenerate the matrix anytime:
`python -m council.benchmarks.feature_matrix --live --markdown`.

---

## 🗂️ Project Layout

```mermaid
graph TD
    ROOT(["📦 council/"]):::root
    ROOT --> SRC["🟢 src/<br/><i>updatable runtime, ships releases</i>"]:::src
    ROOT --> WS["🟡 workspace/<br/><i>durable user state, survives updates</i>"]:::ws
    ROOT --> EX["🔵 examples/<br/><i>usage + integration guides</i>"]:::ex
    ROOT --> API_SPEC["📜 openapi.yaml<br/><i>REST API spec</i>"]:::misc
    ROOT --> DOCS["📖 README.md · LICENSE · run-daemon.sh"]:::misc

    SRC --> BIN["bin/council-server"]:::srcleaf
    SRC --> LIB["libs/council/"]:::srcleaf
    SRC --> DEF["defaults/<br/>personas · panels · profiles · skills"]:::srcleaf
    SRC --> TST["tests/ + benchmarks dataset"]:::srcleaf

    LIB --> CORE["🧠 server · deliberation · client · runstore · dossier"]:::lib
    LIB --> DUR["♻️ daemon · daemon_client · watchdog<br/><i>durability + tmux liveness</i>"]:::lib
    LIB --> FEAT["🛡️ evidence · peer_review · sycophancy · forensics · findings_registry"]:::lib
    LIB --> IFACE["🔌 api · cli · audit · ledger"]:::lib
    LIB --> VER["🔎 verifier_agent · verification · autocheck<br/><i>Landlock + deep Verifier</i>"]:::lib
    LIB --> INT["🔗 integrations/agy/plugin · integrations/hermes"]:::lib
    LIB --> RL["🧮 rl/ — CouncilEvaluator (rewards + DPO)"]:::lib
    LIB --> BENCH["📊 benchmarks/ — matrix + council-vs-single"]:::lib

    WS --> WSD["personas · panels · config · audit · runs · state"]:::wsleaf
    EX --> EXD["integrations · api_usage · benchmark_matrix · plan/diff/gate"]:::exleaf

    classDef root fill:#3b0764,stroke:#a855f7,stroke-width:3px,color:#f5f3ff
    classDef src fill:#14532d,stroke:#22c55e,stroke-width:2px,color:#dcfce7
    classDef ws fill:#422006,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    classDef ex fill:#0c4a6e,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe
    classDef misc fill:#1e293b,stroke:#64748b,stroke-width:2px,color:#e2e8f0
    classDef lib fill:#052e16,stroke:#22c55e,color:#dcfce7
    classDef srcleaf fill:#166534,stroke:#4ade80,color:#f0fdf4
    classDef wsleaf fill:#1c1917,stroke:#f59e0b,color:#fef3c7
    classDef exleaf fill:#082f49,stroke:#38bdf8,color:#e0f2fe
```

<details>
<summary><b>📋 Annotated source tree</b> (every file, one line each)</summary>

<br/>

```text
council/
  src/                      # updatable runtime (ships releases)
    bin/council-server
    libs/council/
      server.py             # MCP adapter (stdio/http/sse) + stale-server re-exec
      daemon.py             # durable run owner (unix socket, reaper, dedup)
      daemon_client.py      # adapter↔daemon client + auto-start
      runstore.py           # content-hash store, cache, cancel, ceilings
      deliberation.py       # panels/modes orchestration + Arbiter + evidence wiring
      dossier.py            # Stage 0 Ground-Truth Dossier (AST bodies + callers + findings)
      forensics.py          # 0-token deterministic quote/line/receipt/log forensic verifier
      findings_registry.py  # per-project SQLite + JSON Findings & Resolutions Registry
      ledger.py             # per-project SQLite WAL ledgers, 5-section ADRs, run artifact dirs
      watchdog.py           # isolated tmux + heartbeat liveness watchdog
      peer_review.py        # anonymous Borda peer ranking
      personas.py           # roster/panel/preset resolution (30 snake_case personas)
      profiles.py           # council-* profile + agy symlink plugin installer
      client.py             # provider lanes, budget profiles (no inherit), ephemeral agy clean
      evidence.py           # SSRF-guarded fetch/search + citation scoring
      verifier_agent.py     # single deep Verifier + Verification Manifest + local_readonly
      verification.py       # Landlock ABI 1..N sandbox + Cargo/venv confinement
      autocheck.py          # scoped project tests + diff-scoped ruff/mypy/clippy
      api.py                # REST API (starlette/uvicorn) + OpenAPI serving
      audit.py              # run-cache inspection + calibration stats
      cli.py                # council CLI (install --target agy/doctor/audit/stats/smoke/ledger)
      rl/evaluator.py       # CouncilEvaluator: rewards + DPO pairs
      benchmarks/           # feature_matrix + council-vs-single harness + datasets
      prompts.py / parsing.py / schemas.py / sycophancy.py / resources.py
    integrations/
      agy/plugin/           # canonical symlinked agy plugin (rules, skills, Stop hook)
      hermes/               # Hermes MCP config example
    defaults/
      personas/persona-roster.yaml   panels/panels.yaml   profiles/index.yaml
      skills/council/                # packaged skills (incl. using-council)
    tests/                  # offline pytest suite + daemon control suite
  workspace/                # durable user state (survives updates)
    personas/  panels/  config/  audit/  runs/  state/
  examples/                 # integrations.md · api_usage.md · benchmark_matrix.md
                            #   plan_review.md · diff_review.md · gate_and_evidence.md
  openapi.yaml              # REST API spec (served at /openapi.json)
  run-daemon.sh             # daemon launcher
  README.md  LICENSE  openapi.yaml
```

</details>

---

## 🏛️ Architecture

<details>
<summary><b>How a tool call flows through the adapter, daemon, and worker</b></summary>

<br/>

```text
Any host (Copilot CLI · Claude · Codex · Cursor · Gemini · your orchestrator)
    │  MCP stdio / HTTP / SSE tool call (mcp_council_*)   — or REST POST /v1/council/{tool}
    ▼
council server (stdio adapter)
    │  submit + poll (re-attachable by content hash)
    ▼
council daemon  ◄── systemd / auto-start ──► durable result cache
    │
    ├─ single-flight dedup        (identical queries share one run)
    ├─ self-recovery reaper       (per-mode wall-clock ceilings)
    └─ run_council()
         ├─ parallel deliberators (panel-selected lenses, one lens each)
         │     each call is wall-clock bounded (no dripping-stream hangs)
         ├─ optional tool-using verification (one unbiased verifier agent)
         ├─ optional sycophancy audit → may force a Devil's-Advocate pass
         ├─ optional anonymous peer review (Borda ranking + disagreement)
         └─ Arbiter
               ├─ separates user-want vs evidence vs safest path vs likely-wrong
               ├─ applies the accuracy ceiling
               └─ emits the structured JSON verdict
```

If the daemon is unreachable the adapter transparently falls back to in-process
deliberation, so the council never goes dark.

### Call flow

```mermaid
sequenceDiagram
    autonumber
    participant Client
    participant Adapter
    participant Daemon
    participant Cache
    participant Worker
    participant LLM
    Note over Client,LLM: Adapter = MCP stdio/http/sse or REST /v1 · Worker = run_council() · LLM = model lane(s)
    Client->>Adapter: tool call (query / gate / ...)
    Adapter->>Adapter: normalize name + hash args
    Adapter->>Daemon: submit(tool, args)
    Daemon->>Cache: lookup by content hash
    alt cached verdict (fresh)
        Cache-->>Daemon: result
        Daemon-->>Adapter: cached (instant)
    else identical run in flight
        Daemon-->>Adapter: re-attach to running job
    else new run
        Daemon->>Worker: dispatch (bounded worker pool)
        Worker->>Worker: Stage 0 tests + ruff/mypy/clippy + dossier.py
        opt evidence_search
            Worker->>Worker: SSRF-guarded fetch + citation scoring
        end
        Worker->>LLM: Stage 1 stateless critics (explicit direct models, no tools)
        LLM-->>Worker: findings[] + verification_requests[]
        opt Stage 2 deep verification
            Worker->>LLM: 1 Verifier in tmux + Heartbeat Watchdog
            LLM-->>Worker: Mandatory Verification Manifest + artifacts
        end
        Worker->>Worker: 0-token forensics.py (lines, quotes, receipts, log provenance)
        opt peer_review
            Worker->>LLM: anonymous Borda ranking
            LLM-->>Worker: ballots
        end
        Worker->>LLM: True-CEO Arbiter synthesis + 5-section autonomous decisions
        LLM-->>Worker: structured verdict + Findings Registry update
        Worker-->>Cache: persist result + per-project ledger.db/ADR
        Worker-->>Daemon: result
        Daemon-->>Adapter: result
    end
    Adapter-->>Client: JSON verdict
    Note over Daemon,Worker: tmux watchdog kills only on true stall (VERIFIER_STALLED)
    Note over Adapter,Daemon: stale stdio MCP auto-reexecs on HEAD; daemon fallback never goes dark
```

The REST API (`/v1/council/{tool}`) and the MCP transports share this exact
path — see [`examples/api_usage.md`](examples/api_usage.md) and
[`openapi.yaml`](openapi.yaml).

</details>

---

## 📤 Output Contract

<details>
<summary><b>What every deliberator and the Arbiter return</b></summary>

<br/>

Every deliberator returns a single JSON object:

```jsonc
{
  "claim": "...",                 "confidence": 0.0,
  "evidence": [],                 "assumptions": [],
  "falsifier": "...",             "user_agreement_risk": "...",
  "best_counterargument": "...",  "key_points": [],  "sources": []
}
```

The Arbiter returns the synthesis, which **separates** the questions a single
model usually blurs together:

```jsonc
{
  "what_user_seems_to_want": "...",
  "what_evidence_supports": "...",
  "safest_reversible_path": "...",
  "most_likely_wrong_point": "...",
  "fastest_uncertainty_reducing_check": "...",
  "accuracy_ceiling_applied": true,
  "accuracy_ceiling_reason": "no critic attached verifiable sources",
  "verdict": "conditional",
  "required_checks": ["..."],
  "safe_alternative": "..."
}
```

The **accuracy ceiling** is engine-enforced, not model self-reported: confidence
is capped when no sources are attached, mean critic confidence is low, critics
disagree sharply, or any pass returned unparseable output. A polished but
unsupported answer cannot earn a high score.

</details>

---

## 🧠 RL / Evaluator, Evidence, and Transports

<details>
<summary><b>Reward signals, SSRF-guarded evidence, transports, audit &amp; benchmarks</b></summary>

<br/>

**RL / DPO signals.** Use the Council as a reward + preference source:

```python
from council.rl import CouncilEvaluator
ev = CouncilEvaluator(mode="standard", peer_review=True)
v = ev.evaluate(content="Ship after tests pass.", question="Safe to deploy?", criteria=["safety", "rollback"])
reward = ev.normalized_reward(v)     # float in [-1, 1], damped by the accuracy ceiling
pairs  = ev.dpo_pairs(v.raw)         # [{prompt, chosen, rejected, margin}] from peer ranking
```

**Evidence + citations (SSRF-guarded).** Set `evidence_search=true` (and/or pass
`evidence_urls`). The engine fetches public URLs only — loopback, private,
link-local, CGNAT, and cloud-metadata IPs are blocked *before* any request and
re-checked on every redirect — strips them to snippets, and scores citation
quality. Results separate `verified_sources` (we fetched) from model `sources`,
and high-quality citations relax the accuracy ceiling. Web search is off by
default (`COUNCIL_EVIDENCE_SEARCH=1` to enable).

**Transports.** Beyond stdio MCP:

```bash
council-server --http   # streamable-HTTP MCP   (COUNCIL_HTTP_HOST/PORT)
council-server --sse    # SSE MCP
council-server --api    # plain REST: POST /v1/council/{tool}, GET /v1/health|daemon/status|runs
```

The REST API delegates to the same durable daemon and supports an optional
`COUNCIL_API_TOKEN` bearer. Bind loopback + reverse-proxy for remote exposure.

**Audit & calibration.** `council audit list|show <key>` inspects any past verdict
from the durable cache; `council stats` reports verdict mix, mean confidence, and
accuracy-ceiling rate. `council smoke` runs a live gate+query through the
configured lane.

**Benchmarks.** `python -m council.benchmarks.run_benchmark --live` compares
Council vs single-model critique on a planted-flaw dataset. Two sets ship: an
obvious-flaw set and a `subtle_dataset.json` of plausible-but-wrong claims;
`--neutral-single` gives the single-model baseline a plain prompt, `--offline`
validates the harness deterministically.

*Illustrative run (claude-haiku-4.5, standard mode):* on both the obvious set and
the subtle set, single-model and Council both caught **100%** of flaws — a strong
modern model already surfaces these when asked. The Council's **measurable edge is
calibration and structure**: it returns confidence matched to severity (e.g. 0.12
for an unsupported claim via the accuracy ceiling; 0.44 for a debatable caching
call; 0.95 for clear violations) plus machine-actionable `deny`/`conditional`
verdicts with `required_checks` and a `safe_alternative` — where a single model
returns undifferentiated prose. (We report parity honestly rather than manufacture
a gap — that is the council's whole point.)

</details>

---

## 🧭 Honest Limitations

<details>
<summary><b>What Council does <i>not</i> promise</b></summary>

<br/>

- `verified`/parsed does not mean *true* — the Arbiter still weighs evidence, and
  the falsifier + fastest-check fields exist because the council can be wrong.
- Citation-quality scoring is a heuristic (reachability + relevance + authority +
  specificity); it ranks credibility, it does not prove correctness.
- The council adds latency and token cost; use `fast`/`gate`/`verdict_only` for
  routine checks.
- JSON-field compliance depends on the model; fallback text parsing is built in.
- DuckDuckGo HTML search can change; supplied URLs are more reliable than search.
- Offline benchmark numbers only validate the harness — real catch-rate
  comparisons require `--live` with a provider key.

**Roadmap:** source recency/date extraction for citation scoring · live-provider
CI smoke gated on a secret · published benchmark results across providers and tiers.

</details>

---

## 🙏 Credits

Built on the adversarial-council concept from
[NousResearch/hermes-agent #848](https://github.com/NousResearch/hermes-agent/pull/848)
and the original [Ridwannurudeen/hermes-council](https://github.com/Ridwannurudeen/hermes-council).

This build adds the durability daemon, the expanded 30-persona roster and 10 bounded
panels, anonymous peer review, the engine-enforced accuracy ceiling, sycophancy
auditing, tool-using verification, multi-lane providers, the REST API, RL/DPO
signals, and the spawnable `council-*` profiles.

## 📄 License

Released under the **[MIT License](LICENSE)** — free to use, copy, modify, merge,
publish, distribute, sublicense, and sell. The bulk of this build (the persona
deliberation engine, durability daemon, expanded roster and panels, peer review,
accuracy ceiling, sycophancy auditing, tool-using verification, multi-lane
providers, REST API, and RL/DPO signals) is original work in this fork; the
original hermes-council copyright is retained in [`LICENSE`](LICENSE) as the MIT
License requires.

<div align="center">
<br/>
<sub>⚖️ Built for agents that would rather be <b>right</b> than <b>confident</b>.</sub>
</div>
