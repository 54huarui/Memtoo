<div align="center">
  <img src="./memtwo/web/static/logo.svg" alt="Memtoo logo: hexagonal shield framing an M2 monogram" width="56" height="56" />
  <h1>Memtoo</h1>
  <p><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></p>
  <p>
    Audit C/C++ repositories for multi-step memory safety bugs by extracting <strong>Assume-Guarantee contracts</strong>,
    falsifying them under <strong>runtime axioms</strong>, and verifying every line citation against a pinned Git commit.
  </p>
  <p>
    <code>Python &gt;= 3.11</code> · <code>FastAPI + SQLite</code> · <code>Git-Pinned Static Verification</code> · <code>Apache-2.0</code>
  </p>
</div>

---

## Why Memtoo

Traditional static analyzers and naive LLM wrappers hunt for sink keywords (`memcpy`, `strcpy`, `free`). That floods reviewers with shallow noise while missing multi-step lifecycle defects—such as publishing a struct flag before an OOM `longjmp` unwinds into a cleanup hook, holding a request-pool pointer in a worker-global slot, or drifting a parser cursor past fixed tail padding across loop iterations.

Memtoo replaces sink-matching with a six-agent **Assume-Guarantee + CEGAR** audit loop grounded in exact Git snapshots:

```mermaid
flowchart LR
    S["SCOUT<br/>Runtime Axioms &amp; Focus Units"] --> W["Living CodeWiki<br/>Axioms &amp; Semantic Cards"]
    S --> B["BUILDER<br/>4D Assume-Guarantee Contracts"]
    W --> B
    B --> F["FALSIFIER<br/>Two-Track Perturbations &amp; Witness"]
    W --> F
    F --> R["REFINER<br/>CEGAR Guard Verification"]
    R -. "Guard Refutes / Refines" .-> B
    R --> A["ARBITER<br/>Clean-Room Source Verdict"]
    A -- "supported_risk" --> P["REPORTER<br/>Bilingual HackerOne Report"]
    A -. "residual anomaly (P1 pivot)" .-> F
```

- **Contract-first modeling across 4 dimensions**: `bounds` (integer wraparound, narrow truncation, floor-division guards, loop-cursor drift), `lifetime` (cross-domain pointers, post-`realloc` UAF, double-free), `state_atomicity` (publish-before-init under OOM/`longjmp` bailouts), and `type_aliasing` (union tag confusion, callback re-entrancy).
- **Hard verification red lines**: `REFINER` and `ARBITER` re-read pinned-commit source lines directly (`git cat-file` + SHA256 check), refuse to treat release-compiled-out `assert(...)` (`-DNDEBUG`) as a production security guard, verify which struct fields a consumer actually reads, and re-anchor findings to the true root-cause file/line.
- **Context & KV-cache discipline**: Zero-round-trip **Witness Source Prefetch** injects merged source windows and enclosing function headers before Turn 1; single-worker sessions hold prefixes immutable below `78%` of `128K` context before batch-compacting to `45%`; every adapter records per-agent **KV cache hit rates**.
- **Defensive boundary**: Read-only static auditing on pinned Git commits—no dynamic execution, fuzzing harnesses, or weaponized exploit payloads.

---

## Quick Start

> **Before you run**
> - Requires **Python `>= 3.11`** and **`git`** on `PATH`.
> - Requires an LLM API key (OpenAI, DeepSeek, Anthropic, Google Gemini, or any OpenAI-compatible gateway) or a local Ollama server. Large repositories consume significant LLM tokens; scans can be paused and resumed at any point.
> - Runtime state (`.memtwo/memtwo.db`, `.memtwo/api_settings.json`, uploads, and JSONL transcripts) is created in the working directory and excluded by [`.gitignore`](./.gitignore).
> - Note: the installable Python package and CLI entrypoint are named `memtwo`.

### 1. Install from source

```bash
git clone https://github.com/54huarui/Memtoo.git
cd Memtoo
python -m venv .venv
```

Activate the virtual environment and install in editable mode:

```powershell
# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1
pip install -e .
```

```bash
# Linux / macOS
source .venv/bin/activate
pip install -e .
```

### 2. Launch the Web Workbench (Recommended)

```bash
python -m memtwo serve --db .memtwo/memtwo.db --port 8766
```

Expected startup output:

```text
[Memtwo] Starting Memory Safety AI Workbench -> http://127.0.0.1:8766
INFO:     Uvicorn running on http://127.0.0.1:8766 (Press CTRL+C to quit)
```

Then in your browser at `http://127.0.0.1:8766`:

1. Open **Settings (配置)**, select `Native LLM`, enter your provider/model/API key (and optional Base URL), and click **Test** → **Save**.
2. Click **`+`** in the top-right bar to upload a `.zip` archive (automatically converted into a pinned local Git snapshot) or point directly to a local Git repository path.
3. Monitor progress in **Overview (总览)** or **Workflow (流程)**, pause/resume safely at any time, and triage confirmed findings in **Findings (漏洞)**.

### 3. Run a CLI Audit

```bash
# Set the provider key via environment variable (or pass --api-key / reuse saved Web settings)
export OPENAI_API_KEY="sk-..."

python -m memtwo scan \
  --repo /path/to/local-c-repo \
  --adapter llm-agent \
  --provider openai \
  --model gpt-4.1 \
  --max-prompt-tokens 10000 \
  --read-window-lines 140 \
  --md-out report.md \
  --json-out report.json
```

Example terminal progress and Markdown report excerpt (format verified on the offline test fixture; real counts and verdicts depend on the target repository and model):

```text
[Memtwo] Created scan `scan_aed61bfb_default_a894d7` @ `aed61bfbaa31` (adapter=`llm-agent`, prompt_cap=10000 tok)
[Memtwo] Finished `scan_aed61bfb_default_a894d7` status=`completed` — Confirmed=1, TBC=0, Safe=0 (avg_prompt=2574 tok, max_prompt=3455 tok)
[Memtwo] Exported Markdown -> report.md
```

<details>
<summary>Sample exported Markdown finding section</summary>

```markdown
### 3.1 [已确认漏洞] `CWE-824` · `parse_req` (`src/core.c:30`)

- **契约维度**: 状态发布与非局部跳转原子性 (Publish-Before-Init & Bailout) · **对抗扰动**: OOM / 非局部跳转中途打断 (Bailout Interruption)
- **Builder Guarantee (生产侧保证)**: Sets t->active=1 at L29 before arena_alloc at L30.
- **Consumer Assumption (消费/清理侧假设)**: request_shutdown assumes active==1 implies entries initialized.
- **CEGAR 博弈记录**:
  - Round 1 (`FALSIFIER` / `challenge`): [oom_bailout_interrupt] active=1 published before arena_alloc
  - Round 2 (`BUILDER_REFINER` / `concede_breach`): No active guard found
  - Round 3 (`ARBITER` / `confirm_vuln`): Confirmed OOM bailout contract breach.
- **CVSS 3.0**: `CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (**9.8 Critical**)
```

</details>

---

## Web Workbench & Core Capabilities

| View / Surface | What You Can Do |
| :--- | :--- |
| **Findings (`漏洞`)** | Filter by verdict, search by `find_...` ID / file / symbol / CWE (with click-to-copy IDs), step through Witness call chains in an embedded pinned-commit source viewer, inspect CEGAR rounds, run HITL build-macro re-verification, record human review status, and copy or export bilingual HackerOne reports (FIRST CVSS 3.0 formula-computed score + 1 primary & 2 fallback CWEs). |
| **CodeWiki (`公理`)** | Browse discovered `RuntimeAxiom` entries, living semantic memory cards, and prioritized `FocusUnit` coverage slices. |
| **Workflow (`流程`)** | Pan/zoom draggable 7-node collaboration DAG (`SCOUT`, `CODEWIKI`, `BUILDER`, `FALSIFIER`, `REFINER`, `ARBITER`, `REPORTER`) with per-node progress, tokens, KV cache hit rate, wall time, and per-task session inspection. |
| **Overview (`总览`)** | Per-scan telemetry for the currently selected scan: 6 KPIs, a single multi-color stacked `Roles` bar with a hover detail card (share, tokens, **KV cache hit rate**, calls, avg tok/call, tasks, lines, wall time), and a filterable/sortable subtask table. |
| **Settings (`配置`)** | Switch engine (`Native LLM` vs. `Pi RPC`), manage API credentials locally in `.memtwo/api_settings.json`, test connectivity, and tune initial prompt / per-worker session context ceilings. |

### Execution Engines

| Engine | Flag | When to Use |
| :--- | :--- | :--- |
| **Native LLM** (default) | `--adapter llm-agent` | Direct `httpx` multi-turn tool-calling for OpenAI, DeepSeek, Anthropic, Google Gemini, Ollama, or custom OpenAI-compatible gateways. Zero subprocess startup overhead; supports hysteresis compaction and KV cache hit-rate collection. |
| **Pi RPC** | `--adapter pi` | Runs [`pi-coding-agent`](https://github.com/badlogic/pi-mono) in isolated per-task RPC sessions bridged to Memtoo's read-only snapshot tools via [`extensions/memtwo_pi_tools.ts`](./extensions/memtwo_pi_tools.ts). |

### CLI Reference

| Command | Purpose |
| :--- | :--- |
| `python -m memtwo serve [--db PATH] [--host HOST] [--port PORT]` | Start the Web Workbench (defaults: `.memtwo/memtwo.db`, `127.0.0.1:8766`). |
| `python -m memtwo scan --repo PATH [OPTIONS]` | Create and run a pinned-commit audit; supports `--commit`, `--build-config`, `--dimension`, `--max-tasks`, `--json-out`, `--md-out`. |
| `python -m memtwo resume --db PATH [--scan-id ID]` | Resume a paused or interrupted scan from SQLite. |
| `python -m memtwo report --db PATH [--scan-id ID] [--md-out PATH] [--json-out PATH]` | Export standalone Markdown or JSON reports from an existing scan. |
| `python -m memtwo translate-report --db PATH --scan-id ID [--force]` | Translate English-only HackerOne reports in a scan into Simplified Chinese using saved API settings. |

Run `python -m memtwo <command> --help` for the complete flag list. Note that `scan` uses conservative CLI defaults (`--max-prompt-tokens 4500`, `--read-window-lines 90`, `--max-focus-units 10`), whereas the Web Workbench defaults to larger long-context budgets (`10,000` initial prompt, `128,000` session ceiling, `140`-line read window, `6` concurrent workers).

---

## Architecture & Scope Boundaries

- **Architecture deep-dive**: See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the module map, dedicated breadth-lane concurrent scheduler, heavy-parser isolation, two-layer root-cause deduplication, hysteresis compaction watermarks, and schema coercion rules.
- **Target language focus**: `CMemoryIndex` (`memtwo/c_analyzer.py`) is engineered specifically for C and C++ codebases; non-production directories (`tests/`, `fuzz/`, `benchmarks/`, etc.) are automatically filtered when production modules exist.
- **Verification scope**: Findings represent statically verified source-level contract violations on a pinned Git commit and should be reviewed alongside build-time macro definitions (`configs/default_engine.json`, `configs/strict_hardened.json`, or custom JSON/YAML configs).

---

## Development & Offline Verification

The test suite runs completely offline using temporary local Git repositories and stubbed adapters (no API key or network access required):

```bash
pip install pytest
pytest tests/
```

<details>
<summary>Repository layout</summary>

```text
Memtoo/
├── LICENSE                  # Apache License 2.0
├── README.md                # English documentation (default)
├── README.zh-CN.md          # Simplified Chinese documentation
├── ARCHITECTURE.md          # System architecture & CEGAR engineering spec
├── pyproject.toml           # Package metadata & dependencies
├── configs/                 # Preset build macro configs (default_release, strict_hardened)
├── extensions/              # Pi RPC bridge tool extension (memtwo_pi_tools.ts)
├── memtwo/                  # Core Python package & Web Workbench
│   ├── adapters/            # NativeLLMAdapter, PiAgentAdapter, payload coercion & verification
│   ├── web/                 # FastAPI server & minimalist dark frontend (static/)
│   ├── orchestrator.py      # Concurrent CEGAR state machine, prefetch, dedup & two-track scheduler
│   ├── c_analyzer.py        # C/C++ symbol, type layout, call graph & attack-surface indexer
│   ├── context_budget.py    # Prompt budgeter & 78%/45% hysteresis history compactor
│   ├── prompts.py           # 6-role charters, schemas & zero-round-trip prefetch builder
│   ├── snapshot.py          # Git-pinned read-only snapshot reader & SHA256 evidence verifier
│   ├── storage.py           # SQLite persistence & lightweight json_extract SQL aggregates
│   ├── codewiki.py          # Living CodeWiki runtime axioms & semantic memory cards
│   ├── toolbelt.py          # 10 read-only bounded source/symbol/Wiki tools (with git grep)
│   ├── taxonomy.py          # 4D invariant metadata, CWE downgrade map & FIRST CVSS 3.0 scorer
│   ├── reporting.py         # Standalone JSON / Markdown report renderer
│   ├── report_i18n.py       # Bilingual HackerOne headings & on-demand translation
│   ├── models.py            # Pydantic domain models & cache/reasoning telemetry
│   └── cli.py               # Click CLI entrypoint
└── tests/                   # 19 offline unit & integration tests
```

</details>

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE) (`Copyright 2026 54huarui`).

If Memtoo helps your C/C++ security research or code review workflow, feel free to star the repository.
