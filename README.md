<div align="center">
  <img src="./memtwo/web/static/logo.svg" alt="Memtoo logo: hexagonal shield framing an M2 monogram" width="56" height="56" />
  <h1>Memtoo</h1>
  <p><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></p>
  <p>
    Audit C/C++ repositories for multi-step memory safety bugs by extracting <strong>Assume-Guarantee contracts</strong>,
    falsifying them under <strong>runtime axioms</strong>, and verifying every line citation against a pinned Git commit.
  </p>
  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-dfb317.svg" alt="License: Apache-2.0" /></a>
    <a href="./pyproject.toml"><img src="https://img.shields.io/badge/Python-%3E%3D3.11-3776ab.svg" alt="Python >= 3.11" /></a>
    <img src="https://img.shields.io/badge/Stack-FastAPI_%2B_SQLite-009688.svg" alt="Stack: FastAPI + SQLite" />
    <a href="./ARCHITECTURE.md"><img src="https://img.shields.io/badge/Docs-Architecture-4c1.svg" alt="Docs: Architecture" /></a>
  </p>
</div>

<p align="center">
  <img src="./docs/assets/workbench-demo.gif" alt="Memtoo Web Workbench end-to-end walkthrough on the synthetic tiny-http-core fixture: Findings and CEGAR rounds, pinned source highlight, find_ ID search, bilingual HackerOne report, CodeWiki axioms, Workflow DAG, and per-scan Overview with KV cache hit-rate popover" width="900" />
  <br />
  <sub><em>End-to-end walkthrough recorded on a synthetic C fixture (<code>tiny-http-core</code>): Findings &amp; CEGAR → Pinned Source Highlight → <code>find_</code> ID Search → Bilingual HackerOne Report → CodeWiki → Workflow DAG → Per-Scan Overview &amp; KV Cache Popover.</em></sub>
</p>

---

## Why Memtoo

Traditional static analyzers and naive LLM wrappers hunt for sink keywords (`memcpy`, `strcpy`, `free`). That floods reviewers with shallow noise while missing multi-step lifecycle defects—such as publishing a struct flag before an OOM `longjmp` unwinds into a cleanup hook, holding a request-pool pointer in a worker-global slot across requests, or drifting a parser cursor past fixed tail padding across loop iterations.

Memtoo replaces sink-matching with a six-agent **Assume-Guarantee + CEGAR** static audit loop grounded in exact Git snapshots:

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

---

## Workbench Tour

> All screenshots below are captured on a synthetic C demo fixture (`tiny-http-core`) rather than real production targets.

### 1. Assume-Guarantee Findings, CEGAR Debate & Pinned Source

<p align="center">
  <img src="./docs/assets/findings-cegar.png" alt="Memtoo Findings view displaying a CWE-787 integer-wraparound heap overflow in decode_hdr_frame with clickable Witness steps, Guarantee/Assumption/Trigger cards, 3-round CEGAR debate, and embedded pinned-commit source viewer" width="900" />
</p>

- **4-dimension contract modeling**: Models `bounds` (wraparound, narrow truncation, floor-division guards, loop-cursor drift), `lifetime` (cross-domain pointers, post-`realloc` UAF, double-free), `state_atomicity` (publish-before-init under OOM/`longjmp`), and `type_aliasing` (union tag confusion, callback re-entrancy).
- **Transparent adversarial audit trail**: Every finding pairs **Guarantee**, **Assumption**, and **Trigger** cards with clickable Witness steps that jump straight into the embedded pinned-commit source viewer, alongside the full `FALSIFIER → BUILDER_REFINER → ARBITER` debate.
- **Hard verification red lines**: Refuses to treat release-compiled-out `assert(...)` (`-DNDEBUG`) as a production guard, checks which struct fields a consumer actually reads, and filters false positives cleanly into `Excluded` (while flagging macro-dependent cases as `TBC` for one-click HITL macro re-verification).
- **Fast triage**: Search by exact `find_...` ID, file path, symbol, or CWE; click any Finding ID pill to copy; record human review status directly in SQLite.

### 2. Per-Scan Overview & Live KV-Cache Telemetry

<p align="center">
  <img src="./docs/assets/overview-roles.png" alt="Memtoo per-scan Overview dashboard showing 6 KPI cards, a single multi-color stacked Roles token bar with inline KV cache percentages, a hover detail card breaking down all 6 agents, and a filterable subtask table" width="900" />
</p>

- **Scoped to the active scan**: Switching the scan selector immediately updates all 6 KPIs (Tokens, elapsed & worker wall time, model calls, verdict breakdown, subtask completion, and Builder coverage) plus the filterable/sortable subtask table.
- **Single stacked `Roles` bar + hover breakdown**: Visually shows each agent's token share in one color-coded bar; hovering any segment or legend pill opens a detail card enumerating share, tokens, **KV cache hit rate**, calls, average tokens/call, task counts, lines read, and wall time across all 6 agents.
- **KV-cache-friendly context discipline**: Zero-round-trip **Witness Source Prefetch** injects merged pinned-commit windows and enclosing function headers before Turn 1; single-worker sessions keep prefixes immutable below `78%` of `128K` context before batch-compacting to `45%`; adapters capture real cache hit telemetry across OpenAI/DeepSeek, Anthropic, Gemini, and Pi RPC.

### 3. Interactive Collaboration Workflow DAG

<p align="center">
  <img src="./docs/assets/workflow-dag.png" alt="Memtoo 7-node draggable collaboration Workflow DAG with FALSIFIER selected and right-side drawer displaying progress, tokens, 88.9% KV cache hit rate, wall time, parameters, outputs, and tasks" width="900" />
</p>

- **Live 7-node DAG (`SCOUT`, `CODEWIKI`, `BUILDER`, `FALSIFIER`, `REFINER`, `ARBITER`, `REPORTER`)**: Pan, zoom, and drag nodes freely; click any node to inspect its progress, token budget, KV cache hit rate, elapsed time, lines read, runtime parameters, outputs, and individual task sessions.
- **Balanced concurrency**: Runs `1–16` concurrent workers (default `6`) and reserves a dedicated breadth lane for `BUILDER` when `>= 3` workers are active so verification never starves architectural coverage.
- **CodeWiki explorer (`公理`)**: Inspect the shared `RuntimeAxiom` entries, living semantic memory cards, and prioritized `FocusUnit` slices feeding every worker.

### 4. Evidence-Bounded Bilingual HackerOne Reports

<p align="center">
  <img src="./docs/assets/hackerone-report.png" alt="Memtoo bilingual HackerOne report card showing CVSS 3.0 9.8 Critical, ZH/EN language switcher, primary CWE-787 with 2 downgraded fallback CWEs, and copyable Description and Impact sections" width="900" />
</p>

- **Deterministic scoring & CWE hierarchy**: Computes `CVSS 3.0` vector, score, and rating via FIRST's official formula from discrete metrics (never trusting raw LLM arithmetic), paired with 1 specific primary CWE and 2 strictly downgraded fallback CWEs.
- **EN / ZH bilingual switcher & export**: Generates synchronized English and Simplified Chinese HackerOne-formatted sections (`Summary`, `Steps To Reproduce`, `Supporting Material/References`, `Impact`) with one-click copy, on-demand re-translation, and standalone Markdown/JSON export.
- **Defensive static boundary**: Cites only verified pinned-commit lines and explicitly forbids weaponized exploit code, shellcode, or live attack payloads.

---

## Quick Start

> **Before you run**
> - Requires **Python `>= 3.11`** and **`git`** on `PATH`.
> - Requires an LLM API key (OpenAI, DeepSeek, Anthropic, Google Gemini, or any OpenAI-compatible gateway) or a local Ollama server. Large repositories consume substantial tokens; scans can be paused and resumed cleanly at any time.
> - Runtime state (`.memtwo/memtwo.db`, `.memtwo/api_settings.json`, uploads, and JSONL transcripts) is created under `.memtwo/` in the working directory and ignored by [`.gitignore`](./.gitignore).
> - Note: the installable Python package and CLI entrypoint are named `memtwo`.

### 1. Install from source

```bash
git clone https://github.com/54huarui/Memtoo.git
cd Memtoo
python -m venv .venv
```

Activate the environment and install in editable mode:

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

Open `http://127.0.0.1:8766`:

1. Go to **Settings (`配置`)**, pick `Native LLM`, enter your provider/model/API key (and optional Base URL), then click **Test** → **Save**.
2. Click **`+`** in the top-right bar to upload a `.zip` source bundle (automatically initialized as a pinned Git snapshot) or point to a local Git repository.
3. Follow live progress in **Overview (`总览`)** and **Workflow (`流程`)**, and review verified results in **Findings (`漏洞`)**.

### 3. Run a CLI Audit

```bash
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

Example terminal summary (format verified on the offline test fixture; real findings depend on the target repository and model):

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

## Execution Engines & CLI Reference

| Engine | Flag | When to Use |
| :--- | :--- | :--- |
| **Native LLM** (default) | `--adapter llm-agent` | Direct `httpx` multi-turn tool-calling for OpenAI, DeepSeek, Anthropic, Google Gemini, Ollama, or custom OpenAI-compatible gateways. Zero subprocess cold-start; full hysteresis compaction and KV cache hit-rate telemetry. |
| **Pi RPC** | `--adapter pi` | Runs [`pi-coding-agent`](https://github.com/badlogic/pi-mono) in isolated per-task RPC sessions bridged to Memtoo's read-only snapshot tools via [`extensions/memtwo_pi_tools.ts`](./extensions/memtwo_pi_tools.ts). |

| Command | Purpose |
| :--- | :--- |
| `python -m memtwo serve [--db PATH] [--host HOST] [--port PORT]` | Start the Web Workbench (defaults: `.memtwo/memtwo.db`, `127.0.0.1:8766`). |
| `python -m memtwo scan --repo PATH [OPTIONS]` | Create and run a pinned-commit audit (`--commit`, `--build-config`, `--dimension`, `--max-tasks`, `--json-out`, `--md-out`). |
| `python -m memtwo resume --db PATH [--scan-id ID]` | Resume a paused or interrupted scan from SQLite. |
| `python -m memtwo report --db PATH [--scan-id ID] [--md-out PATH] [--json-out PATH]` | Export standalone Markdown or JSON reports from an existing scan. |
| `python -m memtwo translate-report --db PATH --scan-id ID [--force]` | Translate English-only HackerOne reports in a scan into Simplified Chinese using saved API settings. |

Run `python -m memtwo <command> --help` for every flag. CLI `scan` defaults to compact budgets (`--max-prompt-tokens 4500`, `--read-window-lines 90`, `--max-focus-units 10`), whereas the Web Workbench defaults to long-context reasoning budgets (`10,000` initial prompt, `128,000` session ceiling, `140`-line read window, `6` concurrent workers).

---

## Architecture, Scope & Offline Tests

- **Architecture specification**: See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full module map, heavy-parser isolation, two-layer root-cause deduplication, hysteresis compaction watermarks, and resilient schema coercion.
- **Scope boundaries**: `CMemoryIndex` (`memtwo/c_analyzer.py`) targets C/C++ repositories and automatically filters non-production directories (`tests/`, `fuzz/`, `benchmarks/`, etc.) when production modules exist. Findings represent statically verified source-level contract violations and should be interpreted alongside build macro configs ([`configs/default_engine.json`](./configs/default_engine.json), [`configs/strict_hardened.json`](./configs/strict_hardened.json), or custom JSON/YAML).
- **Offline test suite** (19 tests using temporary local Git repos and stub adapters—no API key required):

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
├── docs/assets/             # Synthetic demo screenshots & GIF for README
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


## ⭐ Support Memtoo

Memtoo is an independent open-source project built to make AI-assisted code auditing more transparent and accessible.

If you find it useful, a star would mean a lot to me. It helps more developers discover the project and encourages me to keep improving it.

Feedback, feature requests, and contributions are always welcome!

