<div align="center">
  <img src="./memtwo/web/static/logo.svg" alt="Memtoo 图标：六边形盾牌与 M2 标识" width="56" height="56" />
  <h1>Memtoo</h1>
  <p><a href="./README.md">English</a> · <strong>简体中文</strong></p>
  <p>
    通过提炼<strong>运行时公理</strong>、建立四维 <strong>Assume-Guarantee 内存契约</strong>并在固定 Git 提交上逐行对抗证伪，
    面向 C/C++ 代码仓库进行多步内存安全静态审计。
  </p>
  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-dfb317.svg" alt="开源协议：Apache-2.0" /></a>
    <a href="./pyproject.toml"><img src="https://img.shields.io/badge/Python-%3E%3D3.11-3776ab.svg" alt="Python >= 3.11" /></a>
    <img src="https://img.shields.io/badge/Stack-FastAPI_%2B_SQLite-009688.svg" alt="技术栈：FastAPI + SQLite" />
    <a href="./ARCHITECTURE.md"><img src="https://img.shields.io/badge/Docs-Architecture-4c1.svg" alt="架构文档：ARCHITECTURE.md" /></a>
  </p>
</div>

<p align="center">
  <img src="./docs/assets/workbench-demo.gif" alt="Memtoo Web 工作台基于合成 C 工程 tiny-http-core 的完整交互演示：漏洞与 CEGAR 博弈、固定提交源码高亮、find_ 编号检索、双语 HackerOne 报告、CodeWiki 公理库、协作流程 DAG 与单任务总览 KV 缓存命中率浮卡" width="900" />
  <br />
  <sub><em>基于合成 C 演示工程（<code>tiny-http-core</code>）录制：漏洞与 CEGAR → 源码定位高亮 → <code>find_</code> 编号搜索 → 双语 HackerOne 报告 → CodeWiki 公理库 → 协作流程 DAG → 当前扫描总览与各 Agent 缓存命中率浮卡。</em></sub>
</p>

---

## 为什么做 Memtoo

传统静态分析工具或简单的“大模型套壳扫描器”大多围绕危险函数列表（`memcpy`、`strcpy`、`free`）做匹配，容易产生大量表层误报，却难以捕捉多步生命周期漏洞——例如在分配完成前先发布状态标志、遭遇 OOM `longjmp` 跳栈后被清理钩子解引用脏指针，把短生命周期请求池指针挂到 Worker 全局结构体造成跨请求 UAF，或循环解析器在多次迭代中把游标推过尾部填充导致越界写。

Memtoo 用六个分工明确的 Agent 组成 **Assume-Guarantee + CEGAR** 静态审计闭环，所有结论均在固定 Git 提交快照上逐行核验：

```mermaid
flowchart LR
    S["SCOUT<br/>运行时公理与焦点单元"] --> W["Living CodeWiki<br/>运行时公理与语义卡片"]
    S --> B["BUILDER<br/>四维 Assume-Guarantee 契约"]
    W --> B
    B --> F["FALSIFIER<br/>双轨对抗扰动与反例轨迹"]
    W --> F
    F --> R["REFINER<br/>CEGAR 守卫核查与精化"]
    R -. "守卫反驳 / 精化契约" .-> B
    R --> A["ARBITER<br/>净室独立源码裁决"]
    A -- "supported_risk" --> P["REPORTER<br/>双语 HackerOne 报告"]
    A -. "残余异常 (P1 跨边界跟进)" .-> F
```

---

## 工作台功能导览

> 以下截图均基于合成 C 演示工程（`tiny-http-core`）采集，不含真实目标或个人数据。

### 1. Assume-Guarantee 漏洞详情、CEGAR 博弈与固定提交源码

<p align="center">
  <img src="./docs/assets/findings-cegar.png" alt="Memtoo 漏洞与 CEGAR 视图：展示 decode_hdr_frame 的 CWE-787 整数回绕堆溢出、可点击的 Witness 调用链、Guarantee/Assumption/Trigger 契约卡片、3 轮 CEGAR 博弈记录与内嵌源码查看器" width="900" />
</p>

- **四维契约建模**：覆盖 `bounds`（整数回绕、窄整型截断、整除下近似守卫、循环游标累计越界）、`lifetime`（跨生命周期域指针逃逸、`realloc` 后 UAF、重复释放）、`state_atomicity`（先发布后初始化与 OOM/`longjmp` 跳栈）与 `type_aliasing`（联合体标签错配与回调重入失效）。
- **完整可追溯博弈链**：每条发现并列呈现 **Guarantee / Assumption / Trigger** 三元契约卡片与可点击的 Witness 步进栏（点击即跳转到对应固定提交源码行并高亮），下方完整展示 `FALSIFIER → BUILDER_REFINER → ARBITER` 多轮博弈记录。
- **严格静态验真红线**：不把发布态会被编译移除的 `assert(...)`（`-DNDEBUG`）当作有效安全边界，逐字段核查消费侧实际读取范围；经守卫反驳的误报自动归入「已排除」，依赖未定构建宏的条目归入「待确认」并支持一键 HITL 宏条件重验。
- **高效检索与复核**：支持按 `find_...` 编号、文件路径、函数符号、CWE 实时检索与一键复制 Finding ID，支持保存人工复核结论。

### 2. 当前扫描总览与各 Agent KV 缓存命中率

<p align="center">
  <img src="./docs/assets/overview-roles.png" alt="Memtoo 当前扫描总览仪表盘：展示 6 项核心 KPI、单条多色 Roles 占比长条及内联 KV 缓存命中率标签、鼠标悬停浮出的 6 个 Agent 详细指标卡片以及子任务列表" width="900" />
</p>

- **严格聚焦当前扫描**：切换顶部扫描下拉框时，6 项 KPI（Tokens、耗时与 Worker 累计耗时、调用数、漏洞分布、子任务进度、Builder 覆盖）以及下方可按角色/状态筛选和排序的 `Tasks` 子任务表均即时联动刷新。
- **单条多色 `Roles` 占比条 + 悬停详表浮卡**：用一根分色长条直观呈现各 Agent 的 Token 占比；鼠标悬停在任意色段或图例上，自动浮出半透明详情卡片，列举全部 6 个 Agent 的占比、Tokens、**KV 缓存命中率**、调用次数、均次 Token、任务进度、读行与耗时。
- **缓存友好的上下文纪律**：零轮次 **Witness 源码预取**在首轮前直接注入合并源码窗口与外层函数签名；单 Worker 会话在 `128K` 上限的 `78%` 高水位以下保持对话前缀零改动，触达后批量压回 `45%` 低水位；适配器实时采集 OpenAI / DeepSeek、Anthropic、Gemini 与 Pi RPC 返回的缓存命中统计。

### 3. 可交互协作工作流 DAG

<p align="center">
  <img src="./docs/assets/workflow-dag.png" alt="Memtoo 7 节点可拖拽协作工作流 DAG 画布，选中 FALSIFIER 节点后右侧抽屉展示进度、Tokens、88.9% 缓存命中率、耗时读行、参数、产出与子任务列表" width="900" />
</p>

- **7 节点实时协作画布（`SCOUT`、`CODEWIKI`、`BUILDER`、`FALSIFIER`、`REFINER`、`ARBITER`、`REPORTER`）**：支持自由缩放、拖拽节点与重置视图，点击任意节点即可在右侧抽屉查看进度、Tokens、KV 缓存命中率、耗时/读行、运行参数、产出汇总及单个子任务的源码读取会话。
- **广度保护并发调度**：支持 `1–16` Worker 并发（默认 `6`），并发数 `>= 3` 时自动保留 1 条 `BUILDER` 广度通道，避免高优先级验证任务饿死整体模块覆盖。
- **CodeWiki 公理库（`公理`）**：集中浏览提炼出的 `RuntimeAxiom` 运行时公理、活记忆卡片与按优先级排序的 `FocusUnit` 切片。

### 4. 证据受限的双语 HackerOne 漏洞报告

<p align="center">
  <img src="./docs/assets/hackerone-report.png" alt="Memtoo 双语 HackerOne 漏洞报告卡片：展示 CVSS 3.0 9.8 Critical、中英文切换按钮、主 CWE-787 与 2 个降级备选 CWE 以及可一键复制的描述与影响段落" width="900" />
</p>

- **官方公式核算与 CWE 阶梯**：依据模型输出的 8 项离散指标由后端按 FIRST 官方公式精确核算 `CVSS 3.0` 向量、分数与等级（不依赖模型心算），并附带 1 个精确主 CWE 与 2 个严格降级的备选 CWE。
- **中英文一键切换与导出**：同步生成英文原文与简体中文译文（固定包含 `Summary` / `Steps To Reproduce` / `Supporting Material/References` / `Impact`），支持一键复制、按需重新翻译以及导出独立 Markdown / JSON 报告。
- **防御性静态边界**：严格锚定固定 Git 提交行号，不生成任何可武器化利用代码、shellcode 或实弹攻击载荷。

---

## 快速上手

> **运行前提与注意事项**
> - 需要 **Python `>= 3.11`**，且系统 `PATH` 中可用 **`git`**。
> - 需要可用的大模型 API Key（OpenAI、DeepSeek、Anthropic、Google Gemini 或任意 OpenAI 兼容网关）或本地 Ollama 服务；大型 C/C++ 仓库并发扫描会消耗较多 Token，支持随时安全暂停与断点续跑。
> - 运行时会在当前工作目录自动生成 `.memtwo/`（存放 SQLite 数据库 `memtwo.db`、本地密钥 `api_settings.json`、上传快照与会话转录），已由 [`.gitignore`](./.gitignore) 整目录屏蔽，防止误提交。
> - 注意：可安装的 Python 包名与命令行入口为 `memtwo`。

### 1. 从源码安装

```bash
git clone https://github.com/54huarui/Memtoo.git
cd Memtoo
python -m venv .venv
```

激活虚拟环境并安装：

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

### 2. 启动 Web 工作台（推荐）

```bash
python -m memtwo serve --db .memtwo/memtwo.db --port 8766
```

启动成功输出：

```text
[Memtwo] Starting Memory Safety AI Workbench -> http://127.0.0.1:8766
INFO:     Uvicorn running on http://127.0.0.1:8766 (Press CTRL+C to quit)
```

在浏览器打开 `http://127.0.0.1:8766`：

1. 进入 **配置** 页面，选择 `Native LLM`，填入 Provider、Model、API Key（及可选 Base URL），点击 **测试** → **保存**。
2. 点击右上角 **`+`**，上传源码 `.zip`（自动初始化为固定提交 Git 快照）或填入本地 Git 仓库路径并启动扫描。
3. 在 **总览** 与 **流程** 页面实时观察消耗、各 Agent 缓存命中率与进度，并在 **漏洞** 页面审查确认结果。

### 3. 通过命令行直接扫描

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

命令行输出示例（基于离线测试样本实测格式；真实项目结果取决于目标源码与所选模型）：

```text
[Memtwo] Created scan `scan_aed61bfb_default_a894d7` @ `aed61bfbaa31` (adapter=`llm-agent`, prompt_cap=10000 tok)
[Memtwo] Finished `scan_aed61bfb_default_a894d7` status=`completed` — Confirmed=1, TBC=0, Safe=0 (avg_prompt=2574 tok, max_prompt=3455 tok)
[Memtwo] Exported Markdown -> report.md
```

<details>
<summary>查看导出的 Markdown 漏洞条目格式示例</summary>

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

## 执行引擎与命令行参考

| 引擎 | 参数 | 适用场景 |
| :--- | :--- | :--- |
| **Native LLM**（默认） | `--adapter llm-agent` | 基于 `httpx` 原生直连 OpenAI、DeepSeek、Anthropic、Google Gemini、Ollama 及兼容网关，无子进程冷启动开销，支持滞后压缩与 KV 缓存命中率统计。 |
| **Pi RPC** | `--adapter pi` | 以独立任务会话驱动 [`pi-coding-agent`](https://github.com/badlogic/pi-mono)，并通过 [`extensions/memtwo_pi_tools.ts`](./extensions/memtwo_pi_tools.ts) 桥接只读源码与 CodeWiki 工具。 |

| 命令 | 说明 |
| :--- | :--- |
| `python -m memtwo serve [--db PATH] [--host HOST] [--port PORT]` | 启动 Web 工作台（默认 `.memtwo/memtwo.db`、`127.0.0.1:8766`）。 |
| `python -m memtwo scan --repo PATH [OPTIONS]` | 在固定提交上创建并运行扫描（`--commit`、`--build-config`、`--dimension`、`--max-tasks`、`--json-out`、`--md-out`）。 |
| `python -m memtwo resume --db PATH [--scan-id ID]` | 从 SQLite 断点续跑已暂停或中断的扫描。 |
| `python -m memtwo report --db PATH [--scan-id ID] [--md-out PATH] [--json-out PATH]` | 从已有扫描结果导出独立 Markdown / JSON 报告。 |
| `python -m memtwo translate-report --db PATH --scan-id ID [--force]` | 使用已保存的 API 配置将扫描中的英文 HackerOne 报告批量译为简体中文。 |

执行 `python -m memtwo <子命令> --help` 可查看完整参数。命令行 `scan` 默认预算较保守（`--max-prompt-tokens 4500`、`--read-window-lines 90`、`--max-focus-units 10`），Web 工作台则默认面向长上下文模型（开局 `10,000` tok、单会话 `128,000` tok、`140` 行读窗口、`6` Worker 并发）。

---

## 架构文档、适用范围与离线测试

- **深入架构设计**：请参阅 [`ARCHITECTURE.md`](./ARCHITECTURE.md)，了解模块分层、重型解析函数隔离、两层根因去重、滞后压缩双水位及输出容错规范化机制。
- **适用范围与边界**：`CMemoryIndex`（`memtwo/c_analyzer.py`）专为 C / C++ 仓库设计，存在生产代码时会自动过滤 `tests/`、`fuzz/`、`benchmarks/` 等非生产噪音目录；产出结论属于固定 Git 提交上的静态源码级契约违背，复核时应结合目标构建宏配置（见 [`configs/default_engine.json`](./configs/default_engine.json)、[`configs/strict_hardened.json`](./configs/strict_hardened.json) 或自定义 JSON/YAML）。
- **离线单元测试**（全部 19 项测试均使用本地临时 Git 仓库与桩适配器离线运行，无需 API Key）：

```bash
pip install pytest
pytest tests/
```

<details>
<summary>仓库目录结构</summary>

```text
Memtoo/
├── LICENSE                  # Apache License 2.0 开源协议
├── README.md                # 英文主说明文档
├── README.zh-CN.md          # 简体中文说明文档
├── ARCHITECTURE.md          # 系统架构与 CEGAR 工程设计规范
├── pyproject.toml           # Python 打包与依赖声明
├── configs/                 # 预设构建宏配置（default_release / strict_hardened）
├── docs/assets/             # README 展示用合成演示截图与动图
├── extensions/              # Pi RPC 模式只读工具桥接扩展 (memtwo_pi_tools.ts)
├── memtwo/                  # 核心 Python 包与 Web 工作台
│   ├── adapters/            # NativeLLMAdapter、PiAgentAdapter、输出容错规范化与验真
│   ├── web/                 # FastAPI 后端与极简暗色前端 (static/)
│   ├── orchestrator.py      # 并发 CEGAR 状态机、预取、去重与双轨调度器
│   ├── c_analyzer.py        # C/C++ 符号、结构体布局、调用图与攻击面索引器
│   ├── context_budget.py    # 提示词预算分配与 78%/45% 滞后历史压缩器
│   ├── prompts.py           # 6 角色提示词、Schema 约束与零轮次预取组装
│   ├── snapshot.py          # Git 固定提交只读快照与 SHA256 行级证据核验器
│   ├── storage.py           # SQLite 持久化与轻量 json_extract SQL 聚合
│   ├── codewiki.py          # Living CodeWiki 运行时公理与语义记忆卡片
│   ├── toolbelt.py          # 10 个受限行预算源码/符号/Wiki 工具（含 git grep）
│   ├── taxonomy.py          # 四维不变量元数据、CWE 降级映射与 FIRST CVSS 3.0 计分器
│   ├── reporting.py         # 独立 JSON / Markdown 报告导出器
│   ├── report_i18n.py       # 双语 HackerOne 标题规范化与按需翻译
│   ├── models.py            # 核心 Pydantic 领域模型与缓存/思考 Token 遥测
│   └── cli.py               # Click 命令行入口
└── tests/                   # 19 项离线单元与集成测试
```

</details>

---

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源（`Copyright 2026 54huarui`）。


## ⭐ 欢迎支持 Memtoo！

如果 Memtoo 对你的 C/C++ 内存安全审计或代码审查有帮助，欢迎点一颗 Star。

Memtoo 是一个独立的开源项目，旨在让 AI 辅助的代码审计更加透明、更易上手。

如果你觉得它有用，欢迎点个 Star。这对项目有实实在在的帮助：能让更多开发者发现它，也能激励我持续改进。

欢迎随时提出反馈、功能建议或参与贡献！
