<div align="center">
  <img src="./memtwo/web/static/logo.svg" alt="Memtoo 图标：六边形盾牌与 M2 标识" width="56" height="56" />
  <h1>Memtoo</h1>
  <p><a href="./README.md">English</a> · <strong>简体中文</strong></p>
  <p>
    通过提炼<strong>运行时公理</strong>、建立四维 <strong>Assume-Guarantee 内存契约</strong>并在固定 Git 提交上逐行对抗证伪，
    面向 C/C++ 代码仓库进行多步内存安全静态审计。
  </p>
  <p>
    <code>Python &gt;= 3.11</code> · <code>FastAPI + SQLite</code> · <code>Git 固定提交静态验真</code> · <code>Apache-2.0</code>
  </p>
</div>

---

## 为什么做 Memtoo

传统静态分析工具或简单的“大模型套壳扫描器”大多围绕危险函数列表（`memcpy`、`strcpy`、`free`）做匹配，容易产生大量表层误报，却难以捕捉多步生命周期漏洞——例如在分配完成前先发布状态标志、遭遇 OOM `longjmp` 跳栈后被清理钩子解引用脏指针，把短生命周期请求池指针挂到 Worker 全局结构体造成跨请求 UAF，或循环解析器在多次迭代中将游标推过尾部填充导致越界写。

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

- **四维语义契约建模**：覆盖 `bounds`（整数回绕、窄整型截断、整除下近似守卫、循环游标累计越界）、`lifetime`（跨生命周期域指针逃逸、`realloc` 后 UAF、重复释放）、`state_atomicity`（先发布后初始化与 OOM/`longjmp` 中途跳栈）与 `type_aliasing`（联合体标签错配与回调重入失效）。
- **严格静态验真红线**：`REFINER` 与 `ARBITER` 直接重读固定提交源码（`git cat-file` + SHA256 行级校验），不将发布态会被编译移除的 `assert(...)`（`-DNDEBUG`）当作有效安全边界，逐字段核查消费侧实际读取范围，并在根因漂移时自动重锚定到真实缺陷位置。
- **上下文纪律与 KV 缓存效率**：零轮次 **Witness 源码预取**在首轮前直接注入合并后的源码窗口与外层函数签名；单 Worker 会话在 `128K` 上限的 `78%` 高水位以下保持对话前缀零改动，触达后批量压缩至 `45%` 低水位，并实时采集各 Agent 的 **KV 缓存命中率**。
- **防御性边界**：仅基于固定 Git 提交做只读静态分析，不执行目标二进制，不生成可武器化利用代码或实弹攻击载荷。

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

随后在浏览器打开 `http://127.0.0.1:8766`：

1. 进入 **配置** 页面，选择 `Native LLM`，填入 Provider、Model、API Key（及可选 Base URL），点击 **测试** → **保存**。
2. 点击右上角 **`+`**，上传源码 `.zip`（自动初始化为固定提交 Git 快照）或填入本地 Git 仓库路径并启动扫描。
3. 在 **总览** 与 **流程** 页面实时观察消耗、各 Agent 缓存命中率与进度，可随时暂停/续跑，并在 **漏洞** 页面审查确认结果。

### 3. 通过命令行直接扫描

```bash
# 通过环境变量提供密钥（也可用 --api-key 覆盖或直接复用 Web 端已保存配置）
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

命令行输出与导出的 Markdown 报告格式示例（基于离线测试样本实测格式；真实项目的结果数量与裁决取决于目标源码与所选模型）：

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

## Web 工作台与核心能力

| 页面视图 | 主要功能 |
| :--- | :--- |
| **漏洞** | 支持按裁决状态筛选以及按 `find_...` 编号、文件、函数、CWE 检索（支持一键复制 Finding ID）；内嵌固定提交源码高亮与 Witness 轨迹步进、CEGAR 博弈轮次、HITL 宏条件局部重验/分叉扫描、人工复核与双语 HackerOne 报告（FIRST 官方公式核算 CVSS 3.0 + 1 个主 CWE 与 2 个降级备选 CWE，支持导出 MD/JSON）。 |
| **公理** | 浏览自动提炼的运行时公理（`RuntimeAxiom`）、CodeWiki 活记忆卡片与按优先级排序的焦点单元（`FocusUnit`）。 |
| **流程** | 可拖拽缩放的 7 节点协作 DAG 画布（`SCOUT`、`CODEWIKI`、`BUILDER`、`FALSIFIER`、`REFINER`、`ARBITER`、`REPORTER`），右侧抽屉实时展示进度、Tokens、缓存命中率、耗时/读行与子任务会话详情。 |
| **总览** | 针对当前选中扫描的遥测面板：6 项核心 KPI、单条多色 `Roles` 占比条（悬停浮出各 Agent 详细统计表与 **KV 缓存命中率**），以及支持按角色/状态筛选与多维度排序的当前扫描子任务表。 |
| **配置** | 切换执行引擎（`Native LLM` / `Pi RPC`）、本地保存 API 密钥与 Base URL、连通性一键测试及上下文上限配置。 |

### 执行引擎选择

| 引擎 | 参数 | 适用场景 |
| :--- | :--- | :--- |
| **Native LLM**（默认） | `--adapter llm-agent` | 基于 `httpx` 原生直连 OpenAI、DeepSeek、Anthropic、Google Gemini、Ollama 及兼容网关，无子进程冷启动开销，内置滞后压缩与 KV 缓存命中率统计。 |
| **Pi RPC** | `--adapter pi` | 以独立任务会话驱动 [`pi-coding-agent`](https://github.com/badlogic/pi-mono)，并通过 [`extensions/memtwo_pi_tools.ts`](./extensions/memtwo_pi_tools.ts) 桥接只读源码与 CodeWiki 工具。 |

### 命令行子命令一览

| 命令 | 说明 |
| :--- | :--- |
| `python -m memtwo serve [--db PATH] [--host HOST] [--port PORT]` | 启动 Web 工作台（默认 `.memtwo/memtwo.db`、`127.0.0.1:8766`）。 |
| `python -m memtwo scan --repo PATH [OPTIONS]` | 在固定提交上创建并运行扫描，支持 `--commit`、`--build-config`、`--dimension`、`--max-tasks`、`--json-out`、`--md-out`。 |
| `python -m memtwo resume --db PATH [--scan-id ID]` | 从 SQLite 断点续跑已暂停或中断的扫描。 |
| `python -m memtwo report --db PATH [--scan-id ID] [--md-out PATH] [--json-out PATH]` | 从已有扫描结果导出独立 Markdown / JSON 报告。 |
| `python -m memtwo translate-report --db PATH --scan-id ID [--force]` | 使用已保存的 API 配置将扫描中的英文 HackerOne 报告批量译为简体中文。 |

执行 `python -m memtwo <子命令> --help` 可查看完整参数。其中 `scan` 命令行默认参数较保守（`--max-prompt-tokens 4500`、`--read-window-lines 90`、`--max-focus-units 10`），Web 工作台则默认面向长上下文模型（开局 `10,000` tok、单会话 `128,000` tok、`140` 行读窗口、`6` Worker 并发）。

---

## 架构文档与适用范围

- **深入架构设计**：请参阅 [`ARCHITECTURE.md`](./ARCHITECTURE.md)，了解模块分层、并发广度保留通道、重型解析函数隔离、两层根因去重、滞后压缩双水位及输出容错规范化机制。
- **目标语言范围**：`CMemoryIndex`（`memtwo/c_analyzer.py`）专为 C / C++ 工程设计；存在生产代码时会自动过滤 `tests/`、`fuzz/`、`benchmarks/` 等非生产噪音目录。
- **验证边界**：产出结论属于固定 Git 提交上的静态源码级契约违背证明，实际复核时应结合目标构建宏定义（预设配置见 [`configs/default_engine.json`](./configs/default_engine.json) 与 [`configs/strict_hardened.json`](./configs/strict_hardened.json)，也支持自定义 JSON/YAML）。

---

## 开发与离线测试

全部单元测试均使用本地临时 Git 仓库与桩适配器离线运行，无需 API Key 或联网：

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

如果 Memtoo 对你的 C/C++ 内存安全审计或代码审查有帮助，欢迎点一颗 Star。
