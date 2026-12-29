# Memtwo · 基于语义契约与对抗证伪的内存安全 AI Agent 协作平台

**Memtwo** 是面向 **C / C++ 及原生系统软件内存安全** 的多 Agent 协同漏洞挖掘与静态验证平台。

不同于将大模型套入传统 `Source -> Sink` 规则匹配流水线的静态扫描器，Memtwo 通过 **安全语义 CodeWiki（运行时公理 + 共享活记忆）**、**构建者（四维 Assume-Guarantee 内存契约）** 与 **证伪者（对抗扰动 + CEGAR 反例精化闭环）** 协同推理，并在长上下文窗口与高缓存命中约束下释放大模型的深度语义分析能力。

---

## 核心特性

1. **安全语义 CodeWiki 与系统化攻击面切片**
   - **运行时公理（Runtime Axioms）**：自顶向下提炼目标工程的内存池/生命周期域层级、OOM / `longjmp` 非局部跳栈语义、请求复用与清理钩子、外部不可信输入载体结构体。
   - **系统化覆盖调度**：自动过滤明确的 `test / unittest / fuzz / bench / mock / stub / harness` 噪音，对大型外部协议/文件解析函数（`>= 120` 行）进行独立焦点单元隔离与大文件多区域切片，并为 `BUILDER` 注入文件函数目录 `file_function_map`。

2. **四维 Assume-Guarantee 契约 + 双轨对抗证伪 + CEGAR 闭环**
   - **构建者（`BUILDER`）** 围绕 `FocusUnit` 提取四维内存契约：
     - `bounds`：缓冲区容量、整数乘法溢出、窄整型截断、整除下近似守卫、早返回绕过与多轮游标累计越界
     - `lifetime`：跨生命周期域指针逃逸、跨 `realloc`/释放后的 UAF 与重复释放
     - `state_atomicity`：状态先发布后初始化（Publish-Before-Init）及 OOM/`longjmp` 中途跳栈导致的脏状态解引用
     - `type_aliasing`：联合体标签错配、无标签 `void *` 混淆及回调/信号重入失效
   - **证伪者（`FALSIFIER`）** 分轨道发起对抗攻击：`track_a_normal_path`（正常路径外部可控输入优先）、`track_b_oom`（分配失败/跳栈路径）与 `pivot_followup`（跨边界残余异常追踪），并内置两层根因去重（上游已挑战提示 + 事务级 `folded_alternates` 折叠）。
   - **守卫反驳（`REFINER`）与净室裁决（`ARBITER`）**：结合固定 Git 提交快照与编译宏配置（`build_config`）逐行核验，严格执行 `-DNDEBUG` 发布态断言不作安全边界、多轮循环越过尾部填充核查、消费侧字段级读取验真及根因重锚定，剔除误报。

3. **上下文纪律、零轮次源码预取与 KV 缓存监控**
   - **Witness 源码零轮次预取**：为 `FALSIFIER`、`REFINER`、`ARBITER`、`REPORTER` 本地预取合并后的固定提交源码窗口及外层函数签名头，直接注入首轮 Prompt（0 次额外模型调用）。
   - **128K 滞后压缩（Hysteresis Compaction）**：默认开局 Prompt 上限 `10,000 tokens`、单 Worker 会话上限 `128,000 tokens`、单次读行窗口 `140 行`；在 `78%` 高水位以下保持对话前缀零修改以最大化 KV Cache 命中，触达后一次性压缩回 `45%` 低水位，并以 `100%` 硬顶兜底防溢出。
   - **KV 缓存命中率遥测**：自动采集 OpenAI 兼容 / DeepSeek（`prompt_tokens_details.cached_tokens`、`prompt_cache_hit_tokens`）、Anthropic（`cache_read_input_tokens`）、Gemini（`cachedContentTokenCount`）与 Pi RPC（`cacheRead`）的缓存命中指标，精确统计每个 Agent 与子任务的缓存命中率。
   - **并发调度与弹性校验**：支持 `1–16` Worker 并发（默认 `6`，`>= 3` 时自动保留 1 条 `BUILDER` 广度通道防止覆盖饥饿）；输出校验层内置 Schema 同义词归一化（兼容 `loc` 行号格式、裁决同义词、维度标签与 Wiki 笔记别名），在严格保持 Git SHA256 行级验真的前提下大幅降低无效重写。

4. **双执行引擎与极简暗色 Web 工作台**
   - **执行引擎**：默认 `llm-agent`（原生 `httpx` 直连 OpenAI / DeepSeek / Anthropic / Gemini / Ollama 及兼容网关，无子进程开销），同时兼容 `pi`（`pi-coding-agent` RPC + `extensions/memtwo_pi_tools.ts`）。
   - **Web 工作台（5 个视图）**：
     - **漏洞**：支持按 `find_...` 编号、文件、函数、CWE 检索与一键复制 ID，内嵌快照源码定位、Witness 轨迹步进、CEGAR 博弈时间线、HITL 宏条件重验、人工复核与双语 HackerOne 报告（自动校验主/备选 CWE 及 FIRST CVSS 3.0 公式得分，支持 Markdown/JSON 导出）。
     - **公理**：查看运行时公理、CodeWiki 活记忆卡片与焦点单元优先级队列。
     - **流程**：可拖拽缩放的 7 节点协作 DAG 画布与节点实时指标/会话抽屉。
     - **总览**：针对当前选中扫描的指标面板，包含 6 项核心 KPI、单条多色 `Roles` 占比条（悬停浮出各 Agent 详细统计与缓存命中率）以及当前扫描子任务筛选/排序表。
     - **配置**：可视化配置模型引擎、密钥、Base URL、连通性测试与上下文预算上限。

---

## 环境要求与安装

- Python `>= 3.11`
- 系统已安装 `git`（用于固定提交快照读取与 `git grep` 检索）

```powershell
# 进入项目目录并安装可编辑包
cd <path-to-Memtoo>
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
```

如需运行单元测试：

```powershell
pip install pytest
pytest tests/
```

---

## 快速启动

```powershell
# 1. 启动 Web 工作台（默认监听 http://127.0.0.1:8766）
#    首次运行会自动在 .memtwo/ 下初始化 SQLite 数据库，请在页面「配置」中填写模型 API Key 后上传 ZIP 或指定本地 Git 仓库
python -m memtwo serve --db .memtwo/memtwo.db --port 8766

# 2. 命令行启动一次固定提交审计
python -m memtwo scan `
  --repo <git-repo-path> `
  --adapter llm-agent `
  --provider openai `
  --model gpt-4.1 `
  --max-prompt-tokens 10000 `
  --read-window-lines 140 `
  --md-out report.md

# 3. 断点续跑 / 导出报告 / 批量补译中文报告
python -m memtwo resume --db .memtwo/memtwo.db --scan-id <scan_id>
python -m memtwo report --db .memtwo/memtwo.db --scan-id <scan_id> --md-out report.md --json-out report.json
python -m memtwo translate-report --db .memtwo/memtwo.db --scan-id <scan_id>
```

---

## 目录结构

```text
Memtoo/
├── ARCHITECTURE.md          # 架构设计、CEGAR 状态机、上下文压缩与遥测说明
├── README.md                # 项目说明与快速上手
├── pyproject.toml           # Python 打包与依赖声明
├── configs/                 # 预设构建宏配置（default_release / strict_hardened）
├── extensions/              # Pi RPC 模式只读快照桥接扩展 (memtwo_pi_tools.ts)
├── memtwo/                  # 核心平台源码
│   ├── adapters/            # NativeLLMAdapter、PiAgentAdapter 与输出规范化/验真层
│   ├── web/                 # FastAPI 后端与极简暗色前端 (static/)
│   ├── orchestrator.py      # 并发 CEGAR 状态机、预取、去重与双轨调度器
│   ├── c_analyzer.py        # C/C++ 结构体/符号/调用图/全局指针与攻击面索引
│   ├── context_budget.py    # ContextBudgeter 预算切片与滞后历史压缩器
│   ├── prompts.py           # 6 角色提示词与零轮次预取组装
│   ├── snapshot.py          # Git 固定提交只读快照与 SHA256 行级证据核验器
│   ├── storage.py           # SQLite 持久化与轻量 SQL 聚合查询
│   ├── codewiki.py          # Living CodeWiki 活知识库
│   ├── toolbelt.py          # 绑定行预算的 10 个结构化代码与 Wiki 工具
│   ├── taxonomy.py          # 四维分类、CWE 降级映射与 CVSS 3.0 计分器
│   ├── reporting.py         # JSON / Markdown 审计报告导出
│   ├── report_i18n.py       # HackerOne 双语标题规范化与按需翻译
│   ├── models.py            # 核心领域 Pydantic 数据模型
│   └── cli.py               # 命令行入口 (serve / scan / resume / report / translate-report)
└── tests/                   # 端到端流水线、上下文压缩、适配器与 Web API 单元测试
```
