# Memtwo 技术架构规范

## 1. 设计目标与核心原则

Memtwo 面向复杂 C / C++ 原生系统软件（网络服务、解析器、运行时引擎等）的深度内存安全审计，旨在突破传统规则 SAST 与“套壳流水线式 AI SAST”的局限，坚持以下核心原则：

1. **以「Assume-Guarantee 语义契约」替代「危险函数 Sink 列表」**：漏洞本质是生产/分配侧建立的 `Guarantee` 与消费/清理侧隐含的 `Assumption` 在特定输入、控制流或生命周期扰动下发生冲突。
2. **以「运行时公理（Runtime Axioms）+ 双轨对抗证伪」释放推理能力**：先建立全仓内存池层级、`longjmp` 跳栈、请求复用与清理钩子认知，再按正常输入路径（Track A）、OOM/跳栈路径（Track B）和跨边界残余异常（Pivot CEGAR）主动施压构造具体反例轨迹。
3. **严格上下文纪律与缓存友好压缩**：通过零轮次源码预取减少无效往返，通过滞后双水位压缩保持长对话前缀稳定，从而同时保障模型推理深度与 KV Cache 命中率。
4. **防御性静态验真底线**：所有源码读取与行号引用均锚定在固定 Git Commit SHA 上并通过 SHA256 校验；严禁生成可武器化利用代码或实弹载荷。

---

## 2. 模块分层与职责

| 模块 | 核心职责 |
| :--- | :--- |
| `memtwo/models.py` | 领域模型：`RuntimeAxiom`、`WikiCard`、`FocusUnit`、`MemoryContract`、`PerturbationChallenge`、`CegarRoundRecord`、`FindingRecord`、`VulnReportDraft`、`BudgetSpec`、`UsageStats`（含 `cached_prompt_tokens`、`cache_tracked_prompt_tokens`、`reasoning_tokens`）。 |
| `memtwo/snapshot.py` | `SnapshotReader`（基于 `git ls-tree` / `git cat-file` 的不可变提交只读快照）与 `EvidenceVerifier`（逐行核验引用范围并计算片段 SHA256）。 |
| `memtwo/c_analyzer.py` | `CMemoryIndex`：解析 C/C++ 符号、结构体/联合体字段布局、分配/释放与 `setjmp`/`longjmp` 信号、双向调用图、全局指针/字段追踪、外层函数头提取、文件函数目录与攻击面分层（严格过滤测试/模糊测试/基准噪音并隔离重型解析函数）。 |
| `memtwo/codewiki.py` | `LivingCodeWiki`：运行时公理与共享语义卡片库，支持按符号/文件相关度检索与任务内即时写回。 |
| `memtwo/context_budget.py` | `ContextBudgeter`：首轮元数据信封预算分配（`<= 5,500 tok`，为预取源码留足空间）与多轮对话**滞后双水位压缩器**（高水位 `78%` 以下零修改前缀，触发后批量压回 `45%` 低水位，并设 `100%` 硬顶安全阀）。 |
| `memtwo/toolbelt.py` | `MemoryToolbelt`：10 个只读结构化代码与 Wiki 工具（含 `git grep` 极速全文检索、单次 `140` 行读窗口限制与自动附带 `enclosing_function_header`）。 |
| `memtwo/prompts.py` | 6 角色系统提示词（`ROLE_CHARTERS`）、输出 Schema 约束（`ROLE_OUTPUT_SCHEMAS`）与零轮次预取源码窗口组装（`build_role_prompts`）。 |
| `memtwo/adapters/` | 统一 `AgentAdapter` 协议下的 `NativeLLMAdapter`（直连 OpenAI 兼容 / DeepSeek / Anthropic / Gemini / Ollama，含重试、尾轮强制收尾与 KV 缓存/思考 Token 采集）、`PiAgentAdapter`（Pi RPC + `PiToolBridgeServer`）以及 `base.py`（`_coerce_llm_payload` 同义词规范化、CWE/CVSS 归一化与严格 Git 证据验真）。 |
| `memtwo/orchestrator.py` | `MemtwoOrchestrator`：多 Worker 并发 CEGAR 状态机调度器、广度保留通道、双轨派发、Witness 源码零轮次预取、两层根因去重、跨边界 Pivot 跟进与 HITL 宏条件重验。 |
| `memtwo/storage.py` | `SQLiteStore`：事务化任务/实体持久化、中断任务回收（`reclaim_interrupted_tasks`），以及面向 Web 的纯 SQL `json_extract` 轻量聚合查询（`get_tasks_light`、`get_overview_aggregates`）。 |
| `memtwo/taxonomy.py` | 四维不变量元数据、扰动中文标签、CWE 主备降级表及 FIRST 官方 CVSS 3.0 向量解析与分数核算。 |
| `memtwo/reporting.py` & `report_i18n.py` | 独立 JSON / Markdown 审计报告导出、双语 HackerOne 标题规范化及按需 LLM 中文翻译。 |
| `memtwo/web/` | FastAPI 服务端（ZIP 上传转 Git 快照、强一致内存响应缓存、GZip 压缩、断点暂停/续跑、HITL 重验与双语翻译接口）与无框架极简暗色前端（`static/`）。 |

---

## 3. 多 Agent 协同工作流与 CEGAR 闭环

```text
SCOUT (运行时公理侦察 + 攻击面分区 + 重型解析函数隔离/多区域切片)
  ├──▶ Living CodeWiki (沉淀 Runtime Axioms & 架构卡片)
  └──▶ BUILDER (单 FocusUnit 四维 Assume-Guarantee 契约建模 + file_function_map 视野)
         └──▶ FALSIFIER (双轨对抗扰动: Track A 正常输入 / Track B OOM / Pivot 跟进)
                │        [Layer-1 已挑战根因提示 + Layer-2 事务级根因折叠去重]
                └──▶ REFINER (CEGAR 守卫核查: 零轮次预取源码 + 宏条件 + -DNDEBUG / 循环累计规则)
                       ├── [验证不可绕过生产守卫] ──▶ refute_with_guard + 写回守卫笔记
                       └── [无有效守卫 / 确认击穿] ──▶ concede_breach
                                                          ▼
                                                       ARBITER (净室独立会话重读源码裁决 + 根因重锚定)
                                                          ├── supported_risk ──▶ REPORTER (双语 HackerOne 报告)
                                                          ├── excluded_on_path (+ 可选 P1 pivot_followup 跨边界跟进)
                                                          └── to_be_confirmed (支持 Web 端 HITL 宏条件局部重验/分叉)
```

---

## 4. 关键工程机制

### 4.1 并发调度与覆盖广度保护
- 默认 `max_workers = 6`（范围 `1–16`），在启动并发池前单次构建只读 `CMemoryIndex`。
- 当 `worker_count >= 3` 时，最后一个 Worker 作为**广度保留通道（Dedicated Breadth Lane）**优先领取 `BUILD_CONTRACTS` 任务，避免高优先级验证任务饿死整体模块覆盖；待所有 `BUILDER` 领取完毕后自动回落至全局优先级队列。
- 各角色独立配置调用轮次上限（`SCOUT 40 / BUILDER 48 / FALSIFIER 36 / REFINER 24 / ARBITER 24 / REPORTER 14`），并在尾段保留 3 轮触发 `FINALIZATION REQUIRED`（仅开放 `submit_role_output` 工具），防止探索耗尽轮次而无输出。

### 4.2 零轮次 Witness 源码预取（Source Prefetch）
- 对 `FALSIFIER`、`REFINER`、`ARBITER`、`REPORTER`，调度器在构造 Prompt 前本地提取 finding 锚点、challenge 根因/Witness 步骤、contract 位置及已验证证据，按优先级合并邻近/重叠行区间，自动补齐外层函数签名与局部变量类型声明，零模型调用开销直接注入 `## Prefetched Pinned-Commit Source Windows`。

### 4.3 两层根因去重
- **Layer-1（上游提示）**：为 `FALSIFIER` 注入同文件/同符号下已提交的 `already_challenged_root_causes` 摘要，避免重复造轮子。
- **Layer-2（下游折叠）**：`FALSIFIER` 提交新 `PerturbationChallenge` 时在扫描级互斥锁下按规范化根因指纹比对，命中重复项时自动折叠进已有挑战的 `folded_alternates`，不再重复派发 `REFINER` / `ARBITER`。

### 4.4 上下文滞后压缩与 KV 缓存命中率采集
- **滞后压缩**：单 Worker 会话默认上限 `128,000 tokens`，高水位 `78%`（~`100K`）、低水位 `45%`（~`57K`）。低于高水位时直接返回原消息前缀零改动，最大化服务端 Prefix/KV Cache 命中；跨过高水位后按阶段清理历史 `reasoning_content` 并把早期工具输出折叠为语义定位存根（保留紧凑结构体定义与最近窗口），触达硬顶时启动安全阀缩窗。
- **缓存命中率统计**：各适配器实时解析响应体中的缓存命中 token（`cached_prompt_tokens`）与参与缓存统计的输入 token（`cache_tracked_prompt_tokens`），逐层汇总至 `TaskRecord` → 角色节点指标 → `ScanRecord`，在 Web 工作台「总览」与「流程」中按当前扫描与各 Agent 精确展示。

### 4.5 严格验真与容错归一化
- `validate_and_normalize_agent_output` 先通过 `_coerce_llm_payload` 将模型常见的无害字段别名（如 `new_evidences[].loc` 行区间字符串、`challenges[].preliminary_verdict` 同义词、`wiki_updates` 别名、`focus_units[].risk_dimensions` 描述性标签）规范化，随后再严格执行 Pydantic Schema 校验与 `EvidenceVerifier` 固定提交 Git 源码逐行验真，既守住事实边界又避免无谓整包重写。
