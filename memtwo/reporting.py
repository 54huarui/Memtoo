"""Standalone JSON & Markdown Audit Report Exporters for Memtwo."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from memtwo.models import TaskStatus, Verdict
from memtwo.storage import SQLiteStore
from memtwo.taxonomy import INVARIANT_DIMENSIONS_META, PERTURBATION_LABELS_ZH


def build_report_data(
    store: SQLiteStore,
    scan_id: str,
    *,
    include_evidences: bool = True,
    include_contracts: bool = True,
    preloaded: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    pre = preloaded or {}
    scan = pre["scan"] if "scan" in pre else store.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id!r} not found.")

    evidences = (
        (pre["evidences"] if "evidences" in pre else store.get_evidences(scan_id))
        if include_evidences
        else {}
    )
    axioms = pre["axioms"] if "axioms" in pre else store.get_axioms(scan_id)
    wiki_cards = pre["wiki_cards"] if "wiki_cards" in pre else store.get_wiki_cards(scan_id)
    focus_units = pre["focus_units"] if "focus_units" in pre else store.get_focus_units(scan_id)
    contracts = pre["contracts"] if "contracts" in pre else store.get_contracts(scan_id)
    challenges = pre["challenges"] if "challenges" in pre else store.get_challenges(scan_id)
    findings = pre["findings"] if "findings" in pre else store.get_findings(scan_id)
    tasks_light = pre.get("tasks_light")
    tasks = pre.get("tasks") if tasks_light is None else None
    if tasks_light is None and tasks is None:
        tasks_light = store.get_tasks_light(scan_id)

    ctr_by_id = {c.contract_id: c for c in contracts}
    chal_by_id = {c.challenge_id: c for c in challenges}
    unit_by_id = {u.unit_id: u for u in focus_units}

    verdict_counts = {
        Verdict.SUPPORTED_RISK.value: sum(1 for f in findings if f.verdict == Verdict.SUPPORTED_RISK),
        Verdict.EXCLUDED_ON_PATH.value: sum(1 for f in findings if f.verdict == Verdict.EXCLUDED_ON_PATH),
        Verdict.TO_BE_CONFIRMED.value: sum(1 for f in findings if f.verdict == Verdict.TO_BE_CONFIRMED),
    }

    if tasks_light is not None:
        prompt_budgets = [int(t["prompt_context_tokens"]) for t in tasks_light if int(t["prompt_context_tokens"]) > 0]
        unfinished_cnt = sum(
            1 for t in tasks_light if t["status"] in {TaskStatus.PENDING.value, TaskStatus.RUNNING.value, TaskStatus.FAILED.value}
        )
    else:
        prompt_budgets = [t.prompt_context_tokens for t in tasks if t.prompt_context_tokens > 0]
        unfinished_cnt = sum(
            1 for t in tasks if t.status in {TaskStatus.PENDING, TaskStatus.RUNNING, TaskStatus.FAILED}
        )
    avg_prompt_ctx = round(sum(prompt_budgets) / len(prompt_budgets)) if prompt_budgets else 0
    max_prompt_ctx = max(prompt_budgets) if prompt_budgets else 0

    enriched_findings: List[Dict[str, Any]] = []
    rank_order = {Verdict.SUPPORTED_RISK: 0, Verdict.TO_BE_CONFIRMED: 1, Verdict.EXCLUDED_ON_PATH: 2}
    for f in sorted(findings, key=lambda x: (rank_order.get(x.verdict, 9), x.primary_file, x.primary_line)):
        ctr = ctr_by_id.get(f.contract_id)
        chal = chal_by_id.get(f.challenge_id)
        unit = unit_by_id.get(f.unit_id)
        dim_meta = INVARIANT_DIMENSIONS_META.get(f.dimension.value, {})
        item: Dict[str, Any] = {
            **f.model_dump(mode="json"),
            "verdict_zh": f.verdict.zh_label,
            "dimension_zh": dim_meta.get("zh_label", f.dimension.value),
            "perturbation_zh": PERTURBATION_LABELS_ZH.get(f.perturbation_kind.value, f.perturbation_kind.value),
            "human_review": {
                **f.human_review.model_dump(mode="json"),
                "status_zh": f.human_review.status.zh_label,
            },
            "focus_unit": unit.model_dump(mode="json") if unit else None,
            "contract": ctr.model_dump(mode="json") if ctr else None,
            "challenge": chal.model_dump(mode="json") if chal else None,
        }
        if include_evidences:
            item["supporting_evidences"] = [
                evidences[eid].model_dump(mode="json") for eid in f.supporting_evidence_ids if eid in evidences
            ]
            item["counter_evidences"] = [
                evidences[eid].model_dump(mode="json") for eid in f.counter_evidence_ids if eid in evidences
            ]
        enriched_findings.append(item)

    result: Dict[str, Any] = {
        "schema_version": "memtwo-report-v1.0",
        "product": "Memtwo",
        "scan": scan.model_dump(mode="json"),
        "overview": {
            "runtime_axioms_count": len(axioms),
            "wiki_cards_count": len(wiki_cards),
            "focus_units_count": len(focus_units),
            "contracts_count": len(contracts),
            "challenges_count": len(challenges),
            "findings_count": len(findings),
            "verdict_breakdown": verdict_counts,
            "avg_prompt_context_tokens": avg_prompt_ctx,
            "max_prompt_context_tokens_used": max_prompt_ctx,
            "prompt_context_cap": scan.budget.max_prompt_context_tokens,
            "elapsed_wall_seconds": round(float(getattr(scan, "elapsed_wall_seconds", 0.0) or 0.0), 2),
            "worker_wall_seconds": round(float(scan.usage.wall_seconds or 0.0), 2),
            "unfinished_tasks_count": unfinished_cnt,
        },
        "codewiki": {
            "runtime_axioms": [a.model_dump(mode="json") for a in axioms],
            "wiki_cards": [w.model_dump(mode="json") for w in wiki_cards],
        },
        "focus_units": [u.model_dump(mode="json") for u in focus_units],
        "findings": enriched_findings,
    }
    if include_contracts:
        result["contracts"] = [c.model_dump(mode="json") for c in contracts]
    if include_evidences:
        result["evidences"] = {eid: ev.model_dump(mode="json") for eid, ev in evidences.items()}
    return result


def render_markdown_report(report: Dict[str, Any]) -> str:
    scan = report["scan"]
    ov = report["overview"]
    vb = ov["verdict_breakdown"]
    usage = scan["usage"]
    bcfg = scan["build_config"]
    elapsed_wall = scan.get("elapsed_wall_seconds")
    if elapsed_wall is None:
        elapsed_wall = ov.get("elapsed_wall_seconds", 0.0)
    elapsed_wall_s = round(float(elapsed_wall or 0.0), 2)
    worker_wall_s = round(float(usage.get("wall_seconds", 0.0) or 0.0), 2)

    lines: List[str] = [
        "# Memtwo 内存安全契约与对抗证伪审计报告",
        "",
        "## 1. 扫描快照与上下文预算总览",
        "",
        "| 指标 | 数值 |",
        "|---|---|",
        f"| 扫描标识 (`scan_id`) | `{scan['scan_id']}` |",
        f"| 仓库与固定提交 | `{scan['repo_id']}` @ `{scan['git_commit'][:12]}` |",
        f"| 构建配置 (`{scan['build_config_id']}`) | Target: `{bcfg.get('target') or 'default'}` · Defines: `{bcfg.get('defines')}` |",
        f"| 执行引擎 | `{scan['adapter_name']}` · 状态 `{scan['status']}` (`{scan['stop_reason']}`) |",
        f"| 单次会话提示词上下文控制 | 平均 `{ov['avg_prompt_context_tokens']}` tok · 峰值 `{ov['max_prompt_context_tokens_used']}` / 上限 `{ov['prompt_context_cap']}` tok |",
        f"| 累计资源消耗 | 读行 `{usage['lines_read']}` · 调用 `{usage['model_calls']}` · 总 Tokens `{usage['total_tokens']}` · 实际耗时 `{elapsed_wall_s}s` · Worker 累计耗时 `{worker_wall_s}s` |",
        f"| 审计产出统计 | 公理 `{ov['runtime_axioms_count']}` · 焦点单元 `{ov['focus_units_count']}` · 内存契约 `{ov['contracts_count']}` · 扰动挑战 `{ov['challenges_count']}` |",
        f"| 裁决分布 | **已确认漏洞 `{vb['supported_risk']}`** · 待确认 `{vb['to_be_confirmed']}` · 已排除 `{vb['excluded_on_path']}` |",
        "",
        "## 2. CodeWiki 运行时公理 (Runtime Axioms)",
        "",
    ]

    axioms = report["codewiki"]["runtime_axioms"]
    if not axioms:
        lines.append("_本次扫描未提炼出特殊运行时公理。_")
        lines.append("")
    else:
        for ax in axioms:
            lines.append(f"- **[{ax['category']}] {ax['title']}**: {ax['statement']}")
            if ax.get("security_implication"):
                lines.append(f"  - *安全推论*: {ax['security_implication']}")
        lines.append("")

    lines.append("## 3. 构建者 ↔ 证伪者 CEGAR 裁决与漏洞详情")
    lines.append("")

    if not report["findings"]:
        lines.append("_未发现契约违背或待复核挑战。_")
    else:
        for idx, f in enumerate(report["findings"], start=1):
            ctr = f.get("contract") or {}
            chal = f.get("challenge") or {}
            lines.append(
                f"### 3.{idx} [{f['verdict_zh']}] `{f['cwe_id']}` · `{f['primary_symbol']}` (`{f['primary_file']}:{f['primary_line']}`)"
            )
            lines.append("")
            lines.append(f"- **契约维度**: {f['dimension_zh']} · **对抗扰动**: {f['perturbation_zh']}")
            if ctr:
                lines.append(f"- **Builder Guarantee (生产侧保证)**: {ctr.get('guarantee')}")
                lines.append(f"- **Consumer Assumption (消费/清理侧假设)**: {ctr.get('assumption')}")
            if chal:
                lines.append(f"- **扰动触发条件**: {chal.get('perturbation_trigger')}")
                if chal.get("cegar_rounds"):
                    lines.append("- **CEGAR 博弈记录**:")
                    for rd in chal["cegar_rounds"]:
                        lines.append(f"  - Round {rd['round_number']} (`{rd['actor_role']}` / `{rd['stance']}`): {rd['summary']}")
            lines.append(f"- **Arbiter 独立裁决**: {f['arbiter_rationale']}")
            vr = f.get("vuln_report")
            if vr:
                lines.append("")
                lines.append(f"#### 可读漏洞报告 — {vr.get('title_zh') or vr.get('title')}")
                lines.append(f"- **CVSS 3.0**: `{vr.get('cvss30_vector')}` (**{vr.get('cvss30_score')} {vr.get('severity_rating')}**)")
                lines.append("")
                lines.append(vr.get("description_markdown_zh") or vr.get("description_markdown") or "")
                lines.append("")
            lines.append("")

    return "\n".join(lines)
