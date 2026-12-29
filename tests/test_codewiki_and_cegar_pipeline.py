"""Tests `MemtwoOrchestrator` state machine: SCOUT -> CodeWiki -> BUILDER <-> FALSIFIER (CEGAR) -> ARBITER -> REPORTER."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Set

from memtwo.adapters.base import AdapterRunResult, AgentAdapter, validate_and_normalize_agent_output
from memtwo.models import AgentTaskInput, BudgetSpec, BuildConfigSpec, ScanStatus, StopReason, TaskType, UsageStats, Verdict
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.reporting import build_report_data, render_markdown_report
from memtwo.snapshot import EvidenceVerifier
from memtwo.storage import SQLiteStore
from memtwo.toolbelt import MemoryToolbelt
from tests.test_c_analyzer_and_context_budget import SAMPLE_C, _make_temp_git_repo


class _StubModelAdapter(AgentAdapter):
    """Deterministic unit-test stub returning valid role payloads through the real citation verifier."""

    name = "llm-agent"

    def __init__(self, refute_in_cegar: bool = False) -> None:
        self.refute_in_cegar = refute_in_cegar

    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        verifier: EvidenceVerifier,
        known_evidence_ids: Optional[Set[str]] = None,
        transcript_dir: Optional[str] = None,
    ) -> AdapterRunResult:
        toolbelt.read_lines("src/core.c", 1, 30)
        tt = task_input.task_type
        payload: Dict[str, Any]

        if tt == TaskType.SCOUT_AXIOMS:
            payload = {
                "role": "SCOUT",
                "new_evidences": [{"evidence_id": "E1", "file_path": "src/core.c", "start_line": 12, "end_line": 19, "explanation": "OOM bailout"}],
                "runtime_axioms": [
                    {
                        "category": "nonlocal_control",
                        "title": "OOM longjmp bailout",
                        "statement": "arena_alloc calls fatal_bailout/longjmp on OOM.",
                        "security_implication": "Skips caller rollback into request_shutdown.",
                        "anchor_symbols": ["arena_alloc", "fatal_bailout"],
                        "anchor_files": ["src/core.c"],
                        "evidence_ids": ["E1"],
                    }
                ],
                "focus_units": [
                    {
                        "name": "unit::core",
                        "subsystem": "core",
                        "rationale": "Publish-before-alloc with OOM longjmp",
                        "primary_files": ["src/core.c"],
                        "focal_symbols": ["parse_req", "request_shutdown"],
                        "priority_score": 95,
                        "evidence_ids": ["E1"],
                    }
                ],
                "wiki_updates": [
                    {
                        "card_type": "architecture",
                        "subject": "core_runtime",
                        "file_paths": ["src/core.c"],
                        "related_symbols": ["arena_alloc", "parse_req"],
                        "summary": "Core arena uses longjmp on OOM.",
                        "evidence_ids": ["E1"],
                    }
                ],
            }
        elif tt == TaskType.BUILD_CONTRACTS:
            uid = task_input.role_context["focus_unit"]["unit_id"]
            payload = {
                "role": "BUILDER",
                "new_evidences": [{"evidence_id": "E2", "file_path": "src/core.c", "start_line": 27, "end_line": 32, "explanation": "Premature active=1"}],
                "contracts": [
                    {
                        "unit_id": uid,
                        "dimension": "state_atomicity",
                        "subject_symbol": "parse_req",
                        "memory_object": "t->entries",
                        "file_path": "src/core.c",
                        "line": 30,
                        "guarantee": "Sets t->active=1 at L29 before arena_alloc at L30.",
                        "assumption": "request_shutdown assumes active==1 implies entries initialized.",
                        "lifecycle_scope": "request_init -> shutdown",
                        "evidence_ids": ["E2"],
                    }
                ],
            }
        elif tt == TaskType.FALSIFY_CONTRACTS:
            uid = task_input.role_context["focus_unit"]["unit_id"]
            cid = task_input.role_context["contracts"][0]["contract_id"]
            payload = {
                "role": "FALSIFIER",
                "new_evidences": [{"evidence_id": "E3", "file_path": "src/core.c", "start_line": 21, "end_line": 31, "explanation": "Bailout witness"}],
                "challenges": [
                    {
                        "unit_id": uid,
                        "contract_id": cid,
                        "dimension": "state_atomicity",
                        "perturbation_kind": "oom_bailout_interrupt",
                        "cwe_id": "CWE-824",
                        "title": "OOM bailout leaves t->entries uninitialized",
                        "broken_invariant": "active=1 published before arena_alloc",
                        "perturbation_trigger": "Trigger OOM in arena_alloc at L30",
                        "trust_boundary_entry": "parse_req",
                        "witness_steps": [
                            {"step_index": 1, "phase": "state_publish", "symbol": "parse_req", "file_path": "src/core.c", "line": 29, "state_effect": "Sets active=1", "evidence_ids": ["E3"]},
                            {"step_index": 2, "phase": "perturbation", "symbol": "parse_req", "file_path": "src/core.c", "line": 30, "state_effect": "OOM longjmp", "evidence_ids": ["E3"]},
                        ],
                        "evidence_ids": ["E3"],
                    }
                ],
            }
        elif tt == TaskType.CEGAR_REFINE:
            payload = {
                "role": "REFINER",
                "new_evidences": [{"evidence_id": "E4", "file_path": "src/core.c", "start_line": 27, "end_line": 32, "explanation": "Guard check"}],
                "refinement_stance": "refute_with_guard" if self.refute_in_cegar else "concede_breach",
                "blocking_guard_expr": "HARDENED_ZERO_INIT" if self.refute_in_cegar else "",
                "rebuttal_summary": "Refuted by active guard" if self.refute_in_cegar else "No active guard found",
            }
        elif tt == TaskType.ARBITER_VERIFY:
            payload = {
                "role": "ARBITER",
                "new_evidences": [{"evidence_id": "E5", "file_path": "src/core.c", "start_line": 27, "end_line": 32, "explanation": "Raw reread"}],
                "arbiter_verdict": Verdict.EXCLUDED_ON_PATH.value if self.refute_in_cegar else Verdict.SUPPORTED_RISK.value,
                "arbiter_rationale": "Refuted by guard" if self.refute_in_cegar else "Confirmed OOM bailout contract breach.",
                "supporting_evidence_refs": [] if self.refute_in_cegar else ["E5"],
                "counter_evidence_refs": ["E5"] if self.refute_in_cegar else [],
                "remediation_guidance": ["Initialize t->entries before setting t->active = 1."],
            }
        else:
            payload = {
                "role": "REPORTER",
                "new_evidences": [],
                "vuln_report_draft": {
                    "title": "Suggested Title: OOM Bailout Mid-Init in parse_req",
                    "asset": "repo / parse_req (src/core.c)",
                    "weakness_primary": "CWE-824",
                    "cvss30_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"},
                    "chinese_summary": "攻击者可触发 OOM 跳栈导致半初始化内存破坏。",
                    "description_markdown": "## Summary:\nOOM longjmp interrupts initialization.\n\n## Steps To Reproduce:\n1. Inspect src/core.c:29-30.\n\n## Supporting Material/References:\n\n* src/core.c:29-30",
                    "impact_markdown": "Memory corruption and potential crash or RCE.",
                    "title_zh": "建议标题: parse_req 存在 OOM 跳栈半初始化漏洞",
                    "description_markdown_zh": "## 摘要 (Summary):\nOOM 跳栈打断初始化。\n\n## 复现步骤 (Steps To Reproduce):\n1. 审查 src/core.c:29-30。\n\n## 支撑材料与参考 (Supporting Material/References):\n\n* src/core.c:29-30",
                    "impact_markdown_zh": "可导致内存破坏与服务崩溃。",
                },
            }

        parsed, errs = validate_and_normalize_agent_output(payload, task_input.role, task_input.scan_id, verifier, known_evidence_ids)
        return AdapterRunResult(
            output=parsed,
            usage=UsageStats(lines_read=toolbelt.lines_read_count, files_read=toolbelt.files_read_count, model_calls=1, total_tokens=1200),
            read_ranges=list(toolbelt.read_ranges),
            validation_errors=errs,
            stop_reason=StopReason.COMPLETED if parsed else StopReason.VALIDATION_FAILED,
        )


class TestCodeWikiAndCegarOrchestration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_orch_"))
        self.repo_path, self.commit = _make_temp_git_repo(self.tmpdir / "repo", {"src/core.c": SAMPLE_C})
        self.store = SQLiteStore(self.tmpdir / "memtwo.db")

    def tearDown(self) -> None:
        self.store.close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_full_cegar_confirm_pause_resume_and_prompt_cap(self) -> None:
        orch = MemtwoOrchestrator(store=self.store, adapter=_StubModelAdapter(refute_in_cegar=False))
        budget = BudgetSpec(max_prompt_context_tokens=3000)
        scan = orch.create_scan(self.repo_path, commit_ref=self.commit, budget=budget)

        paused = orch.run(scan.scan_id, max_tasks=2)
        self.assertEqual(paused.status, ScanStatus.PAUSED)

        done = orch.run(scan.scan_id)
        self.assertEqual(done.status, ScanStatus.COMPLETED)

        for t in self.store.get_tasks(scan.scan_id):
            self.assertLessEqual(t.prompt_context_tokens, budget.max_prompt_context_tokens)

        findings = self.store.get_findings(scan.scan_id)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].verdict, Verdict.SUPPORTED_RISK)
        self.assertIsNotNone(findings[0].vuln_report)
        assert findings[0].vuln_report is not None
        self.assertTrue(findings[0].vuln_report.has_chinese)
        self.assertEqual(len(findings[0].vuln_report.weakness_candidates), 2)

        rep = build_report_data(self.store, scan.scan_id)
        self.assertIn("Memtwo 内存安全契约与对抗证伪审计报告", render_markdown_report(rep))

    def test_cegar_guard_refutation_excludes_finding(self) -> None:
        orch = MemtwoOrchestrator(store=self.store, adapter=_StubModelAdapter(refute_in_cegar=True))
        scan = orch.create_scan(
            self.repo_path,
            commit_ref=self.commit,
            build_config=BuildConfigSpec(config_id="hardened", defines={"HARDENED_ZERO_INIT": 1}),
        )
        orch.run(scan.scan_id)
        findings = self.store.get_findings(scan.scan_id)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].verdict, Verdict.EXCLUDED_ON_PATH)


if __name__ == "__main__":
    unittest.main()
