"""Regression tests for Issue #19: REPORTER Zero-New-Facts constraints and tightened call ceiling."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Optional, Set

from memtwo.adapters.base import AdapterRunResult, AgentAdapter
from memtwo.models import (
    AgentTaskInput,
    AgentTaskOutput,
    BudgetSpec,
    BuildConfigSpec,
    FindingRecord,
    InvariantDimension,
    MemoryContract,
    PerturbationChallenge,
    PerturbationKind,
    ScanScope,
    StopReason,
    TaskType,
    UsageStats,
    Verdict,
    WitnessStep,
)
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.prompts import ROLE_CHARTERS, build_role_prompts
from memtwo.snapshot import EvidenceVerifier
from memtwo.storage import SQLiteStore
from memtwo.toolbelt import MemoryToolbelt


def _init_git_repo(repo_dir: Path, files: dict[str, str]) -> Path:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@memtwo.local"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Memtwo Test"], cwd=repo_dir, check=True)
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True)
    return repo_dir


class _CapturingAdapter(AgentAdapter):
    name = "capturing-stub"

    def __init__(self) -> None:
        self.captured_inputs: list[AgentTaskInput] = []

    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        verifier: EvidenceVerifier,
        known_evidence_ids: Optional[Set[str]] = None,
        transcript_dir: Optional[str] = None,
    ) -> AdapterRunResult:
        self.captured_inputs.append(task_input)
        return AdapterRunResult(
            output=AgentTaskOutput(role=task_input.role, stop_reason=StopReason.COMPLETED),
            stop_reason=StopReason.COMPLETED,
            usage=UsageStats(model_calls=1),
        )


def _extract_envelope_json(user_prompt: str) -> dict:
    match = re.search(
        r"## Bounded Context Envelope\s*```json\s*(.*?)\s*```",
        user_prompt,
        flags=re.DOTALL,
    )
    assert match is not None, "Bounded Context Envelope block not found in user_prompt"
    return json.loads(match.group(1))


class TestReporterConstraints(unittest.TestCase):
    def test_reporter_default_call_budget_is_tightened(self) -> None:
        budget = BudgetSpec()
        self.assertEqual(budget.reporter_max_model_calls, 4)
        self.assertGreaterEqual(budget.reporter_max_model_calls, 3)
        self.assertLessEqual(budget.reporter_max_model_calls, 5)
        self.assertEqual(budget.max_calls_for_role("REPORTER"), 4)

        tight = BudgetSpec(task_max_model_calls=2)
        self.assertEqual(tight.max_calls_for_role("REPORTER"), 2)

    def test_reporter_system_prompt_locks_zero_new_facts_and_no_inflation(self) -> None:
        charter = ROLE_CHARTERS["REPORTER"]
        lower = charter.lower()

        self.assertIn("zero-new-facts", lower)
        self.assertIn("finding.arbiter_rationale", charter)
        self.assertIn("finding.unresolved_conditions", charter)
        self.assertIn("dead-code", lower)
        self.assertIn("early-return", lower)
        self.assertIn("arbiter", lower)
        self.assertIn("conditional", lower)
        self.assertIn("guaranteed", lower)

        task_in = AgentTaskInput(
            scan_id="scan_issue19",
            git_commit="1234567890abcdef1234567890abcdef12345678",
            task_id="task_reporter_issue19",
            role="REPORTER",
            task_type=TaskType.WRITE_REPORT,
            question="Draft report.",
            scope=ScanScope(),
            build_config=BuildConfigSpec(),
            budget_max_lines=18000,
            budget_max_calls=BudgetSpec().max_calls_for_role("REPORTER"),
            budget_max_tokens=10000000,
            max_prompt_context_tokens=10000,
            tool_read_window_lines=140,
            role_context={"repo_id": "demo"},
        )
        sys_p, usr_p = build_role_prompts(task_in)
        self.assertIn("Zero-New-Facts Hard Rule", sys_p)
        self.assertIn("finding.arbiter_rationale", sys_p)
        self.assertIn("finding.unresolved_conditions", sys_p)

        env = _extract_envelope_json(usr_p)
        self.assertEqual(env["session_budgets"]["max_model_calls"], 4)

    def test_build_report_task_and_dispatch_enforce_fact_boundary_and_call_cap(self) -> None:
        sample_c = "\n".join(
            [
                "#include <stddef.h>",
                "int parse_pkt(char *buf, size_t cap, size_t n) {",
                "    if (n == 0) {",
                "        return -1;",
                "    }",
                "    buf[n] = '\\0';",
                "    return 0;",
                "}",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _init_git_repo(tmp / "repo", {"src/parser.c": sample_c})
            store = SQLiteStore(tmp / "memtwo.db")
            adapter = _CapturingAdapter()
            try:
                orch = MemtwoOrchestrator(store=store, adapter=adapter)
                scan = orch.create_scan(repo_path=repo)

                contract = MemoryContract(
                    scan_id=scan.scan_id,
                    unit_id="unit_parser",
                    dimension=InvariantDimension.BOUNDS,
                    subject_symbol="parse_pkt",
                    memory_object="buf",
                    file_path="src/parser.c",
                    line=6,
                    guarantee="Caller allocates buf of size cap",
                    assumption="parse_pkt writes buf[n] assuming n < cap",
                )
                contract.ensure_id(scan.scan_id)

                challenge = PerturbationChallenge(
                    scan_id=scan.scan_id,
                    unit_id="unit_parser",
                    contract_id=contract.contract_id,
                    dimension=InvariantDimension.BOUNDS,
                    perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                    cwe_id="CWE-787",
                    title="OOB write at buf[n] when n >= cap",
                    root_cause_file="src/parser.c",
                    root_cause_line=6,
                    root_cause_symbol="parse_pkt",
                    broken_invariant="n < cap",
                    perturbation_trigger="n == cap",
                    witness_steps=[
                        WitnessStep(
                            step_index=1,
                            phase="bounds_breach",
                            symbol="parse_pkt",
                            file_path="src/parser.c",
                            line=6,
                            state_effect="Writes one byte past end of buf when n == cap",
                        )
                    ],
                )
                challenge.ensure_id(scan.scan_id)

                finding = FindingRecord(
                    scan_id=scan.scan_id,
                    unit_id="unit_parser",
                    contract_id=contract.contract_id,
                    challenge_id=challenge.challenge_id,
                    cwe_id="CWE-787",
                    dimension=InvariantDimension.BOUNDS,
                    perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                    title="Off-by-one heap write in parse_pkt",
                    primary_file="src/parser.c",
                    primary_line=6,
                    primary_symbol="parse_pkt",
                    verdict=Verdict.SUPPORTED_RISK,
                    arbiter_rationale="Confirmed off-by-one NUL write at src/parser.c:6; early return at line 4 stops n==0.",
                    unresolved_conditions=["Crash depends on adjacent heap object layout after buf."],
                )
                finding.ensure_id(scan.scan_id)

                report_task = orch._build_report_task(scan, contract, challenge, finding)
                self.assertEqual(report_task.role, "REPORTER")
                self.assertEqual(report_task.task_type, TaskType.WRITE_REPORT)
                self.assertIn("ZERO-NEW-FACTS", report_task.question)
                self.assertIn("finding.arbiter_rationale", report_task.question)
                self.assertIn("finding.unresolved_conditions", report_task.question)
                self.assertIn("prefetched", report_task.question.lower())

                boundary = report_task.context_payload.get("verified_fact_boundary")
                self.assertIsInstance(boundary, dict)
                assert isinstance(boundary, dict)
                self.assertTrue(boundary["zero_new_facts"])
                self.assertEqual(boundary["extra_reads_policy"], "minimal_missing_citations_only")
                self.assertIn("finding.arbiter_rationale", boundary["source_of_truth"])
                self.assertIn("finding.unresolved_conditions", boundary["source_of_truth"])
                self.assertIn("prefetched_source_windows", boundary["source_of_truth"])
                self.assertEqual(
                    boundary["unresolved_conditions"],
                    ["Crash depends on adjacent heap object layout after buf."],
                )

                # Execute the WRITE_REPORT task through the orchestrator to verify runtime call budget & prompt
                store.save_entities_batch(
                    contracts=[contract],
                    challenges=[challenge],
                    findings=[finding],
                )
                store.enqueue_task(report_task)
                from memtwo.c_analyzer import CMemoryIndex
                from memtwo.snapshot import SnapshotReader

                reader = SnapshotReader(repo, commit_ref=scan.git_commit, scope=scan.scope)
                verifier = EvidenceVerifier(reader)
                c_index = CMemoryIndex(reader)
                orch._execute_task_with_retry(scan, report_task, reader, verifier, c_index)

                self.assertEqual(len(adapter.captured_inputs), 1)
                captured = adapter.captured_inputs[0]
                self.assertEqual(captured.role, "REPORTER")
                self.assertEqual(captured.budget_max_calls, 4)
                self.assertTrue(captured.prefetched_source_blocks)

                sys_p, usr_p = build_role_prompts(captured)
                env = _extract_envelope_json(usr_p)
                self.assertEqual(env["session_budgets"]["max_model_calls"], 4)
                self.assertIn("verified_fact_boundary", env["role_context"])
                self.assertEqual(
                    env["role_context"]["verified_fact_boundary"]["unresolved_conditions"],
                    ["Crash depends on adjacent heap object layout after buf."],
                )
                self.assertIn("Zero-New-Facts Hard Rule", sys_p)
                self.assertIn("## Prefetched Pinned-Commit Source Windows", usr_p)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
