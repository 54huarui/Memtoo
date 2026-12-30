"""Regression tests for global wall-clock budget accounting (serial, concurrent, and pause/resume)."""

from __future__ import annotations

import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Optional, Set
from unittest.mock import patch

from fastapi.testclient import TestClient

from memtwo.adapters.base import AdapterRunResult, validate_and_normalize_agent_output
from memtwo.models import (
    AgentTaskInput,
    BudgetSpec,
    ScanStatus,
    StopReason,
    TaskStatus,
    TaskType,
    UsageStats,
    Verdict,
)
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.reporting import build_report_data, render_markdown_report
from memtwo.snapshot import EvidenceVerifier
from memtwo.storage import SQLiteStore
from memtwo.toolbelt import MemoryToolbelt
from memtwo.web.server import create_app
from tests.test_c_analyzer_and_context_budget import SAMPLE_C, _make_temp_git_repo
from tests.test_codewiki_and_cegar_pipeline import _StubModelAdapter


class _TimedStubAdapter(_StubModelAdapter):
    """Stub adapter that sleeps on configured task types and records actual per-task wall_seconds."""

    def __init__(
        self,
        sleep_by_type: Optional[Dict[TaskType, float]] = None,
        two_focus_units: bool = False,
        builder_barrier: Optional[threading.Barrier] = None,
    ) -> None:
        super().__init__(refute_in_cegar=False)
        self.sleep_by_type = dict(sleep_by_type or {})
        self.two_focus_units = two_focus_units
        self.builder_barrier = builder_barrier

    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        verifier: EvidenceVerifier,
        known_evidence_ids: Optional[Set[str]] = None,
        transcript_dir: Optional[str] = None,
    ) -> AdapterRunResult:
        t0 = time.monotonic()
        if task_input.task_type == TaskType.BUILD_CONTRACTS and self.builder_barrier is not None:
            try:
                self.builder_barrier.wait()
            except threading.BrokenBarrierError:
                pass
        delay = float(self.sleep_by_type.get(task_input.task_type, 0.0) or 0.0)
        if delay > 0.0:
            time.sleep(delay)

        if self.two_focus_units and task_input.task_type == TaskType.SCOUT_AXIOMS:
            toolbelt.read_lines("src/core.c", 1, 30)
            payload: Dict[str, Any] = {
                "role": "SCOUT",
                "new_evidences": [
                    {
                        "evidence_id": "E1",
                        "file_path": "src/core.c",
                        "start_line": 12,
                        "end_line": 19,
                        "explanation": "OOM bailout",
                    }
                ],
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
                        "name": "unit::core_a",
                        "subsystem": "core_a",
                        "rationale": "Unit A",
                        "primary_files": ["src/core.c"],
                        "focal_symbols": ["parse_req"],
                        "priority_score": 95,
                        "evidence_ids": ["E1"],
                    },
                    {
                        "name": "unit::core_b",
                        "subsystem": "core_b",
                        "rationale": "Unit B",
                        "primary_files": ["src/core_b.c"],
                        "focal_symbols": ["parse_req_b"],
                        "priority_score": 94,
                        "evidence_ids": ["E1"],
                    },
                ],
                "wiki_updates": [],
            }
            parsed, errs = validate_and_normalize_agent_output(
                payload, task_input.role, task_input.scan_id, verifier, known_evidence_ids
            )
            res = AdapterRunResult(
                output=parsed,
                usage=UsageStats(
                    lines_read=toolbelt.lines_read_count,
                    files_read=toolbelt.files_read_count,
                    model_calls=1,
                    total_tokens=1200,
                ),
                read_ranges=list(toolbelt.read_ranges),
                validation_errors=errs,
                stop_reason=StopReason.COMPLETED if parsed else StopReason.VALIDATION_FAILED,
            )
        elif self.two_focus_units and task_input.task_type == TaskType.BUILD_CONTRACTS:
            # Emit 0 contracts on the second unit so only unit A proceeds down CEGAR, keeping test runtime tight.
            fu_name = task_input.role_context.get("focus_unit", {}).get("name", "")
            if fu_name == "unit::core_b":
                toolbelt.read_lines("src/core_b.c", 1, 20)
                parsed, errs = validate_and_normalize_agent_output(
                    {"role": "BUILDER", "new_evidences": [], "contracts": []},
                    task_input.role,
                    task_input.scan_id,
                    verifier,
                    known_evidence_ids,
                )
                res = AdapterRunResult(
                    output=parsed,
                    usage=UsageStats(
                        lines_read=toolbelt.lines_read_count,
                        files_read=toolbelt.files_read_count,
                        model_calls=1,
                        total_tokens=800,
                    ),
                    read_ranges=list(toolbelt.read_ranges),
                    validation_errors=errs,
                    stop_reason=StopReason.COMPLETED,
                )
            else:
                res = super().run_task(task_input, toolbelt, verifier, known_evidence_ids, transcript_dir)
        else:
            res = super().run_task(task_input, toolbelt, verifier, known_evidence_ids, transcript_dir)

        res.usage.wall_seconds = round(time.monotonic() - t0, 4)
        return res


class TestWallTimeBudget(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_wall_"))
        self.single_repo_path, self.single_commit = _make_temp_git_repo(
            self.tmpdir / "repo_single",
            {"src/core.c": SAMPLE_C},
        )
        sample_b = SAMPLE_C.replace("parse_req(", "parse_req_b(")
        self.multi_repo_path, self.multi_commit = _make_temp_git_repo(
            self.tmpdir / "repo_multi",
            {"src/core.c": SAMPLE_C, "src/core_b.c": sample_b},
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_serial_sufficient_budget_not_double_counted(self) -> None:
        """Issue #1 regression: a 0.6s SCOUT under 1.15s budget must NOT be double-counted to ~1.2s."""
        store = SQLiteStore(self.tmpdir / "serial_ok.db")
        try:
            adapter = _TimedStubAdapter(sleep_by_type={TaskType.SCOUT_AXIOMS: 0.60})
            orch = MemtwoOrchestrator(store=store, adapter=adapter)
            budget = BudgetSpec(max_workers=1, max_wall_seconds=1.15)
            scan = orch.create_scan(self.single_repo_path, commit_ref=self.single_commit, budget=budget)

            done = orch.run(scan.scan_id)
            self.assertEqual(done.status, ScanStatus.COMPLETED)
            self.assertEqual(done.stop_reason, StopReason.COMPLETED)
            self.assertGreaterEqual(done.elapsed_wall_seconds, 0.55)
            self.assertLess(done.elapsed_wall_seconds, 1.15)
            self.assertGreaterEqual(done.usage.wall_seconds, 0.55)
            tasks = store.get_tasks(scan.scan_id)
            self.assertEqual(len(tasks), 6)
            self.assertTrue(all(t.status == TaskStatus.COMPLETED for t in tasks))
        finally:
            store.close()

    def test_serial_budget_genuinely_exhausted(self) -> None:
        store = SQLiteStore(self.tmpdir / "serial_exhausted.db")
        try:
            adapter = _TimedStubAdapter(sleep_by_type={TaskType.SCOUT_AXIOMS: 0.40})
            orch = MemtwoOrchestrator(store=store, adapter=adapter)
            budget = BudgetSpec(max_workers=1, max_wall_seconds=0.25)
            scan = orch.create_scan(self.single_repo_path, commit_ref=self.single_commit, budget=budget)

            done = orch.run(scan.scan_id)
            self.assertEqual(done.status, ScanStatus.BUDGET_EXHAUSTED)
            self.assertEqual(done.stop_reason, StopReason.BUDGET_EXHAUSTED)
            self.assertGreaterEqual(done.elapsed_wall_seconds, 0.25)

            by_role = {t.role: t.status for t in store.get_tasks(scan.scan_id)}
            self.assertEqual(by_role.get("SCOUT"), TaskStatus.COMPLETED)
            self.assertEqual(by_role.get("BUILDER"), TaskStatus.PENDING)
        finally:
            store.close()

    def test_concurrent_sufficient_budget_and_separate_worker_wall(self) -> None:
        """Two parallel 0.60s workers accrue >=1.20s worker wall time in ~0.70s clock time; 1.15s budget must succeed."""
        store = SQLiteStore(self.tmpdir / "conc_ok.db")
        try:
            barrier = threading.Barrier(2, timeout=4.0)
            adapter = _TimedStubAdapter(
                sleep_by_type={TaskType.BUILD_CONTRACTS: 0.60},
                two_focus_units=True,
                builder_barrier=barrier,
            )
            orch = MemtwoOrchestrator(store=store, adapter=adapter)
            budget = BudgetSpec(max_workers=2, max_wall_seconds=1.15)
            scan = orch.create_scan(self.multi_repo_path, commit_ref=self.multi_commit, budget=budget)

            done = orch.run(scan.scan_id)
            self.assertEqual(done.status, ScanStatus.COMPLETED)
            self.assertLess(done.elapsed_wall_seconds, 1.15)
            # Worker cumulative wall_seconds sums both parallel 0.60s BUILDER tasks (~1.20s+) > actual elapsed wall!
            self.assertGreater(done.usage.wall_seconds, done.elapsed_wall_seconds + 0.25)

            rep = build_report_data(store, scan.scan_id)
            self.assertAlmostEqual(rep["overview"]["elapsed_wall_seconds"], round(done.elapsed_wall_seconds, 2), places=2)
            self.assertAlmostEqual(rep["overview"]["worker_wall_seconds"], round(done.usage.wall_seconds, 2), places=2)
            md = render_markdown_report(rep)
            self.assertIn("实际耗时", md)
            self.assertIn("Worker 累计耗时", md)
        finally:
            store.close()

    def test_concurrent_budget_genuinely_exhausted(self) -> None:
        store = SQLiteStore(self.tmpdir / "conc_exhausted.db")
        try:
            barrier = threading.Barrier(2, timeout=4.0)
            adapter = _TimedStubAdapter(
                sleep_by_type={TaskType.BUILD_CONTRACTS: 0.45},
                two_focus_units=True,
                builder_barrier=barrier,
            )
            orch = MemtwoOrchestrator(store=store, adapter=adapter)
            budget = BudgetSpec(max_workers=2, max_wall_seconds=0.30)
            scan = orch.create_scan(self.multi_repo_path, commit_ref=self.multi_commit, budget=budget)

            done = orch.run(scan.scan_id)
            self.assertEqual(done.status, ScanStatus.BUDGET_EXHAUSTED)
            self.assertEqual(done.stop_reason, StopReason.BUDGET_EXHAUSTED)
            self.assertGreaterEqual(done.elapsed_wall_seconds, 0.30)

            tasks = store.get_tasks(scan.scan_id)
            self.assertTrue(any(t.role == "FALSIFIER" and t.status == TaskStatus.PENDING for t in tasks))
        finally:
            store.close()

    def test_pause_resume_excludes_pause_gap_and_preserves_prior_elapsed(self) -> None:
        # 1) Sufficient budget: pause gap (1.05s) exceeds entire budget (0.95s), yet scan must still complete on resume.
        store_ok = SQLiteStore(self.tmpdir / "pause_ok.db")
        try:
            adapter_ok = _TimedStubAdapter(sleep_by_type={TaskType.SCOUT_AXIOMS: 0.30})
            orch_ok = MemtwoOrchestrator(store=store_ok, adapter=adapter_ok)
            budget_ok = BudgetSpec(max_workers=1, max_wall_seconds=0.95)
            scan_ok = orch_ok.create_scan(self.single_repo_path, commit_ref=self.single_commit, budget=budget_ok)

            t_start = time.monotonic()
            paused = orch_ok.run(scan_ok.scan_id, max_tasks=1)
            self.assertEqual(paused.status, ScanStatus.PAUSED)
            self.assertGreaterEqual(paused.elapsed_wall_seconds, 0.25)
            self.assertLess(paused.elapsed_wall_seconds, 0.80)

            # Wait longer than the entire max_wall_seconds while paused — must NOT be deducted!
            time.sleep(1.05)

            resumed = orch_ok.run(scan_ok.scan_id)
            total_clock = time.monotonic() - t_start
            self.assertEqual(resumed.status, ScanStatus.COMPLETED)
            self.assertLess(resumed.elapsed_wall_seconds, 0.95)
            self.assertGreaterEqual(resumed.elapsed_wall_seconds, paused.elapsed_wall_seconds)
            self.assertLess(resumed.elapsed_wall_seconds, total_clock - 0.70)
        finally:
            store_ok.close()

        # 2) Exhausted budget across resume: prior 0.40s + resumed BUILDER 0.40s >= 0.75s -> must exhaust!
        store_ex = SQLiteStore(self.tmpdir / "pause_exhausted.db")
        try:
            adapter_ex = _TimedStubAdapter(
                sleep_by_type={TaskType.SCOUT_AXIOMS: 0.40, TaskType.BUILD_CONTRACTS: 0.40}
            )
            orch_ex = MemtwoOrchestrator(store=store_ex, adapter=adapter_ex)
            budget_ex = BudgetSpec(max_workers=1, max_wall_seconds=0.75)
            scan_ex = orch_ex.create_scan(self.single_repo_path, commit_ref=self.single_commit, budget=budget_ex)

            t_start_ex = time.monotonic()
            paused_ex = orch_ex.run(scan_ex.scan_id, max_tasks=1)
            self.assertEqual(paused_ex.status, ScanStatus.PAUSED)
            self.assertGreaterEqual(paused_ex.elapsed_wall_seconds, 0.35)
            self.assertLess(paused_ex.elapsed_wall_seconds, 0.75)

            time.sleep(0.75)

            resumed_ex = orch_ex.run(scan_ex.scan_id)
            total_clock_ex = time.monotonic() - t_start_ex
            self.assertEqual(resumed_ex.status, ScanStatus.BUDGET_EXHAUSTED)
            self.assertEqual(resumed_ex.stop_reason, StopReason.BUDGET_EXHAUSTED)
            self.assertGreaterEqual(resumed_ex.elapsed_wall_seconds, 0.75)
            # Pause gap (0.75s) must not be folded into elapsed_wall_seconds.
            self.assertLess(resumed_ex.elapsed_wall_seconds, total_clock_ex - 0.45)
            tasks_ex = store_ex.get_tasks(scan_ex.scan_id)
            self.assertTrue(any(t.role == "FALSIFIER" and t.status == TaskStatus.PENDING for t in tasks_ex))
        finally:
            store_ex.close()

    def test_legacy_scan_fallback_and_web_overview_wall_separation(self) -> None:
        db_path = self.tmpdir / "web_wall.db"
        app = create_app(db_path=db_path, data_dir=self.tmpdir)
        client = TestClient(app)

        barrier = threading.Barrier(2, timeout=4.0)
        adapter = _TimedStubAdapter(
            sleep_by_type={TaskType.BUILD_CONTRACTS: 0.45},
            two_focus_units=True,
            builder_barrier=barrier,
        )
        with patch("memtwo.web.server._make_adapter", return_value=adapter):
            sc = client.post(
                "/api/scans",
                json={
                    "repo_path": str(self.multi_repo_path),
                    "commit_ref": self.multi_commit,
                    "budget": {"max_workers": 2, "max_wall_seconds": 3.0},
                    "run_sync": True,
                },
            ).json()
            scan_id = sc["scan_id"]

            detail = client.get(f"/api/scans/{scan_id}").json()
            ov = client.get("/api/overview").json()
            row = ov["scans"][0]
            self.assertEqual(row["scan_id"], scan_id)
            self.assertAlmostEqual(
                row["elapsed_wall_seconds"],
                round(detail["scan"]["elapsed_wall_seconds"], 2),
                places=2,
            )
            self.assertAlmostEqual(
                row["worker_wall_seconds"],
                round(detail["scan"]["usage"]["wall_seconds"], 2),
                places=2,
            )
            self.assertGreater(row["worker_wall_seconds"], row["elapsed_wall_seconds"] + 0.15)
            self.assertEqual(detail["findings"][0]["verdict"], Verdict.SUPPORTED_RISK.value)

        # Verify backward-compatible prior elapsed resolution for legacy DB records without elapsed_wall_seconds
        store = SQLiteStore(db_path)
        try:
            saved = store.get_scan(scan_id)
            assert saved is not None
            saved.elapsed_wall_seconds = 0.0
            saved.usage.wall_seconds = 10.0
            saved.budget.max_workers = 4
            self.assertAlmostEqual(MemtwoOrchestrator._resolve_prior_elapsed(saved, 4), 2.5, places=3)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
