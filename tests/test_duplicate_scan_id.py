"""Regression tests for Issue #4: reject duplicate scan_id atomically without mixing cross-repo results."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

from memtwo.adapters.base import AdapterRunResult, AgentAdapter, validate_and_normalize_agent_output
from memtwo.cli import main as cli_main
from memtwo.models import (
    AgentTaskInput,
    BudgetSpec,
    ScanRecord,
    ScanStatus,
    StopReason,
    TaskRecord,
    TaskType,
    UsageStats,
    Verdict,
)
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.reporting import build_report_data
from memtwo.snapshot import EvidenceVerifier
from memtwo.storage import DuplicateScanError, SQLiteStore
from memtwo.toolbelt import MemoryToolbelt
from memtwo.web.server import create_app
from tests.test_c_analyzer_and_context_budget import SAMPLE_C, _make_temp_git_repo
from tests.test_codewiki_and_cegar_pipeline import _StubModelAdapter


OTHER_C = """#include <stdlib.h>
#include <string.h>

struct other_buf {
    size_t cap;
    char *data;
};

int other_alloc(struct other_buf *b, size_t n) {
    if (!b) return -1;
    b->data = (char *)malloc(n);
    if (!b->data) return -1;
    b->cap = n;
    return 0;
}

int other_handler(struct other_buf *b, const char *in, size_t len) {
    if (!b || !in) return -1;
    if (other_alloc(b, len) != 0) return -1;
    memcpy(b->data, in, len + 8);
    return 0;
}
"""


class _RepoAwareStubAdapter(AgentAdapter):
    """Stub adapter supporting both repo A (`src/core.c`) and repo B (`src/other.c`)."""

    name = "llm-agent"

    def __init__(self) -> None:
        self._core_stub = _StubModelAdapter(refute_in_cegar=False)

    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        verifier: EvidenceVerifier,
        known_evidence_ids: Optional[Set[str]] = None,
        transcript_dir: Optional[str] = None,
    ) -> AdapterRunResult:
        files = set(verifier.reader.list_files())
        if "src/core.c" in files:
            return self._core_stub.run_task(task_input, toolbelt, verifier, known_evidence_ids, transcript_dir)

        toolbelt.read_lines("src/other.c", 1, 22)
        tt = task_input.task_type
        payload: Dict[str, Any]
        if tt == TaskType.SCOUT_AXIOMS:
            payload = {
                "role": "SCOUT",
                "new_evidences": [
                    {"evidence_id": "E1", "file_path": "src/other.c", "start_line": 9, "end_line": 15, "explanation": "Heap alloc"}
                ],
                "runtime_axioms": [
                    {
                        "category": "memory_domain",
                        "title": "Exact-sized heap allocation",
                        "statement": "other_alloc allocates exactly n bytes via malloc(n).",
                        "security_implication": "Writing more than n bytes overflows heap buffer.",
                        "anchor_symbols": ["other_alloc"],
                        "anchor_files": ["src/other.c"],
                        "evidence_ids": ["E1"],
                    }
                ],
                "focus_units": [
                    {
                        "name": "unit::other",
                        "subsystem": "other",
                        "rationale": "Heap copy exceeds allocated size",
                        "primary_files": ["src/other.c"],
                        "focal_symbols": ["other_handler", "other_alloc"],
                        "priority_score": 90,
                        "evidence_ids": ["E1"],
                    }
                ],
                "wiki_updates": [
                    {
                        "card_type": "architecture",
                        "subject": "other_runtime",
                        "file_paths": ["src/other.c"],
                        "related_symbols": ["other_alloc", "other_handler"],
                        "summary": "other_alloc wraps malloc.",
                        "evidence_ids": ["E1"],
                    }
                ],
            }
        elif tt == TaskType.BUILD_CONTRACTS:
            uid = task_input.role_context["focus_unit"]["unit_id"]
            payload = {
                "role": "BUILDER",
                "new_evidences": [
                    {"evidence_id": "E2", "file_path": "src/other.c", "start_line": 17, "end_line": 22, "explanation": "Oversized memcpy"}
                ],
                "contracts": [
                    {
                        "unit_id": uid,
                        "dimension": "bounds",
                        "subject_symbol": "other_handler",
                        "memory_object": "b->data",
                        "file_path": "src/other.c",
                        "line": 20,
                        "guarantee": "Allocates len bytes via other_alloc(b, len).",
                        "assumption": "memcpy length does not exceed allocated buffer size.",
                        "lifecycle_scope": "other_handler",
                        "evidence_ids": ["E2"],
                    }
                ],
            }
        elif tt == TaskType.FALSIFY_CONTRACTS:
            uid = task_input.role_context["focus_unit"]["unit_id"]
            cid = task_input.role_context["contracts"][0]["contract_id"]
            payload = {
                "role": "FALSIFIER",
                "new_evidences": [
                    {"evidence_id": "E3", "file_path": "src/other.c", "start_line": 19, "end_line": 21, "explanation": "8-byte overflow"}
                ],
                "challenges": [
                    {
                        "unit_id": uid,
                        "contract_id": cid,
                        "dimension": "bounds",
                        "perturbation_kind": "bounds_arithmetic_mismatch",
                        "cwe_id": "CWE-122",
                        "title": "Heap buffer overflow in other_handler",
                        "broken_invariant": "memcpy writes len + 8 into len-byte heap buffer",
                        "perturbation_trigger": "Call other_handler with any valid input",
                        "trust_boundary_entry": "other_handler",
                        "witness_steps": [
                            {"step_index": 1, "phase": "alloc", "symbol": "other_handler", "file_path": "src/other.c", "line": 19, "state_effect": "Allocates len bytes", "evidence_ids": ["E3"]},
                            {"step_index": 2, "phase": "overflow", "symbol": "other_handler", "file_path": "src/other.c", "line": 20, "state_effect": "Copies len + 8 bytes", "evidence_ids": ["E3"]},
                        ],
                        "evidence_ids": ["E3"],
                    }
                ],
            }
        elif tt == TaskType.CEGAR_REFINE:
            payload = {
                "role": "REFINER",
                "new_evidences": [
                    {"evidence_id": "E4", "file_path": "src/other.c", "start_line": 17, "end_line": 22, "explanation": "No guard"}
                ],
                "refinement_stance": "concede_breach",
                "blocking_guard_expr": "",
                "rebuttal_summary": "No size guard prevents 8-byte overrun.",
            }
        elif tt == TaskType.ARBITER_VERIFY:
            payload = {
                "role": "ARBITER",
                "new_evidences": [
                    {"evidence_id": "E5", "file_path": "src/other.c", "start_line": 17, "end_line": 22, "explanation": "Confirmed overflow"}
                ],
                "arbiter_verdict": Verdict.SUPPORTED_RISK.value,
                "arbiter_rationale": "Confirmed 8-byte heap buffer overflow in other_handler.",
                "supporting_evidence_refs": ["E5"],
                "counter_evidence_refs": [],
                "remediation_guidance": ["Allocate len + 8 bytes or copy at most len bytes."],
            }
        else:
            payload = {
                "role": "REPORTER",
                "new_evidences": [],
                "vuln_report_draft": {
                    "title": "Suggested Title: Heap Buffer Overflow in other_handler",
                    "asset": "repo / other_handler (src/other.c)",
                    "weakness_primary": "CWE-122",
                    "cvss30_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"},
                    "chinese_summary": "other_handler 存在 8 字节堆缓冲区溢出。",
                    "description_markdown": "## Summary:\nHeap overflow in src/other.c:20.",
                    "impact_markdown": "Heap corruption.",
                    "title_zh": "建议标题: other_handler 堆缓冲区溢出",
                    "description_markdown_zh": "## 摘要:\nsrc/other.c:20 写入超出分配长度。",
                    "impact_markdown_zh": "可导致堆内存破坏。",
                },
            }

        parsed, errs = validate_and_normalize_agent_output(payload, task_input.role, task_input.scan_id, verifier, known_evidence_ids)
        return AdapterRunResult(
            output=parsed,
            usage=UsageStats(
                lines_read=toolbelt.lines_read_count,
                files_read=toolbelt.files_read_count,
                model_calls=1,
                prompt_tokens=300,
                completion_tokens=120,
                total_tokens=420,
                wall_seconds=0.05,
            ),
            read_ranges=list(toolbelt.read_ranges),
            validation_errors=errs,
            stop_reason=StopReason.COMPLETED if parsed else StopReason.VALIDATION_FAILED,
        )


def _read_scan_columns(db_path: Path, scan_id: str) -> Dict[str, Any]:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT scan_id, repo_id, repo_path, git_commit, build_config_id, status, stop_reason, payload_json "
            "FROM scans WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
        return dict(row) if row else {}
    finally:
        conn.close()


class TestDuplicateScanIdRejection(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_dup_sid_"))
        self.repo_a, self.commit_a = _make_temp_git_repo(self.tmpdir / "repo_a", {"src/core.c": SAMPLE_C})
        self.repo_b, self.commit_b = _make_temp_git_repo(self.tmpdir / "repo_b", {"src/other.c": OTHER_C})

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_cross_repo_duplicate_scan_id_rejected_and_preserves_original_data(self) -> None:
        db_path = self.tmpdir / "cross_repo.db"
        store = SQLiteStore(db_path)
        try:
            orch = MemtwoOrchestrator(store=store, adapter=_RepoAwareStubAdapter())
            budget = BudgetSpec(max_workers=1)

            scan_a = orch.create_scan(self.repo_a, scan_id="reuse", budget=budget)
            done_a = orch.run("reuse")
            self.assertEqual(done_a.status, ScanStatus.COMPLETED)

            orig_report = build_report_data(store, "reuse")
            orig_cols = _read_scan_columns(db_path, "reuse")
            orig_tasks = [t.model_dump(mode="json") for t in store.get_tasks("reuse")]
            orig_evidences = {eid: e.model_dump(mode="json") for eid, e in store.get_evidences("reuse").items()}
            orig_findings = [f.model_dump(mode="json") for f in store.get_findings("reuse")]
            self.assertEqual(len(orig_findings), 1)
            self.assertEqual(orig_findings[0]["primary_file"], "src/core.c")
            self.assertEqual(orig_cols["git_commit"], scan_a.git_commit)

            with self.assertRaises(DuplicateScanError) as ctx:
                orch.create_scan(self.repo_b, scan_id="reuse", budget=budget)
            self.assertEqual(ctx.exception.scan_id, "reuse")

            # Verify original scan report, SQLite columns, tasks, evidences, and findings are untouched
            after_report = build_report_data(store, "reuse")
            after_cols = _read_scan_columns(db_path, "reuse")
            after_tasks = [t.model_dump(mode="json") for t in store.get_tasks("reuse")]
            after_evidences = {eid: e.model_dump(mode="json") for eid, e in store.get_evidences("reuse").items()}
            after_findings = [f.model_dump(mode="json") for f in store.get_findings("reuse")]

            self.assertEqual(after_cols, orig_cols)
            self.assertEqual(after_report, orig_report)
            self.assertEqual(after_tasks, orig_tasks)
            self.assertEqual(after_evidences, orig_evidences)
            self.assertEqual(after_findings, orig_findings)

            # Using a fresh scan_id for repo B isolates its commit and results cleanly
            scan_b = orch.create_scan(self.repo_b, scan_id="reuse_b", budget=budget)
            done_b = orch.run("reuse_b")
            self.assertEqual(done_b.status, ScanStatus.COMPLETED)
            self.assertNotEqual(scan_a.git_commit, scan_b.git_commit)

            rep_b = build_report_data(store, "reuse_b")
            cols_b = _read_scan_columns(db_path, "reuse_b")
            self.assertEqual(rep_b["scan"]["git_commit"], scan_b.git_commit)
            self.assertEqual(cols_b["git_commit"], scan_b.git_commit)
            self.assertEqual(len(rep_b["findings"]), 1)
            self.assertEqual(rep_b["findings"][0]["primary_file"], "src/other.c")
            self.assertTrue(all(ev["file_path"] == "src/other.c" for ev in rep_b["evidences"].values()))
            self.assertNotIn("src/core.c", {ev["file_path"] for ev in rep_b["evidences"].values()})
        finally:
            store.close()

    def test_storage_insert_scan_atomic_and_concurrent_race(self) -> None:
        db_path = self.tmpdir / "atomic.db"
        store = SQLiteStore(db_path)
        try:
            scan_1 = ScanRecord(
                scan_id="atomic_id",
                repo_id="repo_a",
                repo_path=str(self.repo_a),
                git_commit="a" * 40,
            )
            task_1 = TaskRecord(
                scan_id="atomic_id",
                task_type=TaskType.SCOUT_AXIOMS,
                role="SCOUT",
                target_id="repository_root",
                question="initial repo_a task",
            )
            task_1.ensure_id("atomic_id")
            store.insert_scan(scan_1, initial_task=task_1)

            scan_2 = ScanRecord(
                scan_id="atomic_id",
                repo_id="repo_b",
                repo_path=str(self.repo_b),
                git_commit="b" * 40,
            )
            task_2 = TaskRecord(
                scan_id="atomic_id",
                task_type=TaskType.BUILD_CONTRACTS,
                role="BUILDER",
                target_id="unit_b",
                question="should never be inserted",
            )
            task_2.ensure_id("atomic_id")
            with self.assertRaises(DuplicateScanError):
                store.insert_scan(scan_2, initial_task=task_2)

            cols = _read_scan_columns(db_path, "atomic_id")
            self.assertEqual(cols["repo_id"], "repo_a")
            self.assertEqual(cols["git_commit"], "a" * 40)
            tasks = store.get_tasks("atomic_id")
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0].question, "initial repo_a task")
        finally:
            store.close()

        # Concurrent multi-connection race: two connections insert the exact same scan_id simultaneously
        race_db = self.tmpdir / "race.db"
        # Initialize schema once before concurrent opens
        SQLiteStore(race_db).close()

        barrier = threading.Barrier(2)
        successes: List[str] = []
        conflicts: List[str] = []
        errors: List[Exception] = []
        lock = threading.Lock()

        def _worker(tag: str, repo_path: Path, commit_hex: str) -> None:
            st = SQLiteStore(race_db)
            try:
                sc = ScanRecord(
                    scan_id="race_shared",
                    repo_id=tag,
                    repo_path=str(repo_path),
                    git_commit=commit_hex,
                )
                tk = TaskRecord(
                    scan_id="race_shared",
                    task_type=TaskType.SCOUT_AXIOMS,
                    role="SCOUT",
                    target_id="repository_root",
                    question=f"scout for {tag}",
                )
                tk.ensure_id("race_shared")
                barrier.wait(timeout=5.0)
                st.insert_scan(sc, initial_task=tk)
                with lock:
                    successes.append(tag)
            except DuplicateScanError:
                with lock:
                    conflicts.append(tag)
            except Exception as exc:  # pragma: no cover - fail loudly if unexpected
                with lock:
                    errors.append(exc)
            finally:
                st.close()

        t1 = threading.Thread(target=_worker, args=("repo_a", self.repo_a, "1" * 40))
        t2 = threading.Thread(target=_worker, args=("repo_b", self.repo_b, "2" * 40))
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        self.assertEqual(errors, [])
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(conflicts), 1)
        winner = successes[0]
        expected_commit = "1" * 40 if winner == "repo_a" else "2" * 40

        check_store = SQLiteStore(race_db)
        try:
            cols = _read_scan_columns(race_db, "race_shared")
            rec = check_store.get_scan("race_shared")
            tasks = check_store.get_tasks("race_shared")
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertEqual(cols["repo_id"], winner)
            self.assertEqual(cols["git_commit"], expected_commit)
            self.assertEqual(rec.repo_id, winner)
            self.assertEqual(rec.git_commit, expected_commit)
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0].question, f"scout for {winner}")
        finally:
            check_store.close()

    def test_web_api_duplicate_scan_id_returns_409_conflict(self) -> None:
        app = create_app(db_path=self.tmpdir / "web.db", data_dir=self.tmpdir)
        client = TestClient(app)

        with patch("memtwo.web.server._make_adapter", return_value=_RepoAwareStubAdapter()):
            r1 = client.post(
                "/api/scans",
                json={
                    "repo_path": str(self.repo_a),
                    "scan_id": "web_reuse",
                    "budget": {"max_workers": 1},
                    "run_sync": True,
                },
            )
            self.assertEqual(r1.status_code, 200)
            commit_a = r1.json()["git_commit"]
            orig_export = client.get("/api/scans/web_reuse/export/json").json()
            self.assertEqual(orig_export["scan"]["git_commit"], commit_a)
            self.assertEqual(len(orig_export["findings"]), 1)
            self.assertEqual(orig_export["findings"][0]["primary_file"], "src/core.c")

            # Duplicate scan_id against a different repo must return 409 Conflict
            r_dup = client.post(
                "/api/scans",
                json={
                    "repo_path": str(self.repo_b),
                    "scan_id": "web_reuse",
                    "budget": {"max_workers": 1},
                    "run_sync": True,
                },
            )
            self.assertEqual(r_dup.status_code, 409)
            self.assertIn("web_reuse", r_dup.json()["detail"])

            # Original scan data remains untouched
            after_export = client.get("/api/scans/web_reuse/export/json").json()
            self.assertEqual(after_export, orig_export)

            # New scan_id for repo B succeeds and only contains repo B's commit & findings
            r2 = client.post(
                "/api/scans",
                json={
                    "repo_path": str(self.repo_b),
                    "scan_id": "web_reuse_b",
                    "budget": {"max_workers": 1},
                    "run_sync": True,
                },
            )
            self.assertEqual(r2.status_code, 200)
            commit_b = r2.json()["git_commit"]
            self.assertNotEqual(commit_a, commit_b)
            export_b = client.get("/api/scans/web_reuse_b/export/json").json()
            self.assertEqual(export_b["scan"]["git_commit"], commit_b)
            self.assertEqual(len(export_b["findings"]), 1)
            self.assertEqual(export_b["findings"][0]["primary_file"], "src/other.c")
            self.assertNotIn("src/core.c", {ev["file_path"] for ev in export_b["evidences"].values()})

    def test_cli_duplicate_scan_id_exits_nonzero_with_guidance(self) -> None:
        db_path = self.tmpdir / "cli.db"
        runner = CliRunner()

        with patch("memtwo.cli._create_cli_adapter", return_value=_RepoAwareStubAdapter()):
            res1 = runner.invoke(
                cli_main,
                ["scan", "--repo", str(self.repo_a), "--db", str(db_path), "--scan-id", "cli_reuse"],
            )
            self.assertEqual(res1.exit_code, 0, msg=res1.output)

            store = SQLiteStore(db_path)
            try:
                orig_rep = build_report_data(store, "cli_reuse")
                orig_cols = _read_scan_columns(db_path, "cli_reuse")
            finally:
                store.close()

            res_dup = runner.invoke(
                cli_main,
                ["scan", "--repo", str(self.repo_b), "--db", str(db_path), "--scan-id", "cli_reuse"],
            )
            self.assertNotEqual(res_dup.exit_code, 0)
            self.assertIn("cli_reuse", res_dup.output)
            self.assertIn("--scan-id", res_dup.output)
            self.assertIn("resume", res_dup.output)

            store = SQLiteStore(db_path)
            try:
                self.assertEqual(build_report_data(store, "cli_reuse"), orig_rep)
                self.assertEqual(_read_scan_columns(db_path, "cli_reuse"), orig_cols)
            finally:
                store.close()

            res2 = runner.invoke(
                cli_main,
                ["scan", "--repo", str(self.repo_b), "--db", str(db_path), "--scan-id", "cli_reuse_b"],
            )
            self.assertEqual(res2.exit_code, 0, msg=f"output={res2.output!r} exc={res2.exception!r}")

            store = SQLiteStore(db_path)
            try:
                rep_b = build_report_data(store, "cli_reuse_b")
                self.assertNotEqual(rep_b["scan"]["git_commit"], orig_rep["scan"]["git_commit"])
                self.assertEqual(len(rep_b["findings"]), 1)
                self.assertEqual(rep_b["findings"][0]["primary_file"], "src/other.c")
                self.assertNotIn("src/core.c", {ev["file_path"] for ev in rep_b["evidences"].values()})
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
