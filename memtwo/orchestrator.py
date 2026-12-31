"""Memtwo Multi-Agent CEGAR Orchestrator (`MemtwoOrchestrator`).

Coordinates:
  Phase 1: SCOUT     -> Top-down Runtime Axioms, Living CodeWiki bootstrap, ranked Focus Units
  Phase 2: BUILDER   -> Per-FocusUnit 4D Assume-Guarantee Memory Contracts (bounded context)
  Phase 3: FALSIFIER -> Adversarial Perturbations & Concrete Counterexample Witnesses
  Phase 3b: REFINER  -> Builder CEGAR Guard Rebuttal & Contract Refinement
  Phase 4: ARBITER   -> Fresh-session Raw-Source Verification
  Phase 5: REPORTER  -> Bilingual HackerOne Memory Safety Report
"""

from __future__ import annotations

import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from memtwo.adapters.base import AgentAdapter
from memtwo.c_analyzer import CMemoryIndex, is_non_production_path
from memtwo.codewiki import LivingCodeWiki
from memtwo.context_budget import ContextBudgeter, estimate_tokens
from memtwo.models import (
    AgentTaskInput,
    AgentTaskOutput,
    AxiomCategory,
    BudgetSpec,
    BuildConfigSpec,
    CegarRoundRecord,
    EvidenceRecord,
    FindingRecord,
    FocusUnit,
    MemoryContract,
    PerturbationChallenge,
    PerturbationKind,
    ReadRange,
    RuntimeAxiom,
    ScanRecord,
    ScanScope,
    ScanStatus,
    StopReason,
    TaskRecord,
    TaskStatus,
    TaskType,
    UsageStats,
    Verdict,
    WikiCard,
    WitnessStep,
    sanitize_base_url,
)
from memtwo.prompts import build_role_prompts
from memtwo.snapshot import EvidenceVerifier, SnapshotAccessError, SnapshotReader
from memtwo.storage import DuplicateScanError, SQLiteStore
from memtwo.taxonomy import normalize_invariant_focus
from memtwo.toolbelt import MemoryToolbelt


class MemtwoOrchestrator:
    """Drives context-bounded Assume-Guarantee & CEGAR memory auditing backed by SQLite."""

    _DEDUP_LOCKS_GUARD = threading.Lock()
    _DEDUP_LOCKS: Dict[str, threading.Lock] = {}

    @classmethod
    def _scan_dedup_lock(cls, scan_id: str) -> threading.Lock:
        with cls._DEDUP_LOCKS_GUARD:
            lock = cls._DEDUP_LOCKS.get(scan_id)
            if lock is None:
                lock = threading.Lock()
                cls._DEDUP_LOCKS[scan_id] = lock
            return lock

    def __init__(
        self,
        store: SQLiteStore,
        adapter: AgentAdapter,
        transcript_dir: Optional[str | Path] = None,
    ) -> None:
        self.store = store
        self.adapter = adapter
        self.transcript_dir = str(transcript_dir) if transcript_dir else None

    def create_scan(
        self,
        repo_path: str | Path,
        commit_ref: str = "HEAD",
        build_config: Optional[BuildConfigSpec] = None,
        scope: Optional[ScanScope] = None,
        budget: Optional[BudgetSpec] = None,
        scan_id: Optional[str] = None,
        invariant_focus: Optional[List[str]] = None,
    ) -> ScanRecord:
        resolved_repo = Path(repo_path).resolve()
        bcfg = build_config or BuildConfigSpec()
        sc = scope or ScanScope()
        bdg = budget or BudgetSpec()
        norm_focus = normalize_invariant_focus(invariant_focus)

        explicit_sid = scan_id.strip() if isinstance(scan_id, str) and scan_id.strip() else None
        if explicit_sid and self.store.get_scan(explicit_sid) is not None:
            raise DuplicateScanError(explicit_sid)

        reader = SnapshotReader(resolved_repo, commit_ref=commit_ref, scope=sc)
        c_index = CMemoryIndex(reader)
        structural_signals = c_index.summarize_runtime_signals()

        max_attempts = 1 if explicit_sid else 5
        sid = explicit_sid or ""
        for _ in range(max_attempts):
            sid = explicit_sid or f"scan_{reader.git_commit[:8]}_{bcfg.config_id}_{uuid.uuid4().hex[:6]}"
            scan = ScanRecord(
                scan_id=sid,
                repo_id=resolved_repo.name,
                repo_path=str(resolved_repo),
                git_commit=reader.git_commit,
                build_config_id=bcfg.config_id,
                build_config=bcfg,
                scope=sc,
                budget=bdg,
                adapter_name=self.adapter.name,
                adapter_provider=str(getattr(self.adapter, "provider", "") or "").strip(),
                adapter_model=str(getattr(self.adapter, "model", "") or "").strip(),
                adapter_base_url=sanitize_base_url(getattr(self.adapter, "base_url", "") or ""),
                invariant_focus=norm_focus,
                status=ScanStatus.RUNNING,
            )
            scout_task = TaskRecord(
                scan_id=sid,
                task_type=TaskType.SCOUT_AXIOMS,
                role="SCOUT",
                target_id="repository_root",
                question=(
                    f"Map runtime memory axioms (allocators, OOM/longjmp bailouts, request vs worker-global lifetimes, "
                    f"cleanup hooks, and trust carrier structs) in `{resolved_repo.name}` and select top memory-critical FocusUnits."
                ),
                context_payload={
                    "structural_signals": structural_signals,
                    "invariant_focus": norm_focus,
                    "max_focus_units": bdg.max_focus_units,
                },
                budget=bdg,
                priority=10,
                max_attempts=bdg.max_task_attempts,
            )
            scout_task.ensure_id(sid)
            try:
                self.store.insert_scan(scan, initial_task=scout_task)
                return scan
            except DuplicateScanError:
                if explicit_sid:
                    raise
        raise DuplicateScanError(sid)

    def run(
        self,
        scan_id: str,
        max_tasks: Optional[int] = None,
        should_pause: Optional[Callable[[], bool]] = None,
        step_delay_seconds: float = 0.0,
    ) -> ScanRecord:
        scan = self.store.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan {scan_id!r} not found.")

        self.store.reclaim_interrupted_tasks(scan_id)
        scan.status = ScanStatus.RUNNING
        scan.stop_reason = StopReason.NONE
        self.store.upsert_scan(scan)

        reader = SnapshotReader(scan.repo_path, commit_ref=scan.git_commit, scope=scan.scope)
        verifier = EvidenceVerifier(reader)
        c_index = CMemoryIndex(reader)

        worker_count = max(1, min(16, int(getattr(scan.budget, "max_workers", 6) or 6)))
        prior_elapsed = self._resolve_prior_elapsed(scan, worker_count)
        run_start = time.monotonic()
        if max_tasks is not None or worker_count <= 1:
            return self._run_serial(
                scan_id=scan_id,
                reader=reader,
                verifier=verifier,
                c_index=c_index,
                prior_elapsed=prior_elapsed,
                run_start=run_start,
                max_tasks=max_tasks,
                should_pause=should_pause,
                step_delay_seconds=step_delay_seconds,
            )

        # Build read-only C/C++ index once before spawning concurrent workers
        c_index.ensure_built()
        return self._run_concurrent(
            scan_id=scan_id,
            reader=reader,
            verifier=verifier,
            c_index=c_index,
            prior_elapsed=prior_elapsed,
            run_start=run_start,
            worker_count=worker_count,
            should_pause=should_pause,
            step_delay_seconds=step_delay_seconds,
        )

    @staticmethod
    def _resolve_prior_elapsed(scan: ScanRecord, worker_count: int) -> float:
        """Returns previously accumulated active runtime without double-counting current-run tasks."""
        recorded = float(getattr(scan, "elapsed_wall_seconds", 0.0) or 0.0)
        if recorded > 0.0:
            return recorded
        # Backward-compatible fallback for legacy scans persisted before `elapsed_wall_seconds` existed.
        if scan.usage.wall_seconds > 0.0:
            prev_workers = max(1, int(getattr(scan.budget, "max_workers", worker_count) or worker_count))
            return round(float(scan.usage.wall_seconds) / prev_workers, 4)
        return 0.0

    def _finalize_terminal_status(
        self,
        scan_id: str,
        elapsed_wall_seconds: Optional[float] = None,
    ) -> ScanRecord:
        self._finalize_unsettled_challenges(scan_id, StopReason.COMPLETED)
        all_tasks = self.store.get_tasks(scan_id)
        failed_tasks = [t for t in all_tasks if t.status == TaskStatus.FAILED]
        if failed_tasks:
            # Never report a scan as successfully completed when work was
            # silently lost after exhausted retries. Surface the terminal
            # state so the UI/operator can distinguish it from a clean run.
            if all(t.stop_reason == StopReason.BUDGET_EXHAUSTED for t in failed_tasks):
                self.store.update_scan_status(
                    scan_id,
                    ScanStatus.FAILED,
                    StopReason.BUDGET_EXHAUSTED,
                    elapsed_wall_seconds=elapsed_wall_seconds,
                )
            else:
                self.store.update_scan_status(
                    scan_id,
                    ScanStatus.FAILED,
                    StopReason.MODEL_CALL_FAILED,
                    elapsed_wall_seconds=elapsed_wall_seconds,
                )
        else:
            self.store.update_scan_status(
                scan_id,
                ScanStatus.COMPLETED,
                StopReason.COMPLETED,
                elapsed_wall_seconds=elapsed_wall_seconds,
            )
        return self.store.get_scan(scan_id)  # type: ignore[return-value]

    def _run_serial(
        self,
        scan_id: str,
        reader: SnapshotReader,
        verifier: EvidenceVerifier,
        c_index: CMemoryIndex,
        prior_elapsed: float,
        run_start: float,
        max_tasks: Optional[int],
        should_pause: Optional[Callable[[], bool]],
        step_delay_seconds: float,
    ) -> ScanRecord:
        executed = 0

        def _current_elapsed() -> float:
            return round(prior_elapsed + max(0.0, time.monotonic() - run_start), 4)

        try:
            while True:
                scan = self.store.get_scan(scan_id)
                assert scan is not None

                if should_pause is not None and should_pause():
                    if self._has_pending_tasks(scan_id):
                        self.store.update_scan_status(
                            scan_id,
                            ScanStatus.PAUSED,
                            StopReason.PAUSED_BY_CALLER,
                            elapsed_wall_seconds=_current_elapsed(),
                        )
                        return self.store.get_scan(scan_id)  # type: ignore[return-value]

                if max_tasks is not None and executed >= max_tasks:
                    if self._has_pending_tasks(scan_id):
                        self.store.update_scan_status(
                            scan_id,
                            ScanStatus.PAUSED,
                            StopReason.PAUSED_BY_CALLER,
                            elapsed_wall_seconds=_current_elapsed(),
                        )
                        return self.store.get_scan(scan_id)  # type: ignore[return-value]

                elapsed = _current_elapsed()
                if self._is_global_budget_exhausted(scan, elapsed):
                    if self._has_pending_tasks(scan_id):
                        self._finalize_unsettled_challenges(scan_id, StopReason.BUDGET_EXHAUSTED)
                        self.store.update_scan_status(
                            scan_id,
                            ScanStatus.BUDGET_EXHAUSTED,
                            StopReason.BUDGET_EXHAUSTED,
                            elapsed_wall_seconds=elapsed,
                        )
                        return self.store.get_scan(scan_id)  # type: ignore[return-value]
                    return self._finalize_terminal_status(scan_id, elapsed_wall_seconds=elapsed)

                task = self.store.claim_next_ready_task(scan_id)
                if task is None:
                    return self._finalize_terminal_status(scan_id, elapsed_wall_seconds=_current_elapsed())

                self._execute_task_with_retry(
                    scan,
                    task,
                    reader,
                    verifier,
                    c_index,
                    elapsed_wall_fn=_current_elapsed,
                )
                executed += 1
                if step_delay_seconds > 0:
                    time.sleep(step_delay_seconds)
        except Exception:
            self.store.update_scan_elapsed(scan_id, _current_elapsed())
            raise

    def _run_concurrent(
        self,
        scan_id: str,
        reader: SnapshotReader,
        verifier: EvidenceVerifier,
        c_index: CMemoryIndex,
        prior_elapsed: float,
        run_start: float,
        worker_count: int,
        should_pause: Optional[Callable[[], bool]],
        step_delay_seconds: float,
    ) -> ScanRecord:
        cond = threading.Condition()
        in_flight = 0
        stop_reason_flag = ""  # "" | "paused" | "budget" | "done"
        worker_errors: List[Exception] = []

        def _current_elapsed() -> float:
            return round(prior_elapsed + max(0.0, time.monotonic() - run_start), 4)

        def _worker_loop(worker_idx: int) -> None:
            nonlocal in_flight, stop_reason_flag
            wstore = SQLiteStore(self.store.db_path)
            worch = MemtwoOrchestrator(store=wstore, adapter=self.adapter, transcript_dir=self.transcript_dir)
            try:
                while True:
                    with cond:
                        if stop_reason_flag:
                            return
                        if should_pause is not None and should_pause():
                            stop_reason_flag = "paused"
                            cond.notify_all()
                            return

                    scan_cur = wstore.get_scan(scan_id)
                    if scan_cur is None:
                        return
                    elapsed = _current_elapsed()
                    if self._is_global_budget_exhausted(scan_cur, elapsed):
                        with cond:
                            if not stop_reason_flag:
                                stop_reason_flag = "budget"
                            cond.notify_all()
                        return

                    # Dedicated breadth lane: when running >= 3 concurrent workers, reserve the last worker
                    # to steadily advance pending BUILD_CONTRACTS so P1/P2/P3 verification never starves
                    # architectural coverage (falls back to global priority queue once all BUILDERs are claimed).
                    breadth_pref = (
                        (TaskType.BUILD_CONTRACTS,)
                        if (worker_count >= 3 and worker_idx == worker_count - 1)
                        else None
                    )
                    task = wstore.claim_next_ready_task(scan_id, preferred_task_types=breadth_pref)
                    if task is None:
                        with cond:
                            if stop_reason_flag:
                                return
                            if in_flight > 0:
                                cond.wait(timeout=0.5)
                                continue
                            stop_reason_flag = "done"
                            cond.notify_all()
                            return

                    with cond:
                        in_flight += 1
                    try:
                        worch._execute_task_with_retry(
                            scan_cur,
                            task,
                            reader,
                            verifier,
                            c_index,
                            elapsed_wall_fn=_current_elapsed,
                        )
                    except Exception as exc:
                        with cond:
                            worker_errors.append(exc)
                    finally:
                        with cond:
                            in_flight -= 1
                            cond.notify_all()

                    if step_delay_seconds > 0:
                        time.sleep(step_delay_seconds)
            finally:
                wstore.close()

        threads = [
            threading.Thread(target=_worker_loop, args=(i,), name=f"memtwo-{scan_id}-w{i}", daemon=True)
            for i in range(worker_count)
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        final_elapsed = _current_elapsed()
        if worker_errors:
            self.store.update_scan_elapsed(scan_id, final_elapsed)
            raise worker_errors[0]

        if stop_reason_flag == "paused" and self._has_pending_tasks(scan_id):
            self.store.update_scan_status(
                scan_id,
                ScanStatus.PAUSED,
                StopReason.PAUSED_BY_CALLER,
                elapsed_wall_seconds=final_elapsed,
            )
            return self.store.get_scan(scan_id)  # type: ignore[return-value]

        if stop_reason_flag == "budget" and self._has_pending_tasks(scan_id):
            self._finalize_unsettled_challenges(scan_id, StopReason.BUDGET_EXHAUSTED)
            self.store.update_scan_status(
                scan_id,
                ScanStatus.BUDGET_EXHAUSTED,
                StopReason.BUDGET_EXHAUSTED,
                elapsed_wall_seconds=final_elapsed,
            )
            return self.store.get_scan(scan_id)  # type: ignore[return-value]

        return self._finalize_terminal_status(scan_id, elapsed_wall_seconds=final_elapsed)

    def _has_pending_tasks(self, scan_id: str) -> bool:
        return any(t.status == TaskStatus.PENDING for t in self.store.get_tasks(scan_id))

    @staticmethod
    def _is_global_budget_exhausted(scan: ScanRecord, elapsed_wall: float) -> bool:
        b = scan.budget
        u = scan.usage
        return (
            u.lines_read >= b.max_lines_read
            or u.model_calls >= b.max_model_calls
            or u.total_tokens >= b.max_tokens
            or elapsed_wall >= b.max_wall_seconds
        )

    def _extract_focus_anchors(self, task: TaskRecord) -> tuple[Set[str], Set[str]]:
        syms: Set[str] = set()
        files: Set[str] = set()
        ctx = task.context_payload
        if isinstance(ctx.get("focus_unit"), dict):
            fu = ctx["focus_unit"]
            syms.update(fu.get("focal_symbols") or [])
            syms.update(fu.get("focal_structs") or [])
            files.update(fu.get("primary_files") or [])
        if isinstance(ctx.get("contracts"), list):
            for c in ctx["contracts"]:
                if isinstance(c, dict):
                    if c.get("subject_symbol"):
                        syms.add(str(c["subject_symbol"]))
                    if c.get("file_path"):
                        files.add(str(c["file_path"]))
        if isinstance(ctx.get("contract"), dict):
            c = ctx["contract"]
            if c.get("subject_symbol"):
                syms.add(str(c["subject_symbol"]))
            if c.get("file_path"):
                files.add(str(c["file_path"]))
        return syms, files

    @staticmethod
    def _build_prefetched_source_blocks(
        task: TaskRecord,
        reader: SnapshotReader,
        c_index: CMemoryIndex,
        raw_ev_refs: List[EvidenceRecord],
        max_blocks: int = 8,
        max_lines_per_block: int = 110,
    ) -> Tuple[List[Dict[str, Any]], List[ReadRange]]:
        """Zero-round-trip source prefetcher for FALSIFIER, REFINER, ARBITER, and REPORTER.

        Reads pinned-commit source windows around witness steps, root-cause/contract anchors,
        and verified evidence citations locally (0 model calls), merges adjacent/overlapping ranges,
        and automatically includes enclosing function headers (signature + local variable types).
        """
        if task.task_type not in {
            TaskType.FALSIFY_CONTRACTS,
            TaskType.CEGAR_REFINE,
            TaskType.ARBITER_VERIFY,
            TaskType.WRITE_REPORT,
        }:
            return [], []

        # Collect prioritized (priority, file_path, start_line, end_line, label)
        anchors: List[Tuple[int, str, int, int, str]] = []
        ctx = task.context_payload or {}

        def _add(prio: int, fpath: Any, s: Any, e: Any, label: str) -> None:
            fp = str(fpath or "").strip()
            if not fp:
                return
            try:
                si = max(1, int(s))
                ei = max(si, int(e))
            except (TypeError, ValueError):
                return
            anchors.append((prio, fp, si, ei, label))

        # 1. Finding primary anchor (REPORTER)
        if isinstance(ctx.get("finding"), dict):
            fd = ctx["finding"]
            ln = fd.get("primary_line") or 0
            if fd.get("primary_file") and ln:
                _add(1, fd["primary_file"], int(ln) - 14, int(ln) + 20, f"finding:{fd.get('primary_symbol', '')}")

        # 2. Challenge root-cause & witness steps (REFINER / ARBITER / REPORTER)
        if isinstance(ctx.get("challenge"), dict):
            ch = ctx["challenge"]
            rc_ln = ch.get("root_cause_line") or 0
            if ch.get("root_cause_file") and rc_ln:
                _add(1, ch["root_cause_file"], int(rc_ln) - 14, int(rc_ln) + 20, f"root_cause:{ch.get('root_cause_symbol', '')}")
            for ws in (ch.get("witness_steps") or [])[:8]:
                if isinstance(ws, dict) and ws.get("file_path") and ws.get("line"):
                    wln = int(ws["line"])
                    lbl = f"step#{ws.get('step_index', '?')}[{ws.get('phase', '')}]:{ws.get('symbol', '')}"
                    _add(2, ws["file_path"], wln - 10, wln + 14, lbl)

        # 3. Single contract or 1-2 contracts in FALSIFIER
        ctr_list: List[Dict[str, Any]] = []
        if isinstance(ctx.get("contract"), dict):
            ctr_list.append(ctx["contract"])
        if isinstance(ctx.get("contracts"), list):
            ctr_list.extend(c for c in ctx["contracts"][:3] if isinstance(c, dict))
        for ctr in ctr_list:
            cln = ctr.get("line") or 0
            if ctr.get("file_path") and cln:
                pad_before = 16 if task.task_type == TaskType.FALSIFY_CONTRACTS else 12
                pad_after = 24 if task.task_type == TaskType.FALSIFY_CONTRACTS else 16
                _add(
                    3,
                    ctr["file_path"],
                    int(cln) - pad_before,
                    int(cln) + pad_after,
                    f"contract:{ctr.get('subject_symbol', '')}",
                )

        # 4. Verified prior evidence citations
        for ev in raw_ev_refs[:6]:
            _add(4, ev.file_path, ev.start_line - 5, ev.end_line + 7, f"{ev.evidence_id}:{ev.claim_type}")

        if not anchors:
            return [], []

        # Group by file in best-priority order, then merge overlapping/nearby intervals (gap <= 10 lines)
        by_file: Dict[str, List[Tuple[int, int, int, str]]] = {}
        file_best_prio: Dict[str, int] = {}
        for prio, fp, s, e, lbl in anchors:
            if not reader.has_file(fp):
                continue
            by_file.setdefault(fp, []).append((s, e, prio, lbl))
            if fp not in file_best_prio or prio < file_best_prio[fp]:
                file_best_prio[fp] = prio

        merged_candidates: List[Tuple[int, str, int, int, List[str]]] = []
        for fp in sorted(by_file.keys(), key=lambda f: (file_best_prio[f], f)):
            segs = sorted(by_file[fp], key=lambda x: (x[0], x[1]))
            cur_s, cur_e, cur_p, cur_lbls = segs[0][0], segs[0][1], segs[0][2], [segs[0][3]]
            for s, e, p, lbl in segs[1:]:
                if s <= cur_e + 10 and (max(cur_e, e) - cur_s + 1) <= max_lines_per_block:
                    cur_e = max(cur_e, e)
                    cur_p = min(cur_p, p)
                    if lbl not in cur_lbls:
                        cur_lbls.append(lbl)
                else:
                    merged_candidates.append((cur_p, fp, cur_s, cur_e, cur_lbls))
                    cur_s, cur_e, cur_p, cur_lbls = s, e, p, [lbl]
            merged_candidates.append((cur_p, fp, cur_s, cur_e, cur_lbls))

        merged_candidates.sort(key=lambda item: (item[0], item[1], item[2]))

        blocks: List[Dict[str, Any]] = []
        ranges: List[ReadRange] = []
        for _, fp, s, e, lbls in merged_candidates[:max_blocks]:
            try:
                all_lines = reader.get_file_lines(fp)
            except SnapshotAccessError:
                continue
            total = len(all_lines)
            if total == 0:
                continue
            s_clamped = max(1, min(total, s))
            e_clamped = max(s_clamped, min(total, e))
            if (e_clamped - s_clamped + 1) > max_lines_per_block:
                e_clamped = s_clamped + max_lines_per_block - 1

            # Check enclosing function header: seamlessly expand upward if close (<= 16 lines),
            # otherwise attach as separate header snippet so local types (e.g. `uint16_t size`) are visible!
            header_note = ""
            if s_clamped > 1:
                encl = c_index.get_enclosing_function_header(fp, s_clamped, max_header_lines=16)
                if encl is not None:
                    hdr_start = int(encl["header_range"].split("-")[0])
                    if (s_clamped - hdr_start) <= 16 and (e_clamped - hdr_start + 1) <= max_lines_per_block + 16:
                        s_clamped = hdr_start
                    else:
                        header_note = (
                            f"// Enclosing function `{encl['function']}` (L{encl['function_span']}, "
                            f"header L{encl['header_range']}):\n{encl['header_content']}\n// ...\n"
                        )

            selected = all_lines[s_clamped - 1 : e_clamped]
            numbered = "\n".join(f"{ln:4d} | {txt}" for ln, txt in enumerate(selected, start=s_clamped))
            blocks.append(
                {
                    "file_path": fp,
                    "start_line": s_clamped,
                    "end_line": e_clamped,
                    "labels": lbls[:5],
                    "content": f"{header_note}{numbered}",
                }
            )
            ranges.append(ReadRange(file_path=fp, start_line=s_clamped, end_line=e_clamped))

        return blocks, ranges

    def _execute_task_with_retry(
        self,
        scan: ScanRecord,
        task: TaskRecord,
        reader: SnapshotReader,
        verifier: EvidenceVerifier,
        c_index: CMemoryIndex,
        elapsed_wall_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        known_ev_map = self.store.get_evidences(scan.scan_id)
        raw_ev_refs = [known_ev_map[eid] for eid in task.evidence_pointers if eid in known_ev_map]

        budgeter = ContextBudgeter(max_prompt_tokens=scan.budget.max_prompt_context_tokens)
        focus_syms, focus_files = self._extract_focus_anchors(task)
        all_axioms = self.store.get_axioms(scan.scan_id)
        all_cards = self.store.get_wiki_cards(scan.scan_id)

        axioms_digest = budgeter.select_axioms(all_axioms, focus_syms, focus_files)
        wiki_slice = budgeter.select_wiki_cards(all_cards, focus_syms, focus_files)
        compact_evs = budgeter.compact_evidences(raw_ev_refs)

        role_ctx = dict(task.context_payload)
        role_ctx.setdefault("invariant_focus", scan.invariant_focus)
        role_ctx.setdefault("repo_id", scan.repo_id)
        # Provide BUILDER with a compact line-ordered function directory of its assigned file(s)
        # so it sees adjacent parsers/auth handlers/lookup tables beyond the named focal_symbols.
        if task.task_type == TaskType.BUILD_CONTRACTS and isinstance(role_ctx.get("focus_unit"), dict):
            fu_files = role_ctx["focus_unit"].get("primary_files") or []
            fn_map: Dict[str, List[str]] = {}
            for fp in fu_files[:2]:
                entries = c_index.get_file_function_map(str(fp), max_entries=36)
                if entries:
                    fn_map[str(fp)] = [f"{e['name']}(L{e['lines']})" for e in entries]
            if fn_map:
                role_ctx["file_function_map"] = fn_map
        # Layer-1 Upstream Dedup: surface compact same-file/symbol already-challenged root causes to FALSIFIER
        if task.task_type == TaskType.FALSIFY_CONTRACTS:
            existing_chals = self.store.get_challenges(scan.scan_id)
            if existing_chals:
                f_low_files = {str(fp).strip().lower() for fp in focus_files if fp}
                f_low_syms = {str(s).strip().split("::")[-1].lower() for s in focus_syms if s}
                matched_lines: List[str] = []
                for ech in existing_chals:
                    rc_f = (ech.root_cause_file or (ech.witness_steps[-1].file_path if ech.witness_steps else "")).strip()
                    rc_s = (ech.root_cause_symbol or (ech.witness_steps[-1].symbol if ech.witness_steps else "")).strip()
                    rc_l = int(ech.root_cause_line or (ech.witness_steps[-1].line if ech.witness_steps else 0))
                    if not rc_f and not rc_s:
                        continue
                    if (rc_f.lower() in f_low_files) or (rc_s.split("::")[-1].lower() in f_low_syms):
                        matched_lines.append(
                            f"{rc_f}:{rc_l} `{rc_s}` [{ech.cwe_id}/{ech.status}] {ech.title[:75]}"
                        )
                    if len(matched_lines) >= 12:
                        break
                if matched_lines:
                    role_ctx["already_challenged_root_causes"] = matched_lines
        compacted_ctx = budgeter.compact_role_context(role_ctx)

        rem_lines = max(20, scan.budget.max_lines_read - scan.usage.lines_read)
        rem_calls = max(1, scan.budget.max_model_calls - scan.usage.model_calls)
        rem_toks = max(500, scan.budget.max_tokens - scan.usage.total_tokens)

        task_line_cap = min(task.budget.task_max_lines_read, rem_lines)
        role_call_cap = task.budget.max_calls_for_role(task.role)
        task_call_cap = min(role_call_cap, rem_calls)
        task_tok_cap = min(task.budget.task_max_tokens, rem_toks)

        prefetched_blocks, prefetched_ranges = self._build_prefetched_source_blocks(
            task=task,
            reader=reader,
            c_index=c_index,
            raw_ev_refs=raw_ev_refs,
        )

        task_input = AgentTaskInput(
            scan_id=scan.scan_id,
            git_commit=scan.git_commit,
            task_id=task.task_id,
            role=task.role,
            task_type=task.task_type,
            question=task.question,
            scope=scan.scope,
            build_config=scan.build_config,
            budget_max_lines=task_line_cap,
            budget_max_calls=task_call_cap,
            budget_max_tokens=task_tok_cap,
            max_prompt_context_tokens=scan.budget.max_prompt_context_tokens,
            max_session_context_tokens=scan.budget.max_session_context_tokens,
            tool_read_window_lines=scan.budget.tool_read_window_lines,
            axioms_digest=axioms_digest,
            relevant_wiki_cards=wiki_slice,
            evidence_refs=compact_evs,
            role_context=compacted_ctx,
            prefetched_source_blocks=prefetched_blocks,
        )

        sys_p, usr_p = build_role_prompts(task_input)
        task.prompt_context_tokens = estimate_tokens(sys_p) + estimate_tokens(usr_p)

        cumulative_usage = UsageStats()
        last_result = None

        while True:
            live_wiki = LivingCodeWiki(
                scan_id=scan.scan_id,
                get_axioms_fn=self.store.get_axioms,
                get_cards_fn=self.store.get_wiki_cards,
                save_card_fn=self.store.save_wiki_card_immediate,
            )
            toolbelt = MemoryToolbelt(
                reader=reader,
                c_index=c_index,
                codewiki=live_wiki,
                # Each retry is a fresh model session and receives the full per-session
                # reading allowance.  `task.usage` still aggregates actual consumption
                # across retries (and the global scan budget remains cumulative).
                max_lines_budget=task_line_cap,
                read_window_cap=scan.budget.tool_read_window_lines,
                agent_role=task.role,
            )
            result = self.adapter.run_task(
                task_input=task_input,
                toolbelt=toolbelt,
                verifier=verifier,
                known_evidence_ids=set(known_ev_map.keys()),
                transcript_dir=self.transcript_dir,
            )
            cumulative_usage.add(result.usage)
            last_result = result

            if result.output is not None:
                break
            if task.attempt_count >= task.max_attempts:
                break
            # A fresh retry is also useful after a turn/line exhaustion: the next
            # session starts with a compact prompt and can submit from gathered notes.
            task.attempt_count += 1

        assert last_result is not None
        task.usage.add(cumulative_usage)
        seen_rr = {(r.file_path, r.start_line, r.end_line) for r in prefetched_ranges}
        merged_rr = list(prefetched_ranges)
        for r in last_result.read_ranges:
            k = (r.file_path, r.start_line, r.end_line)
            if k not in seen_rr:
                seen_rr.add(k)
                merged_rr.append(r)
        task.read_ranges = merged_rr
        task.transcript_path = last_result.transcript_path

        if last_result.output is None:
            task.status = TaskStatus.FAILED
            task.stop_reason = last_result.stop_reason
            task.error_message = "; ".join(last_result.validation_errors)[:800]
            self.store.commit_task_transaction(
                scan_id=scan.scan_id,
                task=task,
                usage_delta=cumulative_usage,
                elapsed_wall_seconds=elapsed_wall_fn() if elapsed_wall_fn else None,
            )
            return

        self._process_validated_output(
            scan,
            task,
            last_result.output,
            cumulative_usage,
            c_index,
            elapsed_wall_fn=elapsed_wall_fn,
        )

    def _process_validated_output(
        self,
        scan: ScanRecord,
        task: TaskRecord,
        output: AgentTaskOutput,
        usage_delta: UsageStats,
        c_index: Optional[CMemoryIndex] = None,
        elapsed_wall_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        sid = scan.scan_id
        evidences: List[EvidenceRecord] = list(output.new_evidences)
        axioms: List[RuntimeAxiom] = list(output.runtime_axioms)
        wiki_cards: List[WikiCard] = list(output.wiki_updates)
        focus_units: List[FocusUnit] = []
        contracts: List[MemoryContract] = []
        challenges: List[PerturbationChallenge] = []
        findings: List[FindingRecord] = []
        new_tasks: List[TaskRecord] = []

        artifact_ids: List[str] = [e.evidence_id for e in evidences]

        # ---- 1. SCOUT -> Save Runtime Axioms + Build Systematic Attack-Surface Coverage Queue ----
        if task.task_type == TaskType.SCOUT_AXIOMS:
            for ax in axioms:
                ax.ensure_id(sid)
                artifact_ids.append(ax.axiom_id)

            # 1a. Keep SCOUT's units while preventing any single file from monopolizing > 2 slots
            # and filtering out non-production/test files whenever production modules exist.
            partition = c_index.build_subsystem_partition() if c_index is not None else []
            has_prod_modules = any(m["surface_tier"] != "non_production_or_test" for m in partition)
            scout_units: List[FocusUnit] = []
            file_slot_counts: Dict[str, int] = {}
            for fu in sorted(output.focus_units, key=lambda u: u.priority_score, reverse=True):
                if has_prod_modules and fu.primary_files and all(is_non_production_path(pf) for pf in fu.primary_files):
                    continue
                prim = fu.primary_files[0] if fu.primary_files else ""
                if prim and file_slot_counts.get(prim, 0) >= 2:
                    continue
                if prim:
                    file_slot_counts[prim] = file_slot_counts.get(prim, 0) + 1
                scout_units.append(fu)

            # 1b. Heavy Parser Function Isolation + Systematic Coverage Backfill + Multi-Region File Slicing:
            # Give heavy external/protocol parser functions (>=120 lines) their OWN dedicated 1-function
            # FocusUnit, and partition large multi-function parser/core files across distinct line regions
            # so uncovered regions (e.g. early-file auth/log-parse handlers) are never left blind.
            covered_files: Dict[str, List[FocusUnit]] = {}
            covered_syms_by_file: Dict[str, Set[str]] = {}
            sole_covered_fns: set[Tuple[str, str]] = set()
            for fu in scout_units:
                for pf in fu.primary_files:
                    covered_files.setdefault(pf, []).append(fu)
                    covered_syms_by_file.setdefault(pf, set()).update(fu.focal_symbols)
                if len(fu.primary_files) == 1 and len(fu.focal_symbols) == 1:
                    sole_covered_fns.add((fu.primary_files[0], fu.focal_symbols[0]))

            heavy_fn_units: List[FocusUnit] = []
            isolated_by_file: Dict[str, set[str]] = {}
            for mod in partition:
                if mod["surface_tier"] != "remote_or_external_parser":
                    continue
                fpath = mod["file_path"]
                for hf in (mod.get("heavy_functions") or [])[:2]:
                    fname = hf["name"]
                    if (fpath, fname) in sole_covered_fns:
                        continue
                    isolated_by_file.setdefault(fpath, set()).add(fname)
                    covered_syms_by_file.setdefault(fpath, set()).add(fname)
                    heavy_fn_units.append(
                        FocusUnit(
                            name=f"fn_{mod['subsystem']}_{fname}"[:60],
                            subsystem=mod["subsystem"],
                            rationale=(
                                f"Dedicated heavy-parser function unit ({hf['span']} lines, "
                                f"mem_writes={hf['mem_writes']}, ext_reachable={hf['is_ext']}, parser_sig={hf['is_parser']}). "
                                f"Isolated to prevent small-helper starvation and enforce internal loop-cursor/underflow modeling."
                            ),
                            primary_files=[fpath],
                            focal_symbols=[fname],
                            focal_structs=[],
                            trust_carriers=[],
                            risk_dimensions=["bounds", "lifetime", "type_aliasing"],
                            priority_score=min(99, int(mod["priority_score"]) + 1),
                            evidence_ids=[],
                        )
                    )

            backfill_units: List[FocusUnit] = []
            slice_units: List[FocusUnit] = []
            for mod in partition:
                fpath = mod["file_path"]
                tier = mod["surface_tier"]
                if tier == "non_production_or_test" and has_prod_modules:
                    continue
                iso = isolated_by_file.get(fpath, set())
                top_syms = [s for s in (mod.get("top_symbols") or []) if s not in iso][:6]
                if fpath in covered_files:
                    if tier == "remote_or_external_parser":
                        for existing_fu in covered_files[fpath]:
                            if len(existing_fu.focal_symbols) <= 2 and top_syms:
                                merged = list(existing_fu.focal_symbols)
                                for sym in top_syms:
                                    if sym not in merged and len(merged) < 6:
                                        merged.append(sym)
                                existing_fu.focal_symbols = merged
                                covered_syms_by_file.setdefault(fpath, set()).update(merged)
                elif tier in ("remote_or_external_parser", "state_or_memory_core") and top_syms:
                    dims = (
                        ["bounds", "lifetime", "state_atomicity"]
                        if tier == "remote_or_external_parser"
                        else ["lifetime", "state_atomicity", "bounds"]
                    )
                    backfill_units.append(
                        FocusUnit(
                            name=f"surface_{mod['subsystem']}",
                            subsystem=mod["subsystem"],
                            rationale=(
                                f"Systematic attack-surface coverage ({tier}): "
                                f"ext_reachable_fns={mod['external_reachable_fns']}, "
                                f"buffer_parser_fns={mod['buffer_parser_fns']}, "
                                f"mem_write_sites={mod['mem_write_sites']}, "
                                f"alloc_free_sites={mod['alloc_free_sites']}."
                            ),
                            primary_files=[fpath],
                            focal_symbols=top_syms,
                            focal_structs=[],
                            trust_carriers=[],
                            risk_dimensions=dims,
                            priority_score=int(mod["priority_score"]),
                            evidence_ids=[],
                        )
                    )
                    covered_syms_by_file.setdefault(fpath, set()).update(top_syms)

                # Multi-region companion slices for large high-risk files (>= 6 uncovered non-trivial functions
                # totaling >= 250 lines) so early/mid/late file regions don't become blind spots!
                if tier == "remote_or_external_parser" or (tier == "state_or_memory_core" and int(mod["priority_score"]) >= 82):
                    already = covered_syms_by_file.get(fpath, set())
                    ranked_all = mod.get("ranked_functions") or []
                    uncovered = [fn for fn in ranked_all if fn["name"] not in already]
                    uncovered_lines = sum(int(fn.get("span", 0)) for fn in uncovered)
                    if len(uncovered) >= 6 and uncovered_lines >= 250:
                        uncovered_by_line = sorted(uncovered, key=lambda x: x["start_line"])
                        max_extra_slices = 2 if len(ranked_all) >= 30 else 1
                        chunk_size = max(6, (len(uncovered_by_line) + max_extra_slices - 1) // max_extra_slices)
                        for s_idx in range(max_extra_slices):
                            region = uncovered_by_line[s_idx * chunk_size : (s_idx + 1) * chunk_size]
                            if not region:
                                break
                            region_top = sorted(region, key=lambda x: x["score"], reverse=True)[:6]
                            region_top.sort(key=lambda x: x["start_line"])
                            sym_names = [fn["name"] for fn in region_top]
                            line_lo = region_top[0]["start_line"]
                            line_hi = region_top[-1]["end_line"]
                            slice_units.append(
                                FocusUnit(
                                    name=f"surface_{mod['subsystem']}_region{s_idx + 2}"[:60],
                                    subsystem=mod["subsystem"],
                                    rationale=(
                                        f"Regional intra-file coverage slice for `{fpath}` (L{line_lo}-L{line_hi}, "
                                        f"{len(region)} uncovered functions) to prevent top-symbol blind spots."
                                    ),
                                    primary_files=[fpath],
                                    focal_symbols=sym_names,
                                    focal_structs=[],
                                    trust_carriers=[],
                                    risk_dimensions=["bounds", "lifetime", "type_aliasing"],
                                    priority_score=max(55, int(mod["priority_score"]) - (4 * (s_idx + 1))),
                                    evidence_ids=[],
                                )
                            )

            combined_units = sorted(
                heavy_fn_units + scout_units + backfill_units + slice_units,
                key=lambda u: u.priority_score,
                reverse=True,
            )
            unit_limit = scan.budget.max_focus_units
            # Prevent any single file from taking > 3 FocusUnit slots so distinct high-risk modules stay covered
            selected_units: List[FocusUnit] = []
            per_file_selected: Dict[str, int] = {}
            for fu in combined_units:
                prim = fu.primary_files[0] if fu.primary_files else ""
                if prim and per_file_selected.get(prim, 0) >= 3:
                    continue
                if prim:
                    per_file_selected[prim] = per_file_selected.get(prim, 0) + 1
                selected_units.append(fu)
                if unit_limit > 0 and len(selected_units) >= unit_limit:
                    break

            scheduled_files: set[str] = set()
            for idx, fu in enumerate(selected_units):
                fu.ensure_id(sid)
                focus_units.append(fu)
                artifact_ids.append(fu.unit_id)
                scheduled_files.update(fu.primary_files)

                # Priority P4 (45 + idx): sits cleanly below P1 pivot (12), P2 Track-A falsify (22),
                # P3 Track-A refine/arbiter (28/32), and above P5 Track-B OOM (82).
                t_builder = TaskRecord(
                    scan_id=sid,
                    task_type=TaskType.BUILD_CONTRACTS,
                    role="BUILDER",
                    target_id=fu.unit_id,
                    question=(
                        f"Extract Assume-Guarantee memory safety contracts (`bounds`, `lifetime`, `state_atomicity`, `type_aliasing`) "
                        f"for FocusUnit `{fu.name}` (files={fu.primary_files}, symbols={fu.focal_symbols[:6]}). "
                        f"Prioritize normal-path untrusted-input loop-cursor/underflow/UAF invariants over trivial malloc==NULL checks."
                    ),
                    evidence_pointers=list(fu.evidence_ids),
                    context_payload={"focus_unit": fu.model_dump()},
                    budget=scan.budget,
                    priority=45 + idx,
                    max_attempts=scan.budget.max_task_attempts,
                )
                t_builder.ensure_id(sid)
                new_tasks.append(t_builder)

            # Record explicit Coverage Ledger card in CodeWiki (counting production modules)
            if partition:
                prod_mods = [m for m in partition if m["surface_tier"] != "non_production_or_test"] or partition
                total_impl = len(prod_mods)
                remote_mods = [m["file_path"] for m in prod_mods if m["surface_tier"] == "remote_or_external_parser"]
                covered_remote = sum(1 for fp in remote_mods if fp in scheduled_files)
                covered_impl = sum(1 for m in prod_mods if m["file_path"] in scheduled_files)
                cov_pct = round(100.0 * covered_impl / max(1, total_impl), 1)
                cov_card = WikiCard(
                    card_type="architecture",
                    subject="attack_surface_coverage_ledger",
                    file_paths=sorted(scheduled_files)[:25],
                    related_symbols=[],
                    summary=(
                        f"Scheduled {len(selected_units)} FocusUnits ({len(heavy_fn_units)} dedicated heavy-parser functions, "
                        f"{len(scout_units)} SCOUT, {len(backfill_units)} systematic backfill, {len(slice_units)} regional slices). "
                        f"Covered {covered_impl}/{total_impl} production C/C++ files ({cov_pct}%), "
                        f"including {covered_remote}/{len(remote_mods)} remote/external parser modules."
                    ),
                    invariants_noted=[
                        "Two-track value queue + dedicated breadth lane: P1 bounded pivot -> P2 Track-A risk-weighted falsify -> P3 surgical verify -> P4 BUILD -> P5 Track-B OOM.",
                        f"Max focus units budget: {'unlimited' if unit_limit <= 0 else unit_limit}.",
                    ],
                    open_risks=[
                        f"Uncovered high-signal modules: {', '.join(m['file_path'] for m in prod_mods if m['file_path'] not in scheduled_files and m['surface_tier'] == 'remote_or_external_parser') or 'none'}"
                    ],
                    evidence_ids=[],
                )
                cov_card.ensure_id(sid)
                wiki_cards.append(cov_card)
                artifact_ids.append(cov_card.card_id)

        # ---- 2. BUILDER -> Save MemoryContracts + Two-Track Per-Contract FALSIFIER Dispatch ----
        elif task.task_type == TaskType.BUILD_CONTRACTS:
            existing_units = {u.unit_id: u for u in self.store.get_focus_units(sid)}
            cur_unit = existing_units.get(task.target_id)
            if cur_unit:
                cur_unit.status = "contracted"
                focus_units.append(cur_unit)

            unit_ev_ptrs: List[str] = []
            for ct in output.contracts:
                ct.unit_id = task.target_id
                ct.ensure_id(sid)
                contracts.append(ct)
                artifact_ids.append(ct.contract_id)
                for eid in ct.evidence_ids:
                    if eid not in unit_ev_ptrs:
                        unit_ev_ptrs.append(eid)

            if contracts:
                all_axioms = self.store.get_axioms(sid)
                has_nonlocal_oom = any(
                    ax.category == AxiomCategory.NONLOCAL_CONTROL
                    and any(k in f"{ax.title} {ax.statement}".lower() for k in ("longjmp", "bailout", "oom"))
                    for ax in all_axioms
                )

                track_a: List[MemoryContract] = []
                track_b_oom: List[MemoryContract] = []
                for ct in contracts:
                    if self._is_oom_only_contract(ct, has_nonlocal_oom):
                        track_b_oom.append(ct)
                    else:
                        track_a.append(ct)

                # Track A (P2 = priority 20..25 weighted by FocusUnit risk): Focused 1-2 contracts per FALSIFIER task
                # Higher-risk external parser units falsify ahead of lower-risk modules; NO OOM shortcuts!
                unit_label = cur_unit.name if cur_unit else task.target_id
                unit_prio = cur_unit.priority_score if cur_unit else 80
                # Track A FALSIFIER (P3 = priority 24..29 weighted by FocusUnit risk):
                # Sits cleanly BELOW downstream REPORTER(15) / ARBITER(16) / REFINER(18) so every batch of
                # challenges verifies & streams findings out immediately instead of piling up 300+ pending REFINERs!
                unit_label = cur_unit.name if cur_unit else task.target_id
                unit_prio = cur_unit.priority_score if cur_unit else 80
                track_a_priority = 24 + max(0, min(5, (100 - int(unit_prio)) // 10))
                for batch_idx in range(0, len(track_a), 2):
                    batch = track_a[batch_idx : batch_idx + 2]
                    batch_evs = []
                    for c in batch:
                        for eid in c.evidence_ids:
                            if eid not in batch_evs:
                                batch_evs.append(eid)
                    syms = ", ".join(dict.fromkeys(c.subject_symbol for c in batch))
                    t_falsifier = TaskRecord(
                        scan_id=sid,
                        task_type=TaskType.FALSIFY_CONTRACTS,
                        role="FALSIFIER",
                        target_id=task.target_id,
                        question=(
                            f"[Track-A Normal-Path #{batch_idx // 2 + 1}] Deep-falsify {len(batch)} normal-path contract(s) "
                            f"on `{syms}` in `{unit_label}` using attacker-controlled inputs and extreme boundary values (NO malloc==NULL OOM shortcuts)."
                        ),
                        evidence_pointers=(batch_evs or unit_ev_ptrs)[:8],
                        context_payload={
                            "attack_track": "track_a_normal_path",
                            "focus_unit": cur_unit.model_dump() if cur_unit else {"unit_id": task.target_id},
                            "contracts": [c.model_dump() for c in batch],
                        },
                        budget=scan.budget,
                        priority=track_a_priority,
                        cegar_round=1,
                        max_attempts=scan.budget.max_task_attempts,
                    )
                    t_falsifier.ensure_id(sid)
                    new_tasks.append(t_falsifier)

                # Track B (P5 = priority 86): Separate low-priority OOM/fault-injection queue
                if track_b_oom:
                    oom_evs = []
                    for c in track_b_oom:
                        for eid in c.evidence_ids:
                            if eid not in oom_evs:
                                oom_evs.append(eid)
                    t_oom = TaskRecord(
                        scan_id=sid,
                        task_type=TaskType.FALSIFY_CONTRACTS,
                        role="FALSIFIER",
                        target_id=task.target_id,
                        question=(
                            f"[Track-B OOM] Falsify {len(track_b_oom)} allocation-failure/OOM contract(s) in `{unit_label}`."
                        ),
                        evidence_pointers=(oom_evs or unit_ev_ptrs)[:8],
                        context_payload={
                            "attack_track": "track_b_oom",
                            "focus_unit": cur_unit.model_dump() if cur_unit else {"unit_id": task.target_id},
                            "contracts": [c.model_dump() for c in track_b_oom],
                        },
                        budget=scan.budget,
                        priority=86,
                        cegar_round=1,
                        max_attempts=scan.budget.max_task_attempts,
                    )
                    t_oom.ensure_id(sid)
                    new_tasks.append(t_oom)

        # ---- 3. FALSIFIER -> Lossless Root-Cause Evidence Folding + Schedule CEGAR_REFINE ----
        elif task.task_type == TaskType.FALSIFY_CONTRACTS:
            with self._scan_dedup_lock(sid):
                existing_units = {u.unit_id: u for u in self.store.get_focus_units(sid)}
                cur_unit = existing_units.get(task.target_id)
                if cur_unit:
                    cur_unit.status = "challenged"
                    focus_units.append(cur_unit)

                is_track_b = task.context_payload.get("attack_track") == "track_b_oom"
                all_contracts_map = {c.contract_id: c for c in self.store.get_contracts(sid)}
                unit_contracts = {cid: c for cid, c in all_contracts_map.items() if c.unit_id == task.target_id}
                fallback_ctr = next(iter(unit_contracts.values()), None)
                existing_chals = list(self.store.get_challenges(sid))
                modified_canonical: Dict[str, PerturbationChallenge] = {}

                for ch in output.challenges:
                    ch.unit_id = task.target_id
                    if ch.contract_id not in unit_contracts and fallback_ctr is not None:
                        ch.contract_id = fallback_ctr.contract_id
                    ch.ensure_id(sid)
                    linked_ctr = unit_contracts.get(ch.contract_id) or all_contracts_map.get(ch.contract_id) or fallback_ctr

                    # Layer-2 Deterministic Lossless Evidence Folding:
                    # Match exact (file, symbol, bug_family, exact line) OR tight nearby line (<=3) with identifier overlap.
                    canonical = self._find_canonical_challenge(ch, linked_ctr, existing_chals, all_contracts_map)
                    if canonical is not None and canonical.challenge_id != ch.challenge_id:
                        self._fold_duplicate_challenge(canonical, ch, linked_ctr)
                        modified_canonical[canonical.challenge_id] = canonical
                        artifact_ids.append(canonical.challenge_id)
                        continue

                    ch.status = "refinement_pending"
                    ch.current_round = max(1, task.cegar_round)
                    ch.cegar_rounds = [
                        CegarRoundRecord(
                            round_number=ch.current_round,
                            actor_role="FALSIFIER",
                            stance="challenge",
                            summary=f"[{ch.perturbation_kind.value}] {ch.broken_invariant} — Trigger: {ch.perturbation_trigger}",
                            evidence_ids=list(ch.evidence_ids[:4]),
                        )
                    ]
                    challenges.append(ch)
                    existing_chals.append(ch)
                    artifact_ids.append(ch.challenge_id)

                    if linked_ctr is not None:
                        # Priority 18 (Track-A) runs AHEAD of Track-A FALSIFIER (24..29) so pipeline drains smoothly!
                        refine_priority = 84 if (is_track_b or ch.perturbation_kind == PerturbationKind.OOM_BAILOUT_INTERRUPT) else 18
                        t_refine = TaskRecord(
                            scan_id=sid,
                            task_type=TaskType.CEGAR_REFINE,
                            role="REFINER",
                            target_id=ch.challenge_id,
                            question=(
                                f"CEGAR Guard Rebuttal: check raw source around `{ch.root_cause_symbol or linked_ctr.subject_symbol}` "
                                f"(`{ch.root_cause_file or linked_ctr.file_path}:{ch.root_cause_line or linked_ctr.line}`) "
                                f"under config `{scan.build_config_id}` to determine if any active guard blocks `{ch.perturbation_kind.value}` on `{linked_ctr.memory_object}`."
                            ),
                            evidence_pointers=[*linked_ctr.evidence_ids[:3], *ch.evidence_ids[:4]],
                            context_payload={
                                "attack_track": task.context_payload.get("attack_track", "track_a_normal_path"),
                                "contract": linked_ctr.model_dump(),
                                "challenge": ch.model_dump(),
                            },
                            budget=scan.budget,
                            priority=refine_priority,
                            cegar_round=ch.current_round,
                            max_attempts=scan.budget.max_task_attempts,
                        )
                        t_refine.ensure_id(sid)
                        new_tasks.append(t_refine)

                for mc in modified_canonical.values():
                    if all(c.challenge_id != mc.challenge_id for c in challenges):
                        challenges.append(mc)

                task.status = TaskStatus.COMPLETED
                task.stop_reason = output.stop_reason
                task.artifact_ids = artifact_ids
                self.store.commit_task_transaction(
                    scan_id=sid,
                    task=task,
                    usage_delta=usage_delta,
                    evidences=evidences,
                    axioms=axioms,
                    wiki_cards=wiki_cards,
                    focus_units=focus_units,
                    contracts=contracts,
                    challenges=challenges,
                    findings=findings,
                    new_tasks=new_tasks,
                    elapsed_wall_seconds=elapsed_wall_fn() if elapsed_wall_fn else None,
                )
                return

        # ---- 3b. REFINER -> Record CEGAR Rebuttal + Schedule ARBITER_VERIFY ----
        elif task.task_type == TaskType.CEGAR_REFINE:
            chal_map = {c.challenge_id: c for c in self.store.get_challenges(sid)}
            ctr_map = {c.contract_id: c for c in self.store.get_contracts(sid)}
            ch = chal_map.get(task.target_id)
            if ch:
                stance = output.refinement_stance or "concede_breach"
                ch.current_round = len(ch.cegar_rounds) + 1
                ch.cegar_rounds.append(
                    CegarRoundRecord(
                        round_number=ch.current_round,
                        actor_role="BUILDER_REFINER",
                        stance=stance,
                        summary=output.rebuttal_summary or f"Refiner stance: {stance}",
                        blocking_guard_expr=output.blocking_guard_expr,
                        evidence_ids=[e.evidence_id for e in evidences],
                    )
                )
                ch.status = "ready_for_arbiter"
                challenges.append(ch)

                linked_ctr = ctr_map.get(ch.contract_id)
                if output.refined_contract is not None:
                    rc = output.refined_contract
                    rc.contract_id = ch.contract_id
                    rc.refined_version = (linked_ctr.refined_version + 1) if linked_ctr else 2
                    contracts.append(rc)
                    linked_ctr = rc

                if linked_ctr is not None:
                    # Strip preliminary_verdict before sending to independent Arbiter!
                    blind_chal = ch.model_copy(deep=True)
                    blind_chal.preliminary_verdict = Verdict.TO_BE_CONFIRMED
                    is_track_b = task.context_payload.get("attack_track") == "track_b_oom"
                    arb_priority = 82 if is_track_b else 16
                    t_arb = TaskRecord(
                        scan_id=sid,
                        task_type=TaskType.ARBITER_VERIFY,
                        role="ARBITER",
                        target_id=ch.challenge_id,
                        question=(
                            f"Independently re-read pinned-commit source lines for witness `{ch.title}` "
                            f"(`{ch.root_cause_file or linked_ctr.file_path}:{ch.root_cause_line or linked_ctr.line}`, `{ch.cwe_id}`) and render final memory-safety verdict."
                        ),
                        evidence_pointers=[*ch.evidence_ids[:5], *[e.evidence_id for e in evidences[:3]]],
                        context_payload={
                            "attack_track": task.context_payload.get("attack_track", "track_a_normal_path"),
                            "contract": linked_ctr.model_dump(),
                            "challenge": blind_chal.model_dump(),
                        },
                        budget=scan.budget,
                        priority=arb_priority,
                        cegar_round=task.cegar_round,
                        max_attempts=scan.budget.max_task_attempts,
                    )
                    t_arb.ensure_id(sid)
                    new_tasks.append(t_arb)

        # ---- 4. ARBITER -> Final Verdict, FindingRecord & Auto-Schedule REPORTER ----
        elif task.task_type == TaskType.ARBITER_VERIFY:
            chal_map = {c.challenge_id: c for c in self.store.get_challenges(sid)}
            ctr_map = {c.contract_id: c for c in self.store.get_contracts(sid)}
            ch = chal_map.get(task.target_id)
            if ch:
                verdict = output.arbiter_verdict or Verdict.TO_BE_CONFIRMED
                arb_stance = (
                    "confirm_vuln"
                    if verdict == Verdict.SUPPORTED_RISK
                    else ("reject_claim" if verdict == Verdict.EXCLUDED_ON_PATH else "inconclusive")
                )
                ch.current_round = len(ch.cegar_rounds) + 1
                ch.cegar_rounds.append(
                    CegarRoundRecord(
                        round_number=ch.current_round,
                        actor_role="ARBITER",
                        stance=arb_stance,  # type: ignore[arg-type]
                        summary=output.arbiter_rationale,
                        evidence_ids=[*output.supporting_evidence_refs, *output.counter_evidence_refs],
                    )
                )
                ch.status = (
                    "confirmed"
                    if verdict == Verdict.SUPPORTED_RISK
                    else ("refuted" if verdict == Verdict.EXCLUDED_ON_PATH else "inconclusive")
                )
                challenges.append(ch)

                linked_ctr = ctr_map.get(ch.contract_id)
                f_round = next((r.summary for r in ch.cegar_rounds if r.actor_role == "FALSIFIER"), ch.broken_invariant)
                b_round = next((r.summary for r in ch.cegar_rounds if r.actor_role == "BUILDER_REFINER"), "")

                # Prefer verified root-cause anchor from ARBITER -> FALSIFIER pivot -> original contract -> last witness step
                primary_file = (
                    output.root_cause_file
                    or ch.root_cause_file
                    or (linked_ctr.file_path if linked_ctr else (ch.witness_steps[-1].file_path if ch.witness_steps else ""))
                )
                primary_line = (
                    output.root_cause_line
                    or ch.root_cause_line
                    or (linked_ctr.line if linked_ctr else (ch.witness_steps[-1].line if ch.witness_steps else 1))
                )
                primary_symbol = (
                    output.root_cause_symbol
                    or ch.root_cause_symbol
                    or (linked_ctr.subject_symbol if linked_ctr else (ch.witness_steps[-1].symbol if ch.witness_steps else ""))
                )
                final_cwe = output.verified_cwe_id or ch.cwe_id
                final_title = output.verified_title or ch.title

                finding = FindingRecord(
                    scan_id=sid,
                    unit_id=ch.unit_id,
                    contract_id=ch.contract_id,
                    challenge_id=ch.challenge_id,
                    cwe_id=final_cwe,
                    dimension=ch.dimension,
                    perturbation_kind=ch.perturbation_kind,
                    title=final_title,
                    primary_file=primary_file,
                    primary_line=primary_line,
                    primary_symbol=primary_symbol,
                    verdict=verdict,
                    falsifier_stance=f_round,
                    builder_rebuttal=b_round,
                    arbiter_rationale=output.arbiter_rationale,
                    supporting_evidence_ids=output.supporting_evidence_refs or list(ch.evidence_ids[:4]),
                    counter_evidence_ids=output.counter_evidence_refs,
                    remediation_guidance=output.remediation_guidance,
                    unresolved_conditions=list(set([*ch.unresolved_conditions, *output.unresolved_conditions])),
                )
                finding.ensure_id(sid)
                findings.append(finding)
                artifact_ids.append(finding.finding_id)

                if verdict == Verdict.SUPPORTED_RISK and linked_ctr is not None:
                    new_tasks.append(self._build_report_task(scan, linked_ctr, ch, finding))
                    # Hotspot escalation: boost remaining pending FALSIFIER/BUILDER tasks in the same vulnerable file
                    if primary_file and task.context_payload.get("attack_track") != "track_b_oom":
                        self.store.boost_pending_tasks_for_file(sid, primary_file, delta=6, min_priority=20)

                # Layer-3 Entry-Point Escape Valve for folded duplicates:
                # If the primary challenge was excluded on path (e.g. entry A was guarded) YET a folded
                # alternate reached the same root cause via a genuinely DISTINCT trust_boundary_entry,
                # unlock at most ONE distinct-entry alternate for independent CEGAR verification!
                if verdict == Verdict.EXCLUDED_ON_PATH and ch.folded_alternates:
                    unlocked_task = self._maybe_unlock_distinct_folded_alternate(
                        scan=scan,
                        primary_ch=ch,
                        ctr_map=ctr_map,
                        challenges_out=challenges,
                        artifact_ids=artifact_ids,
                        attack_track=str(task.context_payload.get("attack_track", "track_a_normal_path")),
                    )
                    if unlocked_task is not None:
                        new_tasks.append(unlocked_task)

                # Cross-boundary CEGAR pivot (P1 = priority 12) WITH STRICT BRAKES:
                # 1. Only 1 hop (round 1 -> round 2; never cascade round 2 -> round 3 explosions).
                # 2. Never pivot from Track-B OOM, test/non-production files, or generic utility functions.
                # 3. Strict per-symbol dedup + scan-wide `max_pivot_tasks` budget cap.
                pivot_fact = (output.pivot_fact or "").strip()
                pivot_sym = (output.pivot_symbol or primary_symbol or (linked_ctr.subject_symbol if linked_ctr else "")).strip()
                pivot_sym_norm = pivot_sym.split("::")[-1].lower()
                max_pivots = int(getattr(scan.budget, "max_pivot_tasks", 12))
                if (
                    verdict == Verdict.EXCLUDED_ON_PATH
                    and pivot_fact
                    and pivot_sym_norm
                    and linked_ctr is not None
                    and task.context_payload.get("attack_track") != "track_b_oom"
                    and task.cegar_round == 1
                    and task.cegar_round < scan.budget.max_cegar_rounds
                    and not is_non_production_path(primary_file)
                    and pivot_sym_norm not in self._GENERIC_PIVOT_SKIP_SYMBOLS
                    and max_pivots > 0
                ):
                    scheduled_pivot_count, scheduled_pivot_syms = self.store.get_scheduled_pivot_info(sid)
                    if scheduled_pivot_count < max_pivots and pivot_sym_norm not in scheduled_pivot_syms:
                        pivot_card = WikiCard(
                            card_type="guard_note",
                            subject=f"pivot_fact:{pivot_sym}"[:80],
                            file_paths=[primary_file] if primary_file else [],
                            related_symbols=[pivot_sym] if pivot_sym else [],
                            summary=f"Verified upstream anomaly (victim {primary_file}:{primary_line} excluded, check other consumers): {pivot_fact}",
                            invariants_noted=[f"Excluded victim: {primary_file}:{primary_line} ({primary_symbol})"],
                            open_risks=[pivot_fact],
                            evidence_ids=list(output.supporting_evidence_refs[:4]),
                        )
                        pivot_card.ensure_id(sid)
                        wiki_cards.append(pivot_card)
                        artifact_ids.append(pivot_card.card_id)

                        t_pivot = TaskRecord(
                            scan_id=sid,
                            task_type=TaskType.FALSIFY_CONTRACTS,
                            role="FALSIFIER",
                            target_id=ch.unit_id,
                            question=(
                                f"[P1 Pivot Follow-up] Upstream anomaly verified on `{pivot_sym}`: {pivot_fact[:140]}. "
                                f"Search ALL callers/consumers across the repo (excluding `{primary_file}:{primary_line}`) for an unguarded sink."
                            ),
                            evidence_pointers=[*ch.evidence_ids[:4], *output.supporting_evidence_refs[:3]],
                            context_payload={
                                "attack_track": "pivot_followup",
                                "pivot_fact": pivot_fact,
                                "pivot_symbol": pivot_sym,
                                "excluded_victim": f"{primary_file}:{primary_line} ({primary_symbol})",
                                "contracts": [linked_ctr.model_dump()],
                            },
                            budget=scan.budget,
                            priority=12,
                            cegar_round=task.cegar_round + 1,
                            max_attempts=scan.budget.max_task_attempts,
                        )
                        t_pivot.ensure_id(sid)
                        new_tasks.append(t_pivot)

        # ---- 5. REPORTER -> Attach Bilingual HackerOne Report ----
        elif task.task_type == TaskType.WRITE_REPORT:
            by_chal = {f.challenge_id: f for f in self.store.get_findings(sid)}
            by_find = {f.finding_id: f for f in self.store.get_findings(sid)}
            finding_obj = by_chal.get(task.target_id) or by_find.get(task.target_id)
            if finding_obj and output.vuln_report_draft is not None:
                draft = output.vuln_report_draft
                draft.generated_by_task_id = task.task_id
                finding_obj.vuln_report = draft
                findings.append(finding_obj)
                artifact_ids.append(finding_obj.finding_id)

        task.status = TaskStatus.COMPLETED
        task.stop_reason = output.stop_reason
        task.artifact_ids = artifact_ids
        self.store.commit_task_transaction(
            scan_id=sid,
            task=task,
            usage_delta=usage_delta,
            evidences=evidences,
            axioms=axioms,
            wiki_cards=wiki_cards,
            focus_units=focus_units,
            contracts=contracts,
            challenges=challenges,
            findings=findings,
            new_tasks=new_tasks,
            elapsed_wall_seconds=elapsed_wall_fn() if elapsed_wall_fn else None,
        )

    # Strictly match explicit allocation-failure / NULL-return OOM contracts, NEVER bare `malloc`/`realloc`!
    _OOM_FAILURE_RE = re.compile(
        r"(?:\boom\b|out[- ]of[- ]memory|alloc(?:ation)?\s+fail(?:s|ure|ing)?|"
        r"(?:malloc|calloc|realloc|whine_malloc|safe_malloc|expand_buf|emalloc|erealloc)\b[^.\n]{0,40}\b(?:returns?\s+null|==\s*null|null\s+return|null\s+check|unchecked\s+null)|"
        r"\breturns?\s+null\b(?:\s+on\s+(?:oom|alloc))?|unchecked\s+(?:m|c|re)alloc)",
        re.IGNORECASE,
    )
    _NORMAL_PATH_HAZARD_RE = re.compile(
        r"\b(?:overflow|underflow|wrap(?:around)?|truncat\w*|narrow\w*|out[- ]of[- ]bounds|oob|"
        r"uaf|use[- ]after[- ]free|dangling|stale\s+pointer|invalidat\w*|relocat\w*|double[- ]free|"
        r"re-?entran\w*|off[- ]by[- ]one|uninit\w*|type\s+confusion|aliasing|short\s+read|"
        r"cursor|loop\s+bound|index\s+out|sign(?:ed)?[- ]to[- ]unsigned|under-?read)\b",
        re.IGNORECASE,
    )
    _NONLOCAL_OOM_RE = re.compile(r"\b(?:longjmp|siglongjmp|bailout|throw_oom|zend_bailout)\b", re.IGNORECASE)
    _GENERIC_PIVOT_SKIP_SYMBOLS = {
        "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull",
        "safe_strtol", "safe_strtoul", "safe_strtoll", "safe_strtoull",
        "snprintf", "vsnprintf", "sprintf", "vsprintf",
        "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset",
        "strlen", "strnlen", "strcmp", "strncmp", "strdup", "strndup",
        "main", "usage", "help",
    }

    @classmethod
    def _is_oom_only_contract(cls, contract: MemoryContract, has_nonlocal_oom: bool) -> bool:
        """Separates plain allocation-failure (malloc == NULL) contracts into Track B (P5)
        so they never crowd out normal-path attacker-controlled Track A (P2) falsification.

        Normal-path hazards mentioning `malloc`/`realloc` (e.g., `malloc(count * stride)` integer overflow
        or dangling pointer across `realloc`/`expand_buf`) and non-local `longjmp`/bailout OOM stay in Track A.
        """
        blob = f"{contract.guarantee} {contract.assumption} {contract.vulnerability_hypothesis_hint}"
        if not cls._OOM_FAILURE_RE.search(blob):
            return False
        if cls._NORMAL_PATH_HAZARD_RE.search(blob):
            return False
        if has_nonlocal_oom and cls._NONLOCAL_OOM_RE.search(blob):
            return False
        return True

    _BUG_FAMILY_MAP: Dict[str, str] = {
        "CWE-119": "OOB_WRITE",
        "CWE-120": "OOB_WRITE",
        "CWE-121": "OOB_WRITE",
        "CWE-122": "OOB_WRITE",
        "CWE-131": "OOB_WRITE",
        "CWE-787": "OOB_WRITE",
        "CWE-125": "OOB_READ",
        "CWE-126": "OOB_READ",
        "CWE-127": "OOB_READ",
        "CWE-190": "INT_ARITH",
        "CWE-191": "INT_ARITH",
        "CWE-681": "INT_ARITH",
        "CWE-682": "INT_ARITH",
        "CWE-415": "LIFETIME_UAF_DF",
        "CWE-416": "LIFETIME_UAF_DF",
        "CWE-672": "LIFETIME_UAF_DF",
        "CWE-825": "LIFETIME_UAF_DF",
        "CWE-476": "NULL_DEREF",
        "CWE-457": "UNINIT_STATE",
        "CWE-824": "UNINIT_STATE",
        "CWE-908": "UNINIT_STATE",
        "CWE-843": "TYPE_ALIAS",
        "CWE-401": "MEM_LEAK",
    }
    _DEDUP_STOPWORDS = {
        "that", "this", "with", "from", "into", "when", "only", "after", "before", "without",
        "under", "over", "past", "null", "size", "length", "buffer", "heap", "stack", "bytes",
        "byte", "overflow", "underflow", "read", "write", "free", "freed", "pointer", "path",
        "check", "guard", "memory", "contract", "invariant", "attacker", "controlled", "pivot",
        "unvalidated", "unchecked", "allocation", "allocated", "passed", "reaches", "causes",
        "leads", "drives", "makes", "leaves", "returns", "caller", "consumer", "field",
    }

    @classmethod
    def _challenge_bug_family(cls, cwe_id: str) -> str:
        norm = (cwe_id or "").upper().strip()
        return cls._BUG_FAMILY_MAP.get(norm, norm or "OTHER")

    @staticmethod
    def _challenge_anchor(
        ch: PerturbationChallenge,
        ctr: Optional[MemoryContract],
    ) -> Tuple[str, str, int]:
        rc_file = (
            ch.root_cause_file
            or (ctr.file_path if ctr else "")
            or (ch.witness_steps[-1].file_path if ch.witness_steps else "")
        ).strip().lower()
        rc_sym = (
            ch.root_cause_symbol
            or (ctr.subject_symbol if ctr else "")
            or (ch.witness_steps[-1].symbol if ch.witness_steps else "")
        ).strip().split("::")[-1].lower()
        rc_line = int(
            ch.root_cause_line
            or (ctr.line if ctr else 0)
            or (ch.witness_steps[-1].line if ch.witness_steps else 0)
        )
        return rc_file, rc_sym, rc_line

    @classmethod
    def _extract_code_tokens(cls, text: str) -> Set[str]:
        toks = set()
        for m in re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", text or ""):
            low = m.lower()
            if low not in cls._DEDUP_STOPWORDS:
                toks.add(low)
        return toks

    @classmethod
    def _is_same_root_cause_challenge(
        cls,
        cand: PerturbationChallenge,
        cand_ctr: Optional[MemoryContract],
        existing: PerturbationChallenge,
        existing_ctr: Optional[MemoryContract],
    ) -> bool:
        """High-precision deterministic root-cause matcher (avoids false merges across adjacent lines).

        Requires identical `(file, symbol, bug_family)` AND either:
        - Exact same line number (`line_a == line_b > 0`), OR
        - Very close lines (`|line_a - line_b| <= 3`) with strong code-identifier Jaccard overlap (>= 0.25).
        """
        f1, s1, l1 = cls._challenge_anchor(cand, cand_ctr)
        f2, s2, l2 = cls._challenge_anchor(existing, existing_ctr)
        if not f1 or not s1 or f1 != f2 or s1 != s2:
            return False
        if cls._challenge_bug_family(cand.cwe_id) != cls._challenge_bug_family(existing.cwe_id):
            return False
        if l1 <= 0 or l2 <= 0:
            return False
        if l1 == l2:
            return True
        if abs(l1 - l2) <= 3:
            t1 = cls._extract_code_tokens(f"{cand.title} {cand.broken_invariant}")
            t2 = cls._extract_code_tokens(f"{existing.title} {existing.broken_invariant}")
            if not t1 or not t2:
                return False
            inter = len(t1 & t2)
            union = len(t1 | t2)
            return union > 0 and (inter / union) >= 0.25
        return False

    @classmethod
    def _find_canonical_challenge(
        cls,
        cand: PerturbationChallenge,
        cand_ctr: Optional[MemoryContract],
        existing_chals: List[PerturbationChallenge],
        contracts_map: Dict[str, MemoryContract],
    ) -> Optional[PerturbationChallenge]:
        for ex in existing_chals:
            if ex.challenge_id == cand.challenge_id:
                return ex
            if cls._is_same_root_cause_challenge(cand, cand_ctr, ex, contracts_map.get(ex.contract_id)):
                return ex
        return None

    @classmethod
    def _fold_duplicate_challenge(
        cls,
        canonical: PerturbationChallenge,
        dup: PerturbationChallenge,
        dup_ctr: Optional[MemoryContract],
    ) -> None:
        """Folds duplicate challenge evidence & alternate entry path onto canonical challenge without dropping info."""
        if any(a.get("challenge_id") == dup.challenge_id for a in canonical.folded_alternates):
            return
        rc_file, rc_sym, rc_line = cls._challenge_anchor(dup, dup_ctr)
        canonical.folded_alternates.append(
            {
                "challenge_id": dup.challenge_id,
                "contract_id": dup.contract_id,
                "unit_id": dup.unit_id,
                "dimension": dup.dimension.value,
                "perturbation_kind": dup.perturbation_kind.value,
                "cwe_id": dup.cwe_id,
                "title": dup.title,
                "root_cause_file": dup.root_cause_file or rc_file,
                "root_cause_line": dup.root_cause_line or rc_line,
                "root_cause_symbol": dup.root_cause_symbol or rc_sym,
                "trust_boundary_entry": dup.trust_boundary_entry,
                "perturbation_trigger": dup.perturbation_trigger,
                "broken_invariant": dup.broken_invariant,
                "evidence_ids": list(dup.evidence_ids[:4]),
                "witness_steps": [ws.model_dump() for ws in dup.witness_steps[:6]],
                "unlocked": False,
            }
        )
        for eid in dup.evidence_ids[:4]:
            if eid and eid not in canonical.evidence_ids:
                canonical.evidence_ids.append(eid)

    @staticmethod
    def _norm_entry_key(entry: str) -> str:
        toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", (entry or "").lower())
        return " ".join(toks[:4])

    @classmethod
    def _maybe_unlock_distinct_folded_alternate(
        cls,
        scan: ScanRecord,
        primary_ch: PerturbationChallenge,
        ctr_map: Dict[str, MemoryContract],
        challenges_out: List[PerturbationChallenge],
        artifact_ids: List[str],
        attack_track: str,
    ) -> Optional[TaskRecord]:
        """Layer-3 Escape Valve: if primary challenge is excluded_on_path, unlock at most 1 folded alternate
        whose trust-boundary entry is genuinely distinct from the primary entry."""
        if any(a.get("unlocked") for a in primary_ch.folded_alternates):
            return None
        prim_entry = cls._norm_entry_key(primary_ch.trust_boundary_entry)
        chosen = None
        for alt in primary_ch.folded_alternates:
            alt_entry = cls._norm_entry_key(str(alt.get("trust_boundary_entry") or ""))
            if alt_entry and alt_entry != prim_entry:
                chosen = alt
                break
        if chosen is None:
            return None

        chosen["unlocked"] = True
        linked_ctr = ctr_map.get(str(chosen.get("contract_id") or "")) or ctr_map.get(primary_ch.contract_id)
        if linked_ctr is None:
            return None

        steps: List[WitnessStep] = []
        for raw_ws in chosen.get("witness_steps") or []:
            try:
                steps.append(WitnessStep.model_validate(raw_ws))
            except Exception:
                continue

        promoted = PerturbationChallenge(
            challenge_id=str(chosen.get("challenge_id") or ""),
            scan_id=scan.scan_id,
            unit_id=str(chosen.get("unit_id") or primary_ch.unit_id),
            contract_id=linked_ctr.contract_id,
            dimension=primary_ch.dimension,
            perturbation_kind=primary_ch.perturbation_kind,
            cwe_id=str(chosen.get("cwe_id") or primary_ch.cwe_id),
            title=str(chosen.get("title") or primary_ch.title),
            root_cause_file=str(chosen.get("root_cause_file") or primary_ch.root_cause_file),
            root_cause_line=int(chosen.get("root_cause_line") or primary_ch.root_cause_line or 0),
            root_cause_symbol=str(chosen.get("root_cause_symbol") or primary_ch.root_cause_symbol),
            broken_invariant=str(chosen.get("broken_invariant") or primary_ch.broken_invariant),
            perturbation_trigger=str(chosen.get("perturbation_trigger") or primary_ch.perturbation_trigger),
            trust_boundary_entry=str(chosen.get("trust_boundary_entry") or ""),
            witness_steps=steps,
            cegar_rounds=[
                CegarRoundRecord(
                    round_number=1,
                    actor_role="FALSIFIER",
                    stance="challenge",
                    summary=(
                        f"[Distinct-Entry Escape Valve after primary `{primary_ch.challenge_id}` excluded] "
                        f"{chosen.get('broken_invariant', '')} — Entry: {chosen.get('trust_boundary_entry', '')}"
                    ),
                    evidence_ids=list(chosen.get("evidence_ids") or [])[:4],
                )
            ],
            current_round=1,
            status="refinement_pending",
            evidence_ids=list(chosen.get("evidence_ids") or [])[:4],
        )
        promoted.ensure_id(scan.scan_id)
        challenges_out.append(promoted)
        artifact_ids.append(promoted.challenge_id)

        is_track_b = attack_track == "track_b_oom"
        t_ref = TaskRecord(
            scan_id=scan.scan_id,
            task_type=TaskType.CEGAR_REFINE,
            role="REFINER",
            target_id=promoted.challenge_id,
            question=(
                f"CEGAR Guard Rebuttal (Distinct Entry `{promoted.trust_boundary_entry[:60]}`): "
                f"primary entry was excluded, verify whether guards also block `{promoted.root_cause_symbol}` "
                f"(`{promoted.root_cause_file}:{promoted.root_cause_line}`) along this alternate entry."
            ),
            evidence_pointers=[*linked_ctr.evidence_ids[:3], *promoted.evidence_ids[:4]],
            context_payload={
                "attack_track": attack_track,
                "contract": linked_ctr.model_dump(),
                "challenge": promoted.model_dump(),
            },
            budget=scan.budget,
            priority=84 if is_track_b else 18,
            cegar_round=1,
            max_attempts=scan.budget.max_task_attempts,
        )
        t_ref.ensure_id(scan.scan_id)
        return t_ref

    def _build_report_task(
        self,
        scan: ScanRecord,
        contract: MemoryContract,
        challenge: PerturbationChallenge,
        finding: FindingRecord,
        nonce: str = "",
    ) -> TaskRecord:
        suffix = f" [regen:{nonce}]" if nonce else ""
        t_rep = TaskRecord(
            scan_id=scan.scan_id,
            task_type=TaskType.WRITE_REPORT,
            role="REPORTER",
            target_id=challenge.challenge_id,
            question=(
                f"Generate a clear, self-contained bilingual HackerOne report for confirmed `{finding.cwe_id}` "
                f"(`{challenge.perturbation_kind.value}`) in `{finding.primary_symbol}` (`{finding.primary_file}:{finding.primary_line}`). "
                "STRICT ZERO-NEW-FACTS: treat `finding.arbiter_rationale`, `finding.unresolved_conditions`, and the prefetched "
                "source windows as the sole sources of truth; do NOT add unverified side effects or dead-code execution claims, "
                "do NOT inflate conditional/layout-dependent crashes into guaranteed triggers, only perform minimal reads if a "
                f"critical citation line is missing, and submit promptly.{suffix}"
            ),
            evidence_pointers=list(finding.supporting_evidence_ids[:6]),
            context_payload={
                "repo_id": scan.repo_id,
                "verified_fact_boundary": {
                    "source_of_truth": [
                        "finding.arbiter_rationale",
                        "finding.unresolved_conditions",
                        "prefetched_source_windows",
                    ],
                    "unresolved_conditions": list(finding.unresolved_conditions),
                    "zero_new_facts": True,
                    "extra_reads_policy": "minimal_missing_citations_only",
                },
                "contract": contract.model_dump(),
                "challenge": challenge.model_dump(),
                "finding": finding.model_dump(),
            },
            budget=scan.budget,
            priority=15,
            max_attempts=scan.budget.max_task_attempts,
        )
        t_rep.ensure_id(scan.scan_id)
        return t_rep

    def _finalize_unsettled_challenges(self, scan_id: str, reason: StopReason) -> None:
        challenges = self.store.get_challenges(scan_id)
        contracts = {c.contract_id: c for c in self.store.get_contracts(scan_id)}
        existing_findings = {f.challenge_id: f for f in self.store.get_findings(scan_id)}
        pending_findings: List[FindingRecord] = []

        for ch in challenges:
            if ch.challenge_id in existing_findings:
                continue
            ctr = contracts.get(ch.contract_id)
            msg = (
                "Stopped before Arbiter verification due to global scan budget."
                if reason == StopReason.BUDGET_EXHAUSTED
                else "Challenge remained unverified when task queue drained."
            )
            f = FindingRecord(
                scan_id=scan_id,
                unit_id=ch.unit_id,
                contract_id=ch.contract_id,
                challenge_id=ch.challenge_id,
                cwe_id=ch.cwe_id,
                dimension=ch.dimension,
                perturbation_kind=ch.perturbation_kind,
                title=ch.title,
                primary_file=ctr.file_path if ctr else "",
                primary_line=ctr.line if ctr else 1,
                primary_symbol=ctr.subject_symbol if ctr else "",
                verdict=Verdict.TO_BE_CONFIRMED,
                falsifier_stance=ch.broken_invariant,
                arbiter_rationale=msg,
                supporting_evidence_ids=list(ch.evidence_ids[:4]),
                unresolved_conditions=[*ch.unresolved_conditions, msg],
            )
            f.ensure_id(scan_id)
            pending_findings.append(f)

        if pending_findings:
            self.store.save_entities_batch(findings=pending_findings)

    def schedule_hitl_reverify(
        self,
        scan_id: str,
        finding_id: str,
        question: str = "",
        updated_defines: Optional[Dict[str, Any]] = None,
    ) -> TaskRecord:
        """Re-runs CEGAR Guard Refinement + Arbiter Verification under updated preprocessor macros or reviewer question."""
        scan = self.store.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan {scan_id!r} not found.")

        if updated_defines:
            resolved = set()
            for k, v in updated_defines.items():
                scan.build_config.defines[k] = v
                resolved.add(k)
            scan.build_config.unknown_conditions = [u for u in scan.build_config.unknown_conditions if u not in resolved]
            self.store.upsert_scan(scan)

        findings = {f.finding_id: f for f in self.store.get_findings(scan_id)}
        finding = findings.get(finding_id)
        if not finding:
            raise ValueError(f"Finding {finding_id!r} not found.")

        challenges = {c.challenge_id: c for c in self.store.get_challenges(scan_id)}
        contracts = {c.contract_id: c for c in self.store.get_contracts(scan_id)}
        ch = challenges.get(finding.challenge_id)
        ctr = contracts.get(finding.contract_id)
        if not ch or not ctr:
            raise ValueError("Underlying challenge or contract record missing.")

        q = question.strip() or (
            f"HITL CEGAR Re-verification: re-check blocking guards under updated defines `{scan.build_config.defines}` "
            f"for `{ch.perturbation_kind.value}` on `{ctr.subject_symbol}` (`{ctr.file_path}:{ctr.line}`)."
        )
        t_ref = TaskRecord(
            scan_id=scan_id,
            task_type=TaskType.CEGAR_REFINE,
            role="REFINER",
            target_id=ch.challenge_id,
            question=q + f" [hitl:{uuid.uuid4().hex[:5]}]",
            evidence_pointers=[*ctr.evidence_ids[:3], *ch.evidence_ids[:4]],
            context_payload={"contract": ctr.model_dump(), "challenge": ch.model_dump()},
            budget=scan.budget,
            priority=40,
            cegar_round=ch.current_round + 1,
            max_attempts=scan.budget.max_task_attempts,
        )
        t_ref.ensure_id(scan_id)
        self.store.enqueue_task(t_ref)
        return t_ref

    def schedule_report_generation(self, scan_id: str, finding_id: str, force: bool = True) -> TaskRecord:
        scan = self.store.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan {scan_id!r} not found.")
        findings = {f.finding_id: f for f in self.store.get_findings(scan_id)}
        finding = findings.get(finding_id)
        if not finding:
            raise ValueError(f"Finding {finding_id!r} not found.")
        challenges = {c.challenge_id: c for c in self.store.get_challenges(scan_id)}
        contracts = {c.contract_id: c for c in self.store.get_contracts(scan_id)}
        ch = challenges.get(finding.challenge_id)
        ctr = contracts.get(finding.contract_id)
        if not ch or not ctr:
            raise ValueError("Challenge or contract missing.")
        t_rep = self._build_report_task(scan, ctr, ch, finding, nonce=uuid.uuid4().hex[:6] if force else "")
        self.store.enqueue_task(t_rep)
        return t_rep
