"""Transactional SQLite WAL store for Memtwo: Living CodeWiki, Contracts, CEGAR Challenges, Findings & Task Queue."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from memtwo.models import (
    EvidenceRecord,
    FindingRecord,
    FocusUnit,
    MemoryContract,
    PerturbationChallenge,
    RuntimeAxiom,
    ScanRecord,
    ScanStatus,
    StopReason,
    TaskRecord,
    TaskStatus,
    TaskType,
    UsageStats,
    WikiCard,
    utc_now_iso,
)


def _dedup(items: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


class DuplicateScanError(ValueError):
    """Raised when attempting to create a new scan using a scan_id that already exists."""

    def __init__(self, scan_id: str, message: Optional[str] = None) -> None:
        self.scan_id = scan_id
        super().__init__(
            message
            or (
                f"Scan ID {scan_id!r} already exists. "
                "Choose a different scan_id for a new scan, or resume the existing scan."
            )
        )


class SQLiteStore:
    """Thread-safe WAL SQLite store supporting atomic task commits and crash recovery."""

    _INIT_LOCK = threading.Lock()
    _INITIALIZED_KEYS: Set[Tuple[str, int]] = set()

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        existed_before = self.db_path.exists() and self.db_path.stat().st_size > 0
        self._conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=30000;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA cache_size=-32000;")
        self._conn.execute("PRAGMA temp_store=MEMORY;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        st = self.db_path.stat()
        init_key = (str(self.db_path), int(getattr(st, "st_ino", 0)))
        need_init = not existed_before
        if not need_init:
            with self._INIT_LOCK:
                need_init = init_key not in self._INITIALIZED_KEYS
        if need_init:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._init_schema()
            with self._INIT_LOCK:
                self._INITIALIZED_KEYS.add(init_key)

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    repo_id TEXT NOT NULL,
                    repo_path TEXT NOT NULL,
                    git_commit TEXT NOT NULL,
                    build_config_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    stop_reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidences (
                    evidence_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    verified INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS axioms (
                    axiom_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS wiki_cards (
                    card_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    card_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS focus_units (
                    unit_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    priority_score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS contracts (
                    contract_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    unit_id TEXT NOT NULL,
                    dimension TEXT NOT NULL,
                    subject_symbol TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    unit_id TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    perturbation_kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    challenge_id TEXT NOT NULL,
                    cwe_id TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    UNIQUE(scan_id, challenge_id),
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    role TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    priority INTEGER NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    stop_reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                );

                CREATE INDEX IF NOT EXISTS idx_tasks_scan_status ON tasks(scan_id, status, priority);
                CREATE INDEX IF NOT EXISTS idx_contracts_scan_unit ON contracts(scan_id, unit_id);
                CREATE INDEX IF NOT EXISTS idx_challenges_scan_unit ON challenges(scan_id, unit_id);
                CREATE INDEX IF NOT EXISTS idx_evidences_scan ON evidences(scan_id);
                CREATE INDEX IF NOT EXISTS idx_axioms_scan ON axioms(scan_id);
                CREATE INDEX IF NOT EXISTS idx_wiki_cards_scan ON wiki_cards(scan_id);
                CREATE INDEX IF NOT EXISTS idx_focus_units_scan ON focus_units(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_scan_verdict ON findings(scan_id, verdict);
                """
            )

    # ---- Scan CRUD ----

    def insert_scan(self, scan: ScanRecord, initial_task: Optional[TaskRecord] = None) -> None:
        """Atomically insert a brand-new scan (and optional initial task), rejecting duplicate scan_id."""
        scan.updated_at = utc_now_iso()
        try:
            with self._conn:
                cur = self._conn.cursor()
                cur.execute(
                    """
                    INSERT INTO scans (scan_id, repo_id, repo_path, git_commit, build_config_id, status, stop_reason, payload_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan.scan_id,
                        scan.repo_id,
                        scan.repo_path,
                        scan.git_commit,
                        scan.build_config_id,
                        scan.status.value,
                        scan.stop_reason.value,
                        scan.model_dump_json(),
                        scan.created_at,
                        scan.updated_at,
                    ),
                )
                if initial_task is not None:
                    self._enqueue_task_cursor(cur, initial_task)
        except sqlite3.IntegrityError as exc:
            if self._conn.execute("SELECT 1 FROM scans WHERE scan_id = ?", (scan.scan_id,)).fetchone():
                raise DuplicateScanError(scan.scan_id) from exc
            raise

    def upsert_scan(self, scan: ScanRecord) -> None:
        scan.updated_at = utc_now_iso()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO scans (scan_id, repo_id, repo_path, git_commit, build_config_id, status, stop_reason, payload_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    status=excluded.status,
                    stop_reason=excluded.stop_reason,
                    payload_json=excluded.payload_json,
                    updated_at=excluded.updated_at
                """,
                (
                    scan.scan_id,
                    scan.repo_id,
                    scan.repo_path,
                    scan.git_commit,
                    scan.build_config_id,
                    scan.status.value,
                    scan.stop_reason.value,
                    scan.model_dump_json(),
                    scan.created_at,
                    scan.updated_at,
                ),
            )

    def get_scan(self, scan_id: Optional[str] = None) -> Optional[ScanRecord]:
        if scan_id:
            row = self._conn.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        else:
            row = self._conn.execute("SELECT payload_json FROM scans ORDER BY updated_at DESC LIMIT 1").fetchone()
        return ScanRecord.model_validate_json(row["payload_json"]) if row else None

    def list_scans(self) -> List[ScanRecord]:
        rows = self._conn.execute("SELECT payload_json FROM scans ORDER BY created_at DESC").fetchall()
        return [ScanRecord.model_validate_json(r["payload_json"]) for r in rows]

    def update_scan_status(
        self,
        scan_id: str,
        status: ScanStatus,
        stop_reason: StopReason = StopReason.NONE,
        elapsed_wall_seconds: Optional[float] = None,
    ) -> None:
        with self._conn:
            row = self._conn.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if not row:
                return
            scan = ScanRecord.model_validate_json(row["payload_json"])
            scan.status = status
            scan.stop_reason = stop_reason
            if elapsed_wall_seconds is not None:
                scan.elapsed_wall_seconds = round(
                    max(float(scan.elapsed_wall_seconds or 0.0), float(elapsed_wall_seconds)),
                    4,
                )
            scan.updated_at = utc_now_iso()
            self._conn.execute(
                "UPDATE scans SET status = ?, stop_reason = ?, payload_json = ?, updated_at = ? WHERE scan_id = ?",
                (scan.status.value, scan.stop_reason.value, scan.model_dump_json(), scan.updated_at, scan_id),
            )

    def update_scan_elapsed(self, scan_id: str, elapsed_wall_seconds: float) -> None:
        with self._conn:
            row = self._conn.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if not row:
                return
            scan = ScanRecord.model_validate_json(row["payload_json"])
            next_val = round(max(float(scan.elapsed_wall_seconds or 0.0), float(elapsed_wall_seconds)), 4)
            if next_val == scan.elapsed_wall_seconds:
                return
            scan.elapsed_wall_seconds = next_val
            scan.updated_at = utc_now_iso()
            self._conn.execute(
                "UPDATE scans SET payload_json = ?, updated_at = ? WHERE scan_id = ?",
                (scan.model_dump_json(), scan.updated_at, scan_id),
            )

    def delete_scan(self, scan_id: str) -> bool:
        if not self.get_scan(scan_id):
            return False
        with self._conn:
            for tbl in (
                "findings",
                "tasks",
                "challenges",
                "contracts",
                "focus_units",
                "wiki_cards",
                "axioms",
                "evidences",
                "scans",
            ):
                self._conn.execute(f"DELETE FROM {tbl} WHERE scan_id = ?", (scan_id,))
        return True

    # ---- Cursor Writers ----

    def _write_evidence(self, cur: sqlite3.Cursor, ev: EvidenceRecord) -> None:
        cur.execute(
            """
            INSERT INTO evidences (evidence_id, scan_id, file_path, start_line, end_line, verified, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(evidence_id) DO UPDATE SET
                verified=excluded.verified,
                payload_json=excluded.payload_json
            """,
            (ev.evidence_id, ev.scan_id, ev.file_path, ev.start_line, ev.end_line, 1 if ev.verified else 0, ev.model_dump_json()),
        )

    def _write_axiom(self, cur: sqlite3.Cursor, ax: RuntimeAxiom) -> None:
        row = cur.execute("SELECT payload_json FROM axioms WHERE axiom_id = ?", (ax.axiom_id,)).fetchone()
        if row:
            prev = RuntimeAxiom.model_validate_json(row["payload_json"])
            ax.evidence_ids = _dedup([*prev.evidence_ids, *ax.evidence_ids])
            ax.anchor_symbols = _dedup([*prev.anchor_symbols, *ax.anchor_symbols])
            ax.anchor_files = _dedup([*prev.anchor_files, *ax.anchor_files])
        cur.execute(
            """
            INSERT INTO axioms (axiom_id, scan_id, category, title, payload_json)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(axiom_id) DO UPDATE SET payload_json=excluded.payload_json
            """,
            (ax.axiom_id, ax.scan_id, ax.category.value, ax.title, ax.model_dump_json()),
        )

    def _write_wiki_card(self, cur: sqlite3.Cursor, card: WikiCard) -> None:
        row = cur.execute("SELECT payload_json FROM wiki_cards WHERE card_id = ?", (card.card_id,)).fetchone()
        if row:
            prev = WikiCard.model_validate_json(row["payload_json"])
            card.evidence_ids = _dedup([*prev.evidence_ids, *card.evidence_ids])
            card.invariants_noted = _dedup([*prev.invariants_noted, *card.invariants_noted])[:6]
            card.open_risks = _dedup([*prev.open_risks, *card.open_risks])[:5]
        card.updated_at = utc_now_iso()
        cur.execute(
            """
            INSERT INTO wiki_cards (card_id, scan_id, card_type, subject, updated_at, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(card_id) DO UPDATE SET
                updated_at=excluded.updated_at,
                payload_json=excluded.payload_json
            """,
            (card.card_id, card.scan_id, card.card_type, card.subject, card.updated_at, card.model_dump_json()),
        )

    def _write_focus_unit(self, cur: sqlite3.Cursor, unit: FocusUnit) -> None:
        cur.execute(
            """
            INSERT INTO focus_units (unit_id, scan_id, name, priority_score, status, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(unit_id) DO UPDATE SET
                status=excluded.status,
                priority_score=excluded.priority_score,
                payload_json=excluded.payload_json
            """,
            (unit.unit_id, unit.scan_id, unit.name, unit.priority_score, unit.status, unit.model_dump_json()),
        )

    def _write_contract(self, cur: sqlite3.Cursor, ctr: MemoryContract) -> None:
        row = cur.execute("SELECT payload_json FROM contracts WHERE contract_id = ?", (ctr.contract_id,)).fetchone()
        if row:
            prev = MemoryContract.model_validate_json(row["payload_json"])
            ctr.evidence_ids = _dedup([*prev.evidence_ids, *ctr.evidence_ids])
            ctr.active_guards = _dedup([*prev.active_guards, *ctr.active_guards])
        cur.execute(
            """
            INSERT INTO contracts (contract_id, scan_id, unit_id, dimension, subject_symbol, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(contract_id) DO UPDATE SET payload_json=excluded.payload_json
            """,
            (ctr.contract_id, ctr.scan_id, ctr.unit_id, ctr.dimension.value, ctr.subject_symbol, ctr.model_dump_json()),
        )

    def _write_challenge(self, cur: sqlite3.Cursor, chal: PerturbationChallenge) -> None:
        cur.execute(
            """
            INSERT INTO challenges (challenge_id, scan_id, unit_id, contract_id, perturbation_kind, status, payload_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(challenge_id) DO UPDATE SET
                status=excluded.status,
                payload_json=excluded.payload_json
            """,
            (
                chal.challenge_id,
                chal.scan_id,
                chal.unit_id,
                chal.contract_id,
                chal.perturbation_kind.value,
                chal.status,
                chal.model_dump_json(),
            ),
        )

    def _write_finding(self, cur: sqlite3.Cursor, finding: FindingRecord) -> None:
        row = cur.execute(
            "SELECT payload_json FROM findings WHERE scan_id = ? AND challenge_id = ?",
            (finding.scan_id, finding.challenge_id),
        ).fetchone()
        if row:
            prev = FindingRecord.model_validate_json(row["payload_json"])
            if finding.human_review.status.value == "unreviewed" and prev.human_review.status.value != "unreviewed":
                finding.human_review = prev.human_review
            if finding.vuln_report is None and prev.vuln_report is not None:
                finding.vuln_report = prev.vuln_report
        finding.updated_at = utc_now_iso()
        cur.execute(
            """
            INSERT INTO findings (finding_id, scan_id, challenge_id, cwe_id, verdict, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, challenge_id) DO UPDATE SET
                finding_id=excluded.finding_id,
                verdict=excluded.verdict,
                payload_json=excluded.payload_json
            """,
            (
                finding.finding_id,
                finding.scan_id,
                finding.challenge_id,
                finding.cwe_id,
                finding.verdict.value,
                finding.model_dump_json(),
            ),
        )

    def save_wiki_card_immediate(self, card: WikiCard) -> None:
        with self._conn:
            cur = self._conn.cursor()
            card.ensure_id(card.scan_id)
            self._write_wiki_card(cur, card)

    # ---- Queue Management ----

    def _enqueue_task_cursor(self, cur: sqlite3.Cursor, task: TaskRecord) -> Tuple[TaskRecord, bool]:
        row = cur.execute("SELECT payload_json FROM tasks WHERE task_id = ?", (task.task_id,)).fetchone()
        if row:
            return TaskRecord.model_validate_json(row["payload_json"]), False
        now = utc_now_iso()
        task.created_at = now
        task.updated_at = now
        cur.execute(
            """
            INSERT INTO tasks (task_id, scan_id, task_type, role, target_id, status, priority, attempt_count, stop_reason, payload_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task.task_id,
                task.scan_id,
                task.task_type.value,
                task.role,
                task.target_id,
                task.status.value,
                task.priority,
                task.attempt_count,
                task.stop_reason.value,
                task.model_dump_json(),
                task.created_at,
                task.updated_at,
            ),
        )
        return task, True

    def _update_task_cursor(self, cur: sqlite3.Cursor, task: TaskRecord) -> None:
        task.updated_at = utc_now_iso()
        cur.execute(
            """
            UPDATE tasks
            SET status = ?, priority = ?, attempt_count = ?, stop_reason = ?, payload_json = ?, updated_at = ?
            WHERE task_id = ?
            """,
            (
                task.status.value,
                task.priority,
                task.attempt_count,
                task.stop_reason.value,
                task.model_dump_json(),
                task.updated_at,
                task.task_id,
            ),
        )

    def enqueue_task(self, task: TaskRecord) -> Tuple[TaskRecord, bool]:
        with self._conn:
            return self._enqueue_task_cursor(self._conn.cursor(), task)

    def enqueue_tasks(self, tasks: Iterable[TaskRecord]) -> int:
        added = 0
        with self._conn:
            cur = self._conn.cursor()
            for t in tasks:
                _, created = self._enqueue_task_cursor(cur, t)
                if created:
                    added += 1
        return added

    def reclaim_interrupted_tasks(self, scan_id: str) -> int:
        rows = self._conn.execute(
            "SELECT payload_json FROM tasks WHERE scan_id = ? AND status = ?",
            (scan_id, TaskStatus.RUNNING.value),
        ).fetchall()
        if not rows:
            return 0
        with self._conn:
            cur = self._conn.cursor()
            for r in rows:
                t = TaskRecord.model_validate_json(r["payload_json"])
                t.status = TaskStatus.PENDING
                t.stop_reason = StopReason.NONE
                self._update_task_cursor(cur, t)
        return len(rows)

    def claim_next_ready_task(
        self,
        scan_id: str,
        preferred_task_types: Optional[Sequence[TaskType]] = None,
    ) -> Optional[TaskRecord]:
        # Use BEGIN IMMEDIATE so concurrent worker connections atomically serialize task claims
        # and can never claim the same PENDING task twice.
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            rows = cur.execute(
                "SELECT task_type, payload_json FROM tasks WHERE scan_id = ? AND status = ? ORDER BY priority ASC, created_at ASC",
                (scan_id, TaskStatus.PENDING.value),
            ).fetchall()
            if not rows:
                self._conn.commit()
                return None
            status_rows = cur.execute("SELECT task_id, status FROM tasks WHERE scan_id = ?", (scan_id,)).fetchall()
            status_map = {r["task_id"]: r["status"] for r in status_rows}
            # Allow both COMPLETED and FAILED dependencies so a single failed task never deadlocks downstream siblings!
            settled = {TaskStatus.COMPLETED.value, TaskStatus.FAILED.value}

            # Optional breadth-lane preference: check preferred task types first, then fall back to global priority order
            ordered_rows = rows
            if preferred_task_types:
                pref_set = {tt.value for tt in preferred_task_types}
                pref_rows = [r for r in rows if r["task_type"] in pref_set]
                other_rows = [r for r in rows if r["task_type"] not in pref_set]
                ordered_rows = pref_rows + other_rows

            for r in ordered_rows:
                t = TaskRecord.model_validate_json(r["payload_json"])
                if all(status_map.get(dep) in settled for dep in t.depends_on):
                    t.status = TaskStatus.RUNNING
                    t.attempt_count += 1
                    self._update_task_cursor(cur, t)
                    self._conn.commit()
                    return t
            self._conn.commit()
            return None
        except Exception:
            self._conn.rollback()
            raise

    def get_scheduled_pivot_info(self, scan_id: str) -> Tuple[int, Set[str]]:
        """Returns `(total_pivot_tasks, normalized_pivot_symbols)` already scheduled for `scan_id`."""
        rows = self._conn.execute(
            "SELECT payload_json FROM tasks WHERE scan_id = ? AND task_type = ?",
            (scan_id, TaskType.FALSIFY_CONTRACTS.value),
        ).fetchall()
        count = 0
        syms: Set[str] = set()
        for r in rows:
            t = TaskRecord.model_validate_json(r["payload_json"])
            cp = t.context_payload or {}
            if cp.get("attack_track") == "pivot_followup":
                count += 1
                ps = str(cp.get("pivot_symbol") or "").strip().lower()
                if ps:
                    syms.add(ps)
        return count, syms

    def boost_pending_tasks_for_file(
        self,
        scan_id: str,
        file_path: str,
        delta: int = 8,
        min_priority: int = 16,
    ) -> int:
        """Hotspot escalation: lower (boost) priority of still-pending tasks touching a confirmed-vulnerable file."""
        if not file_path:
            return 0
        boosted = 0
        quoted_path = f'"{file_path}"'
        with self._conn:
            cur = self._conn.cursor()
            rows = cur.execute(
                "SELECT task_id, priority, payload_json FROM tasks WHERE scan_id = ? AND status = ?",
                (scan_id, TaskStatus.PENDING.value),
            ).fetchall()
            for r in rows:
                if quoted_path not in (r["payload_json"] or ""):
                    continue
                old_p = int(r["priority"])
                # Never pull Track-B OOM tasks (priority >= 80) ahead of Track A
                if old_p >= 80:
                    continue
                new_p = max(min_priority, old_p - delta)
                if new_p < old_p:
                    task = TaskRecord.model_validate_json(r["payload_json"])
                    task.priority = new_p
                    task.updated_at = utc_now_iso()
                    cur.execute(
                        "UPDATE tasks SET priority = ?, updated_at = ?, payload_json = ? WHERE task_id = ?",
                        (task.priority, task.updated_at, task.model_dump_json(), task.task_id),
                    )
                    boosted += 1
        return boosted

    def commit_task_transaction(
        self,
        scan_id: str,
        task: TaskRecord,
        usage_delta: UsageStats,
        evidences: Iterable[EvidenceRecord] = (),
        axioms: Iterable[RuntimeAxiom] = (),
        wiki_cards: Iterable[WikiCard] = (),
        focus_units: Iterable[FocusUnit] = (),
        contracts: Iterable[MemoryContract] = (),
        challenges: Iterable[PerturbationChallenge] = (),
        findings: Iterable[FindingRecord] = (),
        new_tasks: Iterable[TaskRecord] = (),
        elapsed_wall_seconds: Optional[float] = None,
    ) -> None:
        with self._conn:
            cur = self._conn.cursor()
            for ev in evidences:
                self._write_evidence(cur, ev)
            for ax in axioms:
                self._write_axiom(cur, ax)
            for wc in wiki_cards:
                self._write_wiki_card(cur, wc)
            for fu in focus_units:
                self._write_focus_unit(cur, fu)
            for ct in contracts:
                self._write_contract(cur, ct)
            for ch in challenges:
                self._write_challenge(cur, ch)
            for fd in findings:
                self._write_finding(cur, fd)
            for nt in new_tasks:
                self._enqueue_task_cursor(cur, nt)
            self._update_task_cursor(cur, task)

            scan_row = cur.execute("SELECT payload_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if scan_row:
                scan = ScanRecord.model_validate_json(scan_row["payload_json"])
                scan.usage.add(usage_delta)
                if elapsed_wall_seconds is not None:
                    scan.elapsed_wall_seconds = round(
                        max(float(scan.elapsed_wall_seconds or 0.0), float(elapsed_wall_seconds)),
                        4,
                    )
                scan.updated_at = utc_now_iso()
                cur.execute(
                    "UPDATE scans SET payload_json = ?, updated_at = ? WHERE scan_id = ?",
                    (scan.model_dump_json(), scan.updated_at, scan_id),
                )

    def save_entities_batch(
        self,
        evidences: Iterable[EvidenceRecord] = (),
        axioms: Iterable[RuntimeAxiom] = (),
        wiki_cards: Iterable[WikiCard] = (),
        focus_units: Iterable[FocusUnit] = (),
        contracts: Iterable[MemoryContract] = (),
        challenges: Iterable[PerturbationChallenge] = (),
        findings: Iterable[FindingRecord] = (),
    ) -> None:
        with self._conn:
            cur = self._conn.cursor()
            for ev in evidences:
                self._write_evidence(cur, ev)
            for ax in axioms:
                self._write_axiom(cur, ax)
            for wc in wiki_cards:
                self._write_wiki_card(cur, wc)
            for fu in focus_units:
                self._write_focus_unit(cur, fu)
            for ct in contracts:
                self._write_contract(cur, ct)
            for ch in challenges:
                self._write_challenge(cur, ch)
            for fd in findings:
                self._write_finding(cur, fd)

    # ---- Readers ----

    def get_evidences(self, scan_id: str) -> Dict[str, EvidenceRecord]:
        rows = self._conn.execute("SELECT payload_json FROM evidences WHERE scan_id = ?", (scan_id,)).fetchall()
        items = [EvidenceRecord.model_validate_json(r["payload_json"]) for r in rows]
        return {e.evidence_id: e for e in items}

    def get_axioms(self, scan_id: str) -> List[RuntimeAxiom]:
        rows = self._conn.execute("SELECT payload_json FROM axioms WHERE scan_id = ?", (scan_id,)).fetchall()
        return [RuntimeAxiom.model_validate_json(r["payload_json"]) for r in rows]

    def get_wiki_cards(self, scan_id: str) -> List[WikiCard]:
        rows = self._conn.execute(
            "SELECT payload_json FROM wiki_cards WHERE scan_id = ? ORDER BY updated_at DESC",
            (scan_id,),
        ).fetchall()
        return [WikiCard.model_validate_json(r["payload_json"]) for r in rows]

    def get_focus_units(self, scan_id: str) -> List[FocusUnit]:
        rows = self._conn.execute(
            "SELECT payload_json FROM focus_units WHERE scan_id = ? ORDER BY priority_score DESC, name ASC",
            (scan_id,),
        ).fetchall()
        return [FocusUnit.model_validate_json(r["payload_json"]) for r in rows]

    def get_contracts(self, scan_id: str, unit_id: Optional[str] = None) -> List[MemoryContract]:
        if unit_id:
            rows = self._conn.execute(
                "SELECT payload_json FROM contracts WHERE scan_id = ? AND unit_id = ?",
                (scan_id, unit_id),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT payload_json FROM contracts WHERE scan_id = ?", (scan_id,)).fetchall()
        return [MemoryContract.model_validate_json(r["payload_json"]) for r in rows]

    def get_challenges(self, scan_id: str) -> List[PerturbationChallenge]:
        rows = self._conn.execute("SELECT payload_json FROM challenges WHERE scan_id = ?", (scan_id,)).fetchall()
        return [PerturbationChallenge.model_validate_json(r["payload_json"]) for r in rows]

    def get_findings(self, scan_id: str) -> List[FindingRecord]:
        rows = self._conn.execute("SELECT payload_json FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
        return [FindingRecord.model_validate_json(r["payload_json"]) for r in rows]

    def get_tasks(self, scan_id: str) -> List[TaskRecord]:
        rows = self._conn.execute(
            "SELECT payload_json FROM tasks WHERE scan_id = ? ORDER BY created_at ASC",
            (scan_id,),
        ).fetchall()
        return [TaskRecord.model_validate_json(r["payload_json"]) for r in rows]

    # ---- Fast SQL Aggregate & Lightweight UI Readers ----

    def get_verdict_counts_all_scans(self) -> Dict[str, Dict[str, int]]:
        """Single indexed GROUP BY query returning verdict counts per scan (avoids full JSON deserialization)."""
        out: Dict[str, Dict[str, int]] = {}
        rows = self._conn.execute(
            "SELECT scan_id, verdict, COUNT(*) AS cnt FROM findings GROUP BY scan_id, verdict"
        ).fetchall()
        for r in rows:
            vc = out.setdefault(
                r["scan_id"],
                {"supported_risk": 0, "to_be_confirmed": 0, "excluded_on_path": 0},
            )
            if r["verdict"] in vc:
                vc[r["verdict"]] = int(r["cnt"])
        return out

    def get_overview_aggregates(self) -> Dict[str, Any]:
        """Pure SQLite aggregation for `/api/overview` — avoids Pydantic-parsing tens of megabytes of JSON."""
        verdict_map = self.get_verdict_counts_all_scans()
        fu_counts = {
            r["scan_id"]: int(r["cnt"])
            for r in self._conn.execute("SELECT scan_id, COUNT(*) AS cnt FROM focus_units GROUP BY scan_id").fetchall()
        }
        ctr_counts = {
            r["scan_id"]: int(r["cnt"])
            for r in self._conn.execute("SELECT scan_id, COUNT(*) AS cnt FROM contracts GROUP BY scan_id").fetchall()
        }
        chal_counts = {
            r["scan_id"]: int(r["cnt"])
            for r in self._conn.execute("SELECT scan_id, COUNT(*) AS cnt FROM challenges GROUP BY scan_id").fetchall()
        }
        task_rows = self._conn.execute(
            """
            SELECT
                scan_id,
                role,
                task_type,
                status,
                COUNT(*) AS cnt,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.model_calls') AS INTEGER)), 0) AS model_calls,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.prompt_tokens') AS INTEGER)), 0) AS prompt_tokens,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.total_tokens') AS INTEGER)), 0) AS total_tokens,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.cached_prompt_tokens') AS INTEGER)), 0) AS cached_prompt_tokens,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.cache_tracked_prompt_tokens') AS INTEGER)), 0) AS cache_tracked_prompt_tokens,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.lines_read') AS INTEGER)), 0) AS lines_read,
                COALESCE(SUM(CAST(json_extract(payload_json, '$.usage.wall_seconds') AS REAL)), 0.0) AS wall_seconds,
                COALESCE(SUM(CASE WHEN json_extract(payload_json, '$.context_payload.attack_track') = 'pivot_followup' THEN 1 ELSE 0 END), 0) AS p1_cnt,
                COALESCE(SUM(CASE WHEN json_extract(payload_json, '$.context_payload.attack_track') = 'pivot_followup' THEN CAST(json_extract(payload_json, '$.usage.total_tokens') AS INTEGER) ELSE 0 END), 0) AS p1_tok
            FROM tasks
            GROUP BY scan_id, role, task_type, status
            """
        ).fetchall()
        return {
            "verdict_map": verdict_map,
            "fu_counts": fu_counts,
            "ctr_counts": ctr_counts,
            "chal_counts": chal_counts,
            "task_rows": [dict(r) for r in task_rows],
        }

    def get_tasks_light(self, scan_id: str) -> List[Dict[str, Any]]:
        """Lightweight task telemetry via SQL `json_extract` — skips megabytes of `context_payload` & `read_ranges`."""
        rows = self._conn.execute(
            """
            SELECT
                task_id,
                task_type,
                role,
                target_id,
                status,
                attempt_count,
                stop_reason,
                COALESCE(json_extract(payload_json, '$.question'), '') AS question,
                COALESCE(CAST(json_extract(payload_json, '$.prompt_context_tokens') AS INTEGER), 0) AS prompt_context_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.max_attempts') AS INTEGER), 3) AS max_attempts,
                COALESCE(json_extract(payload_json, '$.error_message'), '') AS error_message,
                COALESCE(CAST(json_extract(payload_json, '$.usage.lines_read') AS INTEGER), 0) AS lines_read,
                COALESCE(CAST(json_extract(payload_json, '$.usage.files_read') AS INTEGER), 0) AS files_read,
                COALESCE(CAST(json_extract(payload_json, '$.usage.model_calls') AS INTEGER), 0) AS model_calls,
                COALESCE(CAST(json_extract(payload_json, '$.usage.prompt_tokens') AS INTEGER), 0) AS prompt_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.usage.completion_tokens') AS INTEGER), 0) AS completion_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.usage.total_tokens') AS INTEGER), 0) AS total_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.usage.cached_prompt_tokens') AS INTEGER), 0) AS cached_prompt_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.usage.cache_tracked_prompt_tokens') AS INTEGER), 0) AS cache_tracked_prompt_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.usage.reasoning_tokens') AS INTEGER), 0) AS reasoning_tokens,
                COALESCE(CAST(json_extract(payload_json, '$.usage.wall_seconds') AS REAL), 0.0) AS wall_seconds
            FROM tasks
            WHERE scan_id = ?
            ORDER BY created_at ASC
            """,
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]
