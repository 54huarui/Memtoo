"""Core domain models for Memtwo: Runtime Axioms, Living CodeWiki, Assume-Guarantee Contracts,
Adversarial Perturbations, CEGAR Debate Rounds, Verified Findings, and Bounded Task Envelopes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, Field, field_validator


_SENSITIVE_QUERY_KEYS = ("key", "token", "secret", "pass", "pwd", "auth", "cred", "sig", "bearer")


def sanitize_base_url(url: Optional[str]) -> str:
    """Normalize a service base URL while stripping userinfo and credential-like query parameters."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except Exception:
        return raw.rstrip("/")
    if not parts.scheme or not parts.netloc:
        return raw.rstrip("/")

    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    clean_netloc = f"{host}:{port}" if port is not None else host
    clean_path = parts.path.rstrip("/")

    clean_query = ""
    if parts.query:
        kept = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if not any(tok in k.lower() for tok in _SENSITIVE_QUERY_KEYS)
        ]
        clean_query = urlencode(kept)

    return urlunsplit((parts.scheme, clean_netloc, clean_path, clean_query, "")).rstrip("/")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(parts: List[Any], length: int = 14) -> str:
    raw = json.dumps(parts, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:length]


class ScanStatus(str, Enum):
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAILED = "failed"


class StopReason(str, Enum):
    NONE = "none"
    COMPLETED = "completed"
    NEEDS_REFINEMENT = "needs_refinement"
    BUDGET_EXHAUSTED = "budget_exhausted"
    MODEL_CALL_FAILED = "model_call_failed"
    VALIDATION_FAILED = "validation_failed"
    PAUSED_BY_CALLER = "paused_by_caller"


class EvidenceKind(str, Enum):
    OBSERVATION = "observation"
    INFERENCE = "inference"
    UNKNOWN = "unknown"


class InvariantDimension(str, Enum):
    """Four foundational memory-safety contract dimensions."""

    BOUNDS = "bounds"  # Capacity, length, arithmetic overflow, signed/unsigned, units
    LIFETIME = "lifetime"  # Allocation domain hierarchy, ownership, UAF, cross-request stale pointers
    STATE_ATOMICITY = "state_atomicity"  # Publish-before-init, partial init under OOM/longjmp bailout
    TYPE_ALIASING = "type_aliasing"  # Union tag mismatch, type confusion, callback re-entrancy


class PerturbationKind(str, Enum):
    """Adversarial perturbation lenses applied by Falsifier agents."""

    OOM_BAILOUT_INTERRUPT = "oom_bailout_interrupt"  # Mid-init alloc failure + non-local jump (CVE-2026-109618 style)
    LIFETIME_DOMAIN_ESCAPE = "lifetime_domain_escape"  # Long-lived/global ptr -> short-lived/request memory (CVE-2026-109619 style)
    BOUNDS_ARITHMETIC_MISMATCH = "bounds_arithmetic_mismatch"  # Int wraparound, signed->unsigned, unit mismatch, off-by-one
    REENTRANCY_OR_DOUBLE_FREE = "reentrancy_or_double_free"  # Re-entrant callback/error cleanup freeing active object
    OPEN_ASSUMPTION_BREACH = "open_assumption_breach"  # Unchecked precondition reachable from untrusted carrier/input


class AxiomCategory(str, Enum):
    MEMORY_DOMAIN = "memory_domain"  # e.g. persistent/worker domain vs per-request arena/pool
    NONLOCAL_CONTROL = "nonlocal_control"  # e.g. OOM triggers longjmp/bailout directly to shutdown cleanup
    LIFECYCLE_REUSE = "lifecycle_reuse"  # e.g. worker process handles multiple sequential requests
    TRUST_CARRIER = "trust_carrier"  # Core structs/buffers carrying external untrusted bytes
    CLEANUP_HOOK = "cleanup_hook"  # Destructors / RSHUTDOWN / error sweepers and what they traverse


class TaskType(str, Enum):
    SCOUT_AXIOMS = "SCOUT_AXIOMS"  # Top-down architecture, Runtime Axioms & Focus Unit selection
    BUILD_CONTRACTS = "BUILD_CONTRACTS"  # Builder: extract 4D Assume-Guarantee memory contracts on a Focus Unit
    FALSIFY_CONTRACTS = "FALSIFY_CONTRACTS"  # Falsifier: apply adversarial perturbations & build concrete witness
    CEGAR_REFINE = "CEGAR_REFINE"  # Builder/Refiner: check blocking guards, refine contract or concede breach
    ARBITER_VERIFY = "ARBITER_VERIFY"  # Arbiter: fresh-context raw-source verification of surviving witness
    WRITE_REPORT = "WRITE_REPORT"  # Reporter: HackerOne-standard bilingual memory safety report


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class Verdict(str, Enum):
    SUPPORTED_RISK = "supported_risk"  # Verified contract violation with concrete trigger witness
    EXCLUDED_ON_PATH = "excluded_on_path"  # Refuted by verified blocking guard / satisfied contract
    TO_BE_CONFIRMED = "to_be_confirmed"  # Unresolved macro / external boundary / incomplete witness

    @property
    def zh_label(self) -> str:
        return {
            Verdict.SUPPORTED_RISK: "已确认漏洞",
            Verdict.EXCLUDED_ON_PATH: "契约成立/已排除",
            Verdict.TO_BE_CONFIRMED: "待确认",
        }[self]


class HumanReviewStatus(str, Enum):
    UNREVIEWED = "unreviewed"
    CONFIRMED_RISK = "confirmed_risk"
    CONFIRMED_SAFE = "confirmed_safe"
    NEEDS_FIX = "needs_fix"
    ACCEPTED_GAP = "accepted_gap"

    @property
    def zh_label(self) -> str:
        return {
            HumanReviewStatus.UNREVIEWED: "未人工复核",
            HumanReviewStatus.CONFIRMED_RISK: "人工确认漏洞",
            HumanReviewStatus.CONFIRMED_SAFE: "人工确认安全",
            HumanReviewStatus.NEEDS_FIX: "已转修复单",
            HumanReviewStatus.ACCEPTED_GAP: "已知缺口归档",
        }[self]


class HumanReviewRecord(BaseModel):
    status: HumanReviewStatus = HumanReviewStatus.UNREVIEWED
    reviewer: str = ""
    note: str = ""
    reviewed_at: str = ""


class BudgetSpec(BaseModel):
    """Global scan budgets AND strict per-agent context window limits."""

    max_lines_read: int = 6000000
    max_model_calls: int = 24000
    max_tokens: int = 1600000000
    max_wall_seconds: float = 172800.0

    # Per-task execution caps (keeps each agent focused & bounded!)
    task_max_lines_read: int = 18000
    task_max_model_calls: int = 60
    task_max_tokens: int = 10000000
    # Per-role call ceilings (tuned for long-context reasoning models like DeepSeek-v4.1-flash)
    scout_max_model_calls: int = 40
    builder_max_model_calls: int = 48
    falsifier_max_model_calls: int = 36
    refiner_max_model_calls: int = 24
    arbiter_max_model_calls: int = 24
    reporter_max_model_calls: int = 4  # Tightened to prevent multi-turn free source exploration / fact fabrication
    max_pivot_tasks: int = 16  # Hard scan-wide cap on automatic P1 pivot_followup tasks
    max_prompt_context_tokens: int = 10000  # Initial Turn-1 prompt cap (<=5.5k metadata envelope + zero-round-trip prefetched source)
    max_session_context_tokens: int = 128000  # Single-worker runtime context ceiling (78% high-watermark hysteresis compaction, 100% hard cap)
    tool_read_window_lines: int = 140  # Max lines returned in a single snapshot_read_lines call
    max_focus_units: int = 48  # <= 0 means cover all non-trivial attack-surface modules without cap
    max_workers: int = 6  # Concurrent agent workers per scan (1..16)
    max_cegar_rounds: int = 3
    max_task_attempts: int = 3

    def max_calls_for_role(self, role: str) -> int:
        role_key = (role or "").strip().upper()
        role_map = {
            "SCOUT": self.scout_max_model_calls,
            "BUILDER": self.builder_max_model_calls,
            "FALSIFIER": self.falsifier_max_model_calls,
            "REFINER": self.refiner_max_model_calls,
            "ARBITER": self.arbiter_max_model_calls,
            "REPORTER": self.reporter_max_model_calls,
        }
        cap = role_map.get(role_key, self.task_max_model_calls)
        return max(1, min(int(self.task_max_model_calls), int(cap)))


class UsageStats(BaseModel):
    lines_read: int = 0
    files_read: int = 0
    model_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    peak_prompt_tokens: int = 0
    cached_prompt_tokens: int = 0
    cache_tracked_prompt_tokens: int = 0
    reasoning_tokens: int = 0
    wall_seconds: float = 0.0

    def add(self, other: "UsageStats") -> None:
        self.lines_read += other.lines_read
        self.files_read += other.files_read
        self.model_calls += other.model_calls
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens
        self.total_tokens += other.total_tokens
        self.peak_prompt_tokens = max(self.peak_prompt_tokens, other.peak_prompt_tokens)
        self.cached_prompt_tokens += other.cached_prompt_tokens
        self.cache_tracked_prompt_tokens += other.cache_tracked_prompt_tokens
        self.reasoning_tokens += other.reasoning_tokens
        self.wall_seconds = round(self.wall_seconds + other.wall_seconds, 4)


class ReadRange(BaseModel):
    file_path: str
    start_line: int
    end_line: int


class ScanScope(BaseModel):
    include_prefixes: List[str] = Field(default_factory=list)
    exclude_prefixes: List[str] = Field(
        default_factory=lambda: [
            ".git/",
            "node_modules/",
            "build/",
            "dist/",
            ".venv/",
            "venv/",
            "__pycache__/",
            "third_party/googletest/",
            "tests/",
            "test/",
            "testing/",
            "unittest/",
            "unit_tests/",
            "fuzz/",
            "fuzzing/",
            "benchmarks/",
            "bench/",
        ]
    )


class BuildConfigSpec(BaseModel):
    config_id: str = "default"
    target: Optional[str] = None
    defines: Dict[str, Any] = Field(default_factory=dict)
    flags: List[str] = Field(default_factory=list)
    unknown_conditions: List[str] = Field(default_factory=list)
    notes: str = ""


class ScanRecord(BaseModel):
    scan_id: str
    repo_id: str
    repo_path: str
    git_commit: str
    build_config_id: str = "default"
    build_config: BuildConfigSpec = Field(default_factory=BuildConfigSpec)
    scope: ScanScope = Field(default_factory=ScanScope)
    budget: BudgetSpec = Field(default_factory=BudgetSpec)
    usage: UsageStats = Field(default_factory=UsageStats)
    elapsed_wall_seconds: float = 0.0
    adapter_name: str = "llm-agent"
    adapter_provider: str = ""
    adapter_model: str = ""
    adapter_base_url: str = ""
    invariant_focus: List[str] = Field(default_factory=lambda: ["all"])
    status: ScanStatus = ScanStatus.RUNNING
    stop_reason: StopReason = StopReason.NONE
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    @field_validator("adapter_base_url", mode="before")
    @classmethod
    def _sanitize_adapter_base_url(cls, v: Any) -> str:
        return sanitize_base_url(v)


class EvidenceRecord(BaseModel):
    """Git commit-pinned, SHA256-verified source line citation."""

    evidence_id: str = ""
    scan_id: str = ""
    git_commit: str = ""
    file_path: str
    start_line: int
    end_line: int
    symbol_anchor: str = ""
    evidence_kind: EvidenceKind = EvidenceKind.OBSERVATION
    claim_type: str = "contract_fact"
    explanation: str
    snippet_sha256: str = ""
    snippet_preview: str = ""
    verified: bool = False

    def ensure_id(self, scan_id: str, git_commit: str) -> str:
        self.scan_id = scan_id
        self.git_commit = git_commit
        if not self.evidence_id:
            self.evidence_id = f"ev_{stable_hash([scan_id, self.file_path, self.start_line, self.end_line, self.symbol_anchor, self.claim_type])}"
        return self.evidence_id


# ============================================================================
# 1. Security-Semantic Living CodeWiki Entities
# ============================================================================


class RuntimeAxiom(BaseModel):
    """Project-wide runtime rule discovered top-down and shared across all Builders & Falsifiers."""

    axiom_id: str = ""
    scan_id: str = ""
    category: AxiomCategory
    title: str
    statement: str  # Concise rule, e.g. "`req_alloc()` triggers `longjmp(g_bailout_jmp)` on OOM, jumping straight to `request_shutdown()`."
    security_implication: str = ""  # Why Falsifiers care about this axiom
    anchor_symbols: List[str] = Field(default_factory=list)
    anchor_files: List[str] = Field(default_factory=list)
    evidence_ids: List[str] = Field(default_factory=list)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.axiom_id:
            self.axiom_id = f"ax_{stable_hash([scan_id, self.category.value, self.title, sorted(self.anchor_symbols)])}"
        return self.axiom_id


class WikiCard(BaseModel):
    """Compact Living Memory card in CodeWiki (on-demand semantic summary, capped to stay lightweight)."""

    card_id: str = ""
    scan_id: str = ""
    card_type: Literal["architecture", "struct_lifecycle", "subsystem_contract", "guard_note"] = "subsystem_contract"
    subject: str  # Symbol, struct name, or subsystem name
    file_paths: List[str] = Field(default_factory=list)
    related_symbols: List[str] = Field(default_factory=list)
    summary: str  # Strict concise semantic summary (<= 500 chars)
    invariants_noted: List[str] = Field(default_factory=list)
    open_risks: List[str] = Field(default_factory=list)
    author_role: str = "SCOUT"
    evidence_ids: List[str] = Field(default_factory=list)
    updated_at: str = Field(default_factory=utc_now_iso)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.card_id:
            self.card_id = f"wiki_{stable_hash([scan_id, self.card_type, self.subject])}"
        return self.card_id


class FocusUnit(BaseModel):
    """Cohesive memory-critical slice scheduled for Builder <-> Falsifier investigation."""

    unit_id: str = ""
    scan_id: str = ""
    name: str
    subsystem: str = ""
    rationale: str = ""  # Why this unit is high-value for memory safety (e.g. "Manages request pool, global upload pointer, and OOM cleanup")
    primary_files: List[str] = Field(default_factory=list)
    focal_symbols: List[str] = Field(default_factory=list)
    focal_structs: List[str] = Field(default_factory=list)
    trust_carriers: List[str] = Field(default_factory=list)  # External input structs/params touching this unit
    risk_dimensions: List[InvariantDimension] = Field(default_factory=list)
    priority_score: int = 50  # Higher = audited earlier (1..100)
    status: Literal["pending", "contracted", "challenged", "verified"] = "pending"
    evidence_ids: List[str] = Field(default_factory=list)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.unit_id:
            self.unit_id = f"unit_{stable_hash([scan_id, self.name, sorted(self.primary_files), sorted(self.focal_symbols)])}"
        return self.unit_id


# ============================================================================
# 2. Builder: Assume-Guarantee Memory Contracts
# ============================================================================


class MemoryContract(BaseModel):
    """Explicit Assume-Guarantee memory safety contract extracted by a Builder agent."""

    contract_id: str = ""
    scan_id: str = ""
    unit_id: str
    dimension: InvariantDimension
    subject_symbol: str  # Function, struct, or global variable name
    memory_object: str  # e.g. `g_upload_ctx`, `table->buckets`, `out_buf`
    file_path: str
    line: int
    guarantee: str  # What producer/allocator/initializer actually guarantees in code
    assumption: str  # What consumer/cleanup/writer implicitly assumes must hold
    lifecycle_scope: str = ""  # e.g. "worker_global -> request_pool" or "heap_allocated -> local_cleanup"
    active_guards: List[str] = Field(default_factory=list)  # Known checks protecting this contract
    build_condition: str = ""
    vulnerability_hypothesis_hint: str = ""  # Builder's note on any fragile tension spotted
    refined_version: int = 1
    evidence_ids: List[str] = Field(default_factory=list)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.contract_id:
            self.contract_id = f"ctr_{stable_hash([scan_id, self.unit_id, self.dimension.value, self.subject_symbol, self.memory_object, self.file_path])}"
        return self.contract_id


# ============================================================================
# 3. Falsifier & CEGAR Debate Loop Entities
# ============================================================================


class WitnessStep(BaseModel):
    """One concrete step in a Falsifier's counterexample execution/lifecycle trace."""

    step_index: int
    phase: str = "execution"  # e.g. "entry_input" | "state_publish" | "perturbation" | "cleanup_or_reuse" | "corruption"
    symbol: str
    file_path: str
    line: int
    state_effect: str  # Concise effect on memory state / invariant
    evidence_ids: List[str] = Field(default_factory=list)


class CegarRoundRecord(BaseModel):
    """Records one turn in the Builder <-> Falsifier CEGAR adversarial debate."""

    round_number: int
    actor_role: Literal["FALSIFIER", "BUILDER_REFINER", "ARBITER"]
    stance: Literal["challenge", "refute_with_guard", "concede_breach", "escalate_bypass", "confirm_vuln", "reject_claim", "inconclusive"]
    summary: str
    blocking_guard_expr: str = ""
    bypass_mechanism: str = ""
    evidence_ids: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)


class PerturbationChallenge(BaseModel):
    """Falsifier's adversarial attack against a MemoryContract + full CEGAR debate history."""

    challenge_id: str = ""
    scan_id: str = ""
    unit_id: str
    contract_id: str
    dimension: InvariantDimension
    perturbation_kind: PerturbationKind
    cwe_id: str = "CWE-787"
    title: str
    root_cause_file: str = ""  # Optional pivot anchor when true defect file differs from original contract
    root_cause_line: int = 0
    root_cause_symbol: str = ""
    broken_invariant: str  # Exact Guarantee vs Assume contradiction
    perturbation_trigger: str  # Concrete condition (e.g. "OOM on 2nd req_alloc after bucket_published=1 triggers longjmp to request_shutdown")
    trust_boundary_entry: str = ""  # External trigger / untrusted carrier reaching this state
    witness_steps: List[WitnessStep] = Field(default_factory=list)
    cegar_rounds: List[CegarRoundRecord] = Field(default_factory=list)
    current_round: int = 1
    status: Literal["open", "refinement_pending", "ready_for_arbiter", "confirmed", "refuted", "inconclusive"] = "open"
    preliminary_verdict: Verdict = Verdict.TO_BE_CONFIRMED
    build_condition: str = ""
    unresolved_conditions: List[str] = Field(default_factory=list)
    evidence_ids: List[str] = Field(default_factory=list)
    folded_alternates: List[Dict[str, Any]] = Field(default_factory=list)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.challenge_id:
            parts = [scan_id, self.contract_id, self.perturbation_kind.value, self.cwe_id]
            if self.root_cause_symbol:
                parts.append(self.root_cause_symbol)
            self.challenge_id = f"chal_{stable_hash(parts)}"
        return self.challenge_id


# ============================================================================
# 4. Arbiter Verified Finding & Bilingual HackerOne Report
# ============================================================================


class CweCandidate(BaseModel):
    cwe_id: str
    name: str = ""
    reason: str = ""
    replacement_condition: str = ""
    name_zh: str = ""
    reason_zh: str = ""
    replacement_condition_zh: str = ""


class VulnReportDraft(BaseModel):
    """Readable HackerOne-standard vulnerability report (English original + Chinese localization)."""

    title: str
    asset: str
    weakness_primary: str
    weakness_primary_reason: str = ""
    weakness_candidates: List[CweCandidate] = Field(default_factory=list)
    cvss30_vector: str = ""
    cvss30_score: float = 0.0
    severity_rating: str = "High"
    cvss30_metrics: Dict[str, str] = Field(default_factory=dict)
    description_markdown: str = ""
    impact_markdown: str = ""
    chinese_summary: str = ""
    notes_outside_body: List[str] = Field(default_factory=list)

    # Chinese localization
    title_zh: str = ""
    asset_zh: str = ""
    weakness_primary_reason_zh: str = ""
    description_markdown_zh: str = ""
    impact_markdown_zh: str = ""
    translated_by: str = ""
    translated_at: str = ""
    generated_by_task_id: str = ""
    updated_at: str = Field(default_factory=utc_now_iso)

    @property
    def has_chinese(self) -> bool:
        return bool((self.description_markdown_zh or "").strip())


class FindingRecord(BaseModel):
    """Final arbitrated memory-safety assessment tied to a Contract + PerturbationChallenge."""

    finding_id: str = ""
    scan_id: str = ""
    unit_id: str
    contract_id: str
    challenge_id: str
    cwe_id: str
    dimension: InvariantDimension
    perturbation_kind: PerturbationKind
    title: str
    primary_file: str
    primary_line: int
    primary_symbol: str
    verdict: Verdict
    falsifier_stance: str = ""
    builder_rebuttal: str = ""
    arbiter_rationale: str = ""
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    counter_evidence_ids: List[str] = Field(default_factory=list)
    remediation_guidance: List[str] = Field(default_factory=list)
    unresolved_conditions: List[str] = Field(default_factory=list)
    human_review: HumanReviewRecord = Field(default_factory=HumanReviewRecord)
    vuln_report: Optional[VulnReportDraft] = None
    updated_at: str = Field(default_factory=utc_now_iso)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.finding_id:
            self.finding_id = f"find_{stable_hash([scan_id, self.challenge_id])}"
        return self.finding_id


# ============================================================================
# 5. Task Queue & Bounded Agent I/O Envelopes
# ============================================================================


class TaskRecord(BaseModel):
    task_id: str = ""
    scan_id: str = ""
    task_type: TaskType
    role: str  # SCOUT, BUILDER, FALSIFIER, REFINER, ARBITER, REPORTER
    target_id: str
    question: str
    depends_on: List[str] = Field(default_factory=list)
    evidence_pointers: List[str] = Field(default_factory=list)
    context_payload: Dict[str, Any] = Field(default_factory=dict)
    budget: BudgetSpec = Field(default_factory=BudgetSpec)
    status: TaskStatus = TaskStatus.PENDING
    priority: int = 50
    cegar_round: int = 0
    attempt_count: int = 0
    max_attempts: int = 2
    stop_reason: StopReason = StopReason.NONE
    artifact_ids: List[str] = Field(default_factory=list)
    read_ranges: List[ReadRange] = Field(default_factory=list)
    usage: UsageStats = Field(default_factory=UsageStats)
    prompt_context_tokens: int = 0  # Tracks actual initial prompt budget size
    transcript_path: str = ""
    error_message: str = ""
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    def ensure_id(self, scan_id: str) -> str:
        self.scan_id = scan_id
        if not self.task_id:
            self.task_id = f"task_{self.role.lower()}_{stable_hash([scan_id, self.task_type.value, self.target_id, self.cegar_round, self.question[:120]])}"
        return self.task_id


class AgentTaskInput(BaseModel):
    """Bounded, token-budgeted context envelope delivered to an isolated Agent session."""

    scan_id: str
    git_commit: str
    task_id: str
    role: str
    task_type: TaskType
    question: str
    scope: ScanScope
    build_config: BuildConfigSpec
    budget_max_lines: int
    budget_max_calls: int
    budget_max_tokens: int
    max_prompt_context_tokens: int
    max_session_context_tokens: int = 128000
    tool_read_window_lines: int
    # Pre-sliced, token-capped context sections from ContextBudgeter:
    axioms_digest: List[Dict[str, Any]] = Field(default_factory=list)
    relevant_wiki_cards: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_refs: List[EvidenceRecord] = Field(default_factory=list)
    role_context: Dict[str, Any] = Field(default_factory=dict)
    prefetched_source_blocks: List[Dict[str, Any]] = Field(default_factory=list)


class AgentTaskOutput(BaseModel):
    """Unified validated output envelope returned by Memtwo agents."""

    role: str
    read_ranges: List[ReadRange] = Field(default_factory=list)
    new_evidences: List[EvidenceRecord] = Field(default_factory=list)
    wiki_updates: List[WikiCard] = Field(default_factory=list)

    # SCOUT outputs
    runtime_axioms: List[RuntimeAxiom] = Field(default_factory=list)
    focus_units: List[FocusUnit] = Field(default_factory=list)

    # BUILDER outputs
    contracts: List[MemoryContract] = Field(default_factory=list)

    # FALSIFIER outputs
    challenges: List[PerturbationChallenge] = Field(default_factory=list)

    # REFINER (Builder CEGAR rebuttal) outputs
    refinement_stance: Optional[Literal["refute_with_guard", "concede_breach"]] = None
    blocking_guard_expr: str = ""
    refined_contract: Optional[MemoryContract] = None
    rebuttal_summary: str = ""

    # ARBITER outputs
    arbiter_verdict: Optional[Verdict] = None
    arbiter_rationale: str = ""
    root_cause_file: str = ""  # Re-anchors FindingRecord to true defect site when original contract drifted
    root_cause_line: int = 0
    root_cause_symbol: str = ""
    verified_cwe_id: str = ""
    verified_title: str = ""
    pivot_fact: str = ""  # Verified upstream anomaly that survives even when one specific victim is excluded
    pivot_symbol: str = ""  # Producer symbol/function whose other callers/consumers should be checked
    supporting_evidence_refs: List[str] = Field(default_factory=list)
    counter_evidence_refs: List[str] = Field(default_factory=list)
    remediation_guidance: List[str] = Field(default_factory=list)
    unresolved_conditions: List[str] = Field(default_factory=list)

    # REPORTER outputs
    vuln_report_draft: Optional[VulnReportDraft] = None

    stop_reason: StopReason = StopReason.COMPLETED
    summary_notes: str = ""
