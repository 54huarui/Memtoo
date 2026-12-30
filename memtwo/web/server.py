"""FastAPI Server for Memtwo: Scan management, ZIP->Git snapshot upload, CodeWiki & CEGAR DAG telemetry,
HITL macro re-verification, bilingual HackerOne report translation, and LLM/Pi settings.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import threading
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from memtwo import __version__
from memtwo.adapters import AgentAdapter, NativeLLMAdapter, PiAgentAdapter
from memtwo.models import (
    BudgetSpec,
    BuildConfigSpec,
    HumanReviewRecord,
    HumanReviewStatus,
    ScanScope,
    TaskStatus,
    TaskType,
    sanitize_base_url,
    utc_now_iso,
)
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.report_i18n import TranslationError, translate_vuln_report
from memtwo.reporting import build_report_data, render_markdown_report
from memtwo.snapshot import SnapshotAccessError, SnapshotReader
from memtwo.storage import DuplicateScanError, SQLiteStore
from memtwo.taxonomy import INVARIANT_DIMENSIONS_META, PERTURBATION_LABELS_ZH, normalize_invariant_focus


class ApiSettingsModel(BaseModel):
    adapter: str = "llm-agent"  # "llm-agent" | "pi"
    provider: str = "openai"  # "openai" | "anthropic" | "google" | "deepseek" | "ollama" | "custom"
    model: str = "gpt-4.1"
    api_key: str = ""
    base_url: str = ""
    pi_bin: str = ""
    pi_mode: str = "rpc"
    max_prompt_context_tokens: int = 10000
    max_session_context_tokens: int = 128000


def _mask_secret(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}****{secret[-4:]}"


class ApiSettingsStore:
    """Thread-safe local JSON persistence for model credentials and context-budget defaults."""

    def __init__(self, settings_path: Path) -> None:
        self.path = settings_path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _load_unlocked(self) -> ApiSettingsModel:
        if not self.path.exists():
            return ApiSettingsModel(adapter="llm-agent")
        try:
            return ApiSettingsModel.model_validate_json(self.path.read_text(encoding="utf-8"))
        except Exception:
            return ApiSettingsModel()

    def load(self) -> ApiSettingsModel:
        with self._lock:
            return self._load_unlocked()

    def save(self, incoming: ApiSettingsModel) -> ApiSettingsModel:
        with self._lock:
            current = self._load_unlocked() if self.path.exists() else ApiSettingsModel()
            if not incoming.api_key or "****" in incoming.api_key:
                incoming.api_key = current.api_key
            incoming.max_prompt_context_tokens = max(1600, min(32000, int(incoming.max_prompt_context_tokens or 10000)))
            incoming.max_session_context_tokens = max(16000, min(1000000, int(incoming.max_session_context_tokens or 128000)))
            self.path.write_text(incoming.model_dump_json(indent=2), encoding="utf-8")
            return incoming

    def to_public_dict(self) -> Dict[str, Any]:
        cfg = self.load()
        pi_found = shutil.which(cfg.pi_bin) if cfg.pi_bin else (shutil.which("pi.cmd") or shutil.which("pi"))
        return {
            "adapter": cfg.adapter,
            "provider": cfg.provider,
            "model": cfg.model,
            "has_api_key": bool(cfg.api_key),
            "api_key_masked": _mask_secret(cfg.api_key),
            "base_url": cfg.base_url,
            "pi_bin": cfg.pi_bin,
            "pi_mode": cfg.pi_mode,
            "max_prompt_context_tokens": cfg.max_prompt_context_tokens,
            "max_session_context_tokens": cfg.max_session_context_tokens,
            "pi_installed": pi_found is not None,
            "pi_detected_path": pi_found or "",
        }

    def build_pi_env(self) -> Dict[str, str]:
        cfg = self.load()
        env: Dict[str, str] = {}
        if cfg.api_key:
            p = cfg.provider.lower()
            if p == "anthropic":
                env["ANTHROPIC_API_KEY"] = cfg.api_key
            elif p == "google":
                env["GEMINI_API_KEY"] = cfg.api_key
                env["GOOGLE_API_KEY"] = cfg.api_key
            elif p == "deepseek":
                env["DEEPSEEK_API_KEY"] = cfg.api_key
                env["OPENAI_API_KEY"] = cfg.api_key
            else:
                env["OPENAI_API_KEY"] = cfg.api_key
        if cfg.base_url:
            env["OPENAI_BASE_URL"] = cfg.base_url
            env["ANTHROPIC_BASE_URL"] = cfg.base_url
        return env


class CreateScanRequest(BaseModel):
    repo_path: str
    commit_ref: str = "HEAD"
    scan_id: Optional[str] = None
    build_config: BuildConfigSpec = Field(default_factory=BuildConfigSpec)
    include_prefixes: List[str] = Field(default_factory=list)
    invariant_focus: List[str] = Field(default_factory=lambda: ["all"])
    adapter: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None
    budget: BudgetSpec = Field(default_factory=BudgetSpec)
    max_tasks: Optional[int] = None
    step_delay_ms: int = 0
    run_sync: bool = False


class ResumeScanRequest(BaseModel):
    adapter: Optional[str] = None
    provider: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None
    max_tasks: Optional[int] = None
    step_delay_ms: int = 0
    run_sync: bool = False


class HumanReviewUpdateRequest(BaseModel):
    status: HumanReviewStatus
    reviewer: str = "memory-auditor"
    note: str = ""


class FindingFollowupRequest(BaseModel):
    question: str = ""
    updated_defines: Dict[str, Any] = Field(default_factory=dict)
    fork_new_scan: bool = False
    adapter: Optional[str] = None
    run_sync: bool = False


class GenerateReportRequest(BaseModel):
    force: bool = True
    adapter: Optional[str] = None
    run_sync: bool = False


class TranslateReportRequest(BaseModel):
    force: bool = False
    provider: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None
    timeout_seconds: float = 150.0


def _make_adapter(
    settings_store: ApiSettingsStore,
    adapter_name: Optional[str] = None,
    provider: Optional[str] = None,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
) -> AgentAdapter:
    cfg = settings_store.load()
    norm = (adapter_name or cfg.adapter or "llm-agent").strip().lower()
    eff_provider = (provider or cfg.provider or "").strip()
    same_provider = not eff_provider or eff_provider.lower() == (cfg.provider or "").strip().lower()
    eff_model = (model or (cfg.model if same_provider else "") or "").strip()
    eff_base_url = (
        base_url.strip()
        if (base_url is not None and base_url.strip())
        else (cfg.base_url if same_provider else "")
    )
    if norm == "pi":
        cmd = cfg.pi_bin.split() if cfg.pi_bin else None
        pi_env = settings_store.build_pi_env() if same_provider else {}
        if eff_base_url:
            clean_url = eff_base_url.rstrip("/")
            pi_env["OPENAI_BASE_URL"] = clean_url
            pi_env["ANTHROPIC_BASE_URL"] = clean_url
        return PiAgentAdapter(
            pi_command=cmd,
            provider=eff_provider or None,
            model=eff_model or None,
            base_url=eff_base_url or None,
            mode=cfg.pi_mode or "rpc",
            extra_env=pi_env,
        )
    return NativeLLMAdapter(
        provider=eff_provider,
        model=eff_model,
        api_key=cfg.api_key if same_provider else "",
        base_url=eff_base_url,
    )


class BackgroundScanManager:
    """Thread-safe background worker pool for interactive Web scans."""

    def __init__(self, db_path: Path, transcript_dir: Path) -> None:
        self.db_path = db_path
        self.transcript_dir = transcript_dir
        self._lock = threading.Lock()
        self._threads: Dict[str, threading.Thread] = {}
        self._pause_events: Dict[str, threading.Event] = {}
        self._errors: Dict[str, str] = {}

    def is_running(self, scan_id: str) -> bool:
        with self._lock:
            th = self._threads.get(scan_id)
            return th is not None and th.is_alive()

    def get_error(self, scan_id: str) -> str:
        with self._lock:
            return self._errors.get(scan_id, "")

    def request_pause(self, scan_id: str) -> bool:
        with self._lock:
            ev = self._pause_events.get(scan_id)
            th = self._threads.get(scan_id)
            if ev is not None and th is not None and th.is_alive():
                ev.set()
                return True
            return False

    def launch(
        self,
        scan_id: str,
        adapter: AgentAdapter,
        max_tasks: Optional[int] = None,
        step_delay_ms: int = 0,
        run_sync: bool = False,
    ) -> None:
        if self.is_running(scan_id):
            return
        pause_ev = threading.Event()
        with self._lock:
            self._pause_events[scan_id] = pause_ev
            self._errors.pop(scan_id, None)

        def _worker() -> None:
            wstore = SQLiteStore(self.db_path)
            try:
                orch = MemtwoOrchestrator(store=wstore, adapter=adapter, transcript_dir=self.transcript_dir)
                orch.run(
                    scan_id=scan_id,
                    max_tasks=max_tasks,
                    should_pause=pause_ev.is_set,
                    step_delay_seconds=max(0.0, step_delay_ms / 1000.0),
                )
            except Exception as exc:
                with self._lock:
                    self._errors[scan_id] = str(exc)
            finally:
                wstore.close()

        if run_sync:
            _worker()
            return
        th = threading.Thread(target=_worker, name=f"memtwo-{scan_id}", daemon=True)
        with self._lock:
            self._threads[scan_id] = th
        th.start()


_ZIP_SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "__MACOSX"}


def _safe_extract_zip_and_commit(zip_path: Path, dest_dir: Path) -> tuple[str, str, int]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    file_count = 0

    try:
        zf_ctx = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="无法解析 ZIP 压缩包，请确认文件未损坏。") from exc

    with zf_ctx as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if not name or name.endswith("/"):
                continue
            parts = [p for p in name.split("/") if p]
            if any(p in _ZIP_SKIP for p in parts):
                continue
            target = (resolved_dest / name).resolve()
            if not str(target).startswith(str(resolved_dest)):
                raise HTTPException(status_code=400, detail="检测到非法路径穿越条目，已拒绝解压。")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            file_count += 1

    if file_count == 0:
        raise HTTPException(status_code=400, detail="压缩包内无有效源码文件。")

    # Flatten single top-level wrapper folder if present
    children = [p for p in resolved_dest.iterdir()]
    repo_root = children[0] if (len(children) == 1 and children[0].is_dir()) else resolved_dest

    for cmd in (
        ["git", "init"],
        ["git", "config", "user.email", "snapshot@memtwo.local"],
        ["git", "config", "user.name", "Memtwo Snapshot"],
        ["git", "config", "core.autocrlf", "false"],
        ["git", "config", "core.safecrlf", "false"],
        ["git", "config", "core.compression", "0"],
        ["git", "config", "core.fscache", "true"],
        ["git", "config", "gc.auto", "0"],
        ["git", "add", "-A"],
        ["git", "commit", "--no-verify", "-m", "Initialize pinned snapshot"],
    ):
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, check=False)
        if proc.returncode != 0 and cmd[1] == "commit":
            raise HTTPException(status_code=500, detail="Git 快照提交初始化失败。")

    sha = (
        subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_root), capture_output=True, check=True)
        .stdout.decode("utf-8")
        .strip()
    )
    return str(repo_root), sha, file_count


def _build_workflow_telemetry(
    store: SQLiteStore,
    scan_id: str,
    settings: Dict[str, Any],
    preloaded: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    pre = preloaded or {}
    scan = pre["scan"] if "scan" in pre else store.get_scan(scan_id)
    tasks_light = pre["tasks_light"] if "tasks_light" in pre else store.get_tasks_light(scan_id)
    axioms = pre["axioms"] if "axioms" in pre else store.get_axioms(scan_id)
    cards = pre["wiki_cards"] if "wiki_cards" in pre else store.get_wiki_cards(scan_id)
    units = pre["focus_units"] if "focus_units" in pre else store.get_focus_units(scan_id)
    contracts = pre["contracts"] if "contracts" in pre else store.get_contracts(scan_id)
    challenges = pre["challenges"] if "challenges" in pre else store.get_challenges(scan_id)
    findings = pre["findings"] if "findings" in pre else store.get_findings(scan_id)

    def _agg(role_filter: set[str]) -> Dict[str, Any]:
        rt = [t for t in tasks_light if t["role"] in role_filter]
        tot = len(rt)
        comp = sum(1 for t in rt if t["status"] == TaskStatus.COMPLETED.value)
        run = sum(1 for t in rt if t["status"] == TaskStatus.RUNNING.value)
        pend = sum(1 for t in rt if t["status"] == TaskStatus.PENDING.value)
        fail = sum(1 for t in rt if t["status"] == TaskStatus.FAILED.value)
        if run > 0:
            st = "running"
        elif fail > 0 and comp == 0:
            st = "failed"
        elif pend > 0:
            st = "paused" if (scan and scan.status.value == "paused") else "pending"
        elif comp > 0:
            st = "completed"
        else:
            st = "idle"
        prompts = [int(t["prompt_context_tokens"]) for t in rt if int(t["prompt_context_tokens"]) > 0]
        cached_tok = sum(int(t.get("cached_prompt_tokens", 0) or 0) for t in rt)
        cache_tracked = sum(int(t.get("cache_tracked_prompt_tokens", 0) or 0) for t in rt)
        return {
            "status": st,
            "metrics": {
                "task_total": tot,
                "task_completed": comp,
                "task_running": run,
                "task_pending": pend,
                "task_failed": fail,
                "lines_read": sum(int(t["lines_read"]) for t in rt),
                "files_read": sum(int(t["files_read"]) for t in rt),
                "model_calls": sum(int(t["model_calls"]) for t in rt),
                "prompt_tokens": sum(int(t["prompt_tokens"]) for t in rt),
                "completion_tokens": sum(int(t["completion_tokens"]) for t in rt),
                "total_tokens": sum(int(t["total_tokens"]) for t in rt),
                "cached_prompt_tokens": cached_tok,
                "cache_tracked_prompt_tokens": cache_tracked,
                "cache_hit_rate": round(100.0 * cached_tok / cache_tracked, 1) if cache_tracked > 0 else None,
                "reasoning_tokens": sum(int(t.get("reasoning_tokens", 0) or 0) for t in rt),
                "max_prompt_ctx": max(prompts) if prompts else 0,
                "wall_seconds": round(sum(float(t["wall_seconds"]) for t in rt), 3),
            },
            "tasks": [
                {
                    "task_id": t["task_id"],
                    "status": t["status"],
                    "question": t["question"],
                    "lines_read": int(t["lines_read"]),
                    "model_calls": int(t["model_calls"]),
                    "total_tokens": int(t["total_tokens"]),
                    "cached_prompt_tokens": int(t.get("cached_prompt_tokens", 0) or 0),
                    "cache_tracked_prompt_tokens": int(t.get("cache_tracked_prompt_tokens", 0) or 0),
                    "wall_seconds": round(float(t["wall_seconds"]), 2),
                    "prompt_context_tokens": int(t["prompt_context_tokens"]),
                    "attempt_count": int(t["attempt_count"]),
                    "max_attempts": int(t["max_attempts"]),
                    "stop_reason": t["stop_reason"],
                    "error_message": t["error_message"],
                }
                for t in rt
            ],
        }

    base_params = {
        "adapter": scan.adapter_name if scan else settings.get("adapter"),
        "prompt_cap_tokens": scan.budget.max_prompt_context_tokens if scan else settings.get("max_prompt_context_tokens"),
        "read_window_lines": scan.budget.tool_read_window_lines if scan else 90,
        "build_config": scan.build_config_id if scan else "default",
    }

    sc_ag = _agg({"SCOUT"})
    bd_ag = _agg({"BUILDER"})
    fl_ag = _agg({"FALSIFIER"})
    rf_ag = _agg({"REFINER"})
    ar_ag = _agg({"ARBITER"})
    rp_ag = _agg({"REPORTER"})

    wiki_status = "completed" if (axioms or cards) else sc_ag["status"]

    nodes = [
        {
            "id": "SCOUT",
            "role": "SCOUT",
            "title": "运行时公理侦察",
            "subtitle": "内存域 · 非局部跳栈 · 焦点切片",
            "x": 36,
            "y": 170,
            **sc_ag,
            "parameters": base_params,
            "outputs": {"runtime_axioms": len(axioms), "focus_units": len(units)},
        },
        {
            "id": "CODEWIKI",
            "role": "CODEWIKI",
            "title": "安全语义 CodeWiki",
            "subtitle": "按需上下文切片与共享活记忆",
            "x": 270,
            "y": 60,
            "status": wiki_status,
            "metrics": {
                "task_total": len(cards),
                "task_completed": len(cards),
                "task_running": 0,
                "task_pending": 0,
                "task_failed": 0,
                "lines_read": 0,
                "files_read": 0,
                "model_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "max_prompt_ctx": scan.budget.max_prompt_context_tokens if scan else 4500,
                "wall_seconds": 0,
            },
            "parameters": {"retrieval": "Top-K relevance ranked", **base_params},
            "outputs": {"runtime_axioms": len(axioms), "living_cards": len(cards)},
            "tasks": [],
        },
        {
            "id": "BUILDER",
            "role": "BUILDER",
            "title": "构建者 (契约建模)",
            "subtitle": "四维 Assume-Guarantee 不变量",
            "x": 505,
            "y": 170,
            **bd_ag,
            "parameters": base_params,
            "outputs": {"memory_contracts": len(contracts)},
        },
        {
            "id": "FALSIFIER",
            "role": "FALSIFIER",
            "title": "证伪者 (对抗扰动)",
            "subtitle": "OOM跳栈 · 跨请求残留 · 溢出反例",
            "x": 750,
            "y": 170,
            **fl_ag,
            "parameters": base_params,
            "outputs": {"perturbation_challenges": len(challenges)},
        },
        {
            "id": "REFINER",
            "role": "REFINER",
            "title": "CEGAR 守卫反驳",
            "subtitle": "核查上游保护与宏条件精化契约",
            "x": 995,
            "y": 170,
            **rf_ag,
            "parameters": base_params,
            "outputs": {
                "refuted_safe": sum(
                    1 for c in challenges if any(r.stance == "refute_with_guard" for r in c.cegar_rounds)
                ),
                "conceded_breaches": sum(
                    1 for c in challenges if any(r.stance == "concede_breach" for r in c.cegar_rounds)
                ),
            },
        },
        {
            "id": "ARBITER",
            "role": "ARBITER",
            "title": "独立源码裁决",
            "subtitle": "净室会话重读反例行号验真",
            "x": 1235,
            "y": 170,
            **ar_ag,
            "parameters": base_params,
            "outputs": {
                "confirmed_vulns": sum(1 for f in findings if f.verdict.value == "supported_risk"),
                "excluded_safe": sum(1 for f in findings if f.verdict.value == "excluded_on_path"),
            },
        },
        {
            "id": "REPORTER",
            "role": "REPORTER",
            "title": "双语漏洞报告",
            "subtitle": "HackerOne 标准可读报告",
            "x": 1470,
            "y": 170,
            **rp_ag,
            "parameters": base_params,
            "outputs": {"reports_generated": sum(1 for f in findings if f.vuln_report is not None)},
        },
    ]

    edges = [
        {"from": "SCOUT", "to": "CODEWIKI", "label": "运行时公理"},
        {"from": "SCOUT", "to": "BUILDER", "label": "焦点内存单元"},
        {"from": "CODEWIKI", "to": "BUILDER", "label": "受限上下文切片"},
        {"from": "BUILDER", "to": "FALSIFIER", "label": "Assume-Guarantee 契约"},
        {"from": "CODEWIKI", "to": "FALSIFIER", "label": "公理扰动规则"},
        {"from": "FALSIFIER", "to": "REFINER", "label": "具体反例轨迹"},
        {"from": "REFINER", "to": "BUILDER", "label": "CEGAR 契约精化回环", "is_loop": True},
        {"from": "REFINER", "to": "ARBITER", "label": "待裁决反例"},
        {"from": "ARBITER", "to": "REPORTER", "label": "已确认内存漏洞"},
    ]
    return {"nodes": nodes, "edges": edges}


def create_app(
    db_path: str | Path = ".memtwo/memtwo.db",
    data_dir: Optional[str | Path] = None,
) -> FastAPI:
    resolved_db = Path(db_path).resolve()
    base_data = Path(data_dir).resolve() if data_dir else resolved_db.parent
    base_data.mkdir(parents=True, exist_ok=True)

    transcript_dir = base_data / "transcripts"
    uploads_dir = base_data / "uploads"
    settings_store = ApiSettingsStore(base_data / "api_settings.json")
    bg_mgr = BackgroundScanManager(db_path=resolved_db, transcript_dir=transcript_dir)

    project_root = Path(__file__).resolve().parents[2]
    configs_dir = project_root / "configs"
    static_dir = Path(__file__).resolve().parent / "static"

    app = FastAPI(title="Memtwo Memory Safety AI Platform", version=__version__)
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    # Strongly-consistent in-memory response cache keyed by exact DB `updated_at` + live worker state
    _cache_lock = threading.Lock()
    _overview_cache: Dict[str, Any] = {"key": None, "body": None}
    _detail_cache: Dict[str, Dict[str, Any]] = {}

    def _invalidate_caches(scan_id: Optional[str] = None) -> None:
        with _cache_lock:
            _overview_cache["key"] = None
            _overview_cache["body"] = None
            if scan_id:
                _detail_cache.pop(scan_id, None)
            else:
                _detail_cache.clear()

    def _open_store() -> SQLiteStore:
        return SQLiteStore(resolved_db)

    def _load_presets() -> List[Dict[str, Any]]:
        presets: List[Dict[str, Any]] = []
        if configs_dir.exists():
            for fp in sorted(configs_dir.glob("*.json")):
                try:
                    presets.append(json.loads(fp.read_text(encoding="utf-8")))
                except Exception:
                    continue
        return presets

    @app.get("/")
    def index_page() -> FileResponse:
        return FileResponse(str(static_dir / "index.html"))

    @app.get("/api/meta")
    def get_meta() -> Dict[str, Any]:
        return {
            "product": "Memtwo",
            "version": __version__,
            "invariant_dimensions": list(INVARIANT_DIMENSIONS_META.values()),
            "perturbation_labels": PERTURBATION_LABELS_ZH,
            "preset_build_configs": _load_presets(),
            "settings": settings_store.to_public_dict(),
        }

    @app.get("/api/settings")
    def get_settings() -> Dict[str, Any]:
        return settings_store.to_public_dict()

    @app.post("/api/settings")
    def save_settings(req: ApiSettingsModel) -> Dict[str, Any]:
        settings_store.save(req)
        return {"ok": True, "settings": settings_store.to_public_dict()}

    @app.post("/api/settings/test")
    def test_settings(req: ApiSettingsModel) -> Dict[str, Any]:
        current = settings_store.load()
        eff_key = req.api_key if (req.api_key and "****" not in req.api_key) else current.api_key
        mode = (req.adapter or "llm-agent").strip().lower()
        if mode == "pi":
            pi_bin = shutil.which(req.pi_bin) if req.pi_bin else (shutil.which("pi.cmd") or shutil.which("pi"))
            if not pi_bin:
                return {"ok": False, "message": "未检测到 `pi` 命令，请改用 `Native LLM Agent` 直连模式或安装 pi-coding-agent。"}
            if req.provider != "ollama" and not eff_key:
                return {"ok": False, "message": f"已检测到 Pi ({pi_bin})，但尚未填写 {req.provider} API Key。"}
            return {"ok": True, "message": f"Pi CLI 就绪 ({pi_bin})，模型: {req.provider} / {req.model}。"}

        # Native LLM Agent live ping
        if req.provider != "ollama" and not eff_key:
            return {"ok": False, "message": f"请填写 {req.provider} 的 API Key。"}
        try:
            test_adapter = NativeLLMAdapter(
                provider=req.provider,
                model=req.model,
                api_key=eff_key,
                base_url=req.base_url,
                timeout_seconds=25.0,
            )
            with httpx.Client(timeout=20.0) as client:
                if test_adapter.provider == "anthropic":
                    url = f"{test_adapter.base_url}/v1/messages" if not test_adapter.base_url.endswith("/v1") else f"{test_adapter.base_url}/messages"
                    r = client.post(
                        url,
                        headers={"x-api-key": eff_key, "anthropic-version": "2023-06-01"},
                        json={"model": req.model, "max_tokens": 12, "messages": [{"role": "user", "content": "ping"}]},
                    )
                    r.raise_for_status()
                elif test_adapter.provider == "google":
                    url = f"{test_adapter.base_url}/v1beta/models/{req.model}:generateContent?key={eff_key}"
                    r = client.post(url, json={"contents": [{"role": "user", "parts": [{"text": "ping"}]}]})
                    r.raise_for_status()
                else:
                    url = f"{test_adapter.base_url}/chat/completions" if not test_adapter.base_url.endswith("/chat/completions") else test_adapter.base_url
                    headers = {"Authorization": f"Bearer {eff_key}"} if eff_key else {}
                    r = client.post(
                        url,
                        headers=headers,
                        json={"model": req.model, "max_tokens": 12, "messages": [{"role": "user", "content": "ping"}]},
                    )
                    r.raise_for_status()
            return {"ok": True, "message": f"Native LLM 直连成功 ({req.provider} / {req.model}，单会话提示词上限 {req.max_prompt_context_tokens} tok)。"}
        except Exception as exc:
            return {"ok": False, "message": f"连接测试失败: {exc}"}

    @app.post("/api/upload-source")
    async def upload_source(file: UploadFile = File(...)) -> Dict[str, Any]:
        fname = file.filename or "upload.zip"
        if not fname.lower().endswith(".zip"):
            raise HTTPException(status_code=400, detail="仅支持上传 .zip 源码包。")
        uploads_dir.mkdir(parents=True, exist_ok=True)
        stem = Path(fname).stem[:36]
        uid = uuid.uuid4().hex[:6]
        tmp_zip = uploads_dir / f"{stem}_{uid}.zip"
        dest_dir = uploads_dir / f"{stem}_{uid}"
        content = await file.read()
        tmp_zip.write_bytes(content)
        try:
            repo_path, sha, fcount = await asyncio.to_thread(_safe_extract_zip_and_commit, tmp_zip, dest_dir)
        finally:
            if tmp_zip.exists():
                tmp_zip.unlink()
        return {"ok": True, "repo_path": repo_path, "git_commit": sha, "file_count": fcount}

    @app.get("/api/scans")
    def list_scans() -> Dict[str, Any]:
        store = _open_store()
        try:
            verdict_map = store.get_verdict_counts_all_scans()
            out = []
            for sc in store.list_scans():
                vc = verdict_map.get(
                    sc.scan_id,
                    {"supported_risk": 0, "to_be_confirmed": 0, "excluded_on_path": 0},
                )
                out.append(
                    {
                        **sc.model_dump(mode="json"),
                        "worker_active": bg_mgr.is_running(sc.scan_id),
                        "verdict_counts": vc,
                    }
                )
            return {"scans": out}
        finally:
            store.close()

    @app.get("/api/overview")
    def get_scans_overview() -> Response:
        """Aggregated telemetry across all scans using pure SQLite aggregates + coherent response caching."""
        store = _open_store()
        try:
            scans = store.list_scans()
            cache_key = tuple(
                (sc.scan_id, sc.updated_at, sc.status.value, bg_mgr.is_running(sc.scan_id), bg_mgr.get_error(sc.scan_id))
                for sc in scans
            )
            with _cache_lock:
                if _overview_cache["key"] == cache_key and _overview_cache["body"] is not None:
                    return Response(content=_overview_cache["body"], media_type="application/json")
            agg = store.get_overview_aggregates()
            verdict_map = agg["verdict_map"]
            fu_counts = agg["fu_counts"]
            ctr_counts = agg["ctr_counts"]
            chal_counts = agg["chal_counts"]

            totals = {
                "scans_total": len(scans),
                "scans_running": 0,
                "scans_completed": 0,
                "scans_paused": 0,
                "scans_failed_or_budget": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "cache_tracked_prompt_tokens": 0,
                "model_calls": 0,
                "lines_read": 0,
                "files_read": 0,
                "worker_wall_seconds": 0.0,
                "elapsed_wall_seconds": 0.0,
                "tasks_total": 0,
                "tasks_completed": 0,
                "tasks_running": 0,
                "tasks_pending": 0,
                "tasks_failed": 0,
                "focus_units_total": 0,
                "contracts_total": 0,
                "challenges_total": 0,
                "supported_risk": 0,
                "to_be_confirmed": 0,
                "excluded_on_path": 0,
                "pivot_tasks": 0,
                "pivot_tokens": 0,
            }
            role_order = ["SCOUT", "BUILDER", "FALSIFIER", "REFINER", "ARBITER", "REPORTER"]
            role_totals: Dict[str, Dict[str, Any]] = {
                r: {
                    "role": r,
                    "tasks_total": 0,
                    "tasks_completed": 0,
                    "tasks_failed": 0,
                    "model_calls": 0,
                    "total_tokens": 0,
                    "cached_prompt_tokens": 0,
                    "cache_tracked_prompt_tokens": 0,
                    "lines_read": 0,
                    "wall_seconds": 0.0,
                }
                for r in role_order
            }

            per_scan_tasks: Dict[str, Dict[str, int]] = {}
            for tr in agg["task_rows"]:
                sid = tr["scan_id"]
                cnt = int(tr["cnt"] or 0)
                st = tr["status"]
                tt = tr["task_type"]
                rkey = tr["role"] if tr["role"] in role_totals else "BUILDER"
                rb = role_totals[rkey]
                rb["tasks_total"] += cnt
                if st == TaskStatus.COMPLETED.value:
                    rb["tasks_completed"] += cnt
                elif st == TaskStatus.FAILED.value:
                    rb["tasks_failed"] += cnt
                rb["model_calls"] += int(tr["model_calls"] or 0)
                rb["total_tokens"] += int(tr["total_tokens"] or 0)
                rb["cached_prompt_tokens"] += int(tr.get("cached_prompt_tokens", 0) or 0)
                rb["cache_tracked_prompt_tokens"] += int(tr.get("cache_tracked_prompt_tokens", 0) or 0)
                rb["lines_read"] += int(tr["lines_read"] or 0)
                rb["wall_seconds"] += float(tr["wall_seconds"] or 0.0)

                ps = per_scan_tasks.setdefault(
                    sid,
                    {"total": 0, "done": 0, "run": 0, "pend": 0, "fail": 0, "b_tot": 0, "b_done": 0, "p1_cnt": 0, "p1_tok": 0},
                )
                ps["total"] += cnt
                if st == TaskStatus.COMPLETED.value:
                    ps["done"] += cnt
                elif st == TaskStatus.RUNNING.value:
                    ps["run"] += cnt
                elif st == TaskStatus.PENDING.value:
                    ps["pend"] += cnt
                elif st == TaskStatus.FAILED.value:
                    ps["fail"] += cnt
                if tt == TaskType.BUILD_CONTRACTS.value:
                    ps["b_tot"] += cnt
                    if st == TaskStatus.COMPLETED.value:
                        ps["b_done"] += cnt
                ps["p1_cnt"] += int(tr["p1_cnt"] or 0)
                ps["p1_tok"] += int(tr["p1_tok"] or 0)

            def _parse_iso(ts: str) -> Optional[datetime]:
                if not ts:
                    return None
                try:
                    return datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except Exception:
                    return None

            scan_rows: List[Dict[str, Any]] = []
            for sc in scans:
                sid = sc.scan_id
                active = bg_mgr.is_running(sid)
                st = sc.status.value
                if active:
                    totals["scans_running"] += 1
                elif st == "completed":
                    totals["scans_completed"] += 1
                elif st == "paused" or st == "running":
                    totals["scans_paused"] += 1
                else:
                    totals["scans_failed_or_budget"] += 1

                vc = verdict_map.get(sid, {"supported_risk": 0, "to_be_confirmed": 0, "excluded_on_path": 0})
                supp = vc["supported_risk"]
                tbc = vc["to_be_confirmed"]
                excl = vc["excluded_on_path"]
                ps = per_scan_tasks.get(
                    sid,
                    {"total": 0, "done": 0, "run": 0, "pend": 0, "fail": 0, "b_tot": 0, "b_done": 0, "p1_cnt": 0, "p1_tok": 0},
                )
                fu_n = fu_counts.get(sid, 0)
                ctr_n = ctr_counts.get(sid, 0)
                chal_n = chal_counts.get(sid, 0)

                worker_wall = round(float(sc.usage.wall_seconds or 0.0), 2)
                max_w = max(1, int(getattr(sc.budget, "max_workers", 1) or 1))
                recorded_elapsed = float(getattr(sc, "elapsed_wall_seconds", 0.0) or 0.0)
                if recorded_elapsed > 0.0:
                    est_clock = round(recorded_elapsed, 2)
                else:
                    dt_start = _parse_iso(sc.created_at)
                    dt_end = _parse_iso(sc.updated_at)
                    span_sec = (dt_end - dt_start).total_seconds() if (dt_start and dt_end and dt_end >= dt_start) else 0.0
                    est_clock = round(min(span_sec, worker_wall) if span_sec > 0 else (worker_wall / max_w), 2)
                    if worker_wall > 0 and max_w > 1 and est_clock > (worker_wall / max_w) * 2.5:
                        est_clock = round(worker_wall / max_w, 2)

                totals["prompt_tokens"] += sc.usage.prompt_tokens
                totals["completion_tokens"] += sc.usage.completion_tokens
                totals["total_tokens"] += sc.usage.total_tokens
                totals["cached_prompt_tokens"] += sc.usage.cached_prompt_tokens
                totals["cache_tracked_prompt_tokens"] += sc.usage.cache_tracked_prompt_tokens
                totals["model_calls"] += sc.usage.model_calls
                totals["lines_read"] += sc.usage.lines_read
                totals["files_read"] += sc.usage.files_read
                totals["worker_wall_seconds"] += worker_wall
                totals["elapsed_wall_seconds"] += est_clock
                totals["tasks_total"] += ps["total"]
                totals["tasks_completed"] += ps["done"]
                totals["tasks_running"] += ps["run"]
                totals["tasks_pending"] += ps["pend"]
                totals["tasks_failed"] += ps["fail"]
                totals["focus_units_total"] += fu_n
                totals["contracts_total"] += ctr_n
                totals["challenges_total"] += chal_n
                totals["supported_risk"] += supp
                totals["to_be_confirmed"] += tbc
                totals["excluded_on_path"] += excl
                totals["pivot_tasks"] += ps["p1_cnt"]
                totals["pivot_tokens"] += ps["p1_tok"]

                scan_rows.append(
                    {
                        "scan_id": sid,
                        "repo_id": sc.repo_id,
                        "build_config_id": sc.build_config_id,
                        "git_commit": sc.git_commit[:10],
                        "status": st,
                        "stop_reason": sc.stop_reason.value,
                        "worker_active": active,
                        "worker_error": bg_mgr.get_error(sid),
                        "max_workers": max_w,
                        "prompt_context_cap": sc.budget.max_prompt_context_tokens,
                        "peak_prompt_tokens": sc.usage.peak_prompt_tokens,
                        "prompt_tokens": sc.usage.prompt_tokens,
                        "completion_tokens": sc.usage.completion_tokens,
                        "total_tokens": sc.usage.total_tokens,
                        "model_calls": sc.usage.model_calls,
                        "lines_read": sc.usage.lines_read,
                        "files_read": sc.usage.files_read,
                        "worker_wall_seconds": worker_wall,
                        "elapsed_wall_seconds": est_clock,
                        "tasks_total": ps["total"],
                        "tasks_completed": ps["done"],
                        "tasks_running": ps["run"],
                        "tasks_pending": ps["pend"],
                        "tasks_failed": ps["fail"],
                        "builder_completed": ps["b_done"],
                        "builder_total": ps["b_tot"],
                        "focus_units_count": fu_n,
                        "contracts_count": ctr_n,
                        "challenges_count": chal_n,
                        "pivot_tasks": ps["p1_cnt"],
                        "pivot_tokens": ps["p1_tok"],
                        "verdict_counts": {
                            "supported_risk": supp,
                            "to_be_confirmed": tbc,
                            "excluded_on_path": excl,
                        },
                        "created_at": sc.created_at,
                        "updated_at": sc.updated_at,
                    }
                )

            totals["worker_wall_seconds"] = round(totals["worker_wall_seconds"], 2)
            totals["elapsed_wall_seconds"] = round(totals["elapsed_wall_seconds"], 2)
            totals["cache_hit_rate"] = (
                round(100.0 * totals["cached_prompt_tokens"] / totals["cache_tracked_prompt_tokens"], 1)
                if totals["cache_tracked_prompt_tokens"] > 0
                else None
            )
            for rb in role_totals.values():
                rb["wall_seconds"] = round(rb["wall_seconds"], 2)
                rb["cache_hit_rate"] = (
                    round(100.0 * rb["cached_prompt_tokens"] / rb["cache_tracked_prompt_tokens"], 1)
                    if rb["cache_tracked_prompt_tokens"] > 0
                    else None
                )

            payload_bytes = json.dumps(
                {
                    "totals": totals,
                    "roles": [role_totals[r] for r in role_order],
                    "scans": scan_rows,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            with _cache_lock:
                _overview_cache["key"] = cache_key
                _overview_cache["body"] = payload_bytes
            return Response(content=payload_bytes, media_type="application/json")
        finally:
            store.close()

    @app.post("/api/scans")
    def create_scan_api(req: CreateScanRequest) -> Dict[str, Any]:
        saved_cfg = settings_store.load()
        budget = req.budget.model_copy(deep=True)
        if budget.max_prompt_context_tokens <= 0:
            budget.max_prompt_context_tokens = saved_cfg.max_prompt_context_tokens
        if budget.max_session_context_tokens <= 0:
            budget.max_session_context_tokens = saved_cfg.max_session_context_tokens

        adapter = _make_adapter(settings_store, req.adapter, req.provider, req.model, req.base_url)
        scope = ScanScope(include_prefixes=req.include_prefixes) if req.include_prefixes else ScanScope()

        store = _open_store()
        try:
            orch = MemtwoOrchestrator(store=store, adapter=adapter, transcript_dir=transcript_dir)
            try:
                scan = orch.create_scan(
                    repo_path=req.repo_path,
                    commit_ref=req.commit_ref,
                    build_config=req.build_config,
                    scope=scope,
                    budget=budget,
                    scan_id=req.scan_id,
                    invariant_focus=normalize_invariant_focus(req.invariant_focus),
                )
            except DuplicateScanError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except SnapshotAccessError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            store.close()

        bg_mgr.launch(
            scan_id=scan.scan_id,
            adapter=adapter,
            max_tasks=req.max_tasks,
            step_delay_ms=req.step_delay_ms,
            run_sync=req.run_sync,
        )
        _invalidate_caches(scan.scan_id)
        return {"ok": True, "scan_id": scan.scan_id, "git_commit": scan.git_commit}

    @app.get("/api/scans/{scan_id}")
    def get_scan_detail(scan_id: str) -> Response:
        store = _open_store()
        try:
            scan = store.get_scan(scan_id)
            if not scan:
                raise HTTPException(status_code=404, detail=f"Scan {scan_id!r} not found.")
            active = bg_mgr.is_running(scan_id)
            werr = bg_mgr.get_error(scan_id)
            cache_key = (scan.updated_at, scan.status.value, active, werr)
            with _cache_lock:
                hit = _detail_cache.get(scan_id)
                if hit and hit["key"] == cache_key:
                    return Response(content=hit["body"], media_type="application/json")
            # Load every scan table ONCE and share across report + workflow telemetry (skipping 40k-row evidences table!)
            preloaded = {
                "scan": scan,
                "axioms": store.get_axioms(scan_id),
                "wiki_cards": store.get_wiki_cards(scan_id),
                "focus_units": store.get_focus_units(scan_id),
                "contracts": store.get_contracts(scan_id),
                "challenges": store.get_challenges(scan_id),
                "findings": store.get_findings(scan_id),
                "tasks_light": store.get_tasks_light(scan_id),
            }
            rep = build_report_data(
                store,
                scan_id,
                include_evidences=False,
                include_contracts=False,
                preloaded=preloaded,
            )
            pub_settings = settings_store.to_public_dict()
            wf = _build_workflow_telemetry(store, scan_id, pub_settings, preloaded=preloaded)
            compact_tasks = [
                {
                    "task_id": t["task_id"],
                    "role": t["role"],
                    "status": t["status"],
                    "attempt_count": int(t["attempt_count"]),
                }
                for t in preloaded["tasks_light"]
            ]
            body_bytes = json.dumps(
                {
                    **rep,
                    "worker_active": active,
                    "worker_error": werr,
                    "tasks": compact_tasks,
                    "workflow": wf,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            with _cache_lock:
                if len(_detail_cache) >= 8 and scan_id not in _detail_cache:
                    _detail_cache.pop(next(iter(_detail_cache)))
                _detail_cache[scan_id] = {"key": cache_key, "body": body_bytes}
            return Response(content=body_bytes, media_type="application/json")
        finally:
            store.close()

    @app.delete("/api/scans/{scan_id}")
    def delete_scan_api(scan_id: str) -> Dict[str, Any]:
        if bg_mgr.is_running(scan_id):
            bg_mgr.request_pause(scan_id)
        store = _open_store()
        try:
            ok = store.delete_scan(scan_id)
            if not ok:
                raise HTTPException(status_code=404, detail="Scan not found.")
            _invalidate_caches(scan_id)
            return {"ok": True, "deleted": scan_id}
        finally:
            store.close()

    @app.post("/api/scans/{scan_id}/pause")
    def pause_scan_api(scan_id: str) -> Dict[str, Any]:
        signaled = bg_mgr.request_pause(scan_id)
        _invalidate_caches(scan_id)
        return {"ok": True, "signaled": signaled}

    @app.post("/api/scans/{scan_id}/resume")
    def resume_scan_api(scan_id: str, req: ResumeScanRequest) -> Dict[str, Any]:
        store = _open_store()
        try:
            scan = store.get_scan(scan_id)
            if not scan:
                raise HTTPException(status_code=404, detail="Scan not found.")
            saved_provider = (scan.adapter_provider or "").strip()
            saved_model = (scan.adapter_model or "").strip()
            saved_base_url = sanitize_base_url(scan.adapter_base_url)
            provider_override = req.provider.strip() if isinstance(req.provider, str) and req.provider.strip() else None
            model_override = req.model.strip() if isinstance(req.model, str) and req.model.strip() else None
            base_url_override = req.base_url.strip() if isinstance(req.base_url, str) and req.base_url.strip() else None
            provider_changed = bool(
                provider_override and saved_provider and provider_override.lower() != saved_provider.lower()
            )
            eff_provider = provider_override or saved_provider or None
            eff_model = model_override or saved_model or None
            eff_base_url = (
                base_url_override
                if base_url_override is not None
                else (None if provider_changed else (saved_base_url or None))
            )
            adapter = _make_adapter(
                settings_store,
                req.adapter or scan.adapter_name,
                provider=eff_provider,
                model=eff_model,
                base_url=eff_base_url,
            )
        finally:
            store.close()
        bg_mgr.launch(
            scan_id=scan_id,
            adapter=adapter,
            max_tasks=req.max_tasks,
            step_delay_ms=req.step_delay_ms,
            run_sync=req.run_sync,
        )
        _invalidate_caches(scan_id)
        return {
            "ok": True,
            "scan_id": scan_id,
            "adapter": adapter.name,
            "provider": str(getattr(adapter, "provider", "") or ""),
            "model": str(getattr(adapter, "model", "") or ""),
            "base_url": sanitize_base_url(getattr(adapter, "base_url", "") or ""),
        }

    @app.get("/api/scans/{scan_id}/source")
    def get_pinned_source(
        scan_id: str,
        file_path: str = Query(...),
        start_line: int = Query(1),
        end_line: int = Query(30),
        context: int = Query(12),
    ) -> Dict[str, Any]:
        store = _open_store()
        try:
            scan = store.get_scan(scan_id)
            if not scan:
                raise HTTPException(status_code=404, detail="Scan not found.")
        finally:
            store.close()

        try:
            reader = SnapshotReader(scan.repo_path, commit_ref=scan.git_commit, scope=scan.scope)
            all_lines = reader.get_file_lines(file_path)
            total = len(all_lines)
            hl_s = max(1, min(total or 1, start_line))
            hl_e = max(hl_s, min(total or 1, end_line))
            win_s = max(1, hl_s - max(0, context))
            win_e = min(total, hl_e + max(0, context)) if total > 0 else 1
            norm, s, e, selected = reader.read_lines(file_path, win_s, win_e)
        except SnapshotAccessError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "file_path": norm,
            "git_commit": scan.git_commit,
            "total_lines": total,
            "window_start": s,
            "window_end": e,
            "highlight_start": hl_s,
            "highlight_end": hl_e,
            "lines": [
                {"line": ln, "text": txt, "highlighted": hl_s <= ln <= hl_e}
                for ln, txt in enumerate(selected, start=s)
            ],
        }

    @app.get("/api/scans/{scan_id}/tasks/{task_id}/session")
    def get_task_session(scan_id: str, task_id: str) -> Dict[str, Any]:
        store = _open_store()
        try:
            tasks = {t.task_id: t for t in store.get_tasks(scan_id)}
            t = tasks.get(task_id)
            if not t:
                raise HTTPException(status_code=404, detail="Task not found.")
            ev_map = store.get_evidences(scan_id)
            produced_evs = [ev_map[aid].model_dump(mode="json") for aid in t.artifact_ids if aid in ev_map]
            events: List[Any] = []
            if t.transcript_path and Path(t.transcript_path).exists():
                for ln in Path(t.transcript_path).read_text(encoding="utf-8", errors="replace").splitlines()[-25:]:
                    try:
                        events.append(json.loads(ln))
                    except Exception:
                        events.append({"raw": ln[:200]})
            return {
                "task": t.model_dump(mode="json"),
                "produced_evidences": produced_evs,
                "transcript_events": events,
            }
        finally:
            store.close()

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/human-review")
    def update_human_review(scan_id: str, finding_id: str, req: HumanReviewUpdateRequest) -> Dict[str, Any]:
        store = _open_store()
        try:
            findings = {f.finding_id: f for f in store.get_findings(scan_id)}
            f = findings.get(finding_id)
            if not f:
                raise HTTPException(status_code=404, detail="Finding not found.")
            f.human_review = HumanReviewRecord(
                status=req.status,
                reviewer=req.reviewer.strip() or "memory-auditor",
                note=req.note.strip(),
                reviewed_at=utc_now_iso(),
            )
            store.save_entities_batch(findings=[f])
            _invalidate_caches(scan_id)
            return {"ok": True, "finding_id": finding_id, "human_review": f.human_review.model_dump(mode="json")}
        finally:
            store.close()

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/followup")
    def run_finding_followup(scan_id: str, finding_id: str, req: FindingFollowupRequest) -> Dict[str, Any]:
        store = _open_store()
        try:
            scan = store.get_scan(scan_id)
            if not scan:
                raise HTTPException(status_code=404, detail="Scan not found.")
            adapter = _make_adapter(settings_store, req.adapter or scan.adapter_name)
            orch = MemtwoOrchestrator(store=store, adapter=adapter, transcript_dir=transcript_dir)

            if req.fork_new_scan:
                new_bcfg = scan.build_config.model_copy(deep=True)
                new_bcfg.defines.update(req.updated_defines)
                new_bcfg.unknown_conditions = [u for u in new_bcfg.unknown_conditions if u not in req.updated_defines]
                new_bcfg.config_id = f"{scan.build_config_id}_hitl_{uuid.uuid4().hex[:4]}"
                forked = orch.create_scan(
                    repo_path=scan.repo_path,
                    commit_ref=scan.git_commit,
                    build_config=new_bcfg,
                    scope=scan.scope,
                    budget=scan.budget,
                    invariant_focus=scan.invariant_focus,
                )
                target_sid = forked.scan_id
            else:
                orch.schedule_hitl_reverify(
                    scan_id=scan_id,
                    finding_id=finding_id,
                    question=req.question,
                    updated_defines=req.updated_defines,
                )
                target_sid = scan_id
        finally:
            store.close()

        bg_mgr.launch(scan_id=target_sid, adapter=adapter, run_sync=req.run_sync)
        _invalidate_caches(target_sid)
        return {"ok": True, "forked": req.fork_new_scan, "scan_id": target_sid}

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/generate-report")
    def generate_finding_report(scan_id: str, finding_id: str, req: GenerateReportRequest) -> Dict[str, Any]:
        store = _open_store()
        try:
            scan = store.get_scan(scan_id)
            if not scan:
                raise HTTPException(status_code=404, detail="Scan not found.")
            adapter = _make_adapter(settings_store, req.adapter or scan.adapter_name)
            orch = MemtwoOrchestrator(store=store, adapter=adapter, transcript_dir=transcript_dir)
            t = orch.schedule_report_generation(scan_id=scan_id, finding_id=finding_id, force=req.force)
        finally:
            store.close()

        bg_mgr.launch(scan_id=scan_id, adapter=adapter, run_sync=True)
        _invalidate_caches(scan_id)
        return {"ok": True, "task_id": t.task_id}

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/translate-report")
    def translate_single_report(scan_id: str, finding_id: str, req: TranslateReportRequest) -> Dict[str, Any]:
        cfg = settings_store.load()
        store = _open_store()
        try:
            findings = {f.finding_id: f for f in store.get_findings(scan_id)}
            f = findings.get(finding_id)
            if not f or not f.vuln_report:
                raise HTTPException(status_code=404, detail="Finding report not found.")
            if f.vuln_report.has_chinese and not req.force:
                return {"ok": True, "skipped": True}
            try:
                f.vuln_report = translate_vuln_report(
                    draft=f.vuln_report,
                    provider=req.provider or cfg.provider,
                    model=req.model or cfg.model,
                    api_key=cfg.api_key,
                    base_url=req.base_url or cfg.base_url,
                    timeout_seconds=req.timeout_seconds,
                )
            except TranslationError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            store.save_entities_batch(findings=[f])
            _invalidate_caches(scan_id)
            return {"ok": True, "finding_id": finding_id}
        finally:
            store.close()

    @app.post("/api/scans/{scan_id}/translate-reports")
    def translate_all_reports(scan_id: str, req: TranslateReportRequest) -> Dict[str, Any]:
        cfg = settings_store.load()
        store = _open_store()
        try:
            all_f = store.get_findings(scan_id)
            translated = 0
            skipped = 0
            failed = []
            updated = []
            for f in all_f:
                if not f.vuln_report:
                    continue
                if f.vuln_report.has_chinese and not req.force:
                    skipped += 1
                    continue
                try:
                    f.vuln_report = translate_vuln_report(
                        draft=f.vuln_report,
                        provider=req.provider or cfg.provider,
                        model=req.model or cfg.model,
                        api_key=cfg.api_key,
                        base_url=req.base_url or cfg.base_url,
                        timeout_seconds=req.timeout_seconds,
                    )
                    updated.append(f)
                    translated += 1
                except TranslationError as exc:
                    failed.append({"finding_id": f.finding_id, "error": str(exc)})
            if updated:
                store.save_entities_batch(findings=updated)
                _invalidate_caches(scan_id)
            return {"ok": True, "translated": translated, "skipped": skipped, "failed": failed}
        finally:
            store.close()

    @app.get("/api/scans/{scan_id}/export/json")
    def export_json(scan_id: str) -> Response:
        store = _open_store()
        try:
            rep = build_report_data(store, scan_id)
            raw = json.dumps(rep, ensure_ascii=False, indent=2)
            return Response(
                content=raw,
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}_memtwo_report.json"'},
            )
        finally:
            store.close()

    @app.get("/api/scans/{scan_id}/export/markdown")
    def export_markdown(scan_id: str) -> PlainTextResponse:
        store = _open_store()
        try:
            rep = build_report_data(store, scan_id)
            md = render_markdown_report(rep)
            return PlainTextResponse(
                content=md,
                headers={"Content-Disposition": f'attachment; filename="{scan_id}_memtwo_report.md"'},
            )
        finally:
            store.close()

    return app
