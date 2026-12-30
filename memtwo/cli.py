"""Command-line interface for Memtwo (`scan`, `resume`, `report`, `translate-report`, `serve`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import click
import uvicorn
import yaml

from memtwo.adapters import AgentAdapter, NativeLLMAdapter, PiAgentAdapter
from memtwo.models import BudgetSpec, BuildConfigSpec, ScanScope
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.report_i18n import translate_vuln_report
from memtwo.reporting import build_report_data, render_markdown_report
from memtwo.storage import DuplicateScanError, SQLiteStore
from memtwo.web.server import ApiSettingsStore, create_app


def _load_build_config(config_path: Optional[str], config_id: Optional[str]) -> BuildConfigSpec:
    if not config_path:
        return BuildConfigSpec(config_id=config_id or "default")
    p = Path(config_path)
    raw = p.read_text(encoding="utf-8")
    data = yaml.safe_load(raw) if p.suffix.lower() in {".yml", ".yaml"} else json.loads(raw)
    spec = BuildConfigSpec.model_validate(data)
    if config_id:
        spec.config_id = config_id
    return spec


def _create_cli_adapter(
    adapter_name: str,
    db_path: str,
    provider: Optional[str] = None,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    pi_bin: Optional[str] = None,
    pi_mode: str = "rpc",
) -> AgentAdapter:
    settings = ApiSettingsStore(Path(db_path).resolve().parent / "api_settings.json").load()
    norm = adapter_name.lower().strip()
    if norm in {"llm-agent", "llm", "native"}:
        return NativeLLMAdapter(
            provider=provider or settings.provider,
            model=model or settings.model,
            api_key=api_key or settings.api_key,
            base_url=base_url or settings.base_url,
        )
    if norm == "pi":
        cmd = pi_bin.split() if pi_bin else (settings.pi_bin.split() if settings.pi_bin else None)
        return PiAgentAdapter(
            pi_command=cmd,
            provider=provider or settings.provider,
            model=model or settings.model,
            mode=pi_mode,
        )
    raise click.BadParameter(f"Unknown adapter {adapter_name!r}. Choose from: llm-agent, pi.")


@click.group()
def main() -> None:
    """Memtwo: Assume-Guarantee & CEGAR Multi-Agent Memory Safety Platform."""


@main.command("scan")
@click.option("--repo", required=True, type=click.Path(exists=True), help="Path to local Git repository.")
@click.option("--commit", default="HEAD", show_default=True, help="Pinned Git commit ref or SHA.")
@click.option("--db", default=".memtwo/memtwo.db", show_default=True, help="SQLite database path.")
@click.option("--build-config", "build_config_path", default=None, type=click.Path(exists=True))
@click.option("--config-id", default=None)
@click.option("--scan-id", default=None)
@click.option(
    "--adapter",
    default="llm-agent",
    show_default=True,
    type=click.Choice(["llm-agent", "pi"], case_sensitive=False),
)
@click.option("--provider", default=None, help="LLM provider (`openai`, `anthropic`, `google`, `deepseek`, `ollama`).")
@click.option("--model", default=None, help="Model name (e.g. `gpt-4.1`, `claude-sonnet-4-5`).")
@click.option("--api-key", default=None, help="Optional API key override.")
@click.option("--base-url", default=None, help="Optional custom API base URL.")
@click.option("--pi-bin", default=None)
@click.option("--max-prompt-tokens", default=4500, show_default=True, type=int, help="Per-agent prompt context token cap.")
@click.option("--read-window-lines", default=90, show_default=True, type=int, help="Max lines returned per tool read call.")
@click.option("--max-focus-units", default=10, show_default=True, type=int)
@click.option("--max-lines", default=50000, show_default=True, type=int)
@click.option("--max-calls", default=200, show_default=True, type=int)
@click.option("--max-tokens", default=800000, show_default=True, type=int)
@click.option("--max-tasks", default=None, type=int, help="Optional step limit for staged pause/resume.")
@click.option("--include-prefix", multiple=True)
@click.option(
    "--dimension",
    "dimensions",
    multiple=True,
    help="Focus dimensions: all, bounds, lifetime, state_atomicity, type_aliasing.",
)
@click.option("--transcript-dir", default=".memtwo/transcripts", show_default=True)
@click.option("--json-out", default=None)
@click.option("--md-out", default=None)
def scan_cmd(
    repo: str,
    commit: str,
    db: str,
    build_config_path: Optional[str],
    config_id: Optional[str],
    scan_id: Optional[str],
    adapter: str,
    provider: Optional[str],
    model: Optional[str],
    api_key: Optional[str],
    base_url: Optional[str],
    pi_bin: Optional[str],
    max_prompt_tokens: int,
    read_window_lines: int,
    max_focus_units: int,
    max_lines: int,
    max_calls: int,
    max_tokens: int,
    max_tasks: Optional[int],
    include_prefix: tuple[str, ...],
    dimensions: tuple[str, ...],
    transcript_dir: str,
    json_out: Optional[str],
    md_out: Optional[str],
) -> None:
    """Run an Assume-Guarantee & CEGAR memory-safety audit on a pinned Git commit."""
    bcfg = _load_build_config(build_config_path, config_id)
    budget = BudgetSpec(
        max_lines_read=max_lines,
        max_model_calls=max_calls,
        max_tokens=max_tokens,
        max_prompt_context_tokens=max_prompt_tokens,
        tool_read_window_lines=read_window_lines,
        max_focus_units=max_focus_units,
    )
    scope = ScanScope(include_prefixes=list(include_prefix)) if include_prefix else ScanScope()
    rt_adapter = _create_cli_adapter(adapter, db, provider, model, api_key, base_url, pi_bin)

    store = SQLiteStore(db)
    try:
        orch = MemtwoOrchestrator(store=store, adapter=rt_adapter, transcript_dir=transcript_dir)
        try:
            scan = orch.create_scan(
                repo_path=repo,
                commit_ref=commit,
                build_config=bcfg,
                scope=scope,
                budget=budget,
                scan_id=scan_id,
                invariant_focus=list(dimensions) if dimensions else ["all"],
            )
        except DuplicateScanError as exc:
            raise click.ClickException(
                f"Scan ID `{exc.scan_id}` already exists in `{db}`. "
                f"Use a different `--scan-id` for a new scan, or run `memtwo resume --db {db} --scan-id {exc.scan_id}` to resume the existing scan."
            ) from exc
        click.echo(
            f"[Memtwo] Created scan `{scan.scan_id}` @ `{scan.git_commit[:12]}` "
            f"(adapter=`{rt_adapter.name}`, prompt_cap={budget.max_prompt_context_tokens} tok)"
        )
        done = orch.run(scan.scan_id, max_tasks=max_tasks)
        rep = build_report_data(store, done.scan_id)
        vb = rep["overview"]["verdict_breakdown"]
        click.echo(
            f"[Memtwo] Finished `{done.scan_id}` status=`{done.status.value}` — "
            f"Confirmed={vb['supported_risk']}, TBC={vb['to_be_confirmed']}, Safe={vb['excluded_on_path']} "
            f"(avg_prompt={rep['overview']['avg_prompt_context_tokens']} tok, max_prompt={rep['overview']['max_prompt_context_tokens_used']} tok)"
        )
        if json_out:
            jp = Path(json_out)
            jp.parent.mkdir(parents=True, exist_ok=True)
            jp.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
            click.echo(f"[Memtwo] Exported JSON -> {jp}")
        if md_out:
            mp = Path(md_out)
            mp.parent.mkdir(parents=True, exist_ok=True)
            mp.write_text(render_markdown_report(rep), encoding="utf-8")
            click.echo(f"[Memtwo] Exported Markdown -> {mp}")
    finally:
        store.close()


@main.command("resume")
@click.option("--db", default=".memtwo/memtwo.db", show_default=True)
@click.option("--scan-id", default=None)
@click.option("--adapter", default=None, type=click.Choice(["llm-agent", "pi"], case_sensitive=False))
@click.option("--max-tasks", default=None, type=int)
@click.option("--transcript-dir", default=".memtwo/transcripts", show_default=True)
def resume_cmd(db: str, scan_id: Optional[str], adapter: Optional[str], max_tasks: Optional[int], transcript_dir: str) -> None:
    """Resume a paused or interrupted Memtwo scan from SQLite."""
    store = SQLiteStore(db)
    try:
        scan = store.get_scan(scan_id)
        if not scan:
            raise click.ClickException(f"No scan found in {db}")
        rt_adapter = _create_cli_adapter(adapter or scan.adapter_name, db)
        orch = MemtwoOrchestrator(store=store, adapter=rt_adapter, transcript_dir=transcript_dir)
        done = orch.run(scan.scan_id, max_tasks=max_tasks)
        click.echo(f"[Memtwo] Scan `{done.scan_id}` status=`{done.status.value}` stop_reason=`{done.stop_reason.value}`")
    finally:
        store.close()


@main.command("report")
@click.option("--db", default=".memtwo/memtwo.db", show_default=True)
@click.option("--scan-id", default=None)
@click.option("--json-out", default=None)
@click.option("--md-out", default=None)
def report_cmd(db: str, scan_id: Optional[str], json_out: Optional[str], md_out: Optional[str]) -> None:
    """Export standalone JSON or Markdown audit report from SQLite."""
    store = SQLiteStore(db)
    try:
        scan = store.get_scan(scan_id)
        if not scan:
            raise click.ClickException("Scan not found.")
        rep = build_report_data(store, scan.scan_id)
        if json_out:
            Path(json_out).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
            click.echo(f"[Memtwo] Wrote {json_out}")
        if md_out:
            Path(md_out).write_text(render_markdown_report(rep), encoding="utf-8")
            click.echo(f"[Memtwo] Wrote {md_out}")
        if not json_out and not md_out:
            click.echo(render_markdown_report(rep))
    finally:
        store.close()


@main.command("translate-report")
@click.option("--db", default=".memtwo/memtwo.db", show_default=True)
@click.option("--scan-id", required=True)
@click.option("--force", is_flag=True, default=False)
def translate_report_cmd(db: str, scan_id: str, force: bool) -> None:
    """Translate any English-only HackerOne reports in `scan_id` using saved API settings."""
    cfg = ApiSettingsStore(Path(db).resolve().parent / "api_settings.json").load()
    store = SQLiteStore(db)
    try:
        updated = []
        for f in store.get_findings(scan_id):
            if f.vuln_report and (force or not f.vuln_report.has_chinese):
                f.vuln_report = translate_vuln_report(
                    draft=f.vuln_report,
                    provider=cfg.provider,
                    model=cfg.model,
                    api_key=cfg.api_key,
                    base_url=cfg.base_url,
                )
                updated.append(f)
        if updated:
            store.save_entities_batch(findings=updated)
        click.echo(f"[Memtwo] Translated {len(updated)} report(s) for `{scan_id}`.")
    finally:
        store.close()


@main.command("serve")
@click.option("--db", default=".memtwo/memtwo.db", show_default=True)
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8766, show_default=True, type=int)
def serve_cmd(db: str, host: str, port: int) -> None:
    """Launch the Memtwo Web Workbench."""
    app = create_app(db_path=db)
    click.echo(f"[Memtwo] Starting Memory Safety AI Workbench -> http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")
