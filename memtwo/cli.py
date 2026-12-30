"""Command-line interface for Memtwo (`scan`, `resume`, `report`, `translate-report`, `serve`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import click
import uvicorn
import yaml

from memtwo import __version__
from memtwo.adapters import AgentAdapter, NativeLLMAdapter, PiAgentAdapter
from memtwo.models import BudgetSpec, BuildConfigSpec, ScanScope, sanitize_base_url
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
    settings_path = Path(db_path).resolve().parent / "api_settings.json"
    has_settings_file = settings_path.exists()
    settings_store = ApiSettingsStore(settings_path)
    settings = settings_store.load()
    norm = adapter_name.lower().strip()

    settings_provider = settings.provider if has_settings_file else ""
    settings_model = settings.model if has_settings_file else ""
    settings_base_url = settings.base_url if has_settings_file else ""
    settings_api_key = settings.api_key if has_settings_file else ""

    eff_provider = (provider or settings_provider or "").strip()
    same_provider_as_settings = bool(
        has_settings_file
        and (not eff_provider or eff_provider.lower() == (settings.provider or "").strip().lower())
    )
    eff_model = (model or (settings_model if same_provider_as_settings else "") or "").strip()
    eff_base_url = (
        base_url.strip()
        if (base_url is not None and base_url.strip())
        else (settings_base_url if same_provider_as_settings else "")
    )
    eff_api_key = (
        api_key
        if (api_key is not None and api_key != "")
        else (settings_api_key if same_provider_as_settings else "")
    )

    if norm in {"llm-agent", "llm", "native"}:
        return NativeLLMAdapter(
            provider=eff_provider,
            model=eff_model,
            api_key=eff_api_key,
            base_url=eff_base_url,
        )
    if norm == "pi":
        cmd = pi_bin.split() if pi_bin else (settings.pi_bin.split() if has_settings_file and settings.pi_bin else None)
        pi_env = settings_store.build_pi_env() if same_provider_as_settings else {}
        if eff_api_key:
            p = (eff_provider or "openai").lower()
            if p == "anthropic":
                pi_env["ANTHROPIC_API_KEY"] = eff_api_key
            elif p == "google":
                pi_env["GEMINI_API_KEY"] = eff_api_key
                pi_env["GOOGLE_API_KEY"] = eff_api_key
            elif p == "deepseek":
                pi_env["DEEPSEEK_API_KEY"] = eff_api_key
                pi_env["OPENAI_API_KEY"] = eff_api_key
            else:
                pi_env["OPENAI_API_KEY"] = eff_api_key
        if eff_base_url:
            clean_pi_url = eff_base_url.rstrip("/")
            pi_env["OPENAI_BASE_URL"] = clean_pi_url
            pi_env["ANTHROPIC_BASE_URL"] = clean_pi_url
        return PiAgentAdapter(
            pi_command=cmd,
            provider=eff_provider or None,
            model=eff_model or None,
            base_url=eff_base_url or None,
            mode=pi_mode,
            extra_env=pi_env,
        )
    raise click.BadParameter(f"Unknown adapter {adapter_name!r}. Choose from: llm-agent, pi.")


def _format_adapter_summary(rt_adapter: AgentAdapter) -> str:
    """Format effective runtime adapter config for display while hiding all secrets."""
    provider = str(getattr(rt_adapter, "provider", "") or "(default)").strip()
    model = str(getattr(rt_adapter, "model", "") or "(default)").strip()
    raw_url = str(getattr(rt_adapter, "base_url", "") or "").strip()
    safe_url = sanitize_base_url(raw_url) or "(default)"
    has_key = bool(getattr(rt_adapter, "api_key", ""))
    if not has_key and isinstance(getattr(rt_adapter, "extra_env", None), dict):
        env_map = getattr(rt_adapter, "extra_env")
        has_key = any(
            bool(env_map.get(k))
            for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "DEEPSEEK_API_KEY", "OLLAMA_API_KEY")
        )
    return (
        f"adapter=`{rt_adapter.name}`, provider=`{provider}`, model=`{model}`, "
        f"base_url=`{safe_url}`, api_key={'configured' if has_key else 'none'}"
    )


@click.group()
@click.version_option(__version__, "-V", "--version", prog_name="Memtwo", message="%(prog)s v%(version)s")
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
            f"({_format_adapter_summary(rt_adapter)}, prompt_cap={budget.max_prompt_context_tokens} tok)"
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
@click.option("--provider", default=None, help="Optional LLM provider override (`openai`, `anthropic`, `google`, `deepseek`, `ollama`).")
@click.option("--model", default=None, help="Optional model name override.")
@click.option("--api-key", default=None, help="Optional API key override (read from settings/env by default; never persisted).")
@click.option("--base-url", default=None, help="Optional custom API base URL override.")
@click.option("--pi-bin", default=None, help="Optional Pi CLI binary override.")
@click.option("--max-tasks", default=None, type=int)
@click.option("--transcript-dir", default=".memtwo/transcripts", show_default=True)
def resume_cmd(
    db: str,
    scan_id: Optional[str],
    adapter: Optional[str],
    provider: Optional[str],
    model: Optional[str],
    api_key: Optional[str],
    base_url: Optional[str],
    pi_bin: Optional[str],
    max_tasks: Optional[int],
    transcript_dir: str,
) -> None:
    """Resume a paused or interrupted Memtwo scan from SQLite."""
    store = SQLiteStore(db)
    try:
        scan = store.get_scan(scan_id)
        if not scan:
            raise click.ClickException(f"No scan found in {db}")

        eff_adapter_name = (adapter or scan.adapter_name or "llm-agent").strip()
        norm_adapter = eff_adapter_name.lower()
        saved_provider = (scan.adapter_provider or "").strip()
        saved_model = (scan.adapter_model or "").strip()
        saved_base_url = sanitize_base_url(scan.adapter_base_url)

        provider_override = provider.strip() if isinstance(provider, str) and provider.strip() else None
        model_override = model.strip() if isinstance(model, str) and model.strip() else None
        base_url_override = base_url.strip() if isinstance(base_url, str) and base_url.strip() else None

        provider_changed = bool(
            provider_override and saved_provider and provider_override.lower() != saved_provider.lower()
        )
        eff_provider = provider_override or saved_provider or None
        eff_model = model_override or saved_model or None
        if base_url_override is not None:
            eff_base_url: Optional[str] = base_url_override
        elif provider_changed:
            eff_base_url = None
        else:
            eff_base_url = saved_base_url or None

        missing_fields: list[str] = []
        if not saved_provider and provider_override is None:
            missing_fields.append("provider")
        if not saved_model and model_override is None:
            missing_fields.append("model")
        if norm_adapter in {"llm-agent", "llm", "native"} and not saved_base_url and base_url_override is None and not provider_changed:
            missing_fields.append("base_url")

        has_saved = bool(saved_provider or saved_model or saved_base_url)
        has_override = any(x is not None for x in (adapter, provider_override, model_override, base_url_override, pi_bin))
        if has_saved and has_override:
            source = "saved+override"
        elif has_saved:
            source = "saved"
        elif has_override and not missing_fields:
            source = "override"
        elif has_override:
            source = "override+fallback"
        else:
            source = "fallback"

        rt_adapter = _create_cli_adapter(
            eff_adapter_name,
            db,
            provider=eff_provider,
            model=eff_model,
            api_key=api_key,
            base_url=eff_base_url,
            pi_bin=pi_bin,
        )

        if missing_fields:
            click.echo(
                f"[Memtwo] Warning: legacy scan `{scan.scan_id}` is missing saved original "
                f"{', '.join(missing_fields)}; falling back to current settings/defaults. "
                f"Pass `--provider`, `--model`, or `--base-url` to specify them explicitly.",
                err=True,
            )
        click.echo(
            f"[Memtwo] Resuming scan `{scan.scan_id}` ({_format_adapter_summary(rt_adapter)}, source={source})"
        )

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
