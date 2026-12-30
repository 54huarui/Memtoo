"""Offline regression tests for Issue #5: CLI/Web resume restores Provider, Model, and Base URL safely."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

import memtwo.cli as cli_mod
from memtwo.models import ScanRecord, ScanStatus, TaskRecord, TaskType
from memtwo.reporting import build_report_data, render_markdown_report
from memtwo.storage import SQLiteStore
from memtwo.web.server import ApiSettingsModel, ApiSettingsStore, create_app
from tests.test_c_analyzer_and_context_budget import SAMPLE_C, _make_temp_git_repo


_MODEL_ENV_KEYS = (
    "MEMTWO_PROVIDER",
    "MEMTWO_MODEL",
    "MEMTWO_BASE_URL",
    "MEMTWO_PI_PROVIDER",
    "MEMTWO_PI_MODEL",
    "MEMTWO_PI_BIN",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DEEPSEEK_API_KEY",
    "OLLAMA_API_KEY",
)


def _clean_model_env() -> Dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _MODEL_ENV_KEYS}


class TestCliResumeConfigPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_resume_cfg_"))
        self.repo_path, self.commit = _make_temp_git_repo(self.tmpdir / "sample-repo", {"src/core.c": SAMPLE_C})
        self.runner = CliRunner()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_default_restore_matches_issue_5_repro_without_settings_or_env(self) -> None:
        db_path = self.tmpdir / "tmp" / "test.db"
        captured: List[Dict[str, str]] = []
        real_factory = cli_mod._create_cli_adapter

        def _spy_factory(*args: Any, **kwargs: Any) -> Any:
            adp = real_factory(*args, **kwargs)
            captured.append(
                {
                    "adapter": adp.name,
                    "provider": str(getattr(adp, "provider", "")),
                    "model": str(getattr(adp, "model", "")),
                    "base_url": str(getattr(adp, "base_url", "")),
                    "api_key": str(getattr(adp, "api_key", "")),
                }
            )
            return adp

        with patch.dict(os.environ, _clean_model_env(), clear=True), patch.object(
            cli_mod, "_create_cli_adapter", side_effect=_spy_factory
        ):
            r_scan = self.runner.invoke(
                cli_mod.main,
                [
                    "scan",
                    "--repo",
                    self.repo_path,
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "offline",
                    "--provider",
                    "ollama",
                    "--model",
                    "custom-model",
                    "--base-url",
                    "http://127.0.0.1:9999/v1",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_scan.exit_code, 0, msg=f"out={r_scan.output!r} exc={r_scan.exception!r}")

            r_resume = self.runner.invoke(
                cli_mod.main,
                [
                    "resume",
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "offline",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_resume.exit_code, 0, msg=f"out={r_resume.output!r} exc={r_resume.exception!r}")

        self.assertEqual(len(captured), 2)
        self.assertEqual(captured[0]["provider"], "ollama")
        self.assertEqual(captured[0]["model"], "custom-model")
        self.assertEqual(captured[0]["base_url"], "http://127.0.0.1:9999/v1")
        self.assertEqual(captured[1]["provider"], "ollama")
        self.assertEqual(captured[1]["model"], "custom-model")
        self.assertEqual(captured[1]["base_url"], "http://127.0.0.1:9999/v1")

        # Effective config is printed before execution and no legacy fallback warning is emitted
        self.assertIn("provider=`ollama`", r_resume.output)
        self.assertIn("model=`custom-model`", r_resume.output)
        self.assertIn("base_url=`http://127.0.0.1:9999/v1`", r_resume.output)
        self.assertIn("source=saved", r_resume.output)
        self.assertNotIn("Warning: legacy scan", r_resume.output)
        self.assertLess(r_resume.output.index("Resuming scan"), r_resume.output.index("status=`paused`"))

    def test_secrets_never_persisted_and_credentials_loaded_independently(self) -> None:
        db_dir = self.tmpdir / "sec"
        db_path = db_dir / "test.db"
        captured: List[Dict[str, str]] = []
        real_factory = cli_mod._create_cli_adapter

        def _spy_factory(*args: Any, **kwargs: Any) -> Any:
            adp = real_factory(*args, **kwargs)
            captured.append(
                {
                    "provider": str(getattr(adp, "provider", "")),
                    "model": str(getattr(adp, "model", "")),
                    "base_url": str(getattr(adp, "base_url", "")),
                    "api_key": str(getattr(adp, "api_key", "")),
                }
            )
            return adp

        with patch.dict(os.environ, _clean_model_env(), clear=True), patch.object(
            cli_mod, "_create_cli_adapter", side_effect=_spy_factory
        ):
            r_scan = self.runner.invoke(
                cli_mod.main,
                [
                    "scan",
                    "--repo",
                    self.repo_path,
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "sec_openai",
                    "--provider",
                    "openai",
                    "--model",
                    "gpt-4.1-mini",
                    "--base-url",
                    "https://alice:urlpass@gw.example/v1?api_key=sk-url-leak&api-version=2025",
                    "--api-key",
                    "sk-cli-secret-999",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_scan.exit_code, 0, msg=r_scan.output)

            # Verify no secrets appear in CLI output, SQLite payload, JSON report, or Markdown report
            for secret in ("sk-cli-secret-999", "urlpass", "sk-url-leak"):
                self.assertNotIn(secret, r_scan.output)

            conn = sqlite3.connect(str(db_path))
            try:
                raw_payload = conn.execute(
                    "SELECT payload_json FROM scans WHERE scan_id = ?", ("sec_openai",)
                ).fetchone()[0]
            finally:
                conn.close()
            for secret in ("sk-cli-secret-999", "urlpass", "sk-url-leak"):
                self.assertNotIn(secret, raw_payload)

            store = SQLiteStore(db_path)
            try:
                rep = build_report_data(store, "sec_openai")
                rep_json = json.dumps(rep, ensure_ascii=False)
                rep_md = render_markdown_report(rep)
            finally:
                store.close()
            for secret in ("sk-cli-secret-999", "urlpass", "sk-url-leak"):
                self.assertNotIn(secret, rep_json)
                self.assertNotIn(secret, rep_md)
            self.assertEqual(rep["scan"]["adapter_base_url"], "https://gw.example/v1?api-version=2025")

            # Save independent api_settings.json with OpenAI credentials (and different model/url defaults)
            ApiSettingsStore(db_dir / "api_settings.json").save(
                ApiSettingsModel(
                    provider="openai",
                    model="gpt-4.1",
                    api_key="sk-settings-secret-777",
                    base_url="https://settings-default.example/v1",
                )
            )

            r_resume = self.runner.invoke(
                cli_mod.main,
                ["resume", "--db", str(db_path), "--scan-id", "sec_openai", "--max-tasks", "0"],
            )
            self.assertEqual(r_resume.exit_code, 0, msg=r_resume.output)
            self.assertNotIn("sk-settings-secret-777", r_resume.output)
            self.assertIn("api_key=configured", r_resume.output)
            self.assertEqual(captured[-1]["provider"], "openai")
            self.assertEqual(captured[-1]["model"], "gpt-4.1-mini")
            self.assertEqual(captured[-1]["base_url"], "https://gw.example/v1?api-version=2025")
            self.assertEqual(captured[-1]["api_key"], "sk-settings-secret-777")

            # Cross-provider safety: an ollama scan in the same DB must NOT receive OpenAI's settings api_key
            r_ollama = self.runner.invoke(
                cli_mod.main,
                [
                    "scan",
                    "--repo",
                    self.repo_path,
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "sec_ollama",
                    "--provider",
                    "ollama",
                    "--model",
                    "qwen3:32b",
                    "--base-url",
                    "http://127.0.0.1:11434/v1",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_ollama.exit_code, 0, msg=r_ollama.output)
            r_ollama_res = self.runner.invoke(
                cli_mod.main,
                ["resume", "--db", str(db_path), "--scan-id", "sec_ollama", "--max-tasks", "0"],
            )
            self.assertEqual(r_ollama_res.exit_code, 0, msg=r_ollama_res.output)
            self.assertEqual(captured[-1]["provider"], "ollama")
            self.assertEqual(captured[-1]["model"], "qwen3:32b")
            self.assertEqual(captured[-1]["base_url"], "http://127.0.0.1:11434/v1")
            self.assertEqual(captured[-1]["api_key"], "")

    def test_explicit_override_on_resume_partial_provider_switch_and_full(self) -> None:
        db_path = self.tmpdir / "override" / "test.db"
        captured: List[Dict[str, str]] = []
        real_factory = cli_mod._create_cli_adapter

        def _spy_factory(*args: Any, **kwargs: Any) -> Any:
            adp = real_factory(*args, **kwargs)
            captured.append(
                {
                    "provider": str(getattr(adp, "provider", "")),
                    "model": str(getattr(adp, "model", "")),
                    "base_url": str(getattr(adp, "base_url", "")),
                    "api_key": str(getattr(adp, "api_key", "")),
                }
            )
            return adp

        with patch.dict(os.environ, _clean_model_env(), clear=True), patch.object(
            cli_mod, "_create_cli_adapter", side_effect=_spy_factory
        ):
            r_scan = self.runner.invoke(
                cli_mod.main,
                [
                    "scan",
                    "--repo",
                    self.repo_path,
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "ov_scan",
                    "--provider",
                    "ollama",
                    "--model",
                    "custom-model",
                    "--base-url",
                    "http://127.0.0.1:9999/v1",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_scan.exit_code, 0, msg=r_scan.output)

            # 1) Partial override (model only) preserves original provider & base_url
            r_mod = self.runner.invoke(
                cli_mod.main,
                [
                    "resume",
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "ov_scan",
                    "--model",
                    "custom-model-v2",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_mod.exit_code, 0, msg=r_mod.output)
            self.assertEqual(captured[-1]["provider"], "ollama")
            self.assertEqual(captured[-1]["model"], "custom-model-v2")
            self.assertEqual(captured[-1]["base_url"], "http://127.0.0.1:9999/v1")
            self.assertIn("source=saved+override", r_mod.output)

            # 2) Switching provider without --base-url resets to the new provider's default URL (not stale Ollama URL)
            r_sw = self.runner.invoke(
                cli_mod.main,
                [
                    "resume",
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "ov_scan",
                    "--provider",
                    "deepseek",
                    "--model",
                    "deepseek-chat",
                    "--api-key",
                    "sk-ds-override-secret",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_sw.exit_code, 0, msg=r_sw.output)
            self.assertEqual(captured[-1]["provider"], "deepseek")
            self.assertEqual(captured[-1]["model"], "deepseek-chat")
            self.assertEqual(captured[-1]["base_url"], "https://api.deepseek.com/v1")
            self.assertEqual(captured[-1]["api_key"], "sk-ds-override-secret")
            self.assertNotIn("sk-ds-override-secret", r_sw.output)
            self.assertIn("provider=`deepseek`", r_sw.output)
            self.assertIn("base_url=`https://api.deepseek.com/v1`", r_sw.output)

            # 3) Full override including custom base_url
            r_full = self.runner.invoke(
                cli_mod.main,
                [
                    "resume",
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "ov_scan",
                    "--provider",
                    "anthropic",
                    "--model",
                    "claude-sonnet-4-5",
                    "--base-url",
                    "https://anthropic-gw.local",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_full.exit_code, 0, msg=r_full.output)
            self.assertEqual(captured[-1]["provider"], "anthropic")
            self.assertEqual(captured[-1]["model"], "claude-sonnet-4-5")
            self.assertEqual(captured[-1]["base_url"], "https://anthropic-gw.local")

            # 4) Verify effective config is printed BEFORE orch.run executes even if run() raises
            with patch("memtwo.cli.MemtwoOrchestrator.run", side_effect=RuntimeError("boom-before-check")):
                r_err = self.runner.invoke(
                    cli_mod.main,
                    ["resume", "--db", str(db_path), "--scan-id", "ov_scan", "--max-tasks", "0"],
                )
            self.assertNotEqual(r_err.exit_code, 0)
            self.assertIn("Resuming scan `ov_scan`", r_err.output)
            self.assertIn("provider=`ollama`", r_err.output)
            self.assertIn("base_url=`http://127.0.0.1:9999/v1`", r_err.output)

    def test_legacy_scan_missing_original_config_emits_explicit_warning(self) -> None:
        db_path = self.tmpdir / "legacy" / "old.db"
        store = SQLiteStore(db_path)
        try:
            legacy_scan = ScanRecord(
                scan_id="legacy_1",
                repo_id="sample-repo",
                repo_path=self.repo_path,
                git_commit=self.commit,
                adapter_name="llm-agent",
                status=ScanStatus.PAUSED,
            )
            # Strip new fields to simulate an actual pre-fix SQLite row
            legacy_dict = legacy_scan.model_dump(mode="json")
            legacy_dict.pop("adapter_provider", None)
            legacy_dict.pop("adapter_model", None)
            legacy_dict.pop("adapter_base_url", None)
            legacy_json = json.dumps(legacy_dict)
            with store._conn:
                store._conn.execute(
                    """
                    INSERT INTO scans (scan_id, repo_id, repo_path, git_commit, build_config_id, status, stop_reason, payload_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        legacy_scan.scan_id,
                        legacy_scan.repo_id,
                        legacy_scan.repo_path,
                        legacy_scan.git_commit,
                        legacy_scan.build_config_id,
                        legacy_scan.status.value,
                        legacy_scan.stop_reason.value,
                        legacy_json,
                        legacy_scan.created_at,
                        legacy_scan.updated_at,
                    ),
                )
            scout = TaskRecord(
                scan_id="legacy_1",
                task_type=TaskType.SCOUT_AXIOMS,
                role="SCOUT",
                target_id="repository_root",
                question="legacy scout",
            )
            scout.ensure_id("legacy_1")
            store.enqueue_task(scout)
        finally:
            store.close()

        captured: List[Dict[str, str]] = []
        real_factory = cli_mod._create_cli_adapter

        def _spy_factory(*args: Any, **kwargs: Any) -> Any:
            adp = real_factory(*args, **kwargs)
            captured.append(
                {
                    "provider": str(getattr(adp, "provider", "")),
                    "model": str(getattr(adp, "model", "")),
                    "base_url": str(getattr(adp, "base_url", "")),
                }
            )
            return adp

        with patch.dict(os.environ, _clean_model_env(), clear=True), patch.object(
            cli_mod, "_create_cli_adapter", side_effect=_spy_factory
        ):
            # Without explicit overrides -> clear warning before fallback execution
            r_warn = self.runner.invoke(
                cli_mod.main,
                ["resume", "--db", str(db_path), "--scan-id", "legacy_1", "--max-tasks", "0"],
            )
            self.assertEqual(r_warn.exit_code, 0, msg=r_warn.output)
            self.assertIn("Warning: legacy scan `legacy_1`", r_warn.output)
            self.assertIn("provider, model, base_url", r_warn.output)
            self.assertIn("--provider", r_warn.output)
            self.assertIn("provider=`openai`", r_warn.output)
            self.assertIn("model=`gpt-4.1`", r_warn.output)
            self.assertIn("base_url=`https://api.openai.com/v1`", r_warn.output)
            self.assertIn("source=fallback", r_warn.output)
            self.assertEqual(captured[-1]["provider"], "openai")

            # With full explicit overrides -> uses overrides cleanly without missing-field warning
            r_ov = self.runner.invoke(
                cli_mod.main,
                [
                    "resume",
                    "--db",
                    str(db_path),
                    "--scan-id",
                    "legacy_1",
                    "--provider",
                    "ollama",
                    "--model",
                    "local-qwen",
                    "--base-url",
                    "http://127.0.0.1:11434/v1",
                    "--max-tasks",
                    "0",
                ],
            )
            self.assertEqual(r_ov.exit_code, 0, msg=r_ov.output)
            self.assertNotIn("Warning: legacy scan", r_ov.output)
            self.assertEqual(captured[-1]["provider"], "ollama")
            self.assertEqual(captured[-1]["model"], "local-qwen")
            self.assertEqual(captured[-1]["base_url"], "http://127.0.0.1:11434/v1")
            self.assertIn("source=override", r_ov.output)

    def test_web_resume_restores_original_provider_model_and_base_url(self) -> None:
        db_path = self.tmpdir / "web" / "web.db"
        app = create_app(db_path=db_path, data_dir=self.tmpdir / "web")
        client = TestClient(app)

        with patch.dict(os.environ, _clean_model_env(), clear=True):
            r_create = client.post(
                "/api/scans",
                json={
                    "repo_path": self.repo_path,
                    "scan_id": "web_ollama",
                    "provider": "ollama",
                    "model": "custom-model",
                    "base_url": "http://127.0.0.1:9999/v1",
                    "max_tasks": 0,
                    "run_sync": True,
                },
            )
            self.assertEqual(r_create.status_code, 200, msg=r_create.text)

            r_res = client.post(
                "/api/scans/web_ollama/resume",
                json={"max_tasks": 0, "run_sync": True},
            )
            self.assertEqual(r_res.status_code, 200, msg=r_res.text)
            body = r_res.json()
            self.assertEqual(body["provider"], "ollama")
            self.assertEqual(body["model"], "custom-model")
            self.assertEqual(body["base_url"], "http://127.0.0.1:9999/v1")

            # Explicit override via Web resume API
            r_ov = client.post(
                "/api/scans/web_ollama/resume",
                json={
                    "provider": "deepseek",
                    "model": "deepseek-chat",
                    "max_tasks": 0,
                    "run_sync": True,
                },
            )
            self.assertEqual(r_ov.status_code, 200, msg=r_ov.text)
            ov_body = r_ov.json()
            self.assertEqual(ov_body["provider"], "deepseek")
            self.assertEqual(ov_body["model"], "deepseek-chat")
            self.assertEqual(ov_body["base_url"], "https://api.deepseek.com/v1")


if __name__ == "__main__":
    unittest.main()
