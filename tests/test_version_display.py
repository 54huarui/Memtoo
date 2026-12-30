"""Tests for Issue #2: single-source version metadata, CLI --version, and Web Workbench version display."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from memtwo import __version__
from memtwo.cli import main as cli_main
from memtwo.web.server import create_app


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestVersionDisplayAndSingleSource(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_ver_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_single_source_of_truth_in_pyproject_and_runtime(self) -> None:
        self.assertEqual(__version__, "1.0.0")

        pyproject_path = PROJECT_ROOT / "pyproject.toml"
        cfg = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        self.assertIn("version", cfg["project"].get("dynamic", []))
        self.assertNotIn("version", cfg["project"])
        self.assertEqual(
            cfg["tool"]["setuptools"]["dynamic"]["version"]["attr"],
            "memtwo.__version__",
        )

        # Verify setuptools resolves the dynamic version identically to memtwo.__version__
        from setuptools.config.pyprojecttoml import read_configuration

        resolved = read_configuration(pyproject_path)
        self.assertEqual(resolved["project"]["version"], __version__)

        # Ensure server.py and cli.py do not hardcode the version string
        server_src = (PROJECT_ROOT / "memtwo" / "web" / "server.py").read_text(encoding="utf-8")
        cli_src = (PROJECT_ROOT / "memtwo" / "cli.py").read_text(encoding="utf-8")
        self.assertNotIn('version="1.0.0"', server_src)
        self.assertNotIn('"version": "1.0.0"', server_src)
        self.assertNotIn("1.0.0", cli_src)

    def test_cli_version_option_and_module_entrypoint(self) -> None:
        runner = CliRunner()
        for flag in ("--version", "-V"):
            res = runner.invoke(cli_main, [flag])
            self.assertEqual(res.exit_code, 0, msg=res.output)
            self.assertEqual(res.output.strip(), f"Memtwo v{__version__}")

        # Real `python -m memtwo --version` invocation with no model config or server
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("MEMTWO_") and not k.endswith("_API_KEY")
        }
        proc = subprocess.run(
            [sys.executable, "-m", "memtwo", "--version"],
            cwd=str(PROJECT_ROOT),
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), f"Memtwo v{__version__}")

    def test_web_api_meta_openapi_and_workbench_ui_version(self) -> None:
        app = create_app(db_path=self.tmpdir / "web.db", data_dir=self.tmpdir)
        self.assertEqual(app.version, __version__)

        client = TestClient(app)
        meta_resp = client.get("/api/meta")
        self.assertEqual(meta_resp.status_code, 200)
        meta = meta_resp.json()
        self.assertEqual(meta["product"], "Memtwo")
        self.assertEqual(meta["version"], __version__)

        index_resp = client.get("/")
        self.assertEqual(index_resp.status_code, 200)
        self.assertIn('id="brandVersion"', index_resp.text)

        js_resp = client.get("/static/app.js")
        self.assertEqual(js_resp.status_code, 200)
        self.assertIn("applyProductVersion", js_resp.text)
        self.assertIn("brandVersion", js_resp.text)
        self.assertIn("settingsVersion", js_resp.text)
        self.assertIn("state.meta", js_resp.text)


if __name__ == "__main__":
    unittest.main()
