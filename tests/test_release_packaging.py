"""Unit tests for Issue #3: runtime asset resolution, wheel packaging config, and release leak checks."""

from __future__ import annotations

import shutil
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from memtwo import __version__
from memtwo.adapters.pi_adapter import PiAgentAdapter
from memtwo.runtime_assets import get_configs_dir, get_pi_extension_path, get_web_static_dir
from scripts.build_release import check_version_consistency, find_forbidden_archive_entries


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestReleasePackagingAndRuntimeAssets(unittest.TestCase):
    def test_runtime_assets_resolve_in_source_checkout(self) -> None:
        static_dir = get_web_static_dir()
        configs_dir = get_configs_dir()
        pi_ext = get_pi_extension_path()

        self.assertTrue((static_dir / "index.html").is_file())
        self.assertTrue((static_dir / "app.js").is_file())
        self.assertTrue((static_dir / "styles.css").is_file())
        self.assertTrue((static_dir / "logo.svg").is_file())
        self.assertTrue((configs_dir / "default_engine.json").is_file())
        self.assertTrue((configs_dir / "strict_hardened.json").is_file())
        self.assertTrue(pi_ext.is_file())
        self.assertEqual(PiAgentAdapter().extension_path, pi_ext)

    def test_runtime_assets_resolve_from_frozen_meipass_bundle(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="memtwo_test_frozen_"))
        try:
            meipass = tmp / "_internal"
            (meipass / "memtwo" / "web" / "static").mkdir(parents=True)
            (meipass / "memtwo" / "web" / "static" / "index.html").write_text("<html></html>", encoding="utf-8")
            (meipass / "memtwo" / "_bundled_configs").mkdir(parents=True)
            (meipass / "memtwo" / "_bundled_configs" / "default_engine.json").write_text("{}", encoding="utf-8")
            (meipass / "memtwo" / "_bundled_extensions").mkdir(parents=True)
            (meipass / "memtwo" / "_bundled_extensions" / "memtwo_pi_tools.ts").write_text("// ext", encoding="utf-8")

            with patch.object(sys, "frozen", True, create=True), patch.object(
                sys, "_MEIPASS", str(meipass), create=True
            ), patch("memtwo.runtime_assets.__file__", str(tmp / "nonexistent" / "runtime_assets.py")):
                self.assertEqual(get_web_static_dir(), meipass / "memtwo" / "web" / "static")
                self.assertEqual(get_configs_dir(), meipass / "memtwo" / "_bundled_configs")
                self.assertEqual(
                    get_pi_extension_path(),
                    meipass / "memtwo" / "_bundled_extensions" / "memtwo_pi_tools.ts",
                )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_pyproject_includes_all_runtime_package_data(self) -> None:
        cfg = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        st = cfg["tool"]["setuptools"]
        self.assertIn("memtwo._bundled_configs", st["packages"])
        self.assertIn("memtwo._bundled_extensions", st["packages"])
        self.assertEqual(st["package-dir"]["memtwo._bundled_configs"], "configs")
        self.assertEqual(st["package-dir"]["memtwo._bundled_extensions"], "extensions")
        self.assertIn("static/*", st["package-data"]["memtwo.web"])
        self.assertIn("*.json", st["package-data"]["memtwo._bundled_configs"])
        self.assertIn("*.ts", st["package-data"]["memtwo._bundled_extensions"])
        self.assertEqual(check_version_consistency(f"v{__version__}"), __version__)

    def test_forbidden_archive_entry_scanner_catches_secrets_and_local_data(self) -> None:
        clean_entries = [
            "memtwo/__init__.py",
            "memtwo/web/static/index.html",
            "memtwo/_bundled_configs/default_engine.json",
            "memtwo/_bundled_extensions/memtwo_pi_tools.ts",
            "Memtoo-v1.0.0-windows-x64/memtwo.exe",
            "Memtoo-v1.0.0-windows-x64/Start-Memtoo-Workbench.bat",
            "Memtoo-v1.0.0-windows-x64/README-RELEASE.txt",
            "Memtoo-v1.0.0-windows-x64/LICENSE",
            "Memtoo-v1.0.0-windows-x64/_internal/certifi/cacert.pem",
        ]
        self.assertEqual(find_forbidden_archive_entries(clean_entries), [])

        dirty_entries = [
            ".memtwo/memtwo.db",
            "Memtoo-v1.0.0-windows-x64/.memtwo/api_settings.json",
            "api_settings.json",
            "sub/.env",
            "sub/.env.local",
            "keys/private.key",
            "certs/server.pem",
            "transcripts/scan1/task1.jsonl",
            "uploads/victim.zip",
            "data/local.sqlite3",
        ]
        found = find_forbidden_archive_entries(dirty_entries)
        self.assertEqual(found, dirty_entries)


if __name__ == "__main__":
    unittest.main()
