"""Tests FastAPI Web Workbench APIs: ZIP upload -> Git snapshot, settings, scan lifecycle, source viewer, and exports."""

from __future__ import annotations

import io
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from memtwo.web.server import create_app
from tests.test_c_analyzer_and_context_budget import SAMPLE_C
from tests.test_codewiki_and_cegar_pipeline import _StubModelAdapter


class TestWebWorkbenchAndReports(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_web_"))
        self.app = create_app(db_path=self.tmpdir / "web.db", data_dir=self.tmpdir)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_upload_scan_source_review_and_export(self) -> None:
        self.assertEqual(self.client.get("/").status_code, 200)
        meta = self.client.get("/api/meta").json()
        self.assertEqual(meta["product"], "Memtwo")
        self.assertEqual(meta["settings"]["adapter"], "llm-agent")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("proj/src/core.c", SAMPLE_C)
        buf.seek(0)

        up = self.client.post("/api/upload-source", files={"file": ("proj.zip", buf.getvalue(), "application/zip")}).json()
        self.assertEqual(len(up["git_commit"]), 40)

        with patch("memtwo.web.server._make_adapter", return_value=_StubModelAdapter(refute_in_cegar=False)):
            sc = self.client.post(
                "/api/scans",
                json={"repo_path": up["repo_path"], "commit_ref": up["git_commit"], "run_sync": True},
            ).json()
            scan_id = sc["scan_id"]

            detail = self.client.get(f"/api/scans/{scan_id}").json()
            self.assertEqual(detail["scan"]["status"], "completed")
            self.assertEqual(len(detail["findings"]), 1)
            fid = detail["findings"][0]["finding_id"]

            src = self.client.get(
                f"/api/scans/{scan_id}/source",
                params={"file_path": "src/core.c", "start_line": 28, "end_line": 31},
            )
            self.assertEqual(src.status_code, 200)
            self.assertTrue(any(ln["highlighted"] for ln in src.json()["lines"]))

            hr = self.client.post(
                f"/api/scans/{scan_id}/findings/{fid}/human-review",
                json={"status": "confirmed_risk", "reviewer": "sec", "note": "verified"},
            )
            self.assertEqual(hr.status_code, 200)

            md = self.client.get(f"/api/scans/{scan_id}/export/markdown")
            self.assertEqual(md.status_code, 200)
            self.assertIn("parse_req", md.text)

            ov = self.client.get("/api/overview")
            self.assertEqual(ov.status_code, 200)
            ov_data = ov.json()
            self.assertEqual(ov_data["totals"]["scans_total"], 1)
            self.assertEqual(ov_data["totals"]["supported_risk"], 1)
            self.assertGreater(ov_data["totals"]["total_tokens"], 0)
            self.assertEqual(len(ov_data["roles"]), 6)
            self.assertEqual(ov_data["scans"][0]["scan_id"], scan_id)


if __name__ == "__main__":
    unittest.main()
