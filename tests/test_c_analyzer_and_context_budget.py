"""Unit tests for C/C++ Structural Index (`CMemoryIndex`), bounded `MemoryToolbelt`, and `ContextBudgeter`."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from memtwo.c_analyzer import CMemoryIndex
from memtwo.context_budget import ContextBudgeter, estimate_tokens
from memtwo.models import AxiomCategory, RuntimeAxiom, WikiCard
from memtwo.snapshot import SnapshotReader
from memtwo.toolbelt import MemoryToolbelt

SAMPLE_C = """\
#include <setjmp.h>
#include <stdlib.h>

typedef struct req_table {
    int active;
    char **entries;
} req_table_t;

jmp_buf g_env;
static req_table_t *g_current = NULL;

void fatal_bailout(void) {
    longjmp(g_env, 1);
}

void *arena_alloc(size_t sz) {
    if (sz > 4096) fatal_bailout();
    return malloc(sz);
}

void request_shutdown(void) {
    if (g_current && g_current->active) {
        g_current->active = 0;
    }
}

int parse_req(req_table_t *t, size_t n) {
    g_current = t;
    t->active = 1;
    t->entries = (char **)arena_alloc(sizeof(char *) * n);
    g_current = NULL;
    return 0;
}
"""


def _make_temp_git_repo(root: Path, files: dict[str, str]) -> tuple[str, str]:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    for cmd in (
        ["git", "init"],
        ["git", "config", "user.email", "t@memtwo.local"],
        ["git", "config", "user.name", "Memtwo Test"],
        ["git", "add", "-A"],
        ["git", "commit", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=str(root), capture_output=True, check=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root), capture_output=True, check=True).stdout.decode().strip()
    return str(root), sha


class TestCAnalyzerAndContextBudget(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_cidx_"))
        cls.repo_path, cls.commit = _make_temp_git_repo(cls.tmpdir / "repo", {"src/core.c": SAMPLE_C})
        cls.reader = SnapshotReader(cls.repo_path, commit_ref=cls.commit)
        cls.c_index = CMemoryIndex(cls.reader)
        cls.c_index.ensure_built()

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def test_struct_global_and_callgraph_indexing(self) -> None:
        layout = self.c_index.inspect_type("req_table_t")
        self.assertTrue(layout["found"])
        self.assertEqual({f["name"] for f in layout["fields"]}, {"active", "entries"})

        glob = self.c_index.track_global_or_field("g_current")
        self.assertEqual(glob["kind"], "global_pointer")
        self.assertGreaterEqual(glob["access_summary"]["writes"], 1)
        self.assertGreaterEqual(glob["access_summary"]["null_resets"], 1)
        self.assertGreaterEqual(glob["access_summary"]["derefs"], 1)

        signals = self.c_index.summarize_runtime_signals()
        self.assertIn("arena_alloc", signals["custom_allocators"])
        self.assertIn("fatal_bailout", signals["bailout_functions"])
        self.assertIn("request_shutdown", signals["cleanup_hooks"])

        callers = self.c_index.find_callers("arena_alloc")
        self.assertIn("parse_req", {c["caller_function"] for c in callers["callers"]})

    def test_toolbelt_window_cap_and_context_budgeter(self) -> None:
        tb = MemoryToolbelt(self.reader, c_index=self.c_index, max_lines_budget=40, read_window_cap=20)
        res = tb.read_lines("src/core.c", 1, 33)
        self.assertEqual(res["end_line"] - res["start_line"] + 1, 20)
        self.assertIn("window_clipped_note", res)

        budgeter = ContextBudgeter(max_prompt_tokens=2200)
        axioms = [
            RuntimeAxiom(category=AxiomCategory.NONLOCAL_CONTROL, title=f"Ax{i}", statement="x " * 100, anchor_symbols=["arena_alloc"])
            for i in range(8)
        ]
        cards = [WikiCard(subject=f"card_{i}", summary="y " * 160, related_symbols=["parse_req"]) for i in range(8)]
        self.assertLessEqual(len(budgeter.select_axioms(axioms, {"arena_alloc"}, set())), 6)
        self.assertLessEqual(len(budgeter.select_wiki_cards(cards, {"parse_req"}, set())), 4)

        big_out = "1 | int x = 0;\n" * 160
        msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": "task"}]
        for i in range(6):
            msgs.append({"role": "assistant", "content": f"step {i}"})
            msgs.append({"role": "tool", "tool_call_id": f"id_{i}", "content": big_out})
        before = sum(estimate_tokens(str(m)) for m in msgs)
        after_msgs = ContextBudgeter.compact_message_history(msgs, soft_token_limit=1800, keep_recent_messages=4)
        after = sum(estimate_tokens(str(m)) for m in after_msgs)
        self.assertLess(after, before * 0.6)
        self.assertIn("older tool output compacted", after_msgs[3]["content"])


if __name__ == "__main__":
    unittest.main()
