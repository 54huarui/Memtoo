"""Regression tests for Issue #15: preserving terminal witness_steps and marking omitted ranges."""

from __future__ import annotations

import copy
import unittest
from typing import Any, Dict, List

from memtwo.context_budget import ContextBudgeter


def _make_steps(count: int, *, include_step_index: bool = True) -> List[Dict[str, Any]]:
    steps: List[Dict[str, Any]] = []
    for idx in range(1, count + 1):
        phase = "input_ingest" if idx == 1 else ("consumer_deref" if idx == count else "propagate")
        step: Dict[str, Any] = {
            "phase": phase,
            "symbol": f"fn_step_{idx}" if idx < count else "sink_oob_write",
            "file_path": f"src/mod_{idx}.c" if idx < count else "src/sink.c",
            "line": 100 + idx * 10,
            "state_effect": (
                f"Step {idx} effect: "
                + ("propagates attacker length into unchecked buffer pointer arithmetic; " * 4)
            ),
            "evidence_ids": [f"E{idx}"],
        }
        if include_step_index:
            step["step_index"] = idx
        steps.append(step)
    return steps


def _make_oversized_role_ctx(num_steps: int, *, include_step_index: bool = True) -> Dict[str, Any]:
    """Constructs a role_context that exceeds `role_ctx_budget` so `compact_role_context` runs."""
    return {
        "repo_id": "test-repo",
        "invariant_focus": "all",
        "contract": {
            "contract_id": "ctr_1",
            "guarantee": "Guarantee: " + ("allocated buffer has fixed capacity; " * 40),
            "assumption": "Assumption: " + ("consumer assumes length <= capacity; " * 40),
        },
        "challenge": {
            "challenge_id": "chal_1",
            "title": "Heap OOB write across deep call chain",
            "broken_invariant": "Invariant: " + ("length wraps below zero on crafted input; " * 40),
            "perturbation_trigger": "Trigger: " + ("send minimal crafted packet with 0xFF padding; " * 40),
            "evidence_ids": [f"E{i}" for i in range(1, 13)],
            "witness_steps": _make_steps(num_steps, include_step_index=include_step_index),
        },
        "finding": {
            "finding_id": "find_1",
            "arbiter_rationale": "Rationale: " + ("verified reachable sink dereference; " * 40),
        },
    }


class TestWitnessStepsCompaction(unittest.TestCase):
    def test_short_and_medium_chains_up_to_8_keep_all_steps_including_terminal_sink(self) -> None:
        """Chains of 6, 7, and 8 steps must NOT lose steps 7-8 (no silent sv[:6] truncation)."""
        budgeter = ContextBudgeter(max_prompt_tokens=10000)
        for n in (6, 7, 8):
            with self.subTest(num_steps=n):
                ctx = _make_oversized_role_ctx(n)
                snapshot = copy.deepcopy(ctx)
                compacted = budgeter.compact_role_context(ctx)

                # Input must not be mutated
                self.assertEqual(ctx, snapshot)

                ws = compacted["challenge"]["witness_steps"]
                self.assertEqual(len(ws), n)
                self.assertEqual([s["step_index"] for s in ws], list(range(1, n + 1)))
                self.assertEqual(ws[-1]["symbol"], "sink_oob_write")
                self.assertEqual(ws[-1]["phase"], "consumer_deref")
                self.assertFalse(any(s.get("omitted") for s in ws))

    def test_12_step_chain_preserves_entry_and_sink_and_marks_omitted_range(self) -> None:
        """Issue #15 exact 12-step scenario: preserves entry + terminal steps and explicitly marks omitted range."""
        budgeter = ContextBudgeter(max_prompt_tokens=10000)
        ctx = _make_oversized_role_ctx(12)
        compacted = budgeter.compact_role_context(ctx)

        ws = compacted["challenge"]["witness_steps"]
        # 3 head + 1 omission marker + 4 tail = 8 entries
        self.assertEqual(len(ws), 8)

        # Head preserves entry steps 1..3
        self.assertEqual([s["step_index"] for s in ws[:3]], [1, 2, 3])
        self.assertEqual(ws[0]["phase"], "input_ingest")

        # Middle entry explicitly annotates omitted range (steps 4-8 of 12)
        marker = ws[3]
        self.assertTrue(marker["omitted"])
        self.assertEqual(marker["phase"], "omitted")
        self.assertEqual(marker["omitted_count"], 5)
        self.assertEqual(marker["omitted_step_range"], "steps 4-8 of 12")
        self.assertEqual(marker["omitted_positions_1based"], [4, 8])
        self.assertEqual(marker["total_steps"], 12)
        self.assertIn("steps 4-8 of 12", marker["note"])

        # Tail preserves terminal sink steps 9..12 (including step 12 sink!)
        self.assertEqual([s["step_index"] for s in ws[4:]], [9, 10, 11, 12])
        self.assertEqual(ws[-1]["symbol"], "sink_oob_write")
        self.assertEqual(ws[-1]["file_path"], "src/sink.c")
        self.assertEqual(ws[-1]["phase"], "consumer_deref")

        # Unrelated lists inside dicts (e.g. evidence_ids) remain bounded to 6 items
        self.assertEqual(len(compacted["challenge"]["evidence_ids"]), 6)

    def test_14_step_chain_without_step_index_falls_back_to_1based_positions(self) -> None:
        """If step dicts omit `step_index`, omission marker still accurately reports 1-based positions."""
        budgeter = ContextBudgeter(max_prompt_tokens=10000)
        ctx = _make_oversized_role_ctx(14, include_step_index=False)
        compacted = budgeter.compact_role_context(ctx)

        ws = compacted["challenge"]["witness_steps"]
        self.assertEqual(len(ws), 8)
        marker = ws[3]
        self.assertTrue(marker["omitted"])
        self.assertEqual(marker["omitted_count"], 7)
        self.assertEqual(marker["omitted_step_range"], "steps 4-10 of 14")
        self.assertEqual(marker["omitted_positions_1based"], [4, 10])
        self.assertEqual(marker["total_steps"], 14)
        self.assertEqual(ws[-1]["symbol"], "sink_oob_write")

    def test_top_level_witness_steps_also_preserves_sink_and_omission_marker(self) -> None:
        """Top-level `role_ctx['witness_steps']` also preserves head + omission marker + terminal sink."""
        budgeter = ContextBudgeter(max_prompt_tokens=2000)
        ctx = {
            "witness_steps": _make_steps(11),
            "padding": "x " * 1200,
        }
        compacted = budgeter.compact_role_context(ctx)
        ws = compacted["witness_steps"]
        self.assertEqual(len(ws), 8)
        self.assertEqual([s["step_index"] for s in ws[:3]], [1, 2, 3])
        self.assertTrue(ws[3]["omitted"])
        self.assertEqual(ws[3]["omitted_step_range"], "steps 4-7 of 11")
        self.assertEqual([s["step_index"] for s in ws[4:]], [8, 9, 10, 11])
        self.assertEqual(ws[-1]["symbol"], "sink_oob_write")


if __name__ == "__main__":
    unittest.main()
