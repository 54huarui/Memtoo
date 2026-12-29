"""Tests `NativeLLMAdapter` multi-turn tool-calling loop and `PiToolBridgeServer` HTTP bridge."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import urllib.request
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

from memtwo.adapters.base import validate_and_normalize_agent_output
from memtwo.adapters.llm_adapter import NativeLLMAdapter, dispatch_tool_call
from memtwo.adapters.pi_adapter import PiToolBridgeServer
from memtwo.c_analyzer import CMemoryIndex
from memtwo.context_budget import ContextBudgeter, estimate_tokens
from memtwo.models import AgentTaskInput, BuildConfigSpec, ScanScope, TaskType
from memtwo.snapshot import EvidenceVerifier, SnapshotReader
from memtwo.toolbelt import MemoryToolbelt
from tests.test_c_analyzer_and_context_budget import SAMPLE_C, _make_temp_git_repo


class _FakeResponse:
    def __init__(self, payload: Dict[str, Any]) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return

    def json(self) -> Dict[str, Any]:
        return self._payload


class TestLlmAndPiAdapters(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = Path(tempfile.mkdtemp(prefix="memtwo_test_adapters_"))
        cls.repo_path, cls.commit = _make_temp_git_repo(cls.tmpdir / "repo", {"src/core.c": SAMPLE_C})
        cls.reader = SnapshotReader(cls.repo_path, commit_ref=cls.commit)
        cls.verifier = EvidenceVerifier(cls.reader)
        cls.c_index = CMemoryIndex(cls.reader)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def test_pi_tool_bridge_structural_tools_and_citation_check(self) -> None:
        tb = MemoryToolbelt(self.reader, c_index=self.c_index)
        bridge = PiToolBridgeServer(
            toolbelt=tb,
            submit_validator=lambda cand: validate_and_normalize_agent_output(cand, "REFINER", "scan_b", self.verifier),
        )
        bridge.start()
        try:
            def _post(route: str, body: Dict[str, Any]) -> Dict[str, Any]:
                req = urllib.request.Request(
                    f"{bridge.base_url}/{route}",
                    data=json.dumps(body).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "X-Memtwo-Token": bridge.token},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            sym = _post("code_find_symbol", {"symbol": "parse_req"})
            self.assertTrue(sym["ok"])
            self.assertEqual(sym["matches"][0]["file_path"], "src/core.c")

            bad = _post(
                "submit_role_output",
                {
                    "output": {
                        "role": "REFINER",
                        "refinement_stance": "concede_breach",
                        "new_evidences": [{"evidence_id": "E1", "file_path": "src/core.c", "start_line": 9999, "end_line": 9999, "explanation": "bad"}],
                    }
                },
            )
            self.assertFalse(bad["ok"])

            good = _post(
                "submit_role_output",
                {
                    "output": {
                        "role": "REFINER",
                        "refinement_stance": "concede_breach",
                        "rebuttal_summary": "Confirmed.",
                        "new_evidences": [{"evidence_id": "E1", "file_path": "src/core.c", "start_line": 27, "end_line": 32, "explanation": "ok"}],
                    }
                },
            )
            self.assertTrue(good["ok"])
            self.assertIsNotNone(bridge.state_holder["validated_output"])
        finally:
            bridge.stop()

    def test_native_llm_adapter_react_loop(self) -> None:
        tb = MemoryToolbelt(self.reader, c_index=self.c_index)
        task_in = AgentTaskInput(
            scan_id="scan_llm",
            git_commit=self.commit,
            task_id="task_ref_1",
            role="REFINER",
            task_type=TaskType.CEGAR_REFINE,
            question="Verify blocking guard in src/core.c.",
            scope=ScanScope(),
            build_config=BuildConfigSpec(),
            budget_max_lines=300,
            budget_max_calls=5,
            budget_max_tokens=15000,
            max_prompt_context_tokens=3500,
            tool_read_window_lines=60,
        )

        responses: List[_FakeResponse] = [
            _FakeResponse(
                {
                    "usage": {
                        "prompt_tokens": 800,
                        "completion_tokens": 50,
                        "total_tokens": 850,
                        "prompt_tokens_details": {"cached_tokens": 0},
                        "completion_tokens_details": {"reasoning_tokens": 30},
                    },
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "tc_1",
                                        "type": "function",
                                        "function": {
                                            "name": "snapshot_read_lines",
                                            "arguments": json.dumps({"file_path": "src/core.c", "start_line": 20, "end_line": 33}),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                }
            ),
            _FakeResponse(
                {
                    "usage": {
                        "prompt_tokens": 1000,
                        "completion_tokens": 110,
                        "total_tokens": 1110,
                        "prompt_tokens_details": {"cached_tokens": 750},
                        "completion_tokens_details": {"reasoning_tokens": 60},
                    },
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "tc_2",
                                        "type": "function",
                                        "function": {
                                            "name": "submit_role_output",
                                            "arguments": json.dumps(
                                                {
                                                    "output": {
                                                        "role": "REFINER",
                                                        "refinement_stance": "concede_breach",
                                                        "rebuttal_summary": "Verified no guard.",
                                                        "new_evidences": [
                                                            {"evidence_id": "E1", "file_path": "src/core.c", "start_line": 27, "end_line": 32, "explanation": "ok"}
                                                        ],
                                                    }
                                                }
                                            ),
                                        },
                                    }
                                ],
                            }
                        }
                    ],
                }
            ),
        ]

        idx = [0]

        def _fake_post(self_client, url, **kwargs):
            r = responses[min(idx[0], len(responses) - 1)]
            idx[0] += 1
            return r

        adapter = NativeLLMAdapter(provider="openai", model="gpt-4.1", api_key="sk-mock")
        with patch("httpx.Client.post", new=_fake_post):
            res = adapter.run_task(task_in, tb, self.verifier)

        self.assertIsNotNone(res.output)
        assert res.output is not None
        self.assertEqual(res.output.refinement_stance, "concede_breach")
        self.assertEqual(res.usage.model_calls, 2)
        self.assertEqual(res.usage.cached_prompt_tokens, 750)
        self.assertEqual(res.usage.cache_tracked_prompt_tokens, 1800)
        self.assertEqual(res.usage.reasoning_tokens, 90)

    def test_invalid_regex_and_forced_finalization_are_recoverable(self) -> None:
        # An invalid regex is a routine model mistake; it must be returned as a tool
        # error rather than aborting the whole session as an "LLM API" failure.
        tb = MemoryToolbelt(self.reader, c_index=self.c_index)
        state: Dict[str, Any] = {"validated_output": None, "last_errors": [], "budget_exceeded": False}
        bad = dispatch_tool_call(
            "snapshot_search_text",
            {"query": "parse_req(", "is_regex": True},
            tb,
            lambda candidate: (None, []),
            state,
        )
        self.assertFalse(bad["ok"])
        self.assertIn("regular expression", bad["error"].lower())
        good = dispatch_tool_call("snapshot_search_text", {"query": "parse_req"}, tb, lambda candidate: (None, []), state)
        self.assertTrue(good["ok"])

        # If the model keeps trying side-effect tools after the exploration allowance,
        # the adapter must reject them and reserve final turns for a valid submission.
        task_in = AgentTaskInput(
            scan_id="scan_force",
            git_commit=self.commit,
            task_id="task_ref_force",
            role="REFINER",
            task_type=TaskType.CEGAR_REFINE,
            question="Verify blocking guard in src/core.c.",
            scope=ScanScope(),
            build_config=BuildConfigSpec(),
            budget_max_lines=300,
            budget_max_calls=6,
            budget_max_tokens=15000,
            max_prompt_context_tokens=3500,
            tool_read_window_lines=60,
        )
        read_call = {
            "id": "tc_read",
            "type": "function",
            "function": {
                "name": "snapshot_read_lines",
                "arguments": json.dumps({"file_path": "src/core.c", "start_line": 20, "end_line": 33}),
            },
        }
        late_wiki_call = {
            "id": "tc_late_wiki",
            "type": "function",
            "function": {"name": "wiki_write", "arguments": json.dumps({"subject": "late", "summary": "too late"})},
        }
        valid_submit = {
            "id": "tc_submit",
            "type": "function",
            "function": {
                "name": "submit_role_output",
                "arguments": json.dumps(
                    {
                        "output": {
                            "role": "REFINER",
                            "refinement_stance": "concede_breach",
                            "rebuttal_summary": "Submitted from bounded forced-finalization turn.",
                            "new_evidences": [
                                {"evidence_id": "E1", "file_path": "src/core.c", "start_line": 27, "end_line": 32, "explanation": "ok"}
                            ],
                        }
                    }
                ),
            },
        }

        def _resp(tool_calls: List[Dict[str, Any]]) -> _FakeResponse:
            return _FakeResponse(
                {
                    "usage": {"prompt_tokens": 400, "completion_tokens": 40, "total_tokens": 440},
                    "choices": [{"message": {"role": "assistant", "content": None, "tool_calls": tool_calls}}],
                }
            )

        # max calls 6 => first 3 calls exploration, next calls forced finalization.
        responses = [_resp([read_call]), _resp([read_call]), _resp([read_call]), _resp([late_wiki_call]), _resp([valid_submit])]
        seen_forced_tool_sets: List[List[str]] = []
        idx = [0]

        def _fake_post(self_client, url, **kwargs):
            seen_forced_tool_sets.append([t["function"]["name"] for t in kwargs["json"]["tools"]])
            r = responses[min(idx[0], len(responses) - 1)]
            idx[0] += 1
            return r

        adapter = NativeLLMAdapter(provider="openai", model="gpt-4.1", api_key="sk-mock")
        tb2 = MemoryToolbelt(self.reader, c_index=self.c_index)
        with patch("httpx.Client.post", new=_fake_post):
            res = adapter.run_task(task_in, tb2, self.verifier)
        self.assertIsNotNone(res.output)
        assert res.output is not None
        self.assertIn("forced-finalization", res.output.rebuttal_summary)
        self.assertEqual(seen_forced_tool_sets[3], ["submit_role_output"])
        self.assertEqual(seen_forced_tool_sets[4], ["submit_role_output"])
        self.assertEqual(res.usage.model_calls, 5)
        # The rejected late wiki_write must not have persisted any card.
        self.assertFalse(bool(tb2.codewiki and tb2.codewiki.session_written_cards))

    def test_reasoning_history_is_bounded_without_mutating_input(self) -> None:
        old_reasoning = "a" * 50000
        latest_reasoning = "b" * 50000
        messages = [
            {"role": "system", "content": "rules"},
            {"role": "user", "content": "assignment"},
            {"role": "assistant", "content": "", "reasoning_content": old_reasoning, "tool_calls": []},
            {"role": "tool", "tool_call_id": "x", "content": "old output"},
            {"role": "assistant", "content": "", "reasoning_content": latest_reasoning, "tool_calls": []},
            {"role": "tool", "tool_call_id": "y", "content": "latest output"},
        ]
        out = ContextBudgeter.compact_message_history(messages, soft_token_limit=1000, max_recent_reasoning_tokens=500)
        self.assertEqual(len(out), len(messages))
        self.assertEqual(messages[2]["reasoning_content"], old_reasoning)  # input not mutated
        self.assertLess(estimate_tokens(out[2]["reasoning_content"]), 40)
        self.assertLessEqual(estimate_tokens(out[4]["reasoning_content"]), 500)
        self.assertTrue(out[4]["reasoning_content"].endswith("b" * 100))
        self.assertLess(sum(estimate_tokens(str(m.get("reasoning_content", ""))) for m in out), 600)

    def test_coerce_llm_payload_loc_verdicts_dimensions_and_wiki(self) -> None:
        # 1. REPORTER `loc` + `claim` evidence syntax
        rep_out, rep_errs = validate_and_normalize_agent_output(
            {
                "role": "REPORTER",
                "new_evidences": [
                    {"evidence_id": "E1", "loc": "src/core.c:27-32", "claim": "missing_guard"},
                    {"loc": "src/core.c:L28", "claim": "single line citation"},
                ],
                "vuln_report_draft": {
                    "title": "Out-of-bounds write in parse_req",
                    "asset": "src/core.c",
                    "weakness_primary": "CWE-787",
                    "description_markdown": "Bounds check missing.",
                    "impact_markdown": "Memory corruption.",
                },
            },
            expected_role="REPORTER",
            scan_id="scan_c",
            verifier=self.verifier,
        )
        self.assertEqual(rep_errs, [])
        assert rep_out is not None
        self.assertEqual(len(rep_out.new_evidences), 2)
        self.assertEqual(rep_out.new_evidences[0].file_path, "src/core.c")
        self.assertEqual((rep_out.new_evidences[0].start_line, rep_out.new_evidences[0].end_line), (27, 32))
        self.assertEqual((rep_out.new_evidences[1].start_line, rep_out.new_evidences[1].end_line), (28, 28))

        # 2. FALSIFIER preliminary_verdict synonyms + dimension + wiki_updates aliases
        fal_out, fal_errs = validate_and_normalize_agent_output(
            {
                "role": "FALSIFIER",
                "new_evidences": [{"evidence_id": "E1", "loc": "src/core.c:27-32", "explanation": "write"}],
                "challenges": [
                    {
                        "unit_id": "unit_1",
                        "contract_id": "ctr_1",
                        "dimension": "open_assumption_breach",
                        "perturbation_kind": "open_assumption_breach",
                        "title": "Unchecked write",
                        "broken_invariant": "len <= cap",
                        "perturbation_trigger": "oversized packet",
                        "preliminary_verdict": "refuted",
                        "evidence_ids": ["E1"],
                    },
                    {
                        "unit_id": "unit_1",
                        "contract_id": "ctr_2",
                        "dimension": "bounds",
                        "perturbation_kind": "bounds_arithmetic_mismatch",
                        "title": "Tentative signal",
                        "broken_invariant": "n < cap",
                        "perturbation_trigger": "wraparound",
                        "preliminary_verdict": "needs_review",
                        "evidence_ids": ["E1"],
                    },
                ],
                "wiki_updates": [
                    {"topic": "parse_req", "content": "Parses packet body without bounds guard.", "type": "guard"},
                    {"subject": "buf", "invariants_noted": ["cap == 64"]},
                ],
            },
            expected_role="FALSIFIER",
            scan_id="scan_c",
            verifier=self.verifier,
        )
        self.assertEqual(fal_errs, [])
        assert fal_out is not None
        self.assertEqual(fal_out.challenges[0].preliminary_verdict.value, "excluded_on_path")
        self.assertEqual(fal_out.challenges[0].dimension.value, "bounds")
        self.assertEqual(fal_out.challenges[1].preliminary_verdict.value, "to_be_confirmed")
        self.assertEqual(len(fal_out.wiki_updates), 2)
        self.assertEqual(fal_out.wiki_updates[0].card_type, "guard_note")

        # 3. SCOUT descriptive risk_dimensions normalized to canonical 4D enum
        sc_out, sc_errs = validate_and_normalize_agent_output(
            {
                "role": "SCOUT",
                "focus_units": [
                    {
                        "name": "parser_core",
                        "primary_files": ["src/core.c"],
                        "risk_dimensions": ["integer_overflow", "double_free", "oom_handling", "reentrancy"],
                    }
                ],
            },
            expected_role="SCOUT",
            scan_id="scan_c",
            verifier=self.verifier,
        )
        self.assertEqual(sc_errs, [])
        assert sc_out is not None
        self.assertEqual(
            [d.value for d in sc_out.focus_units[0].risk_dimensions],
            ["bounds", "lifetime", "state_atomicity", "type_aliasing"],
        )


if __name__ == "__main__":
    unittest.main()
