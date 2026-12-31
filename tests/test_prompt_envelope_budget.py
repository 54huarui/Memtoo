"""Regression tests for Issue #14: prompt envelope budget with prefetched source blocks and valid JSON preservation."""

from __future__ import annotations

import json
import re
import unittest
from typing import Any, Dict, List

from memtwo.context_budget import estimate_tokens
from memtwo.models import AgentTaskInput, EvidenceRecord, ScanScope, TaskType
from memtwo.prompts import build_role_prompts


def _extract_envelope_json(user_prompt: str) -> str:
    match = re.search(
        r"## Bounded Context Envelope\s*```json\s*(.*?)\s*```",
        user_prompt,
        flags=re.DOTALL,
    )
    assert match is not None, "Bounded Context Envelope block not found in user_prompt"
    return match.group(1)


def _make_large_reporter_input(
    *,
    max_prompt_context_tokens: int,
    with_prefetch: bool = True,
) -> AgentTaskInput:
    """Creates a realistic ~6,600-7,400 token REPORTER envelope (above the old 5,500 cap)."""
    axioms: List[Dict[str, Any]] = [
        {
            "category": "memory_domain",
            "title": f"Request Pool Axiom {i}",
            "statement": f"Pool allocation domain rule #{i}: " + ("request-scoped memory is swept on reset; " * 14),
            "implication": f"Dangling pointer across request reuse #{i}: " + ("global pointers must not retain pool buffers; " * 8),
            "anchors": [f"ngx_palloc_{i}", f"ngx_destroy_pool_{i}"],
        }
        for i in range(6)
    ]
    wiki_cards: List[Dict[str, Any]] = [
        {
            "type": "subsystem_contract",
            "subject": f"ngx_http_module_{i}",
            "files": [f"src/http/ngx_http_mod_{i}.c"],
            "summary": f"Summary for module {i}: " + ("handles untrusted wire frames and shared cache entries; " * 16),
            "invariants": [f"Invariant {i}.{j}: buffer length must not exceed allocated slab." for j in range(3)],
            "open_risks": [f"Risk {i}: unchecked pointer retention after pool reset."],
        }
        for i in range(4)
    ]
    evidences = [
        EvidenceRecord(
            evidence_id=f"ev_{i}",
            scan_id="scan_issue14",
            file_path=f"src/http/ngx_http_mod_{i}.c",
            start_line=100 + i * 10,
            end_line=120 + i * 10,
            claim_type="arbiter_reread",
            explanation=f"Verified line range {i}: " + ("buffer index exceeds allocated capacity on crafted input; " * 6),
        )
        for i in range(8)
    ]
    witness_steps = [
        {
            "step_index": step,
            "phase": "input_ingest" if step == 1 else ("consumer_deref" if step == 10 else "state_propagate"),
            "symbol": f"ngx_step_fn_{step}",
            "file_path": f"src/http/ngx_step_{step}.c",
            "line": 200 + step * 7,
            "state_effect": (
                f"Step {step} semantic effect: "
                + ("attacker-controlled header drives length arithmetic and pointer propagation through parser state; " * 6)
            ),
            "evidence_ids": [f"ev_{step % 8}"],
        }
        for step in range(1, 11)
    ]
    role_context: Dict[str, Any] = {
        "repo_id": "nginx-1.31.11",
        "invariant_focus": "all",
        "contract": {
            "contract_id": "ctr_issue14",
            "dimension": "bounds",
            "subject_symbol": "ngx_http_parse_frame",
            "file_path": "src/http/ngx_http_frame.c",
            "line": 412,
            "guarantee": "Guarantee: " + ("frame buffer allocated to fixed header size before parsing; " * 10),
            "assumption": "Assumption: " + ("downstream consumer assumes payload length never exceeds capacity; " * 10),
        },
        "challenge": {
            "challenge_id": "chal_issue14",
            "cwe_id": "CWE-787",
            "title": "Heap OOB Write in ngx_http_parse_frame via Crafted Length",
            "root_cause_file": "src/http/ngx_http_frame.c",
            "root_cause_line": 412,
            "root_cause_symbol": "ngx_http_parse_frame",
            "broken_invariant": "Broken invariant: " + ("unsigned length subtraction wraps past allocated buffer tail; " * 10),
            "perturbation_trigger": "Trigger: " + ("send crafted frame with short header and oversized padding byte; " * 10),
            "witness_steps": witness_steps,
        },
        "finding": {
            "finding_id": "find_issue14_critical_sentinel",
            "verdict": "supported_risk",
            "cwe_id": "CWE-787",
            "title": "Confirmed Heap Buffer Overflow in ngx_http_parse_frame",
            "primary_file": "src/http/ngx_http_frame.c",
            "primary_line": 412,
            "primary_symbol": "ngx_http_parse_frame",
            "arbiter_rationale": "Confirmed rationale: " + ("verified reachable out-of-bounds write with no production guard; " * 12),
            "remediation_guidance": ["Validate padding_length < payload_len before subtracting."],
        },
    }
    prefetch = (
        [
            {
                "file_path": "src/http/ngx_http_frame.c",
                "start_line": 395,
                "end_line": 430,
                "labels": ["finding:ngx_http_parse_frame"],
                "content": "\n".join(f"{ln:4d} | buf[pos++] = src[{ln}];" for ln in range(395, 431)),
            },
            {
                "file_path": "src/http/ngx_step_10.c",
                "start_line": 260,
                "end_line": 295,
                "labels": ["step#10[consumer_deref]:ngx_step_fn_10"],
                "content": "\n".join(f"{ln:4d} | memcpy(dst, p->data, p->len + {ln});" for ln in range(260, 296)),
            },
        ]
        if with_prefetch
        else []
    )
    return AgentTaskInput(
        scan_id="scan_issue14",
        git_commit="abcdef1234567890abcdef1234567890abcdef12",
        task_id="task_reporter_issue14",
        role="REPORTER",
        task_type=TaskType.WRITE_REPORT,
        question="Draft a bilingual HackerOne-standard vulnerability report for the confirmed finding.",
        scope=ScanScope(),
        build_config={"config_id": "default_release"},
        budget_max_lines=12000,
        budget_max_calls=14,
        budget_max_tokens=5000000,
        max_prompt_context_tokens=max_prompt_context_tokens,
        max_session_context_tokens=128000,
        tool_read_window_lines=140,
        axioms_digest=axioms,
        relevant_wiki_cards=wiki_cards,
        evidence_refs=evidences,
        role_context=role_context,
        prefetched_source_blocks=prefetch,
    )


class TestPromptEnvelopeBudget(unittest.TestCase):
    def test_prefetch_does_not_impose_5500_cap_when_budget_allows_full_envelope(self) -> None:
        """Issue #14: ~6,500-token REPORTER envelope with prefetched source must NOT be capped at 5,500."""
        for cap in (10000, 24000):
            with self.subTest(max_prompt_context_tokens=cap):
                task_in = _make_large_reporter_input(max_prompt_context_tokens=cap, with_prefetch=True)
                sys_p, usr_p = build_role_prompts(task_in)
                env_str = _extract_envelope_json(usr_p)

                # Confirm the test fixture genuinely exceeds the old 5,500-token hard cap.
                self.assertGreater(estimate_tokens(env_str), 5500)
                self.assertNotIn("/* ...context capped", usr_p)

                # Envelope must be 100% valid JSON with full `finding` and `challenge` intact.
                parsed = json.loads(env_str)
                self.assertEqual(parsed["role_context"]["finding"]["finding_id"], "find_issue14_critical_sentinel")
                self.assertEqual(parsed["role_context"]["finding"]["primary_symbol"], "ngx_http_parse_frame")
                self.assertEqual(len(parsed["role_context"]["challenge"]["witness_steps"]), 10)
                self.assertEqual(len(parsed["codewiki_relevant_cards"]), 4)
                self.assertEqual(len(parsed["prior_evidences"]), 8)

                # Prefetched source windows still fit into the remaining budget cleanly.
                self.assertIn("## Prefetched Pinned-Commit Source Windows", usr_p)
                self.assertIn("ngx_http_frame.c", usr_p)
                self.assertLessEqual(estimate_tokens(sys_p) + estimate_tokens(usr_p), cap)

    def test_tight_budget_preserves_valid_parseable_json_and_finding(self) -> None:
        """Issue #14: when remaining budget is genuinely insufficient, envelope must remain valid JSON."""
        for cap in (6000, 4200, 2800, 2000):
            with self.subTest(max_prompt_context_tokens=cap):
                task_in = _make_large_reporter_input(max_prompt_context_tokens=cap, with_prefetch=True)
                sys_p, usr_p = build_role_prompts(task_in)
                env_str = _extract_envelope_json(usr_p)

                self.assertNotIn("/* ...context capped", usr_p)
                parsed = json.loads(env_str)
                self.assertIsInstance(parsed, dict)
                self.assertEqual(parsed["task_id"], "task_reporter_issue14")
                self.assertLessEqual(estimate_tokens(sys_p) + estimate_tokens(usr_p), cap)

                # Under moderate tightness (6000 / 4200), high-priority `finding` and `challenge` survive!
                if cap >= 4200:
                    rc = parsed["role_context"]
                    self.assertIn("finding", rc)
                    self.assertEqual(rc["finding"]["finding_id"], "find_issue14_critical_sentinel")
                    self.assertEqual(rc["finding"]["primary_file"], "src/http/ngx_http_frame.c")
                    self.assertEqual(rc["finding"]["primary_line"], 412)

    def test_stage1_lossless_compact_json_avoids_dropping_fields_near_boundary(self) -> None:
        """When indented JSON slightly exceeds budget but compact JSON fits, zero data is dropped."""
        base = _make_large_reporter_input(max_prompt_context_tokens=24000, with_prefetch=True)
        sys_full, usr_full = build_role_prompts(base)
        pretty_env = _extract_envelope_json(usr_full)
        compact_env = json.dumps(json.loads(pretty_env), ensure_ascii=False, separators=(",", ":"))
        pretty_toks = estimate_tokens(pretty_env)
        compact_toks = estimate_tokens(compact_env)
        self.assertLess(compact_toks, pretty_toks)

        # Pick a budget right between compact_toks and pretty_toks (plus prompt overhead)
        overhead = estimate_tokens(sys_full) + estimate_tokens(usr_full) - pretty_toks
        tight_cap = overhead + compact_toks + 220
        self.assertLess(tight_cap, overhead + pretty_toks)

        tight_in = _make_large_reporter_input(max_prompt_context_tokens=tight_cap, with_prefetch=False)
        sys_t, usr_t = build_role_prompts(tight_in)
        env_t = _extract_envelope_json(usr_t)
        parsed = json.loads(env_t)
        self.assertNotIn("_context_trimmed", parsed)
        self.assertEqual(parsed["role_context"]["finding"]["finding_id"], "find_issue14_critical_sentinel")
        self.assertEqual(len(parsed["codewiki_relevant_cards"]), 4)
        self.assertLessEqual(estimate_tokens(sys_t) + estimate_tokens(usr_t), tight_cap)


if __name__ == "__main__":
    unittest.main()
