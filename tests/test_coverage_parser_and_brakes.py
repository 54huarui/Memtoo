"""Regression tests for GNU/Allman C parsing, non-production filtering, enclosing function headers,
multi-region file slicing, OOM routing precision, P1 pivot brakes, per-role call caps, and breadth-lane scheduling.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from memtwo.adapters.base import AdapterRunResult, AgentAdapter
from memtwo.c_analyzer import CMemoryIndex, is_non_production_path
from memtwo.models import (
    AgentTaskInput,
    AgentTaskOutput,
    BudgetSpec,
    EvidenceRecord,
    InvariantDimension,
    MemoryContract,
    PerturbationChallenge,
    PerturbationKind,
    ReadRange,
    ScanScope,
    StopReason,
    TaskRecord,
    TaskStatus,
    TaskType,
    UsageStats,
    Verdict,
    WitnessStep,
)
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.snapshot import SnapshotReader
from memtwo.storage import SQLiteStore
from memtwo.toolbelt import MemoryToolbelt


def _init_git_repo(root: Path, files: Dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    for cmd in (
        ["git", "init"],
        ["git", "config", "user.email", "test@memtwo.local"],
        ["git", "config", "user.name", "Memtwo Test"],
        ["git", "add", "-A"],
        ["git", "commit", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=str(root), check=True, capture_output=True)
    return root


GNU_RDATA_C = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef int (*rdata_fn)(unsigned char *, size_t);

static int32_t
read_svcb_rdata(void *domains,
                uint16_t rdlength,
                unsigned char *packet,
                size_t pktlen,
                int flags ATTR_UNUSED)
{
    uint16_t size = 0;
    size_t pos = 0;
    unsigned char tmp[64];
    int pad0 = 0;
    int pad1 = 1;
    int pad2 = 2;
    int pad3 = 3;
    int pad4 = 4;
    int pad5 = 5;
    int pad6 = 6;
    int pad7 = 7;
    int pad8 = 8;
    int pad9 = 9;
    int pad10 = 10;
    int pad11 = 11;
    int pad12 = 12;
#ifdef EXTRA_CHECK
    if (pktlen > 4) {
#else
    if (pktlen > 2) {
#endif
        size = (uint16_t)(size + rdlength + 2);
        memcpy(tmp, packet, size & 0x3f);
        pos += tmp[0];
    }
    return (int32_t)(pos + pad0 + pad1 + pad2 + pad3 + pad4 + pad5 + pad6 + pad7 + pad8 + pad9 + pad10 + pad11 + pad12);
}

static int
print_apl(unsigned char *out, size_t out_len,
          const unsigned char *rdata, size_t rdlength)
{
    unsigned char addr[16];
    size_t n = rdlength < 16 ? rdlength : 16;
    if (out_len > n) {
        memmove(addr, rdata, n);
        out[0] = addr[0];
        return (int)n;
    }
    return 0;
}

static const char *cmd_map[] = {"a", "b", "c"};

static int _logger_parse_ise(unsigned char *buf, size_t len) {
    unsigned int idx = buf[0];
    const char *name = cmd_map[idx];
    return (int)(name[0] + buf[len ? len - 1 : 0]);
}

static void usage(void) {
    char buf[128];
    memset(buf, 0, sizeof(buf));
    memset(buf, 1, sizeof(buf));
""" + "\n".join(f"    buf[{i % 16}] = (char){i};" for i in range(130)) + """
}

static const rdata_fn g_dispatch[] = {
    (rdata_fn)read_svcb_rdata,
    (rdata_fn)print_apl,
    (rdata_fn)_logger_parse_ise,
};
"""

TESTAPP_C = """\
#include <sys/socket.h>
#include <string.h>

int start_server(int fd, char *buf, size_t len) {
    recv(fd, buf, len, 0);
    memcpy(buf, "hello", 5);
""" + "\n".join(f"    buf[{i % 4}] = (char){i};" for i in range(130)) + """
    return 0;
}
"""

HEADER_ONLY_PARSER_H = """\
#ifndef GENERIC_PARSER_H
#define GENERIC_PARSER_H
#include <stddef.h>
#include <string.h>
""" + "\n".join(
    f"""
static inline int parse_field_{k}(unsigned char *buf, size_t len) {{
    unsigned char scratch[32];
    size_t acc = 0;
    if (len > 4) {{
        memcpy(scratch, buf, 4);
        acc += buf[0] + buf[1] + scratch[0];
    }}
""" + "\n".join(f"    acc += (len > {j}) ? buf[{j % 4}] : 0;" for j in range(30)) + """
    return (int)acc;
}}
"""
    for k in range(4)
) + "\n#endif\n"


class TestCoverageParserAndBrakes(unittest.TestCase):
    def test_gnu_multiline_parser_callback_detection_and_enclosing_header(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _init_git_repo(
                Path(td) / "repo",
                {
                    "src/rdata.c": GNU_RDATA_C,
                    "testapp.c": TESTAPP_C,
                    "cmake/haswell.test.c": "int main(void) { return 0; }\n",
                    "src/generic/parser.h": HEADER_ONLY_PARSER_H,
                },
            )
            reader = SnapshotReader(repo, "HEAD", ScanScope())
            idx = CMemoryIndex(reader)
            idx.ensure_built()

            # 1. GNU multi-line return type + multi-line params + #ifdef branch functions extracted cleanly
            self.assertIn("read_svcb_rdata", idx.functions)
            self.assertIn("print_apl", idx.functions)
            self.assertIn("_logger_parse_ise", idx.functions)
            self.assertNotIn("ATTR_UNUSED", idx.functions)

            # 2. Dispatch-table callbacks marked `address_taken` + narrow-int & indexed-read signals captured
            svcb = idx.functions["read_svcb_rdata"][0]
            self.assertTrue(svcb.address_taken)
            self.assertTrue(svcb.has_narrow_int)
            ise = idx.functions["_logger_parse_ise"][0]
            self.assertTrue(ise.address_taken)
            self.assertGreaterEqual(ise.indexed_reads, 2)

            # 3. Non-production files (`testapp.c`, `cmake/haswell.test.c`) excluded from prod tiers, `usage()` excluded from heavy_functions
            self.assertTrue(is_non_production_path("testapp.c"))
            self.assertTrue(is_non_production_path("cmake/haswell.test.c"))
            self.assertFalse(is_non_production_path("src/rdata.c"))
            self.assertFalse(is_non_production_path("src/attestation.c"))
            self.assertFalse(is_non_production_path("vendor/mcmc/mcmc.c"))
            self.assertFalse(is_non_production_path("compat/snprintf.c"))
            self.assertFalse(is_non_production_path("tools/cli.c"))
            self.assertFalse(is_non_production_path("src/net_driver.c"))

            part = {m["file_path"]: m for m in idx.build_subsystem_partition()}
            self.assertEqual(part["src/rdata.c"]["surface_tier"], "remote_or_external_parser")
            self.assertNotIn("usage", [h["name"] for h in part["src/rdata.c"]["heavy_functions"]])
            self.assertEqual(part["testapp.c"]["surface_tier"], "non_production_or_test")
            self.assertEqual(part["testapp.c"]["heavy_functions"], [])
            self.assertEqual(part["cmake/haswell.test.c"]["surface_tier"], "non_production_or_test")
            # Header-only parser with >= 3 functions & >= 100 lines is included!
            self.assertIn("src/generic/parser.h", part)
            self.assertEqual(part["src/generic/parser.h"]["surface_tier"], "remote_or_external_parser")

            # 4. Mid-function read_lines() auto-attaches enclosing function signature + `uint16_t size` declaration!
            tb = MemoryToolbelt(reader, c_index=idx, read_window_cap=20)
            # Jump past `uint16_t size = 0;` (around line 14) straight to line 26 inside read_svcb_rdata
            res = tb.read_lines("src/rdata.c", 26, 40)
            self.assertIn("enclosing_function_header", res)
            hdr = res["enclosing_function_header"]
            self.assertEqual(hdr["function"], "read_svcb_rdata")
            self.assertIn("uint16_t size", hdr["header_content"])

    def test_oom_routing_does_not_misclassify_normal_path_malloc_or_realloc_bugs(self) -> None:
        realloc_uaf = MemoryContract(
            unit_id="u1",
            dimension=InvariantDimension.LIFETIME,
            subject_symbol="grow_buf",
            memory_object="p",
            file_path="src/buf.c",
            line=10,
            guarantee="realloc() or expand_buf() may relocate backing storage",
            assumption="Raw pointer p remains valid across realloc without refresh",
            vulnerability_hypothesis_hint="Dangling pointer UAF after realloc relocation",
        )
        malloc_overflow = MemoryContract(
            unit_id="u1",
            dimension=InvariantDimension.BOUNDS,
            subject_symbol="alloc_items",
            memory_object="items",
            file_path="src/buf.c",
            line=20,
            guarantee="Allocates buffer via malloc(count * stride)",
            assumption="count * stride does not integer overflow before memcpy",
            vulnerability_hypothesis_hint="Integer wraparound in malloc size causes heap OOB write",
        )
        plain_oom = MemoryContract(
            unit_id="u1",
            dimension=InvariantDimension.STATE_ATOMICITY,
            subject_symbol="init_ctx",
            memory_object="ctx",
            file_path="src/buf.c",
            line=30,
            guarantee="malloc(sizeof(*ctx)) may return NULL on OOM",
            assumption="Caller dereferences ctx without NULL check",
            vulnerability_hypothesis_hint="Unchecked malloc returns NULL on allocation failure",
        )
        longjmp_oom = MemoryContract(
            unit_id="u1",
            dimension=InvariantDimension.STATE_ATOMICITY,
            subject_symbol="parse_req",
            memory_object="table->entries",
            file_path="src/req.c",
            line=40,
            guarantee="Sets active=1 before emalloc which calls zend_bailout longjmp on OOM",
            assumption="shutdown expects entries initialized when active==1",
            vulnerability_hypothesis_hint="OOM longjmp bailout leaves torn state",
        )

        self.assertFalse(MemtwoOrchestrator._is_oom_only_contract(realloc_uaf, has_nonlocal_oom=False))
        self.assertFalse(MemtwoOrchestrator._is_oom_only_contract(malloc_overflow, has_nonlocal_oom=False))
        self.assertTrue(MemtwoOrchestrator._is_oom_only_contract(plain_oom, has_nonlocal_oom=False))
        self.assertFalse(MemtwoOrchestrator._is_oom_only_contract(longjmp_oom, has_nonlocal_oom=True))

    def test_pivot_brakes_per_role_budgets_and_breadth_lane_claiming(self) -> None:
        # 1. Per-role call ceilings
        b = BudgetSpec()
        self.assertEqual(b.max_calls_for_role("BUILDER"), 48)
        self.assertEqual(b.max_calls_for_role("FALSIFIER"), 36)
        self.assertEqual(b.max_calls_for_role("REFINER"), 24)
        self.assertEqual(b.max_calls_for_role("ARBITER"), 24)
        self.assertEqual(b.max_calls_for_role("REPORTER"), 14)
        self.assertEqual(b.max_session_context_tokens, 128000)
        small_b = BudgetSpec(task_max_model_calls=10)
        self.assertEqual(small_b.max_calls_for_role("BUILDER"), 10)

        # 2. Breadth lane claims BUILD_CONTRACTS ahead of higher-priority REFINER when preferred,
        #    and falls back to global priority once BUILD_CONTRACTS is drained.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _init_git_repo(tmp / "repo", {"src/rdata.c": GNU_RDATA_C})
            store = SQLiteStore(tmp / "memtwo.db")
            try:
                orch = MemtwoOrchestrator(store=store, adapter=_PivotBrakeStubAdapter())
                scan = orch.create_scan(
                    repo_path=repo,
                    budget=BudgetSpec(max_focus_units=10, max_cegar_rounds=3, max_pivot_tasks=1),
                )
                # Enqueue a high-priority REFINER (28) and a lower-priority BUILD_CONTRACTS (50)
                t_ref = TaskRecord(
                    scan_id=scan.scan_id,
                    task_type=TaskType.CEGAR_REFINE,
                    role="REFINER",
                    target_id="chal_x",
                    question="refine",
                    priority=28,
                )
                t_ref.ensure_id(scan.scan_id)
                t_bld = TaskRecord(
                    scan_id=scan.scan_id,
                    task_type=TaskType.BUILD_CONTRACTS,
                    role="BUILDER",
                    target_id="unit_y",
                    question="build",
                    priority=50,
                )
                t_bld.ensure_id(scan.scan_id)
                store.enqueue_tasks([t_ref, t_bld])

                # Breadth worker prefers BUILD_CONTRACTS over priority-10 SCOUT / priority-28 REFINER
                claimed1 = store.claim_next_ready_task(scan.scan_id, preferred_task_types=(TaskType.BUILD_CONTRACTS,))
                self.assertIsNotNone(claimed1)
                assert claimed1 is not None
                self.assertEqual(claimed1.task_type, TaskType.BUILD_CONTRACTS)

                # Once no BUILD_CONTRACTS remain, breadth worker falls back to highest priority (SCOUT = 10)
                claimed2 = store.claim_next_ready_task(scan.scan_id, preferred_task_types=(TaskType.BUILD_CONTRACTS,))
                self.assertIsNotNone(claimed2)
                assert claimed2 is not None
                self.assertEqual(claimed2.task_type, TaskType.SCOUT_AXIOMS)
            finally:
                store.close()

        # 3. Pivot brakes: generic utility (`safe_strtol`) skipped; duplicate symbol deduplicated;
        #    round-2 excluded pivot NEVER cascades into round 3; max_pivot_tasks enforced!
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _init_git_repo(tmp / "repo", {"src/rdata.c": GNU_RDATA_C})
            store = SQLiteStore(tmp / "memtwo.db")
            try:
                adapter = _PivotBrakeStubAdapter()
                orch = MemtwoOrchestrator(store=store, adapter=adapter)
                scan = orch.create_scan(
                    repo_path=repo,
                    budget=BudgetSpec(max_focus_units=10, max_cegar_rounds=3, max_pivot_tasks=5),
                )
                done = orch.run(scan.scan_id, max_tasks=40)
                self.assertEqual(done.status.value, "completed")
                pivot_count, pivot_syms = store.get_scheduled_pivot_info(scan.scan_id)
                # `safe_strtol` was blocked by generic-utility filter; `read_svcb_rdata` allowed ONCE (r1->r2 only, no r3!)
                self.assertEqual(pivot_count, 1)
                self.assertEqual(pivot_syms, {"read_svcb_rdata"})
                # Verify per-role budgets reached the adapter
                self.assertEqual(adapter.seen_role_call_caps.get("REFINER"), 24)
                self.assertEqual(adapter.seen_role_call_caps.get("ARBITER"), 24)
                self.assertEqual(adapter.seen_role_call_caps.get("BUILDER"), 48)
                self.assertTrue(adapter.builder_saw_fn_map)
            finally:
                store.close()

    def test_multi_region_slicing_on_large_parser_file(self) -> None:
        # Build a 16-function parser file (>= 25 lines each) so regional slicing splits uncovered regions
        funcs = []
        for idx in range(16):
            body = "\n".join(f"    acc += (len > {j}) ? buf[{j % 4}] : 0;" for j in range(22))
            funcs.append(
                f"static int\nparse_handler_{idx}(unsigned char *buf, size_t len) {{\n"
                f"    unsigned char out[32];\n"
                f"    size_t acc = 0;\n"
                f"    if (len > 4) memcpy(out, buf, 4);\n"
                f"{body}\n"
                f"    return (int)acc;\n"
                f"}}\n"
            )
        big_c = "#include <stddef.h>\n#include <string.h>\n\n" + "\n".join(funcs)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _init_git_repo(tmp / "repo", {"src/big_proto.c": big_c})
            store = SQLiteStore(tmp / "memtwo.db")
            try:
                orch = MemtwoOrchestrator(store=store, adapter=_PivotBrakeStubAdapter(emit_challenges=False))
                scan = orch.create_scan(repo_path=repo, budget=BudgetSpec(max_focus_units=10))
                orch.run(scan.scan_id, max_tasks=1)  # Run SCOUT only
                units = store.get_focus_units(scan.scan_id)
                names = [u.name for u in units]
                self.assertTrue(any(n == "surface_big_proto" for n in names))
                self.assertTrue(
                    any("_region" in n for n in names),
                    f"Expected regional companion slice for 16-function parser file, got {names}",
                )
            finally:
                store.close()

    def test_hysteresis_compaction_kv_cache_stability_semantic_stubs_and_hard_cap(self) -> None:
        import json as _json
        from memtwo.context_budget import ContextBudgeter, estimate_tokens

        read_payload = _json.dumps(
            {
                "ok": True,
                "file_path": "rdata.c",
                "total_lines": 4200,
                "start_line": 3290,
                "end_line": 3379,
                "enclosing_function_header": {"function": "read_svcb_rdata", "header_range": "3278-3289"},
                "content": "\n".join(f"{ln:4d} | size += rdlength + {ln};" for ln in range(3290, 3379)),
                "remaining_line_budget": 12000,
            }
        )
        struct_payload = _json.dumps(
            {
                "ok": True,
                "type_name": "req_table_t",
                "found": True,
                "fields": [{"name": "active", "type": "int"}, {"name": "entries", "type": "char **"}],
            }
        )
        msgs = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "task"},
            {"role": "assistant", "content": "", "reasoning_content": "thought 1 " * 200},
            {"role": "tool", "tool_call_id": "t1", "content": read_payload},
            {"role": "assistant", "content": "", "reasoning_content": "thought 2 " * 200},
            {"role": "tool", "tool_call_id": "t2", "content": struct_payload},
            {"role": "assistant", "content": "", "reasoning_content": "thought 3 " * 100},
            {"role": "tool", "tool_call_id": "t3", "content": read_payload},
            {"role": "assistant", "content": "", "reasoning_content": "latest thought"},
            {"role": "tool", "tool_call_id": "t4", "content": "short recent"},
        ]

        # 1. Below high watermark (e.g. 96K): ZERO mutation to prior messages or reasoning_content (100% KV cache prefix match!)
        untouched = ContextBudgeter.compact_message_history(msgs, soft_token_limit=96000, hard_token_limit=128000)
        self.assertEqual(untouched, msgs)

        # 2. Above high watermark: semantic locator stub preserves file/range/function, while compact struct layout stays intact!
        compacted = ContextBudgeter.compact_message_history(
            msgs, soft_token_limit=1200, target_token_limit=600, keep_recent_messages=4, hard_token_limit=4000
        )
        self.assertIn("Read rdata.c:3290-3379 (fn=read_svcb_rdata)", compacted[3]["content"])
        self.assertIn("older tool output compacted", compacted[3]["content"])
        self.assertEqual(compacted[5]["content"], struct_payload)  # Compact struct layout preserved under soft compaction!

        # 3. Hard ceiling emergency safety valve shrinks recent window if still over hard_token_limit
        hard_out = ContextBudgeter.compact_message_history(
            msgs, soft_token_limit=1000, target_token_limit=400, keep_recent_messages=6, hard_token_limit=900
        )
        total_hard = sum(estimate_tokens(_json.dumps(m, ensure_ascii=False)) for m in hard_out)
        self.assertLessEqual(total_hard, 900)

    def test_witness_source_prefetch_injects_merged_windows_and_enclosing_headers(self) -> None:
        from memtwo.context_budget import estimate_tokens
        from memtwo.prompts import build_role_prompts

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _init_git_repo(tmp / "repo", {"src/rdata.c": GNU_RDATA_C})
            reader = SnapshotReader(repo, "HEAD", ScanScope())
            c_idx = CMemoryIndex(reader)
            c_idx.ensure_built()

            t_arb = TaskRecord(
                scan_id="scan_pf",
                task_type=TaskType.ARBITER_VERIFY,
                role="ARBITER",
                target_id="chal_1",
                question="Verify uint16_t size wraparound in read_svcb_rdata",
                context_payload={
                    "contract": {
                        "file_path": "src/rdata.c",
                        "line": 35,
                        "subject_symbol": "read_svcb_rdata",
                        "memory_object": "size",
                    },
                    "challenge": {
                        "root_cause_file": "src/rdata.c",
                        "root_cause_line": 35,
                        "root_cause_symbol": "read_svcb_rdata",
                        "witness_steps": [
                            {
                                "step_index": 1,
                                "phase": "math",
                                "symbol": "read_svcb_rdata",
                                "file_path": "src/rdata.c",
                                "line": 35,
                                "state_effect": "uint16_t wrap",
                            },
                            {
                                "step_index": 2,
                                "phase": "copy",
                                "symbol": "print_apl",
                                "file_path": "src/rdata.c",
                                "line": 48,
                                "state_effect": "memmove",
                            },
                        ],
                    },
                },
            )
            blocks, ranges = MemtwoOrchestrator._build_prefetched_source_blocks(t_arb, reader, c_idx, [])
            self.assertGreaterEqual(len(blocks), 1)
            self.assertGreaterEqual(len(ranges), 1)
            # Overlapping/nearby windows in src/rdata.c merged cleanly and auto-included `uint16_t size` header!
            combined_code = "\n".join(b["content"] for b in blocks)
            self.assertIn("uint16_t size", combined_code)
            self.assertIn("read_svcb_rdata", combined_code)
            self.assertIn("memmove(addr, rdata, n)", combined_code)

            # Rendered cleanly into user_prompt within `max_prompt_context_tokens`
            task_in = AgentTaskInput(
                scan_id="scan_pf",
                git_commit=reader.git_commit,
                task_id="task_arb_pf",
                role="ARBITER",
                task_type=TaskType.ARBITER_VERIFY,
                question=t_arb.question,
                scope=ScanScope(),
                build_config={"config_id": "default"},
                budget_max_lines=12000,
                budget_max_calls=24,
                budget_max_tokens=5000000,
                max_prompt_context_tokens=10000,
                max_session_context_tokens=128000,
                tool_read_window_lines=140,
                role_context=t_arb.context_payload,
                prefetched_source_blocks=blocks,
            )
            sys_p, usr_p = build_role_prompts(task_in)
            self.assertIn("## Prefetched Pinned-Commit Source Windows", usr_p)
            self.assertIn("uint16_t size", usr_p)
            self.assertLessEqual(estimate_tokens(sys_p) + estimate_tokens(usr_p), 10000)

            # SCOUT/BUILDER do not get witness prefetch
            t_scout = TaskRecord(scan_id="scan_pf", task_type=TaskType.SCOUT_AXIOMS, role="SCOUT", target_id="root", question="scout")
            s_blocks, _ = MemtwoOrchestrator._build_prefetched_source_blocks(t_scout, reader, c_idx, [])
            self.assertEqual(s_blocks, [])

    def test_challenge_root_cause_dedup_evidence_folding_and_escape_valve(self) -> None:
        # 1. Pure matching rules: exact line & tight nearby line with identifier overlap match;
        #    adjacent lines with different bug families (e.g. pem.c:296 OOB_READ vs 297 OOB_WRITE) NEVER false-merge!
        def _mk_ch(cid: str, fp: str, sym: str, ln: int, cwe: str, title: str, inv: str, entry: str = "entryA") -> PerturbationChallenge:
            return PerturbationChallenge(
                challenge_id=cid,
                scan_id="s1",
                unit_id="u1",
                contract_id="ctr1",
                dimension=InvariantDimension.BOUNDS,
                perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                cwe_id=cwe,
                title=title,
                root_cause_file=fp,
                root_cause_line=ln,
                root_cause_symbol=sym,
                broken_invariant=inv,
                perturbation_trigger="t",
                trust_boundary_entry=entry,
                evidence_ids=["E1"],
            )

        ch_w1 = _mk_ch("c1", "src/transport.c", "fullpacket", 262, "CWE-787", "EtM decrypt_buffer heap overflow", "memcpy blocksize into decrypt_buffer", "ssh_transport_a")
        ch_w2 = _mk_ch("c2", "src/transport.c", "fullpacket", 262, "CWE-122", "fullpacket EtM memcpy heap overflow", "decrypt_buffer sized by packet_length", "ssh_transport_b")
        ch_int = _mk_ch("c3", "src/transport.c", "fullpacket", 260, "CWE-191", "EtM padding_length underflow", "fullpacket_payload_len wraps", "ssh_transport_a")
        ch_pem_r = _mk_ch("c4", "src/pem.c", "_libssh2_pem_parse", 296, "CWE-125", "Zero-length base64 read data[-1]", "datalen - 1 underflows", "pem_read")
        ch_pem_w = _mk_ch("c5", "src/pem.c", "_libssh2_pem_parse", 297, "CWE-787", "PKCS7 padding memset OOB write", "datalen - padding wraps", "pem_read")
        ch_near1 = _mk_ch("c6", "src/agent.c", "libssh2_agent_sign", 948, "CWE-122", "libssh2_agent_sign methodLen memcpy into method_len", "userauth_pblc_method overflow")
        ch_near2 = _mk_ch("c7", "src/agent.c", "libssh2_agent_sign", 951, "CWE-787", "methodLen blob drives memcpy into method_len allocation", "libssh2_agent_sign userauth_pblc_method")

        self.assertTrue(MemtwoOrchestrator._is_same_root_cause_challenge(ch_w2, None, ch_w1, None))
        self.assertFalse(MemtwoOrchestrator._is_same_root_cause_challenge(ch_int, None, ch_w1, None))
        self.assertFalse(MemtwoOrchestrator._is_same_root_cause_challenge(ch_pem_w, None, ch_pem_r, None))
        self.assertTrue(MemtwoOrchestrator._is_same_root_cause_challenge(ch_near2, None, ch_near1, None))

        # 2. Evidence folding + Layer-3 Escape Valve unlocks distinct entry when primary is excluded_on_path
        MemtwoOrchestrator._fold_duplicate_challenge(ch_w1, ch_w2, None)
        self.assertEqual(len(ch_w1.folded_alternates), 1)
        ctr = MemoryContract(
            contract_id="ctr1",
            scan_id="s1",
            unit_id="u1",
            dimension=InvariantDimension.BOUNDS,
            subject_symbol="fullpacket",
            memory_object="decrypt_buffer",
            file_path="src/transport.c",
            line=262,
            guarantee="alloc",
            assumption="fits",
            evidence_ids=["E1"],
        )
        from memtwo.models import ScanRecord
        fake_scan = ScanRecord(scan_id="s1", repo_id="r", repo_path=".", git_commit="a" * 40, build_config_id="default")
        ch_out: list = []
        art_ids: list = []
        t_unlocked = MemtwoOrchestrator._maybe_unlock_distinct_folded_alternate(
            scan=fake_scan,
            primary_ch=ch_w1,
            ctr_map={"ctr1": ctr},
            challenges_out=ch_out,
            artifact_ids=art_ids,
            attack_track="track_a_normal_path",
        )
        self.assertIsNotNone(t_unlocked)
        assert t_unlocked is not None
        self.assertEqual(t_unlocked.priority, 18)  # Reversed downstream REFINER priority (< Track-A FALSIFIER 24..29)
        self.assertEqual(len(ch_out), 1)
        self.assertTrue(ch_w1.folded_alternates[0]["unlocked"])
        # Calling again will NOT unlock a second time
        t_second = MemtwoOrchestrator._maybe_unlock_distinct_folded_alternate(
            scan=fake_scan,
            primary_ch=ch_w1,
            ctr_map={"ctr1": ctr},
            challenges_out=ch_out,
            artifact_ids=art_ids,
            attack_track="track_a_normal_path",
        )
        self.assertIsNone(t_second)

    def test_nonnull_double_paren_macro_and_header_decoder_promotion(self) -> None:
        base64_h = """
#include <stddef.h>
#include <stdint.h>
nonnull((1,2,4,5))
static inline int base64_stream_decode(void *st, const char *src, size_t srclen, uint8_t *out, size_t *outlen) {
    uint8_t *o = out;
    size_t carry = 0;
    for (size_t i = 0; i < srclen; i++) {
        *o++ = (uint8_t)(src[i] ^ carry);
        carry = (carry + 1) & 3;
    }
    *outlen = srclen;
    return 1;
}
nonnull((1,2,3))
static inline int parse_base64_sequence(void *p, void *rdata, const char *tok, size_t len) {
    size_t out = 0;
    uint8_t buf[64];
    return base64_stream_decode(p, tok, len, buf, &out);
}
"""
        base64_h = base64_h.replace(
            "    *outlen = srclen;",
            "\n".join(f"    if (srclen > {k}) *o++ = (uint8_t)src[{k}];" for k in range(48)) + "\n    *outlen = srclen;",
        )
        text_h = """
#include <stddef.h>
#include <stdint.h>
static inline uint32_t unescape(const char *text, uint8_t *wire) {
    *wire = (uint8_t)text[1];
    return 2u;
}
static inline int32_t scan_string(const char *data, size_t length, uint8_t *octets, const uint8_t *limit) {
    uint8_t *wire = octets;
    simd_storeu_8x32(wire, data);
    if (length < 32) return (int32_t)length;
    while (length && wire < limit) {
        simd_storeu_8x32(wire, data);
        wire += 32;
        length -= 32;
    }
    return (int32_t)(wire - octets);
}
"""
        # Pad text_h slightly past 60 lines like real simdzone text.h (87 lines)
        text_h_padded = text_h.replace(
            "    return (int32_t)(wire - octets);",
            "\n".join(f"    if (wire < limit) *wire = (uint8_t){k};" for k in range(48)) + "\n    return (int32_t)(wire - octets);",
        )
        caller_c = """
#include <stddef.h>
#include <stdint.h>
#include <string.h>
int parse_record(void *p, const unsigned char *buf, size_t len) {
    unsigned char tmp[128];
    if (len > 4) memcpy(tmp, buf, 4);
    parse_base64_sequence(p, tmp, (const char *)buf, len);
    return scan_string((const char *)buf, len, tmp, tmp + sizeof(tmp));
}
int parse_record_b(void *p, const unsigned char *buf, size_t len) {
    unsigned char tmp[128];
    if (len > 8) memcpy(tmp, buf, 8);
    if (len > 12) memcpy(tmp + 4, buf, 4);
    if (len > 16) memcpy(tmp + 8, buf, 4);
    if (len > 20) memcpy(tmp + 12, buf, 4);
    return (int)tmp[buf[0] & 7];
}
"""
        with tempfile.TemporaryDirectory() as td:
            repo = _init_git_repo(
                Path(td) / "repo",
                {
                    "src/generic/base64.h": base64_h,
                    "src/generic/text.h": text_h_padded,
                    "src/parser.c": caller_c,
                    "example/demo.c": "int main(void) { return 0; }\n",
                },
            )
            reader = SnapshotReader(repo, "HEAD", ScanScope())
            idx = CMemoryIndex(reader)
            idx.ensure_built()
            self.assertIn("base64_stream_decode", idx.functions)
            self.assertIn("parse_base64_sequence", idx.functions)
            part = {m["file_path"]: m for m in idx.build_subsystem_partition()}
            self.assertIn("src/generic/base64.h", part)
            self.assertIn("src/generic/text.h", part)
            self.assertEqual(part["src/generic/base64.h"]["surface_tier"], "remote_or_external_parser")
            self.assertEqual(part["src/generic/text.h"]["surface_tier"], "remote_or_external_parser")
            self.assertEqual(part["example/demo.c"]["surface_tier"], "non_production_or_test")


class _PivotBrakeStubAdapter(AgentAdapter):
    name = "stub-pivot-brake"

    def __init__(self, emit_challenges: bool = True) -> None:
        self.emit_challenges = emit_challenges
        self.seen_role_call_caps: Dict[str, int] = {}
        self.builder_saw_fn_map = False

    def run_task(self, task_input: AgentTaskInput, toolbelt: MemoryToolbelt, **kwargs: Any) -> AdapterRunResult:
        self.seen_role_call_caps[task_input.role] = task_input.budget_max_calls
        f0 = "src/rdata.c" if toolbelt.reader.has_file("src/rdata.c") else "src/big_proto.c"
        ev = EvidenceRecord(
            evidence_id="E1",
            scan_id=task_input.scan_id,
            file_path=f0,
            start_line=1,
            end_line=10,
            claim_type="test",
            explanation="ok",
        )
        if task_input.task_type == TaskType.SCOUT_AXIOMS:
            out = AgentTaskOutput(role="SCOUT", new_evidences=[ev], focus_units=[], stop_reason=StopReason.COMPLETED)
        elif task_input.task_type == TaskType.BUILD_CONTRACTS:
            if task_input.role_context.get("file_function_map"):
                self.builder_saw_fn_map = True
            uid = task_input.role_context["focus_unit"]["unit_id"]
            ctrs = []
            if self.emit_challenges:
                ctrs = [
                    MemoryContract(
                        unit_id=uid,
                        dimension=InvariantDimension.BOUNDS,
                        subject_symbol="read_svcb_rdata",
                        memory_object="size",
                        file_path=f0,
                        line=35,
                        guarantee="Adds rdlength into uint16_t size",
                        assumption="Caller assumes no uint16_t wraparound",
                        evidence_ids=["E1"],
                    ),
                    MemoryContract(
                        unit_id=uid,
                        dimension=InvariantDimension.BOUNDS,
                        subject_symbol="print_apl",
                        memory_object="addr",
                        file_path=f0,
                        line=48,
                        guarantee="Copies rdlength bytes",
                        assumption="Caller assumes rdlength <= 16",
                        evidence_ids=["E1"],
                    ),
                ]
            out = AgentTaskOutput(role="BUILDER", new_evidences=[ev], contracts=ctrs, stop_reason=StopReason.COMPLETED)
        elif task_input.task_type == TaskType.FALSIFY_CONTRACTS:
            track = task_input.role_context.get("attack_track", "")
            ctrs = task_input.role_context.get("contracts", [])
            uid = ctrs[0]["unit_id"] if ctrs else "u1"
            challenges: List[PerturbationChallenge] = []
            if track == "track_a_normal_path":
                # Emit 3 challenges: 2 targeting read_svcb_rdata (tests dedup!) + 1 targeting safe_strtol (tests utility skip!)
                for idx, sym in enumerate(["victim_a", "victim_b", "victim_util"]):
                    challenges.append(
                        PerturbationChallenge(
                            unit_id=uid,
                            contract_id=ctrs[0]["contract_id"],
                            dimension=InvariantDimension.BOUNDS,
                            perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                            cwe_id="CWE-190",
                            title=f"Challenge {sym}",
                            root_cause_file=f0,
                            root_cause_line=35 + idx,
                            root_cause_symbol=sym,
                            broken_invariant="size wrap",
                            perturbation_trigger="rdlength=65535",
                            witness_steps=[
                                WitnessStep(
                                    step_index=1,
                                    phase="math",
                                    symbol=sym,
                                    file_path=f0,
                                    line=35,
                                    state_effect="wrap",
                                    evidence_ids=["E1"],
                                )
                            ],
                            evidence_ids=["E1"],
                        )
                    )
            elif track == "pivot_followup":
                # Round-2 challenge that will also be excluded with a pivot_fact -> must NOT cascade to round 3!
                challenges.append(
                    PerturbationChallenge(
                        unit_id=uid,
                        contract_id=ctrs[0]["contract_id"],
                        dimension=InvariantDimension.BOUNDS,
                        perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                        cwe_id="CWE-190",
                        title="Round 2 pivot victim",
                        root_cause_file=f0,
                        root_cause_line=48,
                        root_cause_symbol="victim_r2",
                        broken_invariant="still wrapped",
                        perturbation_trigger="rdlength=65535",
                        witness_steps=[
                            WitnessStep(
                                step_index=1,
                                phase="math",
                                symbol="victim_r2",
                                file_path=f0,
                                line=48,
                                state_effect="wrap",
                                evidence_ids=["E1"],
                            )
                        ],
                        evidence_ids=["E1"],
                    )
                )
            out = AgentTaskOutput(role="FALSIFIER", new_evidences=[ev], challenges=challenges, stop_reason=StopReason.COMPLETED)
        elif task_input.task_type == TaskType.CEGAR_REFINE:
            out = AgentTaskOutput(
                role="REFINER",
                new_evidences=[ev],
                refinement_stance="refute_with_guard",
                blocking_guard_expr="local clamp",
                rebuttal_summary="guarded locally",
                stop_reason=StopReason.COMPLETED,
            )
        elif task_input.task_type == TaskType.ARBITER_VERIFY:
            ch = task_input.role_context["challenge"]
            rc = ch.get("root_cause_symbol", "")
            if rc == "victim_util":
                psym = "safe_strtol"
            elif rc == "victim_r2":
                psym = "print_apl"
            else:
                psym = "read_svcb_rdata"
            out = AgentTaskOutput(
                role="ARBITER",
                new_evidences=[ev],
                arbiter_verdict=Verdict.EXCLUDED_ON_PATH,
                arbiter_rationale="Locally guarded.",
                pivot_fact=f"Upstream anomaly on {psym}",
                pivot_symbol=psym,
                supporting_evidence_refs=["E1"],
                stop_reason=StopReason.COMPLETED,
            )
        else:
            out = AgentTaskOutput(role=task_input.role, new_evidences=[], stop_reason=StopReason.COMPLETED)
        return AdapterRunResult(output=out, read_ranges=[ReadRange(file_path=f0, start_line=1, end_line=10)], usage=UsageStats(model_calls=1, total_tokens=100))


if __name__ == "__main__":
    unittest.main()
