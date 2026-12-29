from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List

from memtwo.adapters.base import AdapterRunResult, AgentAdapter
from memtwo.c_analyzer import CMemoryIndex
from memtwo.models import (
    AgentTaskInput,
    AgentTaskOutput,
    BudgetSpec,
    EvidenceRecord,
    FocusUnit,
    InvariantDimension,
    MemoryContract,
    PerturbationChallenge,
    PerturbationKind,
    ReadRange,
    ScanScope,
    StopReason,
    TaskType,
    UsageStats,
    Verdict,
    WitnessStep,
)
from memtwo.orchestrator import MemtwoOrchestrator
from memtwo.snapshot import SnapshotReader
from memtwo.storage import SQLiteStore
from memtwo.toolbelt import MemoryToolbelt


def _make_git_repo(tmp: Path) -> Path:
    repo = tmp / "sample_proto"
    src = repo / "src"
    src.mkdir(parents=True)

    # Build a >=125-line heavy parser function + a small helper + a signal() registration
    padding = "\n".join(f"    acc += (len > {i}) ? (unsigned char)buf[{i % 4}] : 0;" for i in range(115))
    parser_c = f"""#include <string.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/socket.h>

static char big_scratch[2051];
static char small_cache[1025];

static void on_sigalrm(int sig) {{ (void)sig; }}

int heavy_parse_packet(int fd, unsigned char *buf, size_t len) {{
    size_t acc = 0;
    signal(SIGALRM, on_sigalrm);
    recvfrom(fd, buf, len, 0, NULL, NULL);
    memcpy(big_scratch, buf, len);
    memcpy(small_cache, big_scratch, len);
{padding}
    return (int)acc;
}}

void tiny_helper(size_t n) {{
    char *p = (char *)malloc(n);
    if (p) memset(p, 0, n);
}}
"""
    (src / "proto.c").write_text(parser_c, encoding="utf-8")
    for cmd in (
        ["git", "init"],
        ["git", "config", "user.email", "test@memtwo.local"],
        ["git", "config", "user.name", "Memtwo Test"],
        ["git", "add", "-A"],
        ["git", "commit", "-m", "init"],
    ):
        subprocess.run(cmd, cwd=str(repo), check=True, capture_output=True)
    return repo


class _TwoTrackPivotAdapter(AgentAdapter):
    """Deterministic test adapter verifying two-track dispatch and P1 pivot_fact CEGAR closure."""

    name = "test-two-track"

    def __init__(self) -> None:
        self.seen_falsify_tracks: List[str] = []
        self.seen_falsify_priorities: List[int] = []

    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        **kwargs,
    ) -> AdapterRunResult:
        rr = [ReadRange(file_path="src/proto.c", start_line=1, end_line=25)]
        ev = EvidenceRecord(
            evidence_id="E1",
            scan_id=task_input.scan_id,
            file_path="src/proto.c",
            start_line=11,
            end_line=17,
            claim_type="test_evidence",
            explanation="Verified parser copy lines",
        )
        if task_input.task_type == TaskType.SCOUT_AXIOMS:
            out = AgentTaskOutput(
                role="SCOUT",
                new_evidences=[ev],
                focus_units=[],
                stop_reason=StopReason.COMPLETED,
            )
        elif task_input.task_type == TaskType.BUILD_CONTRACTS:
            uid = task_input.role_context["focus_unit"]["unit_id"]
            # Emit 3 Track-A normal-path contracts + 1 Track-B plain malloc==NULL OOM contract
            out = AgentTaskOutput(
                role="BUILDER",
                new_evidences=[ev],
                contracts=[
                    MemoryContract(
                        unit_id=uid,
                        dimension=InvariantDimension.BOUNDS,
                        subject_symbol="heavy_parse_packet",
                        memory_object="big_scratch",
                        file_path="src/proto.c",
                        line=15,
                        guarantee="Copies escaped len bytes into big_scratch",
                        assumption="Caller assumes len <= 1025",
                        evidence_ids=["E1"],
                    ),
                    MemoryContract(
                        unit_id=uid,
                        dimension=InvariantDimension.BOUNDS,
                        subject_symbol="heavy_parse_packet",
                        memory_object="small_cache",
                        file_path="src/proto.c",
                        line=16,
                        guarantee="Copies big_scratch into small_cache[1025]",
                        assumption="Assumes length <= 1025",
                        evidence_ids=["E1"],
                    ),
                    MemoryContract(
                        unit_id=uid,
                        dimension=InvariantDimension.LIFETIME,
                        subject_symbol="heavy_parse_packet",
                        memory_object="buf",
                        file_path="src/proto.c",
                        line=14,
                        guarantee="Reads recvfrom into buf",
                        assumption="buf stays valid for len bytes",
                        evidence_ids=["E1"],
                    ),
                    MemoryContract(
                        unit_id=uid,
                        dimension=InvariantDimension.STATE_ATOMICITY,
                        subject_symbol="tiny_helper",
                        memory_object="p",
                        file_path="src/proto.c",
                        line=136,
                        guarantee="malloc(n) may return NULL on OOM",
                        assumption="Callers handle allocation failure",
                        vulnerability_hypothesis_hint="OOM malloc returns NULL",
                        evidence_ids=["E1"],
                    ),
                ],
                stop_reason=StopReason.COMPLETED,
            )
        elif task_input.task_type == TaskType.FALSIFY_CONTRACTS:
            track = task_input.role_context.get("attack_track", "")
            self.seen_falsify_tracks.append(track)
            ctrs = task_input.role_context.get("contracts", [])
            uid = ctrs[0]["unit_id"] if ctrs else "u1"
            cid = ctrs[0]["contract_id"] if ctrs else "c1"
            challenges = []
            if track == "track_a_normal_path" and len(self.seen_falsify_tracks) == 1:
                challenges.append(
                    PerturbationChallenge(
                        unit_id=uid,
                        contract_id=cid,
                        dimension=InvariantDimension.BOUNDS,
                        perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                        cwe_id="CWE-787",
                        title="Initial victim big_scratch overflow claim",
                        root_cause_file="src/proto.c",
                        root_cause_line=15,
                        root_cause_symbol="big_scratch_sink",
                        broken_invariant="len can be 2049",
                        perturbation_trigger="escaped input len=2049",
                        witness_steps=[
                            WitnessStep(
                                step_index=1,
                                phase="write",
                                symbol="heavy_parse_packet",
                                file_path="src/proto.c",
                                line=15,
                                state_effect="memcpy into big_scratch",
                                evidence_ids=["E1"],
                            )
                        ],
                        evidence_ids=["E1"],
                    )
                )
            elif track == "pivot_followup":
                challenges.append(
                    PerturbationChallenge(
                        unit_id=uid,
                        contract_id=cid,
                        dimension=InvariantDimension.BOUNDS,
                        perturbation_kind=PerturbationKind.BOUNDS_ARITHMETIC_MISMATCH,
                        cwe_id="CWE-787",
                        title="Pivoted downstream small_cache overflow",
                        root_cause_file="src/proto.c",
                        root_cause_line=16,
                        root_cause_symbol="small_cache_sink",
                        broken_invariant="len=2049 overflows small_cache[1025]",
                        perturbation_trigger="pivot follow-up on 2049-byte output",
                        witness_steps=[
                            WitnessStep(
                                step_index=1,
                                phase="write",
                                symbol="heavy_parse_packet",
                                file_path="src/proto.c",
                                line=16,
                                state_effect="memcpy into small_cache[1025]",
                                evidence_ids=["E1"],
                            )
                        ],
                        evidence_ids=["E1"],
                    )
                )
            out = AgentTaskOutput(role="FALSIFIER", new_evidences=[ev], challenges=challenges, stop_reason=StopReason.COMPLETED)
        elif task_input.task_type == TaskType.CEGAR_REFINE:
            ch = task_input.role_context["challenge"]
            if ch.get("root_cause_symbol") == "big_scratch_sink":
                out = AgentTaskOutput(
                    role="REFINER",
                    new_evidences=[ev],
                    refinement_stance="refute_with_guard",
                    blocking_guard_expr="sizeof(big_scratch) == 2051",
                    rebuttal_summary="big_scratch is 2051 bytes, safe for 2049 bytes",
                    stop_reason=StopReason.COMPLETED,
                )
            else:
                out = AgentTaskOutput(
                    role="REFINER",
                    new_evidences=[ev],
                    refinement_stance="concede_breach",
                    rebuttal_summary="small_cache is only 1025 bytes",
                    stop_reason=StopReason.COMPLETED,
                )
        elif task_input.task_type == TaskType.ARBITER_VERIFY:
            ch = task_input.role_context["challenge"]
            if ch.get("root_cause_symbol") == "big_scratch_sink":
                out = AgentTaskOutput(
                    role="ARBITER",
                    new_evidences=[ev],
                    arbiter_verdict=Verdict.EXCLUDED_ON_PATH,
                    arbiter_rationale="big_scratch is 2051 bytes so safe here, but upstream 2049-byte output is real.",
                    pivot_fact="heavy_parse_packet produces up to 2049 bytes; check other consumers expecting <=1025.",
                    pivot_symbol="heavy_parse_packet",
                    supporting_evidence_refs=["E1"],
                    stop_reason=StopReason.COMPLETED,
                )
            else:
                out = AgentTaskOutput(
                    role="ARBITER",
                    new_evidences=[ev],
                    arbiter_verdict=Verdict.SUPPORTED_RISK,
                    arbiter_rationale="small_cache[1025] overflows on 2049-byte input.",
                    root_cause_file="src/proto.c",
                    root_cause_line=16,
                    root_cause_symbol="small_cache_sink",
                    verified_cwe_id="CWE-787",
                    verified_title="Confirmed downstream small_cache overflow via pivot_fact",
                    supporting_evidence_refs=["E1"],
                    stop_reason=StopReason.COMPLETED,
                )
        else:
            out = AgentTaskOutput(role=task_input.role, new_evidences=[], stop_reason=StopReason.COMPLETED)

        return AdapterRunResult(output=out, read_ranges=rr, usage=UsageStats(model_calls=1, total_tokens=100))


class TestTwoTrackAndPivotCegar(unittest.TestCase):
    def test_heavy_fn_isolation_signal_detection_two_track_and_pivot_followup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = _make_git_repo(tmp)
            reader = SnapshotReader(repo, "HEAD", ScanScope(include_prefixes=["src/"]))
            idx = CMemoryIndex(reader)
            sigs = idx.summarize_runtime_signals()
            self.assertTrue(sigs["signal_handlers"], "Expected signal() registration to be indexed")

            partition = idx.build_subsystem_partition()
            self.assertEqual(len(partition), 1)
            self.assertTrue(
                any(hf["name"] == "heavy_parse_packet" for hf in partition[0]["heavy_functions"]),
                "Expected >=120-line heavy_parse_packet to be isolated as a heavy function",
            )

            store = SQLiteStore(tmp / "memtwo.db")
            try:
                adapter = _TwoTrackPivotAdapter()
                orch = MemtwoOrchestrator(store=store, adapter=adapter)
                scan = orch.create_scan(
                    repo_path=repo,
                    scope=ScanScope(include_prefixes=["src/"]),
                    budget=BudgetSpec(max_focus_units=10, max_cegar_rounds=2),
                )
                done = orch.run(scan.scan_id, max_tasks=50)
                self.assertEqual(done.status.value, "completed")

                # 1. Heavy parser function was isolated into its own dedicated FocusUnit
                units = store.get_focus_units(scan.scan_id)
                self.assertTrue(any(u.focal_symbols == ["heavy_parse_packet"] for u in units))

                # 2. Track A (2 batches for 3 normal-path contracts) + P1 pivot_followup ran BEFORE Track B OOM!
                self.assertIn("track_a_normal_path", adapter.seen_falsify_tracks)
                self.assertIn("pivot_followup", adapter.seen_falsify_tracks)
                self.assertIn("track_b_oom", adapter.seen_falsify_tracks)
                self.assertLess(
                    adapter.seen_falsify_tracks.index("pivot_followup"),
                    adapter.seen_falsify_tracks.index("track_b_oom"),
                    "P1 pivot_followup must execute ahead of P5 Track-B OOM!",
                )

                # 3. Cross-boundary pivot_fact recorded in CodeWiki AND confirmed downstream vulnerability!
                cards = store.get_wiki_cards(scan.scan_id)
                self.assertTrue(any(c.subject.startswith("pivot_fact:") for c in cards))

                findings = store.get_findings(scan.scan_id)
                confirmed = [f for f in findings if f.verdict == Verdict.SUPPORTED_RISK]
                self.assertEqual(len(confirmed), 1)
                self.assertEqual(confirmed[0].primary_symbol, "small_cache_sink")
                self.assertEqual(confirmed[0].primary_line, 16)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
