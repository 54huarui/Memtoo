"""Memory-Aware Read-Only Session Toolbelt (`MemoryToolbelt`).

Provides structured code navigation & Living CodeWiki tools to any Agent runtime (Native LLM or Pi RPC)
while strictly enforcing:
1. Per-call read window caps (`tool_read_window_lines`, default 90 lines) so no single tool call bloats context.
2. Per-session total line-reading budget (`max_lines_budget`).
3. Pinned Git commit isolation via `SnapshotReader`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set

from memtwo.c_analyzer import CMemoryIndex
from memtwo.codewiki import LivingCodeWiki
from memtwo.models import ReadRange
from memtwo.snapshot import (
    SnapshotAccessError,
    SnapshotBudgetExceededError,
    SnapshotReader,
    normalize_rel_path,
)


class MemoryToolbelt:
    """Read-only tools bound to an isolated agent task session."""

    def __init__(
        self,
        reader: SnapshotReader,
        c_index: Optional[CMemoryIndex] = None,
        codewiki: Optional[LivingCodeWiki] = None,
        max_lines_budget: int = 1400,
        read_window_cap: int = 90,
        agent_role: str = "AGENT",
    ) -> None:
        self.reader = reader
        self.c_index = c_index or CMemoryIndex(reader)
        self.codewiki = codewiki
        self.max_lines_budget = max(20, max_lines_budget)
        self.read_window_cap = max(20, min(300, read_window_cap))
        self.agent_role = agent_role
        self.read_ranges: List[ReadRange] = []
        self._files_touched: Set[str] = set()
        self.lines_read_count: int = 0

    @property
    def files_read_count(self) -> int:
        return len(self._files_touched)

    def remaining_lines(self) -> int:
        return max(0, self.max_lines_budget - self.lines_read_count)

    # ---- 1. Snapshot Files & Bounded Line Reader ----

    def list_files(self, path_prefix: str = "", pattern: str = "*", max_entries: int = 120) -> Dict[str, Any]:
        cap = max(1, min(200, int(max_entries)))
        files = self.reader.list_files(path_prefix=path_prefix, pattern=pattern)
        return {
            "git_commit": self.reader.git_commit[:12],
            "total_matched": len(files),
            "truncated": len(files) > cap,
            "files": files[:cap],
        }

    def read_lines(self, file_path: str, start_line: int = 1, end_line: int = 80) -> Dict[str, Any]:
        norm = normalize_rel_path(file_path)
        all_lines = self.reader.get_file_lines(norm)
        total = len(all_lines)
        if total == 0:
            self._files_touched.add(norm)
            self.read_ranges.append(ReadRange(file_path=norm, start_line=1, end_line=1))
            return {
                "file_path": norm,
                "total_lines": 0,
                "start_line": 1,
                "end_line": 1,
                "content": "",
                "remaining_line_budget": self.remaining_lines(),
            }

        s = max(1, int(start_line))
        e = min(total, int(end_line))
        if s > e:
            raise SnapshotAccessError(f"Invalid line range {start_line}..{end_line} for {norm} (1..{total})")

        window_clipped = False
        if (e - s + 1) > self.read_window_cap:
            e = s + self.read_window_cap - 1
            window_clipped = True

        rem = self.remaining_lines()
        if rem <= 0:
            raise SnapshotBudgetExceededError(
                f"Session source reading budget exhausted ({self.lines_read_count}/{self.max_lines_budget} lines)."
            )
        budget_clipped = False
        req_count = e - s + 1
        if req_count > rem:
            e = s + rem - 1
            req_count = rem
            budget_clipped = True

        _, s, e, selected = self.reader.read_lines(norm, s, e)
        self.lines_read_count += req_count
        self._files_touched.add(norm)
        self.read_ranges.append(ReadRange(file_path=norm, start_line=s, end_line=e))
        numbered = "\n".join(f"{ln:4d} | {txt}" for ln, txt in enumerate(selected, start=s))
        res: Dict[str, Any] = {
            "file_path": norm,
            "total_lines": total,
            "start_line": s,
            "end_line": e,
            "content": numbered,
            "remaining_line_budget": self.remaining_lines(),
        }
        if s > 1 and self.c_index is not None:
            enclosing_hdr = self.c_index.get_enclosing_function_header(norm, s)
            if enclosing_hdr is not None:
                res["enclosing_function_header"] = enclosing_hdr
        if window_clipped:
            res["window_clipped_note"] = (
                f"Clamped to {self.read_window_cap} lines to keep context compact; request `{e + 1}..{min(total, e + self.read_window_cap)}` if needed."
            )
        if budget_clipped:
            res["budget_clipped"] = True
        return res

    def search_text(
        self,
        query: str,
        is_regex: bool = False,
        path_prefix: str = "",
        max_hits: int = 25,
    ) -> Dict[str, Any]:
        if not query:
            return {"query": query, "hits": [], "truncated": False}
        cap = max(1, min(50, int(max_hits)))
        # Validate regex early so invalid regex raises re.error consistently for adapter recovery
        rx = re.compile(query) if is_regex else re.compile(re.escape(query))
        norm_prefix = path_prefix.strip().replace("\\", "/").lstrip("/") if path_prefix else ""

        # Fast path: single `git grep` against the pinned commit (1000x+ faster than 28k `git cat-file` calls!)
        hits: List[Dict[str, Any]] = []
        truncated = False
        try:
            import subprocess

            cmd = [
                "git",
                "grep",
                "-n",
                "-I",
                "-E" if is_regex else "-F",
                "-e",
                query,
                self.reader.git_commit,
            ]
            if norm_prefix:
                cmd.extend(["--", norm_prefix])
            proc = subprocess.run(
                cmd,
                cwd=str(self.reader.repo_path),
                capture_output=True,
                check=False,
                timeout=30,
            )
            # git grep returns 0 (matches), 1 (no matches), >1 (syntax/error -> fallback)
            if proc.returncode in (0, 1):
                prefix_marker = f"{self.reader.git_commit}:"
                for raw_line in proc.stdout.decode("utf-8", errors="replace").splitlines():
                    if not raw_line.startswith(prefix_marker):
                        continue
                    rest = raw_line[len(prefix_marker) :]
                    parts = rest.split(":", 2)
                    if len(parts) < 3:
                        continue
                    fpath, ln_str, preview = parts[0], parts[1], parts[2]
                    if not self.reader._in_scope(fpath):
                        continue
                    try:
                        ln_num = int(ln_str)
                    except ValueError:
                        continue
                    hits.append({"file_path": fpath, "line": ln_num, "preview": preview.strip()[:180]})
                    if len(hits) >= cap:
                        truncated = True
                        break
                return {"query": query, "total_hits_returned": len(hits), "truncated": truncated, "hits": hits}
        except Exception:
            pass

        # Fallback: Python search (bounded to in-scope files; prioritizes C/C++ sources first)
        files = self.reader.list_files(path_prefix=path_prefix)
        for fpath in files:
            try:
                lines = self.reader.get_file_lines(fpath)
            except SnapshotAccessError:
                continue
            for idx, line in enumerate(lines, start=1):
                if rx.search(line):
                    hits.append({"file_path": fpath, "line": idx, "preview": line.strip()[:180]})
                    if len(hits) >= cap:
                        truncated = True
                        break
            if truncated:
                break
        return {"query": query, "total_hits_returned": len(hits), "truncated": truncated, "hits": hits}

    # ---- 2. C/C++ Structural & Memory Lifecycle Tools ----

    def find_symbol(self, symbol: str, path_prefix: str = "") -> Dict[str, Any]:
        return self.c_index.find_symbol(symbol=symbol, path_prefix=path_prefix)

    def inspect_type(self, type_name: str) -> Dict[str, Any]:
        return self.c_index.inspect_type(type_name=type_name)

    def find_callers(self, symbol: str, max_hits: int = 20) -> Dict[str, Any]:
        return self.c_index.find_callers(symbol=symbol, max_hits=min(30, max(1, int(max_hits))))

    def find_callees(self, symbol: str) -> Dict[str, Any]:
        return self.c_index.find_callees(symbol=symbol)

    def track_global_or_field(self, identifier: str, max_hits: int = 20) -> Dict[str, Any]:
        return self.c_index.track_global_or_field(identifier=identifier, max_hits=min(30, max(1, int(max_hits))))

    # ---- 3. Living CodeWiki Read/Write Tools ----

    def wiki_read(self, query: str = "", card_type: str = "", max_results: int = 4) -> Dict[str, Any]:
        if self.codewiki is None:
            return {"query": query, "runtime_axioms": [], "wiki_cards": []}
        return self.codewiki.query_cards(query=query, card_type=card_type, max_results=max_results)

    def wiki_write(
        self,
        subject: str,
        summary: str,
        card_type: str = "subsystem_contract",
        file_paths: Optional[List[str]] = None,
        related_symbols: Optional[List[str]] = None,
        invariants_noted: Optional[List[str]] = None,
        open_risks: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        if self.codewiki is None:
            return {"ok": False, "error": "CodeWiki not attached to session."}
        return self.codewiki.write_note(
            subject=subject,
            summary=summary,
            card_type=card_type,
            file_paths=file_paths,
            related_symbols=related_symbols,
            invariants_noted=invariants_noted,
            open_risks=open_risks,
            author_role=self.agent_role,
        )
