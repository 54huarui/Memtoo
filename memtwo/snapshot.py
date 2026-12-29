"""Git commit-pinned snapshot reader and deterministic source citation verifier."""

from __future__ import annotations

import fnmatch
import hashlib
import posixpath
import subprocess
import threading
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from memtwo.models import EvidenceRecord, ScanScope


class SnapshotAccessError(Exception):
    """Raised when a path escapes snapshot scope or does not exist at the pinned commit."""


class SnapshotBudgetExceededError(Exception):
    """Raised when an agent session exceeds its source line-reading budget."""


def normalize_rel_path(raw_path: str) -> str:
    cleaned = (raw_path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned:
        return ""
    norm = posixpath.normpath(cleaned)
    if norm == ".":
        return ""
    if norm.startswith("../") or norm == ".." or "/../" in f"/{norm}/":
        raise SnapshotAccessError(f"Path traversal outside repository snapshot is forbidden: {raw_path!r}")
    return norm


class SnapshotReader:
    """Strictly reads repository files from a pinned Git commit via the Git object database."""

    def __init__(self, repo_path: str | Path, commit_ref: str = "HEAD", scope: Optional[ScanScope] = None) -> None:
        self.repo_path = Path(repo_path).resolve()
        if not self.repo_path.exists():
            raise SnapshotAccessError(f"Repository path does not exist: {self.repo_path}")
        self.scope = scope or ScanScope()
        self.git_commit = self._resolve_commit(commit_ref)
        self._all_files: Optional[List[str]] = None
        self._all_files_set: Optional[set[str]] = None
        self._lines_cache: Dict[str, List[str]] = {}
        self._lock = threading.RLock()

    def _run_git(self, args: List[str]) -> bytes:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(self.repo_path),
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise SnapshotAccessError(f"Git command failed ({' '.join(args)}): {stderr}")
        return proc.stdout

    def _resolve_commit(self, commit_ref: str) -> str:
        out = self._run_git(["rev-parse", "--verify", f"{commit_ref}^{{commit}}"])
        sha = out.decode("utf-8", errors="replace").strip()
        if len(sha) != 40:
            raise SnapshotAccessError(f"Invalid resolved commit SHA for {commit_ref!r}: {sha!r}")
        return sha

    def _in_scope(self, rel_path: str) -> bool:
        explicitly_included = False
        if self.scope.include_prefixes:
            for inc in self.scope.include_prefixes:
                inc_norm = inc.replace("\\", "/").lstrip("/")
                if not inc_norm or rel_path == inc_norm.rstrip("/") or rel_path.startswith(inc_norm):
                    explicitly_included = True
                    break
            if not explicitly_included:
                return False
        for ex in self.scope.exclude_prefixes:
            ex_norm = ex.replace("\\", "/").lstrip("/")
            if rel_path == ex_norm.rstrip("/") or rel_path.startswith(ex_norm):
                # Allow an explicit include_prefix to override a default exclude_prefix
                if explicitly_included and any(
                    inc.replace("\\", "/").lstrip("/").startswith(ex_norm)
                    for inc in self.scope.include_prefixes
                ):
                    continue
                return False
        return True

    def list_files(self, path_prefix: str = "", pattern: str = "*") -> List[str]:
        with self._lock:
            if self._all_files is None:
                raw = self._run_git(["ls-tree", "-r", "--name-only", "-z", self.git_commit])
                entries = [p for p in raw.decode("utf-8", errors="replace").split("\0") if p]
                self._all_files = sorted(p for p in entries if self._in_scope(p))
                self._all_files_set = set(self._all_files)
            all_files = self._all_files
        prefix = normalize_rel_path(path_prefix) if path_prefix else ""
        results: List[str] = []
        for fpath in all_files:
            if prefix and not (fpath == prefix or fpath.startswith(f"{prefix}/")):
                continue
            if pattern and pattern != "*":
                if not (fnmatch.fnmatch(fpath, pattern) or fnmatch.fnmatch(posixpath.basename(fpath), pattern)):
                    continue
            results.append(fpath)
        return results

    def has_file(self, file_path: str) -> bool:
        try:
            norm = normalize_rel_path(file_path)
        except SnapshotAccessError:
            return False
        self.list_files()
        return bool(self._all_files_set and norm in self._all_files_set)

    def get_file_lines(self, file_path: str) -> List[str]:
        norm = normalize_rel_path(file_path)
        if not norm or not self._in_scope(norm):
            raise SnapshotAccessError(f"File out of snapshot scope: {file_path!r}")
        self.list_files()
        if not self._all_files_set or norm not in self._all_files_set:
            raise SnapshotAccessError(f"File {norm!r} does not exist in commit {self.git_commit[:12]}")
        with self._lock:
            cached = self._lines_cache.get(norm)
            if cached is not None:
                return cached
        raw = self._run_git(["cat-file", "-p", f"{self.git_commit}:{norm}"])
        if b"\x00" in raw[:4096]:
            raise SnapshotAccessError(f"Binary file cannot be read as source text: {norm!r}")
        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        if lines and lines[-1] == "" and text.endswith("\n"):
            lines = lines[:-1]
        with self._lock:
            self._lines_cache[norm] = lines
            return self._lines_cache[norm]

    def read_lines(
        self, file_path: str, start_line: int = 1, end_line: Optional[int] = None
    ) -> Tuple[str, int, int, List[str]]:
        norm = normalize_rel_path(file_path)
        lines = self.get_file_lines(norm)
        total = len(lines)
        if total == 0:
            return norm, 1, 1, []
        s = max(1, int(start_line))
        e = total if end_line is None else min(total, int(end_line))
        if s > total or s > e:
            raise SnapshotAccessError(
                f"Requested line range {start_line}..{end_line} out of bounds for {norm} (1..{total})"
            )
        return norm, s, e, lines[s - 1 : e]

    def compute_snippet(self, file_path: str, start_line: int, end_line: int) -> Tuple[str, str]:
        norm, s, e, selected = self.read_lines(file_path, start_line, end_line)
        canonical_text = "\n".join(selected)
        digest = hashlib.sha256(canonical_text.encode("utf-8")).hexdigest()
        numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(selected, start=s))
        if len(numbered) > 520:
            numbered = numbered[:517] + "..."
        return digest, numbered


class EvidenceVerifier:
    """Programmatically verifies agent source citations against the pinned Git commit."""

    def __init__(self, reader: SnapshotReader) -> None:
        self.reader = reader

    def verify_and_normalize(self, ev: EvidenceRecord, scan_id: str) -> Tuple[bool, str]:
        try:
            norm = normalize_rel_path(ev.file_path)
            lines = self.reader.get_file_lines(norm)
            total = len(lines)
            if total == 0 and ev.start_line == 1 and ev.end_line == 1:
                ev.file_path = norm
                ev.snippet_sha256 = hashlib.sha256(b"").hexdigest()
                ev.snippet_preview = ""
                ev.verified = True
                ev.ensure_id(scan_id, self.reader.git_commit)
                return True, ""
            if ev.start_line < 1 or ev.end_line < ev.start_line or ev.end_line > total:
                return (
                    False,
                    f"Invalid line range {ev.start_line}..{ev.end_line} in {norm} (file has {total} lines at {self.reader.git_commit[:10]})",
                )
            digest, preview = self.reader.compute_snippet(norm, ev.start_line, ev.end_line)
            if ev.snippet_sha256 and ev.snippet_sha256 != digest:
                return (
                    False,
                    f"Snippet SHA256 mismatch for {norm}:{ev.start_line}-{ev.end_line}",
                )
            ev.file_path = norm
            ev.snippet_sha256 = digest
            ev.snippet_preview = preview
            ev.verified = True
            ev.ensure_id(scan_id, self.reader.git_commit)
            return True, ""
        except SnapshotAccessError as exc:
            return False, str(exc)
