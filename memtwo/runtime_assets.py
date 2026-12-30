"""Unified runtime asset resolution across source checkouts, installed Wheels, and frozen bundles."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List


def _candidate_roots() -> List[Path]:
    """Return ordered candidate directories where packaged or source runtime assets may reside."""
    roots: List[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(Path(meipass))
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        roots.append(exe_dir)
        roots.append(exe_dir / "_internal")

    pkg_dir = Path(__file__).resolve().parent
    roots.append(pkg_dir)
    roots.append(pkg_dir.parent)

    deduped: List[Path] = []
    seen: set[str] = set()
    for root in roots:
        key = str(root)
        if key not in seen:
            seen.add(key)
            deduped.append(root)
    return deduped


def get_web_static_dir() -> Path:
    """Locate `memtwo/web/static` containing `index.html` and Web Workbench assets."""
    pkg_static = Path(__file__).resolve().parent / "web" / "static"
    candidates = [pkg_static]
    for root in _candidate_roots():
        candidates.append(root / "memtwo" / "web" / "static")
        candidates.append(root / "web" / "static")
    for cand in candidates:
        if (cand / "index.html").is_file():
            return cand
    return pkg_static


def get_configs_dir() -> Path:
    """Locate preset build config JSON directory (`default_engine.json`, `strict_hardened.json`)."""
    candidates: List[Path] = []
    for root in _candidate_roots():
        candidates.append(root / "memtwo" / "_bundled_configs")
        candidates.append(root / "_bundled_configs")
        candidates.append(root / "configs")
    for cand in candidates:
        if cand.is_dir() and any(cand.glob("*.json")):
            return cand
    return Path(__file__).resolve().parent / "_bundled_configs"


def get_pi_extension_path() -> Path:
    """Locate `memtwo_pi_tools.ts` for Pi RPC bridge sessions."""
    candidates: List[Path] = []
    for root in _candidate_roots():
        candidates.append(root / "memtwo" / "_bundled_extensions" / "memtwo_pi_tools.ts")
        candidates.append(root / "_bundled_extensions" / "memtwo_pi_tools.ts")
        candidates.append(root / "extensions" / "memtwo_pi_tools.ts")
    for cand in candidates:
        if cand.is_file():
            return cand
    return Path(__file__).resolve().parent / "_bundled_extensions" / "memtwo_pi_tools.ts"
