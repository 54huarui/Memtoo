"""Build and verify Memtoo release artifacts (Python Wheel + Windows x64 portable ZIP + SHA-256).

Usage:
    python scripts/build_release.py
    python scripts/build_release.py --expect-version v1.0.0
    python scripts/build_release.py --wheel-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
import zipfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from memtwo import __version__  # noqa: E402


REQUIRED_STATIC_FILES = ("index.html", "app.js", "styles.css", "logo.svg")
REQUIRED_CONFIG_FILES = ("default_engine.json", "strict_hardened.json")
REQUIRED_EXTENSION_FILES = ("memtwo_pi_tools.ts",)

FORBIDDEN_DIR_SEGMENTS = {
    ".memtwo",
    ".memtoo",
    ".git",
    "transcripts",
    "uploads",
}
FORBIDDEN_BASENAMES = {
    "api_settings.json",
    "api_settings.local.json",
    ".env",
}
FORBIDDEN_SUFFIXES = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".sqlite",
    ".sqlite3",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".secret",
    ".secrets",
)


def _normalize_version(ver: str) -> str:
    return ver.strip().lstrip("vV")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: Sequence[str], *, cwd: Optional[Path] = None, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess[str]:
    print(f"[release] $ {' '.join(str(c) for c in cmd)}")
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        if proc.stdout:
            print(proc.stdout)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise RuntimeError(f"Command failed (exit={proc.returncode}): {' '.join(str(c) for c in cmd)}")
    return proc


def _clean_env_outside_repo() -> Dict[str, str]:
    drop_prefixes = ("MEMTWO_",)
    drop_exact = {
        "PYTHONPATH",
        "PYTHONHOME",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "DEEPSEEK_API_KEY",
        "OLLAMA_API_KEY",
    }
    return {
        k: v
        for k, v in os.environ.items()
        if k not in drop_exact and not any(k.startswith(p) for p in drop_prefixes)
    }


ALLOWED_PUBLIC_CA_SUFFIXES = ("certifi/cacert.pem",)


def find_forbidden_archive_entries(entries: Iterable[str]) -> List[str]:
    """Return archive member paths that look like local developer configs, secrets, or scan DBs."""
    violations: List[str] = []
    for raw in entries:
        norm = raw.replace("\\", "/").strip("/")
        if not norm:
            continue
        low = norm.lower()
        if any(low.endswith(allowed) for allowed in ALLOWED_PUBLIC_CA_SUFFIXES):
            continue
        parts = low.split("/")
        base = parts[-1]
        if any(seg in FORBIDDEN_DIR_SEGMENTS for seg in parts):
            violations.append(raw)
            continue
        if base in FORBIDDEN_BASENAMES or (base.startswith(".env.") and base != ".env.example"):
            violations.append(raw)
            continue
        if any(base.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
            violations.append(raw)
            continue
    return violations


def check_version_consistency(expect_version: Optional[str] = None) -> str:
    """Ensure memtwo.__version__, pyproject.toml dynamic config, and optional expected version match."""
    version = __version__.strip()
    if not version:
        raise RuntimeError("memtwo.__version__ is empty.")

    pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    if "version" not in pyproject["project"].get("dynamic", []) or "version" in pyproject["project"]:
        raise RuntimeError("pyproject.toml must declare dynamic = ['version'] without a hardcoded project.version.")
    attr = pyproject.get("tool", {}).get("setuptools", {}).get("dynamic", {}).get("version", {}).get("attr")
    if attr != "memtwo.__version__":
        raise RuntimeError(f"pyproject.toml dynamic version attr mismatch: {attr!r}")

    if expect_version:
        expected_norm = _normalize_version(expect_version)
        if version != expected_norm:
            raise RuntimeError(f"Version mismatch: memtwo.__version__={version!r} != expected {expected_norm!r}")

    print(f"[release] Version source verified: v{version}")
    return version


def _cleanup_setuptools_artifacts() -> None:
    for rel in ("build", "memtwo.egg-info"):
        p = PROJECT_ROOT / rel
        if p.exists():
            shutil.rmtree(p, ignore_errors=True)


def build_wheel(out_dir: Path, version: str) -> Path:
    """Build the Python Wheel into `out_dir` using uv (preferred) or pip/build."""
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("memtwo-*.whl"):
        old.unlink()

    uv_bin = shutil.which("uv")
    try:
        if uv_bin:
            _run([uv_bin, "build", "--wheel", "--out-dir", str(out_dir), str(PROJECT_ROOT)])
        else:
            _run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(out_dir), str(PROJECT_ROOT)])
    finally:
        _cleanup_setuptools_artifacts()

    expected = out_dir / f"memtwo-{version}-py3-none-any.whl"
    if not expected.is_file():
        found = list(out_dir.glob("*.whl"))
        raise RuntimeError(f"Expected wheel {expected.name} not found (got {[f.name for f in found]}).")
    print(f"[release] Built Wheel -> {expected}")
    return expected


def _render_windows_launcher(version: str) -> str:
    return (
        "@echo off\r\n"
        "setlocal\r\n"
        "chcp 65001 >nul\r\n"
        "cd /d \"%~dp0\"\r\n"
        f"title Memtoo v{version} - Memory Safety AI Workbench\r\n"
        "echo ============================================================\r\n"
        f"echo   Memtoo v{version} - Memory Safety AI Workbench\r\n"
        "echo   Web UI: http://127.0.0.1:8766\r\n"
        "echo   Press Ctrl+C in this window to stop the server.\r\n"
        "echo ============================================================\r\n"
        "echo.\r\n"
        "where git >nul 2>nul\r\n"
        "if errorlevel 1 (\r\n"
        "  echo [Warning] Git was not found in PATH. Install Git for Windows to scan local repos or ZIP archives.\r\n"
        "  echo.\r\n"
        ")\r\n"
        "if not \"%MEMTWO_NO_BROWSER%\"==\"1\" (\r\n"
        "  start \"\" cmd /c \"ping -n 3 127.0.0.1 >nul && start http://127.0.0.1:8766\"\r\n"
        ")\r\n"
        "\"%~dp0memtwo.exe\" serve --host 127.0.0.1 --port 8766 --db \"%~dp0.memtwo\\memtwo.db\" %*\r\n"
        "if errorlevel 1 (\r\n"
        "  echo.\r\n"
        "  echo [Memtoo] Server exited with an error. Check the messages above.\r\n"
        "  pause\r\n"
        ")\r\n"
    )


def _render_release_readme(version: str) -> str:
    return f"""Memtoo v{version} (Windows x64 Portable)
============================================================

1. 快速启动 Web 工作台（无需安装 Python）
------------------------------------------------------------
- 解压本压缩包到任意无中文/特殊权限限制的目录（例如 `C:\\Tools\\Memtoo-v{version}-windows-x64`）。
- 双击运行 `Start-Memtoo-Workbench.bat`。
- 浏览器会自动打开 `http://127.0.0.1:8766`（或手动访问该地址）。
- 首次启动后，点击顶部「配置」页填写 LLM Provider / Model / API Key（或本地 Ollama 地址），即可上传 ZIP 或选择本地 Git 仓库开始审计。

2. 命令行用法（可选）
------------------------------------------------------------
在解压目录中打开终端（PowerShell / CMD）：
  .\\memtwo.exe --version
  .\\memtwo.exe serve --host 127.0.0.1 --port 8766
  .\\memtwo.exe scan --repo C:\\path\\to\\repo --provider ollama --model qwen3:32b --base-url http://127.0.0.1:11434/v1
  .\\memtwo.exe resume --db .memtwo\\memtwo.db --scan-id <SCAN_ID>
  .\\memtwo.exe report --db .memtwo\\memtwo.db --scan-id <SCAN_ID> --md-out report.md

3. 仍需安装的外部依赖清单
------------------------------------------------------------
本压缩包已内置 Python 运行时、Web 服务与所有 Python 依赖，但以下外部工具仍需用户按需准备：
- [必需] Git for Windows（需加入 PATH）：Memtoo 依赖 Git 读取固定 Commit 快照并将上传的 ZIP 转为可审计快照。
- [按需] 模型服务凭据：云端模型（OpenAI / Anthropic / Gemini / DeepSeek 等）需准备 API Key；离线扫描需本地运行 Ollama。
- [可选] Pi CLI (`pi-coding-agent` / Node.js)：仅在切换为 `--adapter pi` 模式时需要；默认的 Native LLM 模式无需安装。

4. 数据存放与升级说明
------------------------------------------------------------
- 运行时数据库与本地 API 配置保存在当前目录下的 `.memtwo\\`（包含 `memtwo.db` 与 `api_settings.json`），本发行包不包含任何预设密钥或历史扫描数据。
- 升级到新版本前，建议先备份 `.memtwo\\` 目录；解压新版本后将 `.memtwo\\` 复制回新目录即可保留历史记录与设置。
"""


def build_windows_bundle(out_dir: Path, wheel_path: Path, version: str) -> Path:
    """Build standalone Windows x64 portable ZIP (`Memtoo-v<ver>-windows-x64.zip`) via PyInstaller."""
    if sys.platform != "win32":
        raise RuntimeError("Windows x64 portable bundle must be built on Windows.")

    uv_bin = shutil.which("uv")
    bundle_name = f"Memtoo-v{version}-windows-x64"
    zip_path = out_dir / f"{bundle_name}.zip"
    if zip_path.exists():
        zip_path.unlink()

    with tempfile.TemporaryDirectory(prefix="memtwo_pyi_build_") as tmp:
        tmp_dir = Path(tmp)
        venv_dir = tmp_dir / "venv"
        if uv_bin:
            _run([uv_bin, "venv", "--python", sys.executable, str(venv_dir)])
            venv_python = venv_dir / "Scripts" / "python.exe"
            _run([uv_bin, "pip", "install", "--python", str(venv_python), str(wheel_path), "pyinstaller"])
        else:
            _run([sys.executable, "-m", "venv", str(venv_dir)])
            venv_python = venv_dir / "Scripts" / "python.exe"
            _run([str(venv_python), "-m", "pip", "install", "--upgrade", "pip"])
            _run([str(venv_python), "-m", "pip", "install", str(wheel_path), "pyinstaller"])

        # Resolve installed site-packages memtwo path so PyInstaller freezes the exact wheel contents
        pkg_dir_proc = _run(
            [str(venv_python), "-c", "import memtwo, pathlib; print(pathlib.Path(memtwo.__file__).resolve().parent)"],
            cwd=tmp_dir,
            env=_clean_env_outside_repo(),
        )
        installed_pkg_dir = Path(pkg_dir_proc.stdout.strip())

        entry_script = tmp_dir / "memtwo_entry.py"
        entry_script.write_text(
            "import multiprocessing\n"
            "import sys\n"
            "from memtwo.cli import main\n\n"
            "if __name__ == '__main__':\n"
            "    if getattr(sys, 'frozen', False):\n"
            "        multiprocessing.freeze_support()\n"
            "    main()\n",
            encoding="utf-8",
        )

        dist_dir = tmp_dir / "pyi_dist"
        work_dir = tmp_dir / "pyi_work"
        spec_dir = tmp_dir / "pyi_spec"

        pyi_cmd = [
            str(venv_python),
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onedir",
            "--console",
            "--name",
            "memtwo",
            "--distpath",
            str(dist_dir),
            "--workpath",
            str(work_dir),
            "--specpath",
            str(spec_dir),
            "--add-data",
            f"{installed_pkg_dir / 'web' / 'static'};memtwo/web/static",
            "--add-data",
            f"{installed_pkg_dir / '_bundled_configs'};memtwo/_bundled_configs",
            "--add-data",
            f"{installed_pkg_dir / '_bundled_extensions'};memtwo/_bundled_extensions",
            "--collect-submodules",
            "uvicorn",
            "--hidden-import",
            "memtwo.web.server",
            "--hidden-import",
            "memtwo.adapters.llm_adapter",
            "--hidden-import",
            "memtwo.adapters.pi_adapter",
            "--hidden-import",
            "python_multipart",
            "--hidden-import",
            "multipart",
            "--hidden-import",
            "anyio._backends._asyncio",
            str(entry_script),
        ]
        _run(pyi_cmd, cwd=tmp_dir, env=_clean_env_outside_repo())

        built_dir = dist_dir / "memtwo"
        if not (built_dir / "memtwo.exe").is_file():
            raise RuntimeError("PyInstaller build finished without producing memtwo.exe.")

        stage_root = tmp_dir / bundle_name
        shutil.copytree(built_dir, stage_root)
        (stage_root / "Start-Memtoo-Workbench.bat").write_bytes(_render_windows_launcher(version).encode("utf-8"))
        (stage_root / "README-RELEASE.txt").write_text(_render_release_readme(version), encoding="utf-8")
        shutil.copy2(PROJECT_ROOT / "LICENSE", stage_root / "LICENSE")

        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for item in sorted(stage_root.rglob("*")):
                if item.is_file():
                    arcname = f"{bundle_name}/{item.relative_to(stage_root).as_posix()}"
                    zf.write(item, arcname=arcname)

    print(f"[release] Built Windows x64 portable ZIP -> {zip_path} ({zip_path.stat().st_size / (1024 * 1024):.1f} MB)")
    return zip_path


def write_checksums_and_notes(out_dir: Path, version: str, assets: Sequence[Path]) -> Tuple[Path, Path]:
    """Generate SHA256SUMS.txt and RELEASE_NOTES.md for the built artifacts."""
    checksums_path = out_dir / "SHA256SUMS.txt"
    rows: List[Tuple[str, str, int]] = []
    lines: List[str] = []
    for asset in sorted(assets, key=lambda p: p.name):
        digest = _sha256_file(asset)
        rows.append((asset.name, digest, asset.stat().st_size))
        lines.append(f"{digest}  {asset.name}")
    checksums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    notes_path = out_dir / "RELEASE_NOTES.md"
    sha_table = "\n".join(
        f"| `{name}` | {size / (1024 * 1024):.2f} MB | `{digest}` |"
        if size >= 1024 * 1024
        else f"| `{name}` | {size / 1024:.1f} KB | `{digest}` |"
        for name, digest, size in rows
    )
    notes = f"""## Memtoo v{version}

Memtoo 正式发布 `v{version}`，本版本在 Release 附件中提供可直接运行的 Windows x64 便携压缩包与完整打包的 Python Wheel，无需克隆仓库或自行构建。

### 附件与使用方式

1. **Windows x64 便携版（`Memtoo-v{version}-windows-x64.zip`）** — 推荐，免安装 Python
   - 解压到任意目录后双击 `Start-Memtoo-Workbench.bat` 启动 Web 工作台（`http://127.0.0.1:8766`）。
   - 也可在终端直接调用 `.\\memtwo.exe --version` / `serve` / `scan` / `resume` / `report`。
   - 系统外部依赖：需安装 **Git for Windows**（加入 PATH）；云端模型需准备 API Key，本地离线模型需准备 Ollama；`--adapter pi` 模式另需安装 `pi-coding-agent`。

2. **Python Wheel（`memtwo-{version}-py3-none-any.whl`）** — 适用于已有 Python 3.11+ 环境（Windows / Linux / macOS）
   ```sh
   pip install memtwo-{version}-py3-none-any.whl
   memtwo --version
   memtwo serve
   ```
   - Wheel 已完整内置 Web 静态资源（`web/static/`）、构建预设（`default_engine.json`、`strict_hardened.json`）以及 Pi RPC 桥接扩展（`memtwo_pi_tools.ts`）。

### 支持平台与升级注意事项

- **支持平台**：
  - 独立便携压缩包：Windows 10/11 x64（首次运行如遇 SmartScreen 提示，核对下方 SHA-256 一致后选择“仍要运行”）。
  - Python Wheel：Python 3.11+（Windows / Linux / macOS）。
- **升级与数据目录**：
  - 扫描数据库与 API 配置保存在工作目录下的 `.memtwo/`（本发行包不包含任何密钥或扫描数据）。
  - 升级前建议备份 `.memtwo/` 目录；升级完成后将 `.memtwo/` 放回即可保留历史记录与设置。

### SHA-256 校验值（详见 `SHA256SUMS.txt`）

| 文件名 | 大小 | SHA-256 |
| --- | --- | --- |
{sha_table}
"""
    notes_path.write_text(notes, encoding="utf-8")
    print(f"[release] Generated {checksums_path.name} and {notes_path.name}")
    return checksums_path, notes_path


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_get_text(url: str, timeout: float = 5.0) -> Tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), resp.read().decode("utf-8", errors="replace")


def verify_wheel_contents(wheel_path: Path, version: str) -> None:
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()
        meta_path = f"memtwo-{version}.dist-info/METADATA"
        if meta_path not in names:
            raise RuntimeError(f"Wheel missing metadata file: {meta_path}")
        meta_text = zf.read(meta_path).decode("utf-8", errors="replace")
        if f"Version: {version}" not in meta_text.splitlines():
            raise RuntimeError(f"Wheel METADATA Version does not match {version!r}")

    for fn in REQUIRED_STATIC_FILES:
        if f"memtwo/web/static/{fn}" not in names:
            raise RuntimeError(f"Wheel missing static asset: memtwo/web/static/{fn}")
    for fn in REQUIRED_CONFIG_FILES:
        if f"memtwo/_bundled_configs/{fn}" not in names:
            raise RuntimeError(f"Wheel missing preset config: memtwo/_bundled_configs/{fn}")
    for fn in REQUIRED_EXTENSION_FILES:
        if f"memtwo/_bundled_extensions/{fn}" not in names:
            raise RuntimeError(f"Wheel missing extension: memtwo/_bundled_extensions/{fn}")

    forbidden = find_forbidden_archive_entries(names)
    if forbidden:
        raise RuntimeError(f"Wheel contains forbidden local/secret files: {forbidden}")
    print(f"[verify] Wheel contents & metadata OK ({len(names)} files, zero secrets)")


def verify_wheel_in_clean_env(wheel_path: Path, version: str) -> None:
    """Install the Wheel into a clean venv outside the source repo and smoke-test CLI + Web Workbench."""
    uv_bin = shutil.which("uv")
    clean_env = _clean_env_outside_repo()
    with tempfile.TemporaryDirectory(prefix="memtwo_verify_whl_") as tmp:
        tmp_dir = Path(tmp)
        venv_dir = tmp_dir / "venv"
        if uv_bin:
            _run([uv_bin, "venv", "--python", sys.executable, str(venv_dir)], cwd=tmp_dir, env=clean_env)
            scripts_dir = venv_dir / ("Scripts" if sys.platform == "win32" else "bin")
            venv_python = scripts_dir / ("python.exe" if sys.platform == "win32" else "python")
            _run([uv_bin, "pip", "install", "--python", str(venv_python), str(wheel_path)], cwd=tmp_dir, env=clean_env)
        else:
            _run([sys.executable, "-m", "venv", str(venv_dir)], cwd=tmp_dir, env=clean_env)
            scripts_dir = venv_dir / ("Scripts" if sys.platform == "win32" else "bin")
            venv_python = scripts_dir / ("python.exe" if sys.platform == "win32" else "python")
            _run([str(venv_python), "-m", "pip", "install", str(wheel_path)], cwd=tmp_dir, env=clean_env)

        memtwo_cli = scripts_dir / ("memtwo.exe" if sys.platform == "win32" else "memtwo")
        out_cli = _run([str(memtwo_cli), "--version"], cwd=tmp_dir, env=clean_env).stdout.strip()
        if out_cli != f"Memtwo v{version}":
            raise RuntimeError(f"Installed `memtwo --version` mismatch: {out_cli!r}")

        out_mod = _run([str(venv_python), "-m", "memtwo", "--version"], cwd=tmp_dir, env=clean_env).stdout.strip()
        if out_mod != f"Memtwo v{version}":
            raise RuntimeError(f"Installed `python -m memtwo --version` mismatch: {out_mod!r}")

        smoke_code = f"""
import pathlib, sys
import memtwo
from fastapi.testclient import TestClient
from memtwo.adapters.pi_adapter import PiAgentAdapter
from memtwo.web.server import create_app

pkg_path = pathlib.Path(memtwo.__file__).resolve()
repo_root = pathlib.Path({str(PROJECT_ROOT)!r}).resolve()
assert repo_root not in pkg_path.parents, f"Imported from source tree instead of wheel: {{pkg_path}}"
assert memtwo.__version__ == {version!r}, f"Version mismatch: {{memtwo.__version__}}"

ext = PiAgentAdapter().extension_path
assert ext.is_file(), f"Missing Pi extension in wheel install: {{ext}}"

data_dir = pathlib.Path.cwd() / "smoke_data"
app = create_app(db_path=data_dir / "memtwo.db", data_dir=data_dir)
client = TestClient(app)

r_idx = client.get("/")
assert r_idx.status_code == 200 and 'id="brandVersion"' in r_idx.text
assert client.get("/static/app.js").status_code == 200
assert client.get("/static/styles.css").status_code == 200
r_meta = client.get("/api/meta")
assert r_meta.status_code == 200
meta = r_meta.json()
assert meta["version"] == {version!r}, f"Meta version mismatch: {{meta['version']}}"
preset_ids = {{p.get("config_id") for p in meta.get("preset_build_configs", [])}}
assert {{"default_release", "strict_hardened"}}.issubset(preset_ids), f"Missing presets: {{preset_ids}}"
print("WHEEL_CLEAN_SMOKE_OK", pkg_path)
"""
        _run([str(venv_python), "-c", smoke_code], cwd=tmp_dir, env=clean_env)
    print("[verify] Clean-env Wheel CLI + Web Workbench smoke test OK")


def verify_windows_bundle(zip_path: Path, version: str) -> None:
    """Verify Windows x64 ZIP contents, forbidden-file exclusion, and live server startup outside source tree."""
    bundle_prefix = f"Memtoo-v{version}-windows-x64/"
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()

    forbidden = find_forbidden_archive_entries(names)
    if forbidden:
        raise RuntimeError(f"Windows ZIP contains forbidden local/secret files: {forbidden}")

    required_suffixes = [
        f"{bundle_prefix}memtwo.exe",
        f"{bundle_prefix}Start-Memtoo-Workbench.bat",
        f"{bundle_prefix}README-RELEASE.txt",
        f"{bundle_prefix}LICENSE",
        *[f"memtwo/web/static/{fn}" for fn in REQUIRED_STATIC_FILES],
        *[f"memtwo/_bundled_configs/{fn}" for fn in REQUIRED_CONFIG_FILES],
        *[f"memtwo/_bundled_extensions/{fn}" for fn in REQUIRED_EXTENSION_FILES],
    ]
    for req in required_suffixes:
        if not any(n == req or n.endswith("/" + req) for n in names):
            raise RuntimeError(f"Windows ZIP missing required entry: {req}")

    if sys.platform != "win32":
        print("[verify] Windows ZIP contents OK (skipping exe launch on non-Windows host)")
        return

    clean_env = _clean_env_outside_repo()
    clean_env["MEMTWO_NO_BROWSER"] = "1"
    with tempfile.TemporaryDirectory(prefix="memtwo_verify_win_") as tmp:
        tmp_dir = Path(tmp)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(tmp_dir)
        unpacked = tmp_dir / f"Memtoo-v{version}-windows-x64"
        exe = unpacked / "memtwo.exe"

        ver_out = _run([str(exe), "--version"], cwd=unpacked, env=clean_env).stdout.strip()
        if ver_out != f"Memtwo v{version}":
            raise RuntimeError(f"Windows bundle `memtwo.exe --version` mismatch: {ver_out!r}")

        port = _find_free_port()
        db_file = unpacked / ".memtwo" / "smoke.db"
        proc = subprocess.Popen(
            [str(exe), "serve", "--host", "127.0.0.1", "--port", str(port), "--db", str(db_file)],
            cwd=str(unpacked),
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            base = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + 25.0
            meta_json: Optional[Dict[str, object]] = None
            last_err = ""
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=3)
                    raise RuntimeError(f"memtwo.exe serve exited early ({proc.returncode}):\n{out}\n{err}")
                try:
                    st, body = _http_get_text(f"{base}/api/meta", timeout=2.0)
                    if st == 200:
                        meta_json = json.loads(body)
                        break
                except Exception as exc:
                    last_err = str(exc)
                    time.sleep(0.4)
            if meta_json is None:
                raise RuntimeError(f"Timed out waiting for memtwo.exe server at {base}: {last_err}")

            if meta_json.get("version") != version:
                raise RuntimeError(f"Bundle /api/meta version mismatch: {meta_json.get('version')!r}")
            presets = {p.get("config_id") for p in meta_json.get("preset_build_configs", [])}  # type: ignore[union-attr]
            if not {"default_release", "strict_hardened"}.issubset(presets):
                raise RuntimeError(f"Bundle /api/meta missing presets: {presets}")

            st_idx, idx_html = _http_get_text(f"{base}/")
            if st_idx != 200 or 'id="brandVersion"' not in idx_html:
                raise RuntimeError(f"Bundle GET / failed or missing version badge (status={st_idx})")
            st_js, _ = _http_get_text(f"{base}/static/app.js")
            st_css, _ = _http_get_text(f"{base}/static/styles.css")
            if st_js != 200 or st_css != 200:
                raise RuntimeError(f"Bundle static asset failed (app.js={st_js}, styles.css={st_css})")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    print("[verify] Clean-env Windows x64 portable ZIP live startup smoke test OK")


def verify_checksums_file(checksums_path: Path) -> None:
    lines = [ln.strip() for ln in checksums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError("SHA256SUMS.txt is empty.")
    for line in lines:
        parts = line.split()
        if len(parts) != 2:
            raise RuntimeError(f"Malformed SHA256SUMS line: {line!r}")
        expected_hash, filename = parts
        target = checksums_path.parent / filename
        if not target.is_file():
            raise RuntimeError(f"Checksum references missing file: {filename}")
        actual = _sha256_file(target)
        if actual != expected_hash:
            raise RuntimeError(f"SHA-256 mismatch for {filename}: expected {expected_hash}, got {actual}")
    print(f"[verify] SHA256SUMS.txt verified ({len(lines)} asset(s))")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build and verify Memtoo release artifacts.")
    parser.add_argument("--out-dir", default=None, help="Output directory (default: dist/release-v<version>).")
    parser.add_argument("--expect-version", default=None, help="Optional expected version/tag (e.g. v1.0.0).")
    parser.add_argument("--wheel-only", action="store_true", help="Only build and verify the Python Wheel.")
    parser.add_argument("--verify-only", action="store_true", help="Skip building and only verify existing artifacts in --out-dir.")
    parser.add_argument("--skip-verify", action="store_true", help="Skip post-build clean-environment verification.")
    args = parser.parse_args(argv)

    version = check_version_consistency(args.expect_version)
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (PROJECT_ROOT / "dist" / f"release-v{version}")
    out_dir.mkdir(parents=True, exist_ok=True)

    wheel_path = out_dir / f"memtwo-{version}-py3-none-any.whl"
    win_zip_candidate = out_dir / f"Memtoo-v{version}-windows-x64.zip"
    checksums_path = out_dir / "SHA256SUMS.txt"
    notes_path = out_dir / "RELEASE_NOTES.md"

    if args.verify_only:
        if not wheel_path.is_file():
            raise RuntimeError(f"Missing wheel for --verify-only: {wheel_path}")
        assets: List[Path] = [wheel_path]
        win_zip: Optional[Path] = win_zip_candidate if (not args.wheel_only and win_zip_candidate.is_file()) else None
        if win_zip is not None:
            assets.append(win_zip)
    else:
        wheel_path = build_wheel(out_dir, version)
        assets = [wheel_path]

        win_zip = None
        if not args.wheel_only:
            if sys.platform == "win32" and platform.machine().lower() in {"amd64", "x86_64"}:
                win_zip = build_windows_bundle(out_dir, wheel_path, version)
                assets.append(win_zip)
            else:
                print(f"[release] Skipping Windows x64 ZIP on non-Windows/x64 host ({sys.platform}/{platform.machine()}).")

        checksums_path, notes_path = write_checksums_and_notes(out_dir, version, assets)

    if not args.skip_verify:
        verify_wheel_contents(wheel_path, version)
        verify_wheel_in_clean_env(wheel_path, version)
        if win_zip is not None:
            verify_windows_bundle(win_zip, version)
        verify_checksums_file(checksums_path)

    print("\n[release] ALL DONE! Release artifacts ready in:")
    print(f"  {out_dir}")
    for p in (*assets, checksums_path, notes_path):
        print(f"  - {p.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
