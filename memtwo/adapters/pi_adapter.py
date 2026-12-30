"""Pi (`pi-coding-agent`) RPC runtime adapter with ephemeral MemoryToolbelt HTTP bridge."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from memtwo.adapters.base import (
    AdapterRunResult,
    AgentAdapter,
    extract_json_object,
    validate_and_normalize_agent_output,
)
from memtwo.adapters.llm_adapter import dispatch_tool_call
from memtwo.models import AgentTaskInput, AgentTaskOutput, StopReason, UsageStats
from memtwo.prompts import build_role_prompts
from memtwo.runtime_assets import get_pi_extension_path
from memtwo.snapshot import EvidenceVerifier
from memtwo.toolbelt import MemoryToolbelt


class PiToolBridgeServer:
    """Ephemeral localhost HTTP server exposing `MemoryToolbelt` + `submit_role_output` to Pi."""

    def __init__(
        self,
        toolbelt: MemoryToolbelt,
        submit_validator: Callable[[Dict[str, Any]], Tuple[Optional[AgentTaskOutput], List[str]]],
    ) -> None:
        self.toolbelt = toolbelt
        self.submit_validator = submit_validator
        self.token = secrets.token_hex(16)
        self.state_holder: Dict[str, Any] = {
            "validated_output": None,
            "last_errors": [],
            "budget_exceeded": False,
        }
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        if not self._server:
            raise RuntimeError("Bridge server not started")
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def start(self) -> None:
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
                return

            def _send_json(self, status: int, data: Dict[str, Any]) -> None:
                raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                hdr = self.headers.get("X-Memtwo-Token", "")
                if not secrets.compare_digest(hdr, bridge.token):
                    self._send_json(403, {"ok": False, "error": "Unauthorized bridge token"})
                    return
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
                try:
                    params = json.loads(raw_body) if raw_body else {}
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": f"Malformed JSON: {exc}"})
                    return
                route = self.path.lstrip("/").split("?", 1)[0]
                res = dispatch_tool_call(route, params, bridge.toolbelt, bridge.submit_validator, bridge.state_holder)
                self._send_json(200, res)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None


class PiAgentAdapter(AgentAdapter):
    """Drives `pi-coding-agent` in isolated per-task RPC sessions (Windows `.cmd` aware)."""

    name = "pi"

    def __init__(
        self,
        pi_command: Optional[List[str]] = None,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        mode: str = "rpc",
        extension_path: Optional[str | Path] = None,
        timeout_seconds: float = 480.0,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> None:
        self.pi_command = pi_command or self._discover_pi_command()
        self.provider = provider or os.environ.get("MEMTWO_PI_PROVIDER")
        self.model = model or os.environ.get("MEMTWO_PI_MODEL")
        self.mode = mode if mode in {"rpc", "json"} else "rpc"
        default_ext = get_pi_extension_path()
        self.extension_path = Path(extension_path) if extension_path else default_ext
        self.timeout_seconds = timeout_seconds
        self.extra_env = dict(extra_env or {})
        eff_base = (
            base_url
            or self.extra_env.get("OPENAI_BASE_URL")
            or self.extra_env.get("ANTHROPIC_BASE_URL")
            or ""
        ).strip().rstrip("/")
        self.base_url = eff_base
        if base_url and base_url.strip():
            clean_url = base_url.strip().rstrip("/")
            self.extra_env["OPENAI_BASE_URL"] = clean_url
            self.extra_env["ANTHROPIC_BASE_URL"] = clean_url

    @staticmethod
    def _discover_pi_command() -> List[str]:
        env_bin = os.environ.get("MEMTWO_PI_BIN", "").strip()
        if env_bin:
            return env_bin.split()
        # Prefer .cmd on Windows so subprocess.Popen executes cleanly without PowerShell wrapper issues
        for candidate in ("pi.cmd", "pi"):
            found = shutil.which(candidate)
            if found:
                return [found]
        return ["pi"]

    def _build_cli_args(self, system_prompt: str, user_prompt: str) -> List[str]:
        cmd = [
            *self.pi_command,
            "--mode",
            self.mode,
            "--no-session",
            "--no-builtin-tools",
            "--no-extensions",
            "--no-mcp",
            "--no-skills",
            "--no-context-files",
            "-e",
            str(self.extension_path),
        ]
        if self.provider:
            cmd.extend(["--provider", self.provider])
        if self.model:
            cmd.extend(["--model", self.model])
        cmd.extend(["--system-prompt", system_prompt])
        if self.mode == "json":
            cmd.append(user_prompt)
        return cmd

    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        verifier: EvidenceVerifier,
        known_evidence_ids: Optional[Set[str]] = None,
        transcript_dir: Optional[str] = None,
    ) -> AdapterRunResult:
        t0 = time.monotonic()
        usage = UsageStats()
        sys_prompt, user_prompt = build_role_prompts(task_input)

        def _validate_cb(candidate: Dict[str, Any]) -> Tuple[Optional[AgentTaskOutput], List[str]]:
            return validate_and_normalize_agent_output(
                raw_payload=candidate,
                expected_role=task_input.role,
                scan_id=task_input.scan_id,
                verifier=verifier,
                known_evidence_ids=known_evidence_ids,
            )

        bridge = PiToolBridgeServer(toolbelt=toolbelt, submit_validator=_validate_cb)
        bridge.start()

        transcript_lines: List[str] = []
        assistant_texts: List[str] = []
        stop_reason = StopReason.COMPLETED
        errors: List[str] = []

        env = os.environ.copy()
        env.update(self.extra_env)
        env["MEMTWO_BRIDGE_URL"] = bridge.base_url
        env["MEMTWO_BRIDGE_TOKEN"] = bridge.token

        cmd = self._build_cli_args(system_prompt=sys_prompt, user_prompt=user_prompt)
        try:
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=str(toolbelt.reader.repo_path),
                    env=env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
            except FileNotFoundError as exc:
                return AdapterRunResult(
                    output=None,
                    usage=usage,
                    read_ranges=list(toolbelt.read_ranges),
                    validation_errors=[
                        f"Pi executable not found ({cmd[0]!r}): {exc}. Use `--adapter llm-agent` (direct LLM API) or install pi-coding-agent."
                    ],
                    stop_reason=StopReason.MODEL_CALL_FAILED,
                )

            stderr_chunks: List[str] = []

            def _drain_err() -> None:
                assert proc.stderr is not None
                for ln in proc.stderr:
                    stderr_chunks.append(ln)

            err_th = threading.Thread(target=_drain_err, daemon=True)
            err_th.start()

            if self.mode == "rpc" and proc.stdin is not None:
                proc.stdin.write(
                    json.dumps({"id": task_input.task_id, "type": "prompt", "message": user_prompt}, ensure_ascii=False)
                    + "\n"
                )
                proc.stdin.flush()

            deadline = t0 + self.timeout_seconds
            assert proc.stdout is not None
            while True:
                if time.monotonic() > deadline:
                    stop_reason = StopReason.BUDGET_EXHAUSTED
                    errors.append(f"Pi session timed out after {self.timeout_seconds}s")
                    proc.kill()
                    break
                raw_line = proc.stdout.readline()
                if not raw_line:
                    break
                stripped = raw_line.strip()
                if not stripped:
                    continue
                transcript_lines.append(stripped)
                try:
                    event = json.loads(stripped)
                except Exception:
                    continue
                if not isinstance(event, dict):
                    continue
                etype = event.get("type", "")
                if etype == "message_end":
                    msg = event.get("message") or {}
                    if isinstance(msg, dict) and msg.get("role") == "assistant":
                        usage.model_calls += 1
                        u = msg.get("usage") or event.get("usage") or {}
                        if isinstance(u, dict):
                            p_tok = int(u.get("promptTokens", u.get("input", 0)) or 0)
                            c_tok = int(u.get("completionTokens", u.get("output", 0)) or 0)
                            t_tok = int(u.get("totalTokens", p_tok + c_tok) or (p_tok + c_tok))
                            usage.prompt_tokens += p_tok
                            usage.completion_tokens += c_tok
                            usage.total_tokens += t_tok
                            usage.peak_prompt_tokens = max(usage.peak_prompt_tokens, p_tok)
                            for ck in ("cacheRead", "cachedTokens", "cached_tokens", "cache_read_input_tokens"):
                                if ck in u and u[ck] is not None:
                                    cached = max(0, int(u[ck] or 0))
                                    cache_write = max(0, int(u.get("cacheWrite", 0) or 0))
                                    denom = max(p_tok, cached + cache_write)
                                    if denom > 0:
                                        usage.cached_prompt_tokens += min(cached, denom)
                                        usage.cache_tracked_prompt_tokens += denom
                                    break
                        if msg.get("errorMessage"):
                            errors.append(str(msg["errorMessage"]))
                        for blk in msg.get("content") or []:
                            if isinstance(blk, dict) and blk.get("type") == "text":
                                assistant_texts.append(str(blk.get("text", "")))
                        if usage.model_calls >= task_input.budget_max_calls:
                            if bridge.state_holder["validated_output"] is None:
                                stop_reason = StopReason.BUDGET_EXHAUSTED
                            if self.mode == "rpc" and proc.stdin and not proc.stdin.closed:
                                try:
                                    proc.stdin.write(json.dumps({"type": "abort"}) + "\n")
                                    proc.stdin.flush()
                                except Exception:
                                    pass
                            break
                elif etype in {"agent_end", "agent_settled"}:
                    if etype == "agent_end" and event.get("willRetry"):
                        continue
                    if self.mode == "rpc":
                        if proc.stdin and not proc.stdin.closed:
                            try:
                                proc.stdin.close()
                            except Exception:
                                pass
                        break
                elif etype == "error":
                    errors.append(str(event.get("error") or event.get("message") or "Pi RPC error"))
                    stop_reason = StopReason.MODEL_CALL_FAILED
                    break

            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
            err_th.join(timeout=1.0)
            for s in (proc.stdin, proc.stdout, proc.stderr):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            if proc.returncode not in (0, None) and bridge.state_holder["validated_output"] is None and not assistant_texts:
                errors.append(f"Pi exited {proc.returncode}: {''.join(stderr_chunks).strip()[-400:]}")
                stop_reason = StopReason.MODEL_CALL_FAILED
        finally:
            bridge.stop()

        usage.lines_read = toolbelt.lines_read_count
        usage.files_read = toolbelt.files_read_count
        usage.wall_seconds = round(time.monotonic() - t0, 4)

        transcript_file = ""
        if transcript_dir:
            tdir = Path(transcript_dir) / task_input.scan_id
            tdir.mkdir(parents=True, exist_ok=True)
            tpath = tdir / f"{task_input.task_id}.jsonl"
            tpath.write_text("\n".join(transcript_lines) + ("\n" if transcript_lines else ""), encoding="utf-8")
            transcript_file = str(tpath)

        final_out: Optional[AgentTaskOutput] = bridge.state_holder["validated_output"]
        if final_out is None and assistant_texts:
            extracted = extract_json_object("\n".join(assistant_texts))
            if extracted is not None:
                final_out, val_errs = _validate_cb(extracted)
                errors.extend(val_errs)

        if final_out is None:
            errors.extend(bridge.state_holder["last_errors"])
            if stop_reason == StopReason.COMPLETED:
                stop_reason = (
                    StopReason.BUDGET_EXHAUSTED
                    if bridge.state_holder["budget_exceeded"]
                    else (StopReason.VALIDATION_FAILED if errors else StopReason.MODEL_CALL_FAILED)
                )
        else:
            if toolbelt.codewiki and toolbelt.codewiki.session_written_cards:
                existing_ids = {c.card_id for c in final_out.wiki_updates}
                for sc in toolbelt.codewiki.session_written_cards:
                    if sc.card_id not in existing_ids:
                        final_out.wiki_updates.append(sc)
            final_out.read_ranges = list(toolbelt.read_ranges)
            if bridge.state_holder["budget_exceeded"]:
                final_out.stop_reason = StopReason.BUDGET_EXHAUSTED
            stop_reason = final_out.stop_reason

        return AdapterRunResult(
            output=final_out,
            usage=usage,
            read_ranges=list(toolbelt.read_ranges),
            validation_errors=errors,
            stop_reason=stop_reason,
            transcript_path=transcript_file,
        )
