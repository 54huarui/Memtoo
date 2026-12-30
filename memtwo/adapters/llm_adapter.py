"""Native Multi-Turn ReAct Tool-Calling LLM Adapter (`NativeLLMAdapter`).

Drives OpenAI-compatible (OpenAI, DeepSeek, Ollama, vLLM, custom gateways), Anthropic, and Google Gemini
APIs directly via `httpx` with zero subprocess cold-start overhead and strict rolling context compaction!
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import httpx

from memtwo.adapters.base import (
    AdapterRunResult,
    AgentAdapter,
    extract_json_object,
    validate_and_normalize_agent_output,
)
from memtwo.context_budget import ContextBudgeter, estimate_tokens
from memtwo.models import AgentTaskInput, AgentTaskOutput, StopReason, UsageStats
from memtwo.prompts import build_role_prompts
from memtwo.snapshot import EvidenceVerifier, SnapshotAccessError, SnapshotBudgetExceededError
from memtwo.toolbelt import MemoryToolbelt


def build_tool_declarations() -> List[Dict[str, Any]]:
    """Canonical JSON-Schema tool specs shared across OpenAI, Anthropic, and Gemini tool-calling."""
    return [
        {
            "name": "snapshot_list_files",
            "description": "List repository-relative files in the pinned Git commit snapshot.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path_prefix": {"type": "string", "description": "Optional directory prefix"},
                    "pattern": {"type": "string", "description": "Optional glob pattern (e.g. '*.c', '*.h')"},
                    "max_entries": {"type": "integer", "description": "Max entries (default 100)"},
                },
            },
        },
        {
            "name": "snapshot_read_lines",
            "description": "Read numbered 1-based source lines [start_line..end_line] (clamped to <= 90 lines per call to keep context compact).",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["file_path", "start_line", "end_line"],
            },
        },
        {
            "name": "snapshot_search_text",
            "description": "Search literal text or regex across snapshot source files.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "is_regex": {"type": "boolean"},
                    "path_prefix": {"type": "string"},
                    "max_hits": {"type": "integer"},
                },
                "required": ["query"],
            },
        },
        {
            "name": "code_find_symbol",
            "description": "Locate C/C++ function, struct/union, typedef, macro, or global pointer definitions with exact line spans.",
            "parameters": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string"},
                    "path_prefix": {"type": "string"},
                },
                "required": ["symbol"],
            },
        },
        {
            "name": "code_inspect_type",
            "description": "Inspect full C/C++ struct or union field layout, pointer fields, and array bounds.",
            "parameters": {
                "type": "object",
                "properties": {"type_name": {"type": "string"}},
                "required": ["type_name"],
            },
        },
        {
            "name": "code_find_callers",
            "description": "Find all static caller functions and call-site lines invoking `symbol`.",
            "parameters": {
                "type": "object",
                "properties": {
                    "symbol": {"type": "string"},
                    "max_hits": {"type": "integer"},
                },
                "required": ["symbol"],
            },
        },
        {
            "name": "code_find_callees",
            "description": "Inspect callees, allocation sites, free sites, and non-local jumps (`longjmp`/bailout/goto) inside function `symbol`.",
            "parameters": {
                "type": "object",
                "properties": {"symbol": {"type": "string"}},
                "required": ["symbol"],
            },
        },
        {
            "name": "code_track_global_or_field",
            "description": "Track every write, NULL-reset, free, and dereference of a global pointer (e.g. `g_upload_ctx`) or struct field (`entries`).",
            "parameters": {
                "type": "object",
                "properties": {
                    "identifier": {"type": "string"},
                    "max_hits": {"type": "integer"},
                },
                "required": ["identifier"],
            },
        },
        {
            "name": "wiki_read",
            "description": "Query Living CodeWiki Runtime Axioms and semantic cards on demand.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "card_type": {"type": "string"},
                    "max_results": {"type": "integer"},
                },
            },
        },
        {
            "name": "wiki_write",
            "description": "Save a concise semantic contract or struct-lifecycle note into Living CodeWiki for peer agents.",
            "parameters": {
                "type": "object",
                "properties": {
                    "subject": {"type": "string"},
                    "summary": {"type": "string"},
                    "card_type": {"type": "string", "description": "architecture | struct_lifecycle | subsystem_contract | guard_note"},
                    "file_paths": {"type": "array", "items": {"type": "string"}},
                    "related_symbols": {"type": "array", "items": {"type": "string"}},
                    "invariants_noted": {"type": "array", "items": {"type": "string"}},
                    "open_risks": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["subject", "summary"],
            },
        },
        {
            "name": "submit_role_output",
            "description": "Submit your final AgentTaskOutput JSON object. Immediately verifies schema & Git line citations.",
            "parameters": {
                "type": "object",
                "properties": {
                    "output": {"type": "object", "description": "Complete AgentTaskOutput JSON matching your role."}
                },
                "required": ["output"],
            },
        },
    ]


def dispatch_tool_call(
    tool_name: str,
    params: Dict[str, Any],
    toolbelt: MemoryToolbelt,
    submit_validator: Callable[[Dict[str, Any]], Tuple[Optional[AgentTaskOutput], List[str]]],
    state_holder: Dict[str, Any],
) -> Dict[str, Any]:
    """Shared tool router used by both `NativeLLMAdapter` and `PiToolBridgeServer`."""
    try:
        if tool_name in {"snapshot_list_files", "list_files"}:
            return {
                "ok": True,
                **toolbelt.list_files(
                    path_prefix=str(params.get("path_prefix", "")),
                    pattern=str(params.get("pattern", "*")),
                    max_entries=int(params.get("max_entries", 100)),
                ),
            }
        if tool_name in {"snapshot_read_lines", "read_lines"}:
            return {
                "ok": True,
                **toolbelt.read_lines(
                    file_path=str(params["file_path"]),
                    start_line=int(params.get("start_line", 1)),
                    end_line=int(params.get("end_line", 80)),
                ),
            }
        if tool_name in {"snapshot_search_text", "search_text"}:
            return {
                "ok": True,
                **toolbelt.search_text(
                    query=str(params.get("query", "")),
                    is_regex=bool(params.get("is_regex", False)),
                    path_prefix=str(params.get("path_prefix", "")),
                    max_hits=int(params.get("max_hits", 25)),
                ),
            }
        if tool_name in {"code_find_symbol", "find_symbol"}:
            return {
                "ok": True,
                **toolbelt.find_symbol(
                    symbol=str(params.get("symbol", "")),
                    path_prefix=str(params.get("path_prefix", "")),
                ),
            }
        if tool_name in {"code_inspect_type", "inspect_type"}:
            return {"ok": True, **toolbelt.inspect_type(type_name=str(params.get("type_name", "")))}
        if tool_name in {"code_find_callers", "find_callers"}:
            return {
                "ok": True,
                **toolbelt.find_callers(
                    symbol=str(params.get("symbol", "")),
                    max_hits=int(params.get("max_hits", 20)),
                ),
            }
        if tool_name in {"code_find_callees", "find_callees"}:
            return {"ok": True, **toolbelt.find_callees(symbol=str(params.get("symbol", "")))}
        if tool_name in {"code_track_global_or_field", "track_global_or_field"}:
            return {
                "ok": True,
                **toolbelt.track_global_or_field(
                    identifier=str(params.get("identifier", "")),
                    max_hits=int(params.get("max_hits", 20)),
                ),
            }
        if tool_name == "wiki_read":
            return {
                "ok": True,
                **toolbelt.wiki_read(
                    query=str(params.get("query", "")),
                    card_type=str(params.get("card_type", "")),
                    max_results=int(params.get("max_results", 4)),
                ),
            }
        if tool_name == "wiki_write":
            return toolbelt.wiki_write(
                subject=str(params.get("subject", "")),
                summary=str(params.get("summary", "")),
                card_type=str(params.get("card_type", "subsystem_contract")),
                file_paths=params.get("file_paths") if isinstance(params.get("file_paths"), list) else None,
                related_symbols=params.get("related_symbols") if isinstance(params.get("related_symbols"), list) else None,
                invariants_noted=params.get("invariants_noted") if isinstance(params.get("invariants_noted"), list) else None,
                open_risks=params.get("open_risks") if isinstance(params.get("open_risks"), list) else None,
            )
        if tool_name in {"submit_role_output", "submit_output"}:
            candidate = params.get("output", params)
            if isinstance(candidate, str):
                try:
                    candidate = json.loads(candidate)
                except Exception:
                    pass
            parsed, errs = submit_validator(candidate if isinstance(candidate, dict) else {})
            if parsed is not None and not errs:
                state_holder["validated_output"] = parsed
                state_holder["last_errors"] = []
                return {
                    "ok": True,
                    "verified_evidences": len(parsed.new_evidences),
                    "message": "Output verified against pinned Git commit and accepted. You may conclude.",
                }
            state_holder["last_errors"] = errs
            return {
                "ok": False,
                "errors": errs,
                "hint": "Fix the schema or line-range citation errors above and call submit_role_output again.",
            }
        return {"ok": False, "error": f"Unknown tool: {tool_name}"}
    except SnapshotBudgetExceededError as exc:
        state_holder["budget_exceeded"] = True
        return {"ok": False, "budget_exhausted": True, "error": str(exc)}
    except re.error as exc:
        return {
            "ok": False,
            "error": f"Invalid regular expression: {exc}. Use a literal query or correct the regex escaping and try again.",
        }
    except (SnapshotAccessError, KeyError, ValueError, TypeError, IndexError) as exc:
        return {"ok": False, "error": str(exc)}


class NativeLLMAdapter(AgentAdapter):
    """Multi-turn ReAct tool-calling LLM runtime with sliding-window context compaction."""

    name = "llm-agent"

    def __init__(
        self,
        provider: str = "openai",
        model: str = "gpt-4.1",
        api_key: str = "",
        base_url: str = "",
        timeout_seconds: float = 180.0,
    ) -> None:
        self.provider = (provider or os.environ.get("MEMTWO_PROVIDER") or "openai").strip().lower()
        self.model = (model or os.environ.get("MEMTWO_MODEL") or "gpt-4.1").strip()
        self.api_key = api_key or self._discover_env_key(self.provider)
        self.base_url = (base_url or os.environ.get("MEMTWO_BASE_URL") or self._default_url(self.provider)).rstrip("/")
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def _discover_env_key(provider: str) -> str:
        if provider == "ollama":
            return os.environ.get("OLLAMA_API_KEY", "")
        if provider == "anthropic":
            return os.environ.get("ANTHROPIC_API_KEY", "")
        if provider == "google":
            return os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
        if provider == "deepseek":
            return os.environ.get("DEEPSEEK_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
        return os.environ.get("OPENAI_API_KEY", "")

    @staticmethod
    def _default_url(provider: str) -> str:
        if provider == "anthropic":
            return "https://api.anthropic.com"
        if provider == "google":
            return "https://generativelanguage.googleapis.com"
        if provider == "deepseek":
            return "https://api.deepseek.com/v1"
        if provider == "ollama":
            return "http://127.0.0.1:11434/v1"
        return "https://api.openai.com/v1"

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

        if self.provider != "ollama" and not self.api_key:
            return AdapterRunResult(
                output=None,
                usage=usage,
                validation_errors=[
                    f"Missing API Key for provider `{self.provider}`. Configure API Key in Web UI (`API 接入`) or pass `--api-key` / environment variable."
                ],
                stop_reason=StopReason.MODEL_CALL_FAILED,
            )

        sys_prompt, user_prompt = build_role_prompts(task_input)
        state_holder: Dict[str, Any] = {"validated_output": None, "last_errors": [], "budget_exceeded": False}
        transcript: List[Dict[str, Any]] = []
        errors: List[str] = []

        def _validate_cb(candidate: Dict[str, Any]) -> Tuple[Optional[AgentTaskOutput], List[str]]:
            return validate_and_normalize_agent_output(
                raw_payload=candidate,
                expected_role=task_input.role,
                scan_id=task_input.scan_id,
                verifier=verifier,
                known_evidence_ids=known_evidence_ids,
            )

        max_turns = max(6, min(80, task_input.budget_max_calls))
        # Decoupled hysteresis compaction watermarks from single-worker session ceiling (default 128K):
        # High watermark = 78% (~100K), Low watermark = 45% (~57K), Hard safety cap = 100% (128K).
        # Keeps prefix 100% stable below high watermark for maximum KV cache hit rate!
        hard_hist_cap = max(8000, int(getattr(task_input, "max_session_context_tokens", 128000) or 128000))
        soft_hist_cap = max(6500, int(hard_hist_cap * 0.78))
        low_hist_target = max(4000, int(hard_hist_cap * 0.45))

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                if self.provider == "anthropic":
                    last_text = self._loop_anthropic(
                        client,
                        sys_prompt,
                        user_prompt,
                        toolbelt,
                        _validate_cb,
                        state_holder,
                        usage,
                        transcript,
                        max_turns,
                        soft_hist_cap,
                        low_hist_target=low_hist_target,
                        hard_hist_cap=hard_hist_cap,
                    )
                elif self.provider == "google":
                    last_text = self._loop_gemini(
                        client, sys_prompt, user_prompt, toolbelt, _validate_cb, state_holder, usage, transcript, max_turns
                    )
                else:
                    last_text = self._loop_openai_compat(
                        client,
                        sys_prompt,
                        user_prompt,
                        toolbelt,
                        _validate_cb,
                        state_holder,
                        usage,
                        transcript,
                        max_turns,
                        soft_hist_cap,
                        budget_max_tokens=task_input.budget_max_tokens,
                        low_hist_target=low_hist_target,
                        hard_hist_cap=hard_hist_cap,
                    )
        except Exception as exc:
            errors.append(f"LLM API request failed ({self.provider}/{self.model}): {exc}")
            last_text = ""

        usage.lines_read = toolbelt.lines_read_count
        usage.files_read = toolbelt.files_read_count
        usage.wall_seconds = round(time.monotonic() - t0, 4)

        transcript_file = ""
        if transcript_dir:
            tdir = Path(transcript_dir) / task_input.scan_id
            tdir.mkdir(parents=True, exist_ok=True)
            tpath = tdir / f"{task_input.task_id}.jsonl"
            tpath.write_text(
                "\n".join(json.dumps(ev, ensure_ascii=False) for ev in transcript) + ("\n" if transcript else ""),
                encoding="utf-8",
            )
            transcript_file = str(tpath)

        final_out: Optional[AgentTaskOutput] = state_holder["validated_output"]
        if final_out is None and last_text:
            extracted = extract_json_object(last_text)
            if extracted is not None:
                final_out, val_errs = _validate_cb(extracted)
                errors.extend(val_errs)

        if final_out is None:
            errors.extend(state_holder["last_errors"])
            stop = (
                StopReason.BUDGET_EXHAUSTED
                if state_holder["budget_exceeded"] or state_holder.get("turn_budget_exhausted")
                else (StopReason.VALIDATION_FAILED if state_holder["last_errors"] else StopReason.MODEL_CALL_FAILED)
            )
            return AdapterRunResult(
                output=None,
                usage=usage,
                read_ranges=list(toolbelt.read_ranges),
                validation_errors=errors or ["Model finished without calling submit_role_output or emitting valid JSON."],
                stop_reason=stop,
                transcript_path=transcript_file,
            )

        # Merge any cards saved via `wiki_write` tool during session
        if toolbelt.codewiki and toolbelt.codewiki.session_written_cards:
            existing_ids = {c.card_id for c in final_out.wiki_updates}
            for sc in toolbelt.codewiki.session_written_cards:
                if sc.card_id not in existing_ids:
                    final_out.wiki_updates.append(sc)

        final_out.read_ranges = list(toolbelt.read_ranges)
        if state_holder["budget_exceeded"]:
            final_out.stop_reason = StopReason.BUDGET_EXHAUSTED
        return AdapterRunResult(
            output=final_out,
            usage=usage,
            read_ranges=list(toolbelt.read_ranges),
            stop_reason=final_out.stop_reason,
            transcript_path=transcript_file,
        )

    @staticmethod
    def _post_with_retry(
        client: httpx.Client,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Dict[str, Any],
        max_retries: int = 3,
    ) -> httpx.Response:
        last_exc: Optional[Exception] = None
        for attempt in range(max_retries):
            try:
                resp = client.post(url, headers=headers, json=json_body)
                status_code = getattr(resp, "status_code", 200)
                if status_code in {408, 409, 425, 429, 500, 502, 503, 504} and attempt < max_retries - 1:
                    time.sleep(min(20.0, 2.0 * (2**attempt)))
                    continue
                resp.raise_for_status()
                return resp
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt < max_retries - 1:
                    time.sleep(min(20.0, 2.0 * (2**attempt)))
                    continue
                raise
        if last_exc:
            raise last_exc
        raise RuntimeError("HTTP request failed after retries")

    @classmethod
    def _post_json_with_retry(
        cls,
        client: httpx.Client,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Dict[str, Any],
        max_retries: int = 3,
    ) -> Dict[str, Any]:
        """POST and decode JSON, retrying transient gateway/body corruption.

        Some OpenAI-compatible gateways occasionally return a truncated HTTP 200 body.
        Treating that as an ordinary tool-loop response would silently feed an empty
        assistant message back to the model, so retry decoding as a transport failure.
        """
        last_exc: Optional[Exception] = None
        for attempt in range(max_retries):
            try:
                resp = cls._post_with_retry(client, url, headers=headers, json_body=json_body, max_retries=2)
                data = resp.json()
                if not isinstance(data, dict):
                    raise RuntimeError("Model gateway returned a non-object JSON response")
                if data.get("error") and not data.get("choices"):
                    raise RuntimeError(f"Model gateway error: {str(data.get('error'))[:500]}")
                return data
            except (ValueError, json.JSONDecodeError, httpx.TransportError, httpx.TimeoutException, RuntimeError) as exc:
                last_exc = exc
                if attempt < max_retries - 1:
                    time.sleep(min(10.0, 1.5 * (2**attempt)))
                    continue
                raise
        if last_exc:
            raise last_exc
        raise RuntimeError("Model request failed after JSON retries")

    @staticmethod
    def _record_openai_cache_and_reasoning(usage: UsageStats, u: Dict[str, Any], p_tok: int) -> None:
        if not isinstance(u, dict) or p_tok <= 0:
            return
        cached_val: Optional[int] = None
        p_details = u.get("prompt_tokens_details")
        if isinstance(p_details, dict) and "cached_tokens" in p_details and p_details.get("cached_tokens") is not None:
            cached_val = max(0, int(p_details.get("cached_tokens") or 0))
        elif "prompt_cache_hit_tokens" in u and u.get("prompt_cache_hit_tokens") is not None:
            cached_val = max(0, int(u.get("prompt_cache_hit_tokens") or 0))
        elif "cache_read_input_tokens" in u and u.get("cache_read_input_tokens") is not None:
            cached_val = max(0, int(u.get("cache_read_input_tokens") or 0))
        if cached_val is not None:
            usage.cached_prompt_tokens += min(cached_val, p_tok)
            usage.cache_tracked_prompt_tokens += p_tok

        c_details = u.get("completion_tokens_details")
        if isinstance(c_details, dict) and c_details.get("reasoning_tokens") is not None:
            usage.reasoning_tokens += max(0, int(c_details.get("reasoning_tokens") or 0))

    def _loop_openai_compat(
        self,
        client: httpx.Client,
        sys_prompt: str,
        user_prompt: str,
        toolbelt: MemoryToolbelt,
        validate_cb: Callable[[Dict[str, Any]], Tuple[Optional[AgentTaskOutput], List[str]]],
        state_holder: Dict[str, Any],
        usage: UsageStats,
        transcript: List[Dict[str, Any]],
        max_turns: int,
        soft_hist_cap: int,
        budget_max_tokens: int = 0,
        low_hist_target: Optional[int] = None,
        hard_hist_cap: Optional[int] = None,
    ) -> str:
        url = f"{self.base_url}/chat/completions" if not self.base_url.endswith("/chat/completions") else self.base_url
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        all_tools = [
            {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
            for t in build_tool_declarations()
        ]
        submit_only_tools = [t for t in all_tools if t["function"]["name"] == "submit_role_output"]
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_prompt},
        ]
        last_text = ""
        warned_wrapup = False
        max_calls = max(1, int(max_turns))
        # Reserve the tail of the call allowance for submission/repair rather than
        # spending every last call on exploration and then receiving no output.
        exploration_end = max(1, max_calls - 3)
        forced_attempts = 0

        for turn in range(max_calls + 2):
            token_budget_reached = budget_max_tokens > 0 and usage.total_tokens >= budget_max_tokens
            is_forced_finalize = turn >= exploration_end or token_budget_reached or usage.model_calls >= max_calls
            if is_forced_finalize:
                forced_attempts += 1
                if forced_attempts > 4:
                    break
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "FINALIZATION REQUIRED: The exploration allowance is finished. "
                            "Do not read more files and do not call wiki_write or any other tool. "
                            "Call `submit_role_output` NOW with your best verified structured output based only on the evidence already gathered. "
                            "If a previous submission was rejected, fix the reported validation errors and submit again."
                        ),
                    }
                )
            elif (
                not warned_wrapup
                and max_calls >= 8
                and (
                    turn >= max(2, exploration_end - 3)
                    or toolbelt.remaining_lines() <= 200
                    or state_holder.get("budget_exceeded")
                )
            ):
                warned_wrapup = True
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "BUDGET NOTICE: You are near the turn or line-reading limit for this session. "
                            "Stop exploring new files, do not spend a turn on wiki_write, and call `submit_role_output` "
                            "with your verified structured findings as soon as the next 1-2 essential checks are complete."
                        ),
                    }
                )

            # Hysteresis compaction: zero prefix mutations below high watermark (KV cache friendly),
            # batch-compacts to low watermark when crossed, and enforces hard_hist_cap safety valve.
            messages = ContextBudgeter.compact_message_history(
                messages,
                soft_token_limit=soft_hist_cap,
                target_token_limit=low_hist_target,
                hard_token_limit=hard_hist_cap,
            )
            est_in = sum(estimate_tokens(json.dumps(m, ensure_ascii=False, default=str)) for m in messages)
            usage.peak_prompt_tokens = max(usage.peak_prompt_tokens, est_in)

            active_tools = submit_only_tools if is_forced_finalize else all_tools
            data = self._post_json_with_retry(
                client,
                url,
                headers=headers,
                json_body={"model": self.model, "messages": messages, "tools": active_tools, "temperature": 0.15},
            )
            usage.model_calls += 1
            u = data.get("usage") or {}
            p_tok = int(u.get("prompt_tokens", est_in) or est_in)
            c_tok = int(u.get("completion_tokens", 0) or 0)
            usage.prompt_tokens += p_tok
            usage.completion_tokens += c_tok
            usage.total_tokens += int(u.get("total_tokens", p_tok + c_tok) or (p_tok + c_tok))
            usage.peak_prompt_tokens = max(usage.peak_prompt_tokens, p_tok)
            self._record_openai_cache_and_reasoning(usage, u, p_tok)

            choices = data.get("choices") or []
            if not choices:
                raise RuntimeError("Model gateway returned no choices")
            msg = choices[0].get("message") or {}
            if not isinstance(msg, dict):
                raise RuntimeError("Model gateway returned a malformed assistant message")
            transcript.append({"turn": turn + 1, "assistant": msg})
            if msg.get("content"):
                last_text = str(msg["content"])

            tcalls = msg.get("tool_calls") or []
            messages.append(msg)
            if not tcalls:
                if state_holder["validated_output"] is not None:
                    break
                cand = extract_json_object(last_text)
                if cand is not None:
                    parsed, errs = validate_cb(cand)
                    if parsed is not None and not errs:
                        state_holder["validated_output"] = parsed
                        break
                    messages.append(
                        {
                            "role": "user",
                            "content": f"Validation failed: {errs}. Fix the citations/fields and call `submit_role_output`.",
                        }
                    )
                    continue
                if not is_forced_finalize:
                    messages.append(
                        {
                            "role": "user",
                            "content": "Please call `submit_role_output` with your structured JSON output to complete this task.",
                        }
                    )
                    continue
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "No tool call was received. Finalization is mandatory: respond with a `submit_role_output` "
                            "tool call containing your best verified AgentTaskOutput JSON; do not output another plan."
                        ),
                    }
                )
                continue

            for tc in tcalls:
                fn = tc.get("function") or {}
                tname = str(fn.get("name", ""))
                raw_args = fn.get("arguments") or "{}"
                args: Optional[Dict[str, Any]] = None
                tres: Dict[str, Any]
                try:
                    parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    if isinstance(parsed_args, dict):
                        args = parsed_args
                except Exception as exc:
                    tres = {
                        "ok": False,
                        "error": f"Invalid JSON in tool arguments ({exc}). Re-emit the complete valid JSON arguments.",
                    }
                if args is not None:
                    if is_forced_finalize and tname not in {"submit_role_output", "submit_output"}:
                        tres = {
                            "ok": False,
                            "error": "Finalization mode is active; no further exploration/tool writes are allowed. Call submit_role_output now.",
                        }
                    else:
                        tres = dispatch_tool_call(tname, args, toolbelt, validate_cb, state_holder)
                else:
                    tres = {"ok": False, "error": "Tool arguments must be a JSON object."}
                transcript.append({"turn": turn + 1, "tool": tname, "ok": tres.get("ok", True)})
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.get("id", f"call_{turn}"),
                        "content": json.dumps(tres, ensure_ascii=False),
                    }
                )
            if state_holder["validated_output"] is not None:
                break

        if state_holder["validated_output"] is None:
            state_holder["turn_budget_exhausted"] = True
        return last_text

    def _loop_anthropic(
        self,
        client: httpx.Client,
        sys_prompt: str,
        user_prompt: str,
        toolbelt: MemoryToolbelt,
        validate_cb: Callable[[Dict[str, Any]], Tuple[Optional[AgentTaskOutput], List[str]]],
        state_holder: Dict[str, Any],
        usage: UsageStats,
        transcript: List[Dict[str, Any]],
        max_turns: int,
        soft_hist_cap: int,
        low_hist_target: Optional[int] = None,
        hard_hist_cap: Optional[int] = None,
    ) -> str:
        url = f"{self.base_url}/v1/messages" if not self.base_url.endswith("/v1") else f"{self.base_url}/messages"
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
        tools = [
            {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
            for t in build_tool_declarations()
        ]
        messages: List[Dict[str, Any]] = [{"role": "user", "content": user_prompt}]
        last_text = ""

        for turn in range(max_turns):
            messages = ContextBudgeter.compact_message_history(
                messages,
                soft_token_limit=soft_hist_cap,
                target_token_limit=low_hist_target,
                hard_token_limit=hard_hist_cap,
            )
            resp = client.post(
                url,
                headers=headers,
                json={
                    "model": self.model,
                    "max_tokens": 4096,
                    "temperature": 0.15,
                    "system": sys_prompt,
                    "tools": tools,
                    "messages": messages,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            usage.model_calls += 1
            u = data.get("usage") or {}
            p_tok = int(u.get("input_tokens", 0) or 0)
            c_tok = int(u.get("output_tokens", 0) or 0)
            cache_read = int(u.get("cache_read_input_tokens", 0) or 0)
            cache_create = int(u.get("cache_creation_input_tokens", 0) or 0)
            total_in = p_tok + cache_read + cache_create
            usage.prompt_tokens += total_in
            usage.completion_tokens += c_tok
            usage.total_tokens += total_in + c_tok
            usage.peak_prompt_tokens = max(usage.peak_prompt_tokens, total_in)
            if "cache_read_input_tokens" in u or "cache_creation_input_tokens" in u:
                usage.cached_prompt_tokens += max(0, cache_read)
                usage.cache_tracked_prompt_tokens += max(0, total_in)

            blocks = data.get("content") or []
            transcript.append({"turn": turn + 1, "assistant_blocks": blocks})
            messages.append({"role": "assistant", "content": blocks})

            tool_results = []
            for blk in blocks:
                if blk.get("type") == "text":
                    last_text = str(blk.get("text", ""))
                elif blk.get("type") == "tool_use":
                    tname = str(blk.get("name", ""))
                    targs = blk.get("input") if isinstance(blk.get("input"), dict) else {}
                    tres = dispatch_tool_call(tname, targs, toolbelt, validate_cb, state_holder)
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": blk.get("id"),
                            "content": json.dumps(tres, ensure_ascii=False),
                        }
                    )

            if not tool_results:
                break
            messages.append({"role": "user", "content": tool_results})
            if state_holder["validated_output"] is not None:
                break

        return last_text

    def _loop_gemini(
        self,
        client: httpx.Client,
        sys_prompt: str,
        user_prompt: str,
        toolbelt: MemoryToolbelt,
        validate_cb: Callable[[Dict[str, Any]], Tuple[Optional[AgentTaskOutput], List[str]]],
        state_holder: Dict[str, Any],
        usage: UsageStats,
        transcript: List[Dict[str, Any]],
        max_turns: int,
    ) -> str:
        url = f"{self.base_url}/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        decls = build_tool_declarations()
        contents: List[Dict[str, Any]] = [{"role": "user", "parts": [{"text": user_prompt}]}]
        last_text = ""

        for turn in range(max_turns):
            resp = client.post(
                url,
                json={
                    "systemInstruction": {"parts": [{"text": sys_prompt}]},
                    "contents": contents,
                    "tools": [{"functionDeclarations": decls}],
                    "generationConfig": {"temperature": 0.15, "maxOutputTokens": 4096},
                },
            )
            resp.raise_for_status()
            data = resp.json()
            usage.model_calls += 1
            um = data.get("usageMetadata") or {}
            p_tok = int(um.get("promptTokenCount", 0) or 0)
            c_tok = int(um.get("candidatesTokenCount", 0) or 0)
            usage.prompt_tokens += p_tok
            usage.completion_tokens += c_tok
            usage.total_tokens += int(um.get("totalTokenCount", p_tok + c_tok) or (p_tok + c_tok))
            usage.peak_prompt_tokens = max(usage.peak_prompt_tokens, p_tok)
            if "cachedContentTokenCount" in um and um.get("cachedContentTokenCount") is not None and p_tok > 0:
                cached = max(0, int(um.get("cachedContentTokenCount") or 0))
                usage.cached_prompt_tokens += min(cached, p_tok)
                usage.cache_tracked_prompt_tokens += p_tok
            if um.get("thoughtsTokenCount") is not None:
                usage.reasoning_tokens += max(0, int(um.get("thoughtsTokenCount") or 0))

            cands = data.get("candidates") or []
            model_content = (cands[0].get("content") or {"role": "model", "parts": []}) if cands else {"role": "model", "parts": []}
            parts = model_content.get("parts") or []
            transcript.append({"turn": turn + 1, "parts": parts})
            contents.append(model_content)

            fn_responses = []
            for p in parts:
                if "text" in p:
                    last_text = str(p["text"])
                if "functionCall" in p:
                    fc = p["functionCall"]
                    tname = str(fc.get("name", ""))
                    targs = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                    tres = dispatch_tool_call(tname, targs, toolbelt, validate_cb, state_holder)
                    fn_responses.append({"functionResponse": {"name": tname, "response": tres}})

            if not fn_responses:
                break
            contents.append({"role": "user", "parts": fn_responses})
            if state_holder["validated_output"] is not None:
                break

        return last_text
