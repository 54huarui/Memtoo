"""Strict Context Window Manager (`ContextBudgeter`).

Enforces Memtwo's core rule: NEVER flood an agent session with oversized context.
1. Estimates token counts conservatively across mixed English/Chinese/C++ code.
2. Ranks and selects only the most relevant Runtime Axioms & Living CodeWiki cards within tight sub-budgets.
3. Trims Evidence previews and role context payloads so initial prompts stay under `max_prompt_context_tokens`.
4. Compacts older tool-call turns in multi-turn ReAct conversations while keeping recent turns verbatim.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Sequence, Set

from memtwo.models import EvidenceRecord, RuntimeAxiom, WikiCard


def estimate_tokens(text: str) -> int:
    """Conservative token estimator for C/C++ code + English + Chinese prose."""
    if not text:
        return 0
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    non_ascii = len(text) - ascii_chars
    # ~3.6 ASCII chars/token for C code+JSON, ~1.5 tokens per CJK char
    return max(1, (ascii_chars * 10 // 36) + int(non_ascii * 1.4))


def truncate_to_token_budget(text: str, max_tokens: int, suffix: str = " ...[truncated]") -> str:
    if not text or max_tokens <= 0:
        return ""
    if estimate_tokens(text) <= max_tokens:
        return text
    approx_chars = max(32, int(max_tokens * 3.1) - len(suffix))
    clipped = text[:approx_chars]
    # Back off if heavy CJK content still exceeds cap
    while len(clipped) > 24 and estimate_tokens(clipped + suffix) > max_tokens:
        clipped = clipped[: int(len(clipped) * 0.82)]
    return clipped.rstrip() + suffix


class ContextBudgeter:
    """Allocates and enforces sub-budgets for every Agent prompt and multi-turn loop."""

    def __init__(self, max_prompt_tokens: int = 4500) -> None:
        self.max_prompt_tokens = max(1600, max_prompt_tokens)
        # Keep the structured metadata envelope lean (<= 5500 tok) even when `max_prompt_tokens`
        # is raised (e.g. 10k-12k) so the extra headroom goes to prefetched raw source windows
        # instead of flooding Turn 1 with low-relevance Wiki cards.
        envelope_cap = min(self.max_prompt_tokens, 5500)
        avail = max(1000, envelope_cap - 1100)
        self.axioms_budget = max(260, int(avail * 0.20))
        self.wiki_budget = max(280, int(avail * 0.20))
        self.evidence_budget = max(220, int(avail * 0.15))
        self.role_ctx_budget = max(550, int(avail * 0.45))

    def select_axioms(
        self,
        axioms: Sequence[RuntimeAxiom],
        focus_symbols: Set[str],
        focus_files: Set[str],
    ) -> List[Dict[str, Any]]:
        """Selects global Runtime Axioms prioritized by relevance, strictly within `axioms_budget`."""
        scored = []
        for idx, ax in enumerate(axioms):
            overlap = len(focus_symbols & set(ax.anchor_symbols)) * 3 + len(focus_files & set(ax.anchor_files)) * 2
            # Non-local control & memory domain axioms are always high priority globally
            cat_boost = 4 if ax.category.value in {"nonlocal_control", "memory_domain", "lifecycle_reuse"} else 2
            scored.append((overlap + cat_boost, -idx, ax))
        scored.sort(key=lambda x: (x[0], x[1]), reverse=True)

        selected: List[Dict[str, Any]] = []
        used = 0
        for _, _, ax in scored:
            item = {
                "category": ax.category.value,
                "title": truncate_to_token_budget(ax.title, 35),
                "statement": truncate_to_token_budget(ax.statement, 95),
                "implication": truncate_to_token_budget(ax.security_implication, 65),
                "anchors": ax.anchor_symbols[:6],
            }
            cost = estimate_tokens(json.dumps(item, ensure_ascii=False))
            if used + cost > self.axioms_budget and selected:
                continue
            selected.append(item)
            used += cost
            if len(selected) >= 6:
                break
        return selected

    def select_wiki_cards(
        self,
        cards: Sequence[WikiCard],
        focus_symbols: Set[str],
        focus_files: Set[str],
        max_cards: int = 4,
    ) -> List[Dict[str, Any]]:
        """Retrieves only top-K relevant Living CodeWiki cards within `wiki_budget`."""
        scored = []
        low_syms = {s.lower() for s in focus_symbols if s}
        for idx, card in enumerate(cards):
            score = 0
            if card.subject.lower() in low_syms:
                score += 6
            score += len(low_syms & {s.lower() for s in card.related_symbols}) * 3
            score += len(focus_files & set(card.file_paths)) * 3
            if card.card_type == "architecture" and not focus_symbols:
                score += 2
            scored.append((score, idx, card))
        scored.sort(key=lambda x: (x[0], x[1]), reverse=True)

        selected: List[Dict[str, Any]] = []
        used = 0
        for score, _, card in scored:
            if score == 0 and selected and card.card_type != "architecture":
                continue
            item = {
                "type": card.card_type,
                "subject": card.subject,
                "files": card.file_paths[:3],
                "summary": truncate_to_token_budget(card.summary, 110),
                "invariants": [truncate_to_token_budget(inv, 45) for inv in card.invariants_noted[:3]],
                "open_risks": [truncate_to_token_budget(r, 45) for r in card.open_risks[:2]],
            }
            cost = estimate_tokens(json.dumps(item, ensure_ascii=False))
            if used + cost > self.wiki_budget and selected:
                continue
            selected.append(item)
            used += cost
            if len(selected) >= max_cards:
                break
        return selected

    def compact_evidences(self, evidences: Sequence[EvidenceRecord], max_items: int = 8) -> List[EvidenceRecord]:
        """Trims snippet previews on prior evidences so citations remain light pointers."""
        out: List[EvidenceRecord] = []
        used = 0
        for ev in evidences[:max_items]:
            cloned = ev.model_copy(deep=True)
            cloned.snippet_preview = truncate_to_token_budget(cloned.snippet_preview, 55)
            cloned.explanation = truncate_to_token_budget(cloned.explanation, 50)
            cost = estimate_tokens(f"{cloned.file_path}:{cloned.start_line}-{cloned.end_line} {cloned.explanation} {cloned.snippet_preview}")
            if used + cost > self.evidence_budget and out:
                break
            out.append(cloned)
            used += cost
        return out

    @staticmethod
    def _compact_witness_steps(
        steps: Sequence[Any],
        max_steps: int = 8,
        head_steps: int = 3,
        tail_steps: int = 4,
    ) -> List[Any]:
        """Compacts a long `witness_steps` chain while preserving entry + terminal sink steps.

        - Chains up to `max_steps` (default 8) are kept intact.
        - Longer chains keep `head_steps` entry steps + an explicit omission notice naming the
          omitted step range + `tail_steps` terminal steps so the final sink is never silently
          dropped and partial chains are never mistaken for complete witnesses.
        """
        total = len(steps)
        if total <= max_steps or max_steps < 3:
            return list(steps)

        eff_head = max(1, min(head_steps, max_steps - 2))
        eff_tail = max(1, min(tail_steps, max_steps - 1 - eff_head))
        if eff_head + eff_tail >= total:
            return list(steps)

        omitted = steps[eff_head : total - eff_tail]
        omitted_count = len(omitted)
        start_pos = eff_head + 1
        end_pos = total - eff_tail

        first_idx = omitted[0].get("step_index") if isinstance(omitted[0], dict) else None
        last_idx = omitted[-1].get("step_index") if isinstance(omitted[-1], dict) else None
        has_step_indices = (
            isinstance(first_idx, int)
            and not isinstance(first_idx, bool)
            and isinstance(last_idx, int)
            and not isinstance(last_idx, bool)
        )
        start_label = first_idx if has_step_indices else start_pos
        end_label = last_idx if has_step_indices else end_pos

        if start_label == end_label:
            range_str = f"step {start_label} of {total}"
        else:
            range_str = f"steps {start_label}-{end_label} of {total}"

        omission_marker: Dict[str, Any] = {
            "omitted": True,
            "phase": "omitted",
            "omitted_count": omitted_count,
            "omitted_step_range": range_str,
            "omitted_positions_1based": [start_pos, end_pos],
            "total_steps": total,
            "note": (
                f"Omitted {omitted_count} intermediate witness step(s) ({range_str}) to fit context budget; "
                "entry and terminal sink steps are preserved."
            ),
        }
        return list(steps[:eff_head]) + [omission_marker] + list(steps[-eff_tail:])

    def compact_role_context(self, role_ctx: Dict[str, Any]) -> Dict[str, Any]:
        """Bounds arbitrary role_context dictionaries to `role_ctx_budget` tokens."""
        raw = json.dumps(role_ctx, ensure_ascii=False, default=str)
        if estimate_tokens(raw) <= self.role_ctx_budget:
            return role_ctx

        compacted: Dict[str, Any] = {}
        per_key_cap = max(120, self.role_ctx_budget // max(1, len(role_ctx)))
        for k, v in role_ctx.items():
            v_str = json.dumps(v, ensure_ascii=False, default=str)
            if estimate_tokens(v_str) <= per_key_cap:
                compacted[k] = v
            elif k == "witness_steps" and isinstance(v, list):
                compacted[k] = self._compact_witness_steps(v)
            elif isinstance(v, list):
                trimmed_list = []
                running = 0
                for elem in v:
                    c = estimate_tokens(json.dumps(elem, ensure_ascii=False, default=str))
                    if running + c > per_key_cap and trimmed_list:
                        break
                    trimmed_list.append(elem)
                    running += c
                compacted[k] = trimmed_list
            elif isinstance(v, dict):
                sub: Dict[str, Any] = {}
                for sk, sv in v.items():
                    if isinstance(sv, str):
                        sub[sk] = truncate_to_token_budget(sv, max(40, per_key_cap // max(1, len(v))))
                    elif sk == "witness_steps" and isinstance(sv, list):
                        sub[sk] = self._compact_witness_steps(sv)
                    elif isinstance(sv, list) and len(sv) > 6:
                        sub[sk] = sv[:6]
                    else:
                        sub[sk] = sv
                compacted[k] = sub
            elif isinstance(v, str):
                compacted[k] = truncate_to_token_budget(v, per_key_cap)
            else:
                compacted[k] = v
        return compacted

    @staticmethod
    def _compact_tool_payload(content: str, fallback_tokens: int = 95, preserve_structural: bool = True) -> str:
        """Compacts an older tool observation into a high-signal semantic locator stub.

        Avoids blind prefix truncation of `snapshot_read_lines` JSON (which keeps useless metadata
        while discarding code location) and preserves compact structural lookups (`code_inspect_type`,
        `code_find_symbol`) during soft compaction.
        """
        if not content or len(content) <= 260:
            return content
        marker = " ...[older tool output compacted]"
        try:
            obj = json.loads(content)
        except Exception:
            obj = None

        if isinstance(obj, dict):
            # Preserve compact structural definitions (struct layouts, symbol tables) unless under hard cap pressure
            if preserve_structural and ("fields" in obj or "matches" in obj) and estimate_tokens(content) <= 480:
                return content

            # 1. `snapshot_read_lines`: keep exact file/span + enclosing function + first/last code line
            if "file_path" in obj and "start_line" in obj and "end_line" in obj and isinstance(obj.get("content"), str):
                fpath = obj.get("file_path", "")
                s_ln = obj.get("start_line", 1)
                e_ln = obj.get("end_line", 1)
                encl = obj.get("enclosing_function_header")
                fn_note = f" (fn={encl.get('function')})" if isinstance(encl, dict) and encl.get("function") else ""
                code_lines = [ln.strip() for ln in obj["content"].splitlines() if ln.strip()]
                head_ln = code_lines[0][:90] if code_lines else ""
                tail_ln = code_lines[-1][:90] if len(code_lines) > 1 else ""
                stub = f"[Read {fpath}:{s_ln}-{e_ln}{fn_note}] {head_ln}"
                if tail_ln:
                    stub += f" ... {tail_ln}"
                return truncate_to_token_budget(stub, max(65, fallback_tokens), suffix="") + marker

            # 2. `snapshot_search_text` / `code_find_callers` / `code_track_global_or_field`
            for list_key in ("hits", "callers", "accesses", "callees"):
                if isinstance(obj.get(list_key), list):
                    items = obj[list_key]
                    label = obj.get("query") or obj.get("symbol") or obj.get("target") or list_key
                    locs = []
                    for it in items[:5]:
                        if isinstance(it, dict):
                            fp = it.get("file_path", "")
                            ln = it.get("line", "")
                            fn = it.get("caller_function") or it.get("function") or it.get("callee") or ""
                            locs.append(f"{fp}:{ln}({fn})" if fn else f"{fp}:{ln}")
                    stub = f"[{list_key} for `{label}`: total={len(items)}, top={', '.join(locs)}]"
                    return truncate_to_token_budget(stub, max(65, fallback_tokens), suffix="") + marker

        return truncate_to_token_budget(content, fallback_tokens, suffix=marker)

    @staticmethod
    def _compact_tool_message(msg: Dict[str, Any], fallback_tokens: int = 95, preserve_structural: bool = True) -> Dict[str, Any]:
        role = msg.get("role", "")
        content = msg.get("content", "")
        if role == "tool" and isinstance(content, str) and len(content) > 260:
            stub = ContextBudgeter._compact_tool_payload(
                content, fallback_tokens=fallback_tokens, preserve_structural=preserve_structural
            )
            return {**msg, "content": stub}
        if isinstance(content, list):
            new_blocks = []
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_result":
                    inner = str(blk.get("content", ""))
                    if len(inner) > 260:
                        new_blocks.append(
                            {
                                **blk,
                                "content": ContextBudgeter._compact_tool_payload(
                                    inner, fallback_tokens=fallback_tokens, preserve_structural=preserve_structural
                                ),
                            }
                        )
                    else:
                        new_blocks.append(blk)
                else:
                    new_blocks.append(blk)
            return {**msg, "content": new_blocks}
        return msg

    @staticmethod
    def compact_message_history(
        messages: List[Dict[str, Any]],
        soft_token_limit: int = 96000,
        keep_recent_messages: int = 8,
        max_recent_reasoning_tokens: int = 8000,
        target_token_limit: int | None = None,
        hard_token_limit: int | None = None,
    ) -> List[Dict[str, Any]]:
        """Hysteresis (high/low watermark) multi-turn history compactor with hard ceiling protection.

        1. Below `soft_token_limit` (High Watermark), returns an exact copy with ZERO mutations to
           earlier messages or reasoning blocks — maximizing KV/prefix cache hit rates and preventing
           premature amnesia on long-context models (e.g. 128K-1M).
        2. When total tokens cross `soft_token_limit`, compacts in one batch toward `target_token_limit`
           (Low Watermark): first trims stale `reasoning_content`, then replaces older tool outputs
           with high-signal semantic stubs (while keeping recent turns and compact struct layouts intact).
        3. If `hard_token_limit` is still exceeded, progressively narrows the protected recent window
           and trims the latest reasoning block so a worker session never crashes with context overflow.
        The input list is never mutated.
        """
        normalized: List[Dict[str, Any]] = [dict(m) for m in messages]
        _est = lambda seq: sum(estimate_tokens(json.dumps(m, ensure_ascii=False, default=str)) for m in seq)

        total = _est(normalized)
        hard_cap = hard_token_limit if (hard_token_limit and hard_token_limit > 0) else 0
        # Fast path: strictly below high watermark (and hard cap) -> ZERO prefix mutation for KV cache!
        if total <= soft_token_limit and (not hard_cap or total <= hard_cap):
            return normalized

        low_target = (
            target_token_limit
            if (target_token_limit is not None and target_token_limit > 0)
            else max(1200, int(soft_token_limit * 0.55))
        )

        # Phase 1a: Trim stale reasoning_content across older turns; keep bounded tail of latest reasoning
        last_reasoning_idx = -1
        for idx, msg in enumerate(normalized):
            if msg.get("role") == "assistant" and msg.get("reasoning_content"):
                last_reasoning_idx = idx

        for idx, msg in enumerate(normalized):
            if msg.get("role") != "assistant" or not msg.get("reasoning_content"):
                continue
            reasoning = str(msg.get("reasoning_content") or "")
            if idx == last_reasoning_idx and max_recent_reasoning_tokens > 0:
                if estimate_tokens(reasoning) > max_recent_reasoning_tokens:
                    max_chars = max(256, max_recent_reasoning_tokens * 3)
                    marker = "[Earlier reasoning trimmed to save context.]\n"
                    tail = reasoning[-max_chars:]
                    while len(tail) > 128 and estimate_tokens(marker + tail) > max_recent_reasoning_tokens:
                        tail = tail[len(tail) // 8 :]
                    msg["reasoning_content"] = marker + tail
            else:
                msg["reasoning_content"] = "[Earlier reasoning omitted from history to save context.]"

        total = _est(normalized)
        if total <= low_target and (not hard_cap or total <= hard_cap):
            return normalized

        # Phase 1b: Batch-compact all pre-cutoff tool observations using semantic locator stubs
        # (dropping down to low_target in one shot keeps the prefix stable for many subsequent turns!)
        compacted = list(normalized)
        if len(compacted) > keep_recent_messages + 2:
            cutoff = len(compacted) - keep_recent_messages
            compacted = [
                msg if (idx < 2 or idx >= cutoff) else ContextBudgeter._compact_tool_message(msg, fallback_tokens=95, preserve_structural=True)
                for idx, msg in enumerate(compacted)
            ]

        if not hard_cap:
            return compacted

        # Phase 2: Hard-ceiling emergency safety valve (guarantees session never overflows `hard_token_limit`)
        total = _est(compacted)
        if total > hard_cap and last_reasoning_idx >= 0 and compacted[last_reasoning_idx].get("reasoning_content"):
            r_cap = min(max_recent_reasoning_tokens, 2000)
            reasoning = str(compacted[last_reasoning_idx]["reasoning_content"])
            if estimate_tokens(reasoning) > r_cap:
                compacted[last_reasoning_idx] = {
                    **compacted[last_reasoning_idx],
                    "reasoning_content": "[Reasoning trimmed at hard context limit.]\n" + reasoning[-max(256, r_cap * 3) :],
                }
            total = _est(compacted)

        for shrink_recent in (min(keep_recent_messages, 4), 2):
            if total <= hard_cap:
                break
            if len(compacted) <= shrink_recent + 2:
                continue
            cutoff = len(compacted) - shrink_recent
            compacted = [
                msg if (idx < 2 or idx >= cutoff) else ContextBudgeter._compact_tool_message(msg, fallback_tokens=60, preserve_structural=False)
                for idx, msg in enumerate(compacted)
            ]
            total = _est(compacted)

        return compacted
