"""Bilingual HackerOne report formatting & on-demand LLM localization for Memtwo."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple

import httpx

from memtwo.models import CweCandidate, VulnReportDraft, utc_now_iso

ZH_HEADING_SUMMARY = "## 摘要 (Summary):"
ZH_HEADING_STEPS = "## 复现步骤 (Steps To Reproduce):"
ZH_HEADING_REFS = "## 支撑材料与参考 (Supporting Material/References):"

_HEADING_ALIASES: List[Tuple[str, str]] = [
    ("summary", ZH_HEADING_SUMMARY),
    ("摘要", ZH_HEADING_SUMMARY),
    ("steps to reproduce", ZH_HEADING_STEPS),
    ("复现步骤", ZH_HEADING_STEPS),
    ("supporting material", ZH_HEADING_REFS),
    ("支撑材料", ZH_HEADING_REFS),
    ("参考资料", ZH_HEADING_REFS),
]


class TranslationError(RuntimeError):
    """Raised when the configured LLM provider fails to localize a report."""


def canonicalize_chinese_description(text: str) -> str:
    if not text:
        return ""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: List[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("##") and not stripped.startswith("###"):
            h = stripped.lstrip("#").strip().rstrip(":").strip().lower()
            repl = None
            for alias, canonical in _HEADING_ALIASES:
                if alias in h:
                    repl = canonical
                    break
            out.append(repl if repl else line)
        else:
            out.append(line)
    return "\n".join(out).strip()


def apply_chinese_translation(
    draft: VulnReportDraft,
    zh_payload: Dict[str, Any],
    translated_by: str,
) -> VulnReportDraft:
    updated = draft.model_copy(deep=True)
    t_zh = str(zh_payload.get("title_zh") or "").strip()
    if t_zh and not t_zh.startswith("建议标题:"):
        t_zh = f"建议标题: {t_zh.removeprefix('Suggested Title:').strip()}"
    if t_zh:
        updated.title_zh = t_zh
    if zh_payload.get("asset_zh"):
        updated.asset_zh = str(zh_payload["asset_zh"]).strip()
    else:
        updated.asset_zh = updated.asset_zh or updated.asset
    if zh_payload.get("weakness_primary_reason_zh"):
        updated.weakness_primary_reason_zh = str(zh_payload["weakness_primary_reason_zh"]).strip()
    if zh_payload.get("chinese_summary"):
        updated.chinese_summary = str(zh_payload["chinese_summary"]).strip()
    if zh_payload.get("description_markdown_zh"):
        updated.description_markdown_zh = canonicalize_chinese_description(str(zh_payload["description_markdown_zh"]))
    if zh_payload.get("impact_markdown_zh"):
        updated.impact_markdown_zh = str(zh_payload["impact_markdown_zh"]).strip()

    cand_zh = zh_payload.get("weakness_candidates")
    if isinstance(cand_zh, list):
        by_id = {str(x.get("cwe_id", "")).upper(): x for x in cand_zh if isinstance(x, dict)}
        new_cands: List[CweCandidate] = []
        for c in updated.weakness_candidates:
            m = by_id.get(c.cwe_id.upper())
            if m:
                c.name_zh = str(m.get("name_zh") or c.name_zh)
                c.reason_zh = str(m.get("reason_zh") or c.reason_zh)
                c.replacement_condition_zh = str(m.get("replacement_condition_zh") or c.replacement_condition_zh)
            new_cands.append(c)
        updated.weakness_candidates = new_cands

    updated.translated_by = translated_by
    updated.translated_at = utc_now_iso()
    updated.updated_at = utc_now_iso()
    return updated


def _default_base_url(provider: str) -> str:
    p = (provider or "openai").strip().lower()
    if p == "anthropic":
        return "https://api.anthropic.com"
    if p == "google":
        return "https://generativelanguage.googleapis.com"
    if p == "deepseek":
        return "https://api.deepseek.com/v1"
    if p == "ollama":
        return "http://127.0.0.1:11434/v1"
    return "https://api.openai.com/v1"


def translate_vuln_report(
    draft: VulnReportDraft,
    provider: str,
    model: str,
    api_key: str,
    base_url: str = "",
    timeout_seconds: float = 120.0,
) -> VulnReportDraft:
    prov = (provider or "openai").strip().lower()
    if prov != "ollama" and not api_key:
        raise TranslationError("未配置 API Key，请先在「API 接入」页面保存密钥。")

    eff_base = (base_url or _default_base_url(prov)).rstrip("/")
    system_msg = (
        "You translate English HackerOne memory-safety vulnerability reports into faithful Simplified Chinese JSON. "
        "Keep all file paths, line numbers, C/C++ symbols, struct fields, CWE IDs, and CVSS vectors byte-identical. "
        "Use exact headings in `description_markdown_zh`: "
        f"`{ZH_HEADING_SUMMARY}`, `{ZH_HEADING_STEPS}`, `{ZH_HEADING_REFS}`."
    )
    src_obj = {
        "title": draft.title,
        "asset": draft.asset,
        "weakness_primary": draft.weakness_primary,
        "weakness_primary_reason": draft.weakness_primary_reason,
        "weakness_candidates": [c.model_dump() for c in draft.weakness_candidates],
        "description_markdown": draft.description_markdown,
        "impact_markdown": draft.impact_markdown,
    }
    user_msg = (
        "Return ONLY a JSON object with keys: `title_zh`, `asset_zh`, `chinese_summary`, "
        "`weakness_primary_reason_zh`, `description_markdown_zh`, `impact_markdown_zh`, `weakness_candidates`.\n\n"
        f"Source Report:\n```json\n{json.dumps(src_obj, ensure_ascii=False, indent=2)}\n```"
    )

    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            if prov == "anthropic":
                url = f"{eff_base}/v1/messages" if not eff_base.endswith("/v1") else f"{eff_base}/messages"
                resp = client.post(
                    url,
                    headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
                    json={
                        "model": model,
                        "max_tokens": 2800,
                        "temperature": 0.1,
                        "system": system_msg,
                        "messages": [{"role": "user", "content": user_msg}],
                    },
                )
                resp.raise_for_status()
                blocks = resp.json().get("content") or []
                raw_txt = "".join(b.get("text", "") for b in blocks if isinstance(b, dict))
            elif prov == "google":
                url = f"{eff_base}/v1beta/models/{model}:generateContent?key={api_key}"
                resp = client.post(
                    url,
                    json={
                        "systemInstruction": {"parts": [{"text": system_msg}]},
                        "contents": [{"role": "user", "parts": [{"text": user_msg}]}],
                        "generationConfig": {"temperature": 0.1, "maxOutputTokens": 2800},
                    },
                )
                resp.raise_for_status()
                cands = resp.json().get("candidates") or []
                parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
                raw_txt = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
            else:
                url = f"{eff_base}/chat/completions" if not eff_base.endswith("/chat/completions") else eff_base
                headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
                resp = client.post(
                    url,
                    headers=headers,
                    json={
                        "model": model,
                        "messages": [
                            {"role": "system", "content": system_msg},
                            {"role": "user", "content": user_msg},
                        ],
                        "temperature": 0.1,
                        "max_tokens": 2800,
                    },
                )
                resp.raise_for_status()
                choices = resp.json().get("choices") or []
                raw_txt = str(((choices[0].get("message") or {}).get("content")) or "") if choices else ""
    except Exception as exc:
        raise TranslationError(f"模型翻译请求失败: {exc}") from exc

    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_txt.strip(), flags=re.DOTALL)
    m = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if not m:
        raise TranslationError(f"模型未返回合法 JSON 译文: {raw_txt[:200]}")
    try:
        parsed = json.loads(m.group(0))
    except Exception as exc:
        raise TranslationError(f"无法解析模型译文 JSON: {exc}") from exc

    return apply_chinese_translation(draft, parsed, translated_by=f"{prov}/{model}")
