"""Base AgentAdapter protocol, JSON extraction, LLM synonym coercion, and strict Git-pinned output verification."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import ValidationError

from memtwo.models import (
    AgentTaskInput,
    AgentTaskOutput,
    CweCandidate,
    ReadRange,
    StopReason,
    UsageStats,
    VulnReportDraft,
)
from memtwo.report_i18n import canonicalize_chinese_description
from memtwo.snapshot import EvidenceVerifier
from memtwo.taxonomy import (
    CWE_NAMES,
    compute_cvss30_score,
    default_cvss30_for_memory_bug,
    get_downgrade_candidates,
)
from memtwo.toolbelt import MemoryToolbelt


@dataclass
class AdapterRunResult:
    output: Optional[AgentTaskOutput]
    usage: UsageStats
    read_ranges: List[ReadRange] = field(default_factory=list)
    validation_errors: List[str] = field(default_factory=list)
    stop_reason: StopReason = StopReason.COMPLETED
    transcript_path: str = ""


def extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    for candidate in reversed(fenced):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj["output"] if ("output" in obj and isinstance(obj["output"], dict)) else obj
        except Exception:
            continue

    for m in re.finditer(r"\{", text):
        start = m.start()
        depth = 0
        in_str = False
        esc = False
        for idx in range(start, len(text)):
            ch = text[idx]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        try:
                            obj = json.loads(text[start : idx + 1])
                            if isinstance(obj, dict):
                                return obj["output"] if ("output" in obj and isinstance(obj["output"], dict)) else obj
                        except Exception:
                            pass
                        break
    return None


_LOC_RE = re.compile(r"^\s*(.+?):L?(\d+)(?:\s*(?:-+|–|\.\.)\s*L?(\d+))?(?:\s*\(.*\))?\s*$")
_LINE_RANGE_RE = re.compile(r"^\s*L?(\d+)(?:\s*(?:-+|–|\.\.)\s*L?(\d+))?\s*$")

_VALID_VERDICTS = {"supported_risk", "excluded_on_path", "to_be_confirmed"}
_VERDICT_SYNONYMS = {
    "supported": "supported_risk",
    "confirmed": "supported_risk",
    "confirmed_vuln": "supported_risk",
    "confirm_vuln": "supported_risk",
    "vulnerable": "supported_risk",
    "vuln": "supported_risk",
    "breach": "supported_risk",
    "concede_breach": "supported_risk",
    "high_risk": "supported_risk",
    "likely_vuln": "supported_risk",
    "likely_risk": "supported_risk",
    "valid_risk": "supported_risk",
    "true_positive": "supported_risk",
    "risk": "supported_risk",
    "refuted": "excluded_on_path",
    "excluded": "excluded_on_path",
    "safe": "excluded_on_path",
    "false_positive": "excluded_on_path",
    "not_vulnerable": "excluded_on_path",
    "not_vuln": "excluded_on_path",
    "guarded": "excluded_on_path",
    "mitigated": "excluded_on_path",
    "rejected": "excluded_on_path",
    "reject_claim": "excluded_on_path",
    "refute_with_guard": "excluded_on_path",
    "benign": "excluded_on_path",
    "no_risk": "excluded_on_path",
    "unreachable": "excluded_on_path",
    "not_reachable": "excluded_on_path",
    "dismissed": "excluded_on_path",
    "inconclusive": "to_be_confirmed",
    "uncertain": "to_be_confirmed",
    "unclear": "to_be_confirmed",
    "unknown": "to_be_confirmed",
    "pending": "to_be_confirmed",
    "refinement_pending": "to_be_confirmed",
    "weak_signal": "to_be_confirmed",
    "needs_review": "to_be_confirmed",
    "needs_more_evidence": "to_be_confirmed",
    "needs_validation": "to_be_confirmed",
    "needs_verification": "to_be_confirmed",
    "needs_refinement": "to_be_confirmed",
    "possible": "to_be_confirmed",
    "tentative": "to_be_confirmed",
    "partial": "to_be_confirmed",
    "ambiguous": "to_be_confirmed",
    "unverified": "to_be_confirmed",
    "open": "to_be_confirmed",
}

_VALID_DIMENSIONS = {"bounds", "lifetime", "state_atomicity", "type_aliasing"}
_VALID_CARD_TYPES = {"architecture", "struct_lifecycle", "subsystem_contract", "guard_note"}


def _parse_loc_string(loc: Any) -> Optional[Tuple[str, int, int]]:
    if not isinstance(loc, str):
        return None
    m = _LOC_RE.match(loc)
    if not m:
        return None
    fpath = m.group(1).strip()
    start_ln = int(m.group(2))
    end_ln = int(m.group(3)) if m.group(3) is not None else start_ln
    if not fpath:
        return None
    return fpath, start_ln, end_ln


def _coerce_verdict(val: Any, fallback: Optional[str] = None) -> Any:
    if not isinstance(val, str):
        return fallback if fallback is not None else val
    norm = re.sub(r"[\s\-]+", "_", val.strip().lower())
    if norm in _VALID_VERDICTS:
        return norm
    if norm in _VERDICT_SYNONYMS:
        return _VERDICT_SYNONYMS[norm]
    if fallback is not None:
        if any(tok in norm for tok in ("refut", "exclud", "safe", "guard", "false_pos", "mitigat", "reject")):
            return "excluded_on_path"
        if any(tok in norm for tok in ("confirm", "support", "vuln", "breach")):
            return "supported_risk"
        return fallback
    return val


def _coerce_dimension(val: Any, fallback: Optional[str] = None) -> Optional[str]:
    if not isinstance(val, str):
        return fallback
    norm = re.sub(r"[\s\-]+", "_", val.strip().lower())
    if norm in _VALID_DIMENSIONS:
        return norm
    if norm in {"open_assumption_breach", "bounds_arithmetic_mismatch"}:
        return "bounds"
    if norm == "oom_bailout_interrupt":
        return "state_atomicity"
    if norm == "lifetime_domain_escape":
        return "lifetime"
    if norm == "reentrancy_or_double_free":
        return "type_aliasing"
    if any(k in norm for k in ("type", "alias", "union", "cast", "confus", "reentran", "callback", "vtable", "polymorph")):
        return "type_aliasing"
    if any(k in norm for k in ("life", "uaf", "use_after_free", "double_free", "free", "owner", "reuse", "dangl", "escape", "leak", "pool", "arena", "retain")):
        return "lifetime"
    if any(k in norm for k in ("atomic", "oom", "cleanup", "bailout", "longjmp", "nonlocal", "publish", "init", "null", "concur", "race", "lock", "state", "order", "error_path", "dos")):
        return "state_atomicity"
    if any(k in norm for k in ("bound", "overflow", "underflow", "length", "size", "arith", "off_by_one", "integer", "oob", "buffer", "index", "trunc", "budget", "input", "trust_bound", "parser")):
        return "bounds"
    return fallback


def _coerce_card_type(val: Any) -> str:
    if isinstance(val, str):
        norm = re.sub(r"[\s\-]+", "_", val.strip().lower())
        if norm in _VALID_CARD_TYPES:
            return norm
        if any(k in norm for k in ("guard", "check", "mitigat", "rebut", "note")):
            return "guard_note"
        if any(k in norm for k in ("struct", "life", "owner", "pool", "memory")):
            return "struct_lifecycle"
        if any(k in norm for k in ("arch", "overview", "axiom", "runtime", "topology")):
            return "architecture"
    return "subsystem_contract"


def _coerce_llm_payload(payload: Dict[str, Any], expected_role: str) -> Dict[str, Any]:
    out = dict(payload)
    out.setdefault("role", expected_role)

    if isinstance(out.get("new_evidences"), list):
        evs = []
        for raw in out["new_evidences"]:
            if not isinstance(raw, dict):
                continue
            ev = dict(raw)
            if "evidence_id" not in ev and "id" in ev:
                ev["evidence_id"] = str(ev.pop("id"))
            # Parse compact `loc` / `location` format like `"modules/proxy/proxy_util.c:2086-2100"`
            for loc_key in ("loc", "location", "source_loc", "file_loc"):
                if loc_key in ev:
                    parsed_loc = _parse_loc_string(ev.pop(loc_key))
                    if parsed_loc is not None:
                        ev.setdefault("file_path", parsed_loc[0])
                        ev.setdefault("start_line", parsed_loc[1])
                        ev.setdefault("end_line", parsed_loc[2])
                    break
            if "file_path" not in ev:
                for alt in ("file", "path", "filepath"):
                    if alt in ev:
                        ev["file_path"] = ev.pop(alt)
                        break
            if "start_line" not in ev:
                for lr_key in ("lines", "line_range", "span"):
                    if lr_key not in ev:
                        continue
                    lr_val = ev.pop(lr_key)
                    if isinstance(lr_val, str):
                        m = _LINE_RANGE_RE.match(lr_val)
                        if m:
                            ev["start_line"] = int(m.group(1))
                            ev.setdefault("end_line", int(m.group(2)) if m.group(2) is not None else int(m.group(1)))
                            break
                    elif isinstance(lr_val, (list, tuple)) and len(lr_val) >= 1:
                        try:
                            ev["start_line"] = int(lr_val[0])
                            ev.setdefault("end_line", int(lr_val[-1]))
                            break
                        except (TypeError, ValueError):
                            pass
            if "line" in ev:
                ev.setdefault("start_line", ev["line"])
                ev.setdefault("end_line", ev["line"])
            if "start_line" in ev and "end_line" not in ev:
                ev["end_line"] = ev["start_line"]
            if "claim" in ev and isinstance(ev.get("claim"), str):
                claim_val = ev.pop("claim").strip()
                if claim_val:
                    ev.setdefault("claim_type", claim_val if len(claim_val) <= 48 else "contract_fact")
                    ev.setdefault("explanation", claim_val)
            if "explanation" not in ev:
                for alt in ("description", "summary", "reason", "note"):
                    if isinstance(ev.get(alt), str) and ev.get(alt).strip():
                        ev["explanation"] = ev.pop(alt)
                        break
                else:
                    ev["explanation"] = "Verified source evidence"
            if ev.get("evidence_kind") not in {"observation", "inference", "unknown"}:
                ev["evidence_kind"] = "observation"
            evs.append(ev)
        out["new_evidences"] = evs

    if isinstance(out.get("wiki_updates"), list):
        wus = []
        for raw in out["wiki_updates"]:
            if not isinstance(raw, dict):
                continue
            wu = dict(raw)
            if "card_type" not in wu:
                for alt in ("type", "kind"):
                    if alt in wu:
                        wu["card_type"] = _coerce_card_type(wu.pop(alt))
                        break
            else:
                wu["card_type"] = _coerce_card_type(wu["card_type"])
            if not str(wu.get("subject") or "").strip():
                page = str(wu.pop("page", "") or "").strip()
                section = str(wu.pop("section", "") or "").strip()
                if page and section:
                    wu["subject"] = f"{page} · {section}"
                elif page or section:
                    wu["subject"] = page or section
                else:
                    for alt in ("topic", "title", "name", "symbol", "card_id"):
                        if isinstance(wu.get(alt), str) and wu[alt].strip():
                            wu["subject"] = wu[alt].strip()
                            break
            if not str(wu.get("summary") or "").strip():
                for alt in ("content", "note", "update", "text", "description", "details", "body", "rationale"):
                    if isinstance(wu.get(alt), str) and wu[alt].strip():
                        wu["summary"] = wu.pop(alt).strip()
                        break
            if not str(wu.get("summary") or "").strip():
                bits: List[str] = []
                for lk in ("invariants_noted", "open_risks"):
                    if isinstance(wu.get(lk), list):
                        bits.extend(str(x).strip() for x in wu[lk][:2] if str(x).strip())
                if bits:
                    wu["summary"] = "; ".join(bits)[:500]
            if not str(wu.get("subject") or "").strip() and str(wu.get("summary") or "").strip():
                wu["subject"] = str(wu["summary"])[:48]
            if str(wu.get("subject") or "").strip() and str(wu.get("summary") or "").strip():
                wus.append(wu)
        out["wiki_updates"] = wus

    if isinstance(out.get("focus_units"), list):
        fus = []
        for raw in out["focus_units"]:
            if not isinstance(raw, dict):
                continue
            fu = dict(raw)
            if isinstance(fu.get("risk_dimensions"), list):
                mapped_dims: List[str] = []
                for d in fu["risk_dimensions"]:
                    cd = _coerce_dimension(d)
                    if cd and cd not in mapped_dims:
                        mapped_dims.append(cd)
                fu["risk_dimensions"] = mapped_dims or ["bounds", "lifetime"]
            fus.append(fu)
        out["focus_units"] = fus

    if isinstance(out.get("contracts"), list):
        ctrs = []
        for raw in out["contracts"]:
            if not isinstance(raw, dict):
                continue
            ct = dict(raw)
            if "dimension" in ct:
                ct["dimension"] = _coerce_dimension(ct["dimension"], fallback=ct["dimension"])
            ctrs.append(ct)
        out["contracts"] = ctrs

    if isinstance(out.get("challenges"), list):
        chals = []
        for raw in out["challenges"]:
            if not isinstance(raw, dict):
                continue
            ch = dict(raw)
            if "preliminary_verdict" in ch:
                ch["preliminary_verdict"] = _coerce_verdict(ch["preliminary_verdict"], fallback="to_be_confirmed")
            if "dimension" in ch:
                ch["dimension"] = _coerce_dimension(ch["dimension"], fallback=ch["dimension"])
            chals.append(ch)
        out["challenges"] = chals

    if "arbiter_verdict" in out and out["arbiter_verdict"] is not None:
        out["arbiter_verdict"] = _coerce_verdict(out["arbiter_verdict"], fallback=None)

    if "vuln_report_draft" not in out:
        for alt in ("vuln_report", "report_draft", "hackerone_report", "report"):
            if isinstance(out.get(alt), dict):
                out["vuln_report_draft"] = out.pop(alt)
                break

    if isinstance(out.get("vuln_report_draft"), dict):
        vr = dict(out["vuln_report_draft"])
        if "description_markdown" not in vr and isinstance(vr.get("description"), str):
            vr["description_markdown"] = vr.pop("description")
        if "impact_markdown" not in vr and isinstance(vr.get("impact"), str):
            vr["impact_markdown"] = vr.pop("impact")
        vr.setdefault("title", "Suggested Title: Memory Safety Contract Violation")
        vr.setdefault("asset", "repository")
        vr.setdefault("weakness_primary", "CWE-416")
        out["vuln_report_draft"] = vr

    return out


def normalize_vuln_report_draft(draft: VulnReportDraft, perturbation_kind: str = "") -> VulnReportDraft:
    cwe_m = re.search(r"CWE-\d+", (draft.weakness_primary or "").upper())
    primary_cwe = cwe_m.group(0) if cwe_m else "CWE-119"
    primary_name = CWE_NAMES.get(primary_cwe, "")
    draft.weakness_primary = f"{primary_cwe} ({primary_name})" if primary_name else primary_cwe

    if len(draft.weakness_candidates) < 2:
        existing = {
            (re.search(r"CWE-\d+", c.cwe_id.upper()).group(0) if re.search(r"CWE-\d+", c.cwe_id.upper()) else c.cwe_id)
            for c in draft.weakness_candidates
        }
        for item in get_downgrade_candidates(primary_cwe):
            if item["cwe_id"] not in existing and len(draft.weakness_candidates) < 2:
                draft.weakness_candidates.append(CweCandidate(**item))
    else:
        for c in draft.weakness_candidates:
            cm = re.search(r"CWE-\d+", (c.cwe_id or "").upper())
            if cm:
                c.cwe_id = cm.group(0)
                if not c.name and c.cwe_id in CWE_NAMES:
                    c.name = CWE_NAMES[c.cwe_id]

    fb = default_cvss30_for_memory_bug(primary_cwe, perturbation_kind=perturbation_kind)
    cvss = compute_cvss30_score(metrics=draft.cvss30_metrics or None, vector=draft.cvss30_vector, fallback_metrics=fb)
    draft.cvss30_metrics = cvss["metrics"]
    draft.cvss30_vector = cvss["vector"]
    draft.cvss30_score = cvss["score"]
    draft.severity_rating = cvss["rating"]

    if not draft.title.lower().startswith("suggested title:"):
        draft.title = f"Suggested Title: {draft.title.strip()}"
    if draft.title_zh and not draft.title_zh.startswith("建议标题:"):
        draft.title_zh = f"建议标题: {draft.title_zh.strip()}"

    desc = (draft.description_markdown or "").strip()
    desc = re.sub(r"^##\s*Summary\s*:?\s*$", "## Summary:", desc, flags=re.IGNORECASE | re.MULTILINE)
    desc = re.sub(r"^##\s*Steps\s+To\s+Reproduce\s*:?\s*$", "## Steps To Reproduce:", desc, flags=re.IGNORECASE | re.MULTILINE)
    desc = re.sub(
        r"^##\s*Supporting\s+Material\s*/\s*References\s*:?\s*$",
        "## Supporting Material/References:",
        desc,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    if "## Summary:" not in desc:
        desc = f"## Summary:\n{desc}"
    if "## Steps To Reproduce:" not in desc:
        desc += "\n\n## Steps To Reproduce:\nVerified via static contract & perturbation analysis on the pinned Git snapshot.\n\n1. Inspect the cited source lines."
    if "## Supporting Material/References:" not in desc:
        desc += "\n\n## Supporting Material/References:\n\n* No supporting material provided."
    draft.description_markdown = desc

    if draft.description_markdown_zh:
        draft.description_markdown_zh = canonicalize_chinese_description(draft.description_markdown_zh)
        if not draft.translated_by:
            draft.translated_by = "REPORTER"

    if not any("CVSS 3.0" in n for n in draft.notes_outside_body):
        draft.notes_outside_body.insert(0, cvss["calculation_note"])
    if not any(("静态" in n or "static" in n.lower()) for n in draft.notes_outside_body):
        draft.notes_outside_body.append(
            "证据边界说明: 本报告基于固定 Git 提交快照的静态契约与对抗扰动推演生成，未对线上运行实例发起破坏性攻击。"
        )
    return draft


def validate_and_normalize_agent_output(
    raw_payload: Dict[str, Any],
    expected_role: str,
    scan_id: str,
    verifier: EvidenceVerifier,
    known_evidence_ids: Optional[Set[str]] = None,
) -> Tuple[Optional[AgentTaskOutput], List[str]]:
    if not isinstance(raw_payload, dict):
        return None, ["Output payload must be a JSON object."]

    coerced = _coerce_llm_payload(raw_payload, expected_role=expected_role)
    errors: List[str] = []
    try:
        parsed = AgentTaskOutput.model_validate(coerced)
    except ValidationError as exc:
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", ()))
            errors.append(f"Schema error at `{loc}`: {err.get('msg')}")
        return None, errors

    if parsed.role != expected_role:
        errors.append(f"Role mismatch: expected {expected_role!r}, got {parsed.role!r}")

    alias_map: Dict[str, str] = {}
    for ev in parsed.new_evidences:
        raw_alias = ev.evidence_id
        ev.evidence_id = ""
        ok, msg = verifier.verify_and_normalize(ev, scan_id=scan_id)
        if not ok:
            errors.append(f"Source citation failed ({ev.file_path}:{ev.start_line}-{ev.end_line}): {msg}")
        else:
            if raw_alias:
                alias_map[raw_alias] = ev.evidence_id
            alias_map[ev.evidence_id] = ev.evidence_id

    if errors:
        return None, errors

    valid_known = set(known_evidence_ids or set()) | set(alias_map.values())

    def remap(ids: List[str]) -> List[str]:
        out: List[str] = []
        for eid in ids:
            m = alias_map.get(eid, eid)
            if m in valid_known and m not in out:
                out.append(m)
        return out

    for ax in parsed.runtime_axioms:
        ax.axiom_id = ""
        ax.ensure_id(scan_id)
        ax.evidence_ids = remap(ax.evidence_ids)

    for wc in parsed.wiki_updates:
        wc.card_id = ""
        wc.author_role = expected_role
        wc.ensure_id(scan_id)
        wc.evidence_ids = remap(wc.evidence_ids)

    for fu in parsed.focus_units:
        fu.unit_id = ""
        fu.ensure_id(scan_id)
        fu.evidence_ids = remap(fu.evidence_ids)

    for ct in parsed.contracts:
        ct.contract_id = ""
        ct.ensure_id(scan_id)
        ct.evidence_ids = remap(ct.evidence_ids)

    for ch in parsed.challenges:
        ch.challenge_id = ""
        ch.ensure_id(scan_id)
        ch.evidence_ids = remap(ch.evidence_ids)
        for ws in ch.witness_steps:
            ws.evidence_ids = remap(ws.evidence_ids)
            for eid in ws.evidence_ids:
                if eid not in ch.evidence_ids:
                    ch.evidence_ids.append(eid)

    if parsed.refined_contract is not None:
        parsed.refined_contract.ensure_id(scan_id)
        parsed.refined_contract.evidence_ids = remap(parsed.refined_contract.evidence_ids)

    parsed.supporting_evidence_refs = remap(parsed.supporting_evidence_refs)
    parsed.counter_evidence_refs = remap(parsed.counter_evidence_refs)

    if parsed.vuln_report_draft is not None:
        parsed.vuln_report_draft = normalize_vuln_report_draft(parsed.vuln_report_draft)

    return parsed, []


class AgentAdapter(ABC):
    """Unified multi-agent runtime protocol (`llm-agent`, `pi`)."""

    name: str = "base"

    @abstractmethod
    def run_task(
        self,
        task_input: AgentTaskInput,
        toolbelt: MemoryToolbelt,
        verifier: EvidenceVerifier,
        known_evidence_ids: Optional[Set[str]] = None,
        transcript_dir: Optional[str] = None,
    ) -> AdapterRunResult:
        """Executes a single role assignment in an isolated, context-bounded session."""
