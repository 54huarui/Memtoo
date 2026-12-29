"""Memory Safety Vulnerability Taxonomy, Strict HackerOne CWE Downgrade Chains, and CVSS v3.0 Engine."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

INVARIANT_DIMENSIONS_META: Dict[str, Dict[str, Any]] = {
    "bounds": {
        "id": "bounds",
        "zh_label": "边界与算术契约 (Bounds & Arithmetic)",
        "en_label": "Bounds & Arithmetic Invariants",
        "cwes": ["CWE-787", "CWE-125", "CWE-190", "CWE-120", "CWE-131"],
        "description": "缓冲区容量与写入长度/索引、乘法整数溢出分配不足、有符号/无符号转换及单位倍率契约。",
    },
    "lifetime": {
        "id": "lifetime",
        "zh_label": "生命周期与所有权契约 (Lifetime & Ownership)",
        "en_label": "Lifetime & Ownership Invariants",
        "cwes": ["CWE-416", "CWE-415", "CWE-562"],
        "description": "内存分配域层级（如 Worker 全局指针指向 Request 级内存）、异常路径残留指针、跨请求 UAF 与重复释放。",
    },
    "state_atomicity": {
        "id": "state_atomicity",
        "zh_label": "状态发布与非局部跳转原子性 (Publish-Before-Init & Bailout)",
        "en_label": "State Publication & Non-Local Bailout Atomicity",
        "cwes": ["CWE-824", "CWE-416", "CWE-755", "CWE-908", "CWE-476"],
        "description": "先挂接/标记就绪再完成底层分配，在中途 OOM longjmp 或错误跳栈时留下半初始化脏指针供清理钩子解引用。",
    },
    "type_aliasing": {
        "id": "type_aliasing",
        "zh_label": "类型标签与重入契约 (Type Tag & Re-entrancy)",
        "en_label": "Type Confusion, Aliasing & Re-entrancy Invariants",
        "cwes": ["CWE-843", "CWE-416", "CWE-662"],
        "description": "联合体类型判别标签失步、回调重入导致外层持有的结构体或容器失效。",
    },
}

PERTURBATION_LABELS_ZH: Dict[str, str] = {
    "oom_bailout_interrupt": "OOM / 非局部跳转中途打断 (Bailout Interruption)",
    "lifetime_domain_escape": "跨生命周期域残留引用 (Cross-Scope Stale Pointer)",
    "bounds_arithmetic_mismatch": "算术溢出与容量边界失配 (Arithmetic / Bounds Breach)",
    "reentrancy_or_double_free": "回调重入与重复释放 (Re-entrancy / Double Free)",
    "open_assumption_breach": "悬空前置假设被外部输入击穿 (Open Assumption Breach)",
}

CWE_NAMES: Dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-119": "Improper Restriction of Operations within the Bounds of a Memory Buffer",
    "CWE-120": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
    "CWE-125": "Out-of-bounds Read",
    "CWE-131": "Incorrect Calculation of Buffer Size",
    "CWE-190": "Integer Overflow or Wraparound",
    "CWE-415": "Double Free",
    "CWE-416": "Use After Free",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-562": "Return of Stack Variable Address",
    "CWE-662": "Improper Synchronization",
    "CWE-665": "Improper Initialization",
    "CWE-672": "Operation on a Resource after Expiration or Release",
    "CWE-682": "Incorrect Calculation",
    "CWE-703": "Improper Check or Handling of Exceptional Conditions",
    "CWE-704": "Incorrect Type Conversion or Cast",
    "CWE-755": "Improper Handling of Exceptional Conditions",
    "CWE-787": "Out-of-bounds Write",
    "CWE-824": "Access of Uninitialized Pointer",
    "CWE-825": "Expired Pointer Dereference",
    "CWE-843": "Access of Resource Using Incompatible Type ('Type Confusion')",
    "CWE-908": "Use of Uninitialized Resource",
}

CWE_DOWNGRADE_MAP: Dict[str, List[Dict[str, str]]] = {
    "CWE-416": [
        {
            "cwe_id": "CWE-825",
            "name": CWE_NAMES["CWE-825"],
            "reason": "Direct parent class covering dereference of pointers whose target memory lifetime has expired.",
            "replacement_condition": "Use if CWE-416 is grouped under expired pointer dereference.",
            "name_zh": "过期指针解引用",
            "reason_zh": "CWE-416 的直接父类，涵盖指向生命周期已结束内存的指针解引用。",
            "replacement_condition_zh": "目标平台将 UAF 归入过期指针解引用时替换。",
        },
        {
            "cwe_id": "CWE-672",
            "name": CWE_NAMES["CWE-672"],
            "reason": "Broader resource lifecycle class covering operations on released memory resources.",
            "replacement_condition": "Use if only top-level resource lifecycle categories are available.",
            "name_zh": "在资源过期或释放后对其进行操作",
            "reason_zh": "上层资源生命周期通用分类，准确概括内存池或对象释放后仍被访问的机制。",
            "replacement_condition_zh": "平台仅提供顶层资源生命周期弱点选项时替换。",
        },
    ],
    "CWE-824": [
        {
            "cwe_id": "CWE-908",
            "name": CWE_NAMES["CWE-908"],
            "reason": "Parent class covering use of partially initialized or uninitialized structs/resources.",
            "replacement_condition": "Use when target platform does not list pointer-specific CWE-824.",
            "name_zh": "使用未初始化资源",
            "reason_zh": "CWE-824 的父类，覆盖中途跳栈或异常导致的半初始化结构体访问。",
            "replacement_condition_zh": "接收方平台未细分未初始化指针 (CWE-824) 时替换。",
        },
        {
            "cwe_id": "CWE-665",
            "name": CWE_NAMES["CWE-665"],
            "reason": "Generic improper initialization class.",
            "replacement_condition": "Use when only top-level initialization categories exist.",
            "name_zh": "初始化不当",
            "reason_zh": "通用初始化不当顶层类，保守描述发布顺序早于字段初始化的根因。",
            "replacement_condition_zh": "平台仅保留顶层初始化分类时替换。",
        },
    ],
    "CWE-787": [
        {
            "cwe_id": "CWE-119",
            "name": CWE_NAMES["CWE-119"],
            "reason": "Direct parent class covering memory buffer bounds violations.",
            "replacement_condition": "Use when platform groups all buffer overflows under CWE-119.",
            "name_zh": "内存缓冲区边界限制不当",
            "reason_zh": "CWE-787 的直接父类，覆盖缓冲区越界操作。",
            "replacement_condition_zh": "平台使用 CWE-119 统称缓冲区越界漏洞时替换。",
        },
        {
            "cwe_id": "CWE-120",
            "name": CWE_NAMES["CWE-120"],
            "reason": "Adjacent classic buffer copy class without adequate input size check.",
            "replacement_condition": "Use when sink is a bulk memory/string copy and CWE-787 is unavailable.",
            "name_zh": "未校验输入大小的缓冲区拷贝",
            "reason_zh": "相邻经典缓冲区拷贝越界类。",
            "replacement_condition_zh": "触发点为内存/字符串拷贝且平台无 CWE-787 时替换。",
        },
    ],
    "CWE-190": [
        {
            "cwe_id": "CWE-131",
            "name": CWE_NAMES["CWE-131"],
            "reason": "Adjacent buffer size miscalculation resulting from arithmetic wraparound.",
            "replacement_condition": "Use when emphasizing under-sized allocation rather than arithmetic wraparound.",
            "name_zh": "缓冲区大小计算错误",
            "reason_zh": "相邻缓冲区分配容量计算错误类，契合乘法回绕导致分配不足的机制。",
            "replacement_condition_zh": "平台按分配大小计算错误归类时替换。",
        },
        {
            "cwe_id": "CWE-682",
            "name": CWE_NAMES["CWE-682"],
            "reason": "Parent class covering incorrect arithmetic calculations.",
            "replacement_condition": "Use if CWE-190 is unavailable.",
            "name_zh": "计算错误",
            "reason_zh": "CWE-190 的直接父类，涵盖算术计算缺陷。",
            "replacement_condition_zh": "平台仅提供顶层计算缺陷分类时替换。",
        },
    ],
    "CWE-125": [
        {
            "cwe_id": "CWE-119",
            "name": CWE_NAMES["CWE-119"],
            "reason": "Direct parent class covering memory buffer boundary violations.",
            "replacement_condition": "Use when platform merges OOB read and write under CWE-119.",
            "name_zh": "内存缓冲区边界限制不当",
            "reason_zh": "CWE-125 的直接父类。",
            "replacement_condition_zh": "平台未区分越界读与通用缓冲区越界时替换。",
        },
        {
            "cwe_id": "CWE-20",
            "name": CWE_NAMES["CWE-20"],
            "reason": "Conservative top-level input length/index validation fallback.",
            "replacement_condition": "Use when memory-specific CWEs are unavailable.",
            "name_zh": "输入验证不当",
            "reason_zh": "通用输入长度或索引校验不足回退类。",
            "replacement_condition_zh": "平台无内存边界细分条目时替换。",
        },
    ],
    "CWE-415": [
        {
            "cwe_id": "CWE-672",
            "name": CWE_NAMES["CWE-672"],
            "reason": "Direct parent class covering operations on already-released memory.",
            "replacement_condition": "Use when CWE-415 is unavailable.",
            "name_zh": "在资源过期或释放后对其进行操作",
            "reason_zh": "CWE-415 的直接父类。",
            "replacement_condition_zh": "平台无 Double Free 细分项时替换。",
        },
        {
            "cwe_id": "CWE-119",
            "name": CWE_NAMES["CWE-119"],
            "reason": "Broad memory safety parent category.",
            "replacement_condition": "Use if only top-level memory safety classes are offered.",
            "name_zh": "内存缓冲区边界与内存安全操作不当",
            "reason_zh": "通用内存安全大类回退。",
            "replacement_condition_zh": "平台仅提供顶层内存安全分类时替换。",
        },
    ],
    "CWE-843": [
        {
            "cwe_id": "CWE-704",
            "name": CWE_NAMES["CWE-704"],
            "reason": "Direct parent class covering incorrect type conversion or cast.",
            "replacement_condition": "Use if CWE-843 is unavailable.",
            "name_zh": "类型转换不当",
            "reason_zh": "CWE-843 的直接父类。",
            "replacement_condition_zh": "平台无 Type Confusion 专用条目时替换。",
        },
        {
            "cwe_id": "CWE-119",
            "name": CWE_NAMES["CWE-119"],
            "reason": "General memory safety violation category.",
            "replacement_condition": "Use when only top-level memory corruption classes are available.",
            "name_zh": "内存缓冲区边界限制不当",
            "reason_zh": "通用内存破坏大类。",
            "replacement_condition_zh": "平台仅保留顶层内存安全分类时替换。",
        },
    ],
}


def normalize_invariant_focus(selected: Optional[List[str]]) -> List[str]:
    if not selected or "all" in selected:
        return ["all"]
    valid = [s for s in selected if s in INVARIANT_DIMENSIONS_META]
    return valid or ["all"]


def get_downgrade_candidates(primary_cwe: str) -> List[Dict[str, str]]:
    upper = (primary_cwe or "CWE-119").strip().upper()
    if upper in CWE_DOWNGRADE_MAP:
        return [dict(x) for x in CWE_DOWNGRADE_MAP[upper]]
    return [
        {
            "cwe_id": "CWE-119",
            "name": CWE_NAMES["CWE-119"],
            "reason": f"Parent memory buffer safety category encompassing {upper}.",
            "replacement_condition": f"Use if {upper} is not listed.",
            "name_zh": "内存缓冲区边界限制不当",
            "reason_zh": f"涵盖 {upper} 的上层内存安全通用分类。",
            "replacement_condition_zh": f"平台未收录 {upper} 细分条目时替换。",
        },
        {
            "cwe_id": "CWE-20",
            "name": CWE_NAMES["CWE-20"],
            "reason": "Conservative generic input/state validation fallback.",
            "replacement_condition": "Use when only top-level validation classes are available.",
            "name_zh": "输入验证不当",
            "reason_zh": "最保守的通用输入/状态校验不足回退类。",
            "replacement_condition_zh": "平台仅支持基础校验弱点分类时替换。",
        },
    ]


# ---- Exact FIRST CVSS v3.0 Engine ----

_CVSS30_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_CVSS30_AC = {"L": 0.77, "H": 0.44}
_CVSS30_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS30_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
_CVSS30_UI = {"N": 0.85, "R": 0.62}
_CVSS30_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}
_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def roundup_cvss30(value: float) -> float:
    int_input = round(value * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss30_severity_rating(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def parse_cvss30_vector(vector: str) -> Dict[str, str]:
    raw = (vector or "").strip()
    if raw.upper().startswith(("CVSS:3.0/", "CVSS:3.1/")):
        raw = raw[9:]
    metrics: Dict[str, str] = {}
    for part in raw.split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k.strip().upper()] = v.strip().upper()
    return metrics


def default_cvss30_for_memory_bug(cwe_id: str, perturbation_kind: str = "") -> Dict[str, str]:
    u = (cwe_id or "CWE-787").upper()
    if u == "CWE-125":
        return {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "L"}
    if u == "CWE-476":
        return {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "H"}
    if perturbation_kind == "oom_bailout_interrupt":
        # OOM window requires controlled allocation pressure -> AC:H or AC:L depending on limit control; conservative AC:H -> 8.1 High, or AC:L -> 9.8 Critical
        return {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
    return {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}


def compute_cvss30_score(
    metrics: Optional[Dict[str, str]] = None,
    vector: str = "",
    fallback_metrics: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    merged: Dict[str, str] = dict(
        fallback_metrics or {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
    )
    if vector:
        merged.update(parse_cvss30_vector(vector))
    if metrics:
        for k, v in metrics.items():
            if k and v:
                merged[k.strip().upper()] = str(v).strip().upper()

    av_key = merged.get("AV", "N") if merged.get("AV") in _CVSS30_AV else "N"
    ac_key = merged.get("AC", "L") if merged.get("AC") in _CVSS30_AC else "L"
    s_key = merged.get("S", "U") if merged.get("S") in ("U", "C") else "U"
    pr_map = _CVSS30_PR_C if s_key == "C" else _CVSS30_PR_U
    pr_key = merged.get("PR", "N") if merged.get("PR") in pr_map else "N"
    ui_key = merged.get("UI", "N") if merged.get("UI") in _CVSS30_UI else "N"
    c_key = merged.get("C", "H") if merged.get("C") in _CVSS30_CIA else "H"
    i_key = merged.get("I", "H") if merged.get("I") in _CVSS30_CIA else "H"
    a_key = merged.get("A", "H") if merged.get("A") in _CVSS30_CIA else "H"

    clean = {"AV": av_key, "AC": ac_key, "PR": pr_key, "UI": ui_key, "S": s_key, "C": c_key, "I": i_key, "A": a_key}
    canonical_vector = "CVSS:3.0/" + "/".join(f"{k}:{clean[k]}" for k in _METRIC_ORDER)

    iss = 1.0 - ((1.0 - _CVSS30_CIA[c_key]) * (1.0 - _CVSS30_CIA[i_key]) * (1.0 - _CVSS30_CIA[a_key]))
    impact = 6.42 * iss if s_key == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    pr_val = pr_map[pr_key]
    exploitability = 8.22 * _CVSS30_AV[av_key] * _CVSS30_AC[ac_key] * pr_val * _CVSS30_UI[ui_key]

    if impact <= 0.0:
        base_score = 0.0
    elif s_key == "U":
        base_score = roundup_cvss30(min(impact + exploitability, 10.0))
    else:
        base_score = roundup_cvss30(min(1.08 * (impact + exploitability), 10.0))

    rating = cvss30_severity_rating(base_score)
    calc_note = (
        f"CVSS 3.0 核算记录: {canonical_vector} => {base_score:.1f} ({rating}); "
        f"Scope={s_key} 下 PR:{pr_key} 权重={pr_val:.2f}, ISS={iss:.4f}, Impact={impact:.4f}, Exploitability={exploitability:.4f}。"
    )
    return {
        "metrics": clean,
        "vector": canonical_vector,
        "score": base_score,
        "rating": rating,
        "calculation_note": calc_note,
    }
