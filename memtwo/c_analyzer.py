"""C/C++ Structural & Memory-Semantics Index (`CMemoryIndex`).

Goes far beyond flat regex grep to give Memtwo agents compiler-like structural awareness without external build dependencies:
- Comment/string-stripped brace-balanced parsing of C/C++ headers & translation units.
- Extracts Struct/Union layouts (pointer fields, array bounds, flags), Macros, Global/Static state, and Functions.
- Builds bidirectional Call Graphs (callers <-> callees, including function-pointer assignments).
- Tracks Global Pointer & Struct Field Accessors (writers, NULL-resetters, frees, and dereferences).
- Identifies Runtime Axiom signals: custom allocators/pools, `setjmp`/`longjmp`/bailout non-local exits,
  worker/request lifecycle hooks (`init`/`shutdown`/`cleanup`), and untrusted input carrier structs.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from memtwo.snapshot import SnapshotAccessError, SnapshotReader, normalize_rel_path

C_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl"}

C_CONTROL_KEYWORDS = {
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "return",
    "sizeof",
    "alignof",
    "typeof",
    "goto",
    "catch",
    "throw",
    "typedef",
    "struct",
    "union",
    "enum",
    "class",
}

STD_ALLOC_NAMES = {"malloc", "calloc", "realloc", "aligned_alloc", "strdup", "strndup", "alloca"}
STD_FREE_NAMES = {"free", "cfree"}
NONLOCAL_JUMP_NAMES = {"longjmp", "siglongjmp", "_longjmp", "__builtin_longjmp"}
SETJMP_NAMES = {"setjmp", "sigsetjmp", "_setjmp"}
MEMWRITE_CALLS = {"memcpy", "memmove", "memset", "strcpy", "strncpy", "strcat", "strncat", "sprintf", "vsprintf", "snprintf", "vsnprintf", "fread", "recv", "read"}
EXTERNAL_INPUT_CALLS = {
    "recv",
    "recvfrom",
    "recvmsg",
    "recvmmsg",
    "read",
    "pread",
    "readv",
    "fread",
    "fgets",
    "getline",
    "getenv",
    "SSL_read",
    "BIO_read",
    "gnutls_record_recv",
}
SIGNAL_REG_CALLS = {"signal", "sigaction", "sigset"}
C_IMPL_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}
_BUF_LEN_PARAM_RE = re.compile(
    r"\b(?:len|size|sz|plen|buflen|nbytes|count|cnt|max|limit|end|avail|cap|rdlength|nkey|nval|datalen|pktlen)\b",
    re.IGNORECASE,
)
_CONFIG_PATH_HINT_RE = re.compile(r"(?:^|/)(?:options?|opts?|config|conf|cfg|cli|args|usage|help|main|init)\b", re.IGNORECASE)
_NON_PROD_DIR_RE = re.compile(
    r"(?:^|/)(?:tests?|testing|unittest|unit_tests|googletest|gtest|fuzz(?:ing|er|ers)?|bench(?:mark)?s?|mocks?|stubs?|harness(?:es)?|examples?)(?:/|$)",
    re.IGNORECASE,
)
_NON_PROD_FILE_STEM_RE = re.compile(
    r"(?:^(?:test(?:app|s|\d+)?|unittest|fuzz(?:er)?|bench(?:mark)?|mock|stub|harness|selftest)$"
    r"|(?:^|[._-])(?:test|tests|testapp|unittest|fuzz|fuzzer|bench|benchmark|mock|stub|harness)(?:[._-]|$))",
    re.IGNORECASE,
)
_BOILERPLATE_FN_NAMES = {
    "main",
    "usage",
    "usage_license",
    "help",
    "print_usage",
    "print_help",
    "show_help",
    "show_usage",
    "version",
    "print_version",
    "show_version",
}
_NON_FUNC_MACRO_NAMES = {
    "ATTR_UNUSED",
    "UNUSED",
    "__attribute__",
    "__declspec",
    "sizeof",
    "alignof",
    "typeof",
    "offsetof",
    "defined",
    "static_assert",
    "_Static_assert",
    "container_of",
}
_WRAPPER_DEF_MACROS = {
    "PHP_FUNCTION",
    "ZEND_FUNCTION",
    "PHP_NAMED_FUNCTION",
    "PHP_METHOD",
    "ZEND_METHOD",
}
_NARROW_INT_RE = re.compile(r"\b(?:uint8_t|uint16_t|int8_t|int16_t|u_int8_t|u_int16_t|unsigned\s+short|short|u8|u16|s16)\b")
_PARSER_NAME_HINT_RE = re.compile(
    r"(?:parse|decode|read_|recv|unpack|deserial|token|scan|lex|auth|cmd|command|rdata|wire|packet|frame|hdr|header|format|print_|log_?parse|extract)",
    re.IGNORECASE,
)


def is_non_production_path(file_path: str) -> bool:
    """Returns True for tests, benchmarks, fuzzers, vendored code, compat shims, examples, and scripts."""
    norm = (file_path or "").replace("\\", "/").lstrip("/")
    if not norm:
        return False
    if _NON_PROD_DIR_RE.search(norm):
        return True
    stem = posixpath.splitext(posixpath.basename(norm))[0]
    return bool(_NON_PROD_FILE_STEM_RE.search(stem))


@dataclass
class StructFieldInfo:
    name: str
    raw_type: str
    line: int
    is_pointer: bool
    array_bound: str = ""


@dataclass
class TypeLayoutInfo:
    name: str
    kind: str  # "struct" | "union" | "class"
    file_path: str
    start_line: int
    end_line: int
    fields: List[StructFieldInfo] = field(default_factory=list)


@dataclass
class MacroInfo:
    name: str
    params: str
    body: str
    file_path: str
    line: int


@dataclass
class GlobalStateAccess:
    file_path: str
    function_name: str
    line: int
    access_kind: str  # "write_ptr" | "reset_null" | "free" | "read_deref" | "addr_of"
    preview: str


@dataclass
class GlobalVarInfo:
    name: str
    raw_type: str
    file_path: str
    line: int
    is_pointer: bool
    is_static: bool
    accesses: List[GlobalStateAccess] = field(default_factory=list)


@dataclass
class CallSiteInfo:
    callee: str
    line: int
    args_preview: str


@dataclass
class FunctionInfo:
    name: str
    return_type: str
    params_raw: str
    file_path: str
    start_line: int
    end_line: int
    body_start_line: int = 0
    calls: List[CallSiteInfo] = field(default_factory=list)
    alloc_sites: List[Tuple[int, str, str]] = field(default_factory=list)  # (line, fn, preview)
    free_sites: List[Tuple[int, str, str]] = field(default_factory=list)
    nonlocal_jumps: List[Tuple[int, str, str]] = field(default_factory=list)  # longjmp / bailout / goto
    setjmp_sites: List[Tuple[int, str]] = field(default_factory=list)
    field_writes: List[Tuple[int, str, str, str]] = field(default_factory=list)  # (line, base, field, rhs)
    mem_writes: List[Tuple[int, str, str]] = field(default_factory=list)  # (line, kind, preview)
    external_input_sites: List[Tuple[int, str, str]] = field(default_factory=list)  # (line, callee, preview)
    signal_reg_sites: List[Tuple[int, str, str]] = field(default_factory=list)  # (line, callee, preview)
    indexed_reads: int = 0
    has_narrow_int: bool = False
    address_taken: bool = False
    active_ifdefs: List[str] = field(default_factory=list)


def strip_c_comments_preserve_lines(lines: List[str]) -> List[str]:
    """Replaces C/C++ comments and string contents with spaces while keeping exact line numbers & brace positions."""
    out: List[str] = []
    in_block_comment = False
    for raw in lines:
        chars = list(raw)
        i = 0
        n = len(chars)
        in_str: Optional[str] = None
        while i < n:
            if in_block_comment:
                if i + 1 < n and chars[i] == "*" and chars[i + 1] == "/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    in_block_comment = False
                    i += 2
                else:
                    chars[i] = " "
                    i += 1
                continue
            if in_str is not None:
                if chars[i] == "\\" and i + 1 < n:
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    continue
                if chars[i] == in_str:
                    in_str = None
                    i += 1
                    continue
                chars[i] = " "
                i += 1
                continue

            if i + 1 < n and chars[i] == "/" and chars[i + 1] == "/":
                for j in range(i, n):
                    chars[j] = " "
                break
            if i + 1 < n and chars[i] == "/" and chars[i + 1] == "*":
                chars[i] = " "
                chars[i + 1] = " "
                in_block_comment = True
                i += 2
                continue
            if chars[i] in ('"', "'"):
                in_str = chars[i]
                i += 1
                continue
            i += 1
        out.append("".join(chars))
    return out


class CMemoryIndex:
    """Lazy, repository-wide C/C++ structural and memory-lifecycle analyzer."""

    _MACRO_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)(\([^)]*\))?\s*(.*)$")
    _IFDEF_RE = re.compile(r"^\s*#\s*(?:ifdef|ifndef|if)\s+(.+)$")
    _ELSE_RE = re.compile(r"^\s*#\s*(?:else|elif)\b")
    _ENDIF_RE = re.compile(r"^\s*#\s*endif\b")
    _STRUCT_HEAD_RE = re.compile(r"^\s*(?:typedef\s+)?(struct|union|class)\s+([A-Za-z_]\w*)?\s*\{?")
    _TYPEDEF_TAIL_RE = re.compile(r"\}\s*([A-Za-z_]\w*)\s*;")
    _FIELD_RE = re.compile(
        r"^\s*([A-Za-z_][\w\s\*:<>,]*?)\s+(\*+\s*)?([A-Za-z_]\w*)(?:\s*\[([^\]]*)\])?\s*;"
    )
    _GLOBAL_RE = re.compile(
        r"^\s*(static\s+)?(?:const\s+)?((?:struct\s+|union\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*)\s*(\*+)\s*([A-Za-z_]\w*)\s*(?:=\s*[^;]+)?\s*;"
    )
    _CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    _IDENT_RE = re.compile(r"\b[A-Za-z_]\w*\b")
    _FIELD_WRITE_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)\s*=\s*([^;]+);")
    _INDEX_WRITE_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\[([^\]]+)\]\s*=\s*([^;=]+);")
    _INDEX_READ_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\[([^\]]+)\](?!\s*=(?!=))")

    def __init__(self, reader: SnapshotReader) -> None:
        self.reader = reader
        self._built = False
        self.types: Dict[str, TypeLayoutInfo] = {}
        self.macros: Dict[str, List[MacroInfo]] = {}
        self.globals: Dict[str, GlobalVarInfo] = {}
        self.functions: Dict[str, List[FunctionInfo]] = {}
        self._functions_by_file: Dict[str, List[FunctionInfo]] = {}
        self.callers_map: Dict[str, List[Tuple[str, str, int, str]]] = {}  # callee -> [(caller_fn, file, line, preview)]
        self.custom_allocators: Set[str] = set()
        self.custom_deallocators: Set[str] = set()
        self.bailout_functions: Set[str] = set()
        self.cleanup_hooks: Set[str] = set()

    @property
    def c_files(self) -> List[str]:
        return [
            f
            for f in self.reader.list_files()
            if posixpath.splitext(f)[1].lower() in C_EXTENSIONS
        ]

    def ensure_built(self) -> None:
        if self._built:
            return
        self._built = True

        file_raw_clean: List[Tuple[str, List[str], List[str]]] = []
        file_lines_map: Dict[str, Tuple[List[str], List[str]]] = {}
        for fpath in self.c_files:
            try:
                raw_lines = self.reader.get_file_lines(fpath)
            except SnapshotAccessError:
                continue
            clean_lines = strip_c_comments_preserve_lines(raw_lines)
            file_raw_clean.append((fpath, raw_lines, clean_lines))
            file_lines_map[fpath] = (raw_lines, clean_lines)
            self._extract_macros_types_globals(fpath, raw_lines, clean_lines)

        # Extract functions first so we can identify project-custom allocators & bailout wrappers
        for fpath, raw_lines, clean_lines in file_raw_clean:
            self._extract_functions_pass1(fpath, raw_lines, clean_lines)

        self._classify_runtime_primitives()

        # Pass 2: enrich call sites, alloc/free/bailout sites, and global pointer accesses
        # Reuse cached (raw_lines, clean_lines) per file instead of re-stripping comments per function!
        global_names = set(self.globals.keys())
        for fn_list in self.functions.values():
            for fn in fn_list:
                pair = file_lines_map.get(fn.file_path)
                if pair is None:
                    continue
                self._enrich_function_body(fn, pair[0], pair[1], global_names)

        # Pass 3: detect callback / dispatch-table function pointer references (`address_taken`)
        # so handlers dispatched via structs/arrays (e.g. `_logger_parse_ise`, `read_svcb_rdata`, `print_apl`)
        # are never treated as unreachable dead code!
        self._mark_address_taken_functions(file_raw_clean)

    def _extract_macros_types_globals(self, fpath: str, raw_lines: List[str], clean_lines: List[str]) -> None:
        n = len(clean_lines)
        i = 0
        brace_depth = 0
        while i < n:
            raw = raw_lines[i]
            cln = clean_lines[i]

            m_mac = self._MACRO_RE.match(raw)
            if m_mac:
                mname = m_mac.group(1)
                mparams = m_mac.group(2) or ""
                mbody = (m_mac.group(3) or "").strip()
                # Handle single line-continuation macro
                j = i
                while mbody.endswith("\\") and j + 1 < n and (j - i) < 8:
                    j += 1
                    mbody = mbody[:-1].strip() + " " + raw_lines[j].strip()
                self.macros.setdefault(mname, []).append(
                    MacroInfo(name=mname, params=mparams, body=mbody[:260], file_path=fpath, line=i + 1)
                )

            # Top-level struct/union extraction
            if brace_depth == 0:
                m_st = self._STRUCT_HEAD_RE.match(cln)
                if m_st and ";" not in cln:
                    kind = m_st.group(1)
                    tag_name = m_st.group(2) or ""
                    # Check if opening brace is on this line or next line
                    has_open = "{" in cln
                    k = i
                    if not has_open and i + 1 < n and "{" in clean_lines[i + 1]:
                        has_open = True
                        k = i + 1
                    if has_open:
                        depth = 0
                        fields: List[StructFieldInfo] = []
                        end_idx = k
                        for cur in range(k, min(n, k + 180)):
                            c_line = clean_lines[cur]
                            depth += c_line.count("{") - c_line.count("}")
                            if cur > k and depth >= 1:
                                fm = self._FIELD_RE.match(c_line)
                                if fm:
                                    ftype = (fm.group(1) + (" " + fm.group(2).strip() if fm.group(2) else "")).strip()
                                    fname = fm.group(3)
                                    arr = (fm.group(4) or "").strip()
                                    is_ptr = "*" in ftype
                                    fields.append(
                                        StructFieldInfo(
                                            name=fname,
                                            raw_type=ftype,
                                            line=cur + 1,
                                            is_pointer=is_ptr,
                                            array_bound=arr,
                                        )
                                    )
                            if depth <= 0:
                                end_idx = cur
                                break
                        td_m = self._TYPEDEF_TAIL_RE.search(clean_lines[end_idx])
                        alias_name = td_m.group(1) if td_m else ""
                        canonical = alias_name or tag_name
                        if canonical:
                            info = TypeLayoutInfo(
                                name=canonical,
                                kind=kind,
                                file_path=fpath,
                                start_line=i + 1,
                                end_line=end_idx + 1,
                                fields=fields,
                            )
                            self.types[canonical] = info
                            if tag_name and tag_name != canonical:
                                self.types[tag_name] = info
                        i = end_idx + 1
                        continue

                # Top-level global pointer declarations
                if "(" not in cln and not cln.lstrip().startswith("#"):
                    gm = self._GLOBAL_RE.match(cln)
                    if gm:
                        is_static = bool(gm.group(1))
                        gtype = f"{gm.group(2).strip()} {gm.group(3).strip()}"
                        gname = gm.group(4)
                        if gname not in C_CONTROL_KEYWORDS:
                            self.globals.setdefault(
                                gname,
                                GlobalVarInfo(
                                    name=gname,
                                    raw_type=gtype,
                                    file_path=fpath,
                                    line=i + 1,
                                    is_pointer=True,
                                    is_static=is_static,
                                ),
                            )

            brace_depth = max(0, brace_depth + cln.count("{") - cln.count("}"))
            i += 1

    _PTR_DEREF_WRITE_RE = re.compile(r"(?:^|[;{}])\s*\*\s*[A-Za-z_]\w*(?:->[A-Za-z_]\w*)*(?:\s*\+\+|\s*--)?\s*=(?!=)")

    @staticmethod
    def _strip_attr_annotations(text: str) -> str:
        """Removes balanced `__attribute__((...))`, `__declspec(...)`, and leading C attribute wrapper macros
        such as `nonnull((1,2,4,5))`, `alloc_size(...)`, `format(...)` from a C function header."""
        out = text
        attr_kws = (
            "__attribute__",
            "__declspec",
            "nonnull",
            "__nonnull",
            "zone_nonnull",
            "alloc_size",
            "returns_nonnull",
            "sentinel",
        )
        for kw in attr_kws:
            search_from = 0
            while True:
                idx = out.find(kw, search_from)
                if idx < 0:
                    break
                # Enforce word boundaries around keyword so real identifiers (e.g. `my_nonnull_fn`) stay untouched
                if idx > 0 and (out[idx - 1].isalnum() or out[idx - 1] == "_"):
                    search_from = idx + len(kw)
                    continue
                after_kw = idx + len(kw)
                if after_kw < len(out) and (out[after_kw].isalnum() or out[after_kw] == "_"):
                    search_from = after_kw
                    continue
                rest_idx = after_kw
                while rest_idx < len(out) and out[rest_idx].isspace():
                    rest_idx += 1
                if rest_idx >= len(out) or out[rest_idx] != "(":
                    search_from = after_kw
                    continue
                depth = 0
                end = rest_idx
                for j in range(rest_idx, len(out)):
                    ch = out[j]
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            end = j + 1
                            break
                else:
                    break
                out = out[:idx] + " " + out[end:]
                search_from = idx + 1
        return out

    @classmethod
    def _parse_c_function_header(cls, hdr: str) -> Optional[Tuple[str, str, str]]:
        """Parses a top-level C/C++ header preceding `{` into `(return_type, fn_name, params)` or None.

        Handles GNU/BSD multi-line return types (`static int32_t\\nread_svcb_rdata(...)`),
        multi-line parameter lists, `__attribute__((...))`, trailing qualifiers, and PHP/Zend macros.
        """
        cleaned = cls._strip_attr_annotations(hdr).strip()
        if not cleaned or "(" not in cleaned or ")" not in cleaned:
            return None

        # Strip C++ constructor member-initializer list (`: a(1), b(2)`) outside `::` and parens
        pdepth = 0
        colon_cut = -1
        for idx, ch in enumerate(cleaned):
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth = max(0, pdepth - 1)
            elif pdepth == 0:
                if ch == "=":
                    # Global variable / array / struct initializer (`static tbl[] = {`), never a function
                    return None
                if ch == ":" and (idx == 0 or cleaned[idx - 1] != ":") and (idx + 1 >= len(cleaned) or cleaned[idx + 1] != ":"):
                    colon_cut = idx
                    break
        if colon_cut > 0:
            cleaned = cleaned[:colon_cut].strip()

        # Find the last top-level balanced `(...)` group (the parameter list)
        pdepth = 0
        last_open = -1
        last_close = -1
        cur_open = -1
        for idx, ch in enumerate(cleaned):
            if ch == "(":
                if pdepth == 0:
                    cur_open = idx
                pdepth += 1
            elif ch == ")":
                if pdepth > 0:
                    pdepth -= 1
                    if pdepth == 0 and cur_open >= 0:
                        last_open = cur_open
                        last_close = idx
        if last_open < 0 or last_close < last_open:
            return None

        tail = cleaned[last_close + 1 :].strip()
        if tail and not tail.startswith("->"):
            if not re.match(
                r"^(?:(?:const|volatile|noexcept|override|final|mutable|throw|[A-Z_][A-Z0-9_]{1,32}|__[A-Za-z0-9_]+__)\s*)+$",
                tail,
            ):
                return None

        head = cleaned[:last_open].strip()
        params = " ".join(cleaned[last_open + 1 : last_close].split())
        if not head or re.match(r"^(?:typedef|struct|union|enum|class|namespace|extern\s+\")\b", head) and "*" not in head and " " not in head:
            return None
        if re.match(r"^typedef\b", head):
            return None

        m_name = re.search(r"([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)?)\s*$", head)
        if not m_name:
            return None
        fn_name = m_name.group(1)
        short_name = fn_name.split("::")[-1]
        if short_name in C_CONTROL_KEYWORDS or short_name in _NON_FUNC_MACRO_NAMES:
            return None

        ret_part = head[: m_name.start()].strip()
        if not ret_part:
            # Handle PHP/Zend function-definition macros like `PHP_FUNCTION(ftp_login)`
            if short_name in _WRAPPER_DEF_MACROS and params:
                inner = re.sub(r"\s*,\s*", "::", params).strip()
                if re.match(r"^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)?$", inner):
                    return (short_name, inner, "")
            # Allow C++ out-of-line constructors/destructors (`Foo::Foo(...)` / `Foo::~Foo(...)`)
            if "::" in fn_name:
                return ("", fn_name, params)
            return None

        # Reject stray expressions or malformed preprocessor remnants in return type
        if any(tok in ret_part for tok in (";", ",", "&&", "||", "==", "!=", "?", "{", "}")):
            return None
        # Reject lone control keywords or labels masquerading as return type
        first_tok = ret_part.split()[0]
        if first_tok in {"return", "case", "goto", "else", "if", "for", "while", "switch", "do"}:
            return None

        return (" ".join(ret_part.split()), fn_name, params)

    def _find_matching_brace(self, raw_lines: List[str], clean_lines: List[str], open_idx: int) -> int:
        """Scans forward from `open_idx` to the closing `}` while handling `#if/#else/#endif` brace branches."""
        n = len(clean_lines)
        depth = 0
        local_branch_depths: List[int] = []
        skip_alt_header_depth = 0

        for cur in range(open_idx, n):
            raw = raw_lines[cur]
            lstripped = raw.lstrip()
            if lstripped.startswith("#"):
                if self._IFDEF_RE.match(raw):
                    if skip_alt_header_depth > 0:
                        skip_alt_header_depth += 1
                    else:
                        local_branch_depths.append(depth)
                elif self._ELSE_RE.match(raw):
                    if skip_alt_header_depth == 0:
                        if local_branch_depths:
                            depth = local_branch_depths[-1]
                        elif depth > 0:
                            # `#if` opened BEFORE this function's `{` (alternative function signature header)
                            skip_alt_header_depth = 1
                elif self._ENDIF_RE.match(raw):
                    if skip_alt_header_depth > 0:
                        skip_alt_header_depth -= 1
                    elif local_branch_depths:
                        local_branch_depths.pop()
                continue

            if skip_alt_header_depth > 0:
                continue

            cln = clean_lines[cur]
            depth += cln.count("{") - cln.count("}")
            if cur >= open_idx and depth <= 0:
                return cur
        return n - 1

    def _extract_functions_pass1(self, fpath: str, raw_lines: List[str], clean_lines: List[str]) -> None:
        """Brace-depth-0 backward-header C/C++ function extractor.

        Handles GNU/BSD multi-line return types, arbitrary multi-line parameter lists,
        `#ifdef` brace branches, `extern "C"` blocks, and GCC/Clang attributes without external parsers.
        """
        n = len(clean_lines)
        i = 0
        brace_depth = 0
        last_block_end = -1
        ifdef_stack: List[str] = []
        top_branch_depths: List[int] = []

        while i < n:
            raw = raw_lines[i]
            lstripped = raw.lstrip()
            if lstripped.startswith("#"):
                m_if = self._IFDEF_RE.match(raw)
                if m_if:
                    ifdef_stack.append(m_if.group(1).strip())
                    top_branch_depths.append(brace_depth)
                elif self._ELSE_RE.match(raw):
                    if top_branch_depths:
                        brace_depth = top_branch_depths[-1]
                elif self._ENDIF_RE.match(raw):
                    if ifdef_stack:
                        ifdef_stack.pop()
                    if top_branch_depths:
                        top_branch_depths.pop()
                i += 1
                continue

            cln = clean_lines[i]
            if brace_depth == 0 and "{" in cln:
                open_col = cln.find("{")
                # Collect signature header backward from `(i, open_col)` up to 25 lines, stopping at `;`, `}`, `{`
                parts: List[str] = []
                sig_start_idx = i
                prefix_on_line = cln[:open_col]
                if prefix_on_line.strip():
                    parts.append(prefix_on_line)
                stop_back = False
                for tok_sep in (";", "}", "{"):
                    pos = prefix_on_line.rfind(tok_sep)
                    if pos >= 0:
                        parts = [prefix_on_line[pos + 1 :]]
                        stop_back = True
                        break

                if not stop_back:
                    k = i - 1
                    min_k = max(last_block_end + 1, i - 25)
                    while k >= min_k:
                        r_k = raw_lines[k].lstrip()
                        if r_k.startswith("#"):
                            # Skip `#if/#ifdef/#else/#endif` inside signatures, stop at `#define/#include`
                            if not (self._IFDEF_RE.match(raw_lines[k]) or self._ELSE_RE.match(raw_lines[k]) or self._ENDIF_RE.match(raw_lines[k])):
                                break
                            k -= 1
                            continue
                        c_k = clean_lines[k]
                        # Stop at any statement/block delimiter
                        sep_pos = max(c_k.rfind(";"), c_k.rfind("}"), c_k.rfind("{"))
                        if sep_pos >= 0:
                            tail_k = c_k[sep_pos + 1 :]
                            if tail_k.strip():
                                parts.append(tail_k)
                                sig_start_idx = k
                            break
                        if c_k.strip():
                            parts.append(c_k)
                            sig_start_idx = k
                        k -= 1

                hdr = " ".join(reversed(parts)).strip()

                # Transparent C++ linkage / namespace containers: step inside without skipping!
                if re.match(r'^extern\s+"[^"]*"\s*$', hdr) or re.match(r"^namespace\b", hdr):
                    i += 1
                    continue

                end_idx = self._find_matching_brace(raw_lines, clean_lines, i)
                parsed = self._parse_c_function_header(hdr)
                if parsed is not None:
                    ret_type, fn_name, params = parsed
                    short_name = fn_name.split("::")[-1]
                    finfo = FunctionInfo(
                        name=fn_name,
                        return_type=ret_type,
                        params_raw=params,
                        file_path=fpath,
                        start_line=sig_start_idx + 1,
                        end_line=end_idx + 1,
                        body_start_line=i + 1,
                        has_narrow_int=bool(_NARROW_INT_RE.search(f"{ret_type} {params}")),
                        active_ifdefs=list(ifdef_stack),
                    )
                    self.functions.setdefault(short_name, []).append(finfo)
                    if fn_name != short_name:
                        self.functions.setdefault(fn_name, []).append(finfo)
                    self._functions_by_file.setdefault(fpath, []).append(finfo)

                last_block_end = end_idx
                i = end_idx + 1
                continue

            brace_depth = max(0, brace_depth + cln.count("{") - cln.count("}"))
            i += 1

    def _classify_runtime_primitives(self) -> None:
        """Detects project-specific allocators, deallocators, bailout/longjmp wrappers, and lifecycle cleanup hooks."""
        self.custom_allocators = set(STD_ALLOC_NAMES)
        self.custom_deallocators = set(STD_FREE_NAMES)
        self.bailout_functions = set(NONLOCAL_JUMP_NAMES)

        # Check macros first (e.g. `#define emalloc(sz) _emalloc(sz)` or `#define zend_bailout() longjmp(...)`)
        for mname, mlist in self.macros.items():
            low = mname.lower()
            for m in mlist:
                b_low = m.body.lower()
                if any(j in b_low for j in ("longjmp", "bailout", "abort_request")):
                    self.bailout_functions.add(mname)
                if any(a in low for a in ("alloc", "emalloc", "palloc", "zalloc", "strdup")) and "free" not in low:
                    self.custom_allocators.add(mname)
                if any(d in low for d in ("free", "efree", "pfree", "destroy", "dealloc")):
                    self.custom_deallocators.add(mname)

        # Check function names & bodies
        for fname, flist in self.functions.items():
            low = fname.lower()
            if any(k in low for k in ("alloc", "emalloc", "palloc", "arena_new", "pool_alloc")) and "free" not in low:
                self.custom_allocators.add(fname)
            if any(k in low for k in ("free", "efree", "destroy", "release", "pool_reset", "arena_reset")):
                self.custom_deallocators.add(fname)
            if any(k in low for k in ("shutdown", "rshutdown", "cleanup", "teardown", "request_end", "on_abort", "sweep")):
                self.cleanup_hooks.add(fname)
            if any(k in low for k in ("bailout", "oom_abort", "fatal_jump", "throw_oom")):
                self.bailout_functions.add(fname)

            for fn in flist:
                try:
                    lines = self.reader.get_file_lines(fn.file_path)[fn.start_line - 1 : fn.end_line]
                except SnapshotAccessError:
                    continue
                body_txt = "\n".join(lines)
                if any(j in body_txt for j in NONLOCAL_JUMP_NAMES):
                    if len(lines) <= 45 or any(k in low for k in ("bail", "oom", "alloc", "abort", "error", "jmp")):
                        self.bailout_functions.add(fname)

        # Second hop: any allocator calling a bailout function is an OOM-jumping allocator!
        for fname in list(self.custom_allocators):
            for fn in self.functions.get(fname, []):
                try:
                    lines = self.reader.get_file_lines(fn.file_path)[fn.start_line - 1 : fn.end_line]
                except SnapshotAccessError:
                    continue
                txt = "\n".join(lines)
                if any(re.search(rf"\b{re.escape(bf)}\s*\(", txt) for bf in self.bailout_functions):
                    # Mark clearly via bailout tracking during enrichment
                    pass

    def _enrich_function_body(
        self,
        fn: FunctionInfo,
        raw_lines: List[str],
        clean_lines: List[str],
        global_names: Optional[Set[str]] = None,
    ) -> None:
        if getattr(fn, "_enriched", False):
            return
        setattr(fn, "_enriched", True)  # Avoid double enrichment when registered under both short & qualified names
        gnames = global_names if global_names is not None else set(self.globals.keys())

        for ln in range(fn.start_line, min(len(clean_lines), fn.end_line) + 1):
            cln = clean_lines[ln - 1]
            raw = raw_lines[ln - 1].strip()
            body_start = fn.body_start_line or fn.start_line
            if ln < body_start:
                continue
            if ln == body_start:
                # Skip matching function's own declaration header as a call
                brace_pos = cln.find("{")
                cln_scan = cln[brace_pos + 1 :] if brace_pos >= 0 else ""
            else:
                cln_scan = cln

            if not fn.has_narrow_int and cln_scan and _NARROW_INT_RE.search(cln_scan):
                fn.has_narrow_int = True

            # 1. Function calls (handles nested `sizeof(...)` or inner call arguments cleanly)
            for cm in self._CALL_RE.finditer(cln_scan):
                callee = cm.group(1)
                if callee in C_CONTROL_KEYWORDS:
                    continue
                args_prev = cln_scan[cm.end() :].rsplit(")", 1)[0].strip()[:120]
                fn.calls.append(CallSiteInfo(callee=callee, line=ln, args_preview=args_prev))
                self.callers_map.setdefault(callee, []).append((fn.name, fn.file_path, ln, raw[:180]))

                if callee in self.custom_allocators:
                    fn.alloc_sites.append((ln, callee, raw[:180]))
                if callee in self.custom_deallocators:
                    fn.free_sites.append((ln, callee, raw[:180]))
                if callee in self.bailout_functions:
                    fn.nonlocal_jumps.append((ln, callee, raw[:180]))
                if callee in SETJMP_NAMES:
                    fn.setjmp_sites.append((ln, raw[:180]))
                if callee in MEMWRITE_CALLS or callee.startswith(("simd_store", "_mm_store", "_mm256_store", "_mm512_store", "vst1")):
                    fn.mem_writes.append((ln, callee, raw[:180]))
                if callee in EXTERNAL_INPUT_CALLS:
                    fn.external_input_sites.append((ln, callee, raw[:180]))
                if callee in SIGNAL_REG_CALLS:
                    fn.signal_reg_sites.append((ln, callee, raw[:180]))

            # `goto` tracking
            gm_goto = re.search(r"\bgoto\s+([A-Za-z_]\w*)\s*;", cln_scan)
            if gm_goto:
                fn.nonlocal_jumps.append((ln, f"goto:{gm_goto.group(1)}", raw[:180]))

            # 2. Struct field writes (`obj->field = rhs;`)
            for fwm in self._FIELD_WRITE_RE.finditer(cln_scan):
                fn.field_writes.append((ln, fwm.group(1), fwm.group(2), fwm.group(3).strip()[:120]))

            # 3. Array indexed writes (`buf[i] = ...`), pointer-cursor writes (`*o++ = ...`), and indexed reads
            for iwm in self._INDEX_WRITE_RE.finditer(cln_scan):
                fn.mem_writes.append((ln, "indexed_store", raw[:180]))
            if "*" in cln_scan and "=" in cln_scan and self._PTR_DEREF_WRITE_RE.search(cln_scan):
                fn.mem_writes.append((ln, "ptr_store", raw[:180]))
            if "[" in cln_scan:
                fn.indexed_reads += len(self._INDEX_READ_RE.findall(cln_scan))

            # 4. Global pointer accesses (O(idents_on_line) set intersection instead of O(all_globals) scan)
            if gnames and cln_scan:
                line_idents = set(self._IDENT_RE.findall(cln_scan))
                matched_globals = line_idents & gnames
                if matched_globals:
                    dealloc_on_line = line_idents & self.custom_deallocators
                    for gname in matched_globals:
                        ginfo = self.globals[gname]
                        if re.search(rf"\b{re.escape(gname)}\s*=\s*(?:NULL|nullptr|0)\b", cln_scan):
                            kind = "reset_null"
                        elif re.search(rf"(?<![=!<>])\b{re.escape(gname)}\s*=\s*[^=]", cln_scan):
                            kind = "write_ptr"
                        elif dealloc_on_line and any(
                            re.search(rf"\b{re.escape(df)}\s*\([^)]*\b{re.escape(gname)}\b", cln_scan)
                            for df in dealloc_on_line
                        ):
                            kind = "free"
                        elif re.search(rf"\b{re.escape(gname)}\s*->|\*\s*{re.escape(gname)}\b", cln_scan):
                            kind = "read_deref"
                        else:
                            kind = "reference"
                        ginfo.accesses.append(
                            GlobalStateAccess(
                                file_path=fn.file_path,
                                function_name=fn.name,
                                line=ln,
                                access_kind=kind,
                                preview=raw[:180],
                            )
                        )

    def _mark_address_taken_functions(self, file_raw_clean: List[Tuple[str, List[str], List[str]]]) -> None:
        """Marks functions whose identifier appears as a function pointer / dispatch-table entry."""
        if not self.functions:
            return
        known_names = set(self.functions.keys())
        # Map (file, line) ranges of function signatures so we don't count a function's own definition
        fn_def_lines: Dict[str, Set[int]] = {}
        for flist in self.functions.values():
            for fn in flist:
                s = fn_def_lines.setdefault(fn.file_path, set())
                b = fn.body_start_line or fn.start_line
                for ln in range(fn.start_line, b + 1):
                    s.add(ln)

        taken: Set[str] = set()
        for fpath, _, clean_lines in file_raw_clean:
            def_lns = fn_def_lines.get(fpath, set())
            for idx, cln in enumerate(clean_lines, start=1):
                if idx in def_lns or not cln.strip():
                    continue
                for m in self._IDENT_RE.finditer(cln):
                    ident = m.group(0)
                    if ident not in known_names or ident in taken:
                        continue
                    # Direct call `ident(` is already tracked in `callers_map`; non-call reference means address taken!
                    rest = cln[m.end() :].lstrip()
                    if not rest.startswith("("):
                        taken.add(ident)

        for name in taken:
            for fn in self.functions.get(name, []):
                fn.address_taken = True

    def get_enclosing_function_header(
        self,
        file_path: str,
        start_line: int,
        max_header_lines: int = 18,
    ) -> Optional[Dict[str, Any]]:
        """Returns the signature + top local-variable declarations when `start_line` is mid-function.

        Prevents narrow-type blind spots (e.g. `uint16_t size;` declared 5 lines above a 90-line read window).
        """
        self.ensure_built()
        norm = normalize_rel_path(file_path)
        enclosing: Optional[FunctionInfo] = None
        for fn in self._functions_by_file.get(norm, []):
            if fn.start_line < start_line <= fn.end_line:
                if enclosing is None or (fn.end_line - fn.start_line) < (enclosing.end_line - enclosing.start_line):
                    enclosing = fn
        if enclosing is None:
            return None
        try:
            raw_lines = self.reader.get_file_lines(norm)
        except SnapshotAccessError:
            return None

        body_line = enclosing.body_start_line or enclosing.start_line
        # Include the full signature + up to 12 lines of top-of-function local declarations, strictly before start_line
        hdr_end = min(start_line - 1, body_line + 12, enclosing.start_line + max_header_lines - 1, len(raw_lines))
        if hdr_end < enclosing.start_line:
            return None
        selected = raw_lines[enclosing.start_line - 1 : hdr_end]
        numbered = "\n".join(f"{ln:4d} | {txt}" for ln, txt in enumerate(selected, start=enclosing.start_line))
        return {
            "function": enclosing.name,
            "function_span": f"{enclosing.start_line}-{enclosing.end_line}",
            "header_range": f"{enclosing.start_line}-{hdr_end}",
            "header_content": numbered,
        }

    def get_file_function_map(self, file_path: str, max_entries: int = 45) -> List[Dict[str, Any]]:
        """Returns a compact, line-ordered function directory for a file so BUILDER never misses hidden regions."""
        self.ensure_built()
        norm = normalize_rel_path(file_path)
        fns = sorted(self._functions_by_file.get(norm, []), key=lambda f: f.start_line)
        return [
            {
                "name": fn.name,
                "lines": f"{fn.start_line}-{fn.end_line}",
                "span": max(1, fn.end_line - fn.start_line + 1),
                "mem_writes": len(fn.mem_writes),
                "indexed_reads": fn.indexed_reads,
                "narrow_int": fn.has_narrow_int,
                "callback": fn.address_taken,
            }
            for fn in fns[:max_entries]
        ]

    # ========================================================================
    # Agent Query Methods (Compact, Bounded Responses)
    # ========================================================================

    def find_symbol(self, symbol: str, path_prefix: str = "") -> Dict[str, Any]:
        self.ensure_built()
        prefix = normalize_rel_path(path_prefix) if path_prefix else ""
        short = symbol.split("::")[-1].strip()
        matches: List[Dict[str, Any]] = []

        for fn in self.functions.get(symbol, []) or self.functions.get(short, []):
            if prefix and not fn.file_path.startswith(prefix):
                continue
            matches.append(
                {
                    "kind": "function",
                    "symbol": fn.name,
                    "signature": f"{fn.return_type} {fn.name}({fn.params_raw})",
                    "file_path": fn.file_path,
                    "start_line": fn.start_line,
                    "end_line": fn.end_line,
                    "ifdefs": fn.active_ifdefs,
                }
            )

        if short in self.types:
            t = self.types[short]
            if not prefix or t.file_path.startswith(prefix):
                matches.append(
                    {
                        "kind": t.kind,
                        "symbol": t.name,
                        "file_path": t.file_path,
                        "start_line": t.start_line,
                        "end_line": t.end_line,
                        "field_count": len(t.fields),
                    }
                )

        if short in self.globals:
            g = self.globals[short]
            if not prefix or g.file_path.startswith(prefix):
                matches.append(
                    {
                        "kind": "global_pointer",
                        "symbol": g.name,
                        "type": g.raw_type,
                        "file_path": g.file_path,
                        "start_line": g.line,
                        "end_line": g.line,
                    }
                )

        for m in self.macros.get(short, []):
            if prefix and not m.file_path.startswith(prefix):
                continue
            matches.append(
                {
                    "kind": "macro",
                    "symbol": m.name,
                    "definition": f"#define {m.name}{m.params} {m.body}",
                    "file_path": m.file_path,
                    "start_line": m.line,
                    "end_line": m.line,
                }
            )

        return {"symbol": symbol, "matches": matches[:20]}

    def inspect_type(self, type_name: str) -> Dict[str, Any]:
        self.ensure_built()
        clean = type_name.replace("struct ", "").replace("union ", "").strip("* ").strip()
        t = self.types.get(clean)
        if not t:
            return {"type_name": type_name, "found": False, "hint": "Use snapshot_search_text if typedef is macro-generated."}
        return {
            "type_name": t.name,
            "found": True,
            "kind": t.kind,
            "file_path": t.file_path,
            "start_line": t.start_line,
            "end_line": t.end_line,
            "fields": [
                {
                    "name": f.name,
                    "type": f.raw_type,
                    "line": f.line,
                    "is_pointer": f.is_pointer,
                    "array_bound": f.array_bound,
                }
                for f in t.fields[:40]
            ],
        }

    def find_callers(self, symbol: str, max_hits: int = 25) -> Dict[str, Any]:
        self.ensure_built()
        short = symbol.split("::")[-1].strip()
        hits = self.callers_map.get(short, [])
        return {
            "symbol": symbol,
            "total_callers": len(hits),
            "callers": [
                {"caller_function": c[0], "file_path": c[1], "line": c[2], "preview": c[3]}
                for c in hits[:max_hits]
            ],
        }

    def find_callees(self, symbol: str) -> Dict[str, Any]:
        self.ensure_built()
        short = symbol.split("::")[-1].strip()
        fns = self.functions.get(symbol, []) or self.functions.get(short, [])
        if not fns:
            return {"symbol": symbol, "found": False, "callees": []}
        fn = fns[0]
        return {
            "symbol": fn.name,
            "found": True,
            "file_path": fn.file_path,
            "span": f"{fn.start_line}-{fn.end_line}",
            "callees": [{"callee": c.callee, "line": c.line, "args": c.args_preview} for c in fn.calls[:35]],
            "alloc_sites": [{"line": a[0], "fn": a[1], "preview": a[2]} for a in fn.alloc_sites],
            "free_sites": [{"line": d[0], "fn": d[1], "preview": d[2]} for d in fn.free_sites],
            "nonlocal_jumps": [{"line": j[0], "jump": j[1], "preview": j[2]} for j in fn.nonlocal_jumps],
        }

    def track_global_or_field(self, identifier: str, max_hits: int = 25) -> Dict[str, Any]:
        """Tracks all writes, NULL resets, frees, and dereferences of a global pointer or `->field`."""
        self.ensure_built()
        ident = identifier.lstrip(".->").strip()
        if ident in self.globals:
            g = self.globals[ident]
            return {
                "target": ident,
                "kind": "global_pointer",
                "declared_at": f"{g.file_path}:{g.line} ({g.raw_type})",
                "access_summary": {
                    "writes": sum(1 for a in g.accesses if a.access_kind == "write_ptr"),
                    "null_resets": sum(1 for a in g.accesses if a.access_kind == "reset_null"),
                    "frees": sum(1 for a in g.accesses if a.access_kind == "free"),
                    "derefs": sum(1 for a in g.accesses if a.access_kind == "read_deref"),
                },
                "accesses": [
                    {
                        "kind": a.access_kind,
                        "function": a.function_name,
                        "file_path": a.file_path,
                        "line": a.line,
                        "preview": a.preview,
                    }
                    for a in g.accesses[:max_hits]
                ],
            }

        # Otherwise track struct field accesses (`->ident` or `.ident`) across C files
        pat = re.compile(rf"\b([A-Za-z_]\w*)\s*(?:->|\.)\s*{re.escape(ident)}\b")
        accesses: List[Dict[str, Any]] = []
        for fn_list in self.functions.values():
            for fn in fn_list:
                try:
                    raw_lines = self.reader.get_file_lines(fn.file_path)
                except SnapshotAccessError:
                    continue
                for ln in range(fn.start_line, min(len(raw_lines), fn.end_line) + 1):
                    line_txt = raw_lines[ln - 1]
                    if ident in line_txt and pat.search(line_txt):
                        stripped = line_txt.strip()
                        if re.search(rf"(?:->|\.)\s*{re.escape(ident)}\s*=\s*(?:NULL|nullptr|0)\b", stripped):
                            ak = "reset_null"
                        elif re.search(rf"(?:->|\.)\s*{re.escape(ident)}\s*=\s*[^=]", stripped):
                            ak = "field_write"
                        else:
                            ak = "field_read"
                        accesses.append(
                            {
                                "kind": ak,
                                "function": fn.name,
                                "file_path": fn.file_path,
                                "line": ln,
                                "preview": stripped[:180],
                            }
                        )
                        if len(accesses) >= max_hits:
                            break
                if len(accesses) >= max_hits:
                    break
            if len(accesses) >= max_hits:
                break
        return {"target": ident, "kind": "struct_field", "accesses": accesses}

    def build_subsystem_partition(self) -> List[Dict[str, Any]]:
        """Partitions all C/C++ implementation files into attack-surface-ranked subsystem modules.

        General across any C/C++ codebase:
        - Uses callgraph reachability (up to 3 hops) from external I/O calls (`recv*`/`read`/`SSL_read`...),
          buffer+length parser signatures, memory-write density, and alloc/free/nonlocal-jump density.
        - Ranks external/untrusted input parsers ahead of internal state cores and startup/config code.
        """
        self.ensure_built()
        # Deduplicate FunctionInfo objects (registered under both short and qualified names)
        all_fns: List[FunctionInfo] = []
        seen_ids: Set[int] = set()
        for flist in self.functions.values():
            for fn in flist:
                if id(fn) not in seen_ids:
                    seen_ids.add(id(fn))
                    all_fns.append(fn)

        # Build callee map for 3-hop forward BFS from external input readers
        fn_by_name: Dict[str, List[FunctionInfo]] = {}
        for fn in all_fns:
            fn_by_name.setdefault(fn.name, []).append(fn)

        ext_dist: Dict[str, int] = {}
        frontier: List[str] = []
        for fn in all_fns:
            if fn.external_input_sites:
                if fn.name not in ext_dist:
                    ext_dist[fn.name] = 0
                    frontier.append(fn.name)
        for depth in (1, 2, 3):
            next_frontier: List[str] = []
            for caller_name in frontier:
                for caller_fn in fn_by_name.get(caller_name, []):
                    for cs in caller_fn.calls:
                        callee = cs.callee
                        if callee in fn_by_name and callee not in ext_dist:
                            ext_dist[callee] = depth
                            next_frontier.append(callee)
            frontier = next_frontier
            if not frontier:
                break

        # Group functions by implementation file (.c/.cc/.cpp/.cxx), PLUS substantial header-only
        # parser/inline-implementation headers (>= 2 functions totaling >= 60 lines, e.g. simdzone `src/generic/*.h`).
        by_file_all: Dict[str, List[FunctionInfo]] = {}
        for fn in all_fns:
            by_file_all.setdefault(fn.file_path, []).append(fn)

        by_file: Dict[str, List[FunctionInfo]] = {}
        for fpath, fns in by_file_all.items():
            ext = posixpath.splitext(fpath)[1].lower()
            if ext in C_IMPL_EXTENSIONS:
                by_file[fpath] = fns
            elif ext in C_EXTENSIONS:
                body_lines = sum(max(1, fn.end_line - fn.start_line + 1) for fn in fns)
                if len(fns) >= 2 and body_lines >= 60:
                    by_file[fpath] = fns

        modules: List[Dict[str, Any]] = []
        for fpath, fns in by_file.items():
            if not fns:
                continue
            is_non_prod = is_non_production_path(fpath)
            is_config_like = bool(_CONFIG_PATH_HINT_RE.search(posixpath.splitext(fpath)[0]))

            fn_scores: List[Tuple[float, FunctionInfo, bool, bool]] = []
            ext_reach_cnt = 0
            parser_cnt = 0
            total_mem_writes = 0
            total_indexed_reads = 0
            total_alloc_free = 0
            total_nonlocal = 0

            for fn in fns:
                short_lower = fn.name.split("::")[-1].lower()
                is_boilerplate = short_lower in _BOILERPLATE_FN_NAMES
                is_ext = fn.name in ext_dist
                has_ptr_param = "*" in fn.params_raw
                has_len_param = bool(_BUF_LEN_PARAM_RE.search(fn.params_raw))
                has_parser_name = bool(_PARSER_NAME_HINT_RE.search(short_lower))
                span = max(1, fn.end_line - fn.start_line + 1)
                is_parser = (not is_boilerplate) and (
                    (has_ptr_param and has_len_param and (len(fn.mem_writes) >= 1 or fn.indexed_reads >= 2 or span >= 20))
                    or (has_ptr_param and (fn.address_taken or has_parser_name) and (len(fn.mem_writes) >= 1 or fn.indexed_reads >= 2) and span >= 15)
                )
                if is_ext and not is_boilerplate:
                    ext_reach_cnt += 1
                if is_parser:
                    parser_cnt += 1
                mw = len(fn.mem_writes)
                ir = fn.indexed_reads
                af = len(fn.alloc_sites) + len(fn.free_sites)
                nl = len(fn.setjmp_sites) + sum(1 for _, k, _ in fn.nonlocal_jumps if not k.startswith("goto:"))
                total_mem_writes += mw
                total_indexed_reads += ir
                total_alloc_free += af
                total_nonlocal += nl

                fscore = (
                    (28.0 if is_ext else 0.0)
                    + (18.0 if is_parser else 0.0)
                    + (8.0 if fn.address_taken else 0.0)
                    + (6.0 if (fn.has_narrow_int and (mw > 0 or af > 0 or ir >= 2)) else 0.0)
                    + min(24.0, mw * 2.5)
                    + min(14.0, ir * 1.5)
                    + min(16.0, af * 2.5)
                    + min(12.0, nl * 6.0)
                    + min(10.0, span / 25.0)
                )
                if is_boilerplate:
                    fscore *= 0.15
                fn_scores.append((fscore, fn, is_ext, is_parser))

            fn_scores.sort(key=lambda item: item[0], reverse=True)
            # Deduplicate function names (e.g., `#ifdef`-duplicated `crc32c_init`)
            top_syms: List[str] = []
            seen_sym_names: Set[str] = set()
            for _, fn, _, _ in fn_scores:
                if fn.name not in seen_sym_names:
                    seen_sym_names.add(fn.name)
                    top_syms.append(fn.name)
                if len(top_syms) >= 6:
                    break

            # Compact per-file non-trivial function list for multi-cluster coverage slicing
            ranked_fn_catalog: List[Dict[str, Any]] = []
            seen_cat_names: Set[str] = set()
            for fscore, fn, is_ext, is_parser in fn_scores:
                if fn.name in seen_cat_names or fn.name.split("::")[-1].lower() in _BOILERPLATE_FN_NAMES:
                    continue
                span = max(1, fn.end_line - fn.start_line + 1)
                if span < 12:
                    continue
                seen_cat_names.add(fn.name)
                ranked_fn_catalog.append(
                    {
                        "name": fn.name,
                        "start_line": fn.start_line,
                        "end_line": fn.end_line,
                        "span": span,
                        "score": round(fscore, 1),
                    }
                )

            # Identify heavy parser/handler functions (>= 120 lines with active memory writes/reads or rich call flow)
            # NEVER isolate test/non-production files or boilerplate functions like `main()` / `usage()`.
            heavy_fns: List[Dict[str, Any]] = []
            if not is_non_prod:
                seen_heavy: Set[str] = set()
                for fscore, fn, is_ext, is_parser in fn_scores:
                    if fn.name in seen_heavy or fn.name.split("::")[-1].lower() in _BOILERPLATE_FN_NAMES:
                        continue
                    span = max(1, fn.end_line - fn.start_line + 1)
                    if span >= 120 and (is_ext or is_parser) and (len(fn.mem_writes) >= 2 or fn.indexed_reads >= 4 or len(fn.calls) >= 8):
                        seen_heavy.add(fn.name)
                        heavy_fns.append(
                            {
                                "name": fn.name,
                                "file_path": fn.file_path,
                                "start_line": fn.start_line,
                                "end_line": fn.end_line,
                                "span": span,
                                "mem_writes": len(fn.mem_writes),
                                "is_ext": is_ext,
                                "is_parser": is_parser,
                                "score": round(fscore, 1),
                            }
                        )

            # Classify surface tier & compute priority score (higher = audited first).
            if is_non_prod:
                tier = "non_production_or_test"
                priority = 20
            elif not is_config_like and (
                (parser_cnt >= 2 and (total_mem_writes >= 4 or total_indexed_reads >= 8))
                or (ext_reach_cnt > 0 and (parser_cnt >= 1 or total_mem_writes >= 8))
            ):
                tier = "remote_or_external_parser"
                raw_score = (
                    76
                    + min(10, parser_cnt * 2)
                    + min(8, (total_mem_writes + total_indexed_reads // 2) // 4)
                    + min(5, 2 + (ext_reach_cnt // 4) if ext_reach_cnt > 0 else 0)
                )
                priority = max(50, min(99, int(raw_score)))
            elif total_alloc_free >= 2 or total_mem_writes >= 4 or total_indexed_reads >= 10 or total_nonlocal > 0 or ext_reach_cnt > 0:
                tier = "state_or_memory_core"
                base = 66 if not is_config_like else 60
                raw_score = (
                    base
                    + min(6, total_alloc_free)
                    + min(6, total_mem_writes // 5)
                    + min(4, total_nonlocal * 2)
                    + min(3, ext_reach_cnt // 5)
                )
                priority = max(50, min(99, int(raw_score)))
            else:
                tier = "auxiliary_or_config"
                raw_score = 50 + min(10, len(fns) // 3 + total_mem_writes)
                priority = max(50, min(99, int(raw_score)))

            subsystem = posixpath.splitext(posixpath.basename(fpath))[0]
            modules.append(
                {
                    "file_path": fpath,
                    "subsystem": subsystem,
                    "surface_tier": tier,
                    "priority_score": priority,
                    "function_count": len(fns),
                    "external_reachable_fns": ext_reach_cnt,
                    "buffer_parser_fns": parser_cnt,
                    "mem_write_sites": total_mem_writes,
                    "indexed_read_sites": total_indexed_reads,
                    "alloc_free_sites": total_alloc_free,
                    "top_symbols": top_syms,
                    "heavy_functions": heavy_fns[:3],
                    "ranked_functions": ranked_fn_catalog[:40],
                }
            )

        # Caller-tier promotion: if a production decoder/parser module (e.g. `base64.h`, `text.h`) is directly
        # called by an already-classified `remote_or_external_parser` module, promote it out of `auxiliary_or_config`
        # so core protocol sub-decoders are never skipped by systematic attack-surface backfill.
        remote_files = {m["file_path"] for m in modules if m["surface_tier"] == "remote_or_external_parser"}
        if remote_files:
            for mod in modules:
                if mod["surface_tier"] not in {"auxiliary_or_config", "state_or_memory_core"}:
                    continue
                fpath = mod["file_path"]
                if is_non_production_path(fpath) or bool(_CONFIG_PATH_HINT_RE.search(posixpath.splitext(fpath)[0])):
                    continue
                if mod["buffer_parser_fns"] <= 0 and mod["mem_write_sites"] <= 0:
                    continue
                called_from_remote = False
                for fn in by_file.get(fpath, []):
                    short_low = fn.name.split("::")[-1].lower()
                    if short_low in _BOILERPLATE_FN_NAMES or ("_" not in short_low and len(short_low) < 7):
                        continue
                    for _, c_file, _, _ in self.callers_map.get(fn.name, []):
                        if c_file != fpath and c_file in remote_files:
                            called_from_remote = True
                            break
                    if called_from_remote:
                        break
                if called_from_remote:
                    mod["surface_tier"] = "remote_or_external_parser"
                    mod["priority_score"] = max(78, min(92, int(mod["priority_score"]) + 24))

        modules.sort(key=lambda m: (m["priority_score"], m["mem_write_sites"], m["function_count"]), reverse=True)
        return modules

    def summarize_runtime_signals(self) -> Dict[str, Any]:
        """Compact structural digest given to SCOUT so it can immediately inspect runtime axiom locations
        AND see the repository's full attack-surface module map."""
        self.ensure_built()
        oom_jumping_allocs: List[str] = []
        for aname in sorted(self.custom_allocators - STD_ALLOC_NAMES):
            for fn in self.functions.get(aname, []):
                if any(c.callee in self.bailout_functions for c in fn.calls) or fn.nonlocal_jumps:
                    oom_jumping_allocs.append(f"{aname} ({fn.file_path}:{fn.start_line})")

        setjmp_anchors: List[str] = []
        signal_anchors: List[str] = []
        for flist in self.functions.values():
            for fn in flist:
                for ln, prev in fn.setjmp_sites:
                    anchor = f"{fn.name} @ {fn.file_path}:{ln}"
                    if anchor not in setjmp_anchors:
                        setjmp_anchors.append(anchor)
                for ln, callee, prev in fn.signal_reg_sites:
                    anchor = f"{fn.name} @ {fn.file_path}:{ln} ({prev[:90]})"
                    if anchor not in signal_anchors:
                        signal_anchors.append(anchor)

        globals_digest = []
        for gname, g in sorted(self.globals.items()):
            writes = [a for a in g.accesses if a.access_kind == "write_ptr"]
            resets = [a for a in g.accesses if a.access_kind == "reset_null"]
            derefs = [a for a in g.accesses if a.access_kind == "read_deref"]
            if writes or derefs:
                globals_digest.append(
                    {
                        "name": gname,
                        "type": g.raw_type,
                        "declared": f"{g.file_path}:{g.line}",
                        "writes": len(writes),
                        "null_resets": len(resets),
                        "derefs": len(derefs),
                    }
                )

        partition = self.build_subsystem_partition()
        prod_partition = [m for m in partition if m["surface_tier"] != "non_production_or_test"]
        digest_source = prod_partition or partition
        attack_surface_digest = [
            {
                "file": m["file_path"],
                "tier": m["surface_tier"],
                "score": m["priority_score"],
                "ext_fns": m["external_reachable_fns"],
                "parsers": m["buffer_parser_fns"],
                "mem_writes": m["mem_write_sites"],
                "top_symbols": m["top_symbols"][:5],
            }
            for m in digest_source[:20]
        ]

        return {
            "c_file_count": len(self.c_files),
            "impl_file_count": len(partition),
            "struct_count": len({id(t) for t in self.types.values()}),
            "function_count": sum(len(v) for v in self.functions.values()),
            "custom_allocators": sorted(self.custom_allocators - STD_ALLOC_NAMES)[:15],
            "oom_jumping_allocators": oom_jumping_allocs[:10],
            "bailout_functions": sorted(self.bailout_functions - NONLOCAL_JUMP_NAMES)[:10],
            "setjmp_anchors": setjmp_anchors[:10],
            "signal_handlers": signal_anchors[:10],
            "cleanup_hooks": sorted(self.cleanup_hooks)[:12],
            "mutable_global_pointers": globals_digest[:12],
            "attack_surface_modules": attack_surface_digest,
        }
