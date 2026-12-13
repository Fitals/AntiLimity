"""Hardened Lexer-Aware Multi-Line Outliner & Symbol Extractor for AntiLimity v0.1.4 (ACE).

Zero external dependencies (Python 3.10-3.14 stdlib only).
Handles 15+ languages with full structural parity and all 7 language traps:
  1. Rust lifetimes ('a, 'static, '_) vs char literals ('x', '\\'', '\\u{...}') & nested /* /* */ */
  2. C++14+ numeric digit separators (1'000'000, 0xDEAD'BEEF) lexed BEFORE char literals
  3. C++20 ctor member brace-init (Foo() : a{1}, b{2} { ... }) & expression brace-init
  4. C++ raw strings ([u8|u|U|L]?R"d(...)d"), Rust raw strings (r#"..."#), multiline #define\\
  5. JS/TS regex literals (/foo}/g) and nested template literals (`${ {a: `b ${1}`} }`)
  6. Java/Kotlin annotations with brace arrays (@Anno(arr={"a"})), records, qualified return types
  7. GLSL layout(...) uniform/buffer/in/out blocks & WGSL fn/struct blocks
  + Python ast.parse with decorator start_line inclusion (min(lineno, decorators))
  + Go type struct/interface & receiver methods, Lua block-depth tracking, C/C++ header prototypes
  + Per-symbol normalized SHA-256 (`body_sha256`) alongside SHA-1 (`body_sha1`)
  + Explicit brace_balanced diagnostic so callers are never misled on #ifdef-split files.
"""

from __future__ import annotations

import ast
import bisect
import hashlib
import os
import re
from dataclasses import dataclass
from typing import Optional, Sequence

ACE_OUTLINER_VERSION = "0.1.4"

BRACE_LANG_EXTS: dict[str, str] = {
    ".c": "c",
    ".h": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".inl": "cpp",
    ".cs": "csharp",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rs": "rust",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".mts": "ts",
    ".cts": "ts",
    ".tsx": "ts",
    ".go": "go",
    ".glsl": "glsl",
    ".vsh": "glsl",
    ".fsh": "glsl",
    ".vert": "glsl",
    ".frag": "glsl",
    ".comp": "glsl",
    ".geom": "glsl",
    ".tesc": "glsl",
    ".tese": "glsl",
    ".rgen": "glsl",
    ".rchit": "glsl",
    ".rmiss": "glsl",
    ".rahit": "glsl",
    ".hlsl": "glsl",
    ".fx": "glsl",
    ".wgsl": "wgsl",
}

_CPP_HEADER_EXTS: frozenset[str] = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})

_REGEX_PREV_KEYWORDS = frozenset({
    "return", "case", "throw", "yield", "await", "typeof", "void",
    "delete", "in", "of", "instanceof", "new", "else", "do",
})

_REGEX_PREV_CHARS = frozenset("([{:;,=!&|^~?+-*%<>")

_CONTROL_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "catch", "try", "finally",
    "do", "match", "loop", "defer", "select", "synchronized",
    "using", "lock", "fixed", "checked", "unchecked", "with", "when",
    "elif", "except", "static_assert",
})

_CONTAINER_KINDS = (
    ("namespace", re.compile(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_:]*)?")),
    ("enum", re.compile(r"\benum\s+(?:class\s+|struct\s+)?(?:\[\[[^\]]*\]\]\s+)*([A-Za-z_][A-Za-z0-9_:]*)?")),
    ("interface", re.compile(r"\binterface\s+([A-Za-z_][A-Za-z0-9_]*)")),
    ("trait", re.compile(r"\btrait\s+([A-Za-z_][A-Za-z0-9_]*)")),
    ("impl", re.compile(r"\bimpl\b")),
    ("record", re.compile(r"\brecord\s+([A-Za-z_][A-Za-z0-9_]*)")),
    ("class", re.compile(r"\bclass\s+(?:final\s+|sealed\s+|alignas\([^)]*\)\s+|__declspec\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_:]*)")),
    ("struct", re.compile(r"\bstruct\s+(?:final\s+|alignas\([^)]*\)\s+|__declspec\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_:]*)")),
    ("union", re.compile(r"\bunion\s+([A-Za-z_][A-Za-z0-9_:]*)?")),
)


@dataclass
class SymbolItem:
    kind: str
    name: str
    qualname: str
    signature: str
    start_line: int
    end_line: int
    depth: int = 0
    body_sha1: str = ""
    body_sha256: str = ""


@dataclass
class OutlineResult:
    lang: str
    total_lines: int
    total_bytes: int
    brace_balanced: Optional[bool]
    warning: str
    symbols: list[SymbolItem]


def detect_language(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in (".py", ".pyw", ".pyi"):
        return "python"
    if ext in BRACE_LANG_EXTS:
        return BRACE_LANG_EXTS[ext]
    if ext in (".ps1", ".psm1", ".psd1"):
        return "powershell"
    if ext in (".sh", ".bash", ".zsh"):
        return "shell"
    if ext in (".md", ".markdown"):
        return "markdown"
    if ext in (".json", ".jsonc"):
        return "json"
    if ext in (".yaml", ".yml", ".toml", ".ini", ".cfg"):
        return "config"
    if ext in (".lua",):
        return "lua"
    return "text"


def _build_line_starts(text: str) -> list[int]:
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _offset_to_line(line_starts: list[int], offset: int) -> int:
    return bisect.bisect_right(line_starts, offset)


def _blank_preserve_newlines(segment: str) -> str:
    if "\n" not in segment:
        return " " * len(segment)
    return "".join("\n" if ch == "\n" else " " for ch in segment)


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_" or ch == "$"


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_" or ch == "$"


def _match_rust_char_literal(text: str, i: int) -> int:
    """If text[i:] starts a valid Rust char literal ('x', '\\n', '\\x7f', '\\u{...}'), return end index else -1."""
    n = len(text)
    if i >= n or text[i] != "'":
        return -1
    if i + 2 < n and text[i + 1] != "\\" and text[i + 1] not in ("\n", "\r", "'") and text[i + 2] == "'":
        return i + 3
    if i + 2 < n and text[i + 1] == "\\":
        esc = text[i + 2]
        if esc in ("n", "r", "t", "\\", "0", "'", '"') and i + 3 < n and text[i + 3] == "'":
            return i + 4
        if esc == "x" and i + 5 < n and text[i + 5] == "'":
            return i + 6
        if esc == "u" and i + 3 < n and text[i + 3] == "{":
            close_b = text.find("}", i + 4, min(n, i + 16))
            if close_b != -1 and close_b + 1 < n and text[close_b + 1] == "'":
                return close_b + 2
    return -1


def mask_brace_language(text: str, lang: str) -> str:
    """Mask comments, strings, raw strings, regexes, preprocessor lines, and template text.

    Preserves exact byte/char indices and every '\\n' 1:1.
    JS/TS template expression '${...}' delimiters are replaced with spaces so inner '{...}'
    do not pollute declaration scanning while brace matching remains balanced.
    """
    n = len(text)
    out: list[str] = []
    i = 0
    at_line_start = True
    is_cpp_like = lang in ("c", "cpp", "glsl")
    is_rust = lang == "rust"
    is_js_ts = lang in ("js", "ts")
    is_csharp = lang == "csharp"
    is_java = lang in ("java", "kotlin")

    # For JS/TS regex disambiguation & nested template literals
    last_tok_kind = "delim"  # "delim" | "ident" | "num" | "close" | "kw"
    last_ident = ""
    # Stack of brace depths for active JS/TS `${...}` template expressions
    tmpl_brace_stack: list[int] = []
    tmpl_mode = False
    brace_depth = 0

    while i < n:
        ch = text[i]

        # Inside JS/TS template literal text
        if tmpl_mode:
            if ch == "\\" and i + 1 < n:
                out.append(_blank_preserve_newlines(text[i:i + 2]))
                i += 2
                continue
            if ch == "`":
                out.append(" ")
                tmpl_mode = False
                last_tok_kind = "close"
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                out.append("  ")
                tmpl_brace_stack.append(brace_depth)
                brace_depth += 1
                tmpl_mode = False
                last_tok_kind = "delim"
                i += 2
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue

        # Track line start (ignoring horizontal whitespace)
        if ch == "\n":
            out.append("\n")
            at_line_start = True
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            out.append(ch if ch != "\r" else " ")
            i += 1
            continue

        # C/C++/GLSL preprocessor directive (supports multiline '\', respects string literals and // comments!)
        if is_cpp_like and at_line_start and ch == "#":
            j = i
            in_pp_str = ""
            while j < n:
                pc = text[j]
                if in_pp_str:
                    if pc == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if pc == in_pp_str:
                        in_pp_str = ""
                    elif pc == "\n":
                        in_pp_str = ""
                        break
                    j += 1
                    continue
                if pc in ('"', "'"):
                    in_pp_str = pc
                    j += 1
                    continue
                if pc == "/" and j + 1 < n and text[j + 1] == "/":
                    nl = text.find("\n", j + 2)
                    j = nl if nl != -1 else n
                    continue
                if pc == "/" and j + 1 < n and text[j + 1] == "*":
                    end_c = text.find("*/", j + 2)
                    j = (end_c + 2) if end_c != -1 else n
                    continue
                if pc == "\n":
                    # Check backslash continuation ignoring trailing \r
                    k = j - 1
                    if k >= i and text[k] == "\r":
                        k -= 1
                    if k >= i and text[k] == "\\":
                        j += 1
                        continue
                    break
                j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            i = j
            continue

        at_line_start = False

        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            j = nl if nl != -1 else n
            out.append(" " * (j - i))
            i = j
            continue

        # Block comment /* ... */ (nested in Rust!)
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = i + 2
            depth_c = 1
            while j < n and depth_c > 0:
                if is_rust and text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth_c += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth_c -= 1
                    j += 2
                else:
                    j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            i = j
            continue

        # JS/TS regex literal /.../flags (exclude JSX/TSX closing tags '</tag>' and '</>'!)
        if is_js_ts and ch == "/" and last_tok_kind in ("delim", "kw") and not (i > 0 and text[i - 1] == "<"):
            j = i + 1
            in_class = False
            closed = False
            while j < n:
                rc = text[j]
                if rc == "\n" or rc == "\r":
                    break
                if rc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if rc == "[":
                    in_class = True
                    j += 1
                    continue
                if rc == "]":
                    in_class = False
                    j += 1
                    continue
                if rc == "/" and not in_class:
                    j += 1
                    while j < n and text[j].isalpha():
                        j += 1
                    closed = True
                    break
                j += 1
            if closed:
                out.append(" " * (j - i))
                last_tok_kind = "close"
                i = j
                continue

        # C++ raw string literals: [u8|u|U|L]?R"delim(...)delim"
        if is_cpp_like and ch in ("R", "L", "u", "U"):
            m_raw = None
            if ch == "R" and i + 1 < n and text[i + 1] == '"':
                r_pos = i
            elif ch == "u" and text[i:i + 4] == 'u8R"':
                r_pos = i + 2
            elif ch in ("L", "u", "U") and text[i + 1:i + 3] == 'R"':
                r_pos = i + 1
            else:
                r_pos = -1
            if r_pos != -1 and (i == 0 or not _is_ident_char(text[i - 1])):
                lparen = text.find("(", r_pos + 2, min(n, r_pos + 24))
                if lparen != -1:
                    delim = text[r_pos + 2:lparen]
                    if not any(c in delim for c in (" ", "\t", "\n", "\r", "\\", ")")):
                        end_marker = ")" + delim + '"'
                        end_pos = text.find(end_marker, lparen + 1)
                        j = (end_pos + len(end_marker)) if end_pos != -1 else n
                        out.append(_blank_preserve_newlines(text[i:j]))
                        last_tok_kind = "close"
                        i = j
                        continue

        # Rust raw string literals: b?r(#*)"..."\1
        if is_rust and ch in ("r", "b") and (i == 0 or not _is_ident_char(text[i - 1])):
            r_idx = i + 1 if (ch == "b" and i + 1 < n and text[i + 1] == "r") else (i if ch == "r" else -1)
            if r_idx != -1:
                k = r_idx + 1
                while k < n and text[k] == "#":
                    k += 1
                if k < n and text[k] == '"':
                    hashes = k - (r_idx + 1)
                    end_marker = '"' + ("#" * hashes)
                    end_pos = text.find(end_marker, k + 1)
                    j = (end_pos + len(end_marker)) if end_pos != -1 else n
                    out.append(_blank_preserve_newlines(text[i:j]))
                    last_tok_kind = "close"
                    i = j
                    continue

        # C# verbatim string @"..." (handles "" escaping)
        if is_csharp and ch == "@" and i + 1 < n and text[i + 1] == '"':
            j = i + 2
            while j < n:
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            last_tok_kind = "close"
            i = j
            continue

        # Java / C# triple-quoted text block """..."""
        if (is_java or is_csharp) and text[i:i + 3] == '"""':
            j = i + 3
            while j < n:
                if text[j] == "\\" and is_java and j + 1 < n:
                    j += 2
                    continue
                if text[j:j + 3] == '"""':
                    j += 3
                    break
                j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            last_tok_kind = "close"
            i = j
            continue

        # JS/TS template literal start `
        if is_js_ts and ch == "`":
            out.append(" ")
            tmpl_mode = True
            i += 1
            continue

        # Go raw string literal `...`
        if lang == "go" and ch == "`":
            end_pos = text.find("`", i + 1)
            j = (end_pos + 1) if end_pos != -1 else n
            out.append(_blank_preserve_newlines(text[i:j]))
            last_tok_kind = "close"
            i = j
            continue

        # Double-quoted string literal "..."
        if ch == '"':
            j = i + 1
            while j < n:
                sc = text[j]
                if sc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sc == '"':
                    j += 1
                    break
                if sc == "\n":
                    break
                j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            last_tok_kind = "close"
            i = j
            continue

        # Trap #2: Numeric literals (C++14+ digit separators 1'000'000, 0xDEAD'BEEF) BEFORE single quote!
        if ch.isdigit() and (i == 0 or not _is_ident_char(text[i - 1])):
            j = i + 1
            while j < n:
                nc = text[j]
                if nc.isalnum() or nc == "_" or (nc == "'" and is_cpp_like and j + 1 < n and text[j + 1].isalnum()):
                    j += 1
                elif nc == "." and j + 1 < n and text[j + 1].isdigit():
                    j += 1
                else:
                    break
            out.append(text[i:j])
            last_tok_kind = "num"
            i = j
            continue

        # Trap #1: Single quote — Rust lifetimes ('a, 'static, '_) vs char literals
        if ch == "'":
            if is_rust:
                end_char = _match_rust_char_literal(text, i)
                if end_char != -1:
                    out.append(" " * (end_char - i))
                    last_tok_kind = "close"
                    i = end_char
                    continue
                # Rust lifetime token: keep as code!
                j = i + 1
                while j < n and _is_ident_char(text[j]):
                    j += 1
                out.append(text[i:j])
                last_tok_kind = "ident"
                i = j
                continue
            # Non-Rust single-quoted string/char literal
            j = i + 1
            while j < n:
                sc = text[j]
                if sc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sc == "'":
                    j += 1
                    break
                if sc == "\n":
                    break
                j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            last_tok_kind = "close"
            i = j
            continue

        # Braces (also manage JS/TS template ${...} exit)
        if ch == "{":
            brace_depth += 1
            out.append("{")
            last_tok_kind = "delim"
            i += 1
            continue
        if ch == "}":
            brace_depth -= 1
            if tmpl_brace_stack and brace_depth == tmpl_brace_stack[-1]:
                tmpl_brace_stack.pop()
                out.append(" ")
                tmpl_mode = True
                i += 1
                continue
            out.append("}")
            last_tok_kind = "close"
            i += 1
            continue

        # Identifiers / keywords
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_char(text[j]):
                j += 1
            ident = text[i:j]
            out.append(ident)
            last_ident = ident
            last_tok_kind = "kw" if ident in _REGEX_PREV_KEYWORDS else "ident"
            i = j
            continue

        out.append(ch)
        if ch in (")", "]"):
            last_tok_kind = "close"
        elif ch in ("+", "-") and i > 0 and text[i - 1] == ch:
            # Postfix ++ / -- precedes division, NOT regex literal!
            last_tok_kind = "close"
        elif ch in _REGEX_PREV_CHARS:
            last_tok_kind = "delim"
        i += 1

    return "".join(out)


def _collapse_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _strip_cpp_initializer_list(header: str) -> str:
    """Given a C++ constructor header like 'Foo::Foo(int x) : a(x), b{2}', return 'Foo::Foo(int x)'."""
    # Find the parameter list ')' before ':' (single colon, not '::')
    depth_p = 0
    depth_a = 0
    in_params_closed = False
    n = len(header)
    for idx, ch in enumerate(header):
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
            if depth_p == 0:
                in_params_closed = True
        elif ch == "<" and depth_p == 0:
            depth_a += 1
        elif ch == ">" and depth_p == 0 and depth_a > 0:
            depth_a -= 1
        elif ch == ":" and depth_p == 0 and depth_a == 0 and in_params_closed:
            prev_c = header[idx - 1] if idx > 0 else ""
            next_c = header[idx + 1] if idx + 1 < n else ""
            if prev_c != ":" and next_c != ":":
                return header[:idx].strip()
    return header


def _strip_leading_cpp_templates(s: str) -> str:
    """Strip leading balanced 'template <...>' prefixes (tracking inner (...) so '(1 < 2)' never breaks angle depth)."""
    cur = s.lstrip()
    while True:
        m = re.match(r"^template\s*<", cur)
        if not m:
            break
        i = m.end() - 1
        depth = 0
        pdepth = 0
        n = len(cur)
        while i < n:
            ch = cur[i]
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth = max(0, pdepth - 1)
            elif pdepth == 0:
                if ch == "<":
                    depth += 1
                elif ch == ">":
                    depth -= 1
                    if depth == 0:
                        cur = cur[i + 1:].lstrip()
                        break
            i += 1
        else:
            break
    return cur


def _extract_ts_arrow_name(h_flat: str) -> Optional[str]:
    """Balanced parser for JS/TS arrow function/property declarations (supports nested generics & callbacks)."""
    if not h_flat.endswith("=>"):
        return None
    # Find the rightmost top-level '=' (not '=>', '==', '!=', '<=', '>=') outside (), <>, []
    dp = da = db = 0
    eq_idx = -1
    n = len(h_flat)
    i = 0
    while i < n - 2:  # exclude trailing '=>'
        c = h_flat[i]
        if c == "(":
            dp += 1
        elif c == ")":
            dp = max(0, dp - 1)
        elif c == "<":
            da += 1
        elif c == ">":
            da = max(0, da - 1)
        elif c == "[":
            db += 1
        elif c == "]":
            db = max(0, db - 1)
        elif c == "=" and dp == 0 and da == 0 and db == 0:
            prev_c = h_flat[i - 1] if i > 0 else ""
            next_c = h_flat[i + 1] if i + 1 < n else ""
            if prev_c not in ("!", "<", ">", "=") and next_c not in ("=", ">"):
                eq_idx = i
        i += 1
    if eq_idx == -1:
        return None
    lhs = h_flat[:eq_idx].strip()
    rhs = h_flat[eq_idx + 1:-2].strip()
    # RHS must contain a parameter list '(...)' (or single identifier param)
    if "(" not in rhs and not re.match(r"^(?:async\s+)?[A-Za-z_$][A-Za-z0-9_$]*$", rhs):
        return None
    # Strip optional TypeScript type annotation ': ...' at top level of LHS
    dp = da = db = 0
    colon_idx = -1
    for idx, ch in enumerate(lhs):
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp = max(0, dp - 1)
        elif ch == "<":
            da += 1
        elif ch == ">":
            da = max(0, da - 1)
        elif ch == "[":
            db += 1
        elif ch == "]":
            db = max(0, db - 1)
        elif ch == ":" and dp == 0 and da == 0 and db == 0:
            colon_idx = idx
            break
    lhs_core = lhs[:colon_idx].strip() if colon_idx != -1 else lhs
    m_nm = re.search(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*$", lhs_core)
    if not m_nm:
        return None
    nm = m_nm.group(1)
    if nm in _CONTROL_KEYWORDS or nm in ("const", "let", "var", "export", "return"):
        return None
    return nm


def _classify_header(header_raw: str, lang: str) -> Optional[tuple[str, str, str]]:
    """Return (kind, short_name, display_sig), ('__anon__', '', '') for anonymous class blocks, or None."""
    # Remove leading access-specifier labels like 'public:' / 'private:' / 'protected:'
    h = header_raw.strip()
    if not h:
        return None

    # Strip leading C++ access labels (public:, private:, protected:)
    h = re.sub(r"^(?:(?:public|private|protected)\s*:\s*)+", "", h).strip()
    h_flat = _collapse_ws(h)
    if not h_flat:
        return None

    # Reject pure expression / assignment / return / control-flow blocks
    first_tok_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", h_flat)
    first_tok = first_tok_m.group(1) if first_tok_m else ""
    if first_tok in _CONTROL_KEYWORDS or h_flat == "unsafe":
        return None
    # Reject switch 'default:' (NOT Rust 'fn default()' or Java 'default String greet()')!
    if re.search(r"(?:^|\s)(?:return|throw|yield|co_return|co_yield|case)\b", h_flat):
        return None
    if re.search(r"(?:^|\s)default\s*:", h_flat):
        return None

    # Java/C# anonymous inner class expression: return sentinel so scope_stack swallows its inner methods!
    if re.search(r"\bnew\s+[A-Za-z0-9_.$<>]+\s*\([^)]*\)\s*$", h_flat):
        return ("__anon__", "", "")

    # Reject trailing binary operators/open delimiters (ALLOW trailing ',' in Rust 'where' clauses, and TS 'type Foo = {'!)
    if lang == "ts":
        m_tstype = re.match(r"^(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*<[^>]*>)?\s*=\s*$", h_flat)
        if m_tstype:
            return ("type", m_tstype.group(1), h_flat[:140])
    if h_flat.endswith(("=", "(", "[", "?", "&&", "||", "+", "-", "*", "/")):
        return None
    if h_flat.endswith(","):
        if not (lang == "rust" and re.search(r"\bwhere\b", h_flat)):
            return None

    # GLSL interface blocks: layout(...) uniform/buffer/in/out BlockName
    if lang == "glsl":
        m_glsl = re.search(r"\b(uniform|buffer|in|out|shared)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", h_flat)
        if m_glsl:
            return ("glsl_block", m_glsl.group(2), h_flat[:140])

    # WGSL struct / fn
    if lang == "wgsl":
        m_wstruct = re.search(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\b", h_flat)
        if m_wstruct:
            return ("struct", m_wstruct.group(1), h_flat[:140])
        m_wfn = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", h_flat)
        if m_wfn:
            return ("fn", m_wfn.group(1), h_flat[:140])
        return None

    # Go type struct/interface & func (MUST precede generic _CONTAINER_KINDS because 'struct'/'interface' follows name in Go!)
    if lang == "go":
        m_gtype = re.search(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s+(struct|interface)\b", h_flat)
        if m_gtype:
            return (m_gtype.group(2), m_gtype.group(1), h_flat[:140])
        m_gfn = re.search(r"\bfunc\s+(?:\(([^)]*)\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\(", h_flat)
        if m_gfn:
            recv = m_gfn.group(1)
            fn_name = m_gfn.group(2)
            if recv:
                recv_type = recv.strip().split()[-1].lstrip("*")
                recv_type = recv_type.split("[", 1)[0]
                return ("method", f"{recv_type}.{fn_name}", h_flat[:140])
            return ("fn", fn_name, h_flat[:140])
        return None

    # Kotlin object / companion object / fun
    if lang == "kotlin":
        m_kfn = re.search(r"\bfun\s+(?:<[^>]*>\s+)?(?:[A-Za-z_][A-Za-z0-9_<>?]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(", h_flat)
        if m_kfn:
            return ("fn", m_kfn.group(1), h_flat[:140])
        m_comp = re.search(r"\bcompanion\s+object(?:\s+([A-Za-z_][A-Za-z0-9_]*))?\b", h_flat)
        if m_comp:
            return ("object", m_comp.group(1) or "Companion", h_flat[:140])
        m_obj = re.search(r"\bobject\s+([A-Za-z_][A-Za-z0-9_]*)\b", h_flat)
        if m_obj and "(" not in h_flat[:m_obj.start()]:
            return ("object", m_obj.group(1), h_flat[:140])

    # Strip leading balanced C++ 'template <...>' BEFORE container matching so '<class T>' never triggers class match!
    h_for_cont = _strip_leading_cpp_templates(h_flat) if lang in ("c", "cpp") else h_flat

    # Rust fn/mod MUST be checked BEFORE _CONTAINER_KINDS so 'fn foo(x: impl T) -> impl U' is never misclassified as 'impl'!
    if lang == "rust":
        m_rfn = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b", h_flat)
        if m_rfn:
            return ("fn", m_rfn.group(1), h_flat[:140])
        m_rmod = re.search(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\b", h_flat)
        if m_rmod:
            return ("mod", m_rmod.group(1), h_flat[:140])

    # Check container declarations (namespace, enum, interface, trait, impl, record, class, struct, union)
    for kind, rx in _CONTAINER_KINDS:
        if kind in ("struct", "class", "enum", "union") and "(" in h_for_cont:
            m_tmp = rx.search(h_for_cont)
            if m_tmp and kind != "record":
                after = h_for_cont[m_tmp.end():].lstrip()
                # Allow Kotlin primary constructor: 'data class Foo(val x: Int)'
                if lang != "kotlin":
                    if after.startswith("(") or re.match(r"^[*\s&]*[A-Za-z_][A-Za-z0-9_:]*\s*\(", after):
                        continue
                    if re.search(r"\)\s*(?:const|noexcept|override|final|->|throws|where|:|$)", h_for_cont):
                        if not re.match(r"^(?:alignas\(|__declspec\()", h_for_cont):
                            continue
        m = rx.search(h_for_cont)
        if m:
            if kind == "impl":
                m_impl = re.search(r"\bimpl\b(?:<[^>]*>)?\s+(.+?)(?:\s+where\b.*)?$", h_for_cont)
                nm = _collapse_ws(m_impl.group(1)) if m_impl else "impl"
                nm = nm[:60]
                return ("impl", nm, h_flat[:140])
            nm = (m.group(1) or "<anonymous>") if m.lastindex else "<anonymous>"
            return (kind, nm, h_flat[:140])

    # JS/TS arrow function/method (handles nested generics & callback params) and standard function
    if lang in ("js", "ts"):
        arrow_nm = _extract_ts_arrow_name(h_flat)
        if arrow_nm:
            return ("fn", arrow_nm, h_flat[:140])
        m_fn = re.search(r"\bfunction\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(", h_flat)
        if m_fn:
            return ("fn", m_fn.group(1), h_flat[:140])

    # Rust non-matched items
    if lang == "rust":
        return None

    # Reject '=' assignment blocks (like C++ 'static const int arr[] =') that are not JS/TS arrow functions
    # Be careful: C++ default parameter values inside '(int x = 1)' contain '='!
    if "=" in h_flat:
        # Check if '=' exists outside '(...)' and '<...>'
        dp = da = 0
        has_top_eq = False
        idx = 0
        while idx < len(h_flat):
            c = h_flat[idx]
            if c == "(":
                dp += 1
            elif c == ")":
                dp = max(0, dp - 1)
            elif c == "<":
                da += 1
            elif c == ">":
                da = max(0, da - 1)
            elif c == "=" and dp == 0 and da == 0:
                # Ignore 'operator=' / 'operator==' / 'operator!=' / '==' / '!=' / '<=' / '>='
                prev_c = h_flat[idx - 1] if idx > 0 else ""
                next_c = h_flat[idx + 1] if idx + 1 < len(h_flat) else ""
                if prev_c not in ("!", "<", ">", "=") and next_c != "=":
                    if not re.search(r"\boperator\s*$", h_flat[:idx]):
                        has_top_eq = True
                        break
            idx += 1
        if has_top_eq:
            return None

    # General function / method / constructor / destructor: must have balanced '(...)'
    h_no_init = _strip_cpp_initializer_list(h_flat) if lang in ("c", "cpp") else h_flat
    if "(" not in h_no_init or ")" not in h_no_init:
        return None

    # Locate the parameter list '(' matching the last top-level ')' BEFORE trailing C++/Java/TS qualifiers
    # IMPORTANT: Strip trailing 'requires (...)' / 'noexcept(...)' ONLY after a parameter ')'!
    sig_core = h_no_init
    sig_core = re.sub(r"\s*noexcept\s*\([^)]*\)\s*$", "", sig_core).strip()
    # Strip trailing C++20 'requires (...)' / 'requires expr' that appears AFTER a closing parameter ')'
    m_trail_req = re.search(r"\)\s*(?:(?:const|volatile|noexcept|override|final|mutable|&{1,2})\s+)*requires\b", sig_core)
    if m_trail_req:
        sig_core = sig_core[:m_trail_req.start() + 1].strip()
    rpar_idx = sig_core.rfind(")")
    if rpar_idx != -1:
        tail_after_rp = sig_core[rpar_idx + 1:].strip()
        if not tail_after_rp or re.match(
            r"^(?:const|volatile|noexcept|override|final|mutable|&{1,2}|throws\b|requires\b|where\b|->|:)",
            tail_after_rp,
        ):
            sig_core = sig_core[:rpar_idx + 1].strip()

    # Walk backwards from last ')' to its matching '('
    rpar = sig_core.rfind(")")
    if rpar == -1:
        return None
    depth = 0
    lpar = -1
    for k in range(rpar, -1, -1):
        if sig_core[k] == ")":
            depth += 1
        elif sig_core[k] == "(":
            depth -= 1
            if depth == 0:
                lpar = k
                break
    if lpar == -1:
        return None

    before_params = sig_core[:lpar].strip()
    if not before_params:
        return None

    # Check for C++ operator overload
    m_op = re.search(r"((?:[A-Za-z_][A-Za-z0-9_]*::)*operator\s*(?:[^\s(]+|\(\)|\[\]))\s*$", before_params)
    if m_op:
        return ("fn", _collapse_ws(m_op.group(1)), h_no_init[:140])

    # Extract symbol name right before '(' (skipping optional generic <T> right before '(')
    bp = before_params
    if bp.endswith(">"):
        ga = 0
        for k in range(len(bp) - 1, -1, -1):
            if bp[k] == ">":
                ga += 1
            elif bp[k] == "<":
                ga -= 1
                if ga == 0:
                    bp = bp[:k].strip()
                    break

    m_name = re.search(r"((?:[A-Za-z_][A-Za-z0-9_]*::)*~?[A-Za-z_$][A-Za-z0-9_$]*)\s*$", bp)
    if not m_name:
        return None
    sym_name = m_name.group(1)
    if sym_name in _CONTROL_KEYWORDS or sym_name in ("requires", "decltype", "sizeof", "alignof", "alignas", "noexcept"):
        return None

    # Reject macro/function call syntax in statements like 'foo(bar) {' unless it's a valid method/ctor
    # In JS/TS, method inside class has no 'function' keyword (e.g., 'async render(x: int)'), which is valid!
    # In C++/Java/C#, guard against standalone expression calls like 'if (...)' (already filtered above).
    return ("fn", sym_name, h_no_init[:140])


def _outline_python(text: str, total_lines: int, total_bytes: int) -> OutlineResult:
    symbols: list[SymbolItem] = []
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return OutlineResult(
            lang="python",
            total_lines=total_lines,
            total_bytes=total_bytes,
            brace_balanced=None,
            warning=f"Python SyntaxError at line {exc.lineno}: {exc.msg}; showing line-level fallback.",
            symbols=[],
        )

    def _fmt_args(args: ast.arguments) -> str:
        parts = [a.arg for a in args.posonlyargs]
        if args.posonlyargs:
            parts.append("/")
        parts.extend(a.arg for a in args.args)
        if args.vararg:
            parts.append(f"*{args.vararg.arg}")
        elif args.kwonlyargs:
            parts.append("*")
        parts.extend(a.arg for a in args.kwonlyargs)
        if args.kwarg:
            parts.append(f"**{args.kwarg.arg}")
        return ", ".join(parts)

    _CONST_SUFFIXES = (
        "_RE", "_REGEX", "_PATTERN", "_TOOLS", "_SQL", "_SCHEMA",
        "_DEFINITIONS", "_CONFIG", "_DEFAULTS", "_EXTS", "_KEYWORDS",
        "_KINDS", "_PROTOCOLS", "_DIRS", "_PATHS",
    )

    def _visit(body: list[ast.stmt], parents: list[str], depth: int) -> None:
        orig_lines = text.splitlines() if depth == 0 else []
        for node in body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                dec_lines = [d.lineno for d in node.decorator_list]
                start = min([node.lineno] + dec_lines)
                end = getattr(node, "end_lineno", node.lineno) or node.lineno
                qual = ".".join(parents + [node.name]) if parents else node.name
                if isinstance(node, ast.ClassDef):
                    bases = ", ".join(ast.unparse(b) for b in node.bases) if node.bases else ""
                    sig = f"class {node.name}({bases})" if bases else f"class {node.name}"
                    symbols.append(SymbolItem("class", node.name, qual, sig[:140], start, end, depth))
                    _visit(node.body, parents + [node.name], depth + 1)
                else:
                    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                    ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
                    sig = f"{prefix} {node.name}({_fmt_args(node.args)}){ret}"
                    kind = "method" if parents else "fn"
                    symbols.append(SymbolItem(kind, node.name, qual, sig[:140], start, end, depth))
                    # Include nested defs only up to depth 2
                    if depth < 2:
                        _visit(node.body, parents + [node.name], depth + 1)
            elif depth == 0 and isinstance(node, (ast.Assign, ast.AnnAssign)):
                # Index top-level UPPER_CASE regexes, tables, schemas & multi-line constants
                # so outline + mode='symbol' never hide logic living in module constants!
                target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else (
                    node.target if isinstance(node, ast.AnnAssign) else None
                )
                if isinstance(target, ast.Name):
                    cname = target.id
                    if len(cname) >= 3 and cname.isupper() and any(ch.isalpha() for ch in cname):
                        start = node.lineno
                        end = getattr(node, "end_lineno", start) or start
                        val_node = node.value
                        is_re_compile = (
                            isinstance(val_node, ast.Call)
                            and isinstance(val_node.func, ast.Attribute)
                            and val_node.func.attr == "compile"
                        )
                        is_key_const = (
                            is_re_compile
                            or end > start
                            or cname.endswith(_CONST_SUFFIXES)
                        )
                        if is_key_const:
                            raw_ln = orig_lines[start - 1].strip() if 1 <= start <= len(orig_lines) else cname
                            sig = raw_ln[:140]
                            symbols.append(SymbolItem("const", cname, cname, sig, start, end, 0))

    _visit(tree.body, [], 0)
    return _populate_symbol_hashes(OutlineResult("python", total_lines, total_bytes, True, "", symbols), text)


def _outline_brace_language(
    text: str,
    lang: str,
    total_lines: int,
    total_bytes: int,
    *,
    is_header: bool = False,
) -> OutlineResult:
    masked = mask_brace_language(text, lang)
    line_starts = _build_line_starts(text)
    n = len(masked)

    # Pass 1: match all '{' <-> '}' and track paren/bracket depth at every '{'
    open_stack: list[tuple[int, int, int]] = []  # (open_idx, paren_depth, bracket_depth)
    open_to_close: dict[int, int] = {}
    close_to_open: dict[int, int] = {}
    open_depths: dict[int, tuple[int, int, int]] = {}  # open_idx -> (brace_depth, paren_d, bracket_d)
    extra_closes = 0
    paren_d = 0
    bracket_d = 0

    for idx, ch in enumerate(masked):
        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "{":
            b_depth = len(open_stack)
            open_depths[idx] = (b_depth, paren_d, bracket_d)
            open_stack.append((idx, paren_d, bracket_d))
        elif ch == "}":
            if open_stack:
                o_idx, _, _ = open_stack.pop()
                open_to_close[o_idx] = idx
                close_to_open[idx] = o_idx
            else:
                extra_closes += 1

    brace_balanced = (len(open_stack) == 0 and extra_closes == 0)
    warning = ""
    if not brace_balanced:
        warning = (
            f"WARNING: unbalanced braces (unclosed={len(open_stack)}, extra_close={extra_closes}; "
            "likely #ifdef split or syntax error) — verify critical ranges with mode='lines'."
        )

    # Pass 2: For each balanced '{' at paren_depth == 0 and bracket_depth == 0, scan backward for header
    # Keep track of active container scopes to assign qualnames and skip local statement blocks inside functions!
    sorted_opens = sorted(open_to_close.keys())
    symbols: list[SymbolItem] = []

    # Stack of active scopes: (close_idx, kind, name, is_container)
    scope_stack: list[tuple[int, str, str, bool]] = []
    container_kinds = {"namespace", "class", "struct", "interface", "trait", "impl", "record", "union", "mod", "object", "type"}
    orig_lines = text.splitlines()  # hoist out of loop (O(L) instead of O(N*L))
    # Record brace spans of containers and non-container bodies for Pass 2b declaration scanning
    container_spans: list[tuple[int, int, str, str, int]] = []  # (open_idx, close_idx, kind, qual, depth)
    fn_body_spans: list[tuple[int, int]] = []

    for o_idx in sorted_opens:
        c_idx = open_to_close[o_idx]
        b_depth, p_d, br_d = open_depths[o_idx]

        # Pop exited scopes
        while scope_stack and scope_stack[-1][0] < o_idx:
            scope_stack.pop()

        # Trap #6: Ignore '{' inside (...) or [...] (e.g. Java @Anno(arr={"a"}) or lambda args)
        if p_d > 0 or br_d > 0:
            continue

        # If we are already inside a function/method body (non-container scope), skip inner control blocks
        # Exception: JS/TS nested functions or Rust/Java local items? Keep depth clean: skip non-container interiors
        # except when inside a container or at top-level.
        inside_fn = any(not sc[3] for sc in scope_stack)
        if inside_fn:
            continue

        # Trap #3b: Skip C++ member brace-init '{...}' itself (e.g. ': cap{a}, other{b}')
        # Detect: immediately before '{' is an identifier/template preceded by ':' or ',' (single colon, not '::')
        if lang in ("c", "cpp"):
            pre_i = o_idx - 1
            while pre_i >= 0 and masked[pre_i] in " \t\r\n":
                pre_i -= 1
            if pre_i >= 0 and (_is_ident_char(masked[pre_i]) or masked[pre_i] == ">"):
                k_i = pre_i
                while k_i >= 0 and (_is_ident_char(masked[k_i]) or masked[k_i] in ":<>"):
                    k_i -= 1
                while k_i >= 0 and masked[k_i] in " \t\r\n":
                    k_i -= 1
                if k_i >= 0 and masked[k_i] in (":", ","):
                    # Ensure single ':' (not '::') and NOT 'public:'/'private:'/'protected:'
                    if masked[k_i] == "," or (k_i == 0 or masked[k_i - 1] != ":"):
                        # Verify a ')' / '}' / 'noexcept' / 'try' / ']' precedes this initializer list before any ';', '{'
                        probe = k_i - 1
                        while probe >= 0 and masked[probe] in " \t\r\n":
                            probe -= 1
                        if probe >= 0 and (
                            masked[probe] in (")", "}", "]")
                            or masked[max(0, probe - 7):probe + 1].endswith("noexcept")
                            or masked[max(0, probe - 2):probe + 1].endswith("try")
                        ):
                            continue

        # Backward scan from o_idx - 1 to reconstruct declaration header
        # Track paren depth so '}' / '{' / ';' inside '(...)' (JS/TS destructured params, C++ default brace params, Go interface{}) never truncate header!
        # Trap #3: Skip C++20 constructor member brace-init pairs like ': a{1}, b{2} {'
        scan = o_idx - 1
        p_depth = 0
        while scan >= 0:
            ch = masked[scan]
            if ch == ")":
                p_depth += 1
                scan -= 1
                continue
            if ch == "(":
                p_depth = max(0, p_depth - 1)
                scan -= 1
                continue
            if p_depth > 0:
                scan -= 1
                continue
            if ch in (";", "{"):
                scan += 1
                break
            if ch == "}":
                # Check if this '}' belongs to a C++ ctor member brace-init pair (not a prior statement/func)
                if lang in ("c", "cpp") and scan in close_to_open:
                    inner_o = close_to_open[scan]
                    # Look immediately before inner_o for identifier/template (e.g. 'a{1}', 'Base<T>{x}')
                    pre = inner_o - 1
                    while pre >= 0 and masked[pre] in " \t\r\n":
                        pre -= 1
                    if pre >= 0 and (_is_ident_char(masked[pre]) or masked[pre] == ">"):
                        # Check if before that identifier there is ':' or ',' (ctor member init list)
                        k = pre
                        while k >= 0 and (_is_ident_char(masked[k]) or masked[k] in ":<>"):
                            k -= 1
                        while k >= 0 and masked[k] in " \t\r\n":
                            k -= 1
                        if k >= 0 and masked[k] in (":", ","):
                            scan = inner_o - 1
                            continue
                scan += 1
                break
            scan -= 1
        else:
            scan = 0

        # Trim leading whitespace/newlines from masked[scan:o_idx]
        hdr_start = scan
        while hdr_start < o_idx and masked[hdr_start] in " \t\r\n":
            hdr_start += 1
        if hdr_start >= o_idx:
            continue

        header_masked = masked[hdr_start:o_idx]
        classified = _classify_header(header_masked, lang)
        if not classified:
            continue
        if classified[0] == "__anon__":
            # Push non-container sentinel so methods inside anonymous inner classes don't leak into parent class!
            scope_stack.append((c_idx, "anon", "", False))
            continue

        kind, name, display_sig = classified
        start_line = _offset_to_line(line_starts, hdr_start)
        end_line = _offset_to_line(line_starts, c_idx)

        # Pull up immediately preceding attribute/annotation/template lines if they were blanked/adjacent
        while start_line > 1:
            prev_ln = orig_lines[start_line - 2].strip()
            if (
                prev_ln.startswith(("@", "#[", "[[", "template<", "template <"))
                or (lang == "java" and prev_ln.startswith("@"))
            ):
                start_line -= 1
            else:
                break

        is_cont = kind in container_kinds
        sep = "::" if lang in ("c", "cpp", "rust") else "."
        parent_names = [sc[2] for sc in scope_stack if sc[3] and sc[2] and sc[2] != "<anonymous>"]
        if parent_names and sep not in name:
            qualname = sep.join(parent_names + [name])
        else:
            qualname = name

        if kind == "fn" and parent_names:
            kind = "method"

        symbols.append(SymbolItem(
            kind=kind,
            name=name,
            qualname=qualname,
            signature=display_sig,
            start_line=start_line,
            end_line=end_line,
            depth=len(parent_names),
        ))
        if is_cont:
            container_spans.append((o_idx, c_idx, kind, qualname, len(parent_names) + 1))
        else:
            fn_body_spans.append((o_idx, c_idx))
        scope_stack.append((c_idx, kind, name, is_cont))

    # Pass 2b: Semicolon-terminated declarations (C/C++ header prototypes, Rust trait fn sigs, TS expr arrows/types)
    if lang in ("c", "cpp", "rust", "ts", "js"):
        existing_keys = {(s.qualname, s.start_line) for s in symbols}
        sep = "::" if lang in ("c", "cpp", "rust") else "."

        def _in_fn_body(pos: int) -> bool:
            for fo, fc in fn_body_spans:
                if fo < pos < fc:
                    return True
            return False

        def _enclosing_container(pos: int) -> tuple[str, str, int]:
            best_kind, best_qual, best_depth, best_len = "", "", 0, n + 1
            for co, cc, ck, cq, cd in container_spans:
                if co < pos < cc and (cc - co) < best_len:
                    best_kind, best_qual, best_depth, best_len = ck, cq, cd, (cc - co)
            return best_kind, best_qual, best_depth

        # Scan top-level / container-level semicolon statements (outside (), [], function bodies)
        p_d = 0
        b_d = 0
        stmt_start = 0
        idx = 0
        while idx < n:
            ch = masked[idx]
            if ch == "(":
                p_d += 1
            elif ch == ")":
                p_d = max(0, p_d - 1)
            elif ch == "[":
                b_d += 1
            elif ch == "]":
                b_d = max(0, b_d - 1)
            elif ch == "{" and p_d == 0 and b_d == 0:
                if idx in open_to_close and any(fo == idx for fo, _ in fn_body_spans):
                    idx = open_to_close[idx] + 1
                    stmt_start = idx
                    continue
                stmt_start = idx + 1
            elif ch == "}" and p_d == 0 and b_d == 0:
                stmt_start = idx + 1
            elif ch == ";" and p_d == 0 and b_d == 0:
                if not _in_fn_body(idx):
                    seg = masked[stmt_start:idx]
                    s_off = stmt_start
                    while s_off < idx and masked[s_off] in " \t\r\n":
                        s_off += 1
                    seg_flat = _collapse_ws(re.sub(r"^(?:(?:public|private|protected)\s*:\s*)+", "", seg))
                    if seg_flat and len(seg_flat) <= 260:
                        ck, cq, cd = _enclosing_container(idx)
                        ln_s = _offset_to_line(line_starts, s_off)
                        ln_e = _offset_to_line(line_starts, idx)
                        if lang in ("c", "cpp") and (is_header or ck in ("class", "struct", "namespace")):
                            # Prototype: return_type name(params) [const] [= 0 | = default | = delete]
                            proto_clean = re.sub(r"\s*=\s*(?:0|default|delete)\s*$", "", seg_flat).strip()
                            if "(" in proto_clean and ")" in proto_clean and not re.match(
                                r"^(?:return|typedef|using|friend\s+class|friend\s+struct|static_assert|delete|throw)\b",
                                proto_clean,
                            ):
                                cl = _classify_header(proto_clean, lang)
                                if cl and cl[0] == "fn":
                                    nm = cl[1]
                                    qn = f"{cq}{sep}{nm}" if (cq and sep not in nm) else nm
                                    if (qn, ln_s) not in existing_keys:
                                        existing_keys.add((qn, ln_s))
                                        symbols.append(SymbolItem("decl", nm, qn, seg_flat[:140], ln_s, ln_e, cd))
                        elif lang == "rust" and ck == "trait":
                            m_tfn = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b", seg_flat)
                            if m_tfn:
                                nm = m_tfn.group(1)
                                qn = f"{cq}::{nm}" if cq else nm
                                if (qn, ln_s) not in existing_keys:
                                    existing_keys.add((qn, ln_s))
                                    symbols.append(SymbolItem("method", nm, qn, seg_flat[:140], ln_s, ln_e, cd))
                        elif lang in ("ts", "js") and not ck:
                            # Single-expression named arrow: export const foo = (...) => expr;
                            m_ar = re.match(
                                r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:[^=]+)?\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=>",
                                seg_flat,
                            )
                            if m_ar:
                                nm = m_ar.group(1)
                                if (nm, ln_s) not in existing_keys:
                                    existing_keys.add((nm, ln_s))
                                    symbols.append(SymbolItem("fn", nm, nm, seg_flat[:140], ln_s, ln_e, 0))
                            elif lang == "ts":
                                m_ta = re.match(r"^(?:export\s+)?type\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*<[^>]*>)?\s*=", seg_flat)
                                if m_ta:
                                    nm = m_ta.group(1)
                                    if (nm, ln_s) not in existing_keys:
                                        existing_keys.add((nm, ln_s))
                                        symbols.append(SymbolItem("type", nm, nm, seg_flat[:140], ln_s, ln_e, 0))
                stmt_start = idx + 1
            idx += 1

        symbols.sort(key=lambda s: (s.start_line, s.depth))

    return _populate_symbol_hashes(OutlineResult(lang, total_lines, total_bytes, brace_balanced, warning, symbols), text)


def _mask_lua(text: str) -> str:
    """Mask Lua comments (-- and --[=[...]=]) and strings (', ", [=[...]=]) preserving newlines."""
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        # Long comment --[=*[ ... ]=*] or line comment --
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            if i + 2 < n and text[i + 2] == "[":
                k = i + 3
                while k < n and text[k] == "=":
                    k += 1
                if k < n and text[k] == "[":
                    eqs = "=" * (k - (i + 3))
                    close_m = "]" + eqs + "]"
                    end_p = text.find(close_m, k + 1)
                    j = (end_p + len(close_m)) if end_p != -1 else n
                    out.append(_blank_preserve_newlines(text[i:j]))
                    i = j
                    continue
            nl = text.find("\n", i + 2)
            j = nl if nl != -1 else n
            out.append(" " * (j - i))
            i = j
            continue
        # Long string [=*[ ... ]=*]
        if ch == "[" and i + 1 < n and text[i + 1] in ("[", "="):
            k = i + 1
            while k < n and text[k] == "=":
                k += 1
            if k < n and text[k] == "[":
                eqs = "=" * (k - (i + 1))
                close_m = "]" + eqs + "]"
                end_p = text.find(close_m, k + 1)
                j = (end_p + len(close_m)) if end_p != -1 else n
                out.append(_blank_preserve_newlines(text[i:j]))
                i = j
                continue
        if ch in ('"', "'"):
            q = ch
            j = i + 1
            while j < n:
                sc = text[j]
                if sc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sc == q:
                    j += 1
                    break
                if sc == "\n":
                    break
                j += 1
            out.append(_blank_preserve_newlines(text[i:j]))
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _outline_lua(text: str, total_lines: int, total_bytes: int) -> OutlineResult:
    """Lexer-aware Lua outliner tracking accurate function..end line spans."""
    masked = _mask_lua(text)
    orig_lines = text.splitlines()
    masked_lines = masked.splitlines()
    symbols: list[SymbolItem] = []

    fn_decl_re = re.compile(r"^\s*(?:local\s+)?function\s+([A-Za-z_][A-Za-z0-9_.:]*)\s*\(")
    fn_assign_re = re.compile(r"^\s*(?:local\s+)?([A-Za-z_][A-Za-z0-9_.:]*)\s*=\s*function\s*\(")
    tok_re = re.compile(r"\b(?:function|if|for|while|repeat|do|end|until)\b")

    # Stack entries: (kind: "fn"|"blk"|"repeat", sym_idx_or_none)
    blk_stack: list[tuple[str, int | None]] = []

    for idx, mln in enumerate(masked_lines, 1):
        raw_ln = orig_lines[idx - 1].strip() if idx - 1 < len(orig_lines) else ""
        m_decl = fn_decl_re.match(mln)
        m_asgn = fn_assign_re.match(mln) if not m_decl else None
        declared_sym_idx: int | None = None
        if m_decl or m_asgn:
            fname = (m_decl or m_asgn).group(1)
            short = fname.split(":")[-1].split(".")[-1]
            kind = "method" if (":" in fname or "." in fname) else "fn"
            depth = sum(1 for k, _ in blk_stack if k == "fn")
            symbols.append(SymbolItem(kind, short, fname, raw_ln[:140], idx, idx, depth))
            declared_sym_idx = len(symbols) - 1

        tokens = tok_re.findall(mln)
        used_decl = False
        # Track loop/conditional 'do' so 'for ... do' / 'while ... do' counts as 1 block, not 2
        skip_next_do = False
        for tok in tokens:
            if tok in ("for", "while"):
                blk_stack.append(("blk", None))
                skip_next_do = True
            elif tok == "do":
                if skip_next_do:
                    skip_next_do = False
                else:
                    blk_stack.append(("blk", None))
            elif tok == "if":
                blk_stack.append(("blk", None))
                skip_next_do = False
            elif tok == "repeat":
                blk_stack.append(("repeat", None))
                skip_next_do = False
            elif tok == "function":
                skip_next_do = False
                if declared_sym_idx is not None and not used_decl:
                    blk_stack.append(("fn", declared_sym_idx))
                    used_decl = True
                else:
                    blk_stack.append(("blk", None))
            elif tok == "until":
                skip_next_do = False
                for k in range(len(blk_stack) - 1, -1, -1):
                    if blk_stack[k][0] == "repeat":
                        blk_stack.pop(k)
                        break
            elif tok == "end":
                skip_next_do = False
                if blk_stack:
                    bk, sidx = blk_stack.pop()
                    if bk == "fn" and sidx is not None:
                        symbols[sidx].end_line = idx

    # Close any unclosed functions at EOF
    for bk, sidx in blk_stack:
        if bk == "fn" and sidx is not None:
            symbols[sidx].end_line = total_lines

    return _populate_symbol_hashes(OutlineResult("lua", total_lines, total_bytes, len(blk_stack) == 0, "", symbols), text)


def _outline_fallback(text: str, lang: str, total_lines: int, total_bytes: int) -> OutlineResult:
    symbols: list[SymbolItem] = []
    lines = text.splitlines()
    if lang == "markdown":
        for idx, ln in enumerate(lines, 1):
            m = re.match(r"^(#{1,4})\s+(.+?)\s*$", ln)
            if m:
                lvl = len(m.group(1))
                title = m.group(2)
                symbols.append(SymbolItem(f"h{lvl}", title, title, ln.strip()[:120], idx, idx, lvl - 1))
    elif lang in ("powershell", "shell"):
        rx = re.compile(r"^\s*(?:function|filter)\s+([A-Za-z0-9_:-]+)", re.IGNORECASE) if lang == "powershell" else re.compile(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)")
        for idx, ln in enumerate(lines, 1):
            m = rx.match(ln)
            if m:
                symbols.append(SymbolItem("fn", m.group(1), m.group(1), ln.strip()[:120], idx, idx, 0))
    elif lang == "lua":
        return _outline_lua(text, total_lines, total_bytes)
    elif lang == "json":
        for idx, ln in enumerate(lines, 1):
            m = re.match(r'^  "([^"]+)"\s*:', ln)
            if m:
                symbols.append(SymbolItem("key", m.group(1), m.group(1), ln.strip()[:120], idx, idx, 0))
    elif lang == "config":
        for idx, ln in enumerate(lines, 1):
            m_sec = re.match(r"^\s*\[([^\]]+)\]", ln)
            if m_sec:
                symbols.append(SymbolItem("section", m_sec.group(1), m_sec.group(1), ln.strip()[:120], idx, idx, 0))
            else:
                m_top = re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]", ln)
                if m_top:
                    symbols.append(SymbolItem("key", m_top.group(1), m_top.group(1), ln.strip()[:120], idx, idx, 0))
    return _populate_symbol_hashes(OutlineResult(lang, total_lines, total_bytes, None, "", symbols), text)


def _compute_symbol_body_sha1_lines(
    lines: Sequence[str],
    start_line: int,
    end_line: int,
) -> str:
    """Compute normalized 16-hex SHA-1 of 1-based inclusive `lines[start_line-1:end_line]`."""
    if not lines:
        return ""
    start_idx = max(0, int(start_line) - 1)
    end_idx = min(len(lines), max(int(end_line), int(start_line)))
    body = "\n".join(lines[start_idx:end_idx])
    try:
        import ace_common
        return ace_common.sha1_text_normalized(body)
    except Exception:
        norm = "\n".join(ln.rstrip() for ln in body.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
        return hashlib.sha1(norm.encode("utf-8", errors="replace")).hexdigest()[:16]


def compute_symbol_body_sha256(
    lines: Sequence[str],
    start_line: int,
    end_line: int,
    *,
    full: bool = False,
) -> str:
    """Compute normalized SHA-256 of 1-based inclusive `lines[start_line-1:end_line]`.

    Returns 16-hex compact prefix by default, or full 64-hex digest when `full=True`.
    """
    if not lines:
        return ""
    start_idx = max(0, int(start_line) - 1)
    end_idx = min(len(lines), max(int(end_line), int(start_line)))
    body = "\n".join(lines[start_idx:end_idx])
    try:
        import ace_common
        return ace_common.sha256_text_normalized(body, full=full)
    except Exception:
        norm = "\n".join(ln.rstrip() for ln in body.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
        digest = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()
        return digest if full else digest[:16]


def _populate_symbol_hashes(res: OutlineResult, text: str) -> OutlineResult:
    """Populate `body_sha1` and `body_sha256` on every outlined `SymbolItem`."""
    if not res.symbols:
        return res
    lines = text.splitlines()
    for sym in res.symbols:
        if not sym.body_sha1:
            sym.body_sha1 = _compute_symbol_body_sha1_lines(lines, sym.start_line, sym.end_line)
        if not sym.body_sha256:
            sym.body_sha256 = compute_symbol_body_sha256(lines, sym.start_line, sym.end_line, full=False)
    return res


def outline_file(path: str) -> tuple[OutlineResult, str]:
    """Read file with UTF-8 fallback and produce OutlineResult + decoded text."""
    with open(path, "rb") as fh:
        raw = fh.read()
    total_bytes = len(raw)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw.decode("cp1251")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")

    total_lines = text.count("\n") + (0 if text.endswith("\n") or not text else 1)
    lang = detect_language(path)
    ext = os.path.splitext(path)[1].lower()

    if lang == "python":
        res = _outline_python(text, total_lines, total_bytes)
    elif lang == "lua":
        res = _outline_lua(text, total_lines, total_bytes)
    elif lang in set(BRACE_LANG_EXTS.values()):
        res = _outline_brace_language(text, lang, total_lines, total_bytes, is_header=(ext in _CPP_HEADER_EXTS))
    else:
        res = _outline_fallback(text, lang, total_lines, total_bytes)
    return _populate_symbol_hashes(res, text), text


def format_outline(res: OutlineResult, path: str, max_chars: int = 10000) -> str:
    bal_str = "n/a" if res.brace_balanced is None else str(res.brace_balanced).lower()
    hdr = f"FILE: {path}\nlang={res.lang} lines={res.total_lines} bytes={res.total_bytes} symbols={len(res.symbols)} brace_balanced={bal_str}"
    parts = [hdr]
    if res.warning:
        parts.append(res.warning)
    if not res.symbols:
        parts.append("(no structured symbols detected; use mode='lines' with start=1, end=120)")
        return "\n".join(parts)

    body_lines: list[str] = []
    cur_len = len("\n".join(parts)) + 2
    omitted = 0
    for sym in res.symbols:
        indent = "  " * min(sym.depth, 4)
        span = f"L{sym.start_line}-{sym.end_line}" if sym.end_line != sym.start_line else f"L{sym.start_line}"
        line = f"{indent}{span} [{sym.kind}] {sym.qualname}: {sym.signature}"
        if cur_len + len(line) + 1 > max_chars - 120:
            omitted += 1
            continue
        body_lines.append(line)
        cur_len += len(line) + 1

    parts.extend(body_lines)
    if omitted:
        parts.append(f"... ({omitted} more symbols omitted; use mode='symbol' or mode='lines')")
    return "\n".join(parts)


def find_symbols(res: OutlineResult, query: str) -> list[SymbolItem]:
    """Match symbols by exact qualname, exact short name, suffix, or case-insensitive substring."""
    q = query.strip()
    if not q:
        return []
    ql = q.lower()
    ql_dot = ql.replace("::", ".")

    exact_qual = [s for s in res.symbols if s.qualname.lower() == ql or s.qualname.lower().replace("::", ".") == ql_dot]
    if exact_qual:
        return exact_qual

    exact_name = [s for s in res.symbols if s.name.lower() == ql]
    if exact_name:
        return exact_name

    # Suffix match (e.g. 'Foo::bar' or 'Foo.bar')
    suffix = [
        s for s in res.symbols
        if s.qualname.lower().endswith(ql)
        or s.qualname.lower().replace("::", ".").endswith("." + ql_dot)
    ]
    if suffix:
        return suffix

    return [s for s in res.symbols if ql in s.qualname.lower() or ql in s.signature.lower()]


def compute_symbol_body_sha1(path: str, symbol_name: str) -> tuple[str, bool]:
    """Compute normalized SHA-1 of an exact symbol's body lines for granular freshness checks.

    Returns (body_sha1, found). Never raises on missing/unreadable files.
    """
    q = (symbol_name or "").strip()
    if not q or not path or not os.path.isfile(path):
        return "", False
    try:
        res, text = outline_file(path)
    except OSError:
        return "", False

    matches = find_symbols(res, q)
    if not matches:
        return "", False

    # Require exact qualname, exact short name, or separator-aligned suffix so deleted
    # symbols never falsely match unrelated signatures that merely mention the name.
    ql = q.lower()
    strict = [
        s for s in matches
        if s.qualname.lower() == ql
        or s.name.lower() == ql
        or s.qualname.lower().endswith("." + ql)
        or s.qualname.lower().endswith("::" + ql)
    ]
    if not strict:
        return "", False

    sym = strict[0]
    lines = text.splitlines()
    return _compute_symbol_body_sha1_lines(lines, sym.start_line, sym.end_line), True


def compute_file_symbol_body_sha256(
    path: str,
    symbol_name: str,
    *,
    full: bool = False,
) -> tuple[str, bool]:
    """Compute normalized SHA-256 of an exact symbol's body lines in `path`.

    Returns (body_sha256, found). Never raises on missing/unreadable files.
    """
    q = (symbol_name or "").strip()
    if not q or not path or not os.path.isfile(path):
        return "", False
    try:
        res, text = outline_file(path)
    except OSError:
        return "", False

    matches = find_symbols(res, q)
    if not matches:
        return "", False

    ql = q.lower()
    strict = [
        s for s in matches
        if s.qualname.lower() == ql
        or s.name.lower() == ql
        or s.qualname.lower().endswith("." + ql)
        or s.qualname.lower().endswith("::" + ql)
    ]
    if not strict:
        return "", False

    sym = strict[0]
    if not full and sym.body_sha256:
        return sym.body_sha256, True
    lines = text.splitlines()
    return compute_symbol_body_sha256(lines, sym.start_line, sym.end_line, full=full), True

