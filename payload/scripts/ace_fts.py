"""AntiLimity v0.1.3 (ACE) — Watcher-Driven O(k) SQLite WAL FTS5 & Structural Query Engine.

Zero external dependencies (Python 3.10-3.14 stdlib sqlite3 with FTS5 trigram).
Key invariants:
  - Single unified FTS5 database per repo (`fts_<repo_id>.db`, zero `batch_fts_*.db`)
    using `tokenize='trigram'` for camelCase, snake_case, and hex substrings.
  - Watcher-driven O(k) incremental sync via `ace_common.get_dirty_paths` /
    `ace_common.get_fast_repo_fingerprint` (< 5 ms warm, < 3 ms 1-file edit with
    zero `os.scandir` and zero full `files` table scans) while staying 100%
    zero-staleness on external NTFS edits and handle-safe on ephemeral temp paths.
  - Structural query filters (`def:`, `call:`, `comment:`, `code:`, `path:`, `ext:`),
    top-level regex `a|b|c` alternation FTS5 `OR` pushdown, and `bm25(files_fts, 2.0, 1.0)`
    + code-tier hybrid ranking with dead-thread RO connection pruning.
  - Relevance-aware banded file-diversity round-robin hit budgeting, `[Class.method]`
    enclosing-symbol tagging, `[comment]` tagging, and strict UTF-8 byte caps.
"""

from __future__ import annotations

import fnmatch
import os
import re
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import ace_common

ACE_VERSION: str = ace_common.ACE_VERSION
SKIP_DIRS: frozenset[str] = ace_common.ALWAYS_SKIP_DIRS

MAX_FILE_BYTES = 1_048_576  # 1 MiB cap
SCHEMA_VERSION = "0.1.3-trigram-full"

_CODE_EXTS: frozenset[str] = frozenset({
    ".java", ".py", ".pyw", ".pyi",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx",
    ".cs", ".rs", ".go",
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".kt", ".kts", ".lua",
    ".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom", ".tesc", ".tese", ".wgsl",
    ".ps1", ".psm1", ".sh", ".bat", ".cmd",
})
_DOC_EXTS: frozenset[str] = frozenset({".md", ".markdown", ".txt", ".rst", ".adoc"})
_IMPORT_PREFIXES: tuple[str, ...] = (
    "import ", "from ", "using ", "#include", "package ", "use ",
)

_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: dict[str, threading.Lock] = {}


def _get_db_lock(db_path: str) -> threading.Lock:
    key = os.path.normcase(os.path.abspath(db_path))
    with _DB_LOCKS_GUARD:
        lk = _DB_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _DB_LOCKS[key] = lk
        return lk


def norm_path_key(path: str | Path) -> str:
    return ace_common.norm_path_key(path)


def _escape_like(prefix: str) -> str:
    return prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _is_binary_head(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


def _decode_text(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1251")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _is_test_rel(rel_lower: str) -> bool:
    padded = "/" + rel_lower.lstrip("/")
    if any(seg in padded for seg in ("/test/", "/tests/", "/__tests__/", "/spec/", "/fixtures/")):
        return True
    base = os.path.basename(rel_lower)
    return (
        base.startswith("test_")
        or base.endswith(("_test.go", "_test.py", "_test.rs"))
        or ".test." in base
        or ".spec." in base
        or base.endswith("test.java")
        or base.endswith("tests.java")
    )


_STRUCT_MODES: frozenset[str] = frozenset({"def", "call", "comment", "code"})
_LEADING_SCOPE_TOKEN_RE = re.compile(r"^(path|ext):(\S+)\s+(.+)$", re.IGNORECASE | re.DOTALL)
_LEADING_MODE_PREFIX_RE = re.compile(r"^(def|call|comment|code):(.+)$", re.IGNORECASE | re.DOTALL)
_TRAILING_SCOPE_TOKEN_RE = re.compile(r"^(.+?)\s+(path|ext):(\S+)$", re.IGNORECASE | re.DOTALL)
_ESCAPED_STRUCT_PREFIX_RE = re.compile(r"^\\((?:def|call|comment|code|path|ext):.*)$", re.IGNORECASE | re.DOTALL)

_NON_DECL_STMT_KW: frozenset[str] = frozenset({
    "return", "throw", "raise", "yield", "await", "if", "elif", "else", "for", "foreach",
    "while", "until", "unless", "do", "try", "catch", "finally", "switch", "case", "match",
    "when", "with", "import", "from", "package", "using", "include", "delete", "new",
    "assert", "print", "pass", "break", "continue", "goto", "sizeof", "typeof",
    "synchronized", "lock", "fixed", "unchecked", "checked",
})
_DECL_KEYWORD_RE = re.compile(
    r"^\s*(?:(?:export|default|declare|async|public|private|protected|internal|abstract|static|"
    r"final|sealed|open|data|inner|annotation|companion|override|virtual|partial|extern|unsafe|"
    r"inline|constexpr|const|readonly|volatile|transient|suspend|local|pub(?:\([^)]*\))?)\s+)*"
    r"(?:def|class|interface|enum(?:\s+class)?|record|struct|trait|union|namespace|object|type|"
    r"mod|fn|func(?:\s*\([^)]*\))?|function\*?|fun|val|var|let|const|static|typedef|using|"
    r"filter|macro_rules!)\s+(?:[\w.:<>]+(?:::|[.:]))?([A-Za-z_$]\w*)"
)
_C_DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)")
_TYPED_FUNC_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|native|"
    r"default|override|virtual|inline|constexpr|const|extern|friend|explicit|async|suspend|"
    r"unsafe|partial|sealed|readonly|volatile|transient|uniform|in|out|inout|varying|"
    r"attribute|layout\s*\([^)]*\))\s+)*"
    r"(?:template\s*<[^>]*>\s*)?"
    r"(?:(?:unsigned|signed|long|short|struct|enum|class|typename|const)\s+)*"
    r"[A-Za-z_][\w:<>\[\],.?*&~]*\s+"
    r"(?:[A-Za-z_][\w:]*\s*::\s*)?"
    r"([A-Za-z_~]\w*)\s*(?:<[^<>()]*>)?\s*\("
)
_CTOR_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|explicit|constexpr|inline)\s+)+"
    r"([A-Z]\w*)\s*(?:<[^<>()]*>)?\s*\("
)
_METHOD_BRACE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|readonly|abstract|override|async|get|set)\s+)*"
    r"([A-Za-z_$]\w*)\s*(?:<[^<>()]*>)?\s*\([^)]*\)\s*(?::[^{;=]+)?(?:\bthrows\b[^{;=]+)?\{"
)
_TOP_CONST_DECL_RE = re.compile(r"^([A-Z][A-Z0-9_]{2,})\s*(?::[^=]+)?=\s*")
_MOD_FIELD_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|readonly|const|volatile|export)\s+)+"
    r"(?:[A-Za-z_][\w:<>\[\],.?*&]*\s+)?([A-Za-z_$]\w*)\s*(?::[^=]+)?(?:=|;)"
)
_CALL_AFTER_RE = re.compile(r"^\s*(?:<[^<>()]{1,64}>)?\s*\(")
_DECL_BEFORE_RE = re.compile(
    r"(?:^|[\s;])(?:def|class|interface|enum|record|struct|trait|union|namespace|object|type|"
    r"mod|fn|func|function\*?|fun|macro_rules!|#\s*define)\s+$"
)


def _parse_structural_query(raw_query: str, *, is_regex: bool = False) -> dict[str, Any]:
    """Parse optional structural prefixes (`def:`, `call:`, `comment:`, `code:`, `path:`, `ext:`).

    Strips recognized filters while keeping raw literals/regex intact whenever unprefixed,
    escaped (`\\def:...`), or if stripping would produce an empty search term.
    """
    orig = str(raw_query or "").strip()
    if not orig:
        return {
            "raw": "",
            "term": "",
            "struct_mode": "",
            "path_globs": [],
            "exts": frozenset(),
            "has_filters": False,
        }

    # Escaped literal prefix (e.g. "\def:foo") -> literal search without filter
    m_esc = _ESCAPED_STRUCT_PREFIX_RE.match(orig)
    if m_esc and not is_regex:
        return {
            "raw": orig,
            "term": m_esc.group(1),
            "struct_mode": "",
            "path_globs": [],
            "exts": frozenset(),
            "has_filters": False,
        }

    rem = orig
    struct_mode = ""
    path_globs: list[str] = []
    exts_set: set[str] = set()

    def _add_scope(kind: str, val: str) -> None:
        v = val.strip().strip('"').strip("'")
        if not v:
            return
        if kind == "path":
            path_globs.append(v.replace("\\", "/"))
        elif kind == "ext":
            for part in v.split(","):
                p = part.strip().lower()
                if not p:
                    continue
                if not p.startswith("."):
                    p = "." + p
                exts_set.add(p)

    # Consume leading path:/ext: tokens in any order
    for _ in range(8):
        m_sc = _LEADING_SCOPE_TOKEN_RE.match(rem)
        if not m_sc:
            break
        nxt = m_sc.group(3).strip()
        if not nxt:
            break
        _add_scope(m_sc.group(1).lower(), m_sc.group(2))
        rem = nxt

    # Consume optional leading structural mode prefix (def:/call:/comment:/code:)
    m_md = _LEADING_MODE_PREFIX_RE.match(rem)
    if m_md:
        cand_term = m_md.group(2).strip()
        if cand_term:
            struct_mode = m_md.group(1).lower()
            rem = cand_term

    # Consume optional trailing whitespace-delimited path:/ext: filters (except inside free-text comment queries)
    if struct_mode != "comment":
        for _ in range(8):
            m_tr = _TRAILING_SCOPE_TOKEN_RE.match(rem)
            if not m_tr:
                break
            head_t = m_tr.group(1).strip()
            if not head_t:
                break
            _add_scope(m_tr.group(2).lower(), m_tr.group(3))
            rem = head_t

    # Handle case where mode prefix came after a trailing-stripped scope token
    if not struct_mode:
        m_md2 = _LEADING_MODE_PREFIX_RE.match(rem)
        if m_md2 and m_md2.group(2).strip():
            struct_mode = m_md2.group(1).lower()
            rem = m_md2.group(2).strip()

    has_filters = bool(struct_mode or path_globs or exts_set)
    return {
        "raw": orig,
        "term": rem if rem else orig,
        "struct_mode": struct_mode,
        "path_globs": path_globs,
        "exts": frozenset(exts_set),
        "has_filters": has_filters,
    }


def _match_path_globs(rel_posix: str, path_globs: list[str]) -> bool:
    if not path_globs:
        return True
    rel_l = rel_posix.replace("\\", "/").lstrip("./").lower()
    base_l = os.path.basename(rel_l)
    for g_raw in path_globs:
        g = g_raw.replace("\\", "/").lstrip("./").lower()
        if not g:
            continue
        if any(ch in g for ch in "*?["):
            if (
                fnmatch.fnmatch(rel_l, g)
                or fnmatch.fnmatch(base_l, g)
                or fnmatch.fnmatch(rel_l, "*/" + g)
                or fnmatch.fnmatch(rel_l, g.rstrip("/") + "/*")
            ):
                continue
            return False
        g_clean = g.rstrip("/")
        if rel_l == g_clean or rel_l.startswith(g_clean + "/") or ("/" not in g_clean and g_clean in rel_l):
            continue
        return False
    return True


def _strip_line_comment_text(ln: str, ext: str, in_block_comment: bool = False) -> str:
    """Mask comment regions on `ln` with spaces (preserving character offsets)."""
    ranges, _ = ace_common._scan_line_comment_ranges(ln, ext, in_block_comment=in_block_comment)
    if not ranges:
        return ln
    chars = list(ln)
    for s_i, e_i in ranges:
        for k in range(max(0, s_i), min(len(chars), e_i)):
            chars[k] = " "
    return "".join(chars)


def _decl_name_span(
    rel: str,
    ln: str,
    ext: str,
    *,
    in_block_comment: bool = False,
) -> tuple[int, int] | None:
    """Return `(start, end)` character span of the declared symbol name if `ln` is a declaration line."""
    code_ln = _strip_line_comment_text(ln, ext, in_block_comment=in_block_comment)
    st = code_ln.lstrip()
    if not st or st.startswith("@"):
        return None

    m_first = re.match(r"([A-Za-z_]\w*)\b", st)
    if m_first and m_first.group(1).lower() in _NON_DECL_STMT_KW:
        return None

    m_def = _C_DEFINE_RE.match(code_ln)
    if m_def:
        return m_def.span(1)

    m_kw = _DECL_KEYWORD_RE.match(code_ln)
    if m_kw:
        nm = m_kw.group(1)
        if nm.lower() not in _NON_DECL_STMT_KW:
            return m_kw.span(1)

    # Check only signature prefix before '{' so inline body statements never match as decls
    brace_pos = code_ln.find("{")
    sig_prefix = code_ln[: brace_pos + 1] if brace_pos != -1 else code_ln

    m_ctor = _CTOR_DECL_RE.match(sig_prefix)
    if m_ctor and m_ctor.group(1).lower() not in _NON_DECL_STMT_KW:
        return m_ctor.span(1)

    m_tf = _TYPED_FUNC_DECL_RE.match(sig_prefix)
    if m_tf:
        nm = m_tf.group(1)
        before_nm = sig_prefix[: m_tf.start(1)]
        if nm.lower() not in _NON_DECL_STMT_KW and not any(ch in before_nm for ch in ("=", "(", "->", "+", "-", ";")):
            return m_tf.span(1)

    if brace_pos != -1:
        m_mb = _METHOD_BRACE_DECL_RE.match(sig_prefix)
        if m_mb:
            nm = m_mb.group(1)
            if nm.lower() not in _NON_DECL_STMT_KW:
                return m_mb.span(1)

    m_mf = _MOD_FIELD_DECL_RE.match(sig_prefix)
    if m_mf:
        nm = m_mf.group(1)
        before_nm = sig_prefix[: m_mf.start(1)]
        if nm.lower() not in _NON_DECL_STMT_KW and "(" not in before_nm:
            return m_mf.span(1)

    m_tc = _TOP_CONST_DECL_RE.match(code_ln)
    if m_tc:
        return m_tc.span(1)

    return None


def _extract_cdict_decl_windows(cdict: dict[str, Any] | None) -> list[tuple[int, int, str]]:
    """Extract `(start_line, decl_window_end, symbol_name)` spans from a warm ContractCache dict."""
    if not isinstance(cdict, dict):
        return []
    out: list[tuple[int, int, str]] = []
    for cls in (cdict.get("classes") or []):
        if not isinstance(cls, dict):
            continue
        cn = str(cls.get("name") or "")
        s_ln = int(cls.get("start_line") or 0)
        e_ln = int(cls.get("end_line") or s_ln)
        if cn and s_ln > 0:
            out.append((s_ln, min(max(s_ln, e_ln), s_ln + 5), cn))
        for m in (cls.get("methods") or []):
            if not isinstance(m, dict):
                continue
            mn = str(m.get("name") or "")
            ms = int(m.get("start_line") or 0)
            me = int(m.get("end_line") or ms)
            if mn and ms > 0:
                out.append((ms, min(max(ms, me), ms + 5), mn))
        for fld in (cls.get("fields") or []):
            if not isinstance(fld, dict):
                continue
            fn = str(fld.get("name") or "")
            fl = int(fld.get("line") or fld.get("start_line") or 0)
            if fn and fl > 0:
                out.append((fl, fl, fn))
    for fn in (cdict.get("functions") or []):
        if not isinstance(fn, dict):
            continue
        fnn = str(fn.get("name") or "")
        fs = int(fn.get("start_line") or 0)
        fe = int(fn.get("end_line") or fs)
        if fnn and fs > 0:
            out.append((fs, min(max(fs, fe), fs + 5), fnn))
    for cst in (cdict.get("constants") or []):
        if not isinstance(cst, dict):
            continue
        csn = str(cst.get("name") or "")
        cl = int(cst.get("line") or cst.get("start_line") or 0)
        if csn and cl > 0:
            out.append((cl, cl, csn))
    glsl = cdict.get("glsl")
    if isinstance(glsl, dict):
        for fn in (glsl.get("functions") or []):
            if not isinstance(fn, dict):
                continue
            gn = str(fn.get("name") or "")
            gs = int(fn.get("start_line") or 0)
            ge = int(fn.get("end_line") or gs)
            if gn and gs > 0:
                out.append((gs, min(max(gs, ge), gs + 3), gn))
    return out


def _is_decl_line(
    rel: str,
    ln: str,
    rx: re.Pattern[str],
    is_cmt: bool,
    *,
    in_block_comment: bool = False,
    cdict_windows: list[tuple[int, int, str]] | None = None,
    line_no: int = 0,
) -> bool:
    if is_cmt:
        return False
    ext = os.path.splitext(rel)[1].lower()
    if ext in _DOC_EXTS:
        return False
    span = _decl_name_span(rel, ln, ext, in_block_comment=in_block_comment)
    if span is not None and rx.search(ln[span[0] : span[1]]):
        return True
    if cdict_windows and line_no > 0:
        code_ln = _strip_line_comment_text(ln, ext, in_block_comment=in_block_comment)
        st = code_ln.lstrip()
        if st and not st.startswith("@"):
            m_first = re.match(r"([A-Za-z_]\w*)\b", st)
            if not (m_first and m_first.group(1).lower() in _NON_DECL_STMT_KW):
                for s_ln, w_end, sym_name in cdict_windows:
                    if s_ln <= line_no <= w_end and rx.search(sym_name) and sym_name in code_ln:
                        return True
    return False


def _is_call_line(
    rel: str,
    ln: str,
    rx: re.Pattern[str],
    is_cmt: bool,
    *,
    in_block_comment: bool = False,
) -> bool:
    if is_cmt:
        return False
    ext = os.path.splitext(rel)[1].lower()
    if ext in _DOC_EXTS:
        return False
    cmt_ranges, _ = ace_common._scan_line_comment_ranges(ln, ext, in_block_comment=in_block_comment)
    decl_span = _decl_name_span(rel, ln, ext, in_block_comment=in_block_comment)
    for m in rx.finditer(ln):
        ms, me = m.start(), m.end()
        if any(cs <= ms < ce for cs, ce in cmt_ranges):
            continue
        if decl_span is not None and ms < decl_span[1] and me > decl_span[0]:
            continue
        before = ln[:ms]
        if before.rstrip().endswith("@"):
            continue
        if _DECL_BEFORE_RE.search(before):
            continue
        after = ln[me:]
        if _CALL_AFTER_RE.match(after):
            return True
        # Java / C++ method reference `Cls::method` (excluding declaration)
        if ms >= 2 and ln[ms - 2 : ms] == "::" and not before.lstrip().startswith(("class ", "struct ", "namespace ")):
            return True
    return False


def _get_cached_contract_mem_safe(contract_cache: Any, rel_p: str) -> dict[str, Any] | None:
    if contract_cache is None or not rel_p:
        return None
    fn = getattr(contract_cache, "get_cached_contract_mem", None)
    if callable(fn):
        try:
            cd = fn(rel_p)
            return cd if isinstance(cd, dict) else None
        except Exception:
            return None
    mem_lock = getattr(contract_cache, "_mem_lock", None)
    mem_obj = getattr(contract_cache, "mem_cache", None)
    if not isinstance(mem_obj, dict):
        return None
    try:
        if mem_lock is not None:
            with mem_lock:
                hit = mem_obj.get(rel_p)
        else:
            hit = mem_obj.get(rel_p)
        if isinstance(hit, tuple) and len(hit) >= 3 and isinstance(hit[2], dict):
            return hit[2]
    except Exception:
        return None
    return None


def _hit_priority_tier(
    rel: str,
    ln: str,
    is_cmt: bool,
    is_exact_case: bool,
    *,
    struct_mode: str = "",
) -> int:
    """Rank hits so non-comment production code callers always outrank comments/docs
    (and `comment:` mode explicitly ranks comment matches at tier #0/#1)."""
    if struct_mode == "comment":
        if is_cmt:
            return 0 if is_exact_case else 1
        return 5
    if is_cmt:
        return 5
    rel_l = rel.lower()
    ext = os.path.splitext(rel_l)[1]
    if ext in _DOC_EXTS:
        return 4
    st = ln.lstrip()
    if ext in _CODE_EXTS:
        if any(st.startswith(pref) for pref in _IMPORT_PREFIXES):
            return 3
        if _is_test_rel(rel_l):
            return 2
        return 0 if is_exact_case else 1
    return 2


def _schedule_diverse_hits(
    hits_by_file: dict[str, list[dict[str, Any]]],
    max_hits: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Banded BM25 + structural-tier file-diversity round-robin scheduler preventing starvation."""
    if not hits_by_file:
        return [], []

    bands: list[dict[str, list[dict[str, Any]]]] = [{}, {}, {}, {}, {}]
    for rel, flist in hits_by_file.items():
        flist.sort(key=lambda h: (h["tier"], h["line"]))
        for h in flist:
            t = h["tier"]
            b_idx = 0 if t <= 1 else (t - 1)
            bands[b_idx].setdefault(rel, []).append(h)

    selected: list[dict[str, Any]] = []
    overflow: list[dict[str, Any]] = []

    for b_map in bands:
        if not b_map:
            continue
        ordered_files = sorted(
            b_map.keys(),
            key=lambda r: (
                b_map[r][0]["tier"],
                1 if len(b_map[r]) > 8 else 0,
                round(float(b_map[r][0].get("bm25", 0.0)), 4),
                r.lower(),
            ),
        )
        max_depth = max(len(b_map[r]) for r in ordered_files)
        for rnd in range(max_depth):
            for r in ordered_files:
                bucket = b_map[r]
                if rnd < len(bucket):
                    h = bucket[rnd]
                    if len(selected) < max_hits:
                        selected.append(h)
                    else:
                        overflow.append(h)

    return selected, overflow


def _build_skip_fn(repo_root: str, scan_abs: str):
    """Build source-aware directory skip callback preserving ancestor context on subtree scans."""
    rr_key = norm_path_key(repo_root)
    sc_key = norm_path_key(scan_abs)
    if sc_key != rr_key:
        try:
            rel_sub = os.path.relpath(scan_abs, repo_root)
            if rel_sub and rel_sub != "." and not rel_sub.startswith(".."):
                base_parts = tuple(p.lower() for p in Path(rel_sub).parts if p and p != ".")
                if base_parts:
                    return lambda d, rp, _base=base_parts: ace_common.should_skip_dir(d, _base + rp)
        except ValueError:
            pass
    return ace_common.should_skip_dir


def _build_omitted_rollup(
    omitted_counts: dict[str, int],
    shown_files: set[str],
    budget_bytes: int,
) -> tuple[str, list[tuple[str, int]]]:
    """Build deterministic omitted-files list & compact inline rollup fitting <= budget_bytes."""
    if not omitted_counts:
        return "", []
    ordered = sorted(
        omitted_counts.items(),
        key=lambda kv: (0 if kv[0] not in shown_files else 1, -kv[1], kv[0].lower()),
    )
    total_omitted = sum(cnt for _, cnt in ordered)
    unseen = [(r, c) for r, c in ordered if r not in shown_files]

    if unseen:
        f_word = "file" if len(unseen) == 1 else "files"
        prefix = f"  ... [+{total_omitted} hits in {len(unseen)} more {f_word}: "
        suffix = "]"
        parts: list[str] = []
        used = _utf8_len(prefix) + _utf8_len(suffix)
        for idx, (rel, cnt) in enumerate(unseen):
            label = f"{os.path.basename(rel)}({cnt})"
            sep = ", " if parts else ""
            rem_after = len(unseen) - idx - 1
            more_tag = f", +{rem_after} more" if rem_after > 0 else ""
            need = _utf8_len(sep + label)
            if used + need + _utf8_len(more_tag) > budget_bytes:
                if parts:
                    parts.append(f"+{len(unseen) - idx} more")
                else:
                    avail = max(12, budget_bytes - used - 4)
                    parts.append(ace_common._truncate_utf8_head(label, avail, prefer_newline=False) + "...")
                break
            parts.append(label)
            used += need
        rollup = prefix + ", ".join(parts) + suffix
    else:
        rollup = f"  ... [+{total_omitted} more hits in shown files; narrow via glob/path]"
        if _utf8_len(rollup) > budget_bytes:
            rollup = ace_common._truncate_utf8_head(rollup, max(24, budget_bytes - 1), prefer_newline=False) + "]"

    return rollup, ordered


def _extract_regex_anchor(pattern: str) -> Optional[str]:
    """Extract longest >=3-char guaranteed literal run outside groups/classes/alternations/quantifiers."""
    # Bail on verbose mode (?x) or regex comments (?#...) where whitespace/delimiters are non-literal
    if re.search(r"\(\?[a-zA-Z-]*x|\(\?#", pattern):
        return None
    # Bail if top-level alternation '|' exists (handles leading ']' inside [...] / [^...] character classes!)
    depth_p = depth_b = 0
    class_first = False
    escaped = False
    for ch in pattern:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if depth_b == 1:
            if class_first:
                class_first = False
                if ch == "^":
                    class_first = True
                continue
            if ch == "]":
                depth_b = 0
            continue
        if ch == "[":
            depth_b = 1
            class_first = True
        elif ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "|" and depth_p == 0:
            return None

    # Collect top-level literal runs (skipping char classes, groups, optional '?'/'*' tokens)
    runs: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    in_class_first = False
    depth_p = 0
    meta = set(".^$*+?{}[]\\|()")

    while i < n:
        ch = pattern[i]
        if in_class:
            if ch == "\\" and i + 1 < n:
                in_class_first = False
                i += 2
                continue
            if in_class_first:
                in_class_first = False
                if ch == "^":
                    in_class_first = True
                i += 1
                continue
            if ch == "]":
                in_class = False
            i += 1
            continue

        if ch == "[":
            if cur:
                runs.append("".join(cur))
                cur = []
            in_class = True
            in_class_first = True
            i += 1
            continue

        if ch == "(":
            if cur:
                runs.append("".join(cur))
                cur = []
            depth_p += 1
            i += 1
            continue

        if ch == ")":
            if cur:
                runs.append("".join(cur))
                cur = []
            depth_p = max(0, depth_p - 1)
            i += 1
            continue

        if depth_p > 0:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n:
                nxt = pattern[i + 1]
                # BLOCKING #6 + BLOCKING A fix: handle multi-char escapes (\xHH, \uHHHH, \UHHHHHHHH, \N{...}, octal, \g<...>)
                # and ONLY treat escaped non-alphanumeric punctuation (\. \( \_ etc.) as literal!
                if not nxt.isalnum() and nxt != "_":
                    q_next = pattern[i + 2] if i + 2 < n else ""
                    if q_next in ("?", "*", "{"):
                        if cur:
                            runs.append("".join(cur))
                            cur = []
                    else:
                        cur.append(nxt)
                    i += 2
                    continue
                if cur:
                    runs.append("".join(cur))
                    cur = []
                if nxt == "x":
                    i += min(4, n - i)
                elif nxt == "u":
                    i += min(6, n - i)
                elif nxt == "U":
                    i += min(10, n - i)
                elif nxt == "N" and i + 2 < n and pattern[i + 2] == "{":
                    end_n = pattern.find("}", i + 3)
                    i = (end_n + 1) if end_n != -1 else n
                elif nxt == "g" and i + 2 < n and pattern[i + 2] == "<":
                    end_g = pattern.find(">", i + 3)
                    i = (end_g + 1) if end_g != -1 else n
                elif nxt in "0123456789":
                    m_oct = re.match(r"\\[0-9]{1,3}", pattern[i:])
                    i += len(m_oct.group(0)) if m_oct else 2
                else:
                    i += 2
                continue
            i += 1
            continue

        if ch == "{":
            # Support both {m}, {m,}, {m,n} AND Python's {,n} (0..n)!
            m_q = re.match(r"\{(?:\d+(?:,\d*)?|,\d+)\}", pattern[i:])
            if m_q:
                # Quantifier {m} / {m,} / {m,n}: previous char may be repeated or optional ({0,...})
                if cur:
                    cur.pop()
                    if cur:
                        runs.append("".join(cur))
                        cur = []
                i += len(m_q.group(0))
                continue
            if cur:
                runs.append("".join(cur))
                cur = []
            i += 1
            continue

        if ch in meta:
            if ch in ("?", "*") and cur:
                # Previous char was optional/quantified -> drop last char
                cur.pop()
            if cur:
                runs.append("".join(cur))
                cur = []
            i += 1
            continue

        cur.append(ch)
        i += 1

    if cur:
        runs.append("".join(cur))

    best = max(runs, key=len) if runs else ""
    return best if len(best) >= 3 else None


def _split_top_level_alternations(pattern: str) -> list[str]:
    """Split regex pattern on top-level unescaped '|' outside (...) and [...]."""
    branches: list[str] = []
    cur: list[str] = []
    depth_p = 0
    depth_b = 0
    class_first = False
    escaped = False

    for ch in pattern:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if depth_b == 1:
            cur.append(ch)
            if class_first:
                class_first = False
                if ch == "^":
                    class_first = True
                continue
            if ch == "]":
                depth_b = 0
            continue
        if ch == "[":
            depth_b = 1
            class_first = True
            cur.append(ch)
        elif ch == "(":
            depth_p += 1
            cur.append(ch)
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
            cur.append(ch)
        elif ch == "|" and depth_p == 0:
            branches.append("".join(cur))
            cur = []
        else:
            cur.append(ch)

    branches.append("".join(cur))
    return branches


def _unwrap_single_outer_group(pattern: str) -> str:
    """Unwrap one balanced non-lookaround outer `(...)` or `(?:...)` group if unquantified."""
    s = pattern.strip()
    if len(s) < 3 or s[0] != "(" or s[-1] != ")":
        return pattern
    # Never unwrap lookarounds or inline flag/comment headers unless `(?:...)`
    if s.startswith("(?"):
        if not s.startswith("(?:"):
            return pattern
        inner_start = 3
    else:
        inner_start = 1

    depth_p = 0
    depth_b = 0
    class_first = False
    escaped = False
    for idx, ch in enumerate(s):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if depth_b == 1:
            if class_first:
                class_first = False
                if ch == "^":
                    class_first = True
                continue
            if ch == "]":
                depth_b = 0
            continue
        if ch == "[":
            depth_b = 1
            class_first = True
        elif ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p -= 1
            if depth_p == 0:
                if idx != len(s) - 1:
                    return pattern
                return s[inner_start:-1]
    return pattern


def _extract_regex_anchors_or(pattern: str) -> list[str] | None:
    """Extract 2..8 guaranteed >=3-char literal anchors for top-level `a|b|c` FTS5 OR pushdown.

    Returns None unless EVERY branch yields a guaranteed >=3-char literal run (zero false negatives).
    """
    if not pattern or re.search(r"\(\?[a-zA-Z-]*x|\(\?#", pattern):
        return None

    cand = pattern
    branches = _split_top_level_alternations(cand)
    if len(branches) < 2:
        unwrapped = _unwrap_single_outer_group(cand)
        if unwrapped != cand:
            branches = _split_top_level_alternations(unwrapped)
    if not (2 <= len(branches) <= 8):
        return None

    anchors: list[str] = []
    seen_low: set[str] = set()
    for br in branches:
        a = _extract_regex_anchor(br)
        if not a or len(a) < 3:
            return None
        al = a.lower()
        if al not in seen_low:
            seen_low.add(al)
            anchors.append(a)
    return anchors if anchors else None


def _fts_quote_trigram(literal: str) -> str:
    return '"' + literal.replace('"', '""') + '"'


def _db_file_sig(db_path: str) -> tuple[int, int, int, int]:
    """Lightweight (mtime_ns, size) signature for DB + WAL file (for unpinned ephemeral RO conns)."""
    try:
        st1 = os.stat(db_path)
        m1, s1 = int(st1.st_mtime_ns), int(st1.st_size)
    except OSError:
        return (0, -1, 0, -1)
    try:
        st2 = os.stat(db_path + "-wal")
        m2, s2 = int(st2.st_mtime_ns), int(st2.st_size)
        if s2 == 0:
            m2 = 0
    except OSError:
        m2, s2 = 0, 0
    return (m1, s1, m2, s2)


class AceFtsEngine:
    """Unified zero-staleness FTS5 trigram engine backed by `fts_<repo_id>.db`."""

    def __init__(
        self,
        cache_dir: str | Path | None = None,
        state_db_path: str | Path | None = None,
    ) -> None:
        resolved_cache = (
            os.fspath(cache_dir)
            if cache_dir is not None
            else str(ace_common.resolve_ace_cache_dir())
        )
        self.cache_dir: str = resolved_cache
        self.state_db_path: str = (
            os.fspath(state_db_path)
            if state_db_path is not None
            else os.path.join(self.cache_dir, "ace_state.db")
        )
        self._state_lock = threading.Lock()
        # (db_key, scan_key) -> (fp_sha1, last_sync_ns, indexed_total, db_data_ver)
        self._fp_cache: dict[tuple[str, str], tuple[str, int, int, int]] = {}
        # (db_key, scan_key) -> watcher state dict for O(1) noop & O(k) dirty-path sync
        self._watch_cache: dict[tuple[str, str], dict[str, Any]] = {}
        # (thread_id, db_key) -> (persistent RO sqlite3.Connection, per-conn RLock) for non-ephemeral repos ONLY
        self._ro_conns: dict[tuple[int, str], tuple[sqlite3.Connection, threading.RLock]] = {}

    def close(self) -> None:
        """Close all cached read-only SQLite connections cleanly (cross-thread safe)."""
        with self._state_lock:
            entries = list(self._ro_conns.values())
            self._ro_conns.clear()
            self._fp_cache.clear()
            self._watch_cache.clear()
        for c, clk in entries:
            with clk:
                try:
                    c.close()
                except Exception:
                    pass

    def __enter__(self) -> "AceFtsEngine":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _db_path_for(self, root_dir: str | Path) -> str:
        repo_id, _ = ace_common.ace_repo_id(os.path.abspath(os.fspath(root_dir)))
        return os.path.join(self.cache_dir, f"fts_{repo_id}.db")

    def _is_ephemeral(self, repo_root: str, db_path: str) -> bool:
        return ace_common.is_ephemeral_repo_path(repo_root) or ace_common.is_ephemeral_repo_path(db_path)

    def _open_ro_conn(self, db_path: str) -> sqlite3.Connection:
        uri = "file:" + quote(str(Path(db_path).resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
        try:
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("PRAGMA temp_store=MEMORY")
            con.execute("PRAGMA mmap_size=33554432")
            return con
        except Exception:
            try:
                con.close()
            except Exception:
                pass
            raise

    def _prune_dead_ro_conns(self) -> None:
        """Prune RO connections owned by dead threads when pool exceeds 16 entries (Fixes B8)."""
        live_tids = {t.ident for t in threading.enumerate() if t.ident is not None}
        to_close: list[tuple[sqlite3.Connection, threading.RLock]] = []
        with self._state_lock:
            if len(self._ro_conns) <= 16:
                return
            dead_keys = [k for k in self._ro_conns if k[0] not in live_tids]
            for dk in dead_keys:
                pair = self._ro_conns.pop(dk, None)
                if pair is not None:
                    to_close.append(pair)
        for c, clk in to_close:
            with clk:
                try:
                    c.close()
                except Exception:
                    pass

    def _acquire_ro_conn(self, db_path: str, ephemeral: bool) -> tuple[sqlite3.Connection, threading.RLock, bool]:
        """Return (ro_conn, conn_lock, must_close). Never caches connections for ephemeral paths."""
        if ephemeral:
            return self._open_ro_conn(db_path), threading.RLock(), True
        db_key = norm_path_key(db_path)
        tid = threading.get_ident()
        ck = (tid, db_key)
        with self._state_lock:
            entry = self._ro_conns.get(ck)
        if entry is not None:
            con, clk = entry
            with clk:
                try:
                    con.execute("PRAGMA data_version").fetchone()
                    return con, clk, False
                except Exception:
                    with self._state_lock:
                        if self._ro_conns.get(ck) is entry:
                            self._ro_conns.pop(ck, None)
                    try:
                        con.close()
                    except Exception:
                        pass
        fresh = self._open_ro_conn(db_path)
        fresh_lk = threading.RLock()
        need_prune = False
        with self._state_lock:
            old_entry = self._ro_conns.get(ck)
            self._ro_conns[ck] = (fresh, fresh_lk)
            need_prune = len(self._ro_conns) > 16
        if old_entry is not None and old_entry[0] is not fresh:
            with old_entry[1]:
                try:
                    old_entry[0].close()
                except Exception:
                    pass
        if need_prune:
            self._prune_dead_ro_conns()
        return fresh, fresh_lk, False

    def _open_db(self, db_path: str) -> sqlite3.Connection:
        db_exists = os.path.isfile(db_path) and os.path.getsize(db_path) > 0
        con = ace_common.open_sqlite_wal(db_path, init_wal=not db_exists, timeout=10.0, check_same_thread=False)
        try:
            def _ensure_schema() -> None:
                con.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
                row = con.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
                if not row or row[0] != SCHEMA_VERSION:
                    con.execute("DROP TABLE IF EXISTS files_fts")
                    con.execute("DROP TABLE IF EXISTS files")
                    con.execute(
                        "CREATE TABLE files ("
                        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
                        "  norm_path TEXT UNIQUE NOT NULL,"
                        "  rel_path TEXT NOT NULL,"
                        "  mtime_ns INTEGER NOT NULL,"
                        "  size_bytes INTEGER NOT NULL,"
                        "  indexed_at_ns INTEGER NOT NULL"
                        ")"
                    )
                    con.execute(
                        "CREATE VIRTUAL TABLE files_fts USING fts5("
                        "  rel_path, content, tokenize='trigram'"
                        ")"
                    )
                    con.execute(
                        "INSERT OR REPLACE INTO meta(k, v) VALUES ('schema_version', ?)",
                        (SCHEMA_VERSION,),
                    )

            row_fast = None
            try:
                row_fast = con.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
            except sqlite3.OperationalError:
                row_fast = None
            if not row_fast or row_fast[0] != SCHEMA_VERSION:
                ace_common.sqlite_write_immediate(con, db_path, _ensure_schema)
            return con
        except Exception:
            try:
                con.close()
            except Exception:
                pass
            raise

    def _load_mutations(self) -> dict[str, int]:
        if not self.state_db_path or not os.path.exists(self.state_db_path):
            return {}
        if not ace_common.is_ephemeral_repo_path(self.state_db_path):
            try:
                return ace_common.get_state_pool(self.state_db_path).get_mutations_snapshot()
            except Exception:
                pass
        try:
            uri = "file:" + quote(str(Path(self.state_db_path).resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=2.0, check_same_thread=False)
            try:
                rows = con.execute("SELECT norm_path, mutated_at_ns FROM file_mutations").fetchall()
                return {str(r[0]): int(r[1]) for r in rows}
            finally:
                con.close()
        except Exception:
            return {}

    def _sync_dirty_paths(
        self,
        db_path: str,
        repo_root: str,
        dirty_rels: list[str],
        scan_start_ns: int,
        ephemeral: bool,
        *,
        return_rw_conn: bool = False,
    ) -> tuple[sqlite3.Connection, threading.RLock, bool, dict[str, Any], int, bool]:
        """O(k) incremental FTS5 delta sync updating ONLY `dirty_rels` (0 os.scandir, 0 full table scan)."""
        to_upsert: list[tuple[str, str, int, int, str]] = []
        to_delete_nps: list[str] = []
        skipped_large = 0
        had_read_err = False

        for raw_rel in dirty_rels:
            rel = str(raw_rel or "").replace("\\", "/").strip("/")
            if not rel or rel.startswith("../") or rel == "..":
                continue
            parts = [p for p in rel.split("/") if p]
            if not parts:
                continue
            rel_parts_lower: tuple[str, ...] = ()
            skipped_dir = False
            for seg in parts[:-1]:
                if ace_common.should_skip_dir(seg, rel_parts_lower):
                    skipped_dir = True
                    break
                rel_parts_lower = rel_parts_lower + (seg.lower(),)
            if skipped_dir:
                continue

            full_path = os.path.join(repo_root, *parts)
            np = norm_path_key(full_path)

            if ace_common.is_reparse_or_link(full_path):
                to_delete_nps.append(np)
                continue
            try:
                st = os.lstat(full_path)
            except (FileNotFoundError, NotADirectoryError):
                to_delete_nps.append(np)
                continue
            except OSError:
                had_read_err = True
                continue

            mode = st.st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                to_delete_nps.append(np)
                continue
            mtime_ns = int(st.st_mtime_ns)
            size_bytes = int(st.st_size)
            if size_bytes > MAX_FILE_BYTES:
                skipped_large += 1
                to_delete_nps.append(np)
                continue

            try:
                with open(full_path, "rb") as fh:
                    raw = fh.read(MAX_FILE_BYTES + 1)
            except FileNotFoundError:
                to_delete_nps.append(np)
                continue
            except OSError:
                had_read_err = True
                continue
            if len(raw) > MAX_FILE_BYTES:
                skipped_large += 1
                to_delete_nps.append(np)
                continue
            if _is_binary_head(raw):
                to_delete_nps.append(np)
                continue
            to_upsert.append((np, "/".join(parts), mtime_ns, size_bytes, _decode_text(raw)))

        with _get_db_lock(db_path):
            con = self._open_db(db_path)
            try:
                all_target_nps = list(dict.fromkeys([u[0] for u in to_upsert] + to_delete_nps))
                existing_ids: dict[str, int] = {}
                if all_target_nps:
                    qm = ",".join("?" for _ in all_target_nps)
                    rows = con.execute(
                        f"SELECT id, norm_path FROM files WHERE norm_path IN ({qm})",
                        all_target_nps,
                    ).fetchall()
                    existing_ids = {str(r[1]): int(r[0]) for r in rows}

                del_ids = [existing_ids[np_k] for np_k in to_delete_nps if np_k in existing_ids]
                now_ns = scan_start_ns

                if to_upsert or del_ids:
                    def _apply_k_delta() -> int:
                        for rid in del_ids:
                            con.execute("DELETE FROM files_fts WHERE rowid=?", (rid,))
                            con.execute("DELETE FROM files WHERE id=?", (rid,))
                        for np_k, rel_p, m_ns, sz_b, content in to_upsert:
                            rid = existing_ids.get(np_k)
                            if rid is None:
                                cur_r = con.execute("SELECT id FROM files WHERE norm_path=?", (np_k,)).fetchone()
                                rid = int(cur_r[0]) if cur_r is not None else None
                            if rid is not None:
                                con.execute("DELETE FROM files_fts WHERE rowid=?", (rid,))
                                con.execute(
                                    "UPDATE files SET rel_path=?, mtime_ns=?, size_bytes=?, indexed_at_ns=? WHERE id=?",
                                    (rel_p, m_ns, sz_b, now_ns, rid),
                                )
                                con.execute(
                                    "INSERT INTO files_fts(rowid, rel_path, content) VALUES (?, ?, ?)",
                                    (rid, rel_p, content),
                                )
                            else:
                                cur = con.execute(
                                    "INSERT INTO files(norm_path, rel_path, mtime_ns, size_bytes, indexed_at_ns) "
                                    "VALUES (?, ?, ?, ?, ?)",
                                    (np_k, rel_p, m_ns, sz_b, now_ns),
                                )
                                rid = int(cur.lastrowid)
                                con.execute(
                                    "INSERT INTO files_fts(rowid, rel_path, content) VALUES (?, ?, ?)",
                                    (rid, rel_p, content),
                                )
                        tot_r = con.execute("SELECT COUNT(*) FROM files").fetchone()
                        tot_cnt = int(tot_r[0]) if tot_r else 0
                        # Clear repo_fp so external non-watcher processes rescan cleanly while last_sync_ns stays fresh
                        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('repo_fp', '')")
                        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('last_sync_ns', ?)", (str(now_ns),))
                        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('indexed_total', ?)", (str(tot_cnt),))
                        return tot_cnt

                    indexed_total = int(ace_common.sqlite_write_immediate(con, db_path, _apply_k_delta))
                    if del_ids:
                        ace_common.maybe_incremental_vacuum(con, 200)
                else:
                    tot_r = con.execute("SELECT COUNT(*) FROM files").fetchone()
                    indexed_total = int(tot_r[0]) if tot_r else 0

                stats: dict[str, Any] = {
                    "indexed_total": indexed_total,
                    "updated": len(to_upsert),
                    "deleted": len(del_ids),
                    "skipped_large": skipped_large,
                    "fast_path": False,
                    "delta_sync": True,
                    "dirty_count": len(dirty_rels),
                }
                if return_rw_conn:
                    return con, threading.RLock(), True, stats, indexed_total, had_read_err
                con.close()
            except Exception:
                try:
                    con.close()
                except Exception:
                    pass
                raise

        ro_con, ro_lk, ro_close = self._acquire_ro_conn(db_path, ephemeral)
        return ro_con, ro_lk, ro_close, stats, indexed_total, had_read_err

    def _sync_internal(
        self,
        root_dir: str | Path,
        scan_dir: Optional[str | Path] = None,
        *,
        return_rw_conn: bool = False,
    ) -> tuple[sqlite3.Connection, threading.RLock, bool, dict[str, Any]]:
        """Watcher-driven O(1) noop / O(k) dirty-path delta sync with zero-staleness fallback."""
        root_abs = os.path.abspath(os.fspath(root_dir))
        scan_abs = os.path.abspath(os.fspath(scan_dir)) if scan_dir else root_abs
        repo_id, repo_root = ace_common.ace_repo_id(root_abs)
        db_path = os.path.join(self.cache_dir, f"fts_{repo_id}.db")
        db_key = norm_path_key(db_path)
        scan_key = norm_path_key(scan_abs)
        rr_key = norm_path_key(repo_root)
        is_subtree = scan_key != rr_key
        sub_prefix = scan_key if scan_key.endswith(os.sep) else (scan_key + os.sep)
        ephemeral = self._is_ephemeral(repo_root, db_path)

        scan_start_ns = time.time_ns()
        mutations = self._load_mutations()

        max_mut_ns = 0
        if mutations:
            for m_np, m_ns in mutations.items():
                if m_np == scan_key or m_np.startswith(sub_prefix):
                    if m_ns > max_mut_ns:
                        max_mut_ns = m_ns

        # --- Tier 0 / Tier 1: Watcher-driven O(1) hot noop (< 0.3 ms) & O(k) dirty-path sync (< 3 ms) ---
        with self._state_lock:
            w_cached = dict(self._watch_cache.get((db_key, scan_key)) or {})

        if w_cached and int(w_cached.get("watch_gen") or 0) > 0 and os.path.isfile(db_path):
            prev_gen = int(w_cached["watch_gen"])
            prev_hgen = int(w_cached.get("head_gen") or 0)
            prev_sync_ns = int(w_cached.get("last_sync_ns") or 0)
            prev_idx_tot = int(w_cached.get("indexed_total") or 0)
            delta = ace_common.get_dirty_paths(repo_root, prev_gen, prev_hgen, max_dirty=32)

            if delta.watch_active and not delta.needs_full_rescan:
                # Merge any file_mutations newer than prev_sync_ns into dirty set (zero-staleness guarantee)
                dirty_list: list[str] = list(delta.dirty_rels)
                mut_overflow = False
                if max_mut_ns > prev_sync_ns and mutations:
                    rr_pref = rr_key if rr_key.endswith(os.sep) else (rr_key + os.sep)
                    seen_d = {d.lower() for d in dirty_list}
                    for m_np, m_ns in mutations.items():
                        if m_ns <= prev_sync_ns:
                            continue
                        if m_np.startswith(rr_pref):
                            rel_m = m_np[len(rr_pref):].replace("\\", "/").strip("/")
                            if rel_m and rel_m.lower() not in seen_d:
                                seen_d.add(rel_m.lower())
                                dirty_list.append(rel_m)
                                if len(dirty_list) > 32:
                                    mut_overflow = True
                                    break

                # Tier 0: Hot watcher noop (0 os.scandir, 0 write locks)
                if not dirty_list and not mut_overflow and max_mut_ns <= prev_sync_ns:
                    if not return_rw_conn:
                        ro_con: sqlite3.Connection | None = None
                        ro_lk: threading.RLock | None = None
                        ro_close = True
                        try:
                            ro_con, ro_lk, ro_close = self._acquire_ro_conn(db_path, ephemeral)
                            with ro_lk:
                                cur_dver = int(ro_con.execute("PRAGMA data_version").fetchone()[0])
                            if ro_close:
                                db_ok = _db_file_sig(db_path) == w_cached.get("db_sig")
                            else:
                                db_ok = cur_dver == int(w_cached.get("db_data_ver") or -1)
                            if db_ok:
                                if delta.git_head_gen != prev_hgen:
                                    with self._state_lock:
                                        ent = self._watch_cache.get((db_key, scan_key))
                                        if ent is not None:
                                            ent["head_gen"] = int(delta.git_head_gen)
                                return ro_con, ro_lk, ro_close, {
                                    "indexed_total": prev_idx_tot,
                                    "updated": 0,
                                    "deleted": 0,
                                    "skipped_large": 0,
                                    "fast_path": True,
                                    "watch_noop": True,
                                }
                            if ro_close:
                                ro_con.close()
                        except Exception:
                            if ro_con is not None and ro_close:
                                try:
                                    ro_con.close()
                                except Exception:
                                    pass
                    else:
                        if _db_file_sig(db_path) == w_cached.get("db_sig"):
                            con_rw = self._open_db(db_path)
                            return con_rw, threading.RLock(), True, {
                                "indexed_total": prev_idx_tot,
                                "updated": 0,
                                "deleted": 0,
                                "skipped_large": 0,
                                "fast_path": True,
                                "watch_noop": True,
                            }

                # Tier 1: O(k) dirty-path delta sync (1..32 dirty files, 0 os.scandir, 0 full table scan!)
                elif 1 <= len(dirty_list) <= 32 and not mut_overflow:
                    # Anchor gen_before BEFORE reading dirty files so concurrent edits re-trigger next call
                    gen_before = int(delta.gen)
                    hgen_before = int(delta.git_head_gen)
                    ro_con, ro_lk, ro_close, k_stats, new_tot, had_err = self._sync_dirty_paths(
                        db_path,
                        repo_root,
                        dirty_list,
                        scan_start_ns,
                        ephemeral,
                        return_rw_conn=return_rw_conn,
                    )
                    if not had_err:
                        cur_dver = 0
                        if not return_rw_conn:
                            with ro_lk:
                                try:
                                    cur_dver = int(ro_con.execute("PRAGMA data_version").fetchone()[0])
                                except Exception:
                                    cur_dver = 0
                        new_sig = _db_file_sig(db_path)
                        with self._state_lock:
                            self._watch_cache[(db_key, scan_key)] = {
                                "watch_gen": gen_before,
                                "head_gen": hgen_before,
                                "last_sync_ns": scan_start_ns,
                                "indexed_total": new_tot,
                                "db_data_ver": cur_dver,
                                "db_sig": new_sig,
                            }
                            self._fp_cache.pop((db_key, scan_key), None)
                    return ro_con, ro_lk, ro_close, k_stats

        # --- Tier 2: Arm watcher + fast repo fingerprint & full delta/cold sync fallback ---
        watcher = ace_common.get_repo_watcher(repo_root)
        gen_before, hgen_before = watcher.current_gen() if watcher is not None else (0, 0)

        skip_fn = _build_skip_fn(repo_root, scan_abs)
        fp_sha1, walked_files = ace_common.get_fast_repo_fingerprint(scan_abs, skip_fn=skip_fn)

        # Fast path: file-level fingerprint matches cached state & no newer mutations -> ZERO write locks!
        if not return_rw_conn and os.path.isfile(db_path):
            ro_con = None
            ro_lk = None
            ro_close = True
            try:
                ro_con, ro_lk, ro_close = self._acquire_ro_conn(db_path, ephemeral)
                with ro_lk:
                    cur_dver = int(ro_con.execute("PRAGMA data_version").fetchone()[0])
                    with self._state_lock:
                        cached = self._fp_cache.get((db_key, scan_key))
                    if (
                        cached is not None
                        and cached[0] == fp_sha1
                        and max_mut_ns <= cached[1]
                        and cached[3] == cur_dver
                    ):
                        if gen_before > 0:
                            with self._state_lock:
                                self._watch_cache[(db_key, scan_key)] = {
                                    "watch_gen": gen_before,
                                    "head_gen": hgen_before,
                                    "last_sync_ns": cached[1],
                                    "indexed_total": cached[2],
                                    "db_data_ver": cur_dver,
                                    "db_sig": _db_file_sig(db_path),
                                }
                        return ro_con, ro_lk, ro_close, {
                            "indexed_total": cached[2],
                            "updated": 0,
                            "deleted": 0,
                            "skipped_large": 0,
                            "fast_path": True,
                        }

                    if not is_subtree:
                        meta_rows = dict(
                            ro_con.execute(
                                "SELECT k, v FROM meta WHERE k IN ('schema_version', 'repo_fp', 'last_sync_ns', 'indexed_total')"
                            ).fetchall()
                        )
                        if (
                            meta_rows.get("schema_version") == SCHEMA_VERSION
                            and meta_rows.get("repo_fp") == fp_sha1
                            and fp_sha1 != ""
                            and max_mut_ns <= int(meta_rows.get("last_sync_ns") or "0")
                        ):
                            sync_ns = int(meta_rows.get("last_sync_ns") or "0")
                            idx_tot = int(meta_rows.get("indexed_total") or "0")
                            with self._state_lock:
                                self._fp_cache[(db_key, scan_key)] = (fp_sha1, sync_ns, idx_tot, cur_dver)
                                if gen_before > 0:
                                    self._watch_cache[(db_key, scan_key)] = {
                                        "watch_gen": gen_before,
                                        "head_gen": hgen_before,
                                        "last_sync_ns": sync_ns,
                                        "indexed_total": idx_tot,
                                        "db_data_ver": cur_dver,
                                        "db_sig": _db_file_sig(db_path),
                                    }
                            return ro_con, ro_lk, ro_close, {
                                "indexed_total": idx_tot,
                                "updated": 0,
                                "deleted": 0,
                                "skipped_large": 0,
                                "fast_path": True,
                            }
                if ro_close:
                    ro_con.close()
            except Exception:
                if ro_con is not None and ro_close:
                    try:
                        ro_con.close()
                    except Exception:
                        pass

        # Delta / cold sync path (reuses `walked_files` directly — zero second filesystem walk!)
        with _get_db_lock(db_path):
            con = self._open_db(db_path)
            try:
                if is_subtree:
                    like_pat = _escape_like(sub_prefix) + "%"
                    existing_rows = con.execute(
                        "SELECT id, norm_path, mtime_ns, size_bytes, indexed_at_ns "
                        "FROM files WHERE norm_path LIKE ? ESCAPE '\\'",
                        (like_pat,),
                    ).fetchall()
                else:
                    existing_rows = con.execute(
                        "SELECT id, norm_path, mtime_ns, size_bytes, indexed_at_ns FROM files"
                    ).fetchall()

                existing: dict[str, tuple[int, int, int, int]] = {
                    str(r[1]): (int(r[0]), int(r[2]), int(r[3]), int(r[4])) for r in existing_rows
                }

                seen: set[str] = set()
                to_upsert: list[tuple[str, str, int, int, str]] = []
                skipped_large = 0
                had_read_err = False

                for rel_under_scan, mtime_ns, size_bytes in walked_files:
                    if size_bytes > MAX_FILE_BYTES:
                        skipped_large += 1
                        continue
                    full_path = os.path.join(scan_abs, rel_under_scan.replace("/", os.sep))
                    np = norm_path_key(full_path)
                    prev = existing.get(np)
                    mut_ns = mutations.get(np, 0)
                    if (
                        prev is not None
                        and prev[1] == mtime_ns
                        and prev[2] == size_bytes
                        and mut_ns <= prev[3]
                    ):
                        seen.add(np)
                        continue

                    try:
                        with open(full_path, "rb") as fh:
                            raw = fh.read(MAX_FILE_BYTES + 1)
                    except OSError:
                        had_read_err = True
                        if prev is not None:
                            seen.add(np)
                        continue
                    if len(raw) > MAX_FILE_BYTES:
                        skipped_large += 1
                        continue
                    if _is_binary_head(raw):
                        continue
                    seen.add(np)
                    rel_base = repo_root if (np == rr_key or np.startswith(rr_key + os.sep)) else root_abs
                    rel = os.path.relpath(full_path, rel_base).replace("\\", "/")
                    to_upsert.append((np, rel, mtime_ns, size_bytes, _decode_text(raw)))

                to_delete = [existing[np][0] for np in existing.keys() if np not in seen]

                stored_fp_row = (
                    con.execute("SELECT v FROM meta WHERE k='repo_fp'").fetchone()
                    if not is_subtree
                    else None
                )
                need_meta_update = (not is_subtree) and (not had_read_err) and (
                    stored_fp_row is None or stored_fp_row[0] != fp_sha1 or max_mut_ns > 0
                )

                if to_upsert or to_delete or need_meta_update:
                    now_ns = scan_start_ns

                    def _apply_delta() -> int:
                        for rid in to_delete:
                            con.execute("DELETE FROM files_fts WHERE rowid=?", (rid,))
                            con.execute("DELETE FROM files WHERE id=?", (rid,))
                        for np_k, rel_p, m_ns, sz_b, content in to_upsert:
                            cur_row = con.execute("SELECT id FROM files WHERE norm_path=?", (np_k,)).fetchone()
                            if cur_row is not None:
                                rid = int(cur_row[0])
                                con.execute("DELETE FROM files_fts WHERE rowid=?", (rid,))
                                con.execute(
                                    "UPDATE files SET rel_path=?, mtime_ns=?, size_bytes=?, indexed_at_ns=? WHERE id=?",
                                    (rel_p, m_ns, sz_b, now_ns, rid),
                                )
                                con.execute(
                                    "INSERT INTO files_fts(rowid, rel_path, content) VALUES (?, ?, ?)",
                                    (rid, rel_p, content),
                                )
                            else:
                                cur = con.execute(
                                    "INSERT INTO files(norm_path, rel_path, mtime_ns, size_bytes, indexed_at_ns) "
                                    "VALUES (?, ?, ?, ?, ?)",
                                    (np_k, rel_p, m_ns, sz_b, now_ns),
                                )
                                rid = int(cur.lastrowid)
                                con.execute(
                                    "INSERT INTO files_fts(rowid, rel_path, content) VALUES (?, ?, ?)",
                                    (rid, rel_p, content),
                                )
                        tot_r = con.execute("SELECT COUNT(*) FROM files").fetchone()
                        tot_cnt = int(tot_r[0]) if tot_r else 0
                        if not is_subtree and not had_read_err:
                            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('repo_fp', ?)", (fp_sha1,))
                            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('last_sync_ns', ?)", (str(now_ns),))
                            con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('indexed_total', ?)", (str(tot_cnt),))
                        return tot_cnt

                    indexed_total = int(ace_common.sqlite_write_immediate(con, db_path, _apply_delta))
                    if to_delete:
                        ace_common.maybe_incremental_vacuum(con, 200)
                else:
                    tot_r = con.execute("SELECT COUNT(*) FROM files").fetchone()
                    indexed_total = int(tot_r[0]) if tot_r else 0

                stats: dict[str, Any] = {
                    "indexed_total": indexed_total,
                    "updated": len(to_upsert),
                    "deleted": len(to_delete),
                    "skipped_large": skipped_large,
                    "fast_path": False,
                }
                if return_rw_conn:
                    if not had_read_err and gen_before > 0:
                        with self._state_lock:
                            self._watch_cache[(db_key, scan_key)] = {
                                "watch_gen": gen_before,
                                "head_gen": hgen_before,
                                "last_sync_ns": scan_start_ns,
                                "indexed_total": indexed_total,
                                "db_data_ver": 0,
                                "db_sig": _db_file_sig(db_path),
                            }
                    return con, threading.RLock(), True, stats

                con.close()
            except Exception:
                try:
                    con.close()
                except Exception:
                    pass
                raise

        ro_con, ro_lk, ro_close = self._acquire_ro_conn(db_path, ephemeral)
        if not had_read_err:
            with ro_lk:
                try:
                    cur_dver = int(ro_con.execute("PRAGMA data_version").fetchone()[0])
                    new_sig = _db_file_sig(db_path)
                    with self._state_lock:
                        self._fp_cache[(db_key, scan_key)] = (fp_sha1, scan_start_ns, indexed_total, cur_dver)
                        if gen_before > 0:
                            self._watch_cache[(db_key, scan_key)] = {
                                "watch_gen": gen_before,
                                "head_gen": hgen_before,
                                "last_sync_ns": scan_start_ns,
                                "indexed_total": indexed_total,
                                "db_data_ver": cur_dver,
                                "db_sig": new_sig,
                            }
                except Exception:
                    pass
        return ro_con, ro_lk, ro_close, stats

    def sync(
        self,
        root_dir: str | Path,
        scan_dir: Optional[str | Path] = None,
    ) -> tuple[sqlite3.Connection, dict[str, int]]:
        """Incrementally sync workspace (or scoped subtree); returns caller-owned connection + stats."""
        con, _clk, _must_close, stats = self._sync_internal(root_dir, scan_dir, return_rw_conn=True)
        return con, {
            "indexed_total": int(stats.get("indexed_total", 0)),
            "updated": int(stats.get("updated", 0)),
            "deleted": int(stats.get("deleted", 0)),
            "skipped_large": int(stats.get("skipped_large", 0)),
        }

    def _query_candidates(
        self,
        con: sqlite3.Connection,
        anchor: Optional[str],
        is_subtree: bool,
        like_pat: str,
        *,
        or_anchors: Optional[list[str]] = None,
    ) -> tuple[list[tuple[str, str, float]], str]:
        """Fetch `(rel_path, content, bm25_score)` candidate rows from SQLite `files_fts`."""
        plan = "direct_scan"
        q_fts: Optional[str] = None
        if anchor is not None:
            plan = "fts5_trigram"
            q_fts = _fts_quote_trigram(anchor)
        elif or_anchors:
            plan = "fts5_trigram_or"
            q_fts = " OR ".join(_fts_quote_trigram(a) for a in or_anchors)

        if q_fts is not None:
            try:
                if is_subtree:
                    rows = con.execute(
                        "SELECT f.rel_path, ft.content, bm25(files_fts, 2.0, 1.0) AS score "
                        "FROM files_fts ft "
                        "JOIN files f ON f.id = ft.rowid "
                        "WHERE files_fts MATCH ? AND f.norm_path LIKE ? ESCAPE '\\' "
                        "ORDER BY score",
                        (q_fts, like_pat),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT f.rel_path, ft.content, bm25(files_fts, 2.0, 1.0) AS score "
                        "FROM files_fts ft "
                        "JOIN files f ON f.id = ft.rowid "
                        "WHERE files_fts MATCH ? "
                        "ORDER BY score",
                        (q_fts,),
                    ).fetchall()
                return [(str(r[0]), str(r[1]), float(r[2]) if r[2] is not None else 0.0) for r in rows], plan
            except sqlite3.OperationalError:
                plan = "direct_scan_fallback"

        if is_subtree:
            rows = con.execute(
                "SELECT f.rel_path, ft.content FROM files_fts ft "
                "JOIN files f ON f.id = ft.rowid "
                "WHERE f.norm_path LIKE ? ESCAPE '\\'",
                (like_pat,),
            ).fetchall()
        else:
            rows = con.execute(
                "SELECT f.rel_path, ft.content FROM files_fts ft "
                "JOIN files f ON f.id = ft.rowid"
            ).fetchall()
        return [(str(r[0]), str(r[1]), 0.0) for r in rows], plan

    def search_batch(
        self,
        root_dir: str | Path,
        queries: list[str | dict[str, Any]],
        *,
        regex: bool = False,
        glob: str | None = None,
        max_bytes: int = 9_200,
        max_hits_per_query: int = 25,
        contract_cache: Any = None,
    ) -> dict[str, Any]:
        """Unified multi-query FTS5 batch search with relevance budgeting & omitted-files rollup."""
        root_abs = os.path.abspath(os.fspath(root_dir))
        cap = max(256, min(int(max_bytes or 9_200), ace_common.MAX_MCP_UTF8_BYTES))
        default_limit = max(1, min(int(max_hits_per_query or 25), 200))

        parsed_q: list[dict[str, Any]] = []
        for q in (queries or []):
            if isinstance(q, str):
                qs = q.strip()
                if qs:
                    parsed_q.append({"query": qs, "regex": bool(regex), "glob": glob, "limit": default_limit})
            elif isinstance(q, dict):
                qs = str(q.get("query") or q.get("q") or "").strip()
                if qs:
                    q_lim = q.get("limit")
                    eff_lim = max(1, min(int(q_lim), 200)) if q_lim is not None else default_limit
                    parsed_q.append({
                        "query": qs,
                        "regex": bool(q.get("regex", regex)),
                        "glob": str(q.get("glob") or "").strip() or glob,
                        "limit": eff_lim,
                    })

        root_name = os.path.basename(root_abs.rstrip("\\/")) or root_abs
        header = f"# BATCH_GREP root={root_name} queries={len(parsed_q)} budget={cap}B\n"
        if not parsed_q:
            txt = header + "(no queries)"
            return {
                "text": txt,
                "bytes": _utf8_len(txt),
                "max_bytes": cap,
                "query_count": 0,
                "total_hits": 0,
                "truncated": False,
                "omitted_files": {},
                "spilled": False,
            }

        _, repo_root = ace_common.ace_repo_id(root_abs)
        is_subtree = norm_path_key(root_abs) != norm_path_key(repo_root)
        sub_prefix_norm = norm_path_key(root_abs)
        if not sub_prefix_norm.endswith(os.sep):
            sub_prefix_norm += os.sep
        like_pat = _escape_like(sub_prefix_norm) + "%"

        sub_rel_strip = ""
        if is_subtree:
            try:
                rel_sub = os.path.relpath(root_abs, repo_root).replace("\\", "/").strip("/")
                if rel_sub and rel_sub != "." and not rel_sub.startswith(".."):
                    sub_rel_strip = rel_sub + "/"
            except ValueError:
                sub_rel_strip = ""

        con, con_lk, must_close, sync_stats = self._sync_internal(root_abs, root_abs, return_rw_conn=False)
        per_q_results: list[dict[str, Any]] = []
        hit_code_rels: set[str] = set()
        total_hits_all = 0
        cdict_win_cache: dict[str, list[tuple[int, int, str]]] = {}
        try:
            for pq in parsed_q:
                q_str = pq["query"]
                is_rx = bool(pq["regex"])
                q_glob = pq["glob"]
                q_lim = int(pq["limit"])

                sq = _parse_structural_query(q_str, is_regex=is_rx)
                term = sq["term"]
                struct_mode = sq["struct_mode"]
                path_globs = sq["path_globs"]
                exts_filter = sq["exts"]

                rx_cs: re.Pattern[str] | None = None
                or_anchors: list[str] | None = None
                if is_rx:
                    try:
                        rx = re.compile(term, re.IGNORECASE)
                    except re.error as exc:
                        per_q_results.append({
                            "query": q_str,
                            "error": f"invalid regex: {exc}",
                            "total": 0,
                            "files_total": 0,
                            "selected": [],
                            "overflow": [],
                            "plan": "error",
                        })
                        continue
                    try:
                        rx_cs = re.compile(term)
                    except re.error:
                        rx_cs = None
                    anchor = _extract_regex_anchor(term)
                    if anchor is None:
                        or_anchors = _extract_regex_anchors_or(term)
                else:
                    rx = re.compile(re.escape(term), re.IGNORECASE)
                    anchor = term if len(term) >= 3 else None

                with con_lk:
                    candidates, q_plan = self._query_candidates(
                        con, anchor, is_subtree, like_pat, or_anchors=or_anchors
                    )

                filtered_cands: list[tuple[str, str, float]] = []
                gl = q_glob.lower() if q_glob else ""
                for rel_raw, txt, bm25_sc in candidates:
                    rel_eff = (
                        rel_raw[len(sub_rel_strip):]
                        if (sub_rel_strip and rel_raw.startswith(sub_rel_strip))
                        else rel_raw
                    )
                    if gl:
                        if not (fnmatch.fnmatch(rel_eff.lower(), gl) or fnmatch.fnmatch(os.path.basename(rel_eff).lower(), gl)):
                            continue
                    if exts_filter:
                        if os.path.splitext(rel_eff)[1].lower() not in exts_filter:
                            continue
                    if path_globs and not _match_path_globs(rel_eff, path_globs):
                        continue
                    if struct_mode in ("def", "call", "code"):
                        if os.path.splitext(rel_eff)[1].lower() in _DOC_EXTS:
                            continue
                    filtered_cands.append((rel_eff, txt, bm25_sc))

                hits_by_file: dict[str, list[dict[str, Any]]] = {}
                q_total = 0
                for rel, text, bm25_sc in filtered_cands:
                    lines = text.splitlines()
                    blk_flags = ace_common.compute_block_comment_entry_flags(lines, rel) if "/*" in text else None
                    cdict_wins: list[tuple[int, int, str]] | None = None
                    if struct_mode == "def" and contract_cache is not None:
                        if rel not in cdict_win_cache:
                            cd_mem = _get_cached_contract_mem_safe(contract_cache, rel)
                            cdict_win_cache[rel] = _extract_cdict_decl_windows(cd_mem)
                        cdict_wins = cdict_win_cache[rel]
                    f_hits: list[dict[str, Any]] = []
                    for idx0, ln in enumerate(lines):
                        m = rx.search(ln)
                        if not m:
                            continue
                        in_blk = blk_flags[idx0] if blk_flags is not None else False
                        starts = [mm.start() for mm in rx.finditer(ln)] if (in_blk or "/*" in ln) else [m.start()]
                        is_cmt = ace_common.is_comment_grep_match(
                            ln,
                            m.start(),
                            rel,
                            in_block_comment=in_blk,
                            all_match_starts=starts,
                        )
                        if struct_mode == "comment":
                            if not is_cmt:
                                continue
                        elif struct_mode == "code":
                            if is_cmt:
                                continue
                        elif struct_mode == "def":
                            if not _is_decl_line(
                                rel,
                                ln,
                                rx,
                                is_cmt,
                                in_block_comment=in_blk,
                                cdict_windows=cdict_wins,
                                line_no=idx0 + 1,
                            ):
                                continue
                        elif struct_mode == "call":
                            if not _is_call_line(rel, ln, rx, is_cmt, in_block_comment=in_blk):
                                continue

                        q_total += 1
                        is_exact = bool(rx_cs.search(ln)) if rx_cs is not None else (term in ln)
                        tier = _hit_priority_tier(rel, ln, is_cmt, is_exact, struct_mode=struct_mode)
                        f_hits.append({
                            "rel": rel,
                            "line": idx0 + 1,
                            "snip": ln.strip()[:120],
                            "is_cmt": is_cmt,
                            "tier": tier,
                            "bm25": bm25_sc,
                        })
                    if f_hits:
                        hits_by_file[rel] = f_hits

                total_hits_all += q_total
                selected, overflow = _schedule_diverse_hits(hits_by_file, q_lim)
                for h in selected:
                    ext_h = os.path.splitext(h["rel"])[1].lower()
                    if ext_h in _CODE_EXTS and len(hit_code_rels) < 80:
                        hit_code_rels.add(h["rel"])
                per_q_results.append({
                    "query": q_str,
                    "error": "",
                    "total": q_total,
                    "files_total": len(hits_by_file),
                    "selected": selected,
                    "overflow": overflow,
                    "plan": q_plan,
                })
        finally:
            if must_close:
                with con_lk:
                    try:
                        con.close()
                    except Exception:
                        pass

        # Warm enclosing-symbol contracts for selected code files when ContractCache is supplied.
        contracts_map: dict[str, dict[str, Any]] = {}
        find_enclosing_fn = None
        if contract_cache is not None and hit_code_rels:
            try:
                import ace_contracts
                find_enclosing_fn = ace_contracts.find_enclosing_symbols
                batch_cc = contract_cache.get_batch_contracts(sorted(hit_code_rels))
                for rel_k, pair in (batch_cc or {}).items():
                    if isinstance(pair, tuple) and len(pair) >= 1 and isinstance(pair[0], dict):
                        contracts_map[rel_k] = pair[0]
            except Exception:
                contracts_map = {}
                find_enclosing_fn = None

        def _format_hit(h: dict[str, Any]) -> str:
            rel = h["rel"]
            ln_no = h["line"]
            enc = ""
            if find_enclosing_fn is not None:
                cd = contracts_map.get(rel)
                if cd is not None:
                    try:
                        es, _, _ = find_enclosing_fn(cd, ln_no, ln_no)
                        if es and es[0] != "<top-level>":
                            enc = f" [{es[0]}]"
                    except Exception:
                        enc = ""
            cmt = " [comment]" if h["is_cmt"] else ""
            return f"  {rel}:L{ln_no}{enc}{cmt}: {h['snip']}"

        avail = max(128, cap - _utf8_len(header) - 2 * len(per_q_results))
        full_sections_b: list[int] = []
        formatted_hits_per_q: list[list[str]] = []
        for qr in per_q_results:
            if qr["error"]:
                formatted_hits_per_q.append([])
                full_sections_b.append(_utf8_len(f"## Q[{qr['query']}] ERROR: {qr['error']}"))
                continue
            f_lines = [_format_hit(h) for h in qr["selected"]]
            formatted_hits_per_q.append(f_lines)
            hdr_line = f"## Q[{qr['query']}] total={qr['total']} hits_shown={len(f_lines)} files={qr['files_total']}"
            est_rollup = 196 if qr["overflow"] else 0
            full_sections_b.append(_utf8_len(hdr_line) + 1 + sum(_utf8_len(s) + 1 for s in f_lines) + est_rollup)

        n_q = len(per_q_results)
        q_budgets = list(full_sections_b)
        if sum(full_sections_b) > avail:
            rem = avail
            unres = list(range(n_q))
            while unres and rem > 0:
                fair = max(120, rem // len(unres))
                progressed = False
                next_u: list[int] = []
                for idx in unres:
                    if full_sections_b[idx] <= fair:
                        q_budgets[idx] = full_sections_b[idx]
                        rem -= full_sections_b[idx]
                        progressed = True
                    else:
                        next_u.append(idx)
                if not progressed:
                    for pos, idx in enumerate(next_u):
                        if pos == len(next_u) - 1:
                            q_budgets[idx] = max(120, rem)
                        else:
                            share = max(120, rem // (len(next_u) - pos))
                            q_budgets[idx] = share
                            rem -= share
                    break
                unres = next_u

        sections: list[str] = []
        omitted_files_out: dict[str, list[tuple[str, int]]] = {}
        any_truncated = False

        for idx, qr in enumerate(per_q_results):
            q_str = qr["query"]
            if qr["error"]:
                sections.append(f"## Q[{q_str}] ERROR: {qr['error']}")
                continue

            q_budget = q_budgets[idx]
            selected = qr["selected"]
            overflow = qr["overflow"]
            f_lines = formatted_hits_per_q[idx]
            q_total = qr["total"]
            files_total = qr["files_total"]

            if q_total == 0:
                sections.append(f"## Q[{q_str}] total=0 hits_shown=0 files=0\n  (no matches)")
                continue

            hdr_tpl = f"## Q[{q_str}] total={q_total} hits_shown={len(selected)} files={files_total}"
            hdr_b = _utf8_len(hdr_tpl) + 1
            rollup_reserve = min(190, max(88, q_budget // 3))
            exact_need = hdr_b + sum(_utf8_len(s) + 1 for s in f_lines) + (rollup_reserve if overflow else 0)
            all_selected_fit = exact_need <= q_budget

            kept_lines: list[str] = []
            shown_files: set[str] = set()
            omitted_counts: dict[str, int] = {}
            used = hdr_b
            cut_idx = len(selected)

            if all_selected_fit:
                kept_lines = list(f_lines)
                for h_sel in selected:
                    shown_files.add(h_sel["rel"])
            else:
                for i_h, ln_s in enumerate(f_lines):
                    lb = _utf8_len(ln_s) + 1
                    has_more_after = (i_h + 1 < len(selected)) or bool(overflow)
                    need_res = rollup_reserve if has_more_after else 0
                    if used + lb + need_res > q_budget:
                        if not kept_lines and (q_budget - used - need_res) > 48:
                            avail_ln = max(32, q_budget - used - need_res - 4)
                            kept_lines.append(ace_common._truncate_utf8_head(ln_s, avail_ln, prefer_newline=False) + "...")
                            shown_files.add(selected[i_h]["rel"])
                            cut_idx = i_h + 1
                        else:
                            cut_idx = i_h
                        break
                    kept_lines.append(ln_s)
                    shown_files.add(selected[i_h]["rel"])
                    used += lb

            for h_drop in selected[cut_idx:]:
                omitted_counts[h_drop["rel"]] = omitted_counts.get(h_drop["rel"], 0) + 1
            for h_ov in overflow:
                omitted_counts[h_ov["rel"]] = omitted_counts.get(h_ov["rel"], 0) + 1

            actual_hdr = f"## Q[{q_str}] total={q_total} hits_shown={len(kept_lines)} files={files_total}"
            sec_lines = [actual_hdr] + kept_lines

            if omitted_counts:
                any_truncated = True
                used_now = sum(_utf8_len(x) + 1 for x in sec_lines)
                rem_rollup = max(72, min(196, q_budget - used_now))
                rollup_line, ordered_omitted = _build_omitted_rollup(omitted_counts, shown_files, rem_rollup)
                omitted_files_out[q_str] = ordered_omitted
                if rollup_line:
                    sec_lines.append(rollup_line)

            sections.append("\n".join(sec_lines))

        text = header + "\n".join(sections)
        if _utf8_len(text) > cap:
            any_truncated = True
            text = ace_common._truncate_utf8_head(text, max(32, cap - 4), prefer_newline=True) + "\n..."
        tb = _utf8_len(text)
        return {
            "text": text,
            "bytes": tb,
            "max_bytes": cap,
            "query_count": len(parsed_q),
            "total_hits": total_hits_all,
            "truncated": any_truncated,
            "omitted_files": omitted_files_out,
            "spilled": False,
            "plans": [str(qr.get("plan") or "") for qr in per_q_results],
            "sync_stats": sync_stats,
        }

    def search(
        self,
        root_dir: str | Path,
        query: str,
        scan_dir: Optional[str | Path] = None,
        is_regex: bool = False,
        glob_pat: Optional[str] = None,
        limit: int = 25,
        context: int = 1,
        max_chars: int = 10000,
    ) -> str:
        t0 = time.perf_counter()
        limit = max(1, min(int(limit), 60))
        context = max(0, min(int(context), 3))

        if not query:
            return "ERROR: empty query"

        sq = _parse_structural_query(query, is_regex=is_regex)
        term = sq["term"]
        struct_mode = sq["struct_mode"]
        path_globs = sq["path_globs"]
        exts_filter = sq["exts"]

        rx_cs: re.Pattern[str] | None = None
        or_anchors: list[str] | None = None
        if is_regex:
            try:
                rx = re.compile(term, re.IGNORECASE)
            except re.error as exc:
                return f"ERROR: invalid regex: {exc}"
            try:
                rx_cs = re.compile(term)
            except re.error:
                rx_cs = None
            anchor = _extract_regex_anchor(term)
            if anchor is None:
                or_anchors = _extract_regex_anchors_or(term)
        else:
            rx = re.compile(re.escape(term), re.IGNORECASE)
            anchor = term if len(term) >= 3 else None

        root_abs = os.path.abspath(os.fspath(root_dir))
        scan_abs = os.path.abspath(os.fspath(scan_dir)) if scan_dir else root_abs

        # Single-file target shortcut
        if os.path.isfile(scan_abs):
            try:
                with open(scan_abs, "rb") as fh:
                    raw = fh.read(MAX_FILE_BYTES + 1)
                if _is_binary_head(raw):
                    return f"BINARY FILE: {scan_abs}"
                text = _decode_text(raw)
            except OSError as exc:
                return f"ERROR reading file: {exc}"
            rel = os.path.basename(scan_abs)
            cands_sf: list[tuple[str, str, float]] = [(rel, text, 0.0)]
            if exts_filter and os.path.splitext(rel)[1].lower() not in exts_filter:
                cands_sf = []
            elif path_globs and not _match_path_globs(rel, path_globs):
                cands_sf = []
            elif struct_mode in ("def", "call", "code") and os.path.splitext(rel)[1].lower() in _DOC_EXTS:
                cands_sf = []
            return self._format_matches(
                cands_sf, term, rx, rx_cs, limit, context, max_chars, time.perf_counter() - t0, "direct_file", {}, struct_mode=struct_mode
            )

        con, con_lk, must_close, stats = self._sync_internal(root_abs, scan_abs, return_rw_conn=False)
        try:
            _, repo_root = ace_common.ace_repo_id(root_abs)
            is_subtree = norm_path_key(scan_abs) != norm_path_key(repo_root)
            sub_prefix = norm_path_key(scan_abs)
            if not sub_prefix.endswith(os.sep):
                sub_prefix += os.sep
            like_pat = _escape_like(sub_prefix) + "%"
            with con_lk:
                candidates, plan = self._query_candidates(
                    con, anchor, is_subtree, like_pat, or_anchors=or_anchors
                )
        finally:
            if must_close:
                with con_lk:
                    try:
                        con.close()
                    except Exception:
                        pass

        if glob_pat or exts_filter or path_globs or struct_mode in ("def", "call", "code"):
            gl = glob_pat.lower() if glob_pat else ""
            filtered: list[tuple[str, str, float]] = []
            for rel, txt, bm25_sc in candidates:
                if gl and not (fnmatch.fnmatch(rel.lower(), gl) or fnmatch.fnmatch(os.path.basename(rel).lower(), gl)):
                    continue
                if exts_filter and os.path.splitext(rel)[1].lower() not in exts_filter:
                    continue
                if path_globs and not _match_path_globs(rel, path_globs):
                    continue
                if struct_mode in ("def", "call", "code") and os.path.splitext(rel)[1].lower() in _DOC_EXTS:
                    continue
                filtered.append((rel, txt, bm25_sc))
            candidates = filtered

        return self._format_matches(
            candidates, term, rx, rx_cs, limit, context, max_chars, time.perf_counter() - t0, plan, stats, struct_mode=struct_mode
        )

    def _format_matches(
        self,
        candidates: list[tuple[str, str, float]] | list[tuple[str, str]],
        query: str,
        rx: re.Pattern[str],
        rx_cs: Optional[re.Pattern[str]],
        limit: int,
        context: int,
        max_chars: int,
        elapsed_s: float,
        plan: str,
        stats: dict[str, Any],
        *,
        struct_mode: str = "",
    ) -> str:
        lines_by_rel: dict[str, list[str]] = {}
        hits_by_file: dict[str, list[dict[str, Any]]] = {}
        total_matches = 0

        for cand in candidates:
            rel = str(cand[0])
            text = str(cand[1])
            bm25_sc = float(cand[2]) if len(cand) >= 3 else 0.0
            lines = text.splitlines()
            blk_flags = ace_common.compute_block_comment_entry_flags(lines, rel) if "/*" in text else None
            file_hits: list[dict[str, Any]] = []
            for idx, ln in enumerate(lines):
                m = rx.search(ln)
                if not m:
                    continue
                in_blk = blk_flags[idx] if blk_flags is not None else False
                starts = [mm.start() for mm in rx.finditer(ln)] if (in_blk or "/*" in ln) else [m.start()]
                is_cmt = ace_common.is_comment_grep_match(
                    ln,
                    m.start(),
                    rel,
                    in_block_comment=in_blk,
                    all_match_starts=starts,
                )
                if struct_mode == "comment":
                    if not is_cmt:
                        continue
                elif struct_mode == "code":
                    if is_cmt:
                        continue
                elif struct_mode == "def":
                    if not _is_decl_line(rel, ln, rx, is_cmt, in_block_comment=in_blk, line_no=idx + 1):
                        continue
                elif struct_mode == "call":
                    if not _is_call_line(rel, ln, rx, is_cmt, in_block_comment=in_blk):
                        continue
                total_matches += 1
                is_exact = bool(rx_cs.search(ln)) if rx_cs is not None else (query in ln)
                tier = _hit_priority_tier(rel, ln, is_cmt, is_exact, struct_mode=struct_mode)
                file_hits.append({
                    "rel": rel,
                    "line": idx + 1,
                    "idx": idx,
                    "is_cmt": is_cmt,
                    "tier": tier,
                    "bm25": bm25_sc,
                })
            if file_hits:
                lines_by_rel[rel] = lines
                hits_by_file[rel] = file_hits

        files_hit = len(hits_by_file)
        selected, overflow = _schedule_diverse_hits(hits_by_file, limit)

        # Strict UTF-8 byte budgeting (Fixes B12 char-vs-UTF-8-byte check!)
        budget_bytes = max(384, int(max_chars))
        body_limit = max(128, budget_bytes - 240)
        out_blocks: list[str] = []
        shown_files: set[str] = set()
        omitted_counts: dict[str, int] = {}
        cur_bytes = 0
        cut_idx = len(selected)

        for i_h, h in enumerate(selected):
            rel = h["rel"]
            hit_idx = h["idx"]
            is_cmt = h["is_cmt"]
            lines = lines_by_rel[rel]
            lo = max(0, hit_idx - context)
            hi = min(len(lines) - 1, hit_idx + context)
            block_lines: list[str] = []
            for j in range(lo, hi + 1):
                marker = ">" if j == hit_idx else " "
                tag = " [comment]" if (j == hit_idx and is_cmt) else ""
                snippet = lines[j]
                if len(snippet) > 240:
                    snippet = snippet[:237] + "..."
                block_lines.append(f"{rel}:{j + 1}:{marker}{tag} {snippet}")
            block = "\n".join(block_lines)
            block_b = _utf8_len(block) + 4  # '\n--\n'
            if cur_bytes + block_b > body_limit:
                cut_idx = i_h
                break
            out_blocks.append(block)
            shown_files.add(rel)
            cur_bytes += block_b

        for h_drop in selected[cut_idx:]:
            omitted_counts[h_drop["rel"]] = omitted_counts.get(h_drop["rel"], 0) + 1
        for h_ov in overflow:
            omitted_counts[h_ov["rel"]] = omitted_counts.get(h_ov["rel"], 0) + 1

        ms = int(elapsed_s * 1000)
        hdr = (
            f"GREP plan={plan} matches={total_matches} files={files_hit} shown={len(out_blocks)} "
            f"time={ms}ms (updated={stats.get('updated', 0)} deleted={stats.get('deleted', 0)})"
        )
        if not out_blocks:
            return hdr + "\n(no matches)"
        res = hdr + "\n" + "\n--\n".join(out_blocks)
        if omitted_counts:
            rem_rollup = max(72, min(190, budget_bytes - _utf8_len(res) - 1))
            rollup, _ = _build_omitted_rollup(omitted_counts, shown_files, rem_rollup)
            if rollup:
                res += f"\n{rollup}"
        if _utf8_len(res) > budget_bytes:
            res = ace_common._truncate_utf8_head(res, max(64, budget_bytes - 4), prefer_newline=True) + "\n..."
        return res
