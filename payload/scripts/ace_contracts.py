#!/usr/bin/env python3
"""AntiLimity v0.1.4 (ACE) Production Semantic Contracts 2.5, Breadcrumbs,
AST-Boundary-Snapped Adaptive Batch Read/Grep, and Generic Manifest 2.5 + Shader DAG.

Key invariants:
  - ZERO unguarded top-level `import tree_sitter*` (all grammars loaded lazily via
    `ace_common.load_portable_treesitter()` / `ace_common.get_ts_parser()`).
  - Full structural parity across 15 languages (Java, Python, C, C++, C#, JS, TS,
    TSX, Rust, Go, GLSL, Kotlin, Lua, JSON, WGSL) with first-class stdlib fallback.
  - Per-symbol normalized `body_sha256` alongside `body_sha1`, guard-enriched contracts
    (`guards` <= 3/method, <= 180 B/file at level=0 only), and literal/sysprop/env `const_val`.
  - Internally thread-safe per-conn RLock WAL `ContractCache` (`contract_cache_v2`, `0.1.4`)
    with dead-thread pruning, `get_hot_contract_cache()`, bounded 2,048-card `os.stat`-verified
    LRU, and watcher-backed `get_fast_repo_fingerprint`.
  - AST-boundary-snapped `snap_lines_to_ast_boundary()` truncation + capped batch headers
    (`<= 220 B`) strictly <= 9,200 B inline (0 duplicate `batch_fts_*.db`, 0% @h:xx spills).
  - Canonical `ace_common.should_skip_dir` (never skips `src/.../target/`).
"""

from __future__ import annotations

import ast as _py_ast
import collections
import contextlib
import fnmatch
import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import quote

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common
import ace_outliner

ACE_CONTRACTS_VERSION = "0.1.4"
CONTRACT_SCHEMA_VERSION = ACE_CONTRACTS_VERSION
CONTRACT_CACHE_TAG = "contract_cache_v2"
MAX_BATCH_BYTES = 9_200
MAX_BATCH_HEADER_BYTES = 220
DEFAULT_MANIFEST_MAX_BYTES = 4_500
MAX_GUARDS_PER_METHOD = 3
MAX_GUARD_COND_CHARS = 38
MAX_FILE_GUARD_BYTES = 180
MAX_CONST_VAL_CHARS = 44
CONTRACT_MEM_LRU_MAX = 2_048

# 15 supported languages
EXT_TO_LANG: dict[str, str] = {
    ".java": "java",
    ".py": "python",
    ".pyw": "python",
    ".pyi": "python",
    ".c": "c",
    ".h": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".inl": "cpp",
    ".cs": "csharp",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".rs": "rust",
    ".go": "go",
    ".glsl": "glsl",
    ".fsh": "glsl",
    ".vsh": "glsl",
    ".vert": "glsl",
    ".frag": "glsl",
    ".comp": "glsl",
    ".geom": "glsl",
    ".tesc": "glsl",
    ".tese": "glsl",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".lua": "lua",
    ".json": "json",
    ".wgsl": "wgsl",
}

_ALWAYS_SKIP_DIRS = ace_common.ALWAYS_SKIP_DIRS
_BUILD_ROOT_SKIP_DIRS = ace_common.BUILD_ROOT_SKIP_DIRS
_SHADER_EXTS = frozenset({".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom", ".tesc", ".tese", ".wgsl"})
_GLSL_INC_RE = re.compile(r'^[ \t]*#\s*(?:include|moj_import)\s*[<"]([^">\r\n]+)[>"]', re.MULTILINE)


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _current_cache_dir() -> Path:
    """Resolve current ACE cache directory honoring live ACE_CACHE_DIR env override."""
    raw_env = str(os.environ.get("ACE_CACHE_DIR", "") or "").strip()
    if raw_env:
        return Path(os.path.abspath(os.path.expanduser(raw_env)))
    return ace_common.ACE_CACHE_DIR


def _norm_rel(path: str | Path, root: Path | None = None) -> str:
    p = Path(path)
    if root is not None:
        try:
            p = p.resolve().relative_to(root.resolve())
        except Exception:
            pass
    return str(p).replace("\\", "/")


def _node_text(src: bytes, node: Any) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _compact_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _body_sha1_lines(lines: list[str], start_line: int, end_line: int) -> str:
    if not lines:
        return ""
    s_i = max(0, int(start_line) - 1)
    e_i = min(len(lines), max(int(end_line), int(start_line)))
    return ace_common.sha1_text_normalized("\n".join(lines[s_i:e_i]))


def _body_sha256_lines(lines: list[str], s_ln: int, e_ln: int, *, full: bool = False) -> str:
    if not lines:
        return ""
    s_i = max(0, int(s_ln) - 1)
    e_i = min(len(lines), max(int(e_ln), int(s_ln)))
    return ace_common.sha256_text_normalized("\n".join(lines[s_i:e_i]), full=full)


def default_contracts_db_path(repo_root: str | Path) -> Path:
    """Return canonical per-repo SQLite contracts DB path inside ACE_CACHE_DIR."""
    rid, _ = ace_common.ace_repo_id(str(repo_root))
    return _current_cache_dir() / f"contracts_{rid}.db"


def default_batch_fts_db_path(repo_root: str | Path) -> Path:
    """Return unified per-repo FTS5 DB path (single backend shared with AceFtsEngine)."""
    rid, _ = ace_common.ace_repo_id(str(repo_root))
    return _current_cache_dir() / f"fts_{rid}.db"


def walk_repo_entries(repo_root: str | Path) -> tuple[str, list[tuple[str, int, int]]]:
    """Watcher-backed fast walk via ace_common.get_fast_repo_fingerprint returning (fp_sha1, [(rel, mtime_ns, size)])."""
    return ace_common.get_fast_repo_fingerprint(repo_root, skip_fn=ace_common.should_skip_dir)


def walk_repo_clean(repo_root: str | Path) -> list[Path]:
    """Walk repo using canonical source-aware directory filter & reparse/cycle defense."""
    root_resolved = Path(repo_root).resolve()
    _fp, entries = walk_repo_entries(root_resolved)
    return [root_resolved / rel for rel, _mt, _sz in entries]


# =============================================================================
# Mixin Manifest Registry (*.mixins.json)
# =============================================================================

class MixinEntry:
    __slots__ = ("fqcn", "simple_name", "section", "json_relpath", "json_line")

    def __init__(self, fqcn: str, simple_name: str, section: str, json_relpath: str, json_line: int) -> None:
        self.fqcn = fqcn
        self.simple_name = simple_name
        self.section = section
        self.json_relpath = json_relpath
        self.json_line = json_line


class MixinRegistry:
    """Indexes *.mixins.json files in a repo (using canonical source-aware filtering)."""

    def __init__(self, repo_root: str | Path):
        self.repo_root = Path(repo_root).resolve()
        self.by_fqcn: dict[str, MixinEntry] = {}
        self.by_simple: dict[str, list[MixinEntry]] = {}
        self.manifest_files: list[str] = []
        self.meta_by_manifest: dict[str, dict[str, Any]] = {}
        self._manifest_sigs: dict[str, tuple[int, int]] = {}
        self._load()

    def is_fresh(self) -> bool:
        """Return True if all indexed *.mixins.json files still match their cached (mtime_ns, size)."""
        for rel, sig in self._manifest_sigs.items():
            p = self.repo_root / rel
            try:
                st = p.stat()
            except OSError:
                return False
            if (int(st.st_mtime_ns), int(st.st_size)) != sig:
                return False
        return True

    def _load(self) -> None:
        candidates: list[Path] = []
        src_dir = self.repo_root / "src"
        search_root = src_dir if src_dir.is_dir() else self.repo_root
        prefix_parts: tuple[str, ...] = ("src",) if search_root == src_dir else ()

        def _skip_under_search(dname: str, rel_parts: tuple[str, ...]) -> bool:
            return ace_common.should_skip_dir(dname, prefix_parts + rel_parts)

        _fp, entries = ace_common.compute_repo_fingerprint(search_root, skip_fn=_skip_under_search)
        for rel_sub, mt, sz in entries:
            fn_low = os.path.basename(rel_sub).lower()
            if "mixin" in fn_low and fn_low.endswith(".json"):
                p = search_root / rel_sub
                candidates.append(p)
                full_rel = f"src/{rel_sub}" if search_root == src_dir else rel_sub
                self._manifest_sigs[full_rel] = (mt, sz)

        for p in sorted(candidates):
            rel = _norm_rel(p, self.repo_root)
            try:
                raw = p.read_text(encoding="utf-8", errors="replace")
                data = json.loads(raw)
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            pkg = str(data.get("package", "")).strip()
            if not pkg and not any(k in data for k in ("mixins", "client", "server")):
                continue
            self.manifest_files.append(rel)
            lines = raw.splitlines()
            val_lines: dict[str, int] = {}
            for idx, ln in enumerate(lines, 1):
                for m in re.finditer(r'"([^"]+)"', ln):
                    val = m.group(1)
                    if val not in val_lines:
                        val_lines[val] = idx
            sec_counts: dict[str, int] = {}
            for sec in ("mixins", "client", "server"):
                arr = data.get(sec)
                if not isinstance(arr, list):
                    continue
                sec_counts[sec] = len(arr)
                for item in arr:
                    if not isinstance(item, str):
                        continue
                    fqcn = f"{pkg}.{item}" if (pkg and not item.startswith(pkg)) else item
                    simple = item.split(".")[-1]
                    ln_no = val_lines.get(item, 1)
                    entry = MixinEntry(
                        fqcn=fqcn,
                        simple_name=simple,
                        section=sec,
                        json_relpath=rel,
                        json_line=ln_no,
                    )
                    self.by_fqcn[fqcn] = entry
                    if "$" in fqcn:
                        self.by_fqcn[fqcn.replace("$", ".")] = entry
                    self.by_simple.setdefault(simple, []).append(entry)
                    if "$" in simple:
                        self.by_simple.setdefault(simple.split("$")[-1], []).append(entry)
            self.meta_by_manifest[rel] = {
                "package": pkg,
                "plugin": data.get("plugin"),
                "compatibilityLevel": data.get("compatibilityLevel"),
                "sections": sec_counts,
                "total_lines": len(lines),
            }

    def lookup(self, fqcn: str, simple_name: str) -> MixinEntry | None:
        if fqcn in self.by_fqcn:
            return self.by_fqcn[fqcn]
        dot_fqcn = fqcn.replace("$", ".")
        if dot_fqcn in self.by_fqcn:
            return self.by_fqcn[dot_fqcn]
        dollar_fqcn = fqcn
        if "." in fqcn:
            # Handle nested Java class pkg.Outer.Inner vs pkg.Outer$Inner
            parts = fqcn.split(".")
            for i in range(len(parts) - 1, 0, -1):
                if parts[i - 1][:1].isupper():
                    dollar_fqcn = ".".join(parts[:i - 1] + ["$".join(parts[i - 1:])])
                    if dollar_fqcn in self.by_fqcn:
                        return self.by_fqcn[dollar_fqcn]
        cands = self.by_simple.get(simple_name)
        if cands and len(cands) == 1:
            return cands[0]
        return None


# =============================================================================
# Semantic Contract Intelligence 2.0: Guard & Constant/Flag Extractors
# =============================================================================

_SYSPROP_CALL_RE = re.compile(
    r"""(?:Boolean\.getBoolean|System\.getProperty|Integer\.getInteger|Long\.getLong)\s*\(\s*"([^"\r\n]{1,48})"(?:\s*,\s*"([^"\r\n]{0,16})")?"""
)
_ENV_CALL_RE = re.compile(
    r"""(?:os\.environ\.get|os\.getenv|std::env::var|env::var|option_env!|getenv|os\.Getenv|Environment\.GetEnvironmentVariable)\s*\(\s*["']([^"'\r\n]{1,48})["']"""
)
_ENV_SUBSCRIPT_RE = re.compile(
    r"""(?:os\.environ\s*\[\s*["']([^"'\r\n]{1,48})["']\s*\]|process\.env\.([A-Za-z_][A-Za-z0-9_]{0,47})|process\.env\s*\[\s*["']([^"'\r\n]{1,48})["']\s*\])"""
)
_PURE_NUM_EXPR_RE = re.compile(
    r"""^[+-~]?\s*(?:0[xXbBoO][0-9A-Fa-f_']+|\d[\d_']*(?:\.[\d_']+)?(?:[eE][+-]?\d+)?)[uUlLfFdDzZ0-9]*"""
    r"""(?:\s*(?:<<|>>|[+\-*/|&])\s*[+-~]?\s*(?:0[xXbBoO][0-9A-Fa-f_']+|\d[\d_']*(?:\.[\d_']+)?)[uUlLfFdDzZ0-9]*){0,3}$"""
)
_PURE_STR_LIT_RE = re.compile(r"""^(?:[bBrRuUfF]{0,2})?(?:"[^"\r\n]{0,40}"|'[^'\r\n]{0,40}')$""")
_PURE_SCALAR_LITS = frozenset({
    "true", "false", "null", "True", "False", "None", "nullptr", "nil", "undefined",
})


def _extract_const_val(init_expr: str, is_const_or_upper: bool = False) -> str:
    """Extract normalized const_val (<= 44 chars) for literals & sysprop/env flag lookups."""
    expr = _compact_ws(init_expr or "").rstrip(";,").strip()
    if not expr:
        return ""
    # Runtime feature / sysprop / env flag lookups (highest value across all languages)
    m_sp = _SYSPROP_CALL_RE.search(expr)
    if m_sp:
        key, default = m_sp.group(1), m_sp.group(2)
        if default is not None and len(key) + len(default) + 14 <= MAX_CONST_VAL_CHARS:
            return f'sysprop("{key}","{default}")'[:MAX_CONST_VAL_CHARS]
        out = f'sysprop("{key}")'
        return out[:MAX_CONST_VAL_CHARS] if len(out) <= MAX_CONST_VAL_CHARS else f'sysprop("{key[:MAX_CONST_VAL_CHARS - 12]}..")'
    m_ev = _ENV_CALL_RE.search(expr)
    if m_ev:
        key = m_ev.group(1)
        out = f'env("{key}")'
        return out[:MAX_CONST_VAL_CHARS] if len(out) <= MAX_CONST_VAL_CHARS else f'env("{key[:MAX_CONST_VAL_CHARS - 8]}..")'
    m_es = _ENV_SUBSCRIPT_RE.search(expr)
    if m_es:
        key = m_es.group(1) or m_es.group(2) or m_es.group(3) or ""
        if key:
            out = f'env("{key}")'
            return out[:MAX_CONST_VAL_CHARS] if len(out) <= MAX_CONST_VAL_CHARS else f'env("{key[:MAX_CONST_VAL_CHARS - 8]}..")'

    if not is_const_or_upper:
        return ""
    if expr in _PURE_SCALAR_LITS:
        return expr
    if len(expr) <= MAX_CONST_VAL_CHARS and _PURE_NUM_EXPR_RE.match(expr):
        return expr
    if len(expr) <= MAX_CONST_VAL_CHARS and _PURE_STR_LIT_RE.match(expr):
        return expr
    return ""


def _compact_guard_cond(cond: str, max_len: int = MAX_GUARD_COND_CHARS) -> str:
    """Normalize a guard condition to a crisp, deterministic <= 38-char string."""
    s = _compact_ws(cond or "")
    # Strip balanced outer parentheses
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        balanced = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    # Compact spaces around binary comparison / logical operators for dense cards
    s = re.sub(r"\s*(<=|>=|==|!=|&&|\|\|)\s*", r"\1", s)
    s = re.sub(r"\s*([<>])\s*", r"\1", s)
    if len(s) > max_len:
        s = s[: max_len - 2].rstrip() + ".."
    return s


_TRIVIAL_NULL_GUARD_RE = re.compile(r"^(?:![A-Za-z_]\w*|[A-Za-z_]\w*\s*(?:==|is)\s*(?:null|None|nullptr|nil))$")


def _select_top_guards(guards: list[dict[str, Any]], max_n: int = MAX_GUARDS_PER_METHOD) -> list[dict[str, Any]]:
    """Keep <= max_n highest-signal guards in source line order."""
    dedup: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for g in guards:
        k = (int(g["line"]), str(g["action"]))
        if k in seen or not g.get("cond"):
            continue
        seen.add(k)
        dedup.append(g)
    if len(dedup) <= max_n:
        return dedup

    def _priority(item: tuple[int, dict[str, Any]]) -> tuple[int, int]:
        idx, g = item
        act = g["action"]
        is_triv = bool(_TRIVIAL_NULL_GUARD_RE.match(g["cond"])) and act == "ret"
        if act in ("cont", "throw", "brk"):
            tier = 0
        elif not is_triv:
            tier = 1
        else:
            tier = 2
        return (tier, idx)

    ranked = sorted(enumerate(dedup), key=_priority)[:max_n]
    return [g for _idx, g in sorted(ranked, key=lambda x: x[1]["line"])]


_TS_EXIT_KIND: dict[str, str] = {
    "return_statement": "ret",
    "return_expression": "ret",
    "continue_statement": "cont",
    "continue_expression": "cont",
    "break_statement": "brk",
    "break_expression": "brk",
    "throw_statement": "throw",
    "throw_expression": "throw",
    "raise_statement": "throw",
}
_TS_BLOCK_TYPES = frozenset({
    "block", "compound_statement", "statement_block", "statements", "block_expression",
})
_TS_LOOP_CONTAINER_TYPES = frozenset({
    "for_statement", "enhanced_for_statement", "for_in_statement", "for_of_statement",
    "for_range_loop", "for_expression", "while_statement", "while_expression",
    "do_statement", "loop_expression", "foreach_statement", "for_each_statement",
    "try_statement", "try_with_resources_statement", "unsafe_block",
})
_TS_IF_TYPES = frozenset({"if_statement", "if_expression"})


def _ts_classify_exit_stmt(src: bytes, node: Any) -> str | None:
    t = node.type
    if t in _TS_EXIT_KIND:
        return _TS_EXIT_KIND[t]
    if t == "expression_statement":
        for ch in node.children:
            if ch.is_named:
                return _ts_classify_exit_stmt(src, ch)
    if t == "macro_invocation":
        txt = _node_text(src, node).lstrip()
        if txt.startswith(("panic!", "bail!", "unreachable!", "todo!")):
            return "throw"
    return None


def _ts_consequence_early_exit(src: bytes, cons: Any | None) -> str | None:
    """Return early-exit action if `cons` is a short single-exit statement/block, else None."""
    if cons is None:
        return None
    direct = _ts_classify_exit_stmt(src, cons)
    if direct:
        return direct
    if cons.type in _TS_BLOCK_TYPES:
        span_lines = (cons.end_point[0] - cons.start_point[0]) + 1
        if span_lines > 5:
            return None
        stmts = [c for c in cons.children if c.is_named and c.type not in ("comment", "line_comment", "block_comment")]
        if 1 <= len(stmts) <= 2:
            return _ts_classify_exit_stmt(src, stmts[-1])
    return None


def _extract_guards_ts(src: bytes, body_node: Any | None, lang: str = "") -> list[dict[str, Any]]:
    """Deterministic Tree-sitter control-flow guard extractor (depth <= 2 + else-if chains)."""
    if body_node is None:
        return []
    found: list[dict[str, Any]] = []

    def _inspect_if(if_node: Any, depth: int) -> None:
        cond_node = if_node.child_by_field_name("condition")
        cons_node = if_node.child_by_field_name("consequence")
        alt_node = if_node.child_by_field_name("alternative")
        # Fallback field names for languages like C#/Kotlin/Go
        if cond_node is None or cons_node is None:
            named = [c for c in if_node.children if c.is_named and c.type not in ("comment", "line_comment", "block_comment")]
            if cond_node is None and len(named) >= 1:
                cond_node = named[0]
            if cons_node is None and len(named) >= 2:
                cons_node = named[1]
            if alt_node is None and len(named) >= 3:
                alt_node = named[2]

        act = _ts_consequence_early_exit(src, cons_node)
        if act and cond_node is not None:
            cond_txt = _compact_guard_cond(_node_text(src, cond_node))
            if cond_txt:
                found.append({
                    "line": if_node.start_point[0] + 1,
                    "cond": cond_txt,
                    "action": act,
                })

        # Recurse into `else if (...)` chain at the same depth
        if alt_node is not None:
            if alt_node.type in _TS_IF_TYPES:
                _inspect_if(alt_node, depth)
            elif alt_node.type in ("else_clause", "else"):
                for ach in alt_node.children:
                    if ach.type in _TS_IF_TYPES:
                        _inspect_if(ach, depth)
                        break

    def _walk_stmts(node: Any, depth: int) -> None:
        if depth > 2 or node is None:
            return
        for ch in node.children:
            if not ch.is_named:
                continue
            ct = ch.type
            if ct in _TS_IF_TYPES:
                _inspect_if(ch, depth)
            elif ct in _TS_LOOP_CONTAINER_TYPES and depth < 2:
                sub_body = ch.child_by_field_name("body")
                if sub_body is not None:
                    _walk_stmts(sub_body, depth + 1)
                else:
                    for sch in ch.children:
                        if sch.type in _TS_BLOCK_TYPES:
                            _walk_stmts(sch, depth + 1)
            elif ct in _TS_BLOCK_TYPES and depth == 0:
                _walk_stmts(ch, depth + 1)

    _walk_stmts(body_node, 0)
    return _select_top_guards(found)


def _extract_guards_py_ast(body: list[_py_ast.stmt]) -> list[dict[str, Any]]:
    """Deterministic Python stdlib AST guard extractor (depth <= 2 + elif chains)."""
    found: list[dict[str, Any]] = []

    def _stmt_exit_kind(st: _py_ast.stmt) -> str | None:
        if isinstance(st, _py_ast.Return):
            return "ret"
        if isinstance(st, _py_ast.Continue):
            return "cont"
        if isinstance(st, _py_ast.Break):
            return "brk"
        if isinstance(st, _py_ast.Raise):
            return "throw"
        return None

    def _inspect_if(node: _py_ast.If) -> None:
        if 1 <= len(node.body) <= 2:
            act = _stmt_exit_kind(node.body[-1])
            if act:
                try:
                    cond_s = _compact_guard_cond(_py_ast.unparse(node.test))
                except Exception:
                    cond_s = ""
                if cond_s:
                    found.append({"line": int(node.lineno), "cond": cond_s, "action": act})
        if len(node.orelse) == 1 and isinstance(node.orelse[0], _py_ast.If):
            _inspect_if(node.orelse[0])

    def _walk(stmts: list[_py_ast.stmt], depth: int) -> None:
        if depth > 2:
            return
        for st in stmts:
            if isinstance(st, _py_ast.If):
                _inspect_if(st)
            elif isinstance(st, (_py_ast.For, _py_ast.AsyncFor, _py_ast.While, _py_ast.With, _py_ast.AsyncWith, _py_ast.Try)):
                if depth < 2:
                    _walk(st.body, depth + 1)

    _walk(body, 0)
    return _select_top_guards(found)


_FB_EXIT_RE = re.compile(r"^\s*(return|continue|break|throw|raise|panic!)\b")
_FB_ACTION_MAP = {"return": "ret", "continue": "cont", "break": "brk", "throw": "throw", "raise": "throw", "panic!": "throw"}


def _extract_guards_fallback(
    clean_lines: list[str],
    start_line: int,
    end_line: int,
    lang: str = "",
) -> list[dict[str, Any]]:
    """Pure-stdlib comment-stripped guard extractor (brace languages + Lua) when Tree-sitter unavailable."""
    if not clean_lines or start_line < 1 or end_line <= start_line:
        return []
    s_idx = max(0, start_line - 1)
    e_idx = min(len(clean_lines), end_line)
    found: list[dict[str, Any]] = []

    if lang == "lua":
        lua_if_re = re.compile(r"^\s*(?:else)?if\s+(.+?)\s+then\b(.*)$")
        for i in range(s_idx + 1, e_idx):
            ln = clean_lines[i]
            m = lua_if_re.match(ln)
            if not m:
                continue
            cond = _compact_guard_cond(m.group(1))
            tail = m.group(2).strip()
            act = None
            if tail:
                mt = re.match(r"^(return|break|error\s*\()", tail)
                if mt:
                    tok = mt.group(1)
                    act = "throw" if tok.startswith("error") else _FB_ACTION_MAP.get(tok)
            elif i + 1 < e_idx:
                nxt = clean_lines[i + 1].strip()
                mt = re.match(r"^(return|break|error\s*\()", nxt)
                if mt and (i + 2 >= e_idx or clean_lines[i + 2].strip() in ("end", "else") or clean_lines[i + 2].strip().startswith("elseif ")):
                    tok = mt.group(1)
                    act = "throw" if tok.startswith("error") else _FB_ACTION_MAP.get(tok)
            if act and cond:
                found.append({"line": i + 1, "cond": cond, "action": act})
        return _select_top_guards(found)

    # Brace-language depth-tracked scan (body depth 1 = method top level, depth 2 = direct loop)
    brace_depth = 0
    entered_body = False
    i = s_idx
    while i < e_idx:
        ln = clean_lines[i]
        st = ln.strip()
        if entered_body and brace_depth in (1, 2) and st:
            m_if = re.match(r"^(?:\}?\s*else\s+)?if\s*(?:\((.+)\)|([^{]+?))\s*(\{?.*)$", st)
            if m_if:
                # Extract balanced condition inside if (...) or Rust/Go `if cond {`
                cond_raw = ""
                tail = ""
                if_pos = st.find("if")
                after_if = st[if_pos + 2:].lstrip()
                if after_if.startswith("("):
                    dp = 0
                    close_p = -1
                    for k, ch in enumerate(after_if):
                        if ch == "(":
                            dp += 1
                        elif ch == ")":
                            dp -= 1
                            if dp == 0:
                                close_p = k
                                break
                    if close_p > 0:
                        cond_raw = after_if[1:close_p]
                        tail = after_if[close_p + 1:].strip()
                elif lang in ("rust", "go") and "{" in after_if:
                    bpos = after_if.find("{")
                    cond_raw = after_if[:bpos].strip()
                    tail = after_if[bpos:].strip()

                if cond_raw:
                    act: str | None = None
                    tail_inner = tail.lstrip("{").strip()
                    if tail_inner and not tail_inner.startswith("}"):
                        # Handle single-line `if (...) return;` or `if (...) { foo(); return; }`
                        inner_no_close = tail_inner.rstrip("}").strip()
                        parts = [p.strip() for p in inner_no_close.split(";") if p.strip()]
                        if 1 <= len(parts) <= 2:
                            me = _FB_EXIT_RE.match(parts[-1])
                            if me:
                                act = _FB_ACTION_MAP.get(me.group(1))
                    elif i + 1 < e_idx:
                        # Multi-line single-stmt or small 1-2 stmt block
                        look_stmts: list[str] = []
                        closed_blk = not tail.startswith("{")
                        for j in range(i + 1, min(e_idx, i + 5)):
                            sj = clean_lines[j].strip()
                            if not sj:
                                continue
                            if sj.startswith("}"):
                                closed_blk = True
                                break
                            look_stmts.append(sj)
                            if closed_blk:
                                break
                            if sj.endswith("}"):
                                closed_blk = True
                                break
                        if closed_blk and 1 <= len(look_stmts) <= 2:
                            me = _FB_EXIT_RE.match(look_stmts[-1])
                            if me:
                                act = _FB_ACTION_MAP.get(me.group(1))
                    if act:
                        cond_c = _compact_guard_cond(cond_raw)
                        if cond_c:
                            found.append({"line": i + 1, "cond": cond_c, "action": act})

        opens = ln.count("{")
        closes = ln.count("}")
        if opens > 0:
            entered_body = True
        brace_depth = max(0, brace_depth + opens - closes)
        i += 1

    return _select_top_guards(found)


def _find_cpp_paired_file(file_path: Path, repo_root: Path | None) -> str:
    """Fast sibling header <-> source probe (zero directory scans)."""
    ext = file_path.suffix.lower()
    stem = file_path.stem
    parent = file_path.parent
    if ext in (".h", ".hh", ".hpp", ".hxx", ".inl"):
        cand_exts = (".cpp", ".cc", ".cxx", ".c")
    elif ext in (".c", ".cc", ".cpp", ".cxx"):
        cand_exts = (".hpp", ".h", ".hh", ".hxx")
    else:
        return ""
    for ce in cand_exts:
        sib = parent / f"{stem}{ce}"
        if os.path.isfile(sib):
            return sib.name
    # Also check sibling include/ <-> src/ mirror if repo_root provided
    if repo_root is not None:
        try:
            rel_parts = list(file_path.resolve().relative_to(repo_root.resolve()).parts)
            if len(rel_parts) >= 2 and rel_parts[0].lower() in ("include", "inc", "src"):
                alt_roots = ("src",) if rel_parts[0].lower() in ("include", "inc") else ("include", "inc")
                for ar in alt_roots:
                    for ce in cand_exts:
                        sib = repo_root / ar / Path(*rel_parts[1:-1]) / f"{stem}{ce}"
                        if os.path.isfile(sib):
                            return _norm_rel(sib, repo_root)
        except Exception:
            pass
    return ""


# =============================================================================
# Component 1: Rich Typed Contract Card Extractor (15 Languages + Stdlib Fallback)
# =============================================================================

_JAVA_LITERAL_TYPES = frozenset({
    "decimal_integer_literal",
    "hex_integer_literal",
    "octal_integer_literal",
    "binary_integer_literal",
    "decimal_floating_point_literal",
    "hex_floating_point_literal",
    "string_literal",
    "character_literal",
    "true",
    "false",
    "null_literal",
    "class_literal",
})

_SAFE_STATIC_CALL_PREFIXES = (
    "Collections.", "List.of", "Set.of", "Map.of", "Arrays.asList",
    "EnumSet.", "Math.", "Boolean.", "Integer.", "Long.", "Float.", "Double.",
    "String.", "Pattern.compile", "LoggerFactory.", "LogManager.", "default",
    "System.nanoTime", "System.currentTimeMillis", "System.getProperty",
    "new ObjectArrayList", "new ArrayList", "new LinkedList", "new HashMap",
    "new ConcurrentHashMap", "new Long2ReferenceOpenHashMap", "new Long2LongOpenHashMap",
    "new Long2ObjectOpenHashMap", "new Object2LongOpenHashMap", "new HashSet",
    "new Atomic", "new ReentrantLock", "new PipelineState", "new ShaderIncluder",
    "new ShaderReleaser", "new BitSet", "new it.unimi.dsi.fastutil.",
)
_HAZARD_CLINIT_TOKENS = (
    "Vulkan.", "VK10.", "VK11.", "VK12.", "VK13.", "Vma.", "Shaderc.", "GLFW.",
    "GL11.", "GL15.", "GL20.", "GL30.", "MemoryUtil.", "MemoryStack.",
    "getVkDevice", "getAllocator", "createPipelineCache", "initCompiler",
    "checkPresentMode", "getDeviceProperties", "getLimits", "vkCreate", "shaderc_",
)


def classify_static_init_expr(expr: str) -> tuple[bool, str]:
    """Return (is_hazardous, concise_reason) for a Java static field initializer expression."""
    one = _compact_ws(expr)
    if not one:
        return False, ""
    for tok in _HAZARD_CLINIT_TOKENS:
        if tok in one:
            return True, one[:88]
    if "(" in one and not any(one.startswith(pref) for pref in _SAFE_STATIC_CALL_PREFIXES):
        if re.match(r"^(?:new\s+[A-Z]\w*(?:<[^>]*>)?\s*\(\s*\)|[A-Z0-9_.]+\s*\(\s*\))$", one):
            return False, ""
        m_call = re.search(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*\(", one)
        if m_call:
            callee = m_call.group(1)
            if not any(callee.startswith(p.rstrip(".")) for p in _SAFE_STATIC_CALL_PREFIXES):
                return True, one[:88]
    return False, ""


def _is_pure_literal_expr(node: Any | None) -> bool:
    if node is None:
        return True
    t = node.type
    if t in _JAVA_LITERAL_TYPES:
        return True
    if t in ("unary_expression", "binary_expression", "parenthesized_expression", "array_initializer"):
        return all(_is_pure_literal_expr(c) for c in node.children if c.is_named)
    if t == "cast_expression":
        named = [c for c in node.children if c.is_named]
        return len(named) >= 2 and _is_pure_literal_expr(named[-1])
    return False


def _extract_java_modifiers(src: bytes, node: Any) -> tuple[list[str], list[dict[str, Any]]]:
    """Return (keyword_modifiers, annotations[{name, text, line}])."""
    kws: list[str] = []
    anns: list[dict[str, Any]] = []
    for ch in node.children:
        if ch.type == "modifiers":
            for mch in ch.children:
                if mch.type in ("annotation", "marker_annotation"):
                    nm_node = mch.child_by_field_name("name")
                    aname_raw = _node_text(src, nm_node) if nm_node else _node_text(src, mch).lstrip("@").split("(")[0]
                    aname = aname_raw.split(".")[-1]
                    atext = _compact_ws(_node_text(src, mch))
                    anns.append({"name": aname, "text": atext, "line": mch.start_point[0] + 1})
                elif not mch.is_named:
                    tok = _node_text(src, mch).strip()
                    if tok:
                        kws.append(tok)
    return kws, anns


def _compact_ann(ann: dict[str, Any]) -> str:
    txt = ann["text"]
    name = ann["name"]
    if len(txt) <= 72:
        return txt
    if name in ("Inject", "Redirect", "ModifyVariable", "ModifyArg", "ModifyConstant"):
        m_m = re.search(r'method\s*=\s*(\{[^}]+\}|"[^"]+")', txt)
        m_at = re.search(r'@At\s*\(([^)]+)\)', txt)
        parts = []
        if m_m:
            parts.append(f"method={m_m.group(1)}")
        if m_at:
            parts.append(f"at=@At({m_at.group(1)[:48]})")
        if parts:
            return f"@{name}({', '.join(parts)})"
    return txt[:69] + "..."


def _find_java_nullified_fields(src: bytes, body_node: Any | None, known_fields: set[str]) -> list[str]:
    if body_node is None or not known_fields:
        return []
    found: list[str] = []
    seen: set[str] = set()
    stack = [body_node]
    while stack:
        cur = stack.pop()
        if cur.type == "assignment_expression":
            left = cur.child_by_field_name("left")
            right = cur.child_by_field_name("right")
            if left is not None and right is not None and right.type == "null_literal":
                lt = _node_text(src, left).strip()
                if lt.startswith("this."):
                    lt = lt[5:]
                if lt in known_fields and lt not in seen:
                    seen.add(lt)
                    found.append(lt)
        for ch in cur.children:
            if ch.is_named:
                stack.append(ch)
    return found


def _extract_java_static_block_calls(src: bytes, block_node: Any, limit: int = 6) -> list[str]:
    calls: list[str] = []
    stack = [block_node]
    while stack and len(calls) < limit:
        nd = stack.pop()
        if nd.type == "method_invocation":
            nm_node = nd.child_by_field_name("name")
            obj_node = nd.child_by_field_name("object")
            if nm_node is not None:
                nm = _node_text(src, nm_node)
                obj_s = _node_text(src, obj_node) if obj_node is not None else ""
                entry = f"{obj_s}.{nm}" if (obj_s and obj_s not in ("this", "super") and len(obj_s) <= 22 and "(" not in obj_s) else nm
                if entry not in calls:
                    calls.append(entry)
        for ch in reversed(nd.children):
            stack.append(ch)
    return calls[:limit]


def _strip_c_comments_preserve_lines(text: str) -> str:
    """Strip // and /* */ comments while preserving exact line count and string/char literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch in ('"', "'"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c2 = text[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c2 == q:
                    break
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _find_brace_end_lines(clean_lines: list[str], start_idx: int) -> int:
    depth = 0
    opened = False
    for i in range(start_idx, len(clean_lines)):
        for ch in clean_lines[i]:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth <= 0:
                    return i + 1
    return min(len(clean_lines), start_idx + 1)


def _extract_java_contract_fallback(
    src: bytes,
    rel_path: str,
    mixin_reg: MixinRegistry | None,
) -> dict[str, Any]:
    """Pure-stdlib regex/brace Java contract extractor when Tree-sitter is unavailable."""
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0
    clean = _strip_c_comments_preserve_lines(text)
    lines = clean.splitlines()

    package = ""
    import_count = 0
    classes: list[dict[str, Any]] = []
    file_ann_counts: dict[str, dict[str, int]] = {}

    def bump_ann(aname: str, bucket: str) -> None:
        d = file_ann_counts.setdefault(aname, {"total": 0, "fields": 0, "methods": 0, "classes": 0})
        d["total"] += 1
        d[bucket] += 1

    kw_set = {
        "public", "protected", "private", "static", "final", "abstract", "volatile",
        "transient", "synchronized", "native", "strictfp", "sealed", "non-sealed", "default",
    }
    type_re = re.compile(
        r"^(?:(?:public|protected|private|static|final|abstract|sealed|non-sealed|strictfp)\s+)*"
        r"(class|interface|enum|record|@interface)\s+([A-Za-z_]\w*)\b"
    )
    method_re = re.compile(
        r"^(?:(?:public|protected|private|static|final|abstract|synchronized|native|default|strictfp)\s+)*"
        r"(?:<[^>]+>\s+)?"
        r"(?:([A-Za-z_][\w$.<>\[\], ?]*?)\s+)?([A-Za-z_]\w*)\s*(\([^)]*\))"
    )
    field_re = re.compile(
        r"^(?:(?:public|protected|private|static|final|volatile|transient)\s+)*"
        r"([A-Za-z_][\w$.<>\[\], ?]*?)\s+([A-Za-z_]\w*)\s*(?:=|;)"
    )

    pending_anns: list[dict[str, Any]] = []
    cls_stack: list[tuple[int, dict[str, Any]]] = []
    depth = 0
    ann_paren_depth = 0

    for idx, ln in enumerate(lines):
        ln_no = idx + 1
        st = ln.strip()

        if ann_paren_depth > 0:
            # Continuing a multi-line annotation argument block such as @Inject(\n  method = ...,\n  at = @At(...)\n)
            for ch_a in st:
                if ch_a == "(":
                    ann_paren_depth += 1
                elif ch_a == ")":
                    ann_paren_depth = max(0, ann_paren_depth - 1)
            if pending_anns:
                pending_anns[-1]["text"] = _compact_ws(pending_anns[-1]["text"] + " " + st)
            depth += ln.count("{") - ln.count("}")
            continue

        if st.startswith("package "):
            m_p = re.match(r"^package\s+([A-Za-z0-9_.]+)\s*;", st)
            if m_p:
                package = m_p.group(1)
            continue
        if st.startswith("import "):
            import_count += 1
            continue

        while cls_stack and depth < cls_stack[-1][0]:
            cls_stack.pop()

        if not st:
            continue

        if st.startswith("@") and not st.startswith("@interface"):
            rest = st
            while rest.startswith("@") and not rest.startswith("@interface"):
                m_an = re.match(r"^@([A-Za-z_][\w.]*)", rest)
                if not m_an:
                    break
                aname = m_an.group(1).split(".")[-1]
                pos = m_an.end()
                while pos < len(rest) and rest[pos] in " \t":
                    pos += 1
                if pos < len(rest) and rest[pos] == "(":
                    pd = 0
                    in_q = ""
                    j = pos
                    while j < len(rest):
                        cj = rest[j]
                        if in_q:
                            if cj == "\\" and j + 1 < len(rest):
                                j += 2
                                continue
                            if cj == in_q:
                                in_q = ""
                        else:
                            if cj in ('"', "'"):
                                in_q = cj
                            elif cj == "(":
                                pd += 1
                            elif cj == ")":
                                pd -= 1
                                if pd == 0:
                                    j += 1
                                    break
                        j += 1
                    atext = rest[:j].strip()
                    pending_anns.append({"name": aname, "text": atext, "line": ln_no})
                    if pd > 0:
                        ann_paren_depth = pd
                        rest = ""
                        break
                    rest = rest[j:].strip()
                else:
                    atext = rest[:m_an.end()].strip()
                    pending_anns.append({"name": aname, "text": atext, "line": ln_no})
                    rest = rest[m_an.end():].strip()
            st = rest
            if not st:
                depth += ln.count("{") - ln.count("}")
                continue

        m_t = type_re.match(st)
        if m_t:
            kind, cname = m_t.group(1), m_t.group(2)
            parent_qual = cls_stack[-1][1]["qualname"] if cls_stack else ""
            qual = f"{parent_qual}.{cname}" if parent_qual else cname
            fqcn = f"{package}.{qual}" if package else qual
            anns = list(pending_anns)
            pending_anns.clear()
            for a in anns:
                bump_ann(a["name"], "classes")
            kws = [w for w in st[:m_t.start(1)].split() if w in kw_set]
            ext_m = re.search(r"\bextends\s+([A-Za-z_][\w$.<>, ]*?)(?:\s+implements|\s*\{|$)", st)
            imp_m = re.search(r"\bimplements\s+([A-Za-z_][\w$.<>, ]*?)(?:\s*\{|$)", st)
            extends_list = [x.strip() for x in ext_m.group(1).split(",") if x.strip()] if ext_m else []
            implements_list = [x.strip() for x in imp_m.group(1).split(",") if x.strip()] if imp_m else []
            end_l = _find_brace_end_lines(lines, idx)
            start_l = min([ln_no] + [a["line"] for a in anns])
            mixin_ann = next((a for a in anns if a["name"] == "Mixin"), None)
            mixin_badge = None
            if mixin_ann is not None:
                if mixin_reg is not None:
                    entry = mixin_reg.lookup(fqcn, cname)
                    mixin_badge = (
                        f"[MIXIN:REGISTERED in {entry.json_relpath}:L{entry.json_line} ({entry.section})]"
                        if entry is not None
                        else "[MIXIN:UNREGISTERED/DEAD]"
                    )
                else:
                    mixin_badge = "[MIXIN:NO_REGISTRY]"
            cls_obj: dict[str, Any] = {
                "kind": kind,
                "name": cname,
                "qualname": qual,
                "fqcn": fqcn,
                "is_nested": bool(parent_qual),
                "modifiers": kws,
                "annotations": [_compact_ann(a) for a in anns],
                "ann_details": anns,
                "extends": extends_list,
                "implements": implements_list,
                "start_line": start_l,
                "decl_line": ln_no,
                "end_line": end_l,
                "body_sha1": _body_sha1_lines(raw_lines, start_l, end_l),
                "mixin_badge": mixin_badge,
                "mixin_ann_line": mixin_ann["line"] if mixin_ann else None,
                "mixin_target": mixin_ann["text"] if mixin_ann else None,
                "ann_counts": {},
                "clinit_hazards": [],
                "clinit_details": [],
                "enum_constants": [],
                "fields": [],
                "methods": [],
            }
            classes.append(cls_obj)
            open_delta = ln.count("{") - ln.count("}")
            body_depth = depth + max(1, ln.count("{"))
            depth += open_delta
            cls_stack.append((body_depth, cls_obj))
            continue

        if cls_stack and depth == cls_stack[-1][0]:
            cur_cls = cls_stack[-1][1]
            if re.match(r"^static\s*\{", st):
                end_l = _find_brace_end_lines(lines, idx)
                sb_txt = _compact_ws(" ".join(lines[idx:end_l]))[:80]
                cur_cls["clinit_hazards"].append(f"<clinit>@L{ln_no}-L{end_l}")
                cur_cls["clinit_details"].append({"line": ln_no, "kind": "static_block", "field": "<clinit>", "expr": sb_txt})
                pending_anns.clear()
                depth += ln.count("{") - ln.count("}")
                continue

            m_m = method_re.match(st)
            if m_m and m_m.group(2) not in ("if", "for", "while", "switch", "catch", "synchronized", "return", "new", "throw"):
                pre_paren = st[:st.find("(")] if "(" in st else st
                if "=" not in pre_paren:
                    anns = list(pending_anns)
                    pending_anns.clear()
                    for a in anns:
                        bump_ann(a["name"], "methods")
                        d = cur_cls["ann_counts"].setdefault(a["name"], {"total": 0, "fields": 0, "methods": 0})
                        d["total"] += 1
                        d["methods"] += 1
                    mname = m_m.group(2)
                    ret = (m_m.group(1) or ("<init>" if mname == cur_cls["name"] else "void")).strip()
                    params = m_m.group(3)
                    kws = [w for w in st[:m_m.start(2)].split() if w in kw_set]
                    start_l = min([ln_no] + [a["line"] for a in anns])
                    end_l = _find_brace_end_lines(lines, idx) if ("{" in st or not st.endswith(";")) else ln_no
                    known_f = {f["name"] for f in cur_cls["fields"]}
                    body_txt = "\n".join(lines[idx:end_l])
                    nulls = [
                        nf for nf in dict.fromkeys(re.findall(r"\b(?:this\.)?([A-Za-z_]\w*)\s*=\s*null\b", body_txt))
                        if nf in known_f
                    ]
                    cur_cls["methods"].append({
                        "kind": "ctor" if ret == "<init>" else "method",
                        "name": mname,
                        "qualname": f"{cur_cls['qualname']}.{mname}",
                        "return_type": ret,
                        "params": params,
                        "modifiers": kws,
                        "annotations": [_compact_ann(a) for a in anns],
                        "ann_names": [a["name"] for a in anns],
                        "start_line": start_l,
                        "decl_line": ln_no,
                        "end_line": end_l,
                        "body_sha1": _body_sha1_lines(raw_lines, start_l, end_l),
                        "nulls_fields": nulls,
                        "guards": _extract_guards_fallback(lines, ln_no, end_l, "java"),
                    })
                    depth += ln.count("{") - ln.count("}")
                    continue

            m_f = field_re.match(st)
            if m_f and not st.startswith(("return ", "throw ", "case ", "default:")):
                anns = list(pending_anns)
                pending_anns.clear()
                for a in anns:
                    bump_ann(a["name"], "fields")
                    d = cur_cls["ann_counts"].setdefault(a["name"], {"total": 0, "fields": 0, "methods": 0})
                    d["total"] += 1
                    d["fields"] += 1
                ftype, fname = m_f.group(1).strip(), m_f.group(2)
                kws = [w for w in st[:m_f.start(1)].split() if w in kw_set]
                start_l = min([ln_no] + [a["line"] for a in anns])
                init_val = ""
                if "=" in st:
                    init_val = st.split("=", 1)[1].rstrip(";").strip()
                is_const_like = ("static" in kws and "final" in kws) or (len(fname) >= 3 and fname.isupper())
                const_val = _extract_const_val(init_val, is_const_or_upper=is_const_like) if init_val else ""
                is_haz, haz_expr = classify_static_init_expr(init_val) if ("static" in kws and init_val) else (False, "")
                if is_haz:
                    cur_cls["clinit_hazards"].append(f"{fname}={haz_expr[:44]}@L{ln_no}")
                    cur_cls["clinit_details"].append({"line": ln_no, "kind": "static_field", "field": fname, "expr": haz_expr})
                cur_cls["fields"].append({
                    "name": fname,
                    "type": ftype,
                    "modifiers": kws,
                    "annotations": [a["name"] for a in anns],
                    "ann_lines": {a["name"]: a["line"] for a in anns},
                    "line": ln_no,
                    "start_line": start_l,
                    "end_line": ln_no,
                    "clinit_hazard": is_haz,
                    "init_preview": haz_expr[:44] if is_haz else "",
                    "init": init_val[:72],
                    "const_val": const_val,
                })
                depth += ln.count("{") - ln.count("}")
                continue

        if st not in ("{", "}"):
            pending_anns.clear()
        depth += ln.count("{") - ln.count("}")

    classes.sort(key=lambda c: (c["start_line"], c["qualname"].count(".")))
    return {
        "rel_path": rel_path,
        "lang": "java",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": import_count,
        "ann_counts": file_ann_counts,
        "classes": classes,
        "functions": [],
        "constants": [],
        "glsl": None,
        "fallback": True,
    }


def _extract_java_contract(
    src: bytes,
    rel_path: str,
    mixin_reg: MixinRegistry | None,
) -> dict[str, Any]:
    parser = ace_common.get_ts_parser("java")
    if parser is None:
        return _extract_java_contract_fallback(src, rel_path, mixin_reg)
    tree = parser.parse(src)
    root = tree.root_node
    raw_lines = src.decode("utf-8", errors="replace").splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0

    package = ""
    imports: list[str] = []
    classes: list[dict[str, Any]] = []
    file_ann_counts: dict[str, dict[str, int]] = {}

    def bump_ann(aname: str, bucket: str) -> None:
        d = file_ann_counts.setdefault(aname, {"total": 0, "fields": 0, "methods": 0, "classes": 0})
        d["total"] += 1
        d[bucket] += 1

    def walk_type(node: Any, parent_qual: str = "") -> None:
        kind_map = {
            "class_declaration": "class",
            "interface_declaration": "interface",
            "enum_declaration": "enum",
            "record_declaration": "record",
            "annotation_type_declaration": "@interface",
        }
        kind = kind_map[node.type]
        kws, anns = _extract_java_modifiers(src, node)
        for a in anns:
            bump_ann(a["name"], "classes")
        name_node = node.child_by_field_name("name")
        cname = _node_text(src, name_node) if name_node else "<anon>"
        qual = f"{parent_qual}.{cname}" if parent_qual else cname
        fqcn = f"{package}.{qual}" if package else qual
        decl_line = name_node.start_point[0] + 1 if name_node else node.start_point[0] + 1
        start_line = node.start_point[0] + 1
        end_line = node.end_point[0] + 1

        extends_list: list[str] = []
        implements_list: list[str] = []
        for ch in node.children:
            if ch.type == "superclass":
                txt = _compact_ws(_node_text(src, ch))
                if txt.startswith("extends "):
                    txt = txt[8:].strip()
                extends_list.append(txt)
            elif ch.type == "extends_interfaces":
                txt = _compact_ws(_node_text(src, ch))
                if txt.startswith("extends "):
                    txt = txt[8:].strip()
                extends_list.extend([x.strip() for x in txt.split(",") if x.strip()])
            elif ch.type == "super_interfaces":
                txt = _compact_ws(_node_text(src, ch))
                if txt.startswith("implements "):
                    txt = txt[11:].strip()
                implements_list.extend([x.strip() for x in txt.split(",") if x.strip()])

        mixin_badge = None
        mixin_ann = next((a for a in anns if a["name"] == "Mixin"), None)
        if mixin_ann is not None:
            if mixin_reg is not None:
                entry = mixin_reg.lookup(fqcn, cname)
                if entry is not None:
                    mixin_badge = (
                        f"[MIXIN:REGISTERED in {entry.json_relpath}:L{entry.json_line} ({entry.section})]"
                    )
                else:
                    mixin_badge = "[MIXIN:UNREGISTERED/DEAD]"
            else:
                mixin_badge = "[MIXIN:NO_REGISTRY]"

        body = node.child_by_field_name("body")
        fields: list[dict[str, Any]] = []
        methods: list[dict[str, Any]] = []
        clinit_hazards: list[str] = []
        clinit_details: list[dict[str, Any]] = []
        cls_ann_counts: dict[str, dict[str, int]] = {}
        enum_constants: list[str] = []

        def bump_cls_ann(aname: str, bucket: str) -> None:
            d = cls_ann_counts.setdefault(aname, {"total": 0, "fields": 0, "methods": 0})
            d["total"] += 1
            d[bucket] += 1

        if node.type == "record_declaration":
            fp = node.child_by_field_name("parameters")
            if fp is not None:
                for p in fp.children:
                    if p.type == "formal_parameter":
                        pt = p.child_by_field_name("type")
                        pn = p.child_by_field_name("name")
                        if pt and pn:
                            fields.append({
                                "name": _node_text(src, pn),
                                "type": _compact_ws(_node_text(src, pt)),
                                "modifiers": ["private", "final"],
                                "annotations": [],
                                "line": p.start_point[0] + 1,
                                "clinit_hazard": False,
                                "init_preview": "",
                                "init": "",
                                "const_val": "",
                            })

        body_children = list(body.children) if body is not None else []
        for ch in body_children:
            if ch.type == "enum_body_declarations":
                body_children.extend(ch.children)
            elif ch.type == "enum_constant":
                en = ch.child_by_field_name("name")
                if en:
                    enum_constants.append(f"{_node_text(src, en)}@L{en.start_point[0]+1}")

        known_field_names: set[str] = set()
        for ch in body_children:
            if ch.type == "field_declaration":
                fkws, fanns = _extract_java_modifiers(src, ch)
                ftype_node = ch.child_by_field_name("type")
                ftype = _compact_ws(_node_text(src, ftype_node)) if ftype_node else "?"
                is_static = "static" in fkws
                decls = [c for c in ch.children if c.type == "variable_declarator"]
                for a in fanns:
                    bump_ann(a["name"], "fields")
                    bump_cls_ann(a["name"], "fields")
                for dec in decls:
                    dn = dec.child_by_field_name("name")
                    dv = dec.child_by_field_name("value")
                    fname = _node_text(src, dn) if dn else "?"
                    fline = dn.start_point[0] + 1 if dn else ch.start_point[0] + 1
                    known_field_names.add(fname)
                    val_txt = _compact_ws(_node_text(src, dv)) if dv is not None else ""
                    is_const_like = (is_static and "final" in fkws) or (len(fname) >= 3 and fname.isupper())
                    const_val = _extract_const_val(val_txt, is_const_or_upper=is_const_like) if val_txt else ""
                    hazard = False
                    init_preview = ""
                    if is_static and dv is not None and not _is_pure_literal_expr(dv):
                        is_strict_haz, haz_expr = classify_static_init_expr(val_txt)
                        if is_strict_haz or not const_val:
                            hazard = True
                            init_preview = val_txt[:44]
                            clinit_hazards.append(f"{fname}={init_preview}@L{fline}")
                        if is_strict_haz:
                            clinit_details.append({"line": fline, "kind": "static_field", "field": fname, "expr": haz_expr})
                    fields.append({
                        "name": fname,
                        "type": ftype,
                        "modifiers": fkws,
                        "annotations": [a["name"] for a in fanns],
                        "ann_lines": {a["name"]: a["line"] for a in fanns},
                        "line": fline,
                        "start_line": ch.start_point[0] + 1,
                        "end_line": ch.end_point[0] + 1,
                        "clinit_hazard": hazard,
                        "init_preview": init_preview,
                        "init": val_txt[:72],
                        "const_val": const_val,
                    })
            elif ch.type == "constant_declaration":
                fkws, fanns = _extract_java_modifiers(src, ch)
                ftype_node = ch.child_by_field_name("type")
                ftype = _compact_ws(_node_text(src, ftype_node)) if ftype_node else "?"
                for dec in [c for c in ch.children if c.type == "variable_declarator"]:
                    dn = dec.child_by_field_name("name")
                    dv = dec.child_by_field_name("value")
                    fname = _node_text(src, dn) if dn else "?"
                    fline = dn.start_point[0] + 1 if dn else ch.start_point[0] + 1
                    known_field_names.add(fname)
                    val_txt = _compact_ws(_node_text(src, dv)) if dv is not None else ""
                    fields.append({
                        "name": fname,
                        "type": ftype,
                        "modifiers": fkws or ["public", "static", "final"],
                        "annotations": [a["name"] for a in fanns],
                        "ann_lines": {a["name"]: a["line"] for a in fanns},
                        "line": fline,
                        "start_line": ch.start_point[0] + 1,
                        "end_line": ch.end_point[0] + 1,
                        "clinit_hazard": False,
                        "init_preview": "",
                        "init": val_txt[:72],
                        "const_val": _extract_const_val(val_txt, is_const_or_upper=True) if val_txt else "",
                    })
            elif ch.type == "static_initializer":
                sb_s = ch.start_point[0] + 1
                sb_e = ch.end_point[0] + 1
                sb_calls = _extract_java_static_block_calls(src, ch, limit=6)
                sb_txt = _compact_ws(_node_text(src, ch))
                clinit_hazards.append(f"<clinit>@L{sb_s}-L{sb_e}")
                clinit_details.append({
                    "line": sb_s,
                    "kind": "static_block",
                    "field": "<clinit>",
                    "expr": f"static{{ {'; '.join(sb_calls) or sb_txt[:60]} }}",
                })

        for ch in body_children:
            if ch.type in ("method_declaration", "constructor_declaration"):
                mkws, manns = _extract_java_modifiers(src, ch)
                for a in manns:
                    bump_ann(a["name"], "methods")
                    bump_cls_ann(a["name"], "methods")
                mname_node = ch.child_by_field_name("name")
                mname = _node_text(src, mname_node) if mname_node else cname
                if ch.type == "constructor_declaration":
                    ret = "<init>"
                else:
                    rtype_node = ch.child_by_field_name("type")
                    ret = _compact_ws(_node_text(src, rtype_node)) if rtype_node else "void"
                params_node = ch.child_by_field_name("parameters")
                params = _compact_ws(_node_text(src, params_node)) if params_node else "()"
                mbody = ch.child_by_field_name("body")
                nulls = _find_java_nullified_fields(src, mbody, known_field_names)
                m_guards = _extract_guards_ts(src, mbody, "java")
                m_start = ch.start_point[0] + 1
                m_decl = mname_node.start_point[0] + 1 if mname_node else m_start
                m_end = ch.end_point[0] + 1
                methods.append({
                    "kind": "ctor" if ch.type == "constructor_declaration" else "method",
                    "name": mname,
                    "qualname": f"{qual}.{mname}",
                    "return_type": ret,
                    "params": params,
                    "modifiers": mkws,
                    "annotations": [_compact_ann(a) for a in manns],
                    "ann_names": [a["name"] for a in manns],
                    "start_line": m_start,
                    "decl_line": m_decl,
                    "end_line": m_end,
                    "body_sha1": _body_sha1_lines(raw_lines, m_start, m_end),
                    "nulls_fields": nulls,
                    "guards": m_guards,
                })
            elif ch.type in (
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
                "annotation_type_declaration",
            ):
                walk_type(ch, qual)

        classes.append({
            "kind": kind,
            "name": cname,
            "qualname": qual,
            "fqcn": fqcn,
            "is_nested": bool(parent_qual),
            "modifiers": kws,
            "annotations": [_compact_ann(a) for a in anns],
            "ann_details": anns,
            "extends": extends_list,
            "implements": implements_list,
            "start_line": start_line,
            "decl_line": decl_line,
            "end_line": end_line,
            "body_sha1": _body_sha1_lines(raw_lines, start_line, end_line),
            "mixin_badge": mixin_badge,
            "mixin_ann_line": mixin_ann["line"] if mixin_ann else None,
            "mixin_target": mixin_ann["text"] if mixin_ann else None,
            "ann_counts": cls_ann_counts,
            "clinit_hazards": clinit_hazards,
            "clinit_details": clinit_details,
            "enum_constants": enum_constants[:24],
            "fields": fields,
            "methods": methods,
        })

    for ch in root.children:
        if ch.type == "package_declaration":
            for pc in ch.children:
                if pc.type in ("scoped_identifier", "identifier"):
                    package = _node_text(src, pc)
        elif ch.type == "import_declaration":
            imp_txt = _compact_ws(_node_text(src, ch)).removeprefix("import ").rstrip(";").strip()
            imports.append(imp_txt)
        elif ch.type in (
            "class_declaration",
            "interface_declaration",
            "enum_declaration",
            "record_declaration",
            "annotation_type_declaration",
        ):
            walk_type(ch, "")

    classes.sort(key=lambda c: (c["start_line"], c["qualname"].count(".")))
    return {
        "rel_path": rel_path,
        "lang": "java",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": len(imports),
        "ann_counts": file_ann_counts,
        "classes": classes,
        "functions": [],
        "constants": [],
        "glsl": None,
    }


def _extract_glsl_contract_fallback(src: bytes, rel_path: str) -> dict[str, Any]:
    text = src.decode("utf-8", errors="replace")
    lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    version = ""
    includes: list[dict[str, Any]] = []
    commented_includes: list[dict[str, Any]] = []
    uniforms_io: list[dict[str, Any]] = []
    structs: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []

    constants: list[dict[str, Any]] = []
    for idx, ln in enumerate(lines, 1):
        raw_st = ln.strip()
        clean_st = clean_lines[idx - 1].strip() if idx - 1 < len(clean_lines) else ""
        if clean_st.startswith("#version"):
            version = clean_st
        elif re.match(r"^#\s*define\s+([A-Za-z_]\w*)\s+(.+)$", clean_st):
            md = re.match(r"^#\s*define\s+([A-Za-z_]\w*)\s+(.+)$", clean_st)
            if md:
                cv = _extract_const_val(md.group(2), is_const_or_upper=True)
                if cv:
                    constants.append({"name": md.group(1), "type": "#define", "line": idx, "const_val": cv, "modifiers": []})
        elif re.match(r"^#\s*(include|moj_import)\b", clean_st):
            m = re.search(r'["<]([^">]+)[">]', clean_st)
            style = "<>" if ("<" in clean_st and ">" in clean_st) else '""'
            includes.append({"line": idx, "directive": clean_st, "target": m.group(1) if m else clean_st, "style": style})
        elif re.match(r"^(?://|/\*|\*)?\s*#\s*(include|moj_import)\b", raw_st):
            m = re.search(r'["<]([^">]+)[">]', raw_st)
            commented_includes.append({"line": idx, "directive": raw_st, "target": m.group(1) if m else raw_st})

    fn_re = re.compile(r"^([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*(\([^)]*\))\s*(?:\{|$)")
    depth = 0
    for i, ln in enumerate(clean_lines):
        st = ln.strip()
        if depth == 0 and st and not st.startswith("#"):
            if st.startswith("struct "):
                end_l = _find_brace_end_lines(clean_lines, i)
                structs.append({"text": st[:100], "start_line": i + 1, "end_line": end_l})
            elif st.startswith(("uniform ", "layout", "in ", "out ", "buffer ")):
                uniforms_io.append({"text": st[:110], "line": i + 1})
            elif st.startswith("const "):
                mc = re.match(r"^const\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*(.+?);?$", st)
                if mc:
                    cv = _extract_const_val(mc.group(3), is_const_or_upper=True)
                    if cv:
                        constants.append({"name": mc.group(2), "type": mc.group(1), "line": i + 1, "const_val": cv, "modifiers": ["const"]})
            else:
                mf = fn_re.match(st)
                if mf and mf.group(1) not in ("if", "for", "while", "switch", "return"):
                    end_l = _find_brace_end_lines(clean_lines, i)
                    functions.append({
                        "name": mf.group(2),
                        "qualname": mf.group(2),
                        "return_type": mf.group(1),
                        "params": mf.group(3),
                        "start_line": i + 1,
                        "decl_line": i + 1,
                        "end_line": end_l,
                        "body_sha1": _body_sha1_lines(lines, i + 1, end_l),
                        "calls": [],
                        "guards": _extract_guards_fallback(clean_lines, i + 1, end_l, "glsl"),
                    })
        depth += ln.count("{") - ln.count("}")

    return {
        "rel_path": rel_path,
        "lang": "glsl",
        "total_lines": len(lines),
        "size_bytes": len(src),
        "package": "",
        "import_count": len(includes),
        "ann_counts": {},
        "classes": [],
        "functions": [],
        "constants": constants,
        "glsl": {
            "version": version,
            "includes": includes,
            "commented_includes": commented_includes,
            "uniforms_io": uniforms_io,
            "structs": structs,
            "functions": functions,
        },
        "fallback": True,
    }


def _extract_glsl_contract(src: bytes, rel_path: str) -> dict[str, Any]:
    parser = ace_common.get_ts_parser("glsl")
    if parser is None:
        return _extract_glsl_contract_fallback(src, rel_path)
    tree = parser.parse(src)
    text = src.decode("utf-8", errors="replace")
    lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    total_lines = len(lines)

    version = ""
    includes: list[dict[str, Any]] = []
    commented_includes: list[dict[str, Any]] = []
    uniforms_io: list[dict[str, Any]] = []
    structs: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []

    for idx, ln in enumerate(lines, 1):
        raw_st = ln.strip()
        clean_st = clean_lines[idx - 1].strip() if idx - 1 < len(clean_lines) else ""
        if clean_st.startswith("#version"):
            version = clean_st
        elif re.match(r"^#\s*define\s+([A-Za-z_]\w*)\s+(.+)$", clean_st):
            md = re.match(r"^#\s*define\s+([A-Za-z_]\w*)\s+(.+)$", clean_st)
            if md:
                cv = _extract_const_val(md.group(2), is_const_or_upper=True)
                if cv:
                    constants.append({"name": md.group(1), "type": "#define", "line": idx, "const_val": cv, "modifiers": []})
        elif re.match(r"^#\s*(include|moj_import)\b", clean_st):
            m = re.search(r'["<]([^">]+)[">]', clean_st)
            style = "<>" if ("<" in clean_st and ">" in clean_st) else '""'
            includes.append({"line": idx, "directive": clean_st, "target": m.group(1) if m else clean_st, "style": style})
        elif re.match(r"^(?://|/\*|\*)?\s*#\s*(include|moj_import)\b", raw_st):
            m = re.search(r'["<]([^">]+)[">]', raw_st)
            commented_includes.append({"line": idx, "directive": raw_st, "target": m.group(1) if m else raw_st})

    def collect_calls(node: Any) -> list[str]:
        calls: list[str] = []
        seen: set[str] = set()
        stack = [node]
        builtins = {
            "vec2", "vec3", "vec4", "ivec2", "ivec3", "ivec4", "uvec2", "uvec3", "uvec4",
            "mat2", "mat3", "mat4", "float", "int", "uint", "bool", "clamp", "mix", "min",
            "max", "abs", "dot", "length", "normalize", "smoothstep", "texture", "texelFetch",
        }
        while stack:
            cur = stack.pop()
            if cur.type == "call_expression":
                fn = cur.child_by_field_name("function")
                if fn is not None:
                    fn_name = _node_text(src, fn).strip()
                    if fn_name and fn_name not in builtins and fn_name not in seen:
                        seen.add(fn_name)
                        calls.append(fn_name)
            for ch in cur.children:
                if ch.is_named:
                    stack.append(ch)
        return calls

    for ch in tree.root_node.children:
        if ch.type == "function_definition":
            decl = ch.child_by_field_name("declarator")
            rtype = ch.child_by_field_name("type")
            body = ch.child_by_field_name("body")
            ret_s = _compact_ws(_strip_c_comments_preserve_lines(_node_text(src, rtype))) if rtype else ""
            decl_s = _compact_ws(_strip_c_comments_preserve_lines(_node_text(src, decl))) if decl else ""
            fname = decl_s.split("(")[0].strip() if "(" in decl_s else decl_s
            params = "(" + decl_s.split("(", 1)[1] if "(" in decl_s else "()"
            calls = collect_calls(body) if body else []
            guards = _extract_guards_ts(src, body, "glsl") if body else []
            s_ln = ch.start_point[0] + 1
            e_ln = ch.end_point[0] + 1
            functions.append({
                "name": fname,
                "qualname": fname,
                "return_type": ret_s,
                "params": params,
                "start_line": s_ln,
                "decl_line": s_ln,
                "end_line": e_ln,
                "body_sha1": _body_sha1_lines(lines, s_ln, e_ln),
                "calls": calls[:12],
                "guards": guards,
            })
        elif ch.type == "declaration":
            raw_d = _compact_ws(_strip_c_comments_preserve_lines(_node_text(src, ch)))
            if not raw_d:
                continue
            if raw_d.startswith("struct "):
                structs.append({"text": raw_d[:100], "start_line": ch.start_point[0] + 1, "end_line": ch.end_point[0] + 1})
            elif raw_d.startswith("const "):
                mc = re.match(r"^const\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*(.+?);?$", raw_d)
                if mc:
                    cv = _extract_const_val(mc.group(3), is_const_or_upper=True)
                    if cv:
                        constants.append({"name": mc.group(2), "type": mc.group(1), "line": ch.start_point[0] + 1, "const_val": cv, "modifiers": ["const"]})
            elif any(k in raw_d for k in ("uniform ", "layout", " in ", " out ", "buffer ")) or raw_d.startswith(("in ", "out ", "uniform ", "layout")):
                uniforms_io.append({"text": raw_d[:110], "line": ch.start_point[0] + 1})

    return {
        "rel_path": rel_path,
        "lang": "glsl",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": "",
        "import_count": len(includes),
        "ann_counts": {},
        "classes": [],
        "functions": [],
        "constants": constants,
        "glsl": {
            "version": version,
            "includes": includes,
            "commented_includes": commented_includes,
            "uniforms_io": uniforms_io,
            "structs": structs,
            "functions": functions,
        },
    }


def _extract_wgsl_fallback(src: bytes, rel_path: str) -> dict[str, Any]:
    text = src.decode("utf-8", errors="replace")
    lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    structs: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    funcs: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []

    for i, ln in enumerate(clean_lines):
        st = ln.strip()
        m_s = re.match(r"^struct\s+([A-Za-z_]\w*)", st)
        if m_s:
            end_l = _find_brace_end_lines(clean_lines, i)
            structs.append({"name": m_s.group(1), "start_line": i + 1, "end_line": end_l})
            continue
        m_c = re.match(r"^const\s+([A-Za-z_]\w*)(?:\s*:\s*([^=]+))?\s*=\s*(.+?);?$", st)
        if m_c:
            cv = _extract_const_val(m_c.group(3), is_const_or_upper=True)
            if cv:
                constants.append({"name": m_c.group(1), "type": (m_c.group(2) or "").strip(), "line": i + 1, "const_val": cv, "modifiers": ["const"]})
            continue
        if st.startswith("@group") or st.startswith("var<"):
            bindings.append({"text": st[:100], "line": i + 1})
            continue
        m_f = re.match(r"^(?:@\w+(?:\([^)]*\))?\s*)*fn\s+([A-Za-z_]\w*)\s*(\([^)]*\))(?:\s*->\s*([^{]+))?", st)
        if m_f:
            ann_start = i + 1
            j = i - 1
            anns = []
            while j >= 0 and lines[j].strip().startswith("@"):
                anns.insert(0, lines[j].strip())
                ann_start = j + 1
                j -= 1
            end_l = _find_brace_end_lines(clean_lines, i)
            funcs.append({
                "name": m_f.group(1),
                "qualname": m_f.group(1),
                "return_type": (m_f.group(3) or "void").strip(),
                "params": m_f.group(2),
                "annotations": anns,
                "modifiers": [],
                "start_line": ann_start,
                "decl_line": i + 1,
                "end_line": end_l,
                "body_sha1": _body_sha1_lines(lines, ann_start, end_l),
                "nulls_fields": [],
                "guards": _extract_guards_fallback(clean_lines, i + 1, end_l, "wgsl"),
            })

    return {
        "rel_path": rel_path,
        "lang": "wgsl",
        "total_lines": len(lines),
        "size_bytes": len(src),
        "package": "",
        "import_count": 0,
        "ann_counts": {},
        "classes": [{
            "kind": "wgsl_module",
            "name": Path(rel_path).stem,
            "qualname": Path(rel_path).stem,
            "fqcn": Path(rel_path).stem,
            "is_nested": False,
            "modifiers": [],
            "annotations": [],
            "extends": [],
            "implements": [],
            "start_line": 1,
            "decl_line": 1,
            "end_line": len(lines),
            "body_sha1": _body_sha1_lines(lines, 1, len(lines)),
            "mixin_badge": None,
            "ann_counts": {},
            "clinit_hazards": [],
            "fields": [{"name": b["text"], "type": "binding", "modifiers": [], "annotations": [], "line": b["line"], "const_val": ""} for b in bindings],
            "methods": funcs,
        }],
        "functions": funcs,
        "constants": constants,
        "glsl": None,
        "wgsl_structs": structs,
    }


def _extract_json_contract(src: bytes, rel_path: str) -> dict[str, Any]:
    text = src.decode("utf-8", errors="replace")
    lines = text.splitlines()
    fields: list[dict[str, Any]] = []
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            key_lines: dict[str, int] = {}
            for idx, ln in enumerate(lines, 1):
                m = re.match(r'^\s*"([^"]+)"\s*:', ln)
                if m and m.group(1) not in key_lines:
                    key_lines[m.group(1)] = idx
            for k, v in list(obj.items())[:40]:
                vtype = f"list[{len(v)}]" if isinstance(v, list) else (f"obj[{len(v)}]" if isinstance(v, dict) else type(v).__name__)
                cv = ""
                if isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= 36):
                    cv = json.dumps(v, ensure_ascii=False)[:MAX_CONST_VAL_CHARS]
                fields.append({
                    "name": str(k),
                    "type": vtype,
                    "modifiers": [],
                    "annotations": [],
                    "line": key_lines.get(str(k), 1),
                    "clinit_hazard": False,
                    "const_val": cv,
                })
    except Exception:
        pass
    return {
        "rel_path": rel_path,
        "lang": "json",
        "total_lines": len(lines),
        "size_bytes": len(src),
        "package": "",
        "import_count": 0,
        "ann_counts": {},
        "classes": [{
            "kind": "json",
            "name": Path(rel_path).stem,
            "qualname": Path(rel_path).stem,
            "fqcn": Path(rel_path).stem,
            "is_nested": False,
            "modifiers": [],
            "annotations": [],
            "extends": [],
            "implements": [],
            "start_line": 1,
            "decl_line": 1,
            "end_line": len(lines),
            "body_sha1": _body_sha1_lines(lines, 1, len(lines)),
            "mixin_badge": None,
            "ann_counts": {},
            "clinit_hazards": [],
            "fields": fields,
            "methods": [],
        }],
        "functions": [],
        "constants": [],
        "glsl": None,
    }


def _make_empty_class(
    kind: str,
    name: str,
    qualname: str,
    start_line: int,
    end_line: int,
    raw_lines: list[str],
    *,
    fqcn: str = "",
    is_nested: bool = False,
    modifiers: list[str] | None = None,
    annotations: list[str] | None = None,
    extends: list[str] | None = None,
    implements: list[str] | None = None,
    decl_line: int | None = None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "name": name,
        "qualname": qualname,
        "fqcn": fqcn or qualname,
        "is_nested": bool(is_nested),
        "modifiers": list(modifiers or []),
        "annotations": list(annotations or []),
        "extends": list(extends or []),
        "implements": list(implements or []),
        "start_line": int(start_line),
        "decl_line": int(decl_line if decl_line is not None else start_line),
        "end_line": int(end_line),
        "body_sha1": _body_sha1_lines(raw_lines, start_line, end_line),
        "mixin_badge": None,
        "ann_counts": {},
        "clinit_hazards": [],
        "enum_constants": [],
        "fields": [],
        "methods": [],
    }


def _extract_python_contract(src: bytes, rel_path: str) -> dict[str, Any]:
    """First-class Python stdlib `ast.parse` contract extractor (100% identical on Python 3.10-3.14)."""
    text = src.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0

    classes: list[dict[str, Any]] = []
    top_funcs: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    imports: list[str] = []
    exports: list[str] = []
    import_count = 0

    def _safe_unparse(nd: Any) -> str:
        try:
            return _compact_ws(_py_ast.unparse(nd))
        except Exception:
            return ""

    def _fmt_py_args(args: _py_ast.arguments) -> str:
        parts: list[str] = []
        all_pos = list(args.posonlyargs) + list(args.args)
        defaults = list(args.defaults)
        def_offset = len(all_pos) - len(defaults)
        for idx, a in enumerate(all_pos):
            s = a.arg
            if a.annotation is not None:
                s += f": {_safe_unparse(a.annotation)}"
            if idx >= def_offset:
                s += "=..."
            parts.append(s)
            if args.posonlyargs and idx == len(args.posonlyargs) - 1:
                parts.append("/")
        if args.vararg:
            s = f"*{args.vararg.arg}"
            if args.vararg.annotation is not None:
                s += f": {_safe_unparse(args.vararg.annotation)}"
            parts.append(s)
        elif args.kwonlyargs:
            parts.append("*")
        for a, d in zip(args.kwonlyargs, args.kw_defaults):
            s = a.arg
            if a.annotation is not None:
                s += f": {_safe_unparse(a.annotation)}"
            if d is not None:
                s += "=..."
            parts.append(s)
        if args.kwarg:
            s = f"**{args.kwarg.arg}"
            if args.kwarg.annotation is not None:
                s += f": {_safe_unparse(args.kwarg.annotation)}"
            parts.append(s)
        out = "(" + ", ".join(parts) + ")"
        return out[:110] if len(out) <= 110 else out[:107] + "...)"

    def _visit_class(node: _py_ast.ClassDef, parent_qual: str = "") -> None:
        decs = [f"@{_safe_unparse(d)}"[:60] for d in node.decorator_list]
        bases = [_safe_unparse(b) for b in node.bases if _safe_unparse(b)]
        start_l = min([node.lineno] + [d.lineno for d in node.decorator_list])
        end_l = getattr(node, "end_lineno", node.lineno) or node.lineno
        qual = f"{parent_qual}.{node.name}" if parent_qual else node.name
        cls_obj = _make_empty_class(
            "class", node.name, qual, start_l, end_l, lines,
            is_nested=bool(parent_qual),
            annotations=decs,
            extends=bases,
            decl_line=node.lineno,
        )
        for item in node.body:
            if isinstance(item, (_py_ast.FunctionDef, _py_ast.AsyncFunctionDef)):
                f_decs = [f"@{_safe_unparse(d)}"[:60] for d in item.decorator_list]
                f_start = min([item.lineno] + [d.lineno for d in item.decorator_list])
                f_end = getattr(item, "end_lineno", item.lineno) or item.lineno
                mods = ["async"] if isinstance(item, _py_ast.AsyncFunctionDef) else []
                ret = _safe_unparse(item.returns) if item.returns else ""
                cls_obj["methods"].append({
                    "kind": "ctor" if item.name == "__init__" else "method",
                    "name": item.name,
                    "qualname": f"{qual}.{item.name}",
                    "return_type": ret,
                    "params": _fmt_py_args(item.args),
                    "modifiers": mods,
                    "annotations": f_decs,
                    "ann_names": [d.lstrip("@").split("(")[0] for d in f_decs],
                    "start_line": f_start,
                    "decl_line": item.lineno,
                    "end_line": f_end,
                    "body_sha1": _body_sha1_lines(lines, f_start, f_end),
                    "nulls_fields": [],
                    "guards": _extract_guards_py_ast(item.body),
                })
            elif isinstance(item, _py_ast.AnnAssign) and isinstance(item.target, _py_ast.Name):
                fname = item.target.id
                ftype = _safe_unparse(item.annotation)
                val_s = _safe_unparse(item.value) if item.value is not None else ""
                is_up = len(fname) >= 2 and fname.isupper()
                cv = _extract_const_val(val_s, is_const_or_upper=is_up) if val_s else ""
                cls_obj["fields"].append({
                    "name": fname,
                    "type": ftype,
                    "modifiers": [],
                    "annotations": [],
                    "line": item.lineno,
                    "start_line": item.lineno,
                    "end_line": getattr(item, "end_lineno", item.lineno) or item.lineno,
                    "clinit_hazard": False,
                    "const_val": cv,
                })
            elif isinstance(item, _py_ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], _py_ast.Name):
                fname = item.targets[0].id
                if len(fname) >= 2 and (fname.isupper() or fname == "__slots__"):
                    val_s = _safe_unparse(item.value)
                    cv = _extract_const_val(val_s, is_const_or_upper=True)
                    cls_obj["fields"].append({
                        "name": fname,
                        "type": "",
                        "modifiers": ["const"] if fname.isupper() else [],
                        "annotations": [],
                        "line": item.lineno,
                        "start_line": item.lineno,
                        "end_line": getattr(item, "end_lineno", item.lineno) or item.lineno,
                        "clinit_hazard": False,
                        "const_val": cv,
                    })
            elif isinstance(item, _py_ast.ClassDef):
                _visit_class(item, qual)
        classes.append(cls_obj)

    try:
        tree = _py_ast.parse(text)
        for node in tree.body:
            if isinstance(node, _py_ast.Import):
                import_count += 1
                for al in node.names:
                    if al.name and al.name not in imports and len(imports) < 16:
                        imports.append(al.name)
            elif isinstance(node, _py_ast.ImportFrom):
                import_count += 1
                mod = ("." * int(node.level or 0)) + (node.module or "")
                if mod and mod not in imports and len(imports) < 16:
                    imports.append(mod)
            elif isinstance(node, _py_ast.ClassDef):
                _visit_class(node, "")
            elif isinstance(node, (_py_ast.FunctionDef, _py_ast.AsyncFunctionDef)):
                f_decs = [f"@{_safe_unparse(d)}"[:60] for d in node.decorator_list]
                f_start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                f_end = getattr(node, "end_lineno", node.lineno) or node.lineno
                mods = ["async"] if isinstance(node, _py_ast.AsyncFunctionDef) else []
                ret = _safe_unparse(node.returns) if node.returns else ""
                top_funcs.append({
                    "kind": "function",
                    "name": node.name,
                    "qualname": node.name,
                    "return_type": ret,
                    "params": _fmt_py_args(node.args),
                    "modifiers": mods,
                    "annotations": f_decs,
                    "ann_names": [d.lstrip("@").split("(")[0] for d in f_decs],
                    "start_line": f_start,
                    "decl_line": node.lineno,
                    "end_line": f_end,
                    "body_sha1": _body_sha1_lines(lines, f_start, f_end),
                    "nulls_fields": [],
                    "guards": _extract_guards_py_ast(node.body),
                })
            elif isinstance(node, (_py_ast.Assign, _py_ast.AnnAssign)):
                tgt = node.targets[0] if isinstance(node, _py_ast.Assign) and len(node.targets) == 1 else (
                    node.target if isinstance(node, _py_ast.AnnAssign) else None
                )
                if isinstance(tgt, _py_ast.Name):
                    cname = tgt.id
                    if cname == "__all__" and isinstance(node.value, (_py_ast.List, _py_ast.Tuple)):
                        for elt in node.value.elts:
                            if isinstance(elt, _py_ast.Constant) and isinstance(elt.value, str):
                                exports.append(elt.value)
                    elif len(cname) >= 2 and cname.isupper() and any(ch.isalpha() for ch in cname):
                        val_s = _safe_unparse(node.value) if node.value is not None else ""
                        ftype = _safe_unparse(node.annotation) if isinstance(node, _py_ast.AnnAssign) else ""
                        cv = _extract_const_val(val_s, is_const_or_upper=True) if val_s else ""
                        if cv or ftype:
                            constants.append({
                                "name": cname,
                                "type": ftype,
                                "line": node.lineno,
                                "const_val": cv,
                                "modifiers": ["const"],
                            })
    except SyntaxError:
        # Regex fallback on malformed Python files
        for idx, ln in enumerate(lines, 1):
            st = ln.strip()
            if st.startswith(("import ", "from ")):
                import_count += 1
            mf = re.match(r"^(async\s+)?def\s+([A-Za-z_]\w*)\s*(\([^)]*\))", st)
            if mf:
                top_funcs.append({
                    "kind": "function",
                    "name": mf.group(2),
                    "qualname": mf.group(2),
                    "return_type": "",
                    "params": mf.group(3),
                    "modifiers": ["async"] if mf.group(1) else [],
                    "annotations": [],
                    "start_line": idx,
                    "decl_line": idx,
                    "end_line": idx,
                    "body_sha1": _body_sha1_lines(lines, idx, idx),
                    "nulls_fields": [],
                    "guards": [],
                })

    classes.sort(key=lambda c: (c["start_line"], c["qualname"].count(".")))
    if top_funcs:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, lines)
        mod_cls["methods"] = list(top_funcs)
        classes.insert(0, mod_cls)

    return {
        "rel_path": rel_path,
        "lang": "python",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": "",
        "import_count": import_count,
        "imports": imports,
        "exports": exports[:24],
        "ann_counts": {},
        "classes": classes,
        "functions": top_funcs,
        "constants": constants[:40],
        "glsl": None,
    }


def _extract_cpp_contract(
    src: bytes,
    rel_path: str,
    lang: str,
    file_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """C/C++ contract extractor (Tree-sitter primary + ace_outliner stdlib fallback)."""
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0

    includes: list[str] = []
    constants: list[dict[str, Any]] = []
    for idx, ln in enumerate(clean_lines, 1):
        st = ln.strip()
        if st.startswith("#"):
            mi = re.match(r'^#\s*include\s*([<"][^">]+[">])', st)
            if mi:
                includes.append(mi.group(1))
                continue
            md = re.match(r"^#\s*define\s+([A-Za-z_]\w*)\s+(.+)$", st)
            if md and not md.group(1).endswith("_H") and not md.group(1).endswith("_HPP"):
                cv = _extract_const_val(md.group(2), is_const_or_upper=True)
                if cv:
                    constants.append({"name": md.group(1), "type": "#define", "line": idx, "const_val": cv, "modifiers": []})

    paired = _find_cpp_paired_file(file_path, repo_root) if file_path is not None else ""
    is_header = Path(rel_path).suffix.lower() in (".h", ".hh", ".hpp", ".hxx", ".inl")
    classes: list[dict[str, Any]] = []
    top_funcs: list[dict[str, Any]] = []
    package = ""

    parser = ace_common.get_ts_parser(lang)
    if parser is not None:
        tree = parser.parse(src)

        def _extract_func_decl_info(decl_node: Any) -> tuple[str, str]:
            """Walk pointer/reference/function declarators to extract (name, params)."""
            cur = decl_node
            for _ in range(8):
                if cur is None:
                    break
                if cur.type == "function_declarator":
                    dn = cur.child_by_field_name("declarator")
                    pn = cur.child_by_field_name("parameters")
                    nm = _compact_ws(_node_text(src, dn)) if dn is not None else "<anon>"
                    pr = _compact_ws(_node_text(src, pn)) if pn is not None else "()"
                    return nm, pr[:110]
                nxt = cur.child_by_field_name("declarator")
                if nxt is not None:
                    cur = nxt
                else:
                    fnd = next((c for c in cur.children if c.type in ("function_declarator", "pointer_declarator", "reference_declarator")), None)
                    if fnd is None:
                        break
                    cur = fnd
            return "", ""

        def _collect_cpp_mods(node: Any, tpl_hdr: str = "") -> list[str]:
            mods: list[str] = []
            if tpl_hdr:
                mods.append(tpl_hdr)
            for ch in node.children:
                if ch.type in ("storage_class_specifier", "type_qualifier", "virtual_specifier", "virtual", "explicit_function_specifier"):
                    t_s = _compact_ws(_node_text(src, ch))
                    if t_s and t_s not in mods:
                        mods.append(t_s)
            raw_head = _compact_ws(_node_text(src, node).split("{", 1)[0])
            for kw in ("constexpr", "inline", "virtual", "override", "final", "static", "noexcept"):
                if re.search(rf"\b{kw}\b", raw_head) and kw not in mods:
                    mods.append(kw)
            return mods

        def _walk_cpp(node: Any, ns_parts: list[str], cur_cls: dict[str, Any] | None, tpl_hdr: str = "") -> None:
            nonlocal package
            t = node.type
            if t == "template_declaration":
                tp = node.child_by_field_name("parameters")
                th = f"template{_compact_ws(_node_text(src, tp))}"[:48] if tp is not None else "template<>"
                for ch in node.children:
                    if ch.is_named and ch.type != "template_parameter_list":
                        _walk_cpp(ch, ns_parts, cur_cls, tpl_hdr=th)
                return
            if t == "namespace_definition":
                nm_n = node.child_by_field_name("name")
                ns_nm = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else ""
                new_ns = ns_parts + ([ns_nm] if ns_nm else [])
                if not package and new_ns:
                    package = "::".join(new_ns)
                body = node.child_by_field_name("body")
                if body is not None:
                    for ch in body.children:
                        if ch.is_named:
                            _walk_cpp(ch, new_ns, cur_cls)
                return
            if t in ("class_specifier", "struct_specifier", "enum_specifier", "union_specifier"):
                body = node.child_by_field_name("body")
                if body is None:
                    return  # forward declaration
                nm_n = node.child_by_field_name("name")
                cname = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else "<anon>"
                prefix = cur_cls["qualname"] if cur_cls is not None else "::".join(ns_parts)
                qual = f"{prefix}::{cname}" if prefix else cname
                extends: list[str] = []
                for ch in node.children:
                    if ch.type == "base_class_clause":
                        btxt = _compact_ws(_node_text(src, ch)).lstrip(":").strip()
                        for bpart in btxt.split(","):
                            bp = re.sub(r"^(?:public|protected|private|virtual)\s+", "", bpart.strip()).strip()
                            if bp:
                                extends.append(bp)
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                cls_obj = _make_empty_class(
                    t.split("_")[0], cname, qual, s_ln, e_ln, raw_lines,
                    is_nested=cur_cls is not None,
                    modifiers=[tpl_hdr] if tpl_hdr else [],
                    extends=extends,
                )
                classes.append(cls_obj)
                for ch in body.children:
                    if ch.is_named:
                        _walk_cpp(ch, ns_parts, cls_obj)
                return
            if t == "function_definition":
                decl = node.child_by_field_name("declarator")
                rtype_n = node.child_by_field_name("type")
                body = node.child_by_field_name("body")
                fn_name, params = _extract_func_decl_info(decl)
                if not fn_name:
                    return
                ret = _compact_ws(_node_text(src, rtype_n)) if rtype_n is not None else ""
                mods = _collect_cpp_mods(node, tpl_hdr)
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                prefix = cur_cls["qualname"] if cur_cls is not None else "::".join(ns_parts)
                qn = fn_name if "::" in fn_name else (f"{prefix}::{fn_name}" if prefix else fn_name)
                short_nm = fn_name.split("::")[-1]
                f_obj = {
                    "kind": "method" if cur_cls is not None else "function",
                    "name": short_nm,
                    "qualname": qn,
                    "return_type": ret,
                    "params": params,
                    "modifiers": mods,
                    "annotations": [],
                    "start_line": s_ln,
                    "decl_line": s_ln,
                    "end_line": e_ln,
                    "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                    "nulls_fields": [],
                    "guards": _extract_guards_ts(src, body, lang),
                }
                (cur_cls["methods"] if cur_cls is not None else top_funcs).append(f_obj)
                return
            if t in ("declaration", "field_declaration"):
                # Could be a prototype (`function_declarator`) OR a field/constant!
                fn_name, params = "", ""
                for ch in node.children:
                    if ch.type in ("function_declarator", "pointer_declarator", "reference_declarator"):
                        fn_name, params = _extract_func_decl_info(ch)
                        if fn_name:
                            break
                if fn_name:
                    rtype_n = node.child_by_field_name("type")
                    ret = _compact_ws(_node_text(src, rtype_n)) if rtype_n is not None else ""
                    mods = _collect_cpp_mods(node, tpl_hdr)
                    s_ln = node.start_point[0] + 1
                    e_ln = node.end_point[0] + 1
                    prefix = cur_cls["qualname"] if cur_cls is not None else "::".join(ns_parts)
                    qn = fn_name if "::" in fn_name else (f"{prefix}::{fn_name}" if prefix else fn_name)
                    short_nm = fn_name.split("::")[-1]
                    d_obj = {
                        "kind": "decl",
                        "name": short_nm,
                        "qualname": qn,
                        "return_type": ret,
                        "params": params,
                        "modifiers": mods,
                        "annotations": [],
                        "start_line": s_ln,
                        "decl_line": s_ln,
                        "end_line": e_ln,
                        "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                        "nulls_fields": [],
                        "guards": [],
                    }
                    (cur_cls["methods"] if cur_cls is not None else top_funcs).append(d_obj)
                    return
                # Otherwise field or top-level const/constexpr
                raw_d = _compact_ws(_node_text(src, node)).rstrip(";")
                if not raw_d or raw_d.startswith("using ") or raw_d.startswith("friend "):
                    return
                s_ln = node.start_point[0] + 1
                is_const = bool(re.search(r"\b(?:const|constexpr)\b", raw_d))
                init_val = raw_d.split("=", 1)[1].strip() if "=" in raw_d else ""
                lhs = raw_d.split("=", 1)[0].strip()
                m_nm = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?$", lhs)
                fname = m_nm.group(1) if m_nm else lhs[:48]
                ftype = lhs[: m_nm.start(1)].strip() if m_nm else ""
                cv = _extract_const_val(init_val, is_const_or_upper=(is_const or fname.isupper())) if init_val else ""
                if cur_cls is not None:
                    cur_cls["fields"].append({
                        "name": fname,
                        "type": ftype[:64],
                        "modifiers": ["constexpr"] if "constexpr" in raw_d else (["const"] if is_const else []),
                        "annotations": [],
                        "line": s_ln,
                        "clinit_hazard": False,
                        "const_val": cv,
                    })
                elif is_const and cv:
                    constants.append({
                        "name": fname,
                        "type": ftype[:48],
                        "line": s_ln,
                        "const_val": cv,
                        "modifiers": ["constexpr"] if "constexpr" in raw_d else ["const"],
                    })
                return
            for ch in node.children:
                if ch.is_named:
                    _walk_cpp(ch, ns_parts, cur_cls)

        _walk_cpp(tree.root_node, [], None)
        fallback_used = False
    else:
        # Pure-stdlib fallback powered by ace_outliner
        ores = ace_outliner._outline_brace_language(text, lang, total_lines, len(src), is_header=is_header)
        cls_by_qual: dict[str, dict[str, Any]] = {}
        for sym in ores.symbols:
            if sym.kind == "namespace":
                if not package:
                    package = sym.qualname
                continue
            if sym.kind in ("class", "struct", "enum", "union"):
                extends = []
                m_ext = re.search(r":\s*(.+)$", sym.signature)
                if m_ext:
                    for b in m_ext.group(1).split(","):
                        bp = re.sub(r"^(?:public|protected|private|virtual)\s+", "", b.strip()).strip()
                        if bp:
                            extends.append(bp)
                cls_obj = _make_empty_class(
                    sym.kind, sym.name, sym.qualname, sym.start_line, sym.end_line, raw_lines,
                    is_nested=(sym.depth > 0),
                    extends=extends,
                )
                classes.append(cls_obj)
                cls_by_qual[sym.qualname] = cls_obj
            elif sym.kind in ("fn", "method", "decl"):
                sig = sym.signature
                p_idx = sig.find("(")
                params = sig[p_idx:] if p_idx != -1 else "()"
                guards = [] if sym.kind == "decl" else _extract_guards_fallback(clean_lines, sym.start_line, sym.end_line, lang)
                f_obj = {
                    "kind": sym.kind if sym.kind == "decl" else ("method" if sym.kind == "method" else "function"),
                    "name": sym.name.split("::")[-1],
                    "qualname": sym.qualname,
                    "return_type": sig[:p_idx].rsplit(" ", 1)[0].strip() if p_idx > 0 and " " in sig[:p_idx] else "",
                    "params": params[:110],
                    "modifiers": [kw for kw in ("constexpr", "virtual", "override", "static", "inline") if re.search(rf"\b{kw}\b", sig)],
                    "annotations": [],
                    "start_line": sym.start_line,
                    "decl_line": sym.start_line,
                    "end_line": sym.end_line,
                    "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
                    "nulls_fields": [],
                    "guards": guards,
                }
                parent_q = sym.qualname.rsplit("::", 1)[0] if "::" in sym.qualname else ""
                if parent_q in cls_by_qual:
                    cls_by_qual[parent_q]["methods"].append(f_obj)
                else:
                    top_funcs.append(f_obj)
        fallback_used = True

    if top_funcs:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(top_funcs)
        classes.insert(0, mod_cls)

    res: dict[str, Any] = {
        "rel_path": rel_path,
        "lang": lang,
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": len(includes),
        "imports": includes[:16],
        "paired": paired,
        "ann_counts": {},
        "classes": classes,
        "functions": top_funcs,
        "constants": constants[:40],
        "glsl": None,
    }
    if fallback_used:
        res["fallback"] = True
    return res


def _extract_ts_js_contract(src: bytes, rel_path: str, lang: str) -> dict[str, Any]:
    """TypeScript / JavaScript / TSX contract extractor (named arrows, barrels, interfaces, exports, guards)."""
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0

    classes: list[dict[str, Any]] = []
    top_funcs: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    imports: list[str] = []
    reexports: list[str] = []
    exports: list[str] = []
    import_count = 0

    # Fast CJS require() & module.exports scan (complements TS AST)
    for ln in clean_lines:
        for mr in re.finditer(r"""\brequire\s*\(\s*["']([^"'\r\n]+)["']\s*\)""", ln):
            import_count += 1
            if mr.group(1) not in imports and len(imports) < 16:
                imports.append(mr.group(1))
        if "module.exports" in ln and "module.exports" not in exports:
            exports.append("module.exports")

    parser = ace_common.get_ts_parser(lang)
    if parser is not None:
        tree = parser.parse(src)

        def _extract_heritage(node: Any) -> tuple[list[str], list[str]]:
            ext: list[str] = []
            imp: list[str] = []
            for ch in node.children:
                if ch.type in ("class_heritage", "extends_type_clause", "extends_clause", "implements_clause"):
                    htxt = _compact_ws(_node_text(src, ch))
                    m_e = re.search(r"\bextends\s+(.+?)(?:\bimplements\b|$)", htxt)
                    if m_e:
                        ext.extend(x.strip() for x in m_e.group(1).split(",") if x.strip())
                    m_i = re.search(r"\bimplements\s+(.+)$", htxt)
                    if m_i:
                        imp.extend(x.strip() for x in m_i.group(1).split(",") if x.strip())
            return ext, imp

        def _fn_from_node(node: Any, name: str, parent_qual: str, extra_mods: list[str], start_ln_override: int | None = None) -> dict[str, Any]:
            pn = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
            params = _compact_ws(_node_text(src, pn)) if pn is not None else "()"
            if not params.startswith("("):
                params = f"({params})"
            rn = node.child_by_field_name("return_type")
            ret = _compact_ws(_node_text(src, rn)).lstrip(":").strip() if rn is not None else ""
            body = node.child_by_field_name("body")
            mods = list(extra_mods)
            raw_prefix = _node_text(src, node)[:32]
            if re.match(r"^\s*async\b", raw_prefix) and "async" not in mods:
                mods.append("async")
            for ch in node.children:
                if ch.type in ("accessibility_modifier", "override_modifier"):
                    t_m = _compact_ws(_node_text(src, ch))
                    if t_m and t_m not in mods:
                        mods.append(t_m)
            s_ln = start_ln_override if start_ln_override is not None else (node.start_point[0] + 1)
            e_ln = node.end_point[0] + 1
            return {
                "kind": "method" if parent_qual else "function",
                "name": name,
                "qualname": f"{parent_qual}.{name}" if parent_qual else name,
                "return_type": ret,
                "params": params[:110],
                "modifiers": mods,
                "annotations": [],
                "start_line": s_ln,
                "decl_line": node.start_point[0] + 1,
                "end_line": e_ln,
                "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                "nulls_fields": [],
                "guards": _extract_guards_ts(src, body, lang),
            }

        def _walk_ts(node: Any, cur_cls: dict[str, Any] | None, exp_mods: list[str]) -> None:
            nonlocal import_count
            t = node.type
            if t == "import_statement":
                import_count += 1
                src_n = node.child_by_field_name("source")
                if src_n is not None:
                    mod_s = _node_text(src, src_n).strip("\"'")
                    if mod_s and mod_s not in imports and len(imports) < 16:
                        imports.append(mod_s)
                return
            if t == "export_statement":
                src_n = node.child_by_field_name("source")
                txt_e = _compact_ws(_node_text(src, node))
                if src_n is not None:
                    # Barrel re-export: export { A, B } from './x' or export * from './y'
                    mod_s = _node_text(src, src_n).strip("\"'")
                    if "*" in txt_e.split("from", 1)[0]:
                        reexports.append(f"* from {mod_s}")
                    else:
                        reexports.append(mod_s)
                    return
                em = ["export", "default"] if re.match(r"^export\s+default\b", txt_e) else ["export"]
                decl = node.child_by_field_name("declaration")
                if decl is not None:
                    _walk_ts(decl, cur_cls, em)
                    return
                for ch in node.children:
                    if ch.is_named and ch.type not in ("export_clause", "string"):
                        _walk_ts(ch, cur_cls, em)
                return
            if t in ("class_declaration", "abstract_class_declaration", "interface_declaration", "enum_declaration"):
                nm_n = node.child_by_field_name("name")
                cname = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else "<anon>"
                mods = list(exp_mods)
                if t == "abstract_class_declaration" and "abstract" not in mods:
                    mods.append("abstract")
                ext, imp = _extract_heritage(node)
                qual = f"{cur_cls['qualname']}.{cname}" if cur_cls is not None else cname
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                kind = "class" if "class" in t else t.split("_")[0]
                cls_obj = _make_empty_class(
                    kind, cname, qual, s_ln, e_ln, raw_lines,
                    is_nested=cur_cls is not None,
                    modifiers=mods,
                    extends=ext,
                    implements=imp,
                )
                classes.append(cls_obj)
                if "export" in mods and cname not in exports:
                    exports.append(cname)
                body = node.child_by_field_name("body")
                if body is not None:
                    for ch in body.children:
                        if not ch.is_named:
                            continue
                        ct = ch.type
                        if ct in ("method_definition", "method_signature", "abstract_method_signature"):
                            mn = ch.child_by_field_name("name")
                            mname = _compact_ws(_node_text(src, mn)) if mn is not None else "<anon>"
                            cls_obj["methods"].append(_fn_from_node(ch, mname, qual, []))
                        elif ct in ("public_field_definition", "property_signature", "field_definition"):
                            fn = ch.child_by_field_name("name")
                            ft = ch.child_by_field_name("type")
                            fv = ch.child_by_field_name("value")
                            fname = _compact_ws(_node_text(src, fn)) if fn is not None else _compact_ws(_node_text(src, ch))[:48]
                            if fv is not None and fv.type in ("arrow_function", "function_expression"):
                                cls_obj["methods"].append(_fn_from_node(fv, fname, qual, [], start_ln_override=ch.start_point[0] + 1))
                            else:
                                fmods = [m for m in ("public", "private", "protected", "static", "readonly") if re.search(rf"\b{m}\b", _node_text(src, ch)[:40])]
                                val_s = _compact_ws(_node_text(src, fv)) if fv is not None else ""
                                is_c = ("readonly" in fmods or "static" in fmods or fname.isupper())
                                cls_obj["fields"].append({
                                    "name": fname,
                                    "type": _compact_ws(_node_text(src, ft)).lstrip(":").strip()[:56] if ft is not None else "",
                                    "modifiers": fmods,
                                    "annotations": [],
                                    "line": ch.start_point[0] + 1,
                                    "clinit_hazard": False,
                                    "const_val": _extract_const_val(val_s, is_const_or_upper=is_c) if val_s else "",
                                })
                        elif ct in ("enum_assignment", "property_identifier"):
                            cls_obj["enum_constants"].append(f"{_compact_ws(_node_text(src, ch))[:32]}@L{ch.start_point[0]+1}")
                return
            if t == "type_alias_declaration":
                nm_n = node.child_by_field_name("name")
                vn = node.child_by_field_name("value")
                cname = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else "<anon>"
                s_ln = node.start_point[0] + 1
                e_ln = node.end_point[0] + 1
                cls_obj = _make_empty_class("type", cname, cname, s_ln, e_ln, raw_lines, modifiers=list(exp_mods))
                if vn is not None:
                    vtxt = _compact_ws(_node_text(src, vn))
                    if vn.type == "object_type":
                        for ch in vn.children:
                            if ch.type == "property_signature":
                                pn = ch.child_by_field_name("name")
                                pt = ch.child_by_field_name("type")
                                if pn is not None:
                                    cls_obj["fields"].append({
                                        "name": _compact_ws(_node_text(src, pn)),
                                        "type": _compact_ws(_node_text(src, pt)).lstrip(":").strip()[:56] if pt is not None else "",
                                        "modifiers": [],
                                        "annotations": [],
                                        "line": ch.start_point[0] + 1,
                                        "clinit_hazard": False,
                                        "const_val": "",
                                    })
                    else:
                        cls_obj["fields"].append({
                            "name": "=",
                            "type": vtxt[:80],
                            "modifiers": [],
                            "annotations": [],
                            "line": s_ln,
                            "clinit_hazard": False,
                            "const_val": "",
                        })
                classes.append(cls_obj)
                if "export" in exp_mods and cname not in exports:
                    exports.append(cname)
                return
            if t in ("function_declaration", "generator_function_declaration"):
                nm_n = node.child_by_field_name("name")
                fname = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else "<anon>"
                fn_obj = _fn_from_node(node, fname, cur_cls["qualname"] if cur_cls else "", exp_mods)
                (cur_cls["methods"] if cur_cls is not None else top_funcs).append(fn_obj)
                if "export" in exp_mods and fname not in exports:
                    exports.append(fname)
                return
            if t in ("lexical_declaration", "variable_declaration") and cur_cls is None:
                is_const_decl = _node_text(src, node).lstrip().startswith("const ")
                for ch in node.children:
                    if ch.type != "variable_declarator":
                        continue
                    nn = ch.child_by_field_name("name")
                    vn = ch.child_by_field_name("value")
                    tn = ch.child_by_field_name("type")
                    if nn is None or vn is None:
                        continue
                    vname = _compact_ws(_node_text(src, nn))
                    if vn.type in ("arrow_function", "function_expression", "function"):
                        # Lift named arrow/function expression cleanly (never <anon>!)
                        fn_obj = _fn_from_node(vn, vname, "", exp_mods, start_ln_override=node.start_point[0] + 1)
                        top_funcs.append(fn_obj)
                        if "export" in exp_mods and vname not in exports:
                            exports.append(vname)
                    elif is_const_decl or vname.isupper():
                        val_s = _compact_ws(_node_text(src, vn))
                        cv = _extract_const_val(val_s, is_const_or_upper=True)
                        if cv:
                            constants.append({
                                "name": vname,
                                "type": _compact_ws(_node_text(src, tn)).lstrip(":").strip()[:40] if tn is not None else "",
                                "line": ch.start_point[0] + 1,
                                "const_val": cv,
                                "modifiers": list(exp_mods) + (["const"] if is_const_decl else []),
                            })
                            if "export" in exp_mods and vname not in exports:
                                exports.append(vname)
                return
            for ch in node.children:
                if ch.is_named:
                    _walk_ts(ch, cur_cls, [])

        _walk_ts(tree.root_node, None, [])
        fallback_used = False
    else:
        # Pure-stdlib fallback using ace_outliner + barrel/const scans
        for idx, ln in enumerate(clean_lines, 1):
            st = ln.strip()
            m_imp = re.match(r"""^import\b.+?\bfrom\s+["']([^"']+)["']""", st)
            if m_imp:
                import_count += 1
                if m_imp.group(1) not in imports and len(imports) < 16:
                    imports.append(m_imp.group(1))
            m_re = re.match(r"""^export\s+(\*|\{[^}]+\})\s+from\s+["']([^"']+)["']""", st)
            if m_re:
                reexports.append(f"* from {m_re.group(2)}" if m_re.group(1) == "*" else m_re.group(2))
            m_c = re.match(r"^(?:export\s+)?const\s+([A-Za-z_$][\w$]*)(?:\s*:\s*([^=]+))?\s*=\s*(.+?);?$", st)
            if m_c and "=>" not in m_c.group(3):
                cv = _extract_const_val(m_c.group(3), is_const_or_upper=True)
                if cv:
                    constants.append({"name": m_c.group(1), "type": (m_c.group(2) or "").strip(), "line": idx, "const_val": cv, "modifiers": ["const"]})
        ol_lang = "ts" if lang in ("typescript", "tsx") else "js"
        ores = ace_outliner._outline_brace_language(text, ol_lang, total_lines, len(src))
        cls_by_q: dict[str, dict[str, Any]] = {}
        for sym in ores.symbols:
            if sym.kind in ("class", "interface", "enum", "type"):
                ext, imp = [], []
                m_e = re.search(r"\bextends\s+([A-Za-z0-9_., <>]+?)(?:\bimplements\b|$)", sym.signature)
                if m_e:
                    ext = [x.strip() for x in m_e.group(1).split(",") if x.strip()]
                m_i = re.search(r"\bimplements\s+([A-Za-z0-9_., <>]+)$", sym.signature)
                if m_i:
                    imp = [x.strip() for x in m_i.group(1).split(",") if x.strip()]
                mods = [m for m in ("export", "default", "abstract") if re.search(rf"\b{m}\b", sym.signature)]
                co = _make_empty_class(sym.kind, sym.name, sym.qualname, sym.start_line, sym.end_line, raw_lines, modifiers=mods, extends=ext, implements=imp)
                classes.append(co)
                cls_by_q[sym.qualname] = co
            elif sym.kind in ("fn", "method"):
                p_idx = sym.signature.find("(")
                params = sym.signature[p_idx:].split("=>", 1)[0].strip() if p_idx != -1 else "()"
                mods = [m for m in ("export", "default", "async", "static") if re.search(rf"\b{m}\b", sym.signature)]
                fo = {
                    "kind": "method" if sym.kind == "method" else "function",
                    "name": sym.name,
                    "qualname": sym.qualname,
                    "return_type": "",
                    "params": params[:110],
                    "modifiers": mods,
                    "annotations": [],
                    "start_line": sym.start_line,
                    "decl_line": sym.start_line,
                    "end_line": sym.end_line,
                    "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
                    "nulls_fields": [],
                    "guards": _extract_guards_fallback(clean_lines, sym.start_line, sym.end_line, ol_lang),
                }
                pq = sym.qualname.rsplit(".", 1)[0] if "." in sym.qualname else ""
                if pq in cls_by_q:
                    cls_by_q[pq]["methods"].append(fo)
                else:
                    top_funcs.append(fo)
        fallback_used = True

    if top_funcs:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(top_funcs)
        classes.insert(0, mod_cls)

    res: dict[str, Any] = {
        "rel_path": rel_path,
        "lang": lang,
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": "",
        "import_count": import_count,
        "imports": imports,
        "reexports": reexports[:16],
        "exports": exports[:24],
        "ann_counts": {},
        "classes": classes,
        "functions": top_funcs,
        "constants": constants[:40],
        "glsl": None,
    }
    if fallback_used:
        res["fallback"] = True
    return res


def _extract_rust_contract(src: bytes, rel_path: str) -> dict[str, Any]:
    """Rust contract extractor (pub/pub(crate), #[derive], struct/enum/trait, impl Trait for Type, const/static, mod/use, guards)."""
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0

    classes: list[dict[str, Any]] = []
    top_funcs: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    imports: list[str] = []
    mods_list: list[str] = []
    import_count = 0

    parser = ace_common.get_ts_parser("rust")
    if parser is not None:
        tree = parser.parse(src)

        def _rust_vis(node: Any) -> list[str]:
            out: list[str] = []
            for ch in node.children:
                if ch.type == "visibility_modifier":
                    out.append(_compact_ws(_node_text(src, ch)))
                elif ch.type == "function_modifiers":
                    out.append(_compact_ws(_node_text(src, ch)))
            return out

        def _rust_fn(node: Any, parent_qual: str, attrs: list[str], start_override: int | None = None) -> dict[str, Any]:
            nm_n = node.child_by_field_name("name")
            fn_name = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else "<anon>"
            pn = node.child_by_field_name("parameters")
            rn = node.child_by_field_name("return_type")
            body = node.child_by_field_name("body")
            s_ln = start_override if start_override is not None else (node.start_point[0] + 1)
            e_ln = node.end_point[0] + 1
            return {
                "kind": "decl" if node.type == "function_signature_item" else ("method" if parent_qual else "function"),
                "name": fn_name,
                "qualname": f"{parent_qual}::{fn_name}" if parent_qual else fn_name,
                "return_type": _compact_ws(_node_text(src, rn)).lstrip("->").strip() if rn is not None else "",
                "params": _compact_ws(_node_text(src, pn))[:110] if pn is not None else "()",
                "modifiers": _rust_vis(node),
                "annotations": list(attrs),
                "start_line": s_ln,
                "decl_line": node.start_point[0] + 1,
                "end_line": e_ln,
                "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                "nulls_fields": [],
                "guards": _extract_guards_ts(src, body, "rust") if body is not None else [],
            }

        def _walk_rust_items(container: Any, cur_cls: dict[str, Any] | None = None) -> None:
            nonlocal import_count
            pending_attrs: list[str] = []
            attr_start: int | None = None
            for ch in container.children:
                if not ch.is_named:
                    continue
                t = ch.type
                if t == "attribute_item":
                    atxt = _compact_ws(_node_text(src, ch))
                    if attr_start is None:
                        attr_start = ch.start_point[0] + 1
                    pending_attrs.append(atxt[:64])
                    continue
                attrs = list(pending_attrs)
                s_ovr = attr_start
                pending_attrs.clear()
                attr_start = None

                if t == "use_declaration":
                    import_count += 1
                    utxt = _compact_ws(_node_text(src, ch)).removeprefix("pub ").removeprefix("use ").rstrip(";").strip()
                    if utxt and len(imports) < 16:
                        imports.append(utxt[:60])
                elif t == "mod_item":
                    nm_n = ch.child_by_field_name("name")
                    mnm = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else ""
                    if mnm:
                        mods_list.append(mnm)
                    body = ch.child_by_field_name("body")
                    if body is not None:
                        _walk_rust_items(body, cur_cls)
                elif t in ("const_item", "static_item"):
                    nm_n = ch.child_by_field_name("name")
                    tn = ch.child_by_field_name("type")
                    vn = ch.child_by_field_name("value")
                    cname = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else ""
                    val_s = _compact_ws(_node_text(src, vn)) if vn is not None else ""
                    cv = _extract_const_val(val_s, is_const_or_upper=True)
                    if cname:
                        c_entry = {
                            "name": cname,
                            "type": _compact_ws(_node_text(src, tn))[:48] if tn is not None else "",
                            "line": ch.start_point[0] + 1,
                            "const_val": cv,
                            "modifiers": _rust_vis(ch) + [t.split("_")[0]],
                        }
                        if cur_cls is not None:
                            cur_cls["fields"].append({**c_entry, "annotations": attrs, "clinit_hazard": False})
                        else:
                            constants.append(c_entry)
                elif t in ("struct_item", "enum_item", "trait_item"):
                    nm_n = ch.child_by_field_name("name")
                    cname = _compact_ws(_node_text(src, nm_n)) if nm_n is not None else "<anon>"
                    s_ln = s_ovr if s_ovr is not None else (ch.start_point[0] + 1)
                    e_ln = ch.end_point[0] + 1
                    cls_obj = _make_empty_class(
                        t.split("_")[0], cname, cname, s_ln, e_ln, raw_lines,
                        modifiers=_rust_vis(ch),
                        annotations=attrs,
                        decl_line=ch.start_point[0] + 1,
                    )
                    body = ch.child_by_field_name("body")
                    if body is not None:
                        if t == "struct_item":
                            for fch in body.children:
                                if fch.type == "field_declaration":
                                    fn = fch.child_by_field_name("name")
                                    ft = fch.child_by_field_name("type")
                                    if fn is not None:
                                        cls_obj["fields"].append({
                                            "name": _compact_ws(_node_text(src, fn)),
                                            "type": _compact_ws(_node_text(src, ft))[:56] if ft is not None else "",
                                            "modifiers": _rust_vis(fch),
                                            "annotations": [],
                                            "line": fch.start_point[0] + 1,
                                            "clinit_hazard": False,
                                            "const_val": "",
                                        })
                        elif t == "enum_item":
                            for vch in body.children:
                                if vch.type == "enum_variant":
                                    vn = vch.child_by_field_name("name")
                                    if vn is not None:
                                        cls_obj["enum_constants"].append(f"{_compact_ws(_node_text(src, vn))}@L{vch.start_point[0]+1}")
                        elif t == "trait_item":
                            _walk_rust_items(body, cls_obj)
                    classes.append(cls_obj)
                elif t == "impl_item":
                    tr_n = ch.child_by_field_name("trait")
                    ty_n = ch.child_by_field_name("type")
                    ty_name = _compact_ws(_node_text(src, ty_n)) if ty_n is not None else "<anon>"
                    tr_name = _compact_ws(_node_text(src, tr_n)) if tr_n is not None else ""
                    s_ln = s_ovr if s_ovr is not None else (ch.start_point[0] + 1)
                    e_ln = ch.end_point[0] + 1
                    cls_obj = _make_empty_class(
                        "impl", ty_name, ty_name, s_ln, e_ln, raw_lines,
                        annotations=attrs,
                        implements=[tr_name] if tr_name else [],
                        decl_line=ch.start_point[0] + 1,
                    )
                    body = ch.child_by_field_name("body")
                    if body is not None:
                        _walk_rust_items(body, cls_obj)
                    classes.append(cls_obj)
                elif t in ("function_item", "function_signature_item"):
                    f_obj = _rust_fn(ch, cur_cls["qualname"] if cur_cls else "", attrs, start_override=s_ovr)
                    (cur_cls["methods"] if cur_cls is not None else top_funcs).append(f_obj)

        _walk_rust_items(tree.root_node, None)
        fallback_used = False
    else:
        for idx, ln in enumerate(clean_lines, 1):
            st = ln.strip()
            if st.startswith(("use ", "pub use ")):
                import_count += 1
                imports.append(st.removeprefix("pub ").removeprefix("use ").rstrip(";").strip()[:60])
            elif re.match(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*;", st):
                mods_list.append(re.search(r"\bmod\s+([A-Za-z_]\w*)", st).group(1))
            elif re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+([A-Za-z_]\w*)", st):
                mc = re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(const|static)\s+([A-Za-z_]\w*)\s*:\s*([^=]+?)\s*=\s*(.+?);?$", st)
                if mc:
                    cv = _extract_const_val(mc.group(4), is_const_or_upper=True)
                    constants.append({"name": mc.group(2), "type": mc.group(3).strip(), "line": idx, "const_val": cv, "modifiers": [mc.group(1)]})
        ores = ace_outliner._outline_brace_language(text, "rust", total_lines, len(src))
        cls_by_q: dict[str, dict[str, Any]] = {}
        for sym in ores.symbols:
            if sym.kind in ("struct", "enum", "trait", "impl"):
                imp_list: list[str] = []
                cname = sym.name
                if sym.kind == "impl" and " for " in sym.name:
                    tr_part, ty_part = sym.name.split(" for ", 1)
                    cname = ty_part.strip()
                    imp_list = [tr_part.strip()]
                mods = re.findall(r"\bpub(?:\([^)]*\))?", sym.signature)
                anns = []
                for li in range(max(0, sym.start_line - 1), min(len(raw_lines), sym.start_line + 2)):
                    ls = raw_lines[li].strip()
                    if ls.startswith("#["):
                        anns.append(ls[:64])
                co = _make_empty_class(sym.kind, cname, cname, sym.start_line, sym.end_line, raw_lines, modifiers=mods, annotations=anns, implements=imp_list)
                classes.append(co)
                cls_by_q[sym.qualname] = co
            elif sym.kind in ("fn", "method"):
                p_idx = sym.signature.find("(")
                params = sym.signature[p_idx:].split("->", 1)[0].strip() if p_idx != -1 else "()"
                ret = sym.signature.split("->", 1)[1].strip() if "->" in sym.signature else ""
                mods = re.findall(r"\b(?:pub(?:\([^)]*\))?|async|const|unsafe)\b", sym.signature[:p_idx] if p_idx != -1 else sym.signature)
                pq = sym.qualname.rsplit("::", 1)[0] if "::" in sym.qualname else ""
                tgt_cls = cls_by_q.get(pq)
                qn = f"{tgt_cls['qualname']}::{sym.name}" if tgt_cls is not None else sym.qualname
                fo = {
                    "kind": "method" if tgt_cls is not None else "function",
                    "name": sym.name,
                    "qualname": qn,
                    "return_type": ret[:48],
                    "params": params[:110],
                    "modifiers": mods,
                    "annotations": [],
                    "start_line": sym.start_line,
                    "decl_line": sym.start_line,
                    "end_line": sym.end_line,
                    "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
                    "nulls_fields": [],
                    "guards": _extract_guards_fallback(clean_lines, sym.start_line, sym.end_line, "rust"),
                }
                if tgt_cls is not None:
                    tgt_cls["methods"].append(fo)
                else:
                    top_funcs.append(fo)
        fallback_used = True

    if top_funcs:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(top_funcs)
        classes.insert(0, mod_cls)

    res: dict[str, Any] = {
        "rel_path": rel_path,
        "lang": "rust",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": "",
        "import_count": import_count,
        "imports": imports[:16],
        "mods": mods_list[:16],
        "ann_counts": {},
        "classes": classes,
        "functions": top_funcs,
        "constants": constants[:40],
        "glsl": None,
    }
    if fallback_used:
        res["fallback"] = True
    return res


def _extract_go_contract(src: bytes, rel_path: str) -> dict[str, Any]:
    """Go contract extractor grouping receiver methods under their receiver struct + interface specs."""
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))
    if src == b"":
        total_lines = 0

    package = ""
    imports: list[str] = []
    import_count = 0
    classes: list[dict[str, Any]] = []
    cls_by_name: dict[str, dict[str, Any]] = {}
    top_funcs: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []

    def _get_or_create_receiver_cls(recv_base: str, s_ln: int, e_ln: int) -> dict[str, Any]:
        if recv_base in cls_by_name:
            return cls_by_name[recv_base]
        holder = _make_empty_class("type", recv_base, recv_base, s_ln, e_ln, raw_lines, fqcn=f"{package}.{recv_base}" if package else recv_base)
        classes.append(holder)
        cls_by_name[recv_base] = holder
        return holder

    parser = ace_common.get_ts_parser("go")
    if parser is not None:
        tree = parser.parse(src)
        for ch in tree.root_node.children:
            t = ch.type
            if t == "package_clause":
                for p in ch.children:
                    if p.type == "package_identifier":
                        package = _compact_ws(_node_text(src, p))
            elif t == "import_declaration":
                for ic in ch.children:
                    if ic.type == "import_spec":
                        import_count += 1
                        pn = ic.child_by_field_name("path")
                        if pn is not None and len(imports) < 16:
                            imports.append(_node_text(src, pn).strip('"'))
                    elif ic.type == "import_spec_list":
                        for sc in ic.children:
                            if sc.type == "import_spec":
                                import_count += 1
                                pn = sc.child_by_field_name("path")
                                if pn is not None and len(imports) < 16:
                                    imports.append(_node_text(src, pn).strip('"'))
            elif t in ("const_declaration", "var_declaration"):
                kind_kw = "const" if t == "const_declaration" else "var"
                for sc in ch.children:
                    if sc.type in ("const_spec", "var_spec"):
                        nn = sc.child_by_field_name("name")
                        tn = sc.child_by_field_name("type")
                        vn = sc.child_by_field_name("value")
                        cname = _compact_ws(_node_text(src, nn)) if nn is not None else ""
                        val_s = _compact_ws(_node_text(src, vn)) if vn is not None else ""
                        is_c = (kind_kw == "const") or (cname[:1].isupper() and len(cname) >= 2)
                        cv = _extract_const_val(val_s, is_const_or_upper=is_c) if val_s else ""
                        if cname and (cv or kind_kw == "const"):
                            constants.append({
                                "name": cname,
                                "type": _compact_ws(_node_text(src, tn))[:48] if tn is not None else "",
                                "line": sc.start_point[0] + 1,
                                "const_val": cv,
                                "modifiers": [kind_kw],
                            })
            elif t == "type_declaration":
                for sc in ch.children:
                    if sc.type != "type_spec":
                        continue
                    nn = sc.child_by_field_name("name")
                    tn = sc.child_by_field_name("type")
                    if nn is None:
                        continue
                    cname = _compact_ws(_node_text(src, nn))
                    s_ln = sc.start_point[0] + 1
                    e_ln = sc.end_point[0] + 1
                    tkind = "struct" if (tn and tn.type == "struct_type") else ("interface" if (tn and tn.type == "interface_type") else "type")
                    cls_obj = _make_empty_class(tkind, cname, cname, s_ln, e_ln, raw_lines, fqcn=f"{package}.{cname}" if package else cname)
                    if tn is not None and tn.type == "struct_type":
                        fl = next((c for c in tn.children if c.type == "field_declaration_list"), None)
                        if fl is not None:
                            for fd in fl.children:
                                if fd.type == "field_declaration":
                                    fn_n = fd.child_by_field_name("name")
                                    ft_n = fd.child_by_field_name("type")
                                    fname = _compact_ws(_node_text(src, fn_n)) if fn_n is not None else _compact_ws(_node_text(src, fd))[:40]
                                    ftype = _compact_ws(_node_text(src, ft_n))[:56] if ft_n is not None else ""
                                    cls_obj["fields"].append({
                                        "name": fname,
                                        "type": ftype,
                                        "modifiers": [],
                                        "annotations": [],
                                        "line": fd.start_point[0] + 1,
                                        "clinit_hazard": False,
                                        "const_val": "",
                                    })
                    elif tn is not None and tn.type == "interface_type":
                        for ich in tn.children:
                            if ich.type in ("method_elem", "method_spec"):
                                mn = ich.child_by_field_name("name")
                                pn = ich.child_by_field_name("parameters")
                                rn = ich.child_by_field_name("result")
                                mname = _compact_ws(_node_text(src, mn)) if mn is not None else _compact_ws(_node_text(src, ich)).split("(")[0].strip()
                                cls_obj["methods"].append({
                                    "kind": "decl",
                                    "name": mname,
                                    "qualname": f"{cname}.{mname}",
                                    "return_type": _compact_ws(_node_text(src, rn)) if rn is not None else "",
                                    "params": _compact_ws(_node_text(src, pn))[:110] if pn is not None else "()",
                                    "modifiers": [],
                                    "annotations": [],
                                    "start_line": ich.start_point[0] + 1,
                                    "decl_line": ich.start_point[0] + 1,
                                    "end_line": ich.end_point[0] + 1,
                                    "body_sha1": _body_sha1_lines(raw_lines, ich.start_point[0] + 1, ich.end_point[0] + 1),
                                    "nulls_fields": [],
                                    "guards": [],
                                })
                    classes.append(cls_obj)
                    cls_by_name[cname] = cls_obj
            elif t == "method_declaration":
                rc = ch.child_by_field_name("receiver")
                nn = ch.child_by_field_name("name")
                pn = ch.child_by_field_name("parameters")
                rn = ch.child_by_field_name("result")
                body = ch.child_by_field_name("body")
                mname = _compact_ws(_node_text(src, nn)) if nn is not None else "<anon>"
                rc_txt = _compact_ws(_node_text(src, rc)).strip("()") if rc is not None else ""
                recv_tok = rc_txt.split()[-1] if rc_txt else ""
                is_ptr = recv_tok.startswith("*")
                recv_base = recv_tok.lstrip("*").split("[", 1)[0]
                s_ln = ch.start_point[0] + 1
                e_ln = ch.end_point[0] + 1
                owner = _get_or_create_receiver_cls(recv_base or "<recv>", s_ln, e_ln)
                owner["methods"].append({
                    "kind": "method",
                    "name": mname,
                    "qualname": f"{owner['qualname']}.{mname}",
                    "return_type": _compact_ws(_node_text(src, rn)) if rn is not None else "",
                    "params": _compact_ws(_node_text(src, pn))[:110] if pn is not None else "()",
                    "modifiers": [f"(*{recv_base})" if is_ptr else f"({recv_base})"] if recv_base else [],
                    "annotations": [],
                    "start_line": s_ln,
                    "decl_line": s_ln,
                    "end_line": e_ln,
                    "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                    "nulls_fields": [],
                    "guards": _extract_guards_ts(src, body, "go"),
                })
            elif t == "function_declaration":
                nn = ch.child_by_field_name("name")
                pn = ch.child_by_field_name("parameters")
                rn = ch.child_by_field_name("result")
                body = ch.child_by_field_name("body")
                fname = _compact_ws(_node_text(src, nn)) if nn is not None else "<anon>"
                s_ln = ch.start_point[0] + 1
                e_ln = ch.end_point[0] + 1
                top_funcs.append({
                    "kind": "function",
                    "name": fname,
                    "qualname": fname,
                    "return_type": _compact_ws(_node_text(src, rn)) if rn is not None else "",
                    "params": _compact_ws(_node_text(src, pn))[:110] if pn is not None else "()",
                    "modifiers": [],
                    "annotations": [],
                    "start_line": s_ln,
                    "decl_line": s_ln,
                    "end_line": e_ln,
                    "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                    "nulls_fields": [],
                    "guards": _extract_guards_ts(src, body, "go"),
                })
        fallback_used = False
    else:
        for idx, ln in enumerate(clean_lines, 1):
            st = ln.strip()
            mp = re.match(r"^package\s+([A-Za-z_]\w*)", st)
            if mp and not package:
                package = mp.group(1)
            mi = re.search(r'"([^"]+)"', st)
            if mi and (st.startswith("import ") or st.startswith('"')):
                import_count += 1
                if len(imports) < 16:
                    imports.append(mi.group(1))
            mc = re.match(r"^(?:const|var)\s+([A-Za-z_]\w*)(?:\s+([^=]+))?\s*=\s*(.+)$", st)
            if mc:
                cv = _extract_const_val(mc.group(3), is_const_or_upper=True)
                if cv:
                    constants.append({"name": mc.group(1), "type": (mc.group(2) or "").strip(), "line": idx, "const_val": cv, "modifiers": [st.split()[0]]})
        ores = ace_outliner._outline_brace_language(text, "go", total_lines, len(src))
        for sym in ores.symbols:
            if sym.kind in ("struct", "interface"):
                co = _make_empty_class(sym.kind, sym.name, sym.name, sym.start_line, sym.end_line, raw_lines, fqcn=f"{package}.{sym.name}" if package else sym.name)
                classes.append(co)
                cls_by_name[sym.name] = co
        for sym in ores.symbols:
            if sym.kind == "method" and "." in sym.name:
                recv_base, mname = sym.name.split(".", 1)
                is_ptr = f"*{recv_base}" in sym.signature
                owner = _get_or_create_receiver_cls(recv_base, sym.start_line, sym.end_line)
                p_idx = sym.signature.find(mname)
                rest = sym.signature[p_idx + len(mname):] if p_idx != -1 else "()"
                owner["methods"].append({
                    "kind": "method",
                    "name": mname,
                    "qualname": f"{recv_base}.{mname}",
                    "return_type": "",
                    "params": rest[:110],
                    "modifiers": [f"(*{recv_base})" if is_ptr else f"({recv_base})"],
                    "annotations": [],
                    "start_line": sym.start_line,
                    "decl_line": sym.start_line,
                    "end_line": sym.end_line,
                    "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
                    "nulls_fields": [],
                    "guards": _extract_guards_fallback(clean_lines, sym.start_line, sym.end_line, "go"),
                })
            elif sym.kind == "fn":
                p_idx = sym.signature.find("(")
                top_funcs.append({
                    "kind": "function",
                    "name": sym.name,
                    "qualname": sym.name,
                    "return_type": "",
                    "params": sym.signature[p_idx:][:110] if p_idx != -1 else "()",
                    "modifiers": [],
                    "annotations": [],
                    "start_line": sym.start_line,
                    "decl_line": sym.start_line,
                    "end_line": sym.end_line,
                    "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
                    "nulls_fields": [],
                    "guards": _extract_guards_fallback(clean_lines, sym.start_line, sym.end_line, "go"),
                })
        fallback_used = True

    if top_funcs:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(top_funcs)
        classes.insert(0, mod_cls)

    res: dict[str, Any] = {
        "rel_path": rel_path,
        "lang": "go",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": import_count,
        "imports": imports,
        "ann_counts": {},
        "classes": classes,
        "functions": top_funcs,
        "constants": constants[:40],
        "glsl": None,
    }
    if fallback_used:
        res["fallback"] = True
    return res


def _extract_lua_contract(src: bytes, rel_path: str) -> dict[str, Any]:
    """Lua contract extractor (accurate block spans, local vs module exports, require(), constants, guards)."""
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    masked_lines = ace_outliner._mask_lua(text).splitlines()
    total_lines = len(raw_lines)

    imports: list[str] = []
    constants: list[dict[str, Any]] = []
    funcs: list[dict[str, Any]] = []

    for idx, ln in enumerate(raw_lines, 1):
        st = ln.strip()
        for mr in re.finditer(r"""\brequire\s*(?:\(\s*)?["']([^"'\r\n]+)["']""", st):
            if mr.group(1) not in imports and len(imports) < 16:
                imports.append(mr.group(1))
        mc = re.match(r"^(?:local\s+)?([A-Z][A-Z0-9_]{2,})\s*=\s*(.+?)(?:--.*)?$", st)
        if mc:
            cv = _extract_const_val(mc.group(2), is_const_or_upper=True)
            if cv:
                constants.append({"name": mc.group(1), "type": "", "line": idx, "const_val": cv, "modifiers": ["local"] if st.startswith("local ") else []})

    ores = ace_outliner._outline_lua(text, total_lines, len(src))
    for sym in ores.symbols:
        is_local = sym.signature.lstrip().startswith("local ")
        p_idx = sym.signature.find("(")
        params = sym.signature[p_idx:].split(")", 1)[0] + ")" if (p_idx != -1 and ")" in sym.signature[p_idx:]) else "()"
        funcs.append({
            "kind": "method" if sym.kind == "method" else "function",
            "name": sym.name,
            "qualname": sym.qualname,
            "return_type": "",
            "params": params[:100],
            "modifiers": ["local"] if is_local else ["export"],
            "annotations": [],
            "start_line": sym.start_line,
            "decl_line": sym.start_line,
            "end_line": sym.end_line,
            "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
            "nulls_fields": [],
            "guards": _extract_guards_fallback(masked_lines, sym.start_line, sym.end_line, "lua"),
        })

    classes: list[dict[str, Any]] = []
    if funcs:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(funcs)
        classes.append(mod_cls)

    return {
        "rel_path": rel_path,
        "lang": "lua",
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": "",
        "import_count": len(imports),
        "imports": imports,
        "ann_counts": {},
        "classes": classes,
        "functions": funcs,
        "constants": constants[:40],
        "glsl": None,
    }


def _extract_generic_fallback(src: bytes, rel_path: str, lang: str) -> dict[str, Any]:
    """Pure-stdlib fallback for C#, Kotlin, and any other brace language."""
    if lang == "python":
        return _extract_python_contract(src, rel_path)
    if lang == "lua":
        return _extract_lua_contract(src, rel_path)
    text = src.decode("utf-8", errors="replace")
    raw_lines = text.splitlines()
    clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
    total_lines = len(raw_lines)
    classes: list[dict[str, Any]] = []
    top_methods: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    import_count = 0
    package = ""

    for idx, ln in enumerate(clean_lines, 1):
        st = ln.strip()
        if st.startswith(("import ", "using ")):
            import_count += 1
        elif st.startswith(("package ", "namespace ")) and not package:
            mp = re.match(r"^(?:package|namespace)\s+([A-Za-z0-9_.]+)", st)
            if mp:
                package = mp.group(1)

    ol_lang = "csharp" if lang == "csharp" else ("kotlin" if lang == "kotlin" else "java")
    ores = ace_outliner._outline_brace_language(text, ol_lang, total_lines, len(src))
    cls_by_q: dict[str, dict[str, Any]] = {}
    for sym in ores.symbols:
        if sym.kind == "namespace":
            if not package:
                package = sym.qualname
            continue
        if sym.kind in ("class", "struct", "interface", "record", "enum", "object"):
            extends: list[str] = []
            m_base = re.search(r":\s*([A-Za-z0-9_., <>?()]+)$", sym.signature)
            if m_base:
                extends = [b.strip().split("(", 1)[0].strip() for b in m_base.group(1).split(",") if b.strip()]
            mods = [m for m in ("public", "private", "internal", "protected", "abstract", "sealed", "data", "open", "static", "partial") if re.search(rf"\b{m}\b", sym.signature.split(sym.name, 1)[0])]
            anns = []
            for li in range(max(0, sym.start_line - 2), sym.start_line):
                ls = raw_lines[li].strip()
                if ls.startswith(("[", "@")):
                    anns.append(ls[:60])
            co = _make_empty_class(
                sym.kind, sym.name, sym.qualname, sym.start_line, sym.end_line, raw_lines,
                fqcn=f"{package}.{sym.qualname}" if package else sym.qualname,
                is_nested=(sym.depth > 0),
                modifiers=mods,
                annotations=anns,
                extends=extends,
            )
            classes.append(co)
            cls_by_q[sym.qualname] = co
        elif sym.kind in ("fn", "method"):
            p_idx = sym.signature.find("(")
            params = sym.signature[p_idx:] if p_idx != -1 else "()"
            mods = [m for m in ("public", "private", "protected", "internal", "static", "async", "override", "virtual", "suspend", "inline") if re.search(rf"\b{m}\b", sym.signature[:p_idx] if p_idx != -1 else sym.signature)]
            pq = sym.qualname.rsplit(".", 1)[0] if "." in sym.qualname else ""
            fo = {
                "kind": "method" if pq in cls_by_q else "function",
                "name": sym.name,
                "qualname": sym.qualname,
                "return_type": "",
                "params": params[:110],
                "modifiers": mods,
                "annotations": [],
                "start_line": sym.start_line,
                "decl_line": sym.start_line,
                "end_line": sym.end_line,
                "body_sha1": _body_sha1_lines(raw_lines, sym.start_line, sym.end_line),
                "nulls_fields": [],
                "guards": _extract_guards_fallback(clean_lines, sym.start_line, sym.end_line, ol_lang),
            }
            if pq in cls_by_q:
                cls_by_q[pq]["methods"].append(fo)
            else:
                top_methods.append(fo)

    if top_methods:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(top_methods)
        classes.insert(0, mod_cls)

    return {
        "rel_path": rel_path,
        "lang": lang,
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": import_count,
        "ann_counts": {},
        "classes": classes,
        "functions": top_methods,
        "constants": constants,
        "glsl": None,
        "fallback": True,
    }


def _extract_generic_ts_contract(
    src: bytes,
    rel_path: str,
    lang: str,
    file_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Structured polyglot contract dispatcher & Tree-sitter extractor (C#, Kotlin, WGSL + specialized langs)."""
    if lang == "json":
        return _extract_json_contract(src, rel_path)
    if lang == "python":
        return _extract_python_contract(src, rel_path)
    if lang in ("c", "cpp"):
        return _extract_cpp_contract(src, rel_path, lang, file_path=file_path, repo_root=repo_root)
    if lang in ("typescript", "tsx", "javascript"):
        return _extract_ts_js_contract(src, rel_path, lang)
    if lang == "rust":
        return _extract_rust_contract(src, rel_path)
    if lang == "go":
        return _extract_go_contract(src, rel_path)
    if lang == "lua":
        return _extract_lua_contract(src, rel_path)

    parser = ace_common.get_ts_parser(lang)
    if parser is None:
        return _extract_wgsl_fallback(src, rel_path) if lang == "wgsl" else _extract_generic_fallback(src, rel_path, lang)

    tree = parser.parse(src)
    raw_lines = src.decode("utf-8", errors="replace").splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))

    classes: list[dict[str, Any]] = []
    top_methods: list[dict[str, Any]] = []
    constants: list[dict[str, Any]] = []
    package = ""
    import_count = 0

    type_nodes = {
        "class_declaration", "struct_declaration", "record_declaration", "interface_declaration",
        "enum_declaration", "object_declaration", "companion_object",
    }
    func_nodes = {
        "function_declaration", "method_declaration", "constructor_declaration", "function_definition",
    }
    import_nodes = {"import_header", "using_directive", "import_declaration"}

    def first_ident(node: Any) -> str:
        nm = node.child_by_field_name("name")
        if nm is not None:
            return _compact_ws(_node_text(src, nm))
        for ch in node.children:
            if ch.type in ("identifier", "simple_identifier", "type_identifier", "qualified_name"):
                return _compact_ws(_node_text(src, ch))
        return "<anon>"

    def extract_attrs_and_mods(node: Any) -> tuple[list[str], list[str]]:
        mods: list[str] = []
        anns: list[str] = []
        for ch in node.children:
            ct = ch.type
            if ct in ("attribute_list", "annotation"):
                anns.append(_compact_ws(_node_text(src, ch))[:64])
            elif ct in ("modifier", "modifiers"):
                for mch in ch.children:
                    if mch.type == "annotation":
                        anns.append(_compact_ws(_node_text(src, mch))[:64])
                    else:
                        tok = _compact_ws(_node_text(src, mch))
                        if tok and tok not in mods:
                            mods.append(tok)
                if not ch.children:
                    tok = _compact_ws(_node_text(src, ch))
                    if tok and tok not in mods:
                        mods.append(tok)
        return mods, anns

    def extract_fn(node: Any, parent_qual: str) -> dict[str, Any]:
        fn_name = first_ident(node)
        params_n = (
            node.child_by_field_name("parameters")
            or node.child_by_field_name("function_value_parameters")
            or next((c for c in node.children if c.type in ("parameter_list", "function_value_parameters", "parameters")), None)
        )
        params = _compact_ws(_node_text(src, params_n)) if params_n is not None else "()"
        ret_n = node.child_by_field_name("returns") or node.child_by_field_name("type") or node.child_by_field_name("return_type")
        ret = _compact_ws(_node_text(src, ret_n)).lstrip("->:").strip() if ret_n is not None else ""
        mods, anns = extract_attrs_and_mods(node)
        body = node.child_by_field_name("body") or next((c for c in node.children if c.type in ("block", "function_body", "compound_statement")), None)
        s_ln = node.start_point[0] + 1
        e_ln = node.end_point[0] + 1
        return {
            "kind": "ctor" if node.type == "constructor_declaration" else ("method" if parent_qual else "function"),
            "name": fn_name,
            "qualname": f"{parent_qual}.{fn_name}" if parent_qual else fn_name,
            "return_type": ret,
            "params": params[:110],
            "modifiers": mods,
            "annotations": anns,
            "start_line": s_ln,
            "decl_line": s_ln,
            "end_line": e_ln,
            "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
            "nulls_fields": [],
            "guards": _extract_guards_ts(src, body, lang),
        }

    def walk(node: Any, cur_cls: dict[str, Any] | None = None) -> None:
        nonlocal package, import_count
        t = node.type
        if t in import_nodes:
            import_count += 1
            return
        if t in ("package_header", "namespace_declaration", "file_scoped_namespace_declaration"):
            nm = first_ident(node)
            if nm and nm != "<anon>" and not package:
                package = nm
        if t in type_nodes:
            cname = "Companion" if t == "companion_object" else first_ident(node)
            mods, anns = extract_attrs_and_mods(node)
            extends: list[str] = []
            for ch in node.children:
                if ch.type in ("base_list", "delegation_specifier", "delegation_specifiers"):
                    btxt = _compact_ws(_node_text(src, ch)).lstrip(":").strip()
                    for b in btxt.split(","):
                        bp = b.strip().split("(", 1)[0].strip()
                        if bp:
                            extends.append(bp)
            qual = f"{cur_cls['qualname']}.{cname}" if cur_cls is not None else cname
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            kind = "companion" if t == "companion_object" else t.split("_")[0]
            cls_obj = _make_empty_class(
                kind, cname, qual, s_ln, e_ln, raw_lines,
                fqcn=f"{package}.{qual}" if package else qual,
                is_nested=cur_cls is not None,
                modifiers=mods,
                annotations=anns,
                extends=extends,
            )
            classes.append(cls_obj)
            for ch in node.children:
                if ch.is_named:
                    walk(ch, cls_obj)
            return
        if t in func_nodes:
            fn = extract_fn(node, cur_cls["qualname"] if cur_cls is not None else "")
            (cur_cls["methods"] if cur_cls is not None else top_methods).append(fn)
            return
        if cur_cls is not None and t in ("field_declaration", "property_declaration"):
            raw_p = _compact_ws(_node_text(src, node)).rstrip(";")
            mods, anns = extract_attrs_and_mods(node)
            acc = " {get; set;}" if ("get" in raw_p and "set" in raw_p and lang == "csharp") else ""
            init_val = raw_p.split("=", 1)[1].strip() if "=" in raw_p else ""
            is_c = any(m in ("const", "readonly", "val") for m in mods) or "const " in raw_p
            cv = _extract_const_val(init_val, is_const_or_upper=is_c) if init_val else ""
            cur_cls["fields"].append({
                "name": (raw_p.split("=", 1)[0].strip()[:72] + acc).strip(),
                "type": "",
                "modifiers": mods,
                "annotations": anns,
                "line": node.start_point[0] + 1,
                "clinit_hazard": False,
                "const_val": cv,
            })
            return
        for ch in node.children:
            if ch.is_named:
                walk(ch, cur_cls)

    walk(tree.root_node, None)
    if top_methods:
        mod_cls = _make_empty_class("module", Path(rel_path).stem, Path(rel_path).stem, 1, total_lines, raw_lines)
        mod_cls["methods"] = list(top_methods)
        classes.insert(0, mod_cls)

    return {
        "rel_path": rel_path,
        "lang": lang,
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": import_count,
        "ann_counts": {},
        "classes": classes,
        "functions": top_methods,
        "constants": constants,
        "glsl": None,
    }


def _populate_contract_body_sha256(cdict: dict[str, Any], src: bytes) -> dict[str, Any]:
    """Populate normalized `body_sha256` on every class, method, function, and GLSL function."""
    if not isinstance(cdict, dict):
        return cdict
    raw_lines = src.decode("utf-8", errors="replace").splitlines()
    for cls in cdict.get("classes") or []:
        if not isinstance(cls, dict):
            continue
        cs = int(cls.get("start_line") or 1)
        ce = int(cls.get("end_line") or cs)
        if not cls.get("body_sha256"):
            cls["body_sha256"] = _body_sha256_lines(raw_lines, cs, ce)
        if not cls.get("body_sha1"):
            cls["body_sha1"] = _body_sha1_lines(raw_lines, cs, ce)
        for m in cls.get("methods") or []:
            if not isinstance(m, dict):
                continue
            ms = int(m.get("start_line") or 1)
            me = int(m.get("end_line") or ms)
            if not m.get("body_sha256"):
                m["body_sha256"] = _body_sha256_lines(raw_lines, ms, me)
            if not m.get("body_sha1"):
                m["body_sha1"] = _body_sha1_lines(raw_lines, ms, me)
    for fn in cdict.get("functions") or []:
        if not isinstance(fn, dict):
            continue
        fs = int(fn.get("start_line") or 1)
        fe = int(fn.get("end_line") or fs)
        if not fn.get("body_sha256"):
            fn["body_sha256"] = _body_sha256_lines(raw_lines, fs, fe)
        if not fn.get("body_sha1"):
            fn["body_sha1"] = _body_sha1_lines(raw_lines, fs, fe)
    glsl = cdict.get("glsl")
    if isinstance(glsl, dict):
        for fn in glsl.get("functions") or []:
            if not isinstance(fn, dict):
                continue
            fs = int(fn.get("start_line") or 1)
            fe = int(fn.get("end_line") or fs)
            if not fn.get("body_sha256"):
                fn["body_sha256"] = _body_sha256_lines(raw_lines, fs, fe)
            if not fn.get("body_sha1"):
                fn["body_sha1"] = _body_sha1_lines(raw_lines, fs, fe)
    return cdict


def extract_contract(
    file_path: str | Path,
    repo_root: str | Path | None = None,
    mixin_reg: MixinRegistry | None = None,
    source_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Extract a rich typed contract dictionary for any of the 15 supported languages."""
    p = Path(file_path)
    root = Path(repo_root).resolve() if repo_root else None
    rel = _norm_rel(p, root) if root else str(p).replace("\\", "/")
    ext = p.suffix.lower()
    lang = EXT_TO_LANG.get(ext, "text")
    src = source_bytes if source_bytes is not None else p.read_bytes()

    if lang == "java":
        return _populate_contract_body_sha256(_extract_java_contract(src, rel, mixin_reg), src)
    if lang == "glsl":
        return _populate_contract_body_sha256(_extract_glsl_contract(src, rel), src)
    if lang == "json":
        return _populate_contract_body_sha256(_extract_json_contract(src, rel), src)
    if lang in EXT_TO_LANG.values():
        return _populate_contract_body_sha256(_extract_generic_ts_contract(src, rel, lang, file_path=p, repo_root=root), src)
    lines = src.decode("utf-8", errors="replace").splitlines()
    return {
        "rel_path": rel,
        "lang": lang,
        "total_lines": len(lines),
        "size_bytes": len(src),
        "package": "",
        "import_count": 0,
        "ann_counts": {},
        "classes": [],
        "functions": [],
        "constants": [],
        "glsl": None,
    }


def _short_params(params: str) -> str:
    inner = params.strip()
    if inner == "()" or not (inner.startswith("(") and inner.endswith(")")):
        return inner
    body = inner[1:-1].strip()
    if not body:
        return "()"
    parts = []
    depth = 0
    cur = []
    for ch in body:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    short = []
    for pt in parts:
        pt = re.sub(r"@\w+(?:\([^)]*\))?\s*", "", pt).strip()
        toks = pt.split()
        short.append(" ".join(toks[:-1]) if len(toks) >= 2 else pt)
    return "(" + ", ".join(short) + ")"


def _format_guards_within_budget(guards: list[dict[str, Any]], remaining_bytes: int) -> tuple[str, int]:
    """Render `[guards: L..:cond->act; ...]` strictly within `remaining_bytes`."""
    if not guards or remaining_bytes < 20:
        return "", 0
    picked = guards[:MAX_GUARDS_PER_METHOD]
    for count in range(len(picked), 0, -1):
        items = [f"L{g['line']}:{g['cond']}->{g['action']}" for g in picked[:count]]
        tag = f" [guards: {'; '.join(items)}]"
        tb = _utf8_len(tag)
        if tb <= remaining_bytes:
            return tag, tb
    return "", 0


def format_contract_card(
    contract: dict[str, Any],
    level: int = 0,
    *,
    line_range: tuple[int, int] | None = None,
    display_rel: str | None = None,
) -> str:
    """Format a contract dict into an ultra-compact typed contract card (level 0=full, 1=compact, 2=summary).

    When `line_range=(start, end)` is provided, renders a line-scoped AST contract containing
    only types, fields, methods, functions, and constants overlapping `[start, end]`.
    Enforces <= 180 B total guard rendering per file at level=0 ONLY (dropped at level=1/2).
    """
    rel = display_rel if display_rel is not None else contract["rel_path"]
    tl = contract["total_lines"]
    lang = contract["lang"]
    pkg = contract.get("package", "")
    lines_out: list[str] = []

    r_start = int(line_range[0]) if line_range is not None else None
    r_end = int(line_range[1]) if line_range is not None else None

    def _overlaps(s: int, e: int) -> bool:
        if r_start is None or r_end is None:
            return True
        return int(s) <= r_end and int(e) >= r_start

    hdr = f"=== {rel} ({tl}L, {lang}"
    if r_start is not None and r_end is not None:
        hdr += f", range=L{r_start}-L{r_end}"
    if pkg:
        hdr += f", pkg={pkg}"
    if contract.get("import_count"):
        hdr += f", imports={contract['import_count']}"
    if contract.get("paired"):
        hdr += f", paired={contract['paired']}"
    hdr += ") ==="
    lines_out.append(hdr)

    if level == 0:
        if contract.get("reexports"):
            lines_out.append(f"  reexports: {', '.join(contract['reexports'][:8])}")
        if contract.get("exports"):
            lines_out.append(f"  exports: {', '.join(contract['exports'][:10])}")
        if contract.get("mods"):
            lines_out.append(f"  mods: {', '.join(contract['mods'][:10])}")
        if lang in ("python", "c", "cpp", "rust", "go", "lua") and contract.get("imports"):
            lines_out.append(f"  imports: {', '.join(contract['imports'][:8])}")

    guard_bytes_rem = MAX_FILE_GUARD_BYTES if level == 0 else 0

    if lang == "glsl" and contract.get("glsl"):
        g = contract["glsl"]
        if g["version"]:
            lines_out.append(f"  {g['version']}")
        if g["includes"]:
            inc_s = ", ".join(f"{i['target']}@L{i['line']}({i['style']})" for i in g["includes"])
            lines_out.append(f"  #include: {inc_s}")
        if g["commented_includes"]:
            cinc_s = ", ".join(f"{i['directive']}@L{i['line']}" for i in g["commented_includes"])
            lines_out.append(f"  commented_includes: {cinc_s}")
        consts = [c for c in (contract.get("constants") or []) if _overlaps(c["line"], c["line"])]
        if level == 0 and consts:
            for c in consts[:12]:
                cv = f" = {c['const_val']}" if c.get("const_val") else ""
                lines_out.append(f"  C {c.get('type', '')} {c['name']}{cv} @L{c['line']}".replace("  ", " "))
        if level == 0 and g["uniforms_io"]:
            for u in g["uniforms_io"][:16]:
                if _overlaps(u["line"], u["line"]):
                    lines_out.append(f"  io@L{u['line']}: {u['text']}")
        elif g["uniforms_io"]:
            lines_out.append(f"  io_decls: {len(g['uniforms_io'])}")
        for fn in g["functions"]:
            if not _overlaps(fn["start_line"], fn["end_line"]):
                continue
            c_tag = f" calls=[{','.join(fn['calls'][:6])}]" if fn.get("calls") else ""
            p_s = fn["params"] if level == 0 else _short_params(fn["params"])
            g_tag = ""
            if level == 0 and fn.get("guards") and guard_bytes_rem >= 20:
                g_tag, used_gb = _format_guards_within_budget(fn["guards"], guard_bytes_rem)
                guard_bytes_rem -= used_gb
            lines_out.append(f"  fn {fn['return_type']} {fn['name']}{p_s} L{fn['start_line']}-L{fn['end_line']}{c_tag}{g_tag}")
        return "\n".join(lines_out)

    consts = [c for c in (contract.get("constants") or []) if _overlaps(c["line"], c["line"])]
    if consts:
        if level == 0:
            for c in consts[:18]:
                cm = " ".join(c.get("modifiers") or [])
                ct = c.get("type", "")
                cv = f" = {c['const_val']}" if c.get("const_val") else ""
                pref = " ".join(x for x in (cm, ct) if x)
                lines_out.append(f"  C {pref + ' ' if pref else ''}{c['name']}{cv} @L{c['line']}")
        elif level == 1:
            c_items = [f"{c['name']}={c['const_val']}@L{c['line']}" if c.get("const_val") else f"{c['name']}@L{c['line']}" for c in consts[:16]]
            lines_out.append(f"  constants({len(consts)}): " + "; ".join(c_items))
        else:
            lines_out.append(f"  constants({len(consts)}): " + ", ".join(f"{c['name']}@L{c['line']}" for c in consts[:12]))

    ac = contract.get("ann_counts") or {}
    if ac:
        top_anns = sorted(ac.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
        parts = []
        for an, cnt in top_anns:
            if an in ("Shadow", "Inject", "Overwrite", "Redirect", "ModifyVariable", "ModifyArg", "Final", "Mixin"):
                if cnt["fields"] and cnt["methods"]:
                    parts.append(f"@{an}:{cnt['total']}({cnt['fields']}f,{cnt['methods']}m)")
                else:
                    parts.append(f"@{an}:{cnt['total']}")
        if parts:
            lines_out.append(f"  ann_counts: {', '.join(parts)}")

    for cls in contract.get("classes") or []:
        if not _overlaps(cls["start_line"], cls["end_line"]):
            continue
        anns_s = (" ".join(cls.get("annotations") or []) + " ") if (level == 0 and cls.get("annotations") and lang != "java") else ""
        mods = " ".join(cls.get("modifiers") or [])
        ext = f" extends {','.join(cls['extends'])}" if cls.get("extends") else ""
        imp = f" implements {','.join(cls['implements'])}" if cls.get("implements") else ""
        badge = f" {cls['mixin_badge']}" if cls.get("mixin_badge") else ""
        mixin_loc = f" {cls['mixin_target']}@L{cls['mixin_ann_line']}" if cls.get("mixin_ann_line") else ""
        lines_out.append(
            f"  [{cls['kind']}] {anns_s}{mods + ' ' if mods else ''}{cls['qualname']}{ext}{imp} L{cls['start_line']}-L{cls['end_line']}{mixin_loc}{badge}"
        )
        if cls.get("clinit_hazards"):
            lines_out.append(f"    [CLINIT_HAZARD: {'; '.join(cls['clinit_hazards'])}]")
        if level == 0 and cls.get("enum_constants"):
            lines_out.append(f"    enum: {', '.join(cls['enum_constants'][:16])}")

        cac = cls.get("ann_counts") or {}
        if cac and len(contract.get("classes") or []) > 1:
            cparts = []
            for an, cnt in sorted(cac.items(), key=lambda kv: (-kv[1]["total"], kv[0])):
                if an in ("Shadow", "Inject", "Overwrite", "Redirect", "ModifyVariable"):
                    cparts.append(f"@{an}:{cnt['total']}({cnt['fields']}f,{cnt['methods']}m)")
            if cparts:
                lines_out.append(f"    cls_anns: {', '.join(cparts)}")

        flds = [f for f in (cls.get("fields") or []) if _overlaps(f.get("start_line", f["line"]), f.get("end_line", f["line"]))]
        if flds:
            if level == 0:
                for f in flds:
                    fa = " ".join(a if a.startswith(("@", "[", "#[")) else f"@{a}" for a in (f.get("annotations") or []))
                    fm = " ".join(f.get("modifiers") or [])
                    ft = f.get("type", "")
                    cv = f.get("const_val", "")
                    cv_s = f" = {cv}" if cv else ""
                    hz = f" [CLINIT:{f['init_preview']}]" if (f.get("clinit_hazard") and not cv) else ""
                    prefix = " ".join(x for x in (fa, fm, ft) if x)
                    lines_out.append(f"    F {prefix + ' ' if prefix else ''}{f['name']}{cv_s} @L{f['line']}{hz}")
            elif level == 1:
                f_items = []
                for f in flds:
                    fa = "".join(f"@{a} " for a in (f.get("annotations") or []) if a in ("Shadow", "Final"))
                    fm = "".join(m[0] for m in (f.get("modifiers") or []) if m in ("public", "private", "protected", "static", "final", "volatile"))
                    cv = f"={f['const_val']}" if f.get("const_val") else ""
                    f_items.append(f"{fa}{fm}:{f.get('type','')} {f['name']}{cv}@L{f['line']}")
                lines_out.append(f"    fields({len(flds)}): " + "; ".join(f_items))
            else:
                f_names = [f"{f['name']}@L{f['line']}" for f in flds[:24]]
                more = f" +{len(flds)-24}" if len(flds) > 24 else ""
                lines_out.append(f"    fields({len(flds)}): {', '.join(f_names)}{more}")

        mths = [m for m in (cls.get("methods") or []) if _overlaps(m["start_line"], m["end_line"])]
        if mths:
            if level == 0:
                for m in mths:
                    decl_tag = "[decl]" if m.get("kind") == "decl" else ""
                    ma = " ".join(m.get("annotations") or [])
                    mm = " ".join(m.get("modifiers") or [])
                    ret = m.get("return_type", "")
                    null_tag = f" [nulls:{','.join(m['nulls_fields'])}]" if m.get("nulls_fields") else ""
                    g_tag = ""
                    if m.get("guards") and guard_bytes_rem >= 20:
                        g_tag, used_gb = _format_guards_within_budget(m["guards"], guard_bytes_rem)
                        guard_bytes_rem -= used_gb
                    hdr_m = " ".join(x for x in (decl_tag, ma, mm, ret) if x)
                    span_s = f"L{m['start_line']}" if m["start_line"] == m["end_line"] else f"L{m['start_line']}-L{m['end_line']}"
                    lines_out.append(f"    M {hdr_m + ' ' if hdr_m else ''}{m['name']}{m['params']} {span_s}{null_tag}{g_tag}")
            elif level == 1:
                for m in mths:
                    decl_tag = "[decl]" if m.get("kind") == "decl" else ""
                    ma = " ".join(f"@{a}" for a in (m.get("ann_names") or []) if a != "Override")
                    mm = " ".join(m.get("modifiers") or [])
                    ret = m.get("return_type", "")
                    sp = _short_params(m.get("params", "()"))
                    null_tag = f" [nulls:{','.join(m['nulls_fields'])}]" if m.get("nulls_fields") else ""
                    hdr_m = " ".join(x for x in (decl_tag, ma, mm, ret) if x)
                    lines_out.append(f"    M {hdr_m + ' ' if hdr_m else ''}{m['name']}{sp} L{m['start_line']}-L{m['end_line']}{null_tag}")
            else:
                m_items = []
                for m in mths:
                    null_tag = f"[nulls:{','.join(m['nulls_fields'])}]" if m.get("nulls_fields") else ""
                    m_items.append(f"{m['name']}(L{m['start_line']}-L{m['end_line']}){null_tag}")
                lines_out.append(f"    methods({len(mths)}): " + ", ".join(m_items))

    return "\n".join(lines_out)


class ContractCache:
    """Internally thread-safe zero-staleness SQLite Contract Card cache (`contract_cache_v2`, `0.1.4`).

    Architecture:
      - Per-thread read-only WAL connections (`_ro_conns: dict[int, (Connection, RLock)]`) with
        per-conn RLock + dead-thread pruning (> 16) and serialized writer (`_writer_lock` +
        `ace_common.sqlite_write_immediate`) — zero cross-thread `sqlite3_close()` SIGSEGV.
      - Bounded 2,048-card `OrderedDict` LRU `mem_cache`, always `os.stat`-verified on every read.
      - Auto-invalidates stale pre-0.1.4 contract rows via `contract_meta(schema_version='0.1.4')`.
      - Releases every writer + reader handle cleanly under lock on `close()` (`0 WinError 32`).
    """

    def __init__(self, repo_root: str | Path, db_path: str | Path | None = None, *, max_mem_cards: int = CONTRACT_MEM_LRU_MAX):
        self.repo_root = Path(repo_root).resolve()
        self.db_path = Path(db_path) if db_path is not None else default_contracts_db_path(self.repo_root)
        self._max_mem_cards = max(64, int(max_mem_cards))
        self._mixin_reg: MixinRegistry | None = None
        self._mixin_lock = threading.RLock()
        self._mem_lock = threading.RLock()
        self.mem_cache: collections.OrderedDict[str, tuple[int, int, dict[str, Any], str]] = collections.OrderedDict()
        self._writer_lock = threading.RLock()
        self._ro_lock = threading.RLock()
        self._ro_conns: dict[int, tuple[sqlite3.Connection, threading.RLock]] = {}
        self._closed = False

        self._con = ace_common.connect_sqlite_wal(
            self.db_path,
            ddl=(
                """CREATE TABLE IF NOT EXISTS contract_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS contract_cards (
                    rel_path TEXT PRIMARY KEY,
                    mtime_ns INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    lang TEXT NOT NULL,
                    total_lines INTEGER NOT NULL,
                    contract_json TEXT NOT NULL,
                    card_l0 TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS manifest_cache (
                    key TEXT PRIMARY KEY,
                    updated_ns INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                )""",
            ),
            schema_tag=CONTRACT_CACHE_TAG,
            timeout=10.0,
            isolation_level=None,
            foreign_keys=True,
        )
        self._ensure_schema_version()

    def _ensure_schema_version(self) -> None:
        """Auto-invalidate stale pre-0.1.4 cache rows cleanly on upgrade."""
        with self._writer_lock:
            if self._closed:
                return
            try:
                row = self._con.execute("SELECT value FROM contract_meta WHERE key='schema_version'").fetchone()
                if row is not None and str(row[0]) == CONTRACT_SCHEMA_VERSION:
                    return
            except sqlite3.OperationalError:
                pass
            def _upgrade() -> None:
                self._con.execute("DELETE FROM contract_cards")
                self._con.execute("DELETE FROM manifest_cache")
                self._con.execute(
                    "INSERT OR REPLACE INTO contract_meta(key, value) VALUES ('schema_version', ?)",
                    (CONTRACT_SCHEMA_VERSION,),
                )
            ace_common.sqlite_write_immediate(self._con, self.db_path, _upgrade)

    def _acquire_reader(self) -> tuple[sqlite3.Connection, threading.RLock]:
        cur_tid = threading.get_ident()
        dead_to_close: list[tuple[sqlite3.Connection, threading.RLock]] = []
        with self._ro_lock:
            if self._closed:
                raise RuntimeError("ContractCache is closed")
            if len(self._ro_conns) > 16:
                alive_tids = {t.ident for t in threading.enumerate() if t.ident is not None}
                for tid in list(self._ro_conns.keys()):
                    if tid != cur_tid and tid not in alive_tids:
                        pair = self._ro_conns.pop(tid, None)
                        if pair is not None:
                            dead_to_close.append(pair)
            pair = self._ro_conns.get(cur_tid)
            if pair is None:
                uri = "file:" + quote(str(self.db_path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
                rcon = sqlite3.connect(uri, uri=True, timeout=10.0, isolation_level=None, check_same_thread=False)
                rcon.execute("PRAGMA busy_timeout=10000")
                rcon.execute("PRAGMA temp_store=MEMORY")
                try:
                    rcon.execute("PRAGMA mmap_size=33554432")
                except sqlite3.Error:
                    pass
                pair = (rcon, threading.RLock())
                self._ro_conns[cur_tid] = pair
        for dead_con, dead_lock in dead_to_close:
            with dead_lock:
                try:
                    dead_con.close()
                except Exception:
                    pass
        return pair

    @contextlib.contextmanager
    def _reader_ctx(self) -> Iterator[sqlite3.Connection]:
        rcon, rlock = self._acquire_reader()
        with rlock:
            if self._closed:
                raise RuntimeError("ContractCache is closed")
            yield rcon

    def _get_reader(self) -> sqlite3.Connection:
        """Backward-compatible helper returning the current thread's RO connection."""
        return self._acquire_reader()[0]

    def _mem_get(self, rel: str, mtime_ns: int, size_bytes: int) -> tuple[dict[str, Any], str] | None:
        with self._mem_lock:
            hit = self.mem_cache.get(rel)
            if hit is not None and hit[0] == mtime_ns and hit[1] == size_bytes:
                self.mem_cache.move_to_end(rel)
                return hit[2], hit[3]
            return None

    def _mem_put(self, rel: str, mtime_ns: int, size_bytes: int, cdict: dict[str, Any], ccard: str) -> None:
        with self._mem_lock:
            self.mem_cache[rel] = (mtime_ns, size_bytes, cdict, ccard)
            self.mem_cache.move_to_end(rel)
            while len(self.mem_cache) > self._max_mem_cards:
                self.mem_cache.popitem(last=False)

    def get_cached_contract_mem(self, rel_path: str) -> dict[str, Any] | None:
        """Thread-safe stat-verified in-memory LRU contract lookup (0 SQLite/parse I/O on hit)."""
        rel = str(rel_path or "").replace("\\", "/").lstrip("./")
        if not rel:
            return None
        with self._mem_lock:
            hit = self.mem_cache.get(rel)
            if hit is None:
                return None
            rec_mt, rec_sz, cdict = hit[0], hit[1], hit[2]
        try:
            st = (self.repo_root / rel).stat()
            if int(st.st_mtime_ns) == rec_mt and int(st.st_size) == rec_sz:
                with self._mem_lock:
                    if rel in self.mem_cache:
                        self.mem_cache.move_to_end(rel)
                return cdict
        except OSError:
            pass
        with self._mem_lock:
            cur = self.mem_cache.get(rel)
            if cur is not None and cur[0] == rec_mt and cur[1] == rec_sz:
                self.mem_cache.pop(rel, None)
        return None

    def __enter__(self) -> "ContractCache":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    @property
    def mixin_reg(self) -> MixinRegistry:
        with self._mixin_lock:
            if self._mixin_reg is None or not self._mixin_reg.is_fresh():
                self._mixin_reg = MixinRegistry(self.repo_root)
            return self._mixin_reg

    @mixin_reg.setter
    def mixin_reg(self, val: MixinRegistry) -> None:
        with self._mixin_lock:
            self._mixin_reg = val

    def get_manifest_cache(self, key: str = "repo_manifest_v2") -> dict[str, Any] | None:
        if self._closed:
            return None
        try:
            with self._reader_ctx() as rcon:
                row = rcon.execute(
                    "SELECT payload_json FROM manifest_cache WHERE key=?",
                    (key,),
                ).fetchone()
        except (RuntimeError, sqlite3.Error):
            return None
        if row is None:
            return None
        try:
            data = json.loads(row[0])
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def set_manifest_cache(self, payload: dict[str, Any], key: str = "repo_manifest_v2") -> None:
        if self._closed:
            return
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        with self._writer_lock:
            if self._closed:
                return
            try:
                ace_common.sqlite_write_immediate(
                    self._con,
                    self.db_path,
                    lambda: self._con.execute(
                        "INSERT OR REPLACE INTO manifest_cache (key, updated_ns, payload_json) VALUES (?, ?, ?)",
                        (key, time.time_ns(), encoded),
                    ),
                )
            except sqlite3.ProgrammingError:
                pass

    def close(self) -> None:
        with self._ro_lock:
            if self._closed:
                return
            self._closed = True
            ro_pairs = list(self._ro_conns.values())
            self._ro_conns.clear()
        with self._writer_lock:
            try:
                self._con.close()
            except Exception:
                pass
        for rcon, rlock in ro_pairs:
            with rlock:
                try:
                    rcon.close()
                except Exception:
                    pass

    def get_contract(self, rel_path: str, bypass_mem: bool = False) -> tuple[dict[str, Any], str]:
        rel = rel_path.replace("\\", "/")
        abs_p = self.repo_root / rel
        st = abs_p.stat()
        mtime_ns, size_bytes = int(st.st_mtime_ns), int(st.st_size)

        if not bypass_mem:
            hit = self._mem_get(rel, mtime_ns, size_bytes)
            if hit is not None:
                return hit

        if not self._closed:
            try:
                with self._reader_ctx() as rcon:
                    row = rcon.execute(
                        "SELECT mtime_ns, size_bytes, contract_json, card_l0 FROM contract_cards WHERE rel_path=?",
                        (rel,),
                    ).fetchone()
                if row is not None and row[0] == mtime_ns and row[1] == size_bytes:
                    cdict = json.loads(row[2])
                    ccard = row[3]
                    self._mem_put(rel, mtime_ns, size_bytes, cdict, ccard)
                    return cdict, ccard
            except (RuntimeError, sqlite3.Error):
                pass

        cdict = extract_contract(abs_p, self.repo_root, self.mixin_reg)
        ccard = format_contract_card(cdict, level=0)
        cjson = json.dumps(cdict, separators=(",", ":"), ensure_ascii=False)
        if not self._closed:
            with self._writer_lock:
                if not self._closed:
                    try:
                        ace_common.sqlite_write_immediate(
                            self._con,
                            self.db_path,
                            lambda: self._con.execute(
                                """INSERT OR REPLACE INTO contract_cards
                                   (rel_path, mtime_ns, size_bytes, lang, total_lines, contract_json, card_l0)
                                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                                (rel, mtime_ns, size_bytes, cdict["lang"], cdict["total_lines"], cjson, ccard),
                            ),
                        )
                    except sqlite3.ProgrammingError:
                        pass
        self._mem_put(rel, mtime_ns, size_bytes, cdict, ccard)
        return cdict, ccard

    def get_batch_contracts(self, rel_paths: Iterable[str], bypass_mem: bool = False) -> dict[str, tuple[dict[str, Any], str]]:
        rels = [r.replace("\\", "/") for r in rel_paths]
        stats: dict[str, tuple[int, int]] = {}
        for r in rels:
            p = self.repo_root / r
            try:
                st = p.stat()
                if os.path.isfile(p):
                    stats[r] = (int(st.st_mtime_ns), int(st.st_size))
            except OSError:
                continue

        results: dict[str, tuple[dict[str, Any], str]] = {}
        need_db: list[str] = []
        for r, (mt, sz) in stats.items():
            if not bypass_mem:
                hit = self._mem_get(r, mt, sz)
                if hit is not None:
                    results[r] = hit
                    continue
            need_db.append(r)

        need_parse: list[str] = []
        if need_db and not self._closed:
            try:
                with self._reader_ctx() as rcon:
                    for i in range(0, len(need_db), 400):
                        chunk = need_db[i:i + 400]
                        qmarks = ",".join("?" * len(chunk))
                        rows = rcon.execute(
                            f"SELECT rel_path, mtime_ns, size_bytes, contract_json, card_l0 FROM contract_cards WHERE rel_path IN ({qmarks})",
                            chunk,
                        ).fetchall()
                        hit_map = {row[0]: row for row in rows}
                        for r in chunk:
                            row = hit_map.get(r)
                            mt, sz = stats[r]
                            if row is not None and row[1] == mt and row[2] == sz:
                                cd = json.loads(row[3])
                                cc = row[4]
                                results[r] = (cd, cc)
                                self._mem_put(r, mt, sz, cd, cc)
                            else:
                                need_parse.append(r)
            except (RuntimeError, sqlite3.Error):
                need_parse.extend(r for r in need_db if r not in results)
        elif need_db:
            need_parse.extend(need_db)

        if need_parse:
            inserts = []
            mreg = self.mixin_reg
            for r in need_parse:
                abs_p = self.repo_root / r
                mt, sz = stats[r]
                cd = extract_contract(abs_p, self.repo_root, mreg)
                cc = format_contract_card(cd, level=0)
                results[r] = (cd, cc)
                self._mem_put(r, mt, sz, cd, cc)
                inserts.append((r, mt, sz, cd["lang"], cd["total_lines"], json.dumps(cd, separators=(",", ":"), ensure_ascii=False), cc))
            if not self._closed:
                with self._writer_lock:
                    if not self._closed:
                        try:
                            ace_common.sqlite_write_immediate(
                                self._con,
                                self.db_path,
                                lambda: self._con.executemany(
                                    """INSERT OR REPLACE INTO contract_cards
                                       (rel_path, mtime_ns, size_bytes, lang, total_lines, contract_json, card_l0)
                                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                                    inserts,
                                ),
                            )
                        except sqlite3.ProgrammingError:
                            pass

        return results


def get_hot_contract_cache(repo_root: str | Path) -> tuple[ContractCache, bool]:
    """Return (ContractCache, must_close). Pins non-ephemeral repos in HotRepoCacheRegistry
    under ace_common.SLOT_CONTRACT_CACHE; returns ephemeral unpinned instance with must_close=True.
    """
    root_p = Path(repo_root).resolve()
    if ace_common.is_ephemeral_repo_path(root_p):
        return ContractCache(root_p), True
    reg = ace_common.get_hot_repo_registry()
    cc = reg.get_or_create(
        root_p,
        ace_common.SLOT_CONTRACT_CACHE,
        lambda: ContractCache(root_p),
    )
    if getattr(cc, "_closed", False):
        cc = ContractCache(root_p)
        reg.set(root_p, ace_common.SLOT_CONTRACT_CACHE, cc)
    return cc, False


# =============================================================================
# Component 2: Enclosing-Symbol Breadcrumbs + Adaptive Batch Read & Batch Grep
# =============================================================================

def _format_compact_enclosing(
    matched_methods: list[tuple[dict[str, Any], dict[str, Any]]],
    best_cls: dict[str, Any] | None,
    max_methods: int = 12,
) -> list[str]:
    """Factor shared enclosing class names and disambiguate nested classes vs methods."""
    if not matched_methods:
        if best_cls is not None:
            return [f"{best_cls['qualname']}(L{best_cls['start_line']}-L{best_cls['end_line']})"]
        return ["<top-level>"]

    shown = matched_methods[:max_methods]
    overflow = len(matched_methods) - len(shown)

    # Single method inside a nested class -> explicitly disambiguate method span vs inner-class span
    if len(shown) == 1 and overflow == 0:
        cls, m = shown[0]
        m_span = f"L{m['start_line']}-L{m['end_line']}"
        if cls.get("is_nested") or "." in cls["qualname"]:
            return [
                f"{cls['qualname']}.{m['name']}({m_span}) "
                f"inside {cls['kind']} {cls['name']}(L{cls['start_line']}-L{cls['end_line']})"
            ]
        if cls.get("kind") in ("module", "wgsl_module"):
            return [f"{m['name']}({m_span})"]
        return [f"{cls['qualname']}.{m['name']}({m_span})"]

    # Group by enclosing class qualname to factor repeated class prefix cleanly
    grouped: collections.OrderedDict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = collections.OrderedDict()
    for cls, m in shown:
        q = cls["qualname"]
        if q not in grouped:
            grouped[q] = (cls, [])
        grouped[q][1].append(m)

    parts: list[str] = []
    for q, (cls, mlist) in grouped.items():
        if cls.get("kind") in ("module", "wgsl_module"):
            for m in mlist:
                parts.append(f"{m['name']}(L{m['start_line']}-L{m['end_line']})")
        elif len(mlist) == 1:
            m = mlist[0]
            if cls.get("is_nested"):
                parts.append(
                    f"{q}.{m['name']}(L{m['start_line']}-L{m['end_line']}) "
                    f"inside {cls['kind']} {cls['name']}(L{cls['start_line']}-L{cls['end_line']})"
                )
            else:
                parts.append(f"{q}.{m['name']}(L{m['start_line']}-L{m['end_line']})")
        else:
            inner = ", ".join(f"{m['name']}(L{m['start_line']}-L{m['end_line']})" for m in mlist)
            parts.append(f"{q} {{ {inner} }}")

    if overflow > 0:
        parts.append(f"(+{overflow} more)")
    return parts


def _compress_class_fields(best_cls: dict[str, Any] | None, start: int) -> str:
    """Omit class_fields on slices starting at L1; cap continuation class_fields to <= 4 fields / <= 120 chars."""
    if best_cls is None or int(start) <= 1:
        return ""
    flds = best_cls.get("fields") or []
    if not flds:
        return ""
    kept: list[str] = []
    used = 0
    for f in flds[:4]:
        ft = f.get("type", "")
        item = f"{ft} {f['name']}@L{f['line']}".strip()
        sep_len = 2 if kept else 0
        if kept and used + sep_len + len(item) > 108:
            break
        kept.append(item[:108])
        used += sep_len + len(item[:108])
    rem = len(flds) - len(kept)
    if rem > 0 and kept:
        kept.append(f"(+{rem})")
    return ", ".join(kept)


def find_enclosing_symbols(contract: dict[str, Any], start: int, end: int) -> tuple[list[str], str, str | None]:
    """Return (enclosing_descriptions, compact_class_fields, mixin_badge)."""
    badge: str | None = None

    if contract.get("lang") == "glsl" and contract.get("glsl"):
        enclosing: list[str] = []
        for fn in contract["glsl"]["functions"]:
            if fn["start_line"] <= end and fn["end_line"] >= start:
                enclosing.append(f"{fn['name']}(L{fn['start_line']}-L{fn['end_line']})")
        incs = [i["target"] for i in contract["glsl"]["includes"]]
        return enclosing[:12] or ["<top-level>"], (f"includes=[{','.join(incs)}]" if (incs and int(start) > 1) else ""), None

    best_cls: dict[str, Any] | None = None
    matched_methods: list[tuple[dict[str, Any], dict[str, Any]]] = []
    # Prefer innermost enclosing class for nested types
    for cls in contract.get("classes") or []:
        if cls["start_line"] <= end and cls["end_line"] >= start:
            if best_cls is None or (cls["end_line"] - cls["start_line"]) <= (best_cls["end_line"] - best_cls["start_line"]):
                best_cls = cls
            if cls.get("mixin_badge"):
                badge = cls["mixin_badge"]
            for m in cls.get("methods") or []:
                if m["start_line"] <= end and m["end_line"] >= start:
                    matched_methods.append((cls, m))

    enclosing = _format_compact_enclosing(matched_methods, best_cls, max_methods=12)
    fields_s = _compress_class_fields(best_cls, start)
    return enclosing, fields_s, badge


def enclosing_symbols_for_range(
    contract: dict[str, Any],
    start_line: int | None,
    end_line: int | None,
) -> list[dict[str, Any]]:
    """Return structured AST symbols enclosing `[start_line, end_line]` with `[start_line, end_line, body_sha1, body_sha256]`."""
    syms: list[dict[str, Any]] = []
    if contract.get("lang") == "glsl" and contract.get("glsl"):
        for fn in contract["glsl"].get("functions") or []:
            syms.append({
                "kind": "function",
                "name": fn["name"],
                "qualname": fn["qualname"],
                "start_line": fn["start_line"],
                "end_line": fn["end_line"],
                "body_sha1": fn.get("body_sha1", ""),
                "body_sha256": fn.get("body_sha256", ""),
            })
    else:
        for cls in contract.get("classes") or []:
            syms.append({
                "kind": cls["kind"],
                "name": cls["name"],
                "qualname": cls["qualname"],
                "start_line": cls["start_line"],
                "end_line": cls["end_line"],
                "body_sha1": cls.get("body_sha1", ""),
                "body_sha256": cls.get("body_sha256", ""),
            })
            for m in cls.get("methods") or []:
                syms.append({
                    "kind": m.get("kind", "method"),
                    "name": m["name"],
                    "qualname": m["qualname"],
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    "body_sha1": m.get("body_sha1", ""),
                    "body_sha256": m.get("body_sha256", ""),
                })
    if not syms:
        return []
    type_kinds = {"class", "interface", "enum", "record", "struct", "trait", "impl", "module", "wgsl_module", "json", "object", "type"}
    if start_line is None or end_line is None:
        top_types = [s for s in syms if s["kind"] in type_kinds and "." not in s["qualname"]]
        return top_types[:1] if top_types else syms[:1]

    s_i, e_i = int(start_line), int(end_line)
    m_hits = [
        s for s in syms
        if s["kind"] in ("method", "ctor", "function", "decl") and s["end_line"] >= s_i and s["start_line"] <= e_i
    ]
    if m_hits:
        return sorted(m_hits, key=lambda x: x["start_line"])
    t_hits = [
        s for s in syms
        if s["kind"] in type_kinds and s["end_line"] >= s_i and s["start_line"] <= e_i
    ]
    if t_hits:
        t_hits.sort(key=lambda x: (x["end_line"] - x["start_line"], x["start_line"]))
        return [t_hits[0]]
    top_types = [s for s in syms if s["kind"] in type_kinds and "." not in s["qualname"]]
    return top_types[:1] if top_types else syms[:1]


def _cap_breadcrumb_header(
    shown_rel: str,
    total: int,
    oob_note: str,
    enclosing_s: str,
    fields_s: str,
    badge_s: str,
    max_header_bytes: int | None,
) -> str:
    """Build `// [...]` breadcrumb header, optionally capping strictly <= `max_header_bytes` UTF-8 B."""
    parts = [f"file: {shown_rel} ({total}L){oob_note}", f"enclosing: {enclosing_s}"]
    if fields_s:
        parts.append(f"class_fields: {fields_s}")
    breadcrumb = f"// [{' | '.join(parts)}{badge_s}]"
    if max_header_bytes is None or _utf8_len(breadcrumb) <= max_header_bytes:
        return breadcrumb

    cap = max(48, int(max_header_bytes))
    # Step 1: drop class_fields first
    parts_no_f = [f"file: {shown_rel} ({total}L){oob_note}", f"enclosing: {enclosing_s}"]
    cand = f"// [{' | '.join(parts_no_f)}{badge_s}]"
    if _utf8_len(cand) <= cap:
        return cand

    # Step 2: drop verbose badge suffix if still over cap (keep compact [MIXIN:UNREG] if dead)
    short_badge = ""
    if badge_s:
        if "UNREGISTERED" in badge_s:
            short_badge = " | [MIXIN:UNREG]"
        elif "REGISTERED" in badge_s:
            short_badge = " | [MIXIN:REG]"
    cand = f"// [{' | '.join(parts_no_f)}{short_badge}]"
    if _utf8_len(cand) <= cap:
        return cand

    # Step 3: trim enclosing list to fit strictly <= cap
    head_part = f"// [file: {shown_rel} ({total}L){oob_note} | enclosing: "
    tail_part = f"{short_badge}]"
    rem = cap - _utf8_len(head_part) - _utf8_len(tail_part)
    if rem >= 12:
        trimmed_enc = ace_common._truncate_utf8_head(enclosing_s, max(8, rem - 2), prefer_newline=False).rstrip(", ;") + ".."
        cand = f"{head_part}{trimmed_enc}{tail_part}"
        if _utf8_len(cand) <= cap:
            return cand

    # Step 4: fallback compact file header strictly <= cap
    minimal = f"// [file: {shown_rel} ({total}L){short_badge}]"
    if _utf8_len(minimal) <= cap:
        return minimal
    inner_cap = max(12, cap - 7)
    return "// [" + ace_common._truncate_utf8_head(f"file: {shown_rel} ({total}L)", inner_cap, prefer_newline=False) + "..]"


def read_with_breadcrumbs(
    repo_root: str | Path,
    rel_path: str,
    start: int,
    end: int,
    cache: ContractCache | None = None,
    *,
    display_rel: str | None = None,
    max_header_bytes: int | None = None,
) -> str:
    """Read lines [start, end] with compact enclosing-symbol & total-lines breadcrumb."""
    root_p = Path(repo_root).resolve()
    rel = rel_path.replace("\\", "/")
    abs_p = Path(rel) if os.path.isabs(rel) else (root_p / rel)
    if not abs_p.is_file():
        return f"// [ERROR: file not found: {rel}]"
    disp_rel = _norm_rel(abs_p, root_p)
    shown_rel = display_rel if display_rel is not None else disp_rel
    lines = abs_p.read_text(encoding="utf-8", errors="replace").splitlines()
    total = len(lines)
    s = max(1, int(start))
    e = min(total, int(end)) if total > 0 else 0
    oob_note = f" [CLAMPED: requested L{end} > {total}L]" if int(end) > total else ""

    enclosing_s = "<unknown>"
    fields_s = ""
    badge_s = ""
    if abs_p.suffix.lower() in EXT_TO_LANG:
        try:
            if cache is not None:
                contract, _ = cache.get_contract(disp_rel)
            else:
                contract = extract_contract(abs_p, root_p)
            enc_list, fields_s, badge = find_enclosing_symbols(contract, s, max(s, e))
            enclosing_s = ", ".join(enc_list[:12])
            if badge:
                badge_s = f" | {badge}"
        except Exception:
            pass

    breadcrumb = _cap_breadcrumb_header(
        shown_rel, total, oob_note, enclosing_s, fields_s, badge_s, max_header_bytes
    )

    out = [breadcrumb]
    for ln_no in range(s, e + 1):
        out.append(f"{ln_no:4d}: {lines[ln_no - 1]}")
    return "\n".join(out)


def _collect_ast_snap_spans(cdict: dict[str, Any] | None) -> list[tuple[str, str, int, int, list[dict[str, Any]]]]:
    """Collect sorted leaf AST symbol spans `(qualname, short_name, start_line, end_line, guards)`."""
    if not isinstance(cdict, dict):
        return []
    raw_spans: list[tuple[str, str, int, int, list[dict[str, Any]]]] = []
    seen: set[tuple[str, int, int]] = set()

    def _add(qname: str, sname: str, sl: Any, el: Any, guards: Any) -> None:
        s_i = int(sl or 0)
        e_i = int(el or s_i)
        if s_i < 1 or e_i < s_i:
            return
        qn = str(qname or sname or "").strip()
        sn = str(sname or qn.rsplit(".", 1)[-1].rsplit("::", 1)[-1]).strip()
        if not qn:
            return
        key = (qn, s_i, e_i)
        if key in seen:
            return
        seen.add(key)
        g_list = list(guards) if isinstance(guards, list) else []
        raw_spans.append((qn, sn, s_i, e_i, g_list))

    glsl = cdict.get("glsl")
    if cdict.get("lang") == "glsl" and isinstance(glsl, dict):
        for fn in glsl.get("functions") or []:
            if isinstance(fn, dict):
                _add(fn.get("qualname") or fn.get("name"), fn.get("name"), fn.get("start_line"), fn.get("end_line"), fn.get("guards"))
    else:
        non_mod_classes = [
            c for c in (cdict.get("classes") or [])
            if isinstance(c, dict) and c.get("kind") not in ("module", "wgsl_module", "json")
        ]
        multi_class = len(non_mod_classes) > 1
        for cls in cdict.get("classes") or []:
            if not isinstance(cls, dict):
                continue
            methods = [m for m in (cls.get("methods") or []) if isinstance(m, dict)]
            if methods:
                c_kind = cls.get("kind")
                c_name = str(cls.get("name") or "")
                for m in methods:
                    m_name = str(m.get("name") or "")
                    m_qual = str(m.get("qualname") or (f"{c_name}.{m_name}" if c_name and c_kind not in ("module", "wgsl_module") else m_name))
                    disp = f"{c_name}.{m_name}" if (multi_class and c_name and c_kind not in ("module", "wgsl_module")) else m_name
                    _add(m_qual, disp, m.get("start_line"), m.get("end_line"), m.get("guards"))
            elif cls.get("kind") not in ("module", "wgsl_module", "json"):
                _add(cls.get("qualname") or cls.get("name"), cls.get("name"), cls.get("start_line"), cls.get("end_line"), [])
        for fn in cdict.get("functions") or []:
            if isinstance(fn, dict):
                _add(fn.get("qualname") or fn.get("name"), fn.get("name"), fn.get("start_line"), fn.get("end_line"), fn.get("guards"))

    raw_spans.sort(key=lambda sp: (sp[2], sp[3]))
    return raw_spans


def _count_nonblank_code_lines(numbered_lines: list[tuple[int, str]]) -> int:
    cnt = 0
    for _lno, ltxt in numbered_lines:
        body = re.sub(r"^\s*\d+:\s?", "", ltxt)
        if body.strip():
            cnt += 1
    return cnt


def snap_lines_to_ast_boundary(
    numbered_lines: list[tuple[int, str]],
    req_start: int,
    req_end: int,
    total_lines: int,
    budget_bytes: int,
    cdict: dict[str, Any] | None,
    rel_path: str,
) -> dict[str, Any]:
    """Snap a byte-capped line slice to AST method/function boundaries and emit a compact
    [remaining symbols: ...] trailer (<= 180 B reserved before line accumulation).

    Returns:
      {
        "text": str,                  # rendered lines + trailer, strictly <= budget_bytes UTF-8 B
        "cut_line": int,              # last emitted 1-based line number
        "truncated": bool,
        "snapped": bool,              # True if cleanly snapped between AST symbols
        "mid_symbol": str,            # '' or 'Class.hugeMethod L10-220'
        "remaining_symbols": list[str],
      }
    """
    eff_budget = max(64, int(budget_bytes))
    eff_total = max(int(total_lines or 0), numbered_lines[-1][0] if numbered_lines else 0)
    eff_req_start = max(1, int(req_start or (numbered_lines[0][0] if numbered_lines else 1)))
    eff_req_end = min(eff_total, max(eff_req_start, int(req_end or eff_total))) if eff_total > 0 else max(eff_req_start, int(req_end or eff_req_start))

    if not numbered_lines:
        return {
            "text": "",
            "cut_line": max(0, eff_req_start - 1),
            "truncated": False,
            "snapped": False,
            "mid_symbol": "",
            "remaining_symbols": [],
        }

    full_text = "\n".join(ltxt for _, ltxt in numbered_lines)
    if _utf8_len(full_text) <= eff_budget:
        return {
            "text": full_text,
            "cut_line": int(numbered_lines[-1][0]),
            "truncated": False,
            "snapped": False,
            "mid_symbol": "",
            "remaining_symbols": [],
        }

    trailer_reserve = 180 if eff_budget > 240 else min(180, max(48, eff_budget // 3))
    line_budget = max(16, eff_budget - trailer_reserve - 1)

    spans = _collect_ast_snap_spans(cdict)

    # Compute naive raw cut fitting within budget_bytes - trailer_reserve
    acc_b = 0
    raw_count = 0
    for idx, (_lno, ltxt) in enumerate(numbered_lines):
        add_b = _utf8_len(ltxt) + (1 if idx > 0 else 0)
        if raw_count > 0 and acc_b + add_b > line_budget:
            break
        if raw_count == 0 and add_b > line_budget:
            raw_count = 1
            acc_b = add_b
            break
        acc_b += add_b
        raw_count = idx + 1

    raw_cut_ln = int(numbered_lines[raw_count - 1][0])

    # Find AST symbol containing raw_cut_ln (s_ln <= raw_cut_ln < e_ln)
    enclosing_hits = [sp for sp in spans if sp[2] <= raw_cut_ln < sp[3]]
    enclosing_span: tuple[str, str, int, int, list[dict[str, Any]]] | None = None
    if enclosing_hits:
        # Prefer innermost symbol (smallest line span)
        enclosing_hits.sort(key=lambda sp: (sp[3] - sp[2], -sp[2]))
        enclosing_span = enclosing_hits[0]

    snapped = False
    mid_symbol = ""
    mid_guards: list[dict[str, Any]] = []
    final_count = raw_count
    cut_ln = raw_cut_ln

    if enclosing_span is not None:
        sym_qual, _sym_short, s_ln, e_ln, sym_guards = enclosing_span
        if s_ln > eff_req_start:
            snap_count = 0
            for idx, (lno, _ltxt) in enumerate(numbered_lines[:raw_count]):
                if lno < s_ln:
                    snap_count = idx + 1
                else:
                    break
            if snap_count > 0:
                snap_slice = numbered_lines[:snap_count]
                snap_bytes = _utf8_len("\n".join(ltxt for _, ltxt in snap_slice))
                snap_code_lines = _count_nonblank_code_lines(snap_slice)
                if snap_bytes >= int(0.45 * line_budget) or snap_code_lines >= 12:
                    final_count = snap_count
                    cut_ln = int(numbered_lines[final_count - 1][0])
                    snapped = True
        if not snapped:
            mid_symbol = f"{sym_qual} L{s_ln}-{e_ln}"
            mid_guards = [
                g for g in sym_guards
                if isinstance(g, dict) and cut_ln < int(g.get("line") or 0) <= e_ln
            ]
    else:
        # Clean boundary outside any symbol body (between methods/functions)
        snapped = bool(spans)

    # Collect remaining symbols (end_line > cut_ln and start_line <= eff_req_end)
    rem_entries: list[tuple[str, str, int, int]] = []
    for qn, sn, s_ln, e_ln, _gs in spans:
        if mid_symbol and enclosing_span is not None and (qn, s_ln, e_ln) == (enclosing_span[0], enclosing_span[2], enclosing_span[3]):
            continue
        if e_ln > cut_ln and s_ln <= eff_req_end:
            rem_entries.append((sn, qn, s_ln, e_ln))
    rem_entries.sort(key=lambda item: (item[2], item[3]))
    remaining_symbols = [f"{sn}(L{s_ln}-{e_ln})" for sn, _qn, s_ln, e_ln in rem_entries]

    # Build compact trailer strictly <= trailer_reserve bytes
    disp_rel = str(rel_path or "").replace("\\", "/")
    next_start = min(eff_total, cut_ln + 1) if eff_total > 0 else (cut_ln + 1)
    short_rel = disp_rel if len(disp_rel) <= 44 else os.path.basename(disp_rel)

    def _fit_trailer(cap_b: int) -> str:
        if mid_symbol:
            g_str = ""
            if mid_guards:
                g_items = [
                    f"L{int(g['line'])}:if {str(g.get('cond') or '')[:22]}->{g.get('action', 'ret')}"
                    for g in mid_guards[:2]
                ]
                g_str = "; guards: " + ", ".join(g_items)
            next_s = f" | next: {short_rel}:{next_start}-{eff_req_end}@lines"
            cand = f"... [mid-symbol: {mid_symbol} at L{cut_ln}/{eff_total}L{g_str}{next_s}]"
            if _utf8_len(cand) <= cap_b:
                return cand
            cand_no_g = f"... [mid-symbol: {mid_symbol} at L{cut_ln}/{eff_total}L{next_s}]"
            if _utf8_len(cand_no_g) <= cap_b:
                return cand_no_g
            cand_min = f"... [mid-symbol: {mid_symbol} at L{cut_ln}/{eff_total}L]"
            if _utf8_len(cand_min) <= cap_b:
                return cand_min
            return ace_common._truncate_utf8_head(cand_min, max(16, cap_b - 2), prefer_newline=False) + ".]"

        if remaining_symbols:
            first_sym = rem_entries[0][0]
            prefix = f"... [snapped at L{cut_ln}/{eff_total}L; remaining: "
            next_full = f" | next: {short_rel}:{next_start}-{eff_req_end}@lines or ::{first_sym}]"
            next_compact = f" | next: ::{first_sym}]"
            for tail in (next_full, next_compact, "]"):
                avail_syms = cap_b - _utf8_len(prefix) - _utf8_len(tail)
                if avail_syms < 8:
                    continue
                chosen_s: list[str] = []
                used_s = 0
                for idx_s, item_s in enumerate(remaining_symbols):
                    left_after = len(remaining_symbols) - (idx_s + 1)
                    more_s = f", +{left_after} more" if left_after > 0 else ""
                    sep_s = ", " if chosen_s else ""
                    need_s = _utf8_len(sep_s + item_s + more_s)
                    if used_s + need_s <= avail_syms:
                        chosen_s.append(item_s)
                        used_s += _utf8_len(sep_s + item_s)
                    else:
                        if chosen_s:
                            rem_n = len(remaining_symbols) - len(chosen_s)
                            chosen_s.append(f"+{rem_n} more")
                        break
                if chosen_s:
                    cand = prefix + ", ".join(chosen_s) + tail
                    if _utf8_len(cand) <= cap_b:
                        return cand
            fallback_s = f"... [snapped at L{cut_ln}/{eff_total}L; +{len(remaining_symbols)} symbols]"
            if _utf8_len(fallback_s) <= cap_b:
                return fallback_s
            return ace_common._truncate_utf8_head(fallback_s, max(16, cap_b - 2), prefer_newline=False) + ".]"

        cand = f"... [budget-capped at L{cut_ln}/{eff_total}L; remaining: (trailing lines only)]"
        if _utf8_len(cand) <= cap_b:
            return cand
        cand_short = f"... [budget-capped at L{cut_ln}/{eff_total}L]"
        if _utf8_len(cand_short) <= cap_b:
            return cand_short
        return ace_common._truncate_utf8_head(cand_short, max(16, cap_b - 2), prefer_newline=False) + ".]"

    trailer = _fit_trailer(trailer_reserve)

    # Assemble body + trailer and enforce strict <= eff_budget UTF-8 bytes
    body_lines = [ltxt for _, ltxt in numbered_lines[:final_count]]
    body_text = "\n".join(body_lines)
    out_text = f"{body_text}\n{trailer}" if body_text else trailer
    while _utf8_len(out_text) > eff_budget and len(body_lines) > 1:
        body_lines.pop()
        final_count = len(body_lines)
        cut_ln = int(numbered_lines[final_count - 1][0])
        trailer = _fit_trailer(trailer_reserve)
        body_text = "\n".join(body_lines)
        out_text = f"{body_text}\n{trailer}"

    if _utf8_len(out_text) > eff_budget:
        max_body_b = max(16, eff_budget - _utf8_len(trailer) - 5)
        if max_body_b >= 16 and body_text:
            body_text = ace_common._truncate_utf8_head(body_text, max_body_b, prefer_newline=False) + "..."
            out_text = f"{body_text}\n{trailer}"
        if _utf8_len(out_text) > eff_budget:
            out_text = ace_common._truncate_utf8_head(out_text, max(16, eff_budget - 3), prefer_newline=False) + "..."

    return {
        "text": out_text,
        "cut_line": cut_ln,
        "truncated": True,
        "snapped": snapped,
        "mid_symbol": mid_symbol,
        "remaining_symbols": remaining_symbols,
    }


def parse_batch_item_spec(
    spec: str | dict[str, Any],
    default_mode: str = "contract",
    *,
    explicit_mode: bool = False,
) -> dict[str, Any]:
    """Parse canonical batch_read item DSL or dict with unambiguous Section 4.3 precedence:
      - `relpath:10-80@lines` (or `relpath@lines`) -> ALWAYS `mode='lines'` (explicit escape!)
      - `relpath:10-80@contract` / `@outline`      -> line-scoped AST contract
      - `relpath@contract` / `@outline`            -> full AST contract
      - `relpath::SymbolName` / `#SymbolName`      -> `mode='symbol'`
      - `relpath:10-80` (or `:L10-L80`):
          * when `explicit_mode=True` and `default_mode in ('contract', 'outline')`:
            line-scoped AST contract (NEVER silently dumps raw 9 KB lines!)
          * when `explicit_mode=False` or `default_mode == 'lines'`:
            `mode='lines'` (backward-compatible mixed-DSL batches)
      - `relpath` (bare)                           -> `mode=default_mode`
    """
    eff_default = str(default_mode or "contract").strip().lower()
    if eff_default not in ("contract", "outline", "lines", "symbol"):
        eff_default = "contract"
    if isinstance(spec, dict):
        d = dict(spec)
        if "mode" not in d:
            if d.get("explicit_lines"):
                d["mode"] = "lines"
            elif "start" in d or "end" in d:
                if explicit_mode and eff_default in ("contract", "outline"):
                    d["mode"] = "contract"
                else:
                    d["mode"] = "lines"
            elif d.get("symbol"):
                d["mode"] = "symbol"
            else:
                d["mode"] = eff_default
        return d

    s = str(spec or "").strip()
    # Explicit @lines suffix ALWAYS wins over default_mode / explicit_mode
    if s.endswith("@lines"):
        base = s[:-6].strip()
        m_rl = re.match(r"^(.+?):L?(\d+)(?:\s*-\s*L?(\d+))?$", base)
        if m_rl:
            st = int(m_rl.group(2))
            en = int(m_rl.group(3)) if m_rl.group(3) else st + 40
            return {"path": m_rl.group(1).strip(), "mode": "lines", "start": st, "end": en, "explicit_lines": True}
        return {"path": base, "mode": "lines", "start": 1, "end": 120, "explicit_lines": True}
    if s.endswith("@contract") or s.endswith("@outline"):
        base, _ = s.rsplit("@", 1)
        base = base.strip()
        m_rc = re.match(r"^(.+?):L?(\d+)(?:\s*-\s*L?(\d+))?$", base)
        if m_rc:
            st = int(m_rc.group(2))
            en = int(m_rc.group(3)) if m_rc.group(3) else st + 40
            return {"path": m_rc.group(1).strip(), "mode": "contract", "start": st, "end": en}
        return {"path": base, "mode": "contract"}
    if "::" in s:
        p, sym = s.split("::", 1)
        return {"path": p.strip(), "mode": "symbol", "symbol": sym.strip()}
    if "#" in s:
        p, sym = s.split("#", 1)
        return {"path": p.strip(), "mode": "symbol", "symbol": sym.strip()}
    if s.endswith(":contract") or s.endswith(":outline"):
        p, _ = s.rsplit(":", 1)
        return {"path": p.strip(), "mode": "contract"}
    m = re.match(r"^(.+?):L?(\d+)(?:\s*-\s*L?(\d+))?$", s)
    if m:
        st = int(m.group(2))
        en = int(m.group(3)) if m.group(3) else st + 40
        if explicit_mode and eff_default in ("contract", "outline"):
            return {"path": m.group(1).strip(), "mode": "contract", "start": st, "end": en}
        return {"path": m.group(1).strip(), "mode": "lines", "start": st, "end": en}
    return {"path": s, "mode": eff_default}


def format_warm_caller_footer(callers: list[dict[str, Any]] | None, max_bytes: int = 90) -> str:
    """Format a 1-line compact warm caller footer <= 90 B (returns '' when callers is empty/None)."""
    if not callers:
        return ""
    total = len(callers)
    prefix = f"// [callers({total}): "
    suffix = "]"
    budget = max(24, int(max_bytes) - _utf8_len(prefix) - _utf8_len(suffix))
    items: list[str] = []
    used = 0
    for c in callers:
        f_base = os.path.basename(str(c.get("file") or ""))
        ln = int(c.get("line") or 0)
        entry = f"{f_base}:L{ln}" if (f_base and ln > 0) else (f_base or str(c.get("caller") or ""))
        if not entry:
            continue
        sep = ", " if items else ""
        if used + _utf8_len(sep + entry) > budget:
            if not items:
                items.append(ace_common._truncate_utf8_head(entry, budget, prefer_newline=False))
            break
        items.append(entry)
        used += _utf8_len(sep + entry)
    if not items:
        return ""
    return prefix + ", ".join(items) + suffix


def _extract_symbol_slice(
    repo_root: Path,
    rel_path: str,
    symbol: str,
    cache: ContractCache,
    *,
    display_rel: str | None = None,
    graph_engine: Any = None,
    max_header_bytes: int | None = None,
) -> tuple[str, int, int, int]:
    rel = rel_path.replace("\\", "/")
    abs_p = repo_root / rel
    if not abs_p.is_file():
        return f"// [ERROR: file not found: {rel}]", 0, 0, 0
    contract, _ = cache.get_contract(rel)
    total = contract["total_lines"]
    sym_low = symbol.lower()
    sym_dot = sym_low.replace("::", ".")
    matches: list[tuple[int, int, str]] = []
    if contract["lang"] == "glsl" and contract.get("glsl"):
        for fn in contract["glsl"]["functions"]:
            if fn["name"].lower() == sym_low:
                matches.append((fn["start_line"], fn["end_line"], fn["qualname"]))
    else:
        for cls in contract.get("classes") or []:
            cq_dot = cls["qualname"].lower().replace("::", ".")
            if cls["name"].lower() == sym_low or cq_dot == sym_dot:
                matches.append((cls["start_line"], cls["end_line"], cls["qualname"]))
            for m in cls.get("methods") or []:
                mq_dot = m["qualname"].lower().replace("::", ".")
                if m["name"].lower() == sym_low or mq_dot == sym_dot or mq_dot.endswith("." + sym_dot):
                    matches.append((m["start_line"], m["end_line"], m["qualname"]))
    if not matches:
        return (
            f"// [file: {display_rel or rel} ({total}L) | symbol '{symbol}' NOT FOUND; returning L2 contract]\n"
            + format_contract_card(contract, level=2, display_rel=display_rel),
            1,
            total,
            total,
        )
    s_ln, e_ln, matched_qual = matches[0]
    txt = read_with_breadcrumbs(
        repo_root,
        rel,
        s_ln,
        e_ln,
        cache=cache,
        display_rel=display_rel,
        max_header_bytes=max_header_bytes,
    )
    # Warm caller footer (strictly zero cold build!)
    if graph_engine is not None:
        qfn = getattr(graph_engine, "query_callers_if_warm", None)
        if callable(qfn):
            try:
                callers = qfn(repo_root, matched_qual, limit=5)
                if not callers and matched_qual != symbol:
                    callers = qfn(repo_root, symbol, limit=5)
                footer = format_warm_caller_footer(callers, max_bytes=90)
                if footer:
                    txt = txt + "\n" + footer
            except Exception:
                pass
    return txt, s_ln, e_ln, total


def _safe_resolve_under_root(repo_root: Path, raw_path: str) -> tuple[Path | None, str]:
    """Resolve `raw_path` strictly inside `repo_root` (blocks `..` escape outside root)."""
    raw = str(raw_path or "").strip()
    if not raw or "\x00" in raw:
        return None, raw
    root_real = os.path.normcase(os.path.realpath(str(repo_root))).rstrip("\\/")
    cand = Path(raw) if os.path.isabs(raw) else (repo_root / raw)
    try:
        cand_real = os.path.normcase(os.path.realpath(str(cand))).rstrip("\\/")
    except OSError:
        return None, raw
    if not (cand_real == root_real or cand_real.startswith(root_real + os.sep)):
        return None, raw
    rel = _norm_rel(cand, repo_root)
    return cand, rel


def _compute_common_dir_prefix(rels: list[str]) -> str:
    """Factor shared directory prefix (ending with '/') when >= 2 items share >= 1 directory segment."""
    valid_dirs = [r.rsplit("/", 1)[0].split("/") for r in rels if "/" in r]
    if len(valid_dirs) < 2 or len(valid_dirs) != len(rels):
        return ""
    common: list[str] = []
    for parts in zip(*valid_dirs):
        if len(set(parts)) == 1:
            common.append(parts[0])
        else:
            break
    if not common:
        return ""
    prefix = "/".join(common) + "/"
    return prefix if len(prefix) >= 8 else ""


def batch_read(
    root: str | Path,
    items: list[str | dict[str, Any]],
    default_mode: str = "contract",
    max_bytes: int = MAX_BATCH_BYTES,
    *,
    cache: ContractCache | None = None,
    db_path: str | Path | None = None,
    explicit_mode: bool = False,
    graph_engine: Any = None,
) -> dict[str, Any]:
    """Adaptive-budget multi-item batch reader strictly bounded <= min(max_bytes, 9200) B inline (0% spills!).

    Frozen Section 4.3 semantics:
      - `rel:10-80@lines` always selects `lines`.
      - When `explicit_mode=False`: `rel:10-80` selects `lines` (backward-compatible mixed-DSL).
      - When `explicit_mode=True` and `default_mode in ('contract', 'outline')`:
        `rel:start-end` without `@lines` renders a line-scoped AST contract.
      - Shared directory prefix factored into `# BATCH_READ root=... base=.../`.
      - Smart AST overflow downgrade: `lines` items capped to < 15 lines or < 450 B on code files
        automatically downgrade to guard-enriched contract cards instead of dumping raw imports.
      - Optional `graph_engine`: appends <= 90 B warm caller footer on `mode='symbol'` (zero cold build).
    """
    repo_root = Path(root).resolve()
    cap = max(512, min(int(max_bytes or MAX_BATCH_BYTES), MAX_BATCH_BYTES))

    own_cache = False
    use_checkout = False
    if cache is not None:
        eff_cache = cache
    elif db_path is not None:
        eff_cache = ContractCache(repo_root, db_path=db_path)
        own_cache = True
    else:
        eff_cache, own_cache = get_hot_contract_cache(repo_root)
        use_checkout = not own_cache

    cc_cm = (
        ace_common.get_hot_repo_registry().checkout(repo_root, ace_common.SLOT_CONTRACT_CACHE)
        if use_checkout
        else contextlib.nullcontext(eff_cache)
    )

    try:
      with cc_cm as pinned_cc:
        if pinned_cc is not None:
            eff_cache = pinned_cc
        parsed = [parse_batch_item_spec(it, default_mode=default_mode, explicit_mode=explicit_mode) for it in (items or [])]
        resolved_items: list[tuple[dict[str, Any], Path | None, str]] = []
        code_rels: list[str] = []
        for it in parsed:
            abs_p, rel = _safe_resolve_under_root(repo_root, str(it.get("path") or ""))
            resolved_items.append((it, abs_p, rel))
            if abs_p is not None and abs_p.is_file() and abs_p.suffix.lower() in EXT_TO_LANG:
                code_rels.append(rel)

        if code_rels:
            eff_cache.get_batch_contracts(code_rels)

        valid_rels = [rel for (_it, ap, rel) in resolved_items if ap is not None]
        common_base = _compute_common_dir_prefix(valid_rels)
        batch_hdr_cap = MAX_BATCH_HEADER_BYTES if len(resolved_items) >= 2 else None

        def _disp(rel: str) -> str:
            if common_base and rel.startswith(common_base):
                return rel[len(common_base):]
            return rel

        rendered: list[dict[str, Any]] = []
        for idx, (it, abs_p, rel) in enumerate(resolved_items):
            mode = str(it.get("mode") or default_mode).strip().lower()
            d_rel = _disp(rel)
            if abs_p is None:
                txt = f"// [SECURITY_DENY: path escapes root: {it.get('path')}]"
                rendered.append({"idx": idx, "rel": rel, "d_rel": d_rel, "mode": mode, "prio": 1, "tiers": [txt], "total_lines": 0, "is_code": False})
                continue
            if not abs_p.is_file():
                txt = f"// [MISSING: {d_rel}]"
                rendered.append({"idx": idx, "rel": rel, "d_rel": d_rel, "mode": mode, "prio": 1, "tiers": [txt], "total_lines": 0, "is_code": False})
                continue
            is_code = abs_p.suffix.lower() in EXT_TO_LANG
            if mode in ("contract", "outline"):
                line_rng: tuple[int, int] | None = None
                if "start" in it or "end" in it:
                    s_r = max(1, int(it.get("start", 1)))
                    e_r = int(it.get("end", s_r + 60))
                    line_rng = (s_r, max(s_r, e_r))
                if is_code:
                    cdict, card0_full = eff_cache.get_contract(rel)
                    if line_rng is not None or common_base:
                        card0 = format_contract_card(cdict, level=0, line_range=line_rng, display_rel=d_rel)
                    else:
                        card0 = card0_full
                    card1 = format_contract_card(cdict, level=1, line_range=line_rng, display_rel=d_rel)
                    card2 = format_contract_card(cdict, level=2, line_range=line_rng, display_rel=d_rel)
                    rendered.append({
                        "idx": idx, "rel": rel, "d_rel": d_rel, "mode": "contract",
                        "prio": int(it.get("priority", 1)),
                        "tiers": [card0, card1, card2],
                        "total_lines": cdict["total_lines"],
                        "is_code": True,
                        "cdict": cdict,
                    })
                else:
                    raw_lines = abs_p.read_text(encoding="utf-8", errors="replace").splitlines()
                    tl = len(raw_lines)
                    s_r = line_rng[0] if line_rng else 1
                    e_r = min(tl, line_rng[1]) if line_rng else min(tl, 120)
                    full = read_with_breadcrumbs(repo_root, rel, s_r, e_r, cache=eff_cache, display_rel=d_rel, max_header_bytes=batch_hdr_cap)
                    short = read_with_breadcrumbs(repo_root, rel, s_r, min(e_r, s_r + 24), cache=eff_cache, display_rel=d_rel, max_header_bytes=batch_hdr_cap)
                    rendered.append({"idx": idx, "rel": rel, "d_rel": d_rel, "mode": "contract", "prio": 1, "tiers": [full, short], "total_lines": tl, "is_code": False})
            elif mode == "symbol":
                sym = str(it.get("symbol", ""))
                txt, s_ln, e_ln, tl = _extract_symbol_slice(
                    repo_root,
                    rel,
                    sym,
                    eff_cache,
                    display_rel=d_rel,
                    graph_engine=graph_engine,
                    max_header_bytes=batch_hdr_cap,
                )
                rendered.append({
                    "idx": idx, "rel": rel, "d_rel": d_rel, "mode": "symbol",
                    "prio": int(it.get("priority", 3)),
                    "tiers": [txt], "total_lines": tl, "start": s_ln, "end": e_ln,
                    "is_code": is_code,
                })
            else:
                s_ln = int(it.get("start", 1))
                e_ln = int(it.get("end", s_ln + 60))
                txt = read_with_breadcrumbs(
                    repo_root,
                    rel,
                    s_ln,
                    e_ln,
                    cache=eff_cache,
                    display_rel=d_rel,
                    max_header_bytes=batch_hdr_cap,
                )
                cdict_opt = None
                if is_code:
                    try:
                        cdict_opt, _ = eff_cache.get_contract(rel)
                        tl = cdict_opt["total_lines"]
                    except Exception:
                        tl = len(abs_p.read_text(encoding="utf-8", errors="replace").splitlines())
                else:
                    tl = len(abs_p.read_text(encoding="utf-8", errors="replace").splitlines())
                rendered.append({
                    "idx": idx, "rel": rel, "d_rel": d_rel, "mode": "lines",
                    "prio": int(it.get("priority", 2)),
                    "tiers": [txt], "total_lines": tl, "start": s_ln, "end": min(tl, e_ln),
                    "is_code": is_code,
                    "cdict": cdict_opt,
                })

        base_part = f" base={common_base}" if common_base else ""
        header = f"# BATCH_READ root={repo_root.name}{base_part} items={len(rendered)} budget={cap}B\n"
        sep = "\n\n"
        overhead = _utf8_len(header) + _utf8_len(sep) * max(0, len(rendered) - 1)
        avail = max(256, cap - overhead)

        tier_idx = [0] * len(rendered)

        def cur_texts() -> list[str]:
            return [r["tiers"][tier_idx[i]] for i, r in enumerate(rendered)]

        def cur_total_bytes() -> int:
            return sum(_utf8_len(t) for t in cur_texts())

        while cur_total_bytes() > avail:
            best_i = -1
            best_saving = 0
            for i, r in enumerate(rendered):
                ti = tier_idx[i]
                if ti + 1 < len(r["tiers"]):
                    sav = _utf8_len(r["tiers"][ti]) - _utf8_len(r["tiers"][ti + 1])
                    if sav > best_saving:
                        best_saving = sav
                        best_i = i
            if best_i == -1 or best_saving <= 0:
                break
            tier_idx[best_i] += 1

        chosen = cur_texts()
        truncated_flags = [False] * len(rendered)
        downgraded_flags = [False] * len(rendered)
        snapped_flags = [False] * len(rendered)
        if cur_total_bytes() > avail and rendered:
            n = len(rendered)
            min_floor = min(200, avail // max(1, n))
            weights = [r["prio"] for r in rendered]
            raw_lens = [_utf8_len(t) for t in chosen]

            alloc = [0] * n
            remaining = avail
            unresolved = list(range(n))
            while unresolved and remaining > 0:
                w_sum = sum(weights[i] for i in unresolved)
                progressed = False
                next_unres = []
                for i in unresolved:
                    share = max(min_floor, int(remaining * weights[i] / max(1, w_sum)))
                    if raw_lens[i] <= share:
                        alloc[i] = raw_lens[i]
                        remaining -= raw_lens[i]
                        progressed = True
                    else:
                        next_unres.append(i)
                if not progressed:
                    w_sum2 = sum(weights[i] for i in next_unres)
                    for j, i in enumerate(next_unres):
                        if j == len(next_unres) - 1:
                            alloc[i] = max(64, remaining)
                        else:
                            part = max(64, int(remaining * weights[i] / max(1, w_sum2)))
                            alloc[i] = part
                            remaining -= part
                    break
                unresolved = next_unres

            for i, txt in enumerate(chosen):
                b_lim = alloc[i]
                if _utf8_len(txt) <= b_lim:
                    continue
                r = rendered[i]
                lines = txt.splitlines()
                hdr_line = lines[0] if lines else ""
                hdr_b = _utf8_len(hdr_line + "\n") if hdr_line else 0

                if r["mode"] == "lines":
                    s0 = int(r.get("start", 1))
                    e0 = int(r.get("end", r["total_lines"]))
                    numbered: list[tuple[int, str]] = []
                    cur_lno = s0
                    for ln in lines[1:]:
                        m_ln = re.match(r"^\s*(\d+):", ln)
                        if m_ln:
                            cur_lno = int(m_ln.group(1))
                        numbered.append((cur_lno, ln))
                        cur_lno += 1

                    body_lim = b_lim - hdr_b
                    # AST-boundary smart overflow downgrade only when budget is tiny (< 450 B)
                    if r.get("is_code") and r.get("cdict") is not None and (b_lim < 450 or body_lim < 220):
                        dg_footer = f"... [budget-downgraded->contract; read next: {r['rel']}:{s0}-{e0}@lines]"
                        dg_budget = max(80, b_lim - _utf8_len(dg_footer) - 2)
                        cdict = r["cdict"]
                        card_pick = ""
                        for lvl in (0, 1, 2):
                            cand_card = format_contract_card(cdict, level=lvl, line_range=(s0, e0), display_rel=r["d_rel"])
                            if _utf8_len(cand_card) <= dg_budget:
                                card_pick = cand_card
                                break
                            if lvl == 2:
                                card_pick = ace_common._truncate_utf8_head(cand_card, dg_budget, prefer_newline=True)
                        cand = f"{card_pick}\n{dg_footer}"
                        if _utf8_len(cand) > b_lim:
                            cand = ace_common._truncate_utf8_head(cand, max(48, b_lim - 3), prefer_newline=False) + "..."
                        chosen[i] = cand
                        truncated_flags[i] = True
                        downgraded_flags[i] = True
                        continue

                    snap_res = snap_lines_to_ast_boundary(
                        numbered,
                        s0,
                        e0,
                        r["total_lines"],
                        max(64, body_lim),
                        r.get("cdict"),
                        r["rel"],
                    )
                    # If unsnapped and severely starved (< 10 emitted lines on code file), downgrade to contract card
                    emitted_cnt = max(0, snap_res["cut_line"] - s0 + 1) if numbered else 0
                    if (
                        r.get("is_code")
                        and r.get("cdict") is not None
                        and not snap_res["snapped"]
                        and emitted_cnt < 10
                    ):
                        dg_footer = f"... [budget-downgraded->contract; read next: {r['rel']}:{s0}-{e0}@lines]"
                        dg_budget = max(80, b_lim - _utf8_len(dg_footer) - 2)
                        cdict = r["cdict"]
                        card_pick = ""
                        for lvl in (0, 1, 2):
                            cand_card = format_contract_card(cdict, level=lvl, line_range=(s0, e0), display_rel=r["d_rel"])
                            if _utf8_len(cand_card) <= dg_budget:
                                card_pick = cand_card
                                break
                            if lvl == 2:
                                card_pick = ace_common._truncate_utf8_head(cand_card, dg_budget, prefer_newline=True)
                        cand = f"{card_pick}\n{dg_footer}"
                        if _utf8_len(cand) > b_lim:
                            cand = ace_common._truncate_utf8_head(cand, max(48, b_lim - 3), prefer_newline=False) + "..."
                        chosen[i] = cand
                        truncated_flags[i] = True
                        downgraded_flags[i] = True
                        continue

                    cand = f"{hdr_line}\n{snap_res['text']}" if hdr_line else snap_res["text"]
                    if _utf8_len(cand) > b_lim:
                        cand = ace_common._truncate_utf8_head(cand, max(48, b_lim - 3), prefer_newline=False) + "..."
                    chosen[i] = cand
                    truncated_flags[i] = bool(snap_res["truncated"])
                    snapped_flags[i] = bool(snap_res["snapped"])
                    continue

                footer_tpl = f"... [budget-capped {r['d_rel']} ({r['total_lines']}L); read next slice explicitly]"
                foot_b = _utf8_len(footer_tpl) + 1
                kept = [lines[0]] if lines else []
                used = _utf8_len(kept[0] + "\n") if kept else 0
                last_ln_seen = r.get("start", 1)
                for ln in lines[1:]:
                    lb = _utf8_len(ln + "\n")
                    if used + lb + foot_b > b_lim:
                        break
                    kept.append(ln)
                    used += lb
                    m_ln = re.match(r"^\s*(\d+):", ln)
                    if m_ln:
                        last_ln_seen = int(m_ln.group(1))

                truncated_flags[i] = True
                if r["mode"] == "symbol" and r["total_lines"] > 0:
                    footer = f"... [budget-capped at L{last_ln_seen} of {r['total_lines']}L; next: {r['rel']}:{last_ln_seen+1}-{r.get('end', r['total_lines'])}@lines]"
                else:
                    footer = footer_tpl
                kept.append(footer)
                cand = "\n".join(kept)
                if _utf8_len(cand) > b_lim:
                    cand = ace_common._truncate_utf8_head(cand, max(48, b_lim - 3), prefer_newline=False) + "..."
                chosen[i] = cand

        full_text = header + sep.join(chosen)
        if _utf8_len(full_text) > cap:
            full_text = ace_common._truncate_utf8_head(full_text, cap - 4, prefer_newline=True) + "\n..."

        total_b = _utf8_len(full_text)
        return {
            "text": full_text,
            "bytes": total_b,
            "max_bytes": cap,
            "item_count": len(rendered),
            "spilled": False,
            "items_full": sum(1 for i in range(len(rendered)) if tier_idx[i] == 0 and not truncated_flags[i]),
            "items_compacted": sum(1 for i in range(len(rendered)) if tier_idx[i] > 0 and not truncated_flags[i]),
            "items_truncated": sum(1 for f in truncated_flags if f),
            "items_downgraded": sum(1 for f in downgraded_flags if f),
            "items_snapped": sum(1 for f in snapped_flags if f),
            "per_item_meta": [
                {
                    "rel": rendered[i]["rel"],
                    "mode": rendered[i]["mode"],
                    "tier": tier_idx[i],
                    "truncated": truncated_flags[i],
                    "downgraded": downgraded_flags[i],
                    "snapped": snapped_flags[i],
                    "total_lines": rendered[i]["total_lines"],
                }
                for i in range(len(rendered))
            ],
        }
    finally:
        if own_cache:
            eff_cache.close()


def _extract_safe_regex_anchor(pattern: str) -> str | None:
    """Safe regex literal anchor extractor delegating to ace_fts._extract_regex_anchor when available."""
    try:
        import ace_fts
        fn = getattr(ace_fts, "_extract_regex_anchor", None)
        if callable(fn):
            return fn(pattern)
    except Exception:
        pass
    # Conservative pure-Python fallback: never split across alternation `|` or optional quantifiers `?`/`*`
    if any(tok in pattern for tok in ("|", "(?", "\\b")):
        return None
    clean = re.sub(r"\\.", " ", pattern)
    lits = re.findall(r"[A-Za-z0-9_]{3,}(?![?*+{])", clean)
    return max(lits, key=len) if lits else None


class FastTrigramGrepIndex:
    """Thin backward-compatible shim over unified `AceFtsEngine` (ZERO duplicate `batch_fts_*.db`!)."""

    def __init__(self, repo_root: str | Path, db_path: str | Path | None = None, *, fts_engine: Any = None):
        self.repo_root = Path(repo_root).resolve()
        self.db_path = Path(db_path) if db_path is not None else default_batch_fts_db_path(self.repo_root)
        self._fts_engine = fts_engine
        self._own_con: sqlite3.Connection | None = None

    def _get_engine(self) -> Any:
        if self._fts_engine is not None:
            return self._fts_engine
        import ace_fts
        cdir = _current_cache_dir()
        self._fts_engine = ace_fts.AceFtsEngine(str(cdir), str(cdir / "ace_state.db"))
        return self._fts_engine

    def close(self) -> None:
        if self._own_con is not None:
            try:
                self._own_con.close()
            except Exception:
                pass
            self._own_con = None

    def search_one(
        self,
        query: str,
        *,
        is_regex: bool = False,
        glob_pat: str | None = None,
        limit: int = 80,
        include_comment_flag: bool = False,
    ) -> tuple[int, list[Any]]:
        q_s = str(query or "")
        if not q_s:
            return 0, []
        eng = self._get_engine()
        con, _stats = eng.sync(str(self.repo_root))
        try:
            return _search_unified_fts_con(
                con,
                self.repo_root,
                q_s,
                is_regex=is_regex,
                glob_pat=glob_pat,
                limit=limit,
                include_comment_flag=include_comment_flag,
            )
        finally:
            try:
                con.close()
            except Exception:
                pass


def _search_unified_fts_con(
    con: sqlite3.Connection,
    repo_root: Path,
    query: str,
    *,
    is_regex: bool = False,
    glob_pat: str | None = None,
    limit: int = 80,
    include_comment_flag: bool = True,
) -> tuple[int, list[Any]]:
    """Query AceFtsEngine's unified `files_fts` table directly (reads content straight from SQLite!)."""
    q_s = str(query or "")
    if not q_s:
        return 0, []
    root_norm = ace_common.norm_path_key(str(repo_root))

    if not is_regex and len(q_s) >= 3:
        escaped = q_s.replace('"', '""')
        rows = con.execute(
            "SELECT path, content FROM files_fts WHERE content MATCH ?",
            (f'"{escaped}"',),
        ).fetchall()
    else:
        anchor = _extract_safe_regex_anchor(q_s) if is_regex else None
        if anchor and len(anchor) >= 3:
            escaped = anchor.replace('"', '""')
            rows = con.execute(
                "SELECT path, content FROM files_fts WHERE content MATCH ?",
                (f'"{escaped}"',),
            ).fetchall()
        else:
            rows = con.execute("SELECT path, content FROM files_fts").fetchall()

    rx = re.compile(q_s) if is_regex else None
    candidates: list[tuple[str, str]] = []
    for raw_p, content in rows:
        p_str = str(raw_p or "")
        if os.path.isabs(p_str):
            rel = _norm_rel(p_str, repo_root)
        else:
            rel = p_str.replace("\\", "/")
        if glob_pat:
            gl = glob_pat.lower()
            if not (fnmatch.fnmatch(rel.lower(), gl) or fnmatch.fnmatch(os.path.basename(rel).lower(), gl)):
                continue
        candidates.append((rel, str(content or "")))

    candidates.sort(key=lambda x: x[0])
    hits: list[Any] = []
    total = 0
    for rel, txt in candidates:
        file_lines = txt.splitlines()
        blk_flags = ace_common.compute_block_comment_entry_flags(file_lines, rel) if (include_comment_flag and "/*" in txt) else None
        for idx, ln in enumerate(file_lines, 1):
            if rx is not None:
                m = rx.search(ln)
                if not m:
                    continue
                first_pos = m.start()
            else:
                first_pos = ln.find(q_s)
                if first_pos < 0:
                    continue
            total += 1
            if len(hits) < limit:
                if include_comment_flag:
                    in_blk = blk_flags[idx - 1] if blk_flags is not None else False
                    if in_blk or "/*" in ln:
                        if rx is not None:
                            starts = [mm.start() for mm in rx.finditer(ln)]
                        else:
                            starts = []
                            pos_cur = first_pos
                            step = max(1, len(q_s))
                            while pos_cur >= 0:
                                starts.append(pos_cur)
                                pos_cur = ln.find(q_s, pos_cur + step)
                    else:
                        starts = [first_pos]
                    is_cmt = ace_common.is_comment_grep_match(
                        ln,
                        first_pos,
                        rel,
                        in_block_comment=in_blk,
                        all_match_starts=starts,
                    )
                    hits.append((rel, idx, ln.strip()[:120], is_cmt))
                else:
                    hits.append((rel, idx, ln.strip()[:120]))
    return total, hits


def batch_grep(
    root: str | Path,
    queries: list[str | dict[str, Any]],
    max_bytes: int = MAX_BATCH_BYTES,
    *,
    glob_pat: str | None = None,
    regex: bool = False,
    limit: int = 80,
    contract_cache: ContractCache | None = None,
    fts_engine: Any = None,
    fts: FastTrigramGrepIndex | None = None,
    cache: ContractCache | None = None,
    fts_db_path: str | Path | None = None,
    contracts_db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Unified FTS5 multi-query batch grep strictly <= min(max_bytes, 9200) B inline (0 duplicate batch_fts_*.db!).

    Delegates directly to `AceFtsEngine.search_batch(...)` per Frozen Section 4.2 when available,
    falling back seamlessly to unified `AceFtsEngine.sync()` on the single `fts_<rid>.db`.
    """
    repo_root = Path(root).resolve()
    cap = max(512, min(int(max_bytes or MAX_BATCH_BYTES), MAX_BATCH_BYTES))

    # Resolve hot or scoped ContractCache so [Class.method(Ls-Le)] tags are ALWAYS live!
    eff_cache = contract_cache if contract_cache is not None else cache
    own_cache = False
    use_checkout = False
    if eff_cache is None:
        if contracts_db_path is not None:
            eff_cache = ContractCache(repo_root, db_path=contracts_db_path)
            own_cache = True
        else:
            eff_cache, own_cache = get_hot_contract_cache(repo_root)
            use_checkout = not own_cache

    eff_engine = fts_engine
    if eff_engine is None and fts is not None:
        eff_engine = getattr(fts, "_fts_engine", None)
    if eff_engine is None:
        import ace_fts
        cdir = _current_cache_dir()
        if not ace_common.is_ephemeral_repo_path(repo_root):
            reg = ace_common.get_hot_repo_registry()
            eff_engine = reg.get_or_create(
                repo_root,
                ace_common.SLOT_FTS_ENGINE,
                lambda: ace_fts.AceFtsEngine(str(cdir), str(cdir / "ace_state.db")),
            )
        else:
            eff_engine = ace_fts.AceFtsEngine(str(cdir), str(cdir / "ace_state.db"))

    cc_cm = (
        ace_common.get_hot_repo_registry().checkout(repo_root, ace_common.SLOT_CONTRACT_CACHE)
        if use_checkout
        else contextlib.nullcontext(eff_cache)
    )

    try:
      with cc_cm as pinned_cc:
        if pinned_cc is not None:
            eff_cache = pinned_cc
        parsed_q: list[dict[str, Any]] = []
        for q in (queries or []):
            if isinstance(q, str):
                parsed_q.append({"query": q, "regex": bool(regex), "glob": glob_pat, "limit": int(limit)})
            elif isinstance(q, dict):
                parsed_q.append({
                    "query": str(q.get("query") or q.get("q") or ""),
                    "regex": bool(q.get("regex", regex)),
                    "glob": q.get("glob") if q.get("glob") is not None else glob_pat,
                    "limit": int(q.get("limit", limit)),
                })

        # Frozen Section 4.2 fast-path: delegate directly to AceFtsEngine.search_batch()
        sb_fn = getattr(eff_engine, "search_batch", None)
        uniform_opts = (
            bool(parsed_q)
            and all(pq["regex"] == bool(regex) and pq["glob"] == glob_pat for pq in parsed_q)
        )
        if callable(sb_fn) and uniform_opts:
            res = sb_fn(
                repo_root,
                [pq["query"] for pq in parsed_q],
                regex=bool(regex),
                glob=glob_pat,
                max_bytes=cap,
                max_hits_per_query=min(25, max(1, int(limit or 25))),
                contract_cache=eff_cache,
            )
            if isinstance(res, dict):
                res.setdefault("max_bytes", cap)
                res.setdefault("spilled", False)
                return res

        # Unified single-DB execution over AceFtsEngine's `fts_<rid>.db` (NEVER creates batch_fts_*.db)
        header = f"# BATCH_GREP root={repo_root.name} queries={len(parsed_q)} budget={cap}B\n"
        per_q_raw: list[tuple[str, int, list[tuple[str, int, str, bool]]]] = []
        hit_code_rels: set[str] = set()
        total_hits_all = 0
        con, _stats = eff_engine.sync(str(repo_root))
        try:
            for pq in parsed_q:
                tot, hits = _search_unified_fts_con(
                    con,
                    repo_root,
                    pq["query"],
                    is_regex=pq["regex"],
                    glob_pat=pq["glob"],
                    limit=min(25, max(1, pq["limit"])),
                    include_comment_flag=True,
                )
                total_hits_all += tot
                per_q_raw.append((pq["query"], tot, hits))
                for h in hits:
                    rel = h[0]
                    if Path(rel).suffix.lower() in EXT_TO_LANG:
                        hit_code_rels.add(rel)
        finally:
            try:
                con.close()
            except Exception:
                pass

        # Warm enclosing-symbol contracts for hit files
        if eff_cache is not None and hit_code_rels:
            eff_cache.get_batch_contracts(sorted(hit_code_rels))

        def _fmt_hit(rel: str, ln_no: int, snip: str, is_cmt: bool) -> str:
            enc = ""
            if eff_cache is not None:
                cd = eff_cache.get_cached_contract_mem(rel)
                if cd is not None:
                    es, _, _ = find_enclosing_symbols(cd, ln_no, ln_no)
                    if es and es[0] != "<top-level>":
                        enc = f" [{es[0]}]"
            cmt = " [comment]" if is_cmt else ""
            return f"  {rel}:L{ln_no}{enc}{cmt}: {snip}"

        avail = max(256, cap - _utf8_len(header) - 16 * max(1, len(parsed_q)))
        per_q_cap = max(220, avail // max(1, len(parsed_q)))

        built_full: list[str] = []
        for q_str, tot, hits in per_q_raw:
            files_cnt = len({h[0] for h in hits})
            lines = [f"## Q[{q_str}] total={tot} hits_shown={len(hits)} files={files_cnt}"]
            for rel, ln_no, snip, is_cmt in hits:
                lines.append(_fmt_hit(rel, ln_no, snip, is_cmt))
            built_full.append("\n".join(lines))

        sections: list[str] = []
        truncated_any = False
        omitted_files: dict[str, list[tuple[str, int]]] = {}
        if sum(_utf8_len(s) for s in built_full) <= avail:
            sections = built_full
        else:
            truncated_any = True
            rem = avail
            small_idx: set[int] = set()
            for i, s in enumerate(built_full):
                sb = _utf8_len(s)
                if sb <= per_q_cap:
                    small_idx.add(i)
                    rem -= sb
            big_cnt = max(1, len(built_full) - len(small_idx))
            big_cap = max(240, rem // big_cnt)
            for i, (q_str, tot, hits) in enumerate(per_q_raw):
                if i in small_idx:
                    sections.append(built_full[i])
                    continue
                out_lines = [f"## Q[{q_str}] total={tot} files={len({h[0] for h in hits})}"]
                used = _utf8_len(out_lines[0] + "\n")
                reserve_rollup = min(180, max(72, big_cap // 3))
                shown = 0
                omitted_counts: collections.Counter[str] = collections.Counter()
                for rel, ln_no, snip, is_cmt in hits:
                    ln_s = _fmt_hit(rel, ln_no, snip, is_cmt)
                    lb = _utf8_len(ln_s + "\n")
                    if used + lb + reserve_rollup > big_cap:
                        omitted_counts[os.path.basename(rel)] += 1
                        continue
                    out_lines.append(ln_s)
                    used += lb
                    shown += 1
                if shown < tot:
                    om_list = omitted_counts.most_common(6)
                    omitted_files[q_str] = om_list
                    if om_list:
                        om_str = ", ".join(f"{fn}({cnt})" for fn, cnt in om_list)
                        rollup = f"  [+{tot - shown} hits in {len(omitted_counts)} more files: {om_str}]"
                    else:
                        rollup = f"  [+{tot - shown} more matches; narrow via glob/path]"
                    out_lines.append(ace_common._truncate_utf8_head(rollup, reserve_rollup, prefer_newline=False))
                sections.append("\n".join(out_lines))

        text = header + "\n".join(sections)
        if _utf8_len(text) > cap:
            text = ace_common._truncate_utf8_head(text, cap - 4, prefer_newline=True) + "\n..."
            truncated_any = True
        tb = _utf8_len(text)
        return {
            "text": text,
            "bytes": tb,
            "max_bytes": cap,
            "query_count": len(parsed_q),
            "total_hits": total_hits_all,
            "truncated": truncated_any,
            "omitted_files": omitted_files,
            "spilled": False,
        }
    finally:
        if own_cache and eff_cache is not None:
            eff_cache.close()


# =============================================================================
# Component 3: AST-Exact Cross-Ecosystem Manifest & Transitive GLSL #include DAG
# =============================================================================

def _scan_java_mixins_fallback(raw: bytes, rel: str) -> list[dict[str, Any]]:
    """Comment-stripped lexical @Mixin + nested-$Inner class scanner when tree_sitter is unavailable (113/113 parity)."""
    txt = _strip_c_comments_preserve_lines(raw.decode("utf-8", errors="replace"))
    pkg_m = re.search(r"^\s*package\s+([A-Za-z_][\w.]*)\s*;", txt, re.MULTILINE)
    pkg = pkg_m.group(1).strip() if pkg_m else ""

    results: list[dict[str, Any]] = []
    class_stack: list[tuple[str, int]] = []
    depth = 0
    line = 1
    i = 0
    n = len(txt)

    pending_mixin_line: int | None = None
    pending_mixin_targets: list[str] = []
    awaiting_class_brace: str | None = None
    prev_non_ws = ""

    while i < n:
        ch = txt[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r\f":
            i += 1
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                c2 = txt[i]
                if c2 == "\n":
                    line += 1
                if c2 == "\\" and i + 1 < n:
                    if txt[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                i += 1
                if c2 == q:
                    break
            prev_non_ws = q
            continue
        if ch == "{":
            depth += 1
            if awaiting_class_brace is not None:
                class_stack.append((awaiting_class_brace, depth))
                awaiting_class_brace = None
            else:
                pending_mixin_line = None
                pending_mixin_targets = []
            prev_non_ws = "{"
            i += 1
            continue
        if ch == "}":
            while class_stack and class_stack[-1][1] >= depth:
                class_stack.pop()
            depth = max(0, depth - 1)
            pending_mixin_line = None
            pending_mixin_targets = []
            awaiting_class_brace = None
            prev_non_ws = "}"
            i += 1
            continue
        if ch == ";":
            pending_mixin_line = None
            pending_mixin_targets = []
            awaiting_class_brace = None
            prev_non_ws = ";"
            i += 1
            continue
        if ch == "@":
            m_ann = re.match(r"@([A-Za-z_][\w.]*)", txt[i:])
            if m_ann:
                ann_name = m_ann.group(1)
                ann_start = i
                ann_start_line = line
                j = i + m_ann.end()
                k = j
                nl_add = 0
                while k < n and txt[k] in " \t\r\n":
                    if txt[k] == "\n":
                        nl_add += 1
                    k += 1
                if k < n and txt[k] == "(":
                    pdepth = 0
                    line += nl_add
                    j = k
                    while j < n:
                        cj = txt[j]
                        if cj == "\n":
                            line += 1
                        elif cj in ('"', "'"):
                            q = cj
                            j += 1
                            while j < n:
                                c2 = txt[j]
                                if c2 == "\n":
                                    line += 1
                                if c2 == "\\" and j + 1 < n:
                                    if txt[j + 1] == "\n":
                                        line += 1
                                    j += 2
                                    continue
                                j += 1
                                if c2 == q:
                                    break
                            continue
                        elif cj == "(":
                            pdepth += 1
                        elif cj == ")":
                            pdepth -= 1
                            if pdepth == 0:
                                j += 1
                                break
                        j += 1
                atxt = txt[ann_start:j]
                if ann_name == "Mixin" or ann_name.endswith(".Mixin"):
                    pending_mixin_line = ann_start_line
                    tgts = re.findall(r"([A-Za-z_][\w.$]*)\.class", atxt)
                    tgts.extend(re.findall(r'"([^"]+)"', atxt))
                    pending_mixin_targets = tgts
                prev_non_ws = ")"
                i = j
                continue
        if ch.isalpha() or ch == "_":
            m_id = re.match(r"[A-Za-z_]\w*", txt[i:])
            if m_id:
                word = m_id.group(0)
                i += len(word)
                if word in ("class", "interface") and prev_non_ws != ".":
                    if depth == len(class_stack):
                        k = i
                        nl_add = 0
                        while k < n and txt[k] in " \t\r\n":
                            if txt[k] == "\n":
                                nl_add += 1
                            k += 1
                        m_nm = re.match(r"[A-Za-z_]\w*", txt[k:])
                        if m_nm:
                            nm = m_nm.group(0)
                            line += nl_add
                            i = k + len(nm)
                            outer = "$".join(c_nm for c_nm, _ in class_stack)
                            qn = f"{outer}${nm}" if outer else nm
                            if pending_mixin_line is not None:
                                fq = f"{pkg}.{qn}" if pkg else qn
                                results.append({
                                    "fqn": fq,
                                    "rel_path": rel,
                                    "line": pending_mixin_line,
                                    "targets": list(pending_mixin_targets),
                                })
                                pending_mixin_line = None
                                pending_mixin_targets = []
                            awaiting_class_brace = nm
                            prev_non_ws = nm
                            continue
                prev_non_ws = word
                continue
        prev_non_ws = ch
        i += 1
    return results


_OTHER_MIXIN_HOOK_ANNS: tuple[str, ...] = (
    "ModifyArg",
    "ModifyArgs",
    "ModifyVariable",
    "ModifyConstant",
    "ModifyExpressionValue",
    "WrapOperation",
    "WrapWithCondition",
    "Accessor",
    "Invoker",
)


def _extract_mixin_hook_entry(
    cls_dict: dict[str, Any],
    rel_path: str,
    targets: list[str],
) -> dict[str, Any]:
    """Build exact per-mixin AST hook counts from a ContractCache class dict.

    Strictly separates Mixin `@Overwrite` from Java `@Override` and splits `@Shadow`
    into `Shadow_fields` and `Shadow_methods`.
    """
    ann_c = cls_dict.get("ann_counts") or {}
    sh = ann_c.get("Shadow") or {}
    shadow_f = int(sh.get("fields", 0))
    shadow_m = int(sh.get("methods", 0))
    overwrite = int((ann_c.get("Overwrite") or {}).get("total", 0))
    inject = int((ann_c.get("Inject") or {}).get("total", 0))
    redirect = int((ann_c.get("Redirect") or {}).get("total", 0))
    override = int((ann_c.get("Override") or {}).get("total", 0))
    accessor = int((ann_c.get("Accessor") or {}).get("total", 0))
    invoker = int((ann_c.get("Invoker") or {}).get("total", 0))
    unique = int((ann_c.get("Unique") or {}).get("total", 0))
    other_hooks = sum(int((ann_c.get(a) or {}).get("total", 0)) for a in _OTHER_MIXIN_HOOK_ANNS)
    total_hooks = overwrite + inject + redirect + other_hooks

    methods_map: dict[str, list[str]] = {}
    for m in cls_dict.get("methods") or []:
        mname = str(m.get("name") or "")
        if not mname:
            continue
        anns = [str(a) for a in (m.get("ann_names") or []) if a]
        if mname not in methods_map:
            methods_map[mname] = list(dict.fromkeys(anns))
        else:
            existing = methods_map[mname]
            for a in anns:
                if a not in existing:
                    existing.append(a)

    return {
        "rel_path": rel_path,
        "targets": list(targets),
        "Shadow_fields": shadow_f,
        "Shadow_methods": shadow_m,
        "Overwrite": overwrite,
        "Inject": inject,
        "Redirect": redirect,
        "Override": override,
        "Accessor": accessor,
        "Invoker": invoker,
        "Unique": unique,
        "other_hooks": other_hooks,
        "total_hooks": total_hooks,
        "methods": methods_map,
    }


def scan_java_mixins(
    java_files: list[Path] | list[tuple[str, Path]],
    repo_root: Path,
    *,
    cache: ContractCache | None = None,
) -> list[dict[str, Any]]:
    """Find EVERY @Mixin class on disk (top-level AND nested $Inner) via Tree-sitter Java AST,
    with clean comment-stripped lexical fallback when tree_sitter is unavailable.
    When `cache` is provided, enriches each entry with exact AST hook summary counts.
    """
    parser = ace_common.get_ts_parser("java")
    results: list[dict[str, Any]] = []
    for item in java_files:
        if isinstance(item, tuple):
            rel = str(item[0]).replace("\\", "/")
            jf = Path(item[1])
        else:
            jf = Path(item)
            rel = _norm_rel(jf, repo_root)
        try:
            raw = jf.read_bytes()
        except OSError:
            continue
        if b"@Mixin" not in raw:
            continue
        if parser is None:
            results.extend(_scan_java_mixins_fallback(raw, rel))
            continue
        tree = parser.parse(raw)
        root = tree.root_node
        pkg = ""
        for ch in root.children:
            if ch.type == "package_declaration":
                pkg = _node_text(raw, ch).replace("package", "").replace(";", "").strip()
                break

        def _visit(nd: Any, outer: str = "") -> None:
            if nd.type in ("class_declaration", "interface_declaration"):
                nm_nd = nd.child_by_field_name("name")
                nm = _node_text(raw, nm_nd) if nm_nd else ""
                qn = f"{outer}${nm}" if outer else nm
                for ch in nd.children:
                    if ch.type == "modifiers":
                        for mc in ch.children:
                            if mc.type in ("annotation", "marker_annotation"):
                                atxt = _node_text(raw, mc)
                                if re.match(r"^@Mixin\b", atxt.strip()):
                                    fq = f"{pkg}.{qn}" if pkg else qn
                                    targets = re.findall(r"([A-Za-z_][\w.$]*)\.class", atxt)
                                    targets.extend(re.findall(r'"([^"]+)"', atxt))
                                    results.append({
                                        "fqn": fq,
                                        "rel_path": rel,
                                        "line": nd.start_point[0] + 1,
                                        "targets": targets,
                                    })
                body = nd.child_by_field_name("body")
                if body is not None:
                    for ch in body.children:
                        _visit(ch, qn)
            else:
                for ch in nd.children:
                    _visit(ch, outer)

        _visit(root)

    if cache is not None and results:
        mixin_rels = sorted({r["rel_path"] for r in results})
        batch = cache.get_batch_contracts(mixin_rels)
        for item in results:
            pair = batch.get(item["rel_path"])
            if not pair:
                continue
            cd = pair[0]
            fq_dot = item["fqn"].replace("$", ".")
            simple = item["fqn"].split(".")[-1].split("$")[-1]
            cls_match = None
            for cls in cd.get("classes") or []:
                cfq = str(cls.get("fqcn") or "").replace("$", ".")
                if cfq == fq_dot:
                    cls_match = cls
                    break
            if cls_match is None:
                for cls in cd.get("classes") or []:
                    if cls.get("name") == simple and cls.get("mixin_badge"):
                        cls_match = cls
                        break
            if cls_match is not None:
                item["hooks"] = _extract_mixin_hook_entry(cls_match, item["rel_path"], item.get("targets") or [])
    return results


def _resolve_java_str_expr(expr_txt: str, str_consts: dict[str, str], param_name: str = "") -> tuple[str, bool]:
    """Resolve simple Java string/constant concatenation expressions.

    Returns `(prefix_str, uses_param)`. Handles `"foo." + k`, `CONST + k`, `"a." + "b." + k`.
    """
    parts = [p.strip() for p in re.split(r"\+", expr_txt.strip()) if p.strip()]
    if not parts:
        return "", False
    out_segs: list[str] = []
    uses_param = False
    for p in parts:
        if param_name and p == param_name:
            uses_param = True
            continue
        m_lit = re.match(r'^"([^"\r\n]*)"$', p)
        if m_lit:
            out_segs.append(m_lit.group(1))
        elif p in str_consts:
            out_segs.append(str_consts[p])
        else:
            # Unresolved dynamic piece
            if not uses_param:
                return "", False
    return "".join(out_segs), uses_param


def _parse_mixin_plugin(plugin_path: Path, repo_root: Path) -> dict[str, Any]:
    """Generic AST-driven Java `IMixinConfigPlugin` parser (Tree-sitter primary + regex fallback).

    Zero hardcoded property prefixes, zero hardcoded helper names, zero hardcoded config classes.
    Extracts exact `System.getProperty`/`Boolean.getBoolean`/`Integer.getInteger` prefixes & keys
    from helper method bodies, `shouldApplyMixin`/`getMixins`/`onLoad` guard branches, mod-ID tables,
    referenced config files, and explicit exemption lists.
    """
    raw = plugin_path.read_bytes()
    txt = raw.decode("utf-8", errors="replace")
    clean_txt = _strip_c_comments_preserve_lines(txt)
    plines = txt.splitlines()
    rel = _norm_rel(plugin_path, repo_root)

    class_name = plugin_path.stem
    str_consts: dict[str, str] = {}
    helper_prefixes: dict[str, tuple[str, str]] = {}  # method_name -> (prop_prefix, trigger_val)
    direct_sysprops: list[str] = []
    seen_sysprops: set[str] = set()
    families: dict[str, list[str]] = {}
    guard_methods: list[str] = []
    method_bodies: dict[str, str] = {}

    def _add_sysprop(key: str, default_val: str = "") -> None:
        k = key.strip()
        if not k or k in seen_sysprops or k in ("os.name", "java.version", "user.home", "user.dir"):
            return
        seen_sysprops.add(k)
        direct_sysprops.append(f"-D{k}={default_val}" if default_val else f"-D{k}")

    def _inspect_helper_body(mname: str, param_names: list[str], body_txt: str) -> None:
        # Look for System.getProperty(...) / Boolean.getBoolean(...) / Integer.getInteger(...)
        for m_call in re.finditer(
            r"""(System\.getProperty|Boolean\.getBoolean|Integer\.getInteger|Long\.getLong)\s*\(([^()]{1,180})\)""",
            body_txt,
        ):
            api = m_call.group(1)
            arg0 = m_call.group(2).split(",", 1)[0].strip()
            # Direct string literal key
            m_lit = re.match(r'^"([^"\r\n]{2,80})"$', arg0)
            if m_lit:
                _add_sysprop(m_lit.group(1))
                continue
            # Dynamic concatenation with a String parameter -> helper prefix!
            for pname in param_names:
                pref, uses_p = _resolve_java_str_expr(arg0, str_consts, pname)
                if uses_p and pref:
                    # Infer expected trigger value from helper body comparison
                    trig = ""
                    if re.search(r'"false"\s*\.equals(?:IgnoreCase)?\s*\(', body_txt) or re.search(r'\.equals(?:IgnoreCase)?\s*\(\s*"false"\s*\)', body_txt):
                        trig = "false"
                    elif api == "Boolean.getBoolean" or re.search(r'"true"\s*\.equals(?:IgnoreCase)?\s*\(', body_txt) or re.search(r'\.equals(?:IgnoreCase)?\s*\(\s*"true"\s*\)', body_txt):
                        trig = "true"
                    helper_prefixes[mname] = (pref, trig)
                    break

    parser = ace_common.get_ts_parser("java")
    if parser is not None:
        try:
            tree = parser.parse(raw)
            root = tree.root_node
            stack = [root]
            while stack:
                nd = stack.pop()
                t = nd.type
                if t == "class_declaration":
                    nm_nd = nd.child_by_field_name("name")
                    if nm_nd is not None and class_name == plugin_path.stem:
                        class_name = _node_text(raw, nm_nd)
                elif t == "field_declaration":
                    ft_nd = nd.child_by_field_name("type")
                    ft_txt = _compact_ws(_node_text(raw, ft_nd)) if ft_nd is not None else ""
                    for dec in [c for c in nd.children if c.type == "variable_declarator"]:
                        dn = dec.child_by_field_name("name")
                        dv = dec.child_by_field_name("value")
                        if dn is None or dv is None:
                            continue
                        fname = _node_text(raw, dn)
                        vtxt = _node_text(raw, dv).strip()
                        if ft_txt == "String":
                            m_s = re.match(r'^"([^"\r\n]*)"$', vtxt)
                            if m_s:
                                str_consts[fname] = m_s.group(1)
                        elif "String[][]" in ft_txt:
                            ids = re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\}', vtxt)
                            if ids:
                                families[fname] = [f"{a}({b})" for a, b in ids]
                        elif "String[]" in ft_txt or "Set<" in ft_txt or "List<" in ft_txt:
                            lits = re.findall(r'"([A-Za-z0-9_.-]{2,48})"', vtxt)
                            if lits and any(k in fname.lower() for k in ("mod", "compat", "family", "conflict", "disable", "shader")):
                                families[fname] = lits[:16]
                elif t == "method_declaration":
                    mn = nd.child_by_field_name("name")
                    mp = nd.child_by_field_name("parameters")
                    mb = nd.child_by_field_name("body")
                    if mn is not None and mb is not None:
                        mname = _node_text(raw, mn)
                        btxt = _strip_c_comments_preserve_lines(_node_text(raw, mb))
                        method_bodies[mname] = btxt
                        if mname in ("shouldApplyMixin", "getMixins", "onLoad", "acceptTargets", "preApply", "postApply"):
                            guard_methods.append(mname)
                        pnames: list[str] = []
                        if mp is not None:
                            for pch in mp.children:
                                if pch.type == "formal_parameter":
                                    p_n = pch.child_by_field_name("name")
                                    if p_n is not None:
                                        pnames.append(_node_text(raw, p_n))
                        _inspect_helper_body(mname, pnames, btxt)
                for ch in reversed(nd.children):
                    if ch.is_named:
                        stack.append(ch)
        except Exception:
            pass

    # Fallback / supplement regex scans (guarantees parity when tree_sitter=None)
    for m_sc in re.finditer(r'\bstatic\s+final\s+String\s+([A-Za-z_]\w*)\s*=\s*"([^"\r\n]*)"\s*;', clean_txt):
        str_consts.setdefault(m_sc.group(1), m_sc.group(2))
    for m_fam in re.finditer(r"String\[\]\[\]\s+(\w+)\s*=\s*\{([^;]+)\}", clean_txt):
        fname = m_fam.group(1)
        if fname not in families:
            ids = re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\}', m_fam.group(2))
            if ids:
                families[fname] = [f"{a}({b})" for a, b in ids]
    if not method_bodies:
        clean_lines = clean_txt.splitlines()
        m_sig_re = re.compile(r"(?:public|protected|private|static|final|\s)+\s+[A-Za-z0-9_<>\[\]]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{")
        for idx_l, cln in enumerate(clean_lines):
            mm = m_sig_re.search(cln)
            if not mm:
                continue
            mname = mm.group(1)
            if mname in ("if", "for", "while", "switch", "catch", "synchronized"):
                continue
            end_l = _find_brace_end_lines(clean_lines, idx_l)
            btxt = "\n".join(clean_lines[idx_l:end_l])
            method_bodies[mname] = btxt
            if mname in ("shouldApplyMixin", "getMixins", "onLoad", "acceptTargets", "preApply", "postApply") and mname not in guard_methods:
                guard_methods.append(mname)
            pnames = [seg.strip().split()[-1] for seg in mm.group(2).split(",") if seg.strip()]
            _inspect_helper_body(mname, pnames, btxt)

    # Also capture any direct System.getProperty / Boolean.getBoolean literals across the whole plugin
    for m_sp in re.finditer(
        r'(?:System\.getProperty|Boolean\.getBoolean|Integer\.getInteger)\s*\(\s*"([^"\r\n]{2,80})"(?:\s*,\s*"([^"\r\n]{0,20})")?\s*\)',
        clean_txt,
    ):
        _add_sysprop(m_sp.group(1), m_sp.group(2) or "")

    # Extract conditional mixin guard rules generically from shouldApplyMixin / getMixins / plugin text
    cond_rules: list[dict[str, Any]] = []
    seen_rules: set[tuple[tuple[str, ...], str, str]] = set()
    scan_text = method_bodies.get("shouldApplyMixin") or clean_txt
    scan_lines = scan_text.splitlines()
    helper_names_pat = "|".join(re.escape(h) for h in sorted(helper_prefixes.keys(), key=len, reverse=True)) if helper_prefixes else ""

    for i, ln in enumerate(scan_lines):
        # Match mixin name tests: `.equals("Foo")`, `.endsWith("Foo")`, `case "Foo":`
        if ".equals(" in ln or ".endsWith(" in ln or "case " in ln:
            # Exclude negated exemptions like `!simple.equals("Foo")`
            clean_mnames: list[str] = []
            for m_eq in re.finditer(r'(!?)\s*\b[A-Za-z_]\w*\.(?:equals|endsWith)\s*\(\s*"([^"]+)"\s*\)', ln):
                if m_eq.group(1) != "!":
                    clean_mnames.append(m_eq.group(2))
            for m_cs in re.finditer(r'\bcase\s+"([^"]+)"\s*:', ln):
                clean_mnames.append(m_cs.group(1))
            mnames = list(dict.fromkeys(clean_mnames))
            if not mnames:
                continue

            window = "\n".join(scan_lines[i : min(len(scan_lines), i + 6)])
            first_nl = window.find("\n")
            if first_nl > 0:
                next_branch = window.find("else if", first_nl + 1)
                if next_branch > 0:
                    window = window[:next_branch]

            sys_prop_str = ""
            if helper_names_pat:
                m_h = re.search(rf'\b({helper_names_pat})\s*\(\s*"([^"\r\n]+)"\s*\)', window)
                if m_h:
                    pref, trig = helper_prefixes[m_h.group(1)]
                    arg_k = m_h.group(2)
                    sys_prop_str = f"-D{pref}{arg_k}={trig}" if trig else f"-D{pref}{arg_k}"
            if not sys_prop_str:
                m_direct = re.search(
                    r'(?:System\.getProperty|Boolean\.getBoolean)\s*\(\s*"([^"\r\n]{2,80})"',
                    window,
                )
                if m_direct:
                    sys_prop_str = f"-D{m_direct.group(1)}"

            mod_fam = ""
            m_fam_ref = re.search(r'\b(?:firstPresent|isAnyModLoaded|hasAnyMod|isLoaded)\s*\(\s*(\w+)\s*\)', window)
            if m_fam_ref:
                mod_fam = m_fam_ref.group(1)
            else:
                m_mod_id = re.search(r'\b(?:isModLoaded|getModFileById|isLoaded)\s*\(\s*"([^"]+)"\s*\)', window)
                if m_mod_id:
                    mod_fam = m_mod_id.group(1)

            if sys_prop_str or mod_fam:
                rk = (tuple(mnames), sys_prop_str, mod_fam)
                if rk not in seen_rules:
                    seen_rules.add(rk)
                    cond_rules.append({
                        "mixins": mnames,
                        "sys_prop": sys_prop_str,
                        "mod_family": mod_fam,
                    })

    # Exemptions (`!ident.equals("X")` or `!ident.endsWith("X")`)
    exempt = list(dict.fromkeys(re.findall(r'!\s*[A-Za-z_]\w*\.(?:equals|endsWith)\s*\(\s*"([^"]+)"\s*\)', clean_txt)))
    # Generic JSON/config toggle flag detection
    settings_flag = re.findall(r'\\?"([A-Za-z_][A-Za-z0-9_]{2,32})\\?":\s*false', clean_txt)
    # Generic config file references (e.g. *.properties, *.json, mods.toml, fabric.mod.json)
    cfg_files = list(dict.fromkeys(re.findall(r'"([A-Za-z0-9_./-]+\.(?:properties|json|toml|cfg|conf|yml|yaml))"', clean_txt)))[:8]
    cfg_classes = list(dict.fromkeys(re.findall(r'\b([A-Z][A-Za-z0-9_]*(?:Config|Rules|Settings|Options))\b', clean_txt)))
    cfg_classes = [c for c in cfg_classes if c != class_name][:4]
    ext_cfg_parts = cfg_classes + ([f"({', '.join(cfg_files[:4])})"] if cfg_files else [])

    return {
        "class_name": class_name,
        "rel_path": rel,
        "lines": len(plines),
        "guard_methods": guard_methods,
        "sys_prop_prefixes": {k: {"prefix": v[0], "trigger": v[1]} for k, v in sorted(helper_prefixes.items())},
        "sys_props": direct_sysprops[:16],
        "families": families,
        "conditional_mixins": cond_rules,
        "engine_toggle_flag": settings_flag[0] if settings_flag else "",
        "engine_exempt_mixins": exempt,
        "config_files": cfg_files,
        "external_rules_config": " ".join(ext_cfg_parts),
    }


def _parse_polyglot_manifests(files: list[Path], repo_root: Path) -> dict[str, Any]:
    """Parse root + nested (depth <= 2) polyglot monorepo manifests and workspace dependency edges."""
    out: dict[str, Any] = {}
    workspaces: list[dict[str, Any]] = []
    csproj_list: list[dict[str, Any]] = []
    sln_list: list[str] = []

    for f in files:
        rel = _norm_rel(f, repo_root)
        depth = rel.count("/")
        nm = f.name
        nm_low = nm.lower()
        is_root = (depth == 0)

        if nm == "gradle.properties" and is_root:
            props = {}
            for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    props[k.strip()] = v.strip()
            out["gradle_properties"] = {"rel_path": rel, "props": props}
        elif nm in ("settings.gradle", "settings.gradle.kts") and is_root:
            txt = f.read_text(encoding="utf-8", errors="replace")
            rp_m = re.search(r'rootProject\.name\s*=\s*["\']([^"\']+)["\']', txt)
            inc_mods: list[str] = []
            for m_inc in re.finditer(r'\binclude\s*\(?([^)\r\n]+)\)?', txt):
                for mod in re.findall(r'["\']([^"\']+)["\']', m_inc.group(1)):
                    if mod not in inc_mods:
                        inc_mods.append(mod)
            out["settings_gradle"] = {
                "rel_path": rel,
                "root_project": rp_m.group(1) if rp_m else "",
                "subprojects": inc_mods[:24],
            }
            for sm in inc_mods[:16]:
                workspaces.append({"kind": "gradle", "rel_path": sm.lstrip(":").replace(":", "/"), "name": sm})
        elif nm in ("build.gradle", "build.gradle.kts") and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            rel_m = re.search(r"options\.release(?:\.set\s*\(|\s*=\s*)(\d+)", txt)
            mc_cfgs = re.findall(r'mixinConfig\s*\(?\s*"([^"]+)"', txt)
            aw_m = re.search(r'accessWidenerPath\s*=\s*file\("([^"]+)"\)', txt)
            tasks = re.findall(r'tasks\.register(?:<JavaExec>)?\s*\(\s*"([^"]+)"[^)]*\)[\s\S]{0,220}?mainClass(?:\.set)?\s*[=(]\s*"([^"]+)"', txt)
            map_entries = re.findall(r'\b([A-Za-z_]\w*)\s*:\s*"([A-Za-z_][\w.]*(?:Check|Validator|Verify|Test|Main))"', txt)
            proj_deps = list(dict.fromkeys(re.findall(r'project\s*\(\s*["\']([^"\']+)["\']\s*\)', txt)))[:12]
            all_tasks = {t: cls for t, cls in tasks}
            for t, cls in map_entries:
                all_tasks[t] = cls
            entry = {
                "rel_path": rel,
                "lines": len(txt.splitlines()),
                "java_release": int(rel_m.group(1)) if rel_m else None,
                "mixin_configs": mc_cfgs,
                "access_widener": aw_m.group(1) if aw_m else "",
                "test_tasks_count": len(all_tasks),
                "test_tasks": all_tasks,
                "project_deps": proj_deps,
            }
            if is_root:
                out["build_gradle"] = entry
            else:
                workspaces.append({"kind": "gradle", "rel_path": rel, "name": f.parent.name, "deps": proj_deps})
        elif nm == "pom.xml" and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            aid = re.search(r"<artifactId>([^<]+)</artifactId>", txt)
            ver = re.search(r"<version>([^<]+)</version>", txt)
            mods = re.findall(r"<module>([^<]+)</module>", txt)[:16]
            entry = {
                "rel_path": rel,
                "artifactId": aid.group(1).strip() if aid else "",
                "version": ver.group(1).strip() if ver else "",
                "modules": mods,
            }
            if is_root:
                out["pom_xml"] = entry
            else:
                workspaces.append({"kind": "maven", **entry})
        elif nm in ("mods.toml", "neoforge.mods.toml") and ("src/" in rel or depth <= 3):
            txt = f.read_text(encoding="utf-8", errors="replace")
            mod_id_m = re.search(r'modId\s*=\s*"([^"]+)"', txt)
            loader_m = re.search(r'loaderVersion\s*=\s*"([^"]+)"', txt)
            deps = re.findall(
                r'\[\[dependencies\.[^\]]+\]\][\s\S]{0,220}?modId\s*=\s*"([^"]+)"[\s\S]{0,120}?versionRange\s*=\s*"([^"]+)"[\s\S]{0,120}?side\s*=\s*"([^"]+)"',
                txt,
            )
            out["mods_toml"] = {
                "rel_path": rel,
                "modId": mod_id_m.group(1) if mod_id_m else "",
                "loaderVersion": loader_m.group(1) if loader_m else "",
                "dependencies": deps,
            }
        elif nm == "fabric.mod.json" and ("src/" in rel or depth <= 3):
            try:
                fj = json.loads(f.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if isinstance(fj, dict):
                out["fabric_mod_json"] = {
                    "rel_path": rel,
                    "id": str(fj.get("id") or ""),
                    "version": str(fj.get("version") or ""),
                    "mixins": [m if isinstance(m, str) else str(m.get("config") or "") for m in (fj.get("mixins") or [])][:8],
                }
        elif nm == "package.json" and depth <= 2:
            try:
                j = json.loads(f.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            ws_raw = j.get("workspaces")
            ws_list: list[str] = []
            if isinstance(ws_raw, list):
                ws_list = [str(x) for x in ws_raw[:16]]
            elif isinstance(ws_raw, dict) and isinstance(ws_raw.get("packages"), list):
                ws_list = [str(x) for x in ws_raw["packages"][:16]]
            deps_all = dict(j.get("dependencies") or {})
            deps_all.update(j.get("devDependencies") or {})
            ws_deps = [k for k, v in deps_all.items() if isinstance(v, str) and v.startswith(("workspace:", "file:"))][:12]
            entry = {
                "rel_path": rel,
                "name": j.get("name", ""),
                "version": j.get("version", ""),
                "scripts": list((j.get("scripts") or {}).keys())[:12],
                "workspaces": ws_list,
                "workspace_deps": ws_deps,
                "deps_count": len(j.get("dependencies") or {}),
                "dev_deps_count": len(j.get("devDependencies") or {}),
            }
            if is_root:
                out["package_json"] = entry
            else:
                workspaces.append({"kind": "npm", "rel_path": rel, "name": entry["name"], "scripts": entry["scripts"][:6], "deps": ws_deps})
        elif nm in ("tsconfig.json", "jsconfig.json") and depth <= 2:
            raw_tc = _strip_c_comments_preserve_lines(f.read_text(encoding="utf-8", errors="replace"))
            raw_tc = re.sub(r",\s*([}\]])", r"\1", raw_tc)
            try:
                tc = json.loads(raw_tc)
            except Exception:
                continue
            co = tc.get("compilerOptions") if isinstance(tc, dict) else None
            paths_map = co.get("paths") if isinstance(co, dict) and isinstance(co.get("paths"), dict) else {}
            if is_root:
                out["tsconfig_json"] = {
                    "rel_path": rel,
                    "baseUrl": (co or {}).get("baseUrl", ""),
                    "paths": {str(k): list(v)[:2] for k, v in list(paths_map.items())[:12] if isinstance(v, list)},
                }
            elif paths_map:
                workspaces.append({"kind": "tsconfig", "rel_path": rel, "paths": list(paths_map.keys())[:6]})
        elif nm == "Cargo.toml" and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            nm_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', txt)
            ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', txt)
            ed_m = re.search(r'(?m)^edition\s*=\s*"([^"]+)"', txt)
            ws_members: list[str] = []
            m_ws = re.search(r'(?ms)^\[workspace\](.*?)(?=^\[|\Z)', txt)
            if m_ws:
                m_mem = re.search(r'members\s*=\s*\[([^\]]*)\]', m_ws.group(1), re.S)
                if m_mem:
                    ws_members = re.findall(r'"([^"]+)"', m_mem.group(1))[:24]
            path_deps = re.findall(r'(?m)^([A-Za-z0-9_-]+)\s*=\s*\{[^}\n]*\bpath\s*=\s*"([^"]+)"', txt)[:16]
            entry = {
                "rel_path": rel,
                "name": nm_m.group(1) if nm_m else "",
                "version": ver_m.group(1) if ver_m else "",
                "edition": ed_m.group(1) if ed_m else "",
                "workspace_members": ws_members,
                "path_deps": [{"name": a, "path": b} for a, b in path_deps],
            }
            if is_root:
                out["cargo_toml"] = entry
            else:
                workspaces.append({"kind": "cargo", "rel_path": rel, "name": entry["name"], "deps": [a for a, _ in path_deps]})
        elif nm == "go.work" and is_root:
            txt = f.read_text(encoding="utf-8", errors="replace")
            go_m = re.search(r"(?m)^go\s+(\S+)", txt)
            uses: list[str] = []
            for m_blk in re.finditer(r"(?ms)\buse\s*\(([^)]*)\)", txt):
                for ln_u in m_blk.group(1).splitlines():
                    u = ln_u.split("//", 1)[0].strip().strip('"')
                    if u and u not in uses:
                        uses.append(u)
            for m_one in re.finditer(r'(?m)^\s*use\s+([^\s(]+)', txt):
                u = m_one.group(1).strip().strip('"')
                if u and u not in uses:
                    uses.append(u)
            out["go_work"] = {"rel_path": rel, "go": go_m.group(1) if go_m else "", "use": uses[:24]}
            for u in uses[:16]:
                workspaces.append({"kind": "go_work", "rel_path": u, "name": u})
        elif nm == "go.mod" and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            mod_m = re.search(r"(?m)^module\s+(\S+)", txt)
            go_m = re.search(r"(?m)^go\s+(\S+)", txt)
            entry = {"rel_path": rel, "module": mod_m.group(1) if mod_m else "", "go": go_m.group(1) if go_m else ""}
            if is_root:
                out["go_mod"] = entry
            else:
                workspaces.append({"kind": "go", "rel_path": rel, "name": entry["module"]})
        elif nm == "CMakeLists.txt" and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            proj_m = re.search(r"project\s*\(\s*([^\s\)]+)", txt, re.I)
            targets = re.findall(r"add_(?:executable|library)\s*\(\s*([^\s\)]+)", txt, re.I)
            entry = {"rel_path": rel, "project": proj_m.group(1) if proj_m else "", "targets": targets[:12]}
            if is_root:
                out["cmake"] = entry
            else:
                workspaces.append({"kind": "cmake", "rel_path": rel, "name": entry["project"]})
        elif nm == "Makefile" and is_root:
            txt = f.read_text(encoding="utf-8", errors="replace")
            m_tgts = re.findall(r"(?m)^([A-Za-z0-9_.-]+)\s*:(?![=])", txt)
            m_tgts = [t for t in dict.fromkeys(m_tgts) if not t.startswith(".")][:12]
            out["makefile"] = {"rel_path": rel, "targets": m_tgts}
        elif nm == "pyproject.toml" and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            nm_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', txt)
            ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', txt)
            py_scripts: dict[str, str] = {}
            m_ps = re.search(r'(?ms)^\[project\.scripts\](.*?)(?=^\[|\Z)', txt)
            if m_ps:
                for m_kv in re.finditer(r'(?m)^\s*([A-Za-z0-9_.-]+)\s*=\s*["\']([^"\']+)["\']', m_ps.group(1)):
                    py_scripts[m_kv.group(1)] = m_kv.group(2)
            pytest_opts: list[str] = []
            m_pt = re.search(r'(?ms)^\[tool\.pytest(?:\.ini_options)?\](.*?)(?=^\[|\Z)', txt)
            if m_pt:
                for m_tp in re.finditer(r'testpaths\s*=\s*\[([^\]]*)\]', m_pt.group(1)):
                    pytest_opts.extend(re.findall(r'["\']([^"\']+)["\']', m_tp.group(1)))
                if not pytest_opts:
                    pytest_opts.append("configured")
            entry = {
                "rel_path": rel,
                "name": nm_m.group(1) if nm_m else "",
                "version": ver_m.group(1) if ver_m else "",
                "scripts": py_scripts,
                "pytest": pytest_opts[:8],
            }
            if is_root:
                out["pyproject_toml"] = entry
            else:
                workspaces.append({"kind": "python", "rel_path": rel, "name": entry["name"], "scripts": list(py_scripts.keys())[:6]})
        elif nm_low.endswith(".csproj") and depth <= 2:
            txt = f.read_text(encoding="utf-8", errors="replace")
            tf = re.search(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>", txt)
            proj_refs = re.findall(r'<ProjectReference\s+[^>]*Include\s*=\s*"([^"]+)"', txt)[:12]
            csproj_list.append({
                "rel_path": rel,
                "name": f.stem,
                "tfm": tf.group(1).strip() if tf else "",
                "project_references": [pr.replace("\\", "/") for pr in proj_refs],
            })
        elif nm_low.endswith(".sln") and depth <= 1:
            sln_list.append(rel)

    if csproj_list or sln_list:
        out["dotnet"] = {"solutions": sln_list[:4], "projects": csproj_list[:12]}
    if workspaces:
        out["workspace_manifests"] = workspaces[:24]
    return out


_INV_EXT_IMPORT_TAGS: tuple[tuple[str, str], ...] = (
    ("org.objectweb.asm.", "asm"),
    ("org.lwjgl.util.shaderc.", "shaderc"),
    ("org.lwjgl.", "lwjgl"),
    ("org.joml.", "joml"),
    ("net.minecraft.", "mc"),
    ("net.minecraftforge.", "forge"),
    ("com.mojang.blaze3d.", "blaze3d"),
    ("com.google.gson.", "gson"),
    ("org.junit.", "junit"),
)
_INV_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([\w.*]+)\s*;", re.MULTILINE)


def _extract_java_inventory_hint(
    path: Path,
    root_p: Path,
    text: str,
    *,
    contract_dict: dict[str, Any] | None = None,
) -> str:
    """Build compact 1-line AST top-imports/methods hint for test/dev Java inventory (reuses cached contract)."""
    imp_tags: list[str] = []
    proj_tags: list[str] = []
    lib_tags: list[str] = []
    clean_txt = _strip_c_comments_preserve_lines(text)
    for imp in _INV_IMPORT_RE.findall(clean_txt):
        if imp.startswith(("java.", "javax.")):
            continue
        matched_lib = ""
        for pref, tag in _INV_EXT_IMPORT_TAGS:
            if imp.startswith(pref):
                matched_lib = tag
                break
        if matched_lib:
            if matched_lib not in lib_tags:
                lib_tags.append(matched_lib)
        else:
            parts = [p for p in imp.split(".") if p and p != "*"]
            if parts:
                short = parts[-1] + (".*" if imp.endswith(".*") else "")
                if short not in proj_tags:
                    proj_tags.append(short)

    for prio in ("asm", "shaderc", "junit"):
        if prio in lib_tags and prio not in imp_tags:
            imp_tags.append(prio)
    for t in proj_tags:
        if len(imp_tags) >= 2:
            break
        if t not in imp_tags:
            imp_tags.append(t)
    for t in lib_tags:
        if len(imp_tags) >= 2:
            break
        if t not in imp_tags:
            imp_tags.append(t)

    methods: list[str] = []
    fields: list[str] = []
    try:
        card = contract_dict if contract_dict is not None else extract_contract(path, root_p)
        for cl in (card.get("classes") or []):
            if cl.get("is_nested"):
                continue
            for m in (cl.get("methods") or []):
                if m.get("kind") == "method":
                    nm = str(m.get("name") or "")
                    if nm and nm not in methods:
                        methods.append(nm)
            for fl in (cl.get("fields") or []):
                nm = str(fl.get("name") or "")
                if nm and nm not in fields:
                    fields.append(nm)
    except Exception:
        pass

    picked_m: list[str] = []
    if "main" in methods:
        picked_m.append("main")
    for m in methods:
        if m in ("main", "check"):
            continue
        if len(picked_m) >= 2:
            break
        picked_m.append(m)
    if len(picked_m) < 2 and "check" in methods and "check" not in picked_m:
        picked_m.append("check")

    rhs = ", ".join(picked_m) if picked_m else (
        ("fields: " + ", ".join(fields[:2])) if fields else ""
    )
    lhs = ",".join(imp_tags[:2])
    if lhs and rhs:
        return f"{lhs}: {rhs}"
    return lhs or rhs


def _is_polyglot_test_file(rel: str) -> bool:
    """Detect polyglot test files (Python, Go, TS/JS, Rust, C#, C/C++)."""
    low = rel.lower()
    base = os.path.basename(low)
    ext = os.path.splitext(base)[1]
    if ext == ".java":
        return False  # Java tests handled in dedicated java_test inventory
    if ext not in EXT_TO_LANG:
        return False
    if base.startswith("test_") or base.endswith("_test.py") or base.endswith("_test.go") or base.endswith("_test.rs"):
        return True
    if ".test." in base or ".spec." in base:
        return True
    parts = low.split("/")
    return any(p in ("tests", "test", "__tests__") for p in parts[:-1])


def _compact_rel_test_name(rel: str) -> str:
    """Shorten Java `src/test/java/com/example/vulkan/ShaderProgramCheck.java` -> `vulkan/ShaderProgramCheck.java`."""
    if rel.startswith("src/test/java/"):
        sub = rel[len("src/test/java/"):]
        parts = sub.split("/")
        if len(parts) > 2:
            # Drop root 2-segment org/group package prefix (e.g. com/example/) while keeping subpackage!
            return "/".join(parts[2:])
        return sub
    return rel


_DEV_FLAG_SCAN_RE = re.compile(
    r"""(?:Boolean\.getBoolean|System\.getProperty|os\.getenv|os\.environ\.get|process\.env\.|std::env::var|os\.Getenv)"""
)
_DEV_FLAG_EXTRACT_RE = re.compile(
    r"""(?:(?:Boolean\.getBoolean|System\.getProperty)\s*\(\s*"([^"\r\n]{2,56})"(?:\s*,\s*"([^"\r\n]{0,20})")?"""
    r"""|(?:os\.getenv|os\.environ\.get|std::env::var|os\.Getenv)\s*\(\s*["']([^"'\r\n]{2,56})["']"""
    r"""|process\.env\.([A-Za-z_][A-Za-z0-9_]{2,48}))"""
)


def _scan_dev_flags_in_text(rel: str, txt: str, out_flags: list[dict[str, Any]], seen_flags: set[str], limit: int = 28) -> None:
    if len(out_flags) >= limit or not _DEV_FLAG_SCAN_RE.search(txt):
        return
    is_dev_file = "devflags" in rel.lower() or "/dev/" in rel.lower()
    for lno, ln in enumerate(txt.splitlines(), 1):
        if len(out_flags) >= limit:
            break
        if not _DEV_FLAG_SCAN_RE.search(ln):
            continue
        for m in _DEV_FLAG_EXTRACT_RE.finditer(ln):
            fkey = m.group(1) or m.group(3) or m.group(4) or ""
            if not fkey or fkey in seen_flags or fkey in ("os.name", "java.version", "user.home", "user.dir", "line.separator"):
                continue
            seen_flags.add(fkey)
            default_v = m.group(2) or ""
            out_flags.append({
                "flag": fkey,
                "default": default_v,
                "file": os.path.basename(rel),
                "rel_path": rel,
                "line": lno,
                "priority": 0 if is_dev_file else 1,
            })


def _format_mixin_hook_chip(mname: str, h: dict[str, Any]) -> str:
    """Compact hook summary chip, e.g. `LevelRendererMixin(S:5f,O:7,I:6,R:1)`."""
    parts: list[str] = []
    sf = int(h.get("Shadow_fields", 0))
    sm = int(h.get("Shadow_methods", 0))
    if sf or sm:
        s_str = f"{sf}f+{sm}m" if (sf and sm) else (f"{sf}f" if sf else f"{sm}m")
        parts.append(f"S:{s_str}")
    if h.get("Overwrite"):
        parts.append(f"O:{int(h['Overwrite'])}")
    if h.get("Inject"):
        parts.append(f"I:{int(h['Inject'])}")
    if h.get("Redirect"):
        parts.append(f"R:{int(h['Redirect'])}")
    if h.get("other_hooks"):
        parts.append(f"+{int(h['other_hooks'])}")
    return f"{mname}({','.join(parts)})" if parts else mname


def render_manifest_markdown(data: dict[str, Any], max_bytes: int = DEFAULT_MANIFEST_MAX_BYTES) -> str:
    """Render compact <= 4,500 B zero-LLM-token Manifest 2.5, Mixin Hooks, Tools & generic Shader DAG report."""
    lines: list[str] = ["# ACE Manifest & Shader DAG Summary (0 LLM tok)"]

    pm = data.get("polyglot_manifests") or {}
    if "gradle_properties" in pm or "build_gradle" in pm:
        gp = (pm.get("gradle_properties") or {}).get("props") or {}
        bg = pm.get("build_gradle") or {}
        mt = pm.get("mods_toml") or {}
        fm = pm.get("fabric_mod_json") or {}
        mod_id = mt.get("modId") or fm.get("id") or gp.get("mod_id") or "?"
        mod_ver = gp.get("mod_version") or fm.get("version") or "?"
        lines.append(
            f"- **Build/Mod**: `mod={mod_id}` v`{mod_ver}` | "
            f"MC `{gp.get('minecraft_version','?')}` Forge `{gp.get('forge_version','?')}` LWJGL `{gp.get('lwjgl_version','?')}` "
            f"| Java `{bg.get('java_release','?')}` | AW `{bg.get('access_widener','-')}` | Gradle checks `{bg.get('test_tasks_count',0)}`"
        )
    for k in ("settings_gradle", "package_json", "tsconfig_json", "cargo_toml", "go_work", "go_mod", "cmake", "makefile", "pyproject_toml", "pom_xml", "dotnet"):
        if k in pm:
            lines.append(f"- **{k}**: `{json.dumps(pm[k], ensure_ascii=False, separators=(',',':'))[:220]}`")
    if pm.get("workspace_manifests"):
        ws_s = ", ".join(f"`{w['rel_path']}`({w['kind']})" for w in pm["workspace_manifests"][:8])
        lines.append(f"- **Workspaces ({len(pm['workspace_manifests'])})**: {ws_s}")

    mx = data.get("mixins") or {}
    if mx:
        unreg = mx.get("unregistered_on_disk") or []
        unreg_s = ", ".join(f"`{u['fqn']}` ({u['rel_path']}:L{u['line']})" for u in unreg) or "none"
        lines.append(
            f"- **Mixins (`{mx.get('manifest_path', '')}`)**: **{mx.get('registered_total', 0)} registered** "
            f"(mixins={mx.get('counts', {}).get('mixins',0)}, client={mx.get('counts', {}).get('client',0)}, server={mx.get('counts', {}).get('server',0)}), "
            f"on-disk AST `@Mixin`={mx.get('on_disk_total', 0)}, missing={len(mx.get('missing_on_disk') or [])}, "
            f"**UNREGISTERED ({len(unreg)})**: {unreg_s}"
        )
        pr = mx.get("plugin_rules") or {}
        if pr:
            pr_bits: list[str] = []
            if pr.get("engine_toggle_flag"):
                pr_bits.append(f"flag=`{pr['engine_toggle_flag']}:false`")
            if pr.get("engine_exempt_mixins"):
                pr_bits.append(f"exempt: {','.join(pr['engine_exempt_mixins'][:6])}")
            if pr.get("families"):
                fams_s = "; ".join(f"{k}=[{','.join(v[:6])}]" for k, v in list(pr["families"].items())[:4])
                pr_bits.append(fams_s)
            if pr.get("conditional_mixins"):
                conds = [
                    f"{'/'.join(c['mixins'])}({c['sys_prop']}{'|' + c['mod_family'] if c.get('mod_family') else ''})"
                    for c in pr["conditional_mixins"][:8]
                ]
                pr_bits.append(f"rules: {'; '.join(conds)}")
            elif pr.get("sys_props"):
                pr_bits.append(f"sysprops: {', '.join(pr['sys_props'][:6])}")
            if pr.get("external_rules_config"):
                pr_bits.append(f"cfg=`{pr['external_rules_config']}`")
            lines.append(f"- **MixinPlugin (`{pr['rel_path']}`, {pr['lines']}L)**: " + "; ".join(pr_bits))

        hs = mx.get("hook_summary") or {}
        if hs:
            ranked_hs = sorted(
                hs.items(),
                key=lambda kv: (
                    -(int(kv[1].get("total_hooks", 0)) + int(kv[1].get("Shadow_fields", 0)) + int(kv[1].get("Shadow_methods", 0))),
                    kv[0],
                ),
            )[:8]
            chips = [_format_mixin_hook_chip(nm, h) for nm, h in ranked_hs if (h.get("total_hooks") or h.get("Shadow_fields") or h.get("Shadow_methods"))]
            if chips:
                lines.append(f"- **Mixin Hooks (top {len(chips)}/{len(hs)})**: " + ", ".join(chips))

    mt_idx = data.get("mixin_targets") or {}
    if mt_idx:
        hot_targets = sorted(mt_idx.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:8]
        mt_parts = [f"`{tgt}`<-{','.join(ms[:3])}{f'+{len(ms)-3}' if len(ms)>3 else ''}" for tgt, ms in hot_targets]
        lines.append(f"- **Mixin Targets ({len(mt_idx)} targets)**: " + "; ".join(mt_parts))

    df = data.get("dev_flags") or []
    if df:
        df_hdr = f"- **DevFlags ({len(df)})**: "
        df_parts: list[str] = []
        df_b = _utf8_len(df_hdr)
        for item in df:
            def_s = f"={item['default']}" if item.get("default") else ""
            piece = f"`{item['flag']}{def_s}`({item['file']}:L{item['line']})"
            sep = ", " if df_parts else ""
            if df_b + _utf8_len(sep + piece) > 350:
                rem_df = len(df) - len(df_parts)
                if rem_df > 0 and df_b + 14 <= 350:
                    df_parts.append(f"+{rem_df} more")
                break
            df_parts.append(piece)
            df_b += _utf8_len(sep + piece)
        if df_parts:
            lines.append(df_hdr + ", ".join(df_parts))

    sd = data.get("shader_dag") or {}
    if sd.get("total_source_shaders", 0) > 0:
        top_hdrs = sd.get("top_headers") or []
        top_s = ", ".join(
            f"`{h['name']}`(dir={h['direct_includers']},trans={h['transitive_includers']})"
            for h in top_hdrs[:3]
        ) or "none"
        lines.append(
            f"- **Shader DAG**: {sd['total_source_shaders']} shaders, {sd.get('total_shader_jsons', 0)} JSONs "
            f"({sd.get('json_binding_count', 0)} linked), max_depth={sd.get('max_include_depth', 0)}; "
            f"top headers: {top_s}"
        )
        sp_list = sd.get("shader_processors") or []
        if sp_list:
            sp_s = ", ".join(f"`{os.path.basename(c['rel_path'])}`({c['lines']}L:{'+'.join(c['roles'])})" for c in sp_list[:6])
            lines.append(f"- **Shader Processors/Compilers**: {sp_s}")

    tv = data.get("tools_validators") or []
    if tv:
        tv_s = ", ".join(f"`{t['rel_path']}`({t['lines']}L)" for t in tv[:8])
        more_tv = f", +{len(tv) - 8} more" if len(tv) > 8 else ""
        lines.append(f"- **Tools/Validators ({len(tv)})**: {tv_s}{more_tv}")

    def _fmt_inv_item(x: dict[str, Any]) -> str:
        hint = str(x.get("hint") or "").strip()
        disp = str(x.get("rel_display") or x.get("name") or x.get("file") or "")
        if hint:
            return f"`{disp}` ({x['lines']}L) [{hint}]"
        return f"`{disp}` ({x['lines']}L)"

    cap = max(512, int(max_bytes or DEFAULT_MANIFEST_MAX_BYTES))
    inv_note = "[read contract/lines before describing internals]"
    ti = data.get("test_inventory") or []
    di = data.get("dev_inventory") or []

    def _append_inv_line(header: str, items: list[dict[str, Any]], reserve_bytes: int = 0) -> None:
        base_len = _utf8_len("\n".join(lines)) + (1 if lines else 0)
        avail = cap - base_len - reserve_bytes
        if avail <= _utf8_len(header) + 16:
            return
        formatted = [_fmt_inv_item(x) for x in items]
        full_line = header + ", ".join(formatted)
        if _utf8_len(full_line) <= avail:
            lines.append(full_line)
            return
        kept: list[str] = []
        cur_b = _utf8_len(header)
        for idx_i, entry in enumerate(formatted):
            rem_cnt = len(formatted) - idx_i
            suffix = f", ... (+{rem_cnt} more)" if kept else f"... (+{rem_cnt} more)"
            sep = ", " if kept else ""
            cand_b = cur_b + _utf8_len(sep + entry)
            if cand_b + _utf8_len(f", ... (+{max(0, rem_cnt - 1)} more)") <= avail:
                kept.append(entry)
                cur_b = cand_b
            else:
                lines.append(header + (", ".join(kept) + f", ... (+{rem_cnt} more)" if kept else suffix))
                return
        lines.append(header + ", ".join(kept))

    if ti:
        di_reserve = 260 if di else 0
        is_java_suite = any(str(x.get("file", "")).startswith("src/test/java/") for x in ti)
        ti_label = "`src/test/java/`" if is_java_suite else "`tests`"
        _append_inv_line(f"- **{ti_label} ({len(ti)} files)** {inv_note}: ", ti, reserve_bytes=di_reserve)
    if di:
        note_part = "" if ti else f" {inv_note}"
        _append_inv_line(f"- **`dev/` ({len(di)} files)**{note_part}: ", di, reserve_bytes=0)

    out = "\n".join(lines)
    if _utf8_len(out) > cap:
        out = ace_common._truncate_utf8_head(out, cap - 4, prefer_newline=True) + "\n..."
    return out


_TOOLS_DIR_NAMES: frozenset[str] = frozenset({"tools", "scripts", "checks", "verifiers"})
_TOOLS_CODE_EXTS: frozenset[str] = frozenset({".java", ".py", ".ts", ".tsx", ".js", ".rs", ".go"})
_TOOLS_NAME_RE = re.compile(r"(?:check|validator|verify|verifier|audit|lint|bench|tool)", re.I)
_TOOLS_ENTRY_RE = re.compile(
    r"(?:public\s+static\s+void\s+main\s*\(|if\s+__name__\s*==\s*['\"]__main__['\"]|\bfn\s+main\s*\(|\bfunc\s+main\s*\(|^#!/usr/bin/env\b)",
    re.MULTILINE,
)


def _compute_shader_max_depth(fwd_edges: dict[str, list[str]]) -> int:
    """Compute cycle-safe maximum include depth across all shaders in `fwd_edges`."""
    memo: dict[str, int] = {}

    def _dfs(node: str, visiting: set[str]) -> int:
        if node in memo:
            return memo[node]
        if node in visiting:
            return 0
        visiting.add(node)
        best = 0
        for nxt in fwd_edges.get(node, ()):
            d = 1 + _dfs(nxt, visiting)
            if d > best:
                best = d
        visiting.remove(node)
        memo[node] = best
        return best

    max_d = 0
    for k in fwd_edges:
        d = _dfs(k, set())
        if d > max_d:
            max_d = d
    return max_d


def build_manifest_graph(
    repo_root: str | Path,
    cache_db: str | Path | None = None,
    *,
    use_default_cache: bool = True,
    cache: ContractCache | None = None,
    repo_fp: str | None = None,
    walked_files: list[tuple[str, int, int]] | None = None,
) -> dict[str, Any]:
    """Build (or warm-load in < 1 ms via Win32 watcher + `SLOT_MANIFEST_DATA`) generic Manifest 2.5 & Shader DAG.

    Zero hardcoded repo/file names; instant invalidation on external NTFS file edits.
    """
    t0 = time.perf_counter()
    root_p = Path(repo_root).resolve()

    can_pin = (cache_db is None) and use_default_cache and (not ace_common.is_ephemeral_repo_path(root_p))
    reg = ace_common.get_hot_repo_registry() if can_pin else None

    # Tier-0a: Watcher-validated in-process SLOT_MANIFEST_DATA (< 0.2 ms, 0 os.scandir!)
    if reg is not None and repo_fp is None and walked_files is None:
        snap = reg.get(root_p, ace_common.SLOT_MANIFEST_DATA)
        if isinstance(snap, tuple) and len(snap) == 3:
            c_gen, _c_fp, c_data = snap
            delta = ace_common.get_dirty_paths(root_p, int(c_gen))
            if delta.watch_active and delta.clean and isinstance(c_data, dict):
                hit_copy = dict(c_data)
                hit_copy["cache_hit"] = True
                hit_copy["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                return hit_copy

    if repo_fp is not None and walked_files is not None:
        eff_repo_fp = str(repo_fp)
        entries = list(walked_files)
    else:
        eff_repo_fp, entries = ace_common.get_fast_repo_fingerprint(root_p, skip_fn=ace_common.should_skip_dir)

    watcher = ace_common.get_repo_watcher(root_p) if reg is not None else None
    cur_watch_gen = watcher.current_gen()[0] if watcher is not None else 0

    # Tier-0b: In-process SLOT_MANIFEST_DATA validated by exact file-level repo_fp
    if reg is not None:
        snap = reg.get(root_p, ace_common.SLOT_MANIFEST_DATA)
        if isinstance(snap, tuple) and len(snap) == 3 and snap[1] == eff_repo_fp and isinstance(snap[2], dict):
            if int(snap[0]) != cur_watch_gen:
                reg.set(root_p, ace_common.SLOT_MANIFEST_DATA, (cur_watch_gen, eff_repo_fp, snap[2]))
            hit_copy = dict(snap[2])
            hit_copy["cache_hit"] = True
            hit_copy["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return hit_copy

    # Acquire thread-safe ContractCache via canonical factory + ref-counted checkout
    own_cache = False
    use_checkout = False
    eff_cache: ContractCache | None = None
    if cache is not None:
        eff_cache = cache
    elif cache_db is not None:
        eff_cache = ContractCache(root_p, db_path=cache_db)
        own_cache = True
    elif use_default_cache:
        eff_cache, own_cache = get_hot_contract_cache(root_p)
        use_checkout = not own_cache

    cc_cm = (
        ace_common.get_hot_repo_registry().checkout(root_p, ace_common.SLOT_CONTRACT_CACHE)
        if use_checkout
        else contextlib.nullcontext(eff_cache)
    )
    cache_key = f"manifest_graph_v4:{ace_common.norm_path_key(str(root_p))}"

    try:
      with cc_cm as pinned_cc:
        if pinned_cc is not None:
            eff_cache = pinned_cc

        # Tier-1: Persistent SQLite manifest_cache (validated strictly by file-level repo_fp!)
        if eff_cache is not None:
            cached = eff_cache.get_manifest_cache(key=cache_key)
            if isinstance(cached, dict) and cached.get("repo_fp") == eff_repo_fp:
                if reg is not None:
                    reg.set(root_p, ace_common.SLOT_MANIFEST_DATA, (cur_watch_gen, eff_repo_fp, cached))
                hit_copy = dict(cached)
                hit_copy["cache_hit"] = True
                hit_copy["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                return hit_copy

        files: list[Path] = []
        java_main: list[tuple[str, Path]] = []
        java_test: list[tuple[str, Path]] = []
        java_dev: list[tuple[str, Path]] = []
        java_all_non_test: list[tuple[str, Path]] = []
        polyglot_tests: list[tuple[str, Path]] = []
        shader_files: list[tuple[str, Path]] = []
        shader_jsons: list[tuple[str, Path]] = []
        mixin_jsons: list[tuple[str, Path]] = []
        flag_scan_files: list[tuple[str, Path]] = []
        tool_candidates: list[tuple[str, Path]] = []

        for rel, _mt, _sz in entries:
            f = root_p / rel
            files.append(f)
            ext = os.path.splitext(rel)[1].lower()
            nm = os.path.basename(rel)
            rel_parts_low = [p.lower() for p in rel.split("/")[:-1]]
            if ext in _TOOLS_CODE_EXTS and any(seg in _TOOLS_DIR_NAMES for seg in rel_parts_low):
                tool_candidates.append((rel, f))
            if ext == ".java":
                if rel.startswith("src/test/java/") or "/src/test/java/" in rel:
                    java_test.append((rel, f))
                elif rel.startswith(("src/main/java/", "src/client/java/")) or "/src/main/java/" in rel or "/src/client/java/" in rel:
                    java_main.append((rel, f))
                    java_all_non_test.append((rel, f))
                    if "/dev/" in rel:
                        java_dev.append((rel, f))
                elif rel.startswith("dev/") or "/dev/" in rel:
                    java_dev.append((rel, f))
                    java_all_non_test.append((rel, f))
                else:
                    java_all_non_test.append((rel, f))
            elif ext in _SHADER_EXTS:
                shader_files.append((rel, f))
            elif ext == ".json":
                if nm.lower().endswith("mixins.json"):
                    mixin_jsons.append((rel, f))
                elif "/shaders/" in rel or rel.startswith("shaders/"):
                    shader_jsons.append((rel, f))
            else:
                if _is_polyglot_test_file(rel):
                    polyglot_tests.append((rel, f))
                if ext in (".py", ".ts", ".tsx", ".js", ".rs", ".go") and len(flag_scan_files) < 120:
                    flag_scan_files.append((rel, f))

        polyglot = _parse_polyglot_manifests(files, root_p)

        # Warm batch contracts ONCE for test + dev Java files
        inv_rels = sorted({r for r, _ in java_test} | {r for r, _ in java_dev})
        inv_contracts: dict[str, tuple[dict[str, Any], str]] = (
            eff_cache.get_batch_contracts(inv_rels) if (eff_cache is not None and inv_rels) else {}
        )

        # Mixin 2.5 inventory: scan all non-test Java files (supports src/main, src/client, multi-module!)
        mixin_data: dict[str, Any] = {}
        mixin_targets: dict[str, list[str]] = {}
        registered_set: set[str] = set()
        java_scan_pool = java_all_non_test if java_all_non_test else java_main
        on_disk_mixins = scan_java_mixins(java_scan_pool, root_p, cache=eff_cache) if (mixin_jsons or java_scan_pool) else []

        if mixin_jsons or on_disk_mixins:
            mj_rel = mixin_jsons[0][0] if mixin_jsons else ""
            all_sections: dict[str, list[str]] = {"mixins": [], "client": [], "server": []}
            mpkg = ""
            plugin_fqns: list[str] = []
            for _mrel, mp in mixin_jsons:
                try:
                    mj = json.loads(mp.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    continue
                if not isinstance(mj, dict):
                    continue
                pkg_i = str(mj.get("package") or "")
                if not mpkg and pkg_i:
                    mpkg = pkg_i
                pfqn_i = str(mj.get("plugin") or "").strip()
                if pfqn_i and pfqn_i not in plugin_fqns:
                    plugin_fqns.append(pfqn_i)
                for sec in ("mixins", "client", "server"):
                    entries_m = [f"{pkg_i}.{m}" if (pkg_i and not m.startswith(pkg_i)) else m for m in (mj.get(sec) or []) if isinstance(m, str)]
                    all_sections[sec].extend(entries_m)
                    registered_set.update(entries_m)

            on_disk_map = {x["fqn"]: x for x in on_disk_mixins}
            unregistered = [x for x in on_disk_mixins if x["fqn"] not in registered_set]
            missing_on_disk = sorted(registered_set - set(on_disk_map.keys()))

            # Reverse index TargetClass -> [MixinA, MixinB] & per-mixin hook_summary
            mt_map: dict[str, set[str]] = collections.defaultdict(set)
            hook_summary: dict[str, dict[str, Any]] = {}
            for item in on_disk_mixins:
                m_simple = item["fqn"].split(".")[-1].split("$")[-1]
                for tgt in item.get("targets") or []:
                    t_simple = str(tgt).split(".")[-1].split("/")[-1].strip()
                    if t_simple:
                        mt_map[t_simple].add(m_simple)
                h_entry = item.get("hooks")
                if isinstance(h_entry, dict):
                    h_key = m_simple if m_simple not in hook_summary else item["fqn"].split(".")[-1]
                    hook_summary[h_key] = h_entry
            mixin_targets = {k: sorted(v) for k, v in sorted(mt_map.items())}

            # Generic IMixinConfigPlugin discovery: from ALL *.mixins.json plugin entries + AST/text scan
            plugin_paths: list[Path] = []
            seen_plug_rels: set[str] = set()
            for pfqn in plugin_fqns:
                suffix = pfqn.replace(".", "/") + ".java"
                for jrel, jf in java_scan_pool:
                    if jrel == suffix or jrel.endswith("/" + suffix):
                        if jrel not in seen_plug_rels:
                            seen_plug_rels.add(jrel)
                            plugin_paths.append(jf)
            for jrel, jf in java_scan_pool:
                if jrel in seen_plug_rels:
                    continue
                try:
                    raw_b = jf.read_bytes()
                except OSError:
                    continue
                if b"IMixinConfigPlugin" in raw_b and re.search(rb"\bimplements\b[^{]*\bIMixinConfigPlugin\b", raw_b):
                    seen_plug_rels.add(jrel)
                    plugin_paths.append(jf)

            parsed_plugins = [_parse_mixin_plugin(pp, root_p) for pp in plugin_paths]
            plugin_info: dict[str, Any] = parsed_plugins[0] if parsed_plugins else {}

            mixin_data = {
                "manifest_path": mj_rel,
                "manifest_paths": [r for r, _ in mixin_jsons],
                "package": mpkg,
                "plugin": plugin_fqns[0] if plugin_fqns else (plugin_info.get("class_name", "") if plugin_info else ""),
                "plugins": parsed_plugins,
                "registered_total": len(registered_set),
                "registered_list": sorted(registered_set),
                "counts": {k: len(v) for k, v in all_sections.items()},
                "on_disk_total": len(on_disk_mixins),
                "on_disk": on_disk_mixins,
                "unregistered_on_disk": unregistered,
                "unregistered": unregistered,
                "missing_on_disk": missing_on_disk,
                "plugin_rules": plugin_info,
                "hook_summary": hook_summary,
                "by_target": mixin_targets,
            }

        # Generic Shader Include DAG (zero hardcoded shader/file names!)
        shader_by_name: dict[str, list[str]] = collections.defaultdict(list)
        shader_texts: dict[str, str] = {}
        for rel, sp in shader_files:
            shader_texts[rel] = sp.read_text(encoding="utf-8", errors="replace")
            shader_by_name[sp.name].append(rel)

        fwd_edges: dict[str, list[str]] = {}
        rev_edges: dict[str, list[str]] = collections.defaultdict(list)
        for rel, txt in shader_texts.items():
            incs = _GLSL_INC_RE.findall(txt)
            resolved_targets: list[str] = []
            for inc in incs:
                inc_clean = inc.strip().lstrip("/")
                base = os.path.basename(inc_clean)
                cands = shader_by_name.get(base, [])
                src_prefix = "src/test/" if rel.startswith("src/test/") else "src/main/"
                same_root = [c for c in cands if c.startswith(src_prefix)]
                chosen = same_root[0] if same_root else (cands[0] if cands else inc_clean)
                resolved_targets.append(chosen)
                rev_edges[chosen].append(rel)
            fwd_edges[rel] = resolved_targets

        def _transitive_includers(target_rel: str) -> list[str]:
            visited: set[str] = set()
            q = collections.deque(rev_edges.get(target_rel, []))
            while q:
                cur = q.popleft()
                if cur in visited:
                    continue
                visited.add(cur)
                for nxt in rev_edges.get(cur, []):
                    if nxt not in visited:
                        q.append(nxt)
            return sorted(visited)

        transitive_map = {k: _transitive_includers(k) for k in sorted(rev_edges.keys())}
        max_include_depth = _compute_shader_max_depth(fwd_edges)

        top_headers: list[dict[str, Any]] = []
        ranked_headers = sorted(
            rev_edges.keys(),
            key=lambda k: (-len(transitive_map.get(k, [])), -len(rev_edges.get(k, [])), k),
        )
        for hdr in ranked_headers[:5]:
            hdr_trans = transitive_map.get(hdr, [])
            hdr_fams: dict[str, int] = collections.Counter()
            hdr_exts: dict[str, int] = collections.Counter()
            for r in hdr_trans:
                after = r.split("shaders/", 1)[-1] if "shaders/" in r else r
                hdr_fams[after.split("/", 1)[0]] += 1
                hdr_exts[Path(r).suffix.lower()] += 1
            top_headers.append({
                "rel_path": hdr,
                "name": os.path.basename(hdr),
                "direct_includers": len(rev_edges.get(hdr, [])),
                "transitive_includers": len(hdr_trans),
                "families": dict(hdr_fams),
                "extensions": dict(hdr_exts),
            })

        # Generic shader JSON config -> shader source bindings
        shader_stem_set = {os.path.splitext(os.path.basename(r))[0] for r in shader_texts}
        json_binding_count = 0
        for rel, jp in shader_jsons:
            try:
                j = json.loads(jp.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(j, dict):
                continue
            v_name = str(j.get("vertex") or "").split("/")[-1]
            f_name = str(j.get("fragment") or "").split("/")[-1]
            if (v_name and v_name in shader_stem_set) or (f_name and f_name in shader_stem_set):
                json_binding_count += 1

        # Generic shader processor/compiler discovery + DevFlags scan
        shader_processors: list[dict[str, Any]] = []
        dev_flags_raw: list[dict[str, Any]] = []
        seen_flags: set[str] = set()
        java_texts: dict[str, str] = {}
        java_main_set = {r for r, _ in java_main}

        for rel, jf in java_scan_pool + java_test:
            if rel in java_texts:
                continue
            try:
                txt = jf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            java_texts[rel] = txt
            _scan_dev_flags_in_text(rel, txt, dev_flags_raw, seen_flags)
            roles: list[str] = []
            if "moj_import" in txt or '"#include"' in txt or "'#include'" in txt:
                roles.append("preprocessor")
            if "shaderc_compile" in txt or "glslang" in txt or "vkCreateShaderModule" in txt:
                roles.append("spirv_compiler")
            if roles and rel in java_main_set:
                shader_processors.append({
                    "rel_path": rel,
                    "lines": len(txt.splitlines()),
                    "roles": roles,
                })

        if len(dev_flags_raw) < 20:
            for rel, fp in flag_scan_files:
                try:
                    raw_b = fp.read_bytes()
                    if not any(tok in raw_b for tok in (b"getenv", b"environ", b"process.env", b"env::var", b"Getenv")):
                        continue
                    _scan_dev_flags_in_text(rel, raw_b.decode("utf-8", errors="replace"), dev_flags_raw, seen_flags)
                except OSError:
                    continue

        dev_flags_raw.sort(key=lambda x: (x.get("priority", 1), x["file"], x["line"]))
        dev_flags = [
            {k: v for k, v in item.items() if k != "priority"}
            for item in dev_flags_raw[:24]
        ]

        # Standalone tools/ & validators discovery
        tools_validators: list[dict[str, Any]] = []
        for rel, tf in sorted(tool_candidates, key=lambda x: x[0]):
            try:
                t_txt = java_texts.get(rel)
                if t_txt is None:
                    t_txt = tf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            stem = tf.stem
            is_val_name = bool(_TOOLS_NAME_RE.search(stem))
            has_entry = bool(_TOOLS_ENTRY_RE.search(t_txt))
            if is_val_name or has_entry:
                tools_validators.append({
                    "rel_path": rel,
                    "name": tf.name,
                    "lang": EXT_TO_LANG.get(tf.suffix.lower(), tf.suffix.lower().lstrip(".")),
                    "lines": len(t_txt.splitlines()),
                    "kind": "validator" if is_val_name else "tool",
                })
                if len(tools_validators) >= 40:
                    break

        def _build_java_inv(jitems: list[tuple[str, Path]]) -> list[dict[str, Any]]:
            out_inv: list[dict[str, Any]] = []
            for rel, f in sorted(jitems, key=lambda x: x[0]):
                txt = java_texts.get(rel)
                if txt is None:
                    try:
                        txt = f.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                cd = inv_contracts[rel][0] if rel in inv_contracts else None
                out_inv.append({
                    "file": rel,
                    "name": f.name,
                    "rel_display": _compact_rel_test_name(rel),
                    "lines": len(txt.splitlines()),
                    "hint": _extract_java_inventory_hint(f, root_p, txt, contract_dict=cd),
                })
            return out_inv

        test_inv = _build_java_inv(java_test)
        if polyglot_tests:
            poly_rels = [r for r, _ in polyglot_tests[:40]]
            poly_contracts = eff_cache.get_batch_contracts(poly_rels) if (eff_cache is not None and poly_rels) else {}
            for rel, pf in sorted(polyglot_tests, key=lambda x: x[0])[:40]:
                cd_pair = poly_contracts.get(rel)
                cd = cd_pair[0] if cd_pair else None
                tl = cd["total_lines"] if cd else len(pf.read_text(encoding="utf-8", errors="replace").splitlines())
                hint_syms: list[str] = []
                if cd:
                    for cl in cd.get("classes") or []:
                        for m in cl.get("methods") or []:
                            if m["name"] not in hint_syms:
                                hint_syms.append(m["name"])
                            if len(hint_syms) >= 3:
                                break
                        if len(hint_syms) >= 3:
                            break
                test_inv.append({
                    "file": rel,
                    "name": pf.name,
                    "rel_display": rel,
                    "lines": tl,
                    "hint": ", ".join(hint_syms[:2]),
                })

        dev_inv = _build_java_inv(java_dev)

        result: dict[str, Any] = {
            "repo_root": str(root_p),
            "repo_fp": eff_repo_fp,
            "fp_sha1": eff_repo_fp,
            "cache_hit": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "polyglot_manifests": polyglot,
            "mixins": mixin_data,
            "mixin_targets": mixin_targets,
            "dev_flags": dev_flags,
            "tools_validators": tools_validators,
            "shader_dag": {
                "total_source_shaders": len([r for r in shader_texts if r.startswith("src/main/")]) or len(shader_texts),
                "total_shader_jsons": len(shader_jsons),
                "json_binding_count": json_binding_count,
                "max_include_depth": max_include_depth,
                "top_headers": top_headers,
                "include_targets": {os.path.basename(k): len(v) for k, v in sorted(rev_edges.items(), key=lambda x: -len(x[1]))},
                "forward_edges": fwd_edges,
                "reverse_edges": {k: sorted(v) for k, v in rev_edges.items()},
                "transitive_includers": transitive_map,
                "shader_processors": shader_processors,
            },
            "test_inventory": test_inv,
            "dev_inventory": dev_inv,
        }
        result["compact_md"] = render_manifest_markdown(result)
        result["compact_md_bytes"] = _utf8_len(result["compact_md"])

        if eff_cache is not None:
            try:
                eff_cache.set_manifest_cache(result, key=cache_key)
            except Exception:
                pass
        if reg is not None:
            reg.set(root_p, ace_common.SLOT_MANIFEST_DATA, (cur_watch_gen, eff_repo_fp, result))

        return result
    finally:
        if own_cache and eff_cache is not None:
            eff_cache.close()
