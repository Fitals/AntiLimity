#!/usr/bin/env python3
"""ACE v8.0 Production Semantic Contracts, Breadcrumbs, Adaptive Batch Read/Grep,
and Cross-Ecosystem Manifest + Transitive Shader #include Graph.

Key invariants:
  - ZERO unguarded top-level `import tree_sitter*` (all grammars loaded lazily via
    `ace_common.load_portable_treesitter()` / `ace_common.get_ts_parser()`).
  - Supports 15 languages (Java, Python, C, C++, C#, JS, TS, TSX, Rust, Go, GLSL,
    Kotlin, Lua, JSON, WGSL) with clean pure-stdlib fallback on non-3.12 Python.
  - Zero-staleness SQLite `contract_cards` + `manifest_cache` tables keyed by
    `(rel_path, mtime_ns, size_bytes)`.
  - Adaptive-budget `batch_read` & `batch_grep` strictly capped <= 9,200 B inline
    (0% @h:xx spill death spirals).
  - Never skips `target`/`build`/`dist`/`out`/`bin`/`obj` inside `src/`.
"""

from __future__ import annotations

import ast as _py_ast
import collections
import fnmatch
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Iterable

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ace_common

MAX_BATCH_BYTES = 9_200
DEFAULT_MANIFEST_MAX_BYTES = 4_500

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

_ALWAYS_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".gradle", "node_modules", "__pycache__",
    ".venv", ".venv_ace", "venv", ".idea", ".vs", "ace_cache",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt",
})
_BUILD_ROOT_SKIP_DIRS = frozenset({"build", "target", "dist", "out", "bin", "obj", "run", "logs"})
_SHADER_EXTS = frozenset({".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom", ".tesc", ".tese", ".wgsl"})
_GLSL_INC_RE = re.compile(r'^[ \t]*#\s*(?:include|moj_import)\s*[<"]([^">\r\n]+)[>"]', re.MULTILINE)


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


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


def default_contracts_db_path(repo_root: str | Path) -> Path:
    """Return canonical per-repo SQLite contracts DB path inside ace_cache."""
    rid, _ = ace_common.ace_repo_id(str(repo_root))
    return ace_common.ACE_CACHE_DIR / f"contracts_{rid}.db"


def default_batch_fts_db_path(repo_root: str | Path) -> Path:
    """Return canonical per-repo SQLite FTS5 trigram DB path for batch_grep."""
    rid, _ = ace_common.ace_repo_id(str(repo_root))
    return ace_common.ACE_CACHE_DIR / f"batch_fts_{rid}.db"


def walk_repo_clean(repo_root: str | Path) -> list[Path]:
    """Walk repo skipping VCS/build roots WITHOUT ever skipping source packages named target/build/dist/out/bin/obj inside src/."""
    out: list[Path] = []
    root_resolved = Path(repo_root).resolve()
    for dp, dns, fns in os.walk(root_resolved):
        rel_dp = Path(dp).relative_to(root_resolved)
        in_src = "src" in {p.lower() for p in rel_dp.parts}
        dns[:] = sorted(
            d for d in dns
            if d.lower() not in _ALWAYS_SKIP_DIRS
            and (in_src or d.lower() not in _BUILD_ROOT_SKIP_DIRS)
        )
        for fn in sorted(fns):
            out.append(Path(dp) / fn)
    return out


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
    """Indexes *.mixins.json files in a repo (preferring src/ over build/, never skipping src/*/target/)."""

    def __init__(self, repo_root: str | Path):
        self.repo_root = Path(repo_root).resolve()
        self.by_fqcn: dict[str, MixinEntry] = {}
        self.by_simple: dict[str, list[MixinEntry]] = {}
        self.manifest_files: list[str] = []
        self.meta_by_manifest: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        candidates: list[Path] = []
        src_dir = self.repo_root / "src"
        search_root = src_dir if src_dir.is_dir() else self.repo_root
        for dp, dns, fns in os.walk(search_root):
            rel_dp = Path(dp).relative_to(self.repo_root)
            in_src = "src" in {p.lower() for p in rel_dp.parts}
            dns[:] = sorted(
                d for d in dns
                if d.lower() not in _ALWAYS_SKIP_DIRS
                and (in_src or d.lower() not in _BUILD_ROOT_SKIP_DIRS)
            )
            for fn in sorted(fns):
                fl = fn.lower()
                if "mixin" in fl and fl.endswith(".json"):
                    candidates.append(Path(dp) / fn)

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

    for idx, ln in enumerate(lines):
        ln_no = idx + 1
        st = ln.strip()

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
                m_an = re.match(r"^@([A-Za-z_][\w.]*)(?:\(([^)]*)\))?\s*", rest)
                if not m_an:
                    break
                aname = m_an.group(1).split(".")[-1]
                atext = m_an.group(0).strip()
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
                    hazard = False
                    init_preview = ""
                    if is_static and dv is not None and not _is_pure_literal_expr(dv):
                        hazard = True
                        init_preview = val_txt[:44]
                        clinit_hazards.append(f"{fname}={init_preview}@L{fline}")
                        is_strict_haz, haz_expr = classify_static_init_expr(val_txt)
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
                        "init": _compact_ws(_node_text(src, dv))[:72] if dv is not None else "",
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

    for idx, ln in enumerate(lines, 1):
        raw_st = ln.strip()
        clean_st = clean_lines[idx - 1].strip() if idx - 1 < len(clean_lines) else ""
        if clean_st.startswith("#version"):
            version = clean_st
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

    for idx, ln in enumerate(lines, 1):
        raw_st = ln.strip()
        clean_st = clean_lines[idx - 1].strip() if idx - 1 < len(clean_lines) else ""
        if clean_st.startswith("#version"):
            version = clean_st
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
            })
        elif ch.type == "declaration":
            raw_d = _compact_ws(_strip_c_comments_preserve_lines(_node_text(src, ch)))
            if not raw_d:
                continue
            if raw_d.startswith("struct "):
                structs.append({"text": raw_d[:100], "start_line": ch.start_point[0] + 1, "end_line": ch.end_point[0] + 1})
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
    structs: list[dict[str, Any]] = []
    bindings: list[dict[str, Any]] = []
    funcs: list[dict[str, Any]] = []

    for i, ln in enumerate(lines):
        st = ln.strip()
        m_s = re.match(r"^struct\s+([A-Za-z_]\w*)", st)
        if m_s:
            end_l = _find_brace_end_lines(lines, i)
            structs.append({"name": m_s.group(1), "start_line": i + 1, "end_line": end_l})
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
            end_l = _find_brace_end_lines(lines, i)
            funcs.append({
                "name": m_f.group(1),
                "qualname": m_f.group(1),
                "return_type": (m_f.group(3) or "void").strip(),
                "params": m_f.group(2),
                "annotations": anns,
                "start_line": ann_start,
                "decl_line": i + 1,
                "end_line": end_l,
                "body_sha1": _body_sha1_lines(lines, ann_start, end_l),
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
            "fields": [{"name": b["text"], "type": "binding", "modifiers": [], "annotations": [], "line": b["line"]} for b in bindings],
            "methods": funcs,
        }],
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
                fields.append({
                    "name": str(k),
                    "type": vtype,
                    "modifiers": [],
                    "annotations": [],
                    "line": key_lines.get(str(k), 1),
                    "clinit_hazard": False,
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
        "glsl": None,
    }


def _extract_generic_fallback(src: bytes, rel_path: str, lang: str) -> dict[str, Any]:
    text = src.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total_lines = len(lines)
    classes: list[dict[str, Any]] = []
    top_methods: list[dict[str, Any]] = []
    import_count = 0

    if lang == "python":
        try:
            tree = _py_ast.parse(text)
            for node in tree.body:
                if isinstance(node, (_py_ast.Import, _py_ast.ImportFrom)):
                    import_count += 1
                elif isinstance(node, _py_ast.ClassDef):
                    mths = []
                    for item in node.body:
                        if isinstance(item, (_py_ast.FunctionDef, _py_ast.AsyncFunctionDef)):
                            el = getattr(item, "end_lineno", item.lineno) or item.lineno
                            mths.append({
                                "name": item.name,
                                "qualname": f"{node.name}.{item.name}",
                                "return_type": "",
                                "params": "()",
                                "modifiers": [],
                                "annotations": [],
                                "start_line": item.lineno,
                                "decl_line": item.lineno,
                                "end_line": el,
                                "body_sha1": _body_sha1_lines(lines, item.lineno, el),
                                "nulls_fields": [],
                            })
                    cel = getattr(node, "end_lineno", node.lineno) or node.lineno
                    classes.append({
                        "kind": "class",
                        "name": node.name,
                        "qualname": node.name,
                        "fqcn": node.name,
                        "is_nested": False,
                        "modifiers": [],
                        "annotations": [],
                        "extends": [],
                        "implements": [],
                        "start_line": node.lineno,
                        "decl_line": node.lineno,
                        "end_line": cel,
                        "body_sha1": _body_sha1_lines(lines, node.lineno, cel),
                        "mixin_badge": None,
                        "ann_counts": {},
                        "clinit_hazards": [],
                        "fields": [],
                        "methods": mths,
                    })
                elif isinstance(node, (_py_ast.FunctionDef, _py_ast.AsyncFunctionDef)):
                    el = getattr(node, "end_lineno", node.lineno) or node.lineno
                    top_methods.append({
                        "name": node.name,
                        "qualname": node.name,
                        "return_type": "",
                        "params": "()",
                        "modifiers": [],
                        "annotations": [],
                        "start_line": node.lineno,
                        "decl_line": node.lineno,
                        "end_line": el,
                        "body_sha1": _body_sha1_lines(lines, node.lineno, el),
                        "nulls_fields": [],
                    })
        except SyntaxError:
            pass
    elif lang == "lua":
        for i, ln in enumerate(lines):
            st = ln.strip()
            mf = re.match(r"^(?:local\s+)?function\s+([A-Za-z_][\w.:]*)\s*(\([^)]*\))", st)
            if mf:
                top_methods.append({
                    "name": mf.group(1),
                    "qualname": mf.group(1),
                    "return_type": "",
                    "params": mf.group(2),
                    "modifiers": ["local"] if st.startswith("local ") else [],
                    "annotations": [],
                    "start_line": i + 1,
                    "decl_line": i + 1,
                    "end_line": i + 1,
                    "body_sha1": _body_sha1_lines(lines, i + 1, i + 1),
                    "nulls_fields": [],
                })
    else:
        clean_lines = _strip_c_comments_preserve_lines(text).splitlines()
        for i, ln in enumerate(clean_lines):
            st = ln.strip()
            if st.startswith(("#include", "import ", "using ", "use ")):
                import_count += 1
                continue
            mt = re.match(
                r"^(?:(?:export|pub|public|private|internal|abstract|sealed|data|open)\s+)*"
                r"(class|struct|trait|interface|enum|impl|type|object)\s+([A-Za-z_]\w*)",
                st,
            )
            if mt:
                end_l = _find_brace_end_lines(clean_lines, i)
                classes.append({
                    "kind": mt.group(1),
                    "name": mt.group(2),
                    "qualname": mt.group(2),
                    "fqcn": mt.group(2),
                    "is_nested": False,
                    "modifiers": [],
                    "annotations": [],
                    "extends": [],
                    "implements": [],
                    "start_line": i + 1,
                    "decl_line": i + 1,
                    "end_line": end_l,
                    "body_sha1": _body_sha1_lines(lines, i + 1, end_l),
                    "mixin_badge": None,
                    "ann_counts": {},
                    "clinit_hazards": [],
                    "fields": [],
                    "methods": [],
                })
                continue
            mf = re.match(
                r"^(?:(?:export|pub|public|private|protected|static|async|virtual|inline|suspend|override)\s+)*"
                r"(?:(?:fn|func|fun|function)\s+(?:\([^)]*\)\s*)?|(?:[A-Za-z_][\w:<>*&\s]*?\s+))([A-Za-z_]\w*)\s*(\([^)]*\))",
                st,
            )
            if mf and mf.group(1) not in ("if", "for", "while", "switch", "catch", "return", "sizeof"):
                end_l = _find_brace_end_lines(clean_lines, i)
                top_methods.append({
                    "name": mf.group(1),
                    "qualname": mf.group(1),
                    "return_type": "",
                    "params": mf.group(2),
                    "modifiers": [],
                    "annotations": [],
                    "start_line": i + 1,
                    "decl_line": i + 1,
                    "end_line": end_l,
                    "body_sha1": _body_sha1_lines(lines, i + 1, end_l),
                    "nulls_fields": [],
                })

    if top_methods:
        classes.insert(0, {
            "kind": "module",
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
            "end_line": total_lines,
            "body_sha1": _body_sha1_lines(lines, 1, total_lines),
            "mixin_badge": None,
            "ann_counts": {},
            "clinit_hazards": [],
            "fields": [],
            "methods": top_methods,
        })

    return {
        "rel_path": rel_path,
        "lang": lang,
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": "",
        "import_count": import_count,
        "ann_counts": {},
        "classes": classes,
        "glsl": None,
        "fallback": True,
    }


def _extract_generic_ts_contract(src: bytes, rel_path: str, lang: str) -> dict[str, Any]:
    """Tree-sitter contract extractor for C/C++, Python, C#, JS/TS/TSX, Rust, Go, Kotlin, Lua."""
    if lang == "json":
        return _extract_json_contract(src, rel_path)
    parser = ace_common.get_ts_parser(lang)
    if parser is None:
        return _extract_wgsl_fallback(src, rel_path) if lang == "wgsl" else _extract_generic_fallback(src, rel_path, lang)
    tree = parser.parse(src)
    raw_lines = src.decode("utf-8", errors="replace").splitlines()
    total_lines = src.count(b"\n") + (0 if (src and src.endswith(b"\n")) else (1 if src else 0))

    classes: list[dict[str, Any]] = []
    top_methods: list[dict[str, Any]] = []
    top_fields: list[dict[str, Any]] = []
    package = ""
    import_count = 0

    type_nodes = {
        "class_definition", "class_declaration", "class_specifier", "struct_specifier",
        "struct_item", "trait_item", "enum_item", "impl_item", "interface_declaration",
        "struct_declaration", "record_declaration", "enum_declaration", "type_declaration",
        "object_declaration",
    }
    func_nodes = {
        "function_definition", "function_declaration", "method_declaration",
        "method_definition", "function_item", "constructor_declaration", "arrow_function",
    }
    import_nodes = {
        "import_statement", "import_from_statement", "import_declaration", "import_header",
        "using_directive", "use_declaration", "preproc_include",
    }

    def first_ident(node: Any) -> str:
        nm = node.child_by_field_name("name")
        if nm is not None:
            return _compact_ws(_node_text(src, nm))
        for ch in node.children:
            if ch.type in (
                "identifier", "simple_identifier", "type_identifier", "package_identifier",
                "field_identifier", "property_identifier", "qualified_identifier", "dot_index_expression",
                "method_index_expression",
            ):
                return _compact_ws(_node_text(src, ch))
            if ch.type == "function_declarator":
                return first_ident(ch)
        return "<anon>"

    def extract_fn(node: Any, parent_qual: str, decorators: list[str] | None = None) -> dict[str, Any]:
        fn_name = first_ident(node)
        params_n = (
            node.child_by_field_name("parameters")
            or node.child_by_field_name("formal_parameters")
            or node.child_by_field_name("function_value_parameters")
        )
        if params_n is None:
            for ch in node.children:
                if ch.type in ("function_declarator", "declarator"):
                    params_n = ch.child_by_field_name("parameters")
                    break
                if ch.type in ("function_value_parameters", "parameters"):
                    params_n = ch
                    break
        params = _compact_ws(_node_text(src, params_n)) if params_n else "()"
        ret_n = node.child_by_field_name("return_type") or node.child_by_field_name("type") or node.child_by_field_name("result")
        ret = _compact_ws(_node_text(src, ret_n)).lstrip("->:").strip() if ret_n else ""
        mods: list[str] = []
        for ch in node.children:
            if ch.type in ("visibility_modifier", "modifier", "modifiers", "storage_class_specifier", "type_qualifier", "accessibility_modifier"):
                mods.append(_compact_ws(_node_text(src, ch)))
        s_ln = node.start_point[0] + 1
        e_ln = node.end_point[0] + 1
        return {
            "name": fn_name,
            "qualname": f"{parent_qual}.{fn_name}" if parent_qual else fn_name,
            "return_type": ret,
            "params": params[:100],
            "modifiers": mods,
            "annotations": decorators or [],
            "start_line": s_ln,
            "decl_line": s_ln,
            "end_line": e_ln,
            "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
            "nulls_fields": [],
        }

    def walk(node: Any, cur_cls: dict[str, Any] | None = None) -> None:
        nonlocal package, import_count
        t = node.type
        if t in import_nodes:
            import_count += 1
            return
        if t in ("package_clause", "package_header", "namespace_definition", "namespace_declaration"):
            nm = first_ident(node)
            if not package:
                package = nm
        if t == "decorated_definition":
            decs = [_compact_ws(_node_text(src, c)) for c in node.children if c.type == "decorator"]
            for c in node.children:
                if c.type in func_nodes:
                    fn = extract_fn(c, cur_cls["qualname"] if cur_cls else "", decs)
                    fn["start_line"] = node.start_point[0] + 1
                    fn["body_sha1"] = _body_sha1_lines(raw_lines, fn["start_line"], fn["end_line"])
                    (cur_cls["methods"] if cur_cls else top_methods).append(fn)
                elif c.type in type_nodes:
                    walk(c, cur_cls)
            return
        if t in type_nodes:
            cname = first_ident(node)
            if t == "impl_item":
                tn = node.child_by_field_name("type")
                cname = _compact_ws(_node_text(src, tn)) if tn else cname
            elif t == "type_declaration":
                spec = next((c for c in node.children if c.type == "type_spec"), None)
                if spec:
                    cname = first_ident(spec)
            qual = f"{cur_cls['qualname']}.{cname}" if cur_cls else cname
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            cls_obj: dict[str, Any] = {
                "kind": t.split("_")[0],
                "name": cname,
                "qualname": qual,
                "fqcn": f"{package}.{qual}" if package else qual,
                "is_nested": cur_cls is not None,
                "modifiers": [],
                "annotations": [],
                "extends": [],
                "implements": [],
                "start_line": s_ln,
                "decl_line": s_ln,
                "end_line": e_ln,
                "body_sha1": _body_sha1_lines(raw_lines, s_ln, e_ln),
                "mixin_badge": None,
                "ann_counts": {},
                "clinit_hazards": [],
                "fields": [],
                "methods": [],
            }
            classes.append(cls_obj)
            for ch in node.children:
                if ch.is_named:
                    walk(ch, cls_obj)
            return
        if t in func_nodes:
            fn = extract_fn(node, cur_cls["qualname"] if cur_cls else "")
            (cur_cls["methods"] if cur_cls else top_methods).append(fn)
            return
        if cur_cls is not None and t in ("field_declaration", "public_field_definition", "field_definition", "property_declaration"):
            txt = _compact_ws(_node_text(src, node)).rstrip(";")
            cur_cls["fields"].append({
                "name": txt[:80], "type": "", "modifiers": [], "annotations": [],
                "line": node.start_point[0] + 1, "clinit_hazard": False,
            })
            return
        for ch in node.children:
            if ch.is_named:
                walk(ch, cur_cls)

    walk(tree.root_node, None)
    if top_methods or top_fields:
        classes.insert(0, {
            "kind": "module",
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
            "end_line": total_lines,
            "body_sha1": _body_sha1_lines(raw_lines, 1, total_lines),
            "mixin_badge": None,
            "ann_counts": {},
            "clinit_hazards": [],
            "fields": top_fields,
            "methods": top_methods,
        })

    return {
        "rel_path": rel_path,
        "lang": lang,
        "total_lines": total_lines,
        "size_bytes": len(src),
        "package": package,
        "import_count": import_count,
        "ann_counts": {},
        "classes": classes,
        "glsl": None,
    }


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
        return _extract_java_contract(src, rel, mixin_reg)
    if lang == "glsl":
        return _extract_glsl_contract(src, rel)
    if lang == "json":
        return _extract_json_contract(src, rel)
    if lang in EXT_TO_LANG.values():
        return _extract_generic_ts_contract(src, rel, lang)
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


def format_contract_card(contract: dict[str, Any], level: int = 0) -> str:
    """Format a contract dict into an ultra-compact typed contract card (level 0=full, 1=compact, 2=summary)."""
    rel = contract["rel_path"]
    tl = contract["total_lines"]
    lang = contract["lang"]
    pkg = contract.get("package", "")
    lines_out: list[str] = []

    hdr = f"=== {rel} ({tl}L, {lang}"
    if pkg:
        hdr += f", pkg={pkg}"
    if contract.get("import_count"):
        hdr += f", imports={contract['import_count']}"
    hdr += ") ==="
    lines_out.append(hdr)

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
        if level == 0 and g["uniforms_io"]:
            for u in g["uniforms_io"][:16]:
                lines_out.append(f"  io@L{u['line']}: {u['text']}")
        elif g["uniforms_io"]:
            lines_out.append(f"  io_decls: {len(g['uniforms_io'])}")
        for fn in g["functions"]:
            c_tag = f" calls=[{','.join(fn['calls'][:6])}]" if fn.get("calls") else ""
            p_s = fn["params"] if level == 0 else _short_params(fn["params"])
            lines_out.append(f"  fn {fn['return_type']} {fn['name']}{p_s} L{fn['start_line']}-L{fn['end_line']}{c_tag}")
        return "\n".join(lines_out)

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
        mods = " ".join(cls.get("modifiers") or [])
        ext = f" extends {','.join(cls['extends'])}" if cls.get("extends") else ""
        imp = f" implements {','.join(cls['implements'])}" if cls.get("implements") else ""
        badge = f" {cls['mixin_badge']}" if cls.get("mixin_badge") else ""
        mixin_loc = f" {cls['mixin_target']}@L{cls['mixin_ann_line']}" if cls.get("mixin_ann_line") else ""
        lines_out.append(
            f"  [{cls['kind']}] {mods + ' ' if mods else ''}{cls['qualname']}{ext}{imp} L{cls['start_line']}-L{cls['end_line']}{mixin_loc}{badge}"
        )
        if cls.get("clinit_hazards"):
            lines_out.append(f"    [CLINIT_HAZARD: {'; '.join(cls['clinit_hazards'])}]")

        cac = cls.get("ann_counts") or {}
        if cac and len(contract.get("classes") or []) > 1:
            cparts = []
            for an, cnt in sorted(cac.items(), key=lambda kv: (-kv[1]["total"], kv[0])):
                if an in ("Shadow", "Inject", "Overwrite", "Redirect", "ModifyVariable"):
                    cparts.append(f"@{an}:{cnt['total']}({cnt['fields']}f,{cnt['methods']}m)")
            if cparts:
                lines_out.append(f"    cls_anns: {', '.join(cparts)}")

        flds = cls.get("fields") or []
        if flds:
            if level == 0:
                for f in flds:
                    fa = " ".join(f"@{a}" for a in f.get("annotations") or [])
                    fm = " ".join(f.get("modifiers") or [])
                    ft = f.get("type", "")
                    hz = f" [CLINIT:{f['init_preview']}]" if f.get("clinit_hazard") else ""
                    prefix = " ".join(x for x in (fa, fm, ft) if x)
                    lines_out.append(f"    F {prefix} {f['name']} @L{f['line']}{hz}")
            elif level == 1:
                f_items = []
                for f in flds:
                    fa = "".join(f"@{a} " for a in (f.get("annotations") or []) if a in ("Shadow", "Final"))
                    fm = "".join(m[0] for m in (f.get("modifiers") or []) if m in ("public", "private", "protected", "static", "final", "volatile"))
                    f_items.append(f"{fa}{fm}:{f.get('type','')} {f['name']}@L{f['line']}")
                lines_out.append(f"    fields({len(flds)}): " + "; ".join(f_items))
            else:
                f_names = [f"{f['name']}@L{f['line']}" for f in flds[:24]]
                more = f" +{len(flds)-24}" if len(flds) > 24 else ""
                lines_out.append(f"    fields({len(flds)}): {', '.join(f_names)}{more}")

        mths = cls.get("methods") or []
        if mths:
            if level == 0:
                for m in mths:
                    ma = " ".join(m.get("annotations") or [])
                    mm = " ".join(m.get("modifiers") or [])
                    ret = m.get("return_type", "")
                    null_tag = f" [nulls:{','.join(m['nulls_fields'])}]" if m.get("nulls_fields") else ""
                    hdr_m = " ".join(x for x in (ma, mm, ret) if x)
                    lines_out.append(f"    M {hdr_m} {m['name']}{m['params']} L{m['start_line']}-L{m['end_line']}{null_tag}")
            elif level == 1:
                for m in mths:
                    ma = " ".join(f"@{a}" for a in (m.get("ann_names") or []) if a != "Override")
                    mm = " ".join(m.get("modifiers") or [])
                    ret = m.get("return_type", "")
                    sp = _short_params(m.get("params", "()"))
                    null_tag = f" [nulls:{','.join(m['nulls_fields'])}]" if m.get("nulls_fields") else ""
                    hdr_m = " ".join(x for x in (ma, mm, ret) if x)
                    lines_out.append(f"    M {hdr_m} {m['name']}{sp} L{m['start_line']}-L{m['end_line']}{null_tag}")
            else:
                m_items = []
                for m in mths:
                    null_tag = f"[nulls:{','.join(m['nulls_fields'])}]" if m.get("nulls_fields") else ""
                    m_items.append(f"{m['name']}(L{m['start_line']}-L{m['end_line']}){null_tag}")
                lines_out.append(f"    methods({len(mths)}): " + ", ".join(m_items))

    return "\n".join(lines_out)


class ContractCache:
    """Zero-staleness SQLite Contract Card cache (`contract_cards` + `manifest_cache` tables).

    Keyed by `(rel_path, mtime_ns, size_bytes)`. Strictly read-only SELECT on cache hits.
    """

    def __init__(self, repo_root: str | Path, db_path: str | Path | None = None):
        self.repo_root = Path(repo_root).resolve()
        self.db_path = Path(db_path) if db_path is not None else default_contracts_db_path(self.repo_root)
        self._mixin_reg: MixinRegistry | None = None
        self.mem_cache: dict[str, tuple[int, int, dict[str, Any], str]] = {}
        self._con = ace_common.connect_sqlite_wal(
            self.db_path,
            ddl=(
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
            schema_tag="contract_cache_v1",
            timeout=10.0,
            isolation_level=None,
            foreign_keys=True,
        )

    def __enter__(self) -> "ContractCache":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    @property
    def mixin_reg(self) -> MixinRegistry:
        if self._mixin_reg is None:
            self._mixin_reg = MixinRegistry(self.repo_root)
        return self._mixin_reg

    @mixin_reg.setter
    def mixin_reg(self, val: MixinRegistry) -> None:
        self._mixin_reg = val

    def get_manifest_cache(self, key: str = "repo_manifest_v1") -> dict[str, Any] | None:
        row = self._con.execute(
            "SELECT payload_json FROM manifest_cache WHERE key=?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        try:
            data = json.loads(row[0])
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def set_manifest_cache(self, payload: dict[str, Any], key: str = "repo_manifest_v1") -> None:
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        ace_common.sqlite_write_immediate(
            self._con,
            self.db_path,
            lambda: self._con.execute(
                "INSERT OR REPLACE INTO manifest_cache (key, updated_ns, payload_json) VALUES (?, ?, ?)",
                (key, time.time_ns(), encoded),
            ),
        )

    def close(self) -> None:
        try:
            self._con.close()
        except Exception:
            pass

    def get_contract(self, rel_path: str, bypass_mem: bool = False) -> tuple[dict[str, Any], str]:
        rel = rel_path.replace("\\", "/")
        abs_p = self.repo_root / rel
        st = abs_p.stat()
        mtime_ns, size_bytes = st.st_mtime_ns, st.st_size

        if not bypass_mem and rel in self.mem_cache:
            cm, cs, cdict, ccard = self.mem_cache[rel]
            if cm == mtime_ns and cs == size_bytes:
                return cdict, ccard

        row = self._con.execute(
            "SELECT mtime_ns, size_bytes, contract_json, card_l0 FROM contract_cards WHERE rel_path=?",
            (rel,),
        ).fetchone()
        if row is not None and row[0] == mtime_ns and row[1] == size_bytes:
            cdict = json.loads(row[2])
            ccard = row[3]
            self.mem_cache[rel] = (mtime_ns, size_bytes, cdict, ccard)
            return cdict, ccard

        cdict = extract_contract(abs_p, self.repo_root, self.mixin_reg)
        ccard = format_contract_card(cdict, level=0)
        cjson = json.dumps(cdict, separators=(",", ":"))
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
        self.mem_cache[rel] = (mtime_ns, size_bytes, cdict, ccard)
        return cdict, ccard

    def get_batch_contracts(self, rel_paths: Iterable[str], bypass_mem: bool = False) -> dict[str, tuple[dict[str, Any], str]]:
        rels = [r.replace("\\", "/") for r in rel_paths]
        stats: dict[str, tuple[int, int]] = {}
        for r in rels:
            p = self.repo_root / r
            if p.is_file():
                st = p.stat()
                stats[r] = (st.st_mtime_ns, st.st_size)

        results: dict[str, tuple[dict[str, Any], str]] = {}
        need_db: list[str] = []
        for r, (mt, sz) in stats.items():
            if not bypass_mem and r in self.mem_cache:
                cm, cs, cd, cc = self.mem_cache[r]
                if cm == mt and cs == sz:
                    results[r] = (cd, cc)
                    continue
            need_db.append(r)

        need_parse: list[str] = []
        if need_db:
            for i in range(0, len(need_db), 400):
                chunk = need_db[i:i + 400]
                qmarks = ",".join("?" * len(chunk))
                rows = self._con.execute(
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
                        self.mem_cache[r] = (mt, sz, cd, cc)
                    else:
                        need_parse.append(r)

        if need_parse:
            inserts = []
            for r in need_parse:
                abs_p = self.repo_root / r
                mt, sz = stats[r]
                cd = extract_contract(abs_p, self.repo_root, self.mixin_reg)
                cc = format_contract_card(cd, level=0)
                results[r] = (cd, cc)
                self.mem_cache[r] = (mt, sz, cd, cc)
                inserts.append((r, mt, sz, cd["lang"], cd["total_lines"], json.dumps(cd, separators=(",", ":")), cc))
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

        return results


# =============================================================================
# Component 2: Enclosing-Symbol Breadcrumbs + Adaptive Batch Read & Batch Grep
# =============================================================================

def find_enclosing_symbols(contract: dict[str, Any], start: int, end: int) -> tuple[list[str], str, str | None]:
    """Return (enclosing_method_descriptions, compact_class_fields, mixin_badge)."""
    enclosing: list[str] = []
    field_summaries: list[str] = []
    badge: str | None = None

    if contract.get("lang") == "glsl" and contract.get("glsl"):
        for fn in contract["glsl"]["functions"]:
            if fn["start_line"] <= end and fn["end_line"] >= start:
                enclosing.append(f"{fn['name']}(L{fn['start_line']}-L{fn['end_line']})")
        incs = [i["target"] for i in contract["glsl"]["includes"]]
        return enclosing or ["<top-level>"], (f"includes=[{','.join(incs)}]" if incs else ""), None

    best_cls = None
    for cls in contract.get("classes") or []:
        if cls["start_line"] <= end and cls["end_line"] >= start:
            best_cls = cls
            if cls.get("mixin_badge"):
                badge = cls["mixin_badge"]
            for m in cls.get("methods") or []:
                if m["start_line"] <= end and m["end_line"] >= start:
                    enclosing.append(f"{cls['qualname']}.{m['name']}(L{m['start_line']}-L{m['end_line']})")
    if not enclosing and best_cls is not None:
        enclosing.append(f"{best_cls['qualname']}(L{best_cls['start_line']}-L{best_cls['end_line']})")
    if best_cls is not None:
        for f in (best_cls.get("fields") or [])[:8]:
            ft = f.get("type", "")
            field_summaries.append(f"{ft} {f['name']}@L{f['line']}".strip())
        if len(best_cls.get("fields") or []) > 8:
            field_summaries.append(f"+{len(best_cls['fields'])-8}more")
    return enclosing or ["<top-level>"], ", ".join(field_summaries), badge


def enclosing_symbols_for_range(
    contract: dict[str, Any],
    start_line: int | None,
    end_line: int | None,
) -> list[dict[str, Any]]:
    """Return structured AST symbols enclosing `[start_line, end_line]` with exact `[start_line, end_line, body_sha1]`."""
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
            })
            for m in cls.get("methods") or []:
                syms.append({
                    "kind": m.get("kind", "method"),
                    "name": m["name"],
                    "qualname": m["qualname"],
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    "body_sha1": m.get("body_sha1", ""),
                })
    if not syms:
        return []
    type_kinds = {"class", "interface", "enum", "record", "struct", "trait", "impl", "module", "wgsl_module", "json"}
    if start_line is None or end_line is None:
        top_types = [s for s in syms if s["kind"] in type_kinds and "." not in s["qualname"]]
        return top_types[:1] if top_types else syms[:1]

    s_i, e_i = int(start_line), int(end_line)
    m_hits = [
        s for s in syms
        if s["kind"] in ("method", "ctor", "function") and s["end_line"] >= s_i and s["start_line"] <= e_i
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


def read_with_breadcrumbs(
    repo_root: str | Path,
    rel_path: str,
    start: int,
    end: int,
    cache: ContractCache | None = None,
) -> str:
    """Read lines [start, end] with automatic 1-line enclosing-symbol & total-lines breadcrumb."""
    root_p = Path(repo_root).resolve()
    rel = rel_path.replace("\\", "/")
    abs_p = Path(rel) if os.path.isabs(rel) else (root_p / rel)
    if not abs_p.is_file():
        return f"// [ERROR: file not found: {rel}]"
    disp_rel = _norm_rel(abs_p, root_p)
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
            enclosing_s = ", ".join(enc_list[:4])
            if len(enc_list) > 4:
                enclosing_s += f" (+{len(enc_list)-4} more)"
            if badge:
                badge_s = f" | {badge}"
        except Exception:
            pass

    parts = [f"file: {disp_rel} (total {total} lines){oob_note}", f"enclosing: {enclosing_s}"]
    if fields_s:
        parts.append(f"class_fields: {fields_s}")
    breadcrumb = f"// [{' | '.join(parts)}{badge_s}]"

    out = [breadcrumb]
    for ln_no in range(s, e + 1):
        out.append(f"{ln_no:4d}: {lines[ln_no - 1]}")
    return "\n".join(out)


def parse_batch_item_spec(spec: str | dict[str, Any], default_mode: str = "contract") -> dict[str, Any]:
    """Parse canonical batch_read item DSL or dict:
      Canonical:
        - 'relpath@contract' (or '@outline') -> mode='contract'
        - 'relpath::SymbolName'              -> mode='symbol', symbol='SymbolName'
        - 'relpath:10-80' (or ':L10-L80')    -> mode='lines', start=10, end=80
        - 'relpath' (bare)                   -> mode=default_mode
      Aliases:
        - 'relpath:contract' / ':outline'    -> mode='contract'
        - 'relpath#SymbolName'               -> mode='symbol', symbol='SymbolName'
    """
    eff_default = str(default_mode or "contract").strip().lower()
    if eff_default not in ("contract", "outline", "lines", "symbol"):
        eff_default = "contract"
    if isinstance(spec, dict):
        d = dict(spec)
        if "mode" not in d:
            if "start" in d or "end" in d:
                d["mode"] = "lines"
            elif d.get("symbol"):
                d["mode"] = "symbol"
            else:
                d["mode"] = eff_default
        return d

    s = str(spec or "").strip()
    if "::" in s:
        p, sym = s.split("::", 1)
        return {"path": p.strip(), "mode": "symbol", "symbol": sym.strip()}
    if "#" in s:
        p, sym = s.split("#", 1)
        return {"path": p.strip(), "mode": "symbol", "symbol": sym.strip()}
    if s.endswith("@contract") or s.endswith("@outline"):
        p, _ = s.rsplit("@", 1)
        return {"path": p.strip(), "mode": "contract"}
    if s.endswith(":contract") or s.endswith(":outline"):
        p, _ = s.rsplit(":", 1)
        return {"path": p.strip(), "mode": "contract"}
    m = re.match(r"^(.+?):L?(\d+)(?:\s*-\s*L?(\d+))?$", s)
    if m:
        st = int(m.group(2))
        en = int(m.group(3)) if m.group(3) else st + 40
        return {"path": m.group(1).strip(), "mode": "lines", "start": st, "end": en}
    return {"path": s, "mode": eff_default}


def _extract_symbol_slice(
    repo_root: Path,
    rel_path: str,
    symbol: str,
    cache: ContractCache,
) -> tuple[str, int, int, int]:
    rel = rel_path.replace("\\", "/")
    abs_p = repo_root / rel
    if not abs_p.is_file():
        return f"// [ERROR: file not found: {rel}]", 0, 0, 0
    contract, _ = cache.get_contract(rel)
    total = contract["total_lines"]
    sym_low = symbol.lower()
    matches: list[tuple[int, int]] = []
    if contract["lang"] == "glsl" and contract.get("glsl"):
        for fn in contract["glsl"]["functions"]:
            if fn["name"].lower() == sym_low:
                matches.append((fn["start_line"], fn["end_line"]))
    else:
        for cls in contract.get("classes") or []:
            if cls["name"].lower() == sym_low or cls["qualname"].lower() == sym_low:
                matches.append((cls["start_line"], cls["end_line"]))
            for m in cls.get("methods") or []:
                if m["name"].lower() == sym_low or m["qualname"].lower() == sym_low or m["qualname"].lower().endswith("." + sym_low):
                    matches.append((m["start_line"], m["end_line"]))
    if not matches:
        return (
            f"// [file: {rel} (total {total} lines) | symbol '{symbol}' NOT FOUND; returning L2 contract]\n"
            + format_contract_card(contract, level=2),
            1,
            total,
            total,
        )
    s_ln, e_ln = matches[0]
    txt = read_with_breadcrumbs(repo_root, rel, s_ln, e_ln, cache=cache)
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


def batch_read(
    root: str | Path,
    items: list[str | dict[str, Any]],
    default_mode: str = "contract",
    max_bytes: int = MAX_BATCH_BYTES,
    *,
    cache: ContractCache | None = None,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Adaptive-budget multi-item batch reader strictly bounded <= min(max_bytes, 9200) B inline (0% spills!).

    Canonical DSL items under `root`:
      - `relpath@contract` (or bare `relpath` using `default_mode`, or alias `:contract`)
      - `relpath::SymbolName` (or alias `#SymbolName`)
      - `relpath:10-80` (lines slice with automatic enclosing-symbol breadcrumb)
    """
    repo_root = Path(root).resolve()
    cap = max(512, min(int(max_bytes or MAX_BATCH_BYTES), MAX_BATCH_BYTES))
    own_cache = cache is None
    eff_cache = cache if cache is not None else ContractCache(repo_root, db_path=db_path)

    try:
        parsed = [parse_batch_item_spec(it, default_mode=default_mode) for it in (items or [])]
        resolved_items: list[tuple[dict[str, Any], Path | None, str]] = []
        code_rels: list[str] = []
        for it in parsed:
            abs_p, rel = _safe_resolve_under_root(repo_root, str(it.get("path") or ""))
            resolved_items.append((it, abs_p, rel))
            if abs_p is not None and abs_p.is_file() and abs_p.suffix.lower() in EXT_TO_LANG:
                code_rels.append(rel)

        if code_rels:
            eff_cache.get_batch_contracts(code_rels)

        rendered: list[dict[str, Any]] = []
        for idx, (it, abs_p, rel) in enumerate(resolved_items):
            mode = str(it.get("mode") or default_mode).strip().lower()
            if abs_p is None:
                txt = f"// [SECURITY_DENY: path escapes root: {it.get('path')}]"
                rendered.append({"idx": idx, "rel": rel, "mode": mode, "prio": 1, "tiers": [txt], "total_lines": 0})
                continue
            if not abs_p.is_file():
                txt = f"// [MISSING: {rel}]"
                rendered.append({"idx": idx, "rel": rel, "mode": mode, "prio": 1, "tiers": [txt], "total_lines": 0})
                continue
            if mode in ("contract", "outline"):
                if abs_p.suffix.lower() in EXT_TO_LANG:
                    cdict, card0 = eff_cache.get_contract(rel)
                    card1 = format_contract_card(cdict, level=1)
                    card2 = format_contract_card(cdict, level=2)
                    rendered.append({
                        "idx": idx, "rel": rel, "mode": "contract", "prio": int(it.get("priority", 1)),
                        "tiers": [card0, card1, card2], "total_lines": cdict["total_lines"],
                    })
                else:
                    raw_lines = abs_p.read_text(encoding="utf-8", errors="replace").splitlines()
                    tl = len(raw_lines)
                    full = read_with_breadcrumbs(repo_root, rel, 1, min(tl, 120), cache=eff_cache)
                    short = read_with_breadcrumbs(repo_root, rel, 1, min(tl, 25), cache=eff_cache)
                    rendered.append({"idx": idx, "rel": rel, "mode": "contract", "prio": 1, "tiers": [full, short], "total_lines": tl})
            elif mode == "symbol":
                sym = str(it.get("symbol", ""))
                txt, s_ln, e_ln, tl = _extract_symbol_slice(repo_root, rel, sym, eff_cache)
                rendered.append({
                    "idx": idx, "rel": rel, "mode": "symbol", "prio": int(it.get("priority", 3)),
                    "tiers": [txt], "total_lines": tl, "start": s_ln, "end": e_ln,
                })
            else:
                s_ln = int(it.get("start", 1))
                e_ln = int(it.get("end", s_ln + 60))
                txt = read_with_breadcrumbs(repo_root, rel, s_ln, e_ln, cache=eff_cache)
                tl = len(abs_p.read_text(encoding="utf-8", errors="replace").splitlines())
                rendered.append({
                    "idx": idx, "rel": rel, "mode": "lines", "prio": int(it.get("priority", 2)),
                    "tiers": [txt], "total_lines": tl, "start": s_ln, "end": min(tl, e_ln),
                })

        header = f"# BATCH_READ root={repo_root.name} items={len(rendered)} budget={cap}B\n"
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
                truncated_flags[i] = True
                r = rendered[i]
                lines = txt.splitlines()
                footer_tpl = f"... [budget-capped {r['rel']} (total {r['total_lines']}L); read next slice explicitly]"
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
                if r["mode"] in ("lines", "symbol") and r["total_lines"] > 0:
                    footer = f"... [budget-capped at L{last_ln_seen} of {r['total_lines']}L; next: {r['rel']}:{last_ln_seen+1}-{r.get('end', r['total_lines'])}]"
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
            "per_item_meta": [
                {
                    "rel": rendered[i]["rel"],
                    "mode": rendered[i]["mode"],
                    "tier": tier_idx[i],
                    "truncated": truncated_flags[i],
                    "total_lines": rendered[i]["total_lines"],
                }
                for i in range(len(rendered))
            ],
        }
    finally:
        if own_cache:
            eff_cache.close()


class FastTrigramGrepIndex:
    """Zero-staleness SQLite FTS5 trigram index honoring `src/` package preservation."""

    TEXT_EXTS = set(EXT_TO_LANG.keys()) | {
        ".gradle", ".toml", ".properties", ".md", ".txt", ".accesswidener",
        ".mcmeta", ".xml", ".yml", ".yaml", ".cfg", ".ini", ".cmake", ".bat", ".ps1", ".sh",
    }

    def __init__(self, repo_root: str | Path, db_path: str | Path | None = None):
        self.repo_root = Path(repo_root).resolve()
        self.db_path = Path(db_path) if db_path is not None else default_batch_fts_db_path(self.repo_root)
        self._con = ace_common.connect_sqlite_wal(
            self.db_path,
            ddl=(
                """CREATE TABLE IF NOT EXISTS fts_files (
                    id INTEGER PRIMARY KEY,
                    rel_path TEXT UNIQUE NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    size_bytes INTEGER NOT NULL
                )""",
                """CREATE VIRTUAL TABLE IF NOT EXISTS fts_content USING fts5(
                    rel_path UNINDEXED,
                    content,
                    tokenize='trigram'
                )""",
            ),
            schema_tag="batch_fts_v1",
            timeout=10.0,
            isolation_level=None,
            foreign_keys=False,
        )
        self._sync()

    def close(self) -> None:
        try:
            self._con.close()
        except Exception:
            pass

    def _sync(self) -> None:
        existing = {
            r[0]: (r[1], r[2], r[3])
            for r in self._con.execute("SELECT rel_path, id, mtime_ns, size_bytes FROM fts_files")
        }
        seen: set[str] = set()
        to_upsert: list[tuple[str, int, int, str]] = []
        for p in walk_repo_clean(self.repo_root):
            if p.suffix.lower() not in self.TEXT_EXTS and p.name not in ("CMakeLists.txt", "Makefile", "Dockerfile"):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_size > 2_000_000:
                continue
            rel = _norm_rel(p, self.repo_root)
            seen.add(rel)
            prev = existing.get(rel)
            if prev is not None and prev[1] == st.st_mtime_ns and prev[2] == st.st_size:
                continue
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:8192]:
                continue
            txt = raw.decode("utf-8", errors="replace")
            to_upsert.append((rel, st.st_mtime_ns, st.st_size, txt))

        deleted = [rel for rel in existing if rel not in seen]
        if to_upsert or deleted:
            def _do_sync() -> None:
                for rel in deleted:
                    self._con.execute("DELETE FROM fts_content WHERE rel_path=?", (rel,))
                    self._con.execute("DELETE FROM fts_files WHERE rel_path=?", (rel,))
                for rel, mt, sz, txt in to_upsert:
                    self._con.execute("DELETE FROM fts_content WHERE rel_path=?", (rel,))
                    self._con.execute("INSERT OR REPLACE INTO fts_files(rel_path, mtime_ns, size_bytes) VALUES (?,?,?)", (rel, mt, sz))
                    self._con.execute("INSERT INTO fts_content(rel_path, content) VALUES (?,?)", (rel, txt))
            ace_common.sqlite_write_immediate(self._con, self.db_path, _do_sync)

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
        if not is_regex and len(q_s) >= 3:
            escaped = q_s.replace('"', '""')
            cand_rels = [
                r[0] for r in self._con.execute(
                    'SELECT rel_path FROM fts_content WHERE content MATCH ?',
                    (f'"{escaped}"',),
                )
            ]
        else:
            lits = re.findall(r"[A-Za-z0-9_./]{3,}", q_s)
            if lits and "|" not in q_s:
                tok = max(lits, key=len).replace('"', '""')
                cand_rels = [
                    r[0] for r in self._con.execute(
                        'SELECT rel_path FROM fts_content WHERE content MATCH ?',
                        (f'"{tok}"',),
                    )
                ]
            else:
                cand_rels = [r[0] for r in self._con.execute("SELECT rel_path FROM fts_files")]

        if glob_pat:
            gl = glob_pat.lower()
            cand_rels = [
                r for r in cand_rels
                if fnmatch.fnmatch(r.lower(), gl) or fnmatch.fnmatch(os.path.basename(r).lower(), gl)
            ]

        rx = re.compile(q_s) if is_regex else None
        hits: list[Any] = []
        total = 0
        for rel in sorted(cand_rels):
            p = self.repo_root / rel
            if not p.is_file():
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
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
    fts: FastTrigramGrepIndex | None = None,
    cache: ContractCache | None = None,
    fts_db_path: str | Path | None = None,
    contracts_db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Adaptive-budget multi-query batch grep strictly <= min(max_bytes, 9200) B inline (0% spills!)."""
    repo_root = Path(root).resolve()
    cap = max(512, min(int(max_bytes or MAX_BATCH_BYTES), MAX_BATCH_BYTES))
    own_fts = fts is None
    eff_fts = fts if fts is not None else FastTrigramGrepIndex(repo_root, db_path=fts_db_path)
    own_cache = cache is None and contracts_db_path is not None
    eff_cache = cache if cache is not None else (ContractCache(repo_root, db_path=contracts_db_path) if contracts_db_path is not None else None)

    try:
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

        header = f"# BATCH_GREP root={repo_root.name} queries={len(parsed_q)} budget={cap}B\n"
        per_q_raw: list[tuple[str, int, list[tuple[str, int, str, bool]]]] = []
        hit_code_rels: set[str] = set()
        for pq in parsed_q:
            tot, hits = eff_fts.search_one(
                pq["query"],
                is_regex=pq["regex"],
                glob_pat=pq["glob"],
                limit=pq["limit"],
                include_comment_flag=True,
            )
            per_q_raw.append((pq["query"], tot, hits))
            for h in hits:
                rel = h[0]
                if Path(rel).suffix.lower() in EXT_TO_LANG:
                    hit_code_rels.add(rel)

        # Warm enclosing-symbol contracts for hit files if cache available
        if eff_cache is not None and hit_code_rels:
            eff_cache.get_batch_contracts(sorted(hit_code_rels))

        avail = max(256, cap - _utf8_len(header) - 16 * max(1, len(parsed_q)))
        per_q_cap = max(220, avail // max(1, len(parsed_q)))

        built_full: list[str] = []
        for q_str, tot, hits in per_q_raw:
            files_cnt = len({h[0] for h in hits})
            lines = [f"## Q[{q_str}] total={tot} hits_shown={len(hits)} files={files_cnt}"]
            for rel, ln_no, snip, is_cmt in hits:
                enc = ""
                if eff_cache is not None and rel in eff_cache.mem_cache:
                    cd = eff_cache.mem_cache[rel][2]
                    es, _, _ = find_enclosing_symbols(cd, ln_no, ln_no)
                    if es and es[0] != "<top-level>":
                        enc = f" [{es[0]}]"
                cmt = " [comment]" if is_cmt else ""
                lines.append(f"  {rel}:L{ln_no}{enc}{cmt}: {snip}")
            built_full.append("\n".join(lines))

        sections: list[str] = []
        if sum(_utf8_len(s) for s in built_full) <= avail:
            sections = built_full
        else:
            rem = avail
            small_idx: set[int] = set()
            for i, s in enumerate(built_full):
                sb = _utf8_len(s)
                if sb <= per_q_cap:
                    small_idx.add(i)
                    rem -= sb
            big_cnt = max(1, len(built_full) - len(small_idx))
            big_cap = max(200, rem // big_cnt)
            for i, (q_str, tot, hits) in enumerate(per_q_raw):
                if i in small_idx:
                    sections.append(built_full[i])
                    continue
                dir_counts: dict[str, int] = {}
                for h in hits:
                    d = "/".join(h[0].split("/")[:3])
                    dir_counts[d] = dir_counts.get(d, 0) + 1
                top_dirs = ", ".join(f"{k}({v})" for k, v in sorted(dir_counts.items(), key=lambda kv: -kv[1])[:5])
                out_lines = [f"## Q[{q_str}] total={tot} dirs=[{top_dirs}]"]
                used = _utf8_len(out_lines[0] + "\n")
                shown = 0
                for rel, ln_no, snip, is_cmt in hits:
                    enc = ""
                    if eff_cache is not None and rel in eff_cache.mem_cache:
                        cd = eff_cache.mem_cache[rel][2]
                        es, _, _ = find_enclosing_symbols(cd, ln_no, ln_no)
                        if es and es[0] != "<top-level>":
                            enc = f" [{es[0]}]"
                    cmt = " [comment]" if is_cmt else ""
                    ln_s = f"  {rel}:L{ln_no}{enc}{cmt}: {snip}"
                    lb = _utf8_len(ln_s + "\n")
                    if used + lb + 64 > big_cap:
                        break
                    out_lines.append(ln_s)
                    used += lb
                    shown += 1
                if shown < tot:
                    out_lines.append(f"  ... [+{tot - shown} more matches; narrow via glob/path]")
                sections.append("\n".join(out_lines))

        text = header + "\n".join(sections)
        if _utf8_len(text) > cap:
            text = ace_common._truncate_utf8_head(text, cap - 4, prefer_newline=True) + "\n..."
        tb = _utf8_len(text)
        return {
            "text": text,
            "bytes": tb,
            "max_bytes": cap,
            "query_count": len(parsed_q),
            "spilled": False,
        }
    finally:
        if own_fts:
            eff_fts.close()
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


def scan_java_mixins(java_files: list[Path] | list[tuple[str, Path]], repo_root: Path) -> list[dict[str, Any]]:
    """Find EVERY @Mixin class on disk (top-level AND nested $Inner) via Tree-sitter Java AST,
    with clean comment-stripped lexical fallback when tree_sitter is unavailable (113/113 parity).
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
    return results


def _parse_mixin_plugin(plugin_path: Path, repo_root: Path) -> dict[str, Any]:
    txt = plugin_path.read_text(encoding="utf-8", errors="replace")
    rel = _norm_rel(plugin_path, repo_root)
    families: dict[str, list[str]] = {}
    for m in re.finditer(r"String\[\]\[\]\s+(\w+)\s*=\s*\{([^;]+)\}", txt):
        fname = m.group(1)
        ids = re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\}', m.group(2))
        families[fname] = [f"{a}({b})" for a, b in ids]

    cond_rules: list[dict[str, Any]] = []
    plines = txt.splitlines()
    for i, ln in enumerate(plines):
        if "simple.equals(" in ln and "!simple.equals(" not in ln:
            mnames = re.findall(r'simple\.equals\("([^"]+)"\)', ln)
            window = "\n".join(plines[i : min(len(plines), i + 4)])
            next_branch = window.find("else if", 10)
            if next_branch > 0:
                window = window[:next_branch]
            prop_m = re.search(r'off\("([^"]+)"\)', window)
            fam_m = re.search(r'firstPresent\((\w+)\)', window)
            if mnames and (prop_m or fam_m):
                cond_rules.append({
                    "mixins": mnames,
                    "sys_prop": f"-Dengine.{prop_m.group(1)}=false" if prop_m else "",
                    "mod_family": fam_m.group(1) if fam_m else "",
                })

    exempt = re.findall(r'!simple\.equals\("([^"]+)"\)', txt)
    settings_flag = re.findall(r'\\?"(\w+)\\?":\s*false', txt)
    has_rules_cfg = "MixinRulesConfig" in txt
    return {
        "rel_path": rel,
        "lines": len(plines),
        "families": families,
        "conditional_mixins": cond_rules,
        "engine_toggle_flag": settings_flag[0] if settings_flag else "",
        "engine_exempt_mixins": exempt,
        "external_rules_config": "MixinRulesConfig (mixins.properties + mod metadata options)" if has_rules_cfg else "",
    }


def _parse_polyglot_manifests(files: list[Path], repo_root: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for f in files:
        rel = _norm_rel(f, repo_root)
        nm = f.name
        if nm == "gradle.properties" and "/" not in rel:
            props = {}
            for ln in f.read_text(encoding="utf-8", errors="replace").splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and "=" in s:
                    k, v = s.split("=", 1)
                    props[k.strip()] = v.strip()
            out["gradle_properties"] = {"rel_path": rel, "props": props}
        elif nm == "build.gradle" and "/" not in rel:
            txt = f.read_text(encoding="utf-8", errors="replace")
            rel_m = re.search(r"options\.release\s*=\s*(\d+)", txt)
            mc_cfgs = re.findall(r'mixinConfig\s+"([^"]+)"', txt)
            aw_m = re.search(r'accessWidenerPath\s*=\s*file\("([^"]+)"\)', txt)
            tasks = re.findall(r'tasks\.register\("([^"]+)",\s*JavaExec\)[\s\S]{0,220}?mainClass\s*=\s*"([^"]+)"', txt)
            map_entries = re.findall(r'(\w+)\s*:\s*"(dev\.[^"]+Check)"', txt)
            all_tasks = {t: cls for t, cls in tasks}
            for t, cls in map_entries:
                all_tasks[t] = cls
            out["build_gradle"] = {
                "rel_path": rel,
                "lines": len(txt.splitlines()),
                "java_release": int(rel_m.group(1)) if rel_m else None,
                "mixin_configs": mc_cfgs,
                "access_widener": aw_m.group(1) if aw_m else "",
                "test_tasks_count": len(all_tasks),
                "test_tasks": all_tasks,
            }
        elif nm == "mods.toml" and rel.startswith("src/main/"):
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
        elif nm == "package.json" and "/" not in rel:
            try:
                j = json.loads(f.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            out["package_json"] = {
                "rel_path": rel,
                "name": j.get("name", ""),
                "version": j.get("version", ""),
                "scripts": list((j.get("scripts") or {}).keys()),
                "deps_count": len(j.get("dependencies") or {}),
                "dev_deps_count": len(j.get("devDependencies") or {}),
            }
        elif nm == "Cargo.toml" and "/" not in rel:
            txt = f.read_text(encoding="utf-8", errors="replace")
            nm_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', txt)
            ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', txt)
            ed_m = re.search(r'(?m)^edition\s*=\s*"([^"]+)"', txt)
            out["cargo_toml"] = {
                "rel_path": rel,
                "name": nm_m.group(1) if nm_m else "",
                "version": ver_m.group(1) if ver_m else "",
                "edition": ed_m.group(1) if ed_m else "",
            }
        elif nm == "CMakeLists.txt" and "/" not in rel:
            txt = f.read_text(encoding="utf-8", errors="replace")
            proj_m = re.search(r"project\s*\(\s*([^\s\)]+)", txt, re.I)
            targets = re.findall(r"add_(?:executable|library)\s*\(\s*([^\s\)]+)", txt, re.I)
            out["cmake"] = {"rel_path": rel, "project": proj_m.group(1) if proj_m else "", "targets": targets}
        elif nm == "pyproject.toml" and "/" not in rel:
            txt = f.read_text(encoding="utf-8", errors="replace")
            nm_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', txt)
            ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', txt)
            out["pyproject_toml"] = {
                "rel_path": rel,
                "name": nm_m.group(1) if nm_m else "",
                "version": ver_m.group(1) if ver_m else "",
            }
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


def _extract_java_inventory_hint(path: Path, root_p: Path, text: str) -> str:
    """Build compact 1-line AST top-imports/methods hint for test/dev Java inventory."""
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
        card = extract_contract(path, root_p)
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


def render_manifest_markdown(data: dict[str, Any], max_bytes: int = DEFAULT_MANIFEST_MAX_BYTES) -> str:
    """Render compact <= 4,500 B zero-LLM-token manifest & transitive shader DAG report."""
    lines: list[str] = ["# ACE Manifest & Shader DAG Summary (0 LLM tok)"]

    pm = data.get("polyglot_manifests") or {}
    if "gradle_properties" in pm or "build_gradle" in pm:
        gp = (pm.get("gradle_properties") or {}).get("props") or {}
        bg = pm.get("build_gradle") or {}
        mt = pm.get("mods_toml") or {}
        lines.append(
            f"- **Build/Mod**: `mod={mt.get('modId','?')}` v`{gp.get('mod_version','?')}` | "
            f"MC `{gp.get('minecraft_version','?')}` Forge `{gp.get('forge_version','?')}` LWJGL `{gp.get('lwjgl_version','?')}` "
            f"| Java `{bg.get('java_release','?')}` | AW `{bg.get('access_widener','-')}` | Gradle checks `{bg.get('test_tasks_count',0)}`"
        )
    for k in ("package_json", "cargo_toml", "cmake", "pyproject_toml"):
        if k in pm:
            lines.append(f"- **{k}**: `{json.dumps(pm[k], ensure_ascii=False, separators=(',',':'))}`")

    mx = data.get("mixins") or {}
    if mx:
        unreg = mx.get("unregistered_on_disk") or []
        unreg_s = ", ".join(f"`{u['fqn']}` ({u['rel_path']}:L{u['line']})" for u in unreg) or "none"
        lines.append(
            f"- **Mixins (`{mx['manifest_path']}`)**: **{mx['registered_total']} registered** "
            f"(mixins={mx['counts'].get('mixins',0)}, client={mx['counts'].get('client',0)}, server={mx['counts'].get('server',0)}), "
            f"on-disk AST `@Mixin`={mx['on_disk_total']}, missing={len(mx.get('missing_on_disk') or [])}, "
            f"**UNREGISTERED ({len(unreg)})**: {unreg_s}"
        )
        pr = mx.get("plugin_rules") or {}
        if pr:
            fams_s = "; ".join(f"{k}=[{','.join(v)}]" for k, v in (pr.get("families") or {}).items())
            conds = [f"{'/'.join(c['mixins'])}({c['sys_prop']}|{c['mod_family']})" for c in (pr.get("conditional_mixins") or [])]
            lines.append(
                f"- **MixinPlugin (`{pr['rel_path']}`, {pr['lines']}L)**: flag=`{pr.get('engine_toggle_flag')}:false` "
                f"(exempt: {','.join(pr.get('engine_exempt_mixins') or [])}); {fams_s}; "
                f"rules: {'; '.join(conds)}; ext=`{pr.get('external_rules_config')}`"
            )

    sd = data.get("shader_dag") or {}
    fg = sd.get("fog_glsl") or {}
    if fg.get("path"):
        lines.append(
            f"- **Shader DAG (`fog.glsl`)**: **{fg['transitive_includers']} active `#include` includers** "
            f"(families: {fg['families']}, exts: {fg['extensions']}; total src shaders={sd['total_source_shaders']}); "
            f"**{fg['fog_linked_json_configs']}** fog-linked JSON configs ({fg['fog_linked_json_families']}, "
            f"+{len(fg['fog_uniform_only_jsons'])} uniform-only: {', '.join(fg['fog_uniform_only_jsons'])}) / {sd['total_shader_jsons']} total JSONs"
        )
        lines.append(
            f"- **`linear_fog_fade`**: def `{fg['linear_fog_fade_def']}`; **{len(fg['linear_fog_fade_call_sites'])} call sites**: "
            + ", ".join(f"`{c}`" for c in fg["linear_fog_fade_call_sites"])
        )
        jsc = [f"`{os.path.basename(c['rel_path'])}`({c['lines']}L:{'+'.join(c['roles'])})" for c in (sd.get("java_shader_classes") or [])]
        if jsc:
            lines.append(f"- **Java Shader Preprocessor/Compiler**: {', '.join(jsc)}")
        mh = sd.get("multihop_test_proof") or {}
        if mh.get("target"):
            lines.append(
                f"- **Transitive Multi-Hop Proof**: `{os.path.basename(mh['target'])}` <- direct {len(mh['direct_includers'])}, "
                f"transitive {len(mh['transitive_includers'])} ({', '.join(os.path.basename(x) for x in mh['transitive_includers'])})"
            )
    elif sd.get("total_source_shaders", 0) > 0:
        inc_t = sd.get("include_targets") or {}
        top_inc = ", ".join(f"`{k}`({v})" for k, v in list(inc_t.items())[:8]) or "none"
        lines.append(f"- **Shader DAG**: {sd['total_source_shaders']} shaders, {sd.get('total_shader_jsons', 0)} JSONs; top `#include` targets: {top_inc}")

    def _fmt_inv_item(x: dict[str, Any]) -> str:
        hint = str(x.get("hint") or "").strip()
        if hint:
            return f"`{x['name']}` ({x['lines']}L) [{hint}]"
        return f"`{x['name']}` ({x['lines']}L)"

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
        _append_inv_line(f"- **`src/test/java/` ({len(ti)} files)** {inv_note}: ", ti, reserve_bytes=di_reserve)
    if di:
        note_part = "" if ti else f" {inv_note}"
        _append_inv_line(f"- **`dev/` ({len(di)} files)**{note_part}: ", di, reserve_bytes=0)

    out = "\n".join(lines)
    if _utf8_len(out) > cap:
        out = ace_common._truncate_utf8_head(out, cap - 4, prefer_newline=True) + "\n..."
    return out


def build_manifest_graph(
    repo_root: str | Path,
    cache_db: str | Path | None = None,
    *,
    use_default_cache: bool = True,
) -> dict[str, Any]:
    """Build (or warm-load with zero-staleness fingerprint) cross-ecosystem manifest & transitive GLSL #include DAG."""
    t0 = time.perf_counter()
    root_p = Path(repo_root).resolve()
    files = walk_repo_clean(root_p)

    fp_items: list[str] = []
    java_main: list[Path] = []
    java_test: list[Path] = []
    java_dev: list[Path] = []
    shader_files: list[Path] = []
    shader_jsons: list[Path] = []
    mixin_jsons: list[Path] = []

    for f in files:
        rel = _norm_rel(f, root_p)
        ext = f.suffix.lower()
        nm = f.name
        is_rel = False
        if ext == ".java":
            if rel.startswith("src/test/java/"):
                java_test.append(f)
                is_rel = True
            elif rel.startswith("src/main/java/"):
                java_main.append(f)
                if "/dev/" in rel[len("src/main/java/"):]:
                    java_dev.append(f)
                is_rel = True
            elif rel.startswith("dev/") or "/dev/" in rel:
                java_dev.append(f)
                is_rel = True
        elif ext in _SHADER_EXTS:
            shader_files.append(f)
            is_rel = True
        elif ext == ".json":
            if nm.endswith("mixins.json"):
                mixin_jsons.append(f)
                is_rel = True
            elif "/shaders/" in rel:
                shader_jsons.append(f)
                is_rel = True
            elif nm == "package.json":
                is_rel = True
        elif nm in ("build.gradle", "gradle.properties", "mods.toml", "fabric.mod.json", "Cargo.toml", "CMakeLists.txt", "pyproject.toml"):
            is_rel = True
        if is_rel:
            try:
                st = f.stat()
                fp_items.append(f"{rel}:{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                pass

    fp_sha1 = hashlib.sha1("\n".join(fp_items).encode("utf-8")).hexdigest()
    cache_key = f"manifest_graph_v2:{str(root_p).lower()}"

    eff_db: Path | None = None
    if cache_db is not None:
        eff_db = Path(cache_db)
    elif use_default_cache:
        eff_db = default_contracts_db_path(root_p)

    if eff_db is not None:
        con = None
        try:
            con = ace_common.connect_sqlite_wal(
                eff_db,
                ddl=(
                    """CREATE TABLE IF NOT EXISTS manifest_cache (
                        key TEXT PRIMARY KEY,
                        updated_ns INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    )""",
                ),
                schema_tag="manifest_cache_v1",
                timeout=10.0,
                isolation_level=None,
                foreign_keys=False,
            )
            row = con.execute("SELECT payload_json FROM manifest_cache WHERE key=?", (cache_key,)).fetchone()
            if row is not None:
                cached = json.loads(row[0])
                if isinstance(cached, dict) and cached.get("fp_sha1") == fp_sha1:
                    cached["cache_hit"] = True
                    cached["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                    return cached
        except Exception:
            pass
        finally:
            if con is not None:
                con.close()

    polyglot = _parse_polyglot_manifests(files, root_p)

    mixin_data: dict[str, Any] = {}
    registered_set: set[str] = set()
    if mixin_jsons:
        mj_path = mixin_jsons[0]
        all_sections: dict[str, list[str]] = {"mixins": [], "client": [], "server": []}
        mpkg = ""
        plugin_fqn = ""
        for mp in mixin_jsons:
            try:
                mj = json.loads(mp.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            pkg_i = str(mj.get("package") or "")
            if not mpkg:
                mpkg = pkg_i
            if not plugin_fqn and mj.get("plugin"):
                plugin_fqn = str(mj.get("plugin"))
            for sec in ("mixins", "client", "server"):
                entries = [f"{pkg_i}.{m}" if (pkg_i and not m.startswith(pkg_i)) else m for m in (mj.get(sec) or [])]
                all_sections[sec].extend(entries)
                registered_set.update(entries)

        on_disk = scan_java_mixins(java_main, root_p)
        on_disk_map = {x["fqn"]: x for x in on_disk}
        unregistered = [x for x in on_disk if x["fqn"] not in registered_set]
        missing_on_disk = sorted(registered_set - set(on_disk_map.keys()))

        plugin_info: dict[str, Any] = {}
        if plugin_fqn:
            plug_rel = Path("src/main/java") / (plugin_fqn.replace(".", "/") + ".java")
            if (root_p / plug_rel).is_file():
                plugin_info = _parse_mixin_plugin(root_p / plug_rel, root_p)

        mixin_data = {
            "manifest_path": _norm_rel(mj_path, root_p),
            "manifest_paths": [_norm_rel(mp, root_p) for mp in mixin_jsons],
            "package": mpkg,
            "plugin": plugin_fqn,
            "registered_total": len(registered_set),
            "registered_list": sorted(registered_set),
            "counts": {k: len(v) for k, v in all_sections.items()},
            "on_disk_total": len(on_disk),
            "on_disk": on_disk,
            "unregistered_on_disk": unregistered,
            "missing_on_disk": missing_on_disk,
            "plugin_rules": plugin_info,
        }

    shader_by_name: dict[str, list[str]] = collections.defaultdict(list)
    shader_texts: dict[str, str] = {}
    for sp in shader_files:
        rel = _norm_rel(sp, root_p)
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

    fog_rel = next((r for r in shader_texts if r.endswith("/shaders/include/fog.glsl") and r.startswith("src/main/")), "")
    fog_direct = sorted(rev_edges.get(fog_rel, [])) if fog_rel else []
    fog_trans = transitive_map.get(fog_rel, []) if fog_rel else []
    fog_fams: dict[str, int] = collections.Counter()
    fog_exts: dict[str, int] = collections.Counter()
    for r in fog_trans:
        after = r.split("shaders/", 1)[-1]
        fog_fams[after.split("/", 1)[0]] += 1
        fog_exts[Path(r).suffix.lower()] += 1

    nest_c = next((r for r in shader_texts if r.endswith("nest_c.glsl")), "")
    nest_c_trans = transitive_map.get(nest_c, []) if nest_c else []

    lff_def = ""
    lff_calls: list[str] = []
    for rel, txt in sorted(shader_texts.items()):
        if "linear_fog_fade" not in txt:
            continue
        for lno, ln in enumerate(txt.splitlines(), 1):
            if "linear_fog_fade" in ln:
                if re.match(r"^\s*float\s+linear_fog_fade\s*\(", ln):
                    lff_def = f"{rel}:{lno}"
                else:
                    lff_calls.append(f"{rel.split('shaders/', 1)[-1]}:{lno}")

    fog_trans_set = set(fog_trans)
    fog_json_linked: list[str] = []
    fog_json_linked_fams: dict[str, int] = collections.Counter()
    fog_json_uniform_only: list[str] = []
    for jp in shader_jsons:
        rel = _norm_rel(jp, root_p)
        txt = jp.read_text(encoding="utf-8", errors="replace")
        try:
            j = json.loads(txt)
        except Exception:
            continue
        v_name = str(j.get("vertex") or "")
        f_name = str(j.get("fragment") or "")
        short_rel = rel.split("shaders/", 1)[-1]
        fam = short_rel.split("/", 1)[0]
        v_hit = any(r.endswith(f"/{v_name.split('/')[-1]}.vsh") for r in fog_trans_set) if v_name else False
        f_hit = any(r.endswith(f"/{f_name.split('/')[-1]}.fsh") for r in fog_trans_set) if f_name else False
        if v_hit or f_hit:
            fog_json_linked.append(short_rel)
            fog_json_linked_fams[fam] += 1
        elif re.search(r"FogStart|FogEnd|FogColor|FogShape", txt):
            fog_json_uniform_only.append(short_rel)

    java_shader_classes: list[dict[str, Any]] = []
    for jf in java_main + java_test:
        txt = jf.read_text(encoding="utf-8", errors="replace")
        roles = []
        if "moj_import" in txt or '"#include"' in txt or "#include" in txt:
            roles.append("preprocessor(#include/moj_import)")
        if "shaderc_compile" in txt:
            roles.append("spirv_compiler(shaderc)")
        if "ShaderLoadUtil" in jf.name:
            roles.append("shader_loader")
        if "ShaderInstanceM" in jf.name:
            roles.append("mc_shader_mixin(FogShape/uniforms)")
        if roles and (jf in java_main or "ShaderProgramCheck" in jf.name):
            java_shader_classes.append({
                "rel_path": _norm_rel(jf, root_p),
                "lines": len(txt.splitlines()),
                "roles": roles,
            })

    def _build_java_inv(jfiles: list[Path]) -> list[dict[str, Any]]:
        out_inv: list[dict[str, Any]] = []
        for f in sorted(jfiles):
            txt = f.read_text(encoding="utf-8", errors="replace")
            out_inv.append({
                "file": _norm_rel(f, root_p),
                "name": f.name,
                "lines": len(txt.splitlines()),
                "hint": _extract_java_inventory_hint(f, root_p, txt),
            })
        return out_inv

    test_inv = _build_java_inv(java_test)
    dev_inv = _build_java_inv(java_dev)

    result: dict[str, Any] = {
        "repo_root": str(root_p),
        "fp_sha1": fp_sha1,
        "cache_hit": False,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "polyglot_manifests": polyglot,
        "mixins": mixin_data,
        "shader_dag": {
            "total_source_shaders": len([r for r in shader_texts if r.startswith("src/main/")]) or len(shader_texts),
            "total_shader_jsons": len(shader_jsons),
            "include_targets": {os.path.basename(k): len(v) for k, v in sorted(rev_edges.items(), key=lambda x: -len(x[1]))},
            "forward_edges": fwd_edges,
            "reverse_edges": {k: sorted(v) for k, v in rev_edges.items()},
            "transitive_includers": transitive_map,
            "fog_glsl": {
                "path": fog_rel,
                "direct_includers": len(fog_direct),
                "transitive_includers": len(fog_trans),
                "families": dict(fog_fams),
                "extensions": dict(fog_exts),
                "linear_fog_fade_def": lff_def,
                "linear_fog_fade_call_sites": lff_calls,
                "fog_linked_json_configs": len(fog_json_linked),
                "fog_linked_json_families": dict(fog_json_linked_fams),
                "fog_uniform_only_jsons": fog_json_uniform_only,
            },
            "multihop_test_proof": {
                "target": nest_c,
                "direct_includers": sorted(rev_edges.get(nest_c, [])) if nest_c else [],
                "transitive_includers": nest_c_trans,
            },
            "java_shader_classes": java_shader_classes,
        },
        "test_inventory": test_inv,
        "dev_inventory": dev_inv,
    }
    result["compact_md"] = render_manifest_markdown(result)
    result["compact_md_bytes"] = _utf8_len(result["compact_md"])

    if eff_db is not None:
        con = None
        try:
            con = ace_common.connect_sqlite_wal(
                eff_db,
                ddl=(
                    """CREATE TABLE IF NOT EXISTS manifest_cache (
                        key TEXT PRIMARY KEY,
                        updated_ns INTEGER NOT NULL,
                        payload_json TEXT NOT NULL
                    )""",
                ),
                schema_tag="manifest_cache_v1",
                timeout=10.0,
                isolation_level=None,
                foreign_keys=False,
            )
            encoded_res = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
            ace_common.sqlite_write_immediate(
                con,
                eff_db,
                lambda: con.execute(
                    "INSERT OR REPLACE INTO manifest_cache(key, updated_ns, payload_json) VALUES (?, ?, ?)",
                    (cache_key, time.time_ns(), encoded_res),
                ),
            )
        except Exception:
            pass
        finally:
            if con is not None:
                con.close()

    return result
