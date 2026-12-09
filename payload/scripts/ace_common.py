#!/usr/bin/env python3
"""Shared ACE v8.0 utilities: unified repo identity, SQLite WAL+incremental vacuum,
cache LRU pruning, portable vendor_py312/venv Tree-sitter loading, BufferedAceStatePool,
symbol-body hashing, Virtual Context Handles (@h:xx), and strict UTF-8 byte clamping.
"""

from __future__ import annotations

import atexit
import collections
import hashlib
import importlib
import os
import re
import site
import sqlite3
import sys
import tempfile
import threading
import time
import warnings
import weakref
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

SCRIPTS_DIR = Path(__file__).resolve().parent
ACE_CACHE_DIR = SCRIPTS_DIR / "ace_cache"
ACE_STATE_DB = ACE_CACHE_DIR / "ace_state.db"
ACE_PIDS_DIR = ACE_CACHE_DIR / "pids"
ACE_VENV_DIR = SCRIPTS_DIR / ".venv_ace"
ACE_BRANCHES_DIR = Path(tempfile.gettempdir()) / "ace_branches"

DEFAULT_MAX_REPO_CACHES = 12
DEFAULT_MAX_CACHE_BYTES = 250 * 1024 * 1024  # 250 MiB

# ACE v8.0 Virtual Context Handles & strict MCP UTF-8 transport cap (LOCKED — GATE 2B P0-1)
# Safely under Antigravity's binary-verified 10,240 B tool-output-max-bytes ceiling.
MAX_MCP_UTF8_BYTES = 9_600
DEFAULT_MAX_HANDLES = 200
DEFAULT_MAX_HANDLES_BYTES = 25 * 1024 * 1024  # 25 MiB
_HANDLE_AUTO_RE = re.compile(r"^@h:(\d+)$")

_TS_LOCK = threading.Lock()
_TS_LOADED = False
_TS_AVAILABLE = False
_TS_MOD: Any = None
_TS_SOURCE = "none"
_TS_LOAD_ERROR = ""
_TS_LANG_CACHE: dict[str, Any] = {}

_TS_GRAMMAR_SPECS: dict[str, tuple[str, str]] = {
    "java": ("tree_sitter_java", "language"),
    "python": ("tree_sitter_python", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
    "c_sharp": ("tree_sitter_c_sharp", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "javascript": ("tree_sitter_javascript", "language"),
    "glsl": ("tree_sitter_glsl", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "rust": ("tree_sitter_rust", "language"),
    "go": ("tree_sitter_go", "language"),
    "lua": ("tree_sitter_lua", "language"),
    "json": ("tree_sitter_json", "language"),
    "wgsl": ("tree_sitter_wgsl", "language"),
}

_HANDLES_SCHEMA_LOCK = threading.Lock()
_HANDLES_SCHEMA_READY: set[str] = set()
_HANDLES_SCHEMA_COLS: dict[str, set[str]] = {}


def norm_path_key(path: str) -> str:
    """Canonical Windows case-folded path matching Win32 LCMapStringEx(INVARIANT, LOWERCASE)."""
    return os.path.normcase(os.path.abspath(path)).rstrip("\\/")


def find_git_root_fast(path: str) -> str | None:
    """Pure-Python upward .git walk (<0.05 ms; handles both .git dir and worktree .git file)."""
    try:
        cur = Path(os.path.realpath(os.path.abspath(path)))
        if cur.is_file():
            cur = cur.parent
        for _ in range(48):
            dot_git = cur / ".git"
            if dot_git.is_dir() or dot_git.is_file():
                return str(cur)
            parent = cur.parent
            if parent == cur:
                break
            cur = parent
    except OSError:
        pass
    return None


def ace_repo_id(root: str) -> tuple[str, str]:
    """Return (repo_id_hex16, canonical_repo_root) unified across ace_graph, ace_fts, ace_state, ace_branch."""
    try:
        real_p = os.path.realpath(os.path.abspath(root))
        if os.path.isfile(real_p):
            real_p = os.path.dirname(real_p)
    except OSError:
        real_p = os.path.abspath(root)
    git_top = find_git_root_fast(real_p)
    anchor = git_top if git_top else real_p
    canon = os.path.normcase(os.path.abspath(anchor)).rstrip("\\/")
    key_str = canon.replace("\\", "/")
    rid = hashlib.sha256(key_str.encode("utf-8", errors="replace")).hexdigest()[:16]
    return rid, canon


_SQLITE_INIT_REGISTRY_LOCK = threading.Lock()
_SQLITE_INIT_PATH_LOCKS: dict[str, threading.Lock] = {}
_SQLITE_SCHEMA_READY: set[tuple[str, str]] = set()


def get_sqlite_path_lock(db_path: str | Path) -> tuple[str, threading.Lock]:
    """Return canonical path key and process-local Lock for serializing WAL/DDL/write init."""
    key = os.path.normcase(os.path.abspath(str(db_path)))
    with _SQLITE_INIT_REGISTRY_LOCK:
        lk = _SQLITE_INIT_PATH_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _SQLITE_INIT_PATH_LOCKS[key] = lk
        return key, lk


def connect_sqlite_wal(
    db_path: str | Path,
    ddl: list[str] | tuple[str, ...] = (),
    schema_tag: str = "",
    timeout: float = 10.0,
    isolation_level: str | None = None,
    foreign_keys: bool = True,
) -> sqlite3.Connection:
    """Open SQLite WAL DB safely under concurrent threads/processes without WAL-init races."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    key, lk = get_sqlite_path_lock(p)
    con = sqlite3.connect(str(p), timeout=timeout, isolation_level=isolation_level)
    try:
        con.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
        if foreign_keys:
            con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA synchronous=NORMAL")
        ready_key = (key, schema_tag) if schema_tag else None
        need_init = (ready_key is None) or (ready_key not in _SQLITE_SCHEMA_READY) or (not p.exists()) or p.stat().st_size == 0
        if not need_init and ddl:
            try:
                sv = int((con.execute("PRAGMA schema_version").fetchone() or (0,))[0])
                if sv == 0:
                    need_init = True
            except Exception:
                need_init = True
        if need_init:
            with lk:
                need_again = (ready_key is None) or (ready_key not in _SQLITE_SCHEMA_READY) or (not p.exists()) or p.stat().st_size == 0
                if not need_again and ddl:
                    try:
                        sv = int((con.execute("PRAGMA schema_version").fetchone() or (0,))[0])
                        if sv == 0:
                            need_again = True
                    except Exception:
                        need_again = True
                if need_again:
                    for attempt in range(25):
                        try:
                            cur = con.execute("PRAGMA journal_mode").fetchone()
                            if not cur or str(cur[0]).lower() != "wal":
                                con.execute("PRAGMA journal_mode=WAL")
                            for stmt in ddl:
                                if stmt.strip():
                                    con.execute(stmt)
                            if isolation_level is not None:
                                con.commit()
                            if ready_key is not None:
                                _SQLITE_SCHEMA_READY.add(ready_key)
                            break
                        except sqlite3.OperationalError as exc:
                            msg = str(exc).lower()
                            if ("locked" in msg or "busy" in msg) and attempt < 24:
                                try:
                                    con.rollback()
                                except Exception:
                                    pass
                                time.sleep(min(0.015 * (attempt + 1), 0.25))
                                continue
                            raise
        return con
    except Exception:
        try:
            con.close()
        except Exception:
            pass
        raise


def sqlite_write_immediate(con: sqlite3.Connection, db_path: str | Path, fn: Callable[[], Any]) -> Any:
    """Execute a write batch inside BEGIN IMMEDIATE with per-path lock and SQLITE_BUSY backoff."""
    _key, lk = get_sqlite_path_lock(db_path)
    with lk:
        for attempt in range(25):
            started = False
            try:
                if not con.in_transaction:
                    con.execute("BEGIN IMMEDIATE")
                    started = True
                res = fn()
                if started or con.in_transaction:
                    con.execute("COMMIT")
                return res
            except sqlite3.OperationalError as exc:
                if started or con.in_transaction:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < 24:
                    time.sleep(min(0.015 * (attempt + 1), 0.25))
                    continue
                raise
            except Exception:
                if started or con.in_transaction:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                raise


def open_sqlite_wal(db_path: str | Path, init_wal: bool = False, timeout: float = 10.0) -> sqlite3.Connection:
    """Open SQLite with busy_timeout=10000, synchronous=NORMAL, foreign_keys=ON, and optional WAL+incremental vacuum."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p), timeout=timeout, isolation_level=None)
    con.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA synchronous=NORMAL")
    if init_wal:
        _key, lk = get_sqlite_path_lock(p)
        with lk:
            for attempt in range(25):
                try:
                    try:
                        av = int(con.execute("PRAGMA auto_vacuum").fetchone()[0])
                        if av == 0:
                            con.execute("PRAGMA auto_vacuum=INCREMENTAL")
                    except Exception:
                        pass
                    cur = con.execute("PRAGMA journal_mode").fetchone()
                    if not cur or str(cur[0]).lower() != "wal":
                        con.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt < 24:
                        time.sleep(min(0.015 * (attempt + 1), 0.25))
                        continue
                    raise
    return con


def maybe_incremental_vacuum(con: sqlite3.Connection, pages: int = 200) -> None:
    """Reclaim deleted pages cheaply when auto_vacuum=INCREMENTAL is active."""
    try:
        con.execute(f"PRAGMA incremental_vacuum({int(pages)})")
    except Exception:
        pass


def prune_repo_caches(
    cache_dir: str | Path = ACE_CACHE_DIR,
    max_repos: int = DEFAULT_MAX_REPO_CACHES,
    max_total_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    protect_repo_ids: set[str] | None = None,
    min_age_sec: float = 600.0,
) -> dict[str, int]:
    """LRU-prune per-repo graph_<id>.db and fts_<id>.db pairs to enforce cache ceiling."""
    cdir = Path(cache_dir)
    if not cdir.is_dir():
        return {"evicted_repos": 0, "freed_bytes": 0}
    protect = set(protect_repo_ids or ())
    now = time.time()
    groups: dict[str, list[Path]] = {}
    for p in cdir.glob("*.db*"):
        nm = p.name
        if nm.startswith("graph_") or nm.startswith("fts_"):
            stem = nm.split(".", 1)[0]
            parts = stem.split("_", 1)
            if len(parts) == 2 and len(parts[1]) == 16:
                groups.setdefault(parts[1], []).append(p)

    records: list[tuple[float, int, str, list[Path]]] = []
    total_b = 0
    for rid, files in groups.items():
        mt = 0.0
        sz = 0
        for f in files:
            try:
                st = f.stat()
                mt = max(mt, st.st_mtime)
                sz += st.st_size
            except OSError:
                pass
        total_b += sz
        records.append((mt, sz, rid, files))

    # Oldest last-modified first
    records.sort(key=lambda r: r[0])
    evicted = 0
    freed = 0
    rem_repos = len(records)
    for mt, sz, rid, files in records:
        if rem_repos <= max_repos and total_b <= max_total_bytes:
            break
        if rid in protect or (now - mt) < min_age_sec:
            continue
        ok_all = True
        for f in files:
            try:
                f.unlink(missing_ok=True)
            except OSError:
                ok_all = False
        if ok_all:
            evicted += 1
            freed += sz
            total_b -= sz
            rem_repos -= 1
    return {"evicted_repos": evicted, "freed_bytes": freed}


def reset_treesitter_state() -> None:
    """Reset lazy portable Tree-sitter loader state & cached Language objects (for tests/re-init)."""
    global _TS_LOADED, _TS_AVAILABLE, _TS_MOD, _TS_SOURCE, _TS_LOAD_ERROR
    with _TS_LOCK:
        _TS_LOADED = False
        _TS_AVAILABLE = False
        _TS_MOD = None
        _TS_SOURCE = "none"
        _TS_LOAD_ERROR = ""
        _TS_LANG_CACHE.clear()


def _parse_ver_tuple(ver_str: str) -> tuple[int, ...] | None:
    m = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", str(ver_str or ""))
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)


def _check_treesitter_compat(ts_mod: Any) -> tuple[bool, str]:
    """Verify tree_sitter >= 0.25 and modern Parser(Language(...)) / LANGUAGE_VERSION >= 14 / QueryCursor API."""
    if ts_mod is None or not hasattr(ts_mod, "Parser") or not hasattr(ts_mod, "Language"):
        return False, "missing Parser/Language attributes"
    ver_str = getattr(ts_mod, "__version__", None)
    if not ver_str:
        try:
            import importlib.metadata as _im_meta
            ver_str = _im_meta.version("tree-sitter")
        except Exception:
            ver_str = ""
    vt = _parse_ver_tuple(str(ver_str)) if ver_str else None
    if vt is not None and vt < (0, 25):
        return False, f"tree_sitter {ver_str} < 0.25 (incompatible API)"
    lang_ver = getattr(ts_mod, "LANGUAGE_VERSION", None)
    if not isinstance(lang_ver, int) or lang_ver < 14:
        return False, f"tree_sitter LANGUAGE_VERSION={lang_ver!r} < 14"
    if not hasattr(ts_mod, "QueryCursor"):
        return False, "tree_sitter missing QueryCursor (pre-0.25 API)"
    return True, str(ver_str or f"abi={lang_ver}")


def _attach_vendor_dirs_ordered(priority_dirs: list[Path]) -> None:
    """Insert candidate directories into sys.path in REVERSE order so index 0 ALWAYS has highest priority."""
    for cand in reversed(priority_dirs):
        if not cand.is_dir():
            continue
        cstr = str(cand)
        norm_c = os.path.normcase(cstr)
        sys.path[:] = [p for p in sys.path if os.path.normcase(p) != norm_c]
        sys.path.insert(0, cstr)
        if hasattr(os, "add_dll_directory"):
            try:
                os.add_dll_directory(cstr)
            except OSError:
                pass
    importlib.invalidate_caches()


def _import_ts_from_explicit_vendor(vdir: Path) -> Any:
    """Import tree_sitter strictly from explicit vendor_dir without silently reusing a shadowed module.

    Snapshots & restores sys.modules['tree_sitter*'] and sys.path atomically on any failure.
    """
    vdir_real = os.path.normcase(os.path.realpath(str(vdir)))
    existing = sys.modules.get("tree_sitter")
    if existing is not None:
        ex_file = getattr(existing, "__file__", None) or ""
        ex_real = os.path.normcase(os.path.realpath(ex_file)) if ex_file else ""
        if ex_real == vdir_real or ex_real.startswith(vdir_real + os.sep) or ex_real.startswith(vdir_real + "/"):
            return existing
    pkg_init = vdir / "tree_sitter" / "__init__.py"
    mod_file = vdir / "tree_sitter.py"
    if not pkg_init.is_file() and not mod_file.is_file():
        raise ModuleNotFoundError(f"No module named 'tree_sitter' in explicit vendor_dir: {vdir}")

    saved_mods = {
        k: sys.modules.pop(k)
        for k in list(sys.modules)
        if k == "tree_sitter" or k.startswith("tree_sitter.")
    }
    old_sys_path = list(sys.path)
    try:
        sys.path[:] = [str(vdir)] + [p for p in old_sys_path if os.path.normcase(p) != os.path.normcase(str(vdir))]
        importlib.invalidate_caches()
        mod = importlib.import_module("tree_sitter")
        mod_file_loaded = getattr(mod, "__file__", None) or ""
        mod_real = os.path.normcase(os.path.realpath(mod_file_loaded)) if mod_file_loaded else ""
        if not (mod_real == vdir_real or mod_real.startswith(vdir_real + os.sep) or mod_real.startswith(vdir_real + "/")):
            raise ModuleNotFoundError(f"Imported tree_sitter ({mod_file_loaded}) outside explicit vendor_dir: {vdir}")
        ok_compat, detail = _check_treesitter_compat(mod)
        if not ok_compat:
            raise ImportError(detail)
        return mod
    except Exception:
        for k in list(sys.modules):
            if k == "tree_sitter" or k.startswith("tree_sitter."):
                sys.modules.pop(k, None)
        sys.modules.update(saved_mods)
        sys.path[:] = old_sys_path
        importlib.invalidate_caches()
        raise


def load_portable_treesitter(
    vendor_dir: str | Path | None = None,
    config_scripts_dir: str | Path | None = None,
) -> tuple[bool, str, str]:
    """Attach vendor_py{XY} > split vendor_core_{py_tag}+vendor_abi3 > .venv_ace and verify tree_sitter >= 0.25.

    Zero-crash pure-Python fallback on non-3.12 or missing wheels; returns (ok, source_label, error_msg).
    """
    global _TS_LOADED, _TS_AVAILABLE, _TS_MOD, _TS_SOURCE, _TS_LOAD_ERROR
    if _TS_LOADED and _TS_AVAILABLE and _TS_MOD is not None and vendor_dir is None and config_scripts_dir is None:
        if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
            return False, "blocked", "tree_sitter explicitly disabled in sys.modules"
        return True, _TS_SOURCE, ""

    with _TS_LOCK:
        if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
            _TS_LOADED = True
            _TS_AVAILABLE = False
            if _TS_MOD is not None:
                _TS_LANG_CACHE.clear()
            _TS_MOD = None
            _TS_SOURCE = "blocked"
            _TS_LOAD_ERROR = "tree_sitter explicitly disabled in sys.modules"
            return False, _TS_SOURCE, _TS_LOAD_ERROR

        py_tag = f"py{sys.version_info.major}{sys.version_info.minor}"
        scripts_dir = Path(config_scripts_dir) if config_scripts_dir is not None else SCRIPTS_DIR

        priority_entries: list[tuple[Path, str]] = []
        if vendor_dir is not None:
            v_override = Path(vendor_dir)
            if not v_override.is_dir():
                if _TS_MOD is not None:
                    _TS_LANG_CACHE.clear()
                _TS_MOD = None
                _TS_AVAILABLE = False
                _TS_SOURCE = "vendor_override"
                _TS_LOAD_ERROR = f"vendor_dir not found: {v_override}"
                _TS_LOADED = True
                return False, _TS_SOURCE, _TS_LOAD_ERROR
            # Explicit vendor_dir has STRICT highest priority; NEVER fall through to default .venv_ace!
            priority_entries.append((v_override, "vendor_override"))
            if config_scripts_dir is not None:
                v_abi3_opt = scripts_dir / "vendor_abi3"
                if v_abi3_opt.is_dir():
                    priority_entries.append((v_abi3_opt, "vendor_abi3"))
        else:
            v_bundle = scripts_dir / f"vendor_{py_tag}"
            v_core = scripts_dir / f"vendor_core_{py_tag}"
            v_abi3 = scripts_dir / "vendor_abi3"
            v_venv = scripts_dir / ".venv_ace" / "Lib" / "site-packages"

            if v_bundle.is_dir():
                priority_entries.append((v_bundle, f"vendor_{py_tag}"))
                if v_abi3.is_dir():
                    priority_entries.append((v_abi3, "vendor_abi3"))
            elif v_core.is_dir():
                priority_entries.append((v_core, f"vendor_core_{py_tag}"))
                if v_abi3.is_dir():
                    priority_entries.append((v_abi3, "vendor_abi3"))
            else:
                if v_abi3.is_dir():
                    priority_entries.append((v_abi3, "vendor_abi3"))
                if v_venv.is_dir():
                    priority_entries.append((v_venv, "venv_site_packages"))

        if priority_entries:
            _attach_vendor_dirs_ordered([p for p, _ in priority_entries])

        attached_labels = [lbl for _, lbl in priority_entries]
        src_label = "+".join(attached_labels) if attached_labels else "system"
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                if vendor_dir is not None:
                    ts_mod = _import_ts_from_explicit_vendor(Path(vendor_dir))
                    mod_file = getattr(ts_mod, "__file__", None) or ""
                    v_real = os.path.normcase(os.path.realpath(str(Path(vendor_dir))))
                    m_real = os.path.normcase(os.path.realpath(mod_file)) if mod_file else ""
                    if not m_real or not (
                        m_real == v_real or m_real.startswith(v_real + os.sep) or m_real.startswith(v_real + "/")
                    ):
                        raise ImportError(
                            f"tree_sitter resolved outside explicit vendor_dir ({mod_file!r} not under {str(vendor_dir)!r})"
                        )
                else:
                    ts_mod = importlib.import_module("tree_sitter")
            ok_compat, detail = _check_treesitter_compat(ts_mod)
            if not ok_compat:
                _TS_LANG_CACHE.clear()
                _TS_MOD = None
                _TS_AVAILABLE = False
                _TS_SOURCE = src_label
                _TS_LOAD_ERROR = detail
            else:
                if ts_mod is not _TS_MOD:
                    _TS_LANG_CACHE.clear()
                _TS_MOD = ts_mod
                _TS_AVAILABLE = True
                _TS_SOURCE = src_label
                _TS_LOAD_ERROR = ""
        except Exception as exc:
            _TS_LANG_CACHE.clear()
            _TS_MOD = None
            _TS_AVAILABLE = False
            _TS_SOURCE = src_label
            _TS_LOAD_ERROR = f"{type(exc).__name__}: {exc}"
        finally:
            _TS_LOADED = True

        return _TS_AVAILABLE, _TS_SOURCE, _TS_LOAD_ERROR


def load_venv_treesitter() -> tuple[bool, str]:
    """Backward-compatible lazy Tree-sitter loader prioritizing portable vendor_py{XY} over .venv_ace."""
    ok, _src, err = load_portable_treesitter()
    return ok, err


def get_ts_parser(lang: str) -> Any | None:
    """Return a Tree-sitter Parser(Language(...)) for `lang`, or None if unavailable (zero-crash fallback)."""
    if "tree_sitter" in sys.modules and sys.modules["tree_sitter"] is None:
        return None
    if not _TS_LOADED:
        load_portable_treesitter()
    if _TS_MOD is None or not _TS_AVAILABLE:
        return None
    key = "c_sharp" if lang == "csharp" else lang
    with _TS_LOCK:
        cached = _TS_LANG_CACHE.get(key)
        if cached is not None:
            return _TS_MOD.Parser(cached)
        spec = _TS_GRAMMAR_SPECS.get(key)
        if spec is None:
            return None
        mod_name, fn_name = spec
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                gmod = importlib.import_module(mod_name)
                lang_obj = _TS_MOD.Language(getattr(gmod, fn_name)())
            _TS_LANG_CACHE[key] = lang_obj
            return _TS_MOD.Parser(lang_obj)
        except Exception:
            return None


def sha1_text_normalized(text: str) -> str:
    """Stable SHA-1 of symbol body ignoring CRLF/LF differences and trailing whitespace."""
    norm = "\n".join(ln.rstrip() for ln in text.replace("\r\n", "\n").replace("\r", "\n").splitlines()).strip()
    return hashlib.sha1(norm.encode("utf-8", errors="replace")).hexdigest()[:16]


def ensure_ace_state_v6_schema(con: sqlite3.Connection) -> None:
    """Idempotently create ACE v6.0 repo_knowledge and ace_branches tables inside ace_state.db."""
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS repo_knowledge (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_id TEXT NOT NULL,
            repo_root TEXT NOT NULL DEFAULT '',
            key TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'invariant',
            value TEXT NOT NULL,
            git_sha TEXT NOT NULL DEFAULT '',
            agent_cid TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            verified_at REAL NOT NULL,
            UNIQUE(repo_id, key)
        );
        CREATE TABLE IF NOT EXISTS repo_knowledge_anchors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_id INTEGER NOT NULL REFERENCES repo_knowledge(id) ON DELETE CASCADE,
            rel_path TEXT NOT NULL,
            norm_path TEXT NOT NULL,
            symbol_name TEXT NOT NULL DEFAULT '',
            body_sha1 TEXT NOT NULL DEFAULT '',
            file_mtime_ns INTEGER NOT NULL DEFAULT 0,
            file_size INTEGER NOT NULL DEFAULT -1
        );
        CREATE INDEX IF NOT EXISTS idx_rk_repo ON repo_knowledge(repo_id, kind);
        CREATE INDEX IF NOT EXISTS idx_rka_entry ON repo_knowledge_anchors(entry_id);
        CREATE INDEX IF NOT EXISTS idx_rka_norm ON repo_knowledge_anchors(norm_path);
        CREATE VIRTUAL TABLE IF NOT EXISTS repo_knowledge_fts USING fts5(
            key, kind, value, content='repo_knowledge', content_rowid='id', tokenize='unicode61'
        );
        CREATE TRIGGER IF NOT EXISTS rk_ai AFTER INSERT ON repo_knowledge BEGIN
            INSERT INTO repo_knowledge_fts(rowid, key, kind, value) VALUES (new.id, new.key, new.kind, new.value);
        END;
        CREATE TRIGGER IF NOT EXISTS rk_ad AFTER DELETE ON repo_knowledge BEGIN
            INSERT INTO repo_knowledge_fts(repo_knowledge_fts, rowid, key, kind, value) VALUES ('delete', old.id, old.key, old.kind, old.value);
        END;
        CREATE TRIGGER IF NOT EXISTS rk_au AFTER UPDATE ON repo_knowledge BEGIN
            INSERT INTO repo_knowledge_fts(repo_knowledge_fts, rowid, key, kind, value) VALUES ('delete', old.id, old.key, old.kind, old.value);
            INSERT INTO repo_knowledge_fts(rowid, key, kind, value) VALUES (new.id, new.key, new.kind, new.value);
        END;

        CREATE TABLE IF NOT EXISTS ace_branches (
            branch_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL,
            parent_cid TEXT NOT NULL DEFAULT '',
            child_cid TEXT NOT NULL DEFAULT '',
            repo_id TEXT NOT NULL,
            repo_root TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'implement',
            isolation_kind TEXT NOT NULL DEFAULT 'cow',
            jail_root TEXT NOT NULL DEFAULT '',
            base_dir TEXT NOT NULL DEFAULT '',
            goal TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'active',
            base_sha TEXT NOT NULL DEFAULT '',
            dirty_base_patch TEXT NOT NULL DEFAULT '',
            patch_diff TEXT NOT NULL DEFAULT '',
            revert_diff TEXT NOT NULL DEFAULT '',
            staged_files_json TEXT NOT NULL DEFAULT '{}',
            verify_cmd TEXT NOT NULL DEFAULT '',
            verify_rc INTEGER,
            verify_patch_sha256 TEXT NOT NULL DEFAULT '',
            verify_output TEXT NOT NULL DEFAULT '',
            reasoning_summary TEXT NOT NULL DEFAULT '',
            evidence_json TEXT NOT NULL DEFAULT '[]',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_branches_repo ON ace_branches(repo_id, status, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_branches_root ON ace_branches(root_cid, updated_at DESC);
        CREATE VIRTUAL TABLE IF NOT EXISTS ace_branches_fts USING fts5(
            branch_id, goal, reasoning_summary, status, content='ace_branches', content_rowid='rowid', tokenize='unicode61'
        );
        CREATE TRIGGER IF NOT EXISTS ab_ai AFTER INSERT ON ace_branches BEGIN
            INSERT INTO ace_branches_fts(rowid, branch_id, goal, reasoning_summary, status) VALUES (new.rowid, new.branch_id, new.goal, new.reasoning_summary, new.status);
        END;
        CREATE TRIGGER IF NOT EXISTS ab_ad AFTER DELETE ON ace_branches BEGIN
            INSERT INTO ace_branches_fts(ace_branches_fts, rowid, branch_id, goal, reasoning_summary, status) VALUES ('delete', old.rowid, old.branch_id, old.goal, old.reasoning_summary, old.status);
        END;
        CREATE TRIGGER IF NOT EXISTS ab_au AFTER UPDATE ON ace_branches BEGIN
            INSERT INTO ace_branches_fts(ace_branches_fts, rowid, branch_id, goal, reasoning_summary, status) VALUES ('delete', old.rowid, old.branch_id, old.goal, old.reasoning_summary, old.status);
            INSERT INTO ace_branches_fts(rowid, branch_id, goal, reasoning_summary, status) VALUES (new.rowid, new.branch_id, new.goal, new.reasoning_summary, new.status);
        END;

        CREATE TABLE IF NOT EXISTS ace_handles (
            handle_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'spill',
            label TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            byte_len INTEGER NOT NULL DEFAULT 0,
            line_count INTEGER NOT NULL DEFAULT 0,
            sha1 TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL DEFAULT 0,
            last_used_at REAL NOT NULL DEFAULT 0
        );
        """
    )
    # Idempotent v6.0 schema migration for existing DBs created before verify_patch_sha256
    cols = {r[1] for r in con.execute("PRAGMA table_info(ace_branches)").fetchall()}
    if "verify_patch_sha256" not in cols:
        con.execute("ALTER TABLE ace_branches ADD COLUMN verify_patch_sha256 TEXT NOT NULL DEFAULT ''")
    hcols = _migrate_handles_schema(con)
    db_key = _sqlite_db_cache_key(con)
    if db_key:
        with _HANDLES_SCHEMA_LOCK:
            _HANDLES_SCHEMA_READY.add(db_key)
            _HANDLES_SCHEMA_COLS[db_key] = set(hcols)


def _sqlite_db_cache_key(con: sqlite3.Connection) -> str:
    """Return canonical file path key for main SQLite DB, or '' for in-memory DBs."""
    try:
        for _seq, name, db_file in con.execute("PRAGMA database_list").fetchall():
            if name == "main" and db_file:
                return norm_path_key(db_file)
    except Exception:
        pass
    return ""


def _migrate_handles_schema(con: sqlite3.Connection) -> set[str]:
    """Ensure all ACE v7.0 ace_handles columns & indexes exist (bidirectional interop with ace_vm)."""
    cols = {r[1] for r in con.execute("PRAGMA table_info(ace_handles)").fetchall()}
    migrations = (
        ("root_cid", "TEXT NOT NULL DEFAULT ''"),
        ("kind", "TEXT NOT NULL DEFAULT 'spill'"),
        ("label", "TEXT NOT NULL DEFAULT ''"),
        ("content", "TEXT NOT NULL DEFAULT ''"),
        ("byte_len", "INTEGER NOT NULL DEFAULT 0"),
        ("line_count", "INTEGER NOT NULL DEFAULT 0"),
        ("sha1", "TEXT NOT NULL DEFAULT ''"),
        ("created_at", "REAL NOT NULL DEFAULT 0"),
        ("last_used_at", "REAL NOT NULL DEFAULT 0"),
    )
    for col_name, col_def in migrations:
        if col_name not in cols:
            con.execute(f"ALTER TABLE ace_handles ADD COLUMN {col_name} {col_def}")
            cols.add(col_name)
    con.execute("CREATE INDEX IF NOT EXISTS idx_handles_root ON ace_handles(root_cid, last_used_at DESC)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_handles_dedup ON ace_handles(root_cid, kind, sha1)")
    return cols


def _ensure_handles_table(con: sqlite3.Connection) -> set[str]:
    """Idempotently ensure ace_handles exists (runs DDL only once per DB path per process)."""
    db_key = _sqlite_db_cache_key(con)
    if db_key:
        with _HANDLES_SCHEMA_LOCK:
            if db_key in _HANDLES_SCHEMA_READY:
                cached = _HANDLES_SCHEMA_COLS.get(db_key)
                if cached is not None:
                    return set(cached)
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS ace_handles (
            handle_id TEXT PRIMARY KEY,
            root_cid TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'spill',
            label TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            byte_len INTEGER NOT NULL DEFAULT 0,
            line_count INTEGER NOT NULL DEFAULT 0,
            sha1 TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL DEFAULT 0,
            last_used_at REAL NOT NULL DEFAULT 0
        )
        """
    )
    cols = _migrate_handles_schema(con)
    if db_key:
        with _HANDLES_SCHEMA_LOCK:
            _HANDLES_SCHEMA_READY.add(db_key)
            _HANDLES_SCHEMA_COLS[db_key] = set(cols)
    return cols


def _truncate_utf8_head(text: str, max_bytes: int, prefer_newline: bool = False) -> str:
    """Truncate text preserving HEAD so len(out.encode('utf-8')) <= max_bytes strictly."""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return raw.decode("utf-8")
    cut = raw[:max_bytes]
    if prefer_newline:
        nl = cut.rfind(b"\n")
        if nl >= int(max_bytes * 0.65):
            cut = cut[:nl]
    return cut.decode("utf-8", errors="ignore")


def store_handle(
    con: sqlite3.Connection,
    root_cid: str,
    content: str,
    kind: str = "spill",
    label: str = "",
    handle_id: str | None = None,
    max_handles: int = DEFAULT_MAX_HANDLES,
    max_total_bytes: int = DEFAULT_MAX_HANDLES_BYTES,
) -> dict[str, Any]:
    """Persist content in ace_handles (@h:01, @h:02... or custom vm_heap:<key>) with dedup & LRU eviction."""
    rcid = str(root_cid or "default")
    body = "" if content is None else str(content)
    knd = str(kind or "spill").strip() or "spill"
    lbl = str(label or "")[:240]
    raw_bytes = body.encode("utf-8", errors="replace")
    byte_len = len(raw_bytes)
    line_count = len(body.splitlines())
    sha1 = hashlib.sha1(raw_bytes).hexdigest()
    now = time.time()

    own_tx = not con.in_transaction
    evicted_count = 0
    if own_tx:
        con.execute("BEGIN IMMEDIATE")
    try:
        cols = _ensure_handles_table(con)
        has_payload_json = "payload_json" in cols
        has_size_bytes = "size_bytes" in cols
        has_updated_at = "updated_at" in cols
        has_key_name = "key_name" in cols

        # Deduplicate identical sha1 within same root_cid for kind='spill' when auto-assigning handle_id
        if handle_id is None and knd == "spill":
            existing = con.execute(
                "SELECT handle_id, byte_len, line_count, label, created_at "
                "FROM ace_handles WHERE root_cid=? AND kind='spill' AND sha1=? LIMIT 1",
                (rcid, sha1),
            ).fetchone()
            if existing is not None:
                ex_id, ex_bl, ex_lc, ex_lbl, ex_created = existing
                new_lbl = ex_lbl or lbl
                if has_updated_at:
                    con.execute(
                        "UPDATE ace_handles SET last_used_at=?, updated_at=?, label=? WHERE handle_id=?",
                        (now, now, new_lbl, ex_id),
                    )
                else:
                    con.execute(
                        "UPDATE ace_handles SET last_used_at=?, label=? WHERE handle_id=?",
                        (now, new_lbl, ex_id),
                    )
                if own_tx:
                    con.execute("COMMIT")
                return {
                    "handle_id": str(ex_id),
                    "root_cid": rcid,
                    "kind": knd,
                    "label": str(new_lbl),
                    "byte_len": int(ex_bl),
                    "line_count": int(ex_lc),
                    "sha1": sha1,
                    "deduped": True,
                    "evicted": 0,
                    "created_at": float(ex_created),
                    "last_used_at": now,
                }

        def _insert_or_upsert(target_hid: str, upsert: bool) -> None:
            ins_cols = ["handle_id", "root_cid", "kind", "label", "content", "byte_len", "line_count", "sha1", "created_at", "last_used_at"]
            ins_vals: list[Any] = [target_hid, rcid, knd, lbl, body, byte_len, line_count, sha1, now, now]
            if has_payload_json:
                ins_cols.append("payload_json")
                ins_vals.append(body)
            if has_size_bytes:
                ins_cols.append("size_bytes")
                ins_vals.append(byte_len)
            if has_updated_at:
                ins_cols.append("updated_at")
                ins_vals.append(now)
            if has_key_name:
                ins_cols.append("key_name")
                ins_vals.append(lbl or target_hid)
            col_sql = ", ".join(ins_cols)
            q_sql = ", ".join("?" for _ in ins_cols)
            if upsert:
                upd_cols = [c for c in ins_cols if c not in ("handle_id", "created_at")]
                upd_sql = ", ".join(f"{c}=excluded.{c}" for c in upd_cols)
                con.execute(
                    f"INSERT INTO ace_handles({col_sql}) VALUES ({q_sql}) "
                    f"ON CONFLICT(handle_id) DO UPDATE SET {upd_sql}",
                    ins_vals,
                )
            else:
                con.execute(f"INSERT INTO ace_handles({col_sql}) VALUES ({q_sql})", ins_vals)

        if handle_id is not None and str(handle_id).strip():
            hid = str(handle_id).strip()
            _insert_or_upsert(hid, upsert=True)
        else:
            existing_ids = [
                r[0]
                for r in con.execute("SELECT handle_id FROM ace_handles WHERE handle_id LIKE '@h:%'").fetchall()
            ]
            max_n = 0
            for eid in existing_ids:
                m = _HANDLE_AUTO_RE.match(str(eid))
                if m:
                    n = int(m.group(1))
                    if n > max_n:
                        max_n = n
            next_n = max_n + 1
            hid = ""
            for _ in range(16):
                cand = f"@h:{next_n:02d}"
                try:
                    _insert_or_upsert(cand, upsert=False)
                    hid = cand
                    break
                except sqlite3.IntegrityError:
                    next_n += 1
            if not hid:
                raise RuntimeError("Failed to allocate unique @h:xx handle_id")

        # Enforce cap of max_handles (default 200) and max_total_bytes (default 25 MiB) via LRU eviction
        lru_expr = "MAX(last_used_at, COALESCE(updated_at, 0))" if has_updated_at else "last_used_at"
        sz_expr = "CASE WHEN byte_len > 0 THEN byte_len ELSE COALESCE(size_bytes, 0) END" if has_size_bytes else "byte_len"
        rows = con.execute(
            f"SELECT handle_id, {sz_expr} FROM ace_handles ORDER BY {lru_expr} DESC, created_at DESC"
        ).fetchall()
        kept = 1
        cum_bytes = byte_len
        to_evict: list[str] = []
        for rhid, rbl in rows:
            if rhid == hid:
                continue
            bl = int(rbl or 0)
            if kept + 1 > max_handles or (cum_bytes + bl > max_total_bytes and kept >= 1):
                to_evict.append(str(rhid))
            else:
                kept += 1
                cum_bytes += bl

        if to_evict:
            for ehid in to_evict:
                con.execute("DELETE FROM ace_handles WHERE handle_id=?", (ehid,))
            evicted_count = len(to_evict)

        if own_tx:
            con.execute("COMMIT")
    except Exception:
        if own_tx:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        raise

    if own_tx and evicted_count > 0:
        maybe_incremental_vacuum(con, pages=200)

    return {
        "handle_id": hid,
        "root_cid": rcid,
        "kind": knd,
        "label": lbl,
        "byte_len": byte_len,
        "line_count": line_count,
        "sha1": sha1,
        "deduped": False,
        "evicted": evicted_count,
        "created_at": now,
        "last_used_at": now,
    }


def read_handle_slice(
    con: sqlite3.Connection,
    handle_id: str,
    start: int = 1,
    end: int | None = None,
    max_utf8_bytes: int = 9200,
) -> dict[str, Any] | None:
    """Fetch a 1-based line slice from ace_handles, updating last_used_at and respecting UTF-8 byte budget."""
    hid = str(handle_id or "").strip()
    if not hid:
        return None
    db_key = _sqlite_db_cache_key(con)
    try:
        cols: set[str] | None = None
        if db_key:
            with _HANDLES_SCHEMA_LOCK:
                if db_key in _HANDLES_SCHEMA_READY:
                    cached_c = _HANDLES_SCHEMA_COLS.get(db_key)
                    if cached_c is not None:
                        cols = set(cached_c)
        if cols is None:
            cols = {r[1] for r in con.execute("PRAGMA table_info(ace_handles)").fetchall()}
        if not cols:
            return None
        val_expr = (
            "CASE WHEN length(content) > 0 THEN content ELSE payload_json END"
            if ("content" in cols and "payload_json" in cols)
            else ("content" if "content" in cols else "payload_json")
        )
        lbl_expr = (
            "CASE WHEN length(label) > 0 THEN label ELSE key_name END"
            if ("label" in cols and "key_name" in cols)
            else ("label" if "label" in cols else ("key_name" if "key_name" in cols else "''"))
        )
        blen_expr = (
            "CASE WHEN byte_len > 0 THEN byte_len ELSE size_bytes END"
            if ("byte_len" in cols and "size_bytes" in cols)
            else ("byte_len" if "byte_len" in cols else ("size_bytes" if "size_bytes" in cols else "0"))
        )
        lcnt_expr = "line_count" if "line_count" in cols else "0"
        sha_expr = "sha1" if "sha1" in cols else "''"
        row = con.execute(
            f"SELECT handle_id, root_cid, kind, {lbl_expr}, {val_expr}, {blen_expr}, {lcnt_expr}, {sha_expr}, created_at "
            "FROM ace_handles WHERE handle_id=?",
            (hid,),
        ).fetchone()
    except sqlite3.OperationalError:
        if db_key:
            with _HANDLES_SCHEMA_LOCK:
                _HANDLES_SCHEMA_READY.discard(db_key)
                _HANDLES_SCHEMA_COLS.pop(db_key, None)
        return None
    if row is None:
        return None

    r_hid, r_rcid, r_kind, r_label, r_content, r_blen, r_lcnt, r_sha1, r_created = row
    now = time.time()
    own_tx = False
    try:
        own_tx = not con.in_transaction
        if own_tx:
            con.execute("BEGIN IMMEDIATE")
        if "last_used_at" in cols and "updated_at" in cols:
            con.execute("UPDATE ace_handles SET last_used_at=?, updated_at=? WHERE handle_id=?", (now, now, r_hid))
        elif "last_used_at" in cols:
            con.execute("UPDATE ace_handles SET last_used_at=? WHERE handle_id=?", (now, r_hid))
        elif "updated_at" in cols:
            con.execute("UPDATE ace_handles SET updated_at=? WHERE handle_id=?", (now, r_hid))
        if own_tx:
            con.execute("COMMIT")
    except Exception:
        if own_tx:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass

    content_str = "" if r_content is None else str(r_content)
    all_lines = content_str.splitlines()
    total_lines = len(all_lines)
    total_bytes = int(r_blen or 0) or len(content_str.encode("utf-8", errors="replace"))
    budget = max(256, int(max_utf8_bytes))
    req_start = max(1, int(start or 1))
    if total_lines == 0 or req_start > total_lines:
        return {
            "handle_id": str(r_hid),
            "root_cid": str(r_rcid),
            "kind": str(r_kind),
            "label": str(r_label or ""),
            "total_lines": total_lines,
            "total_bytes": total_bytes,
            "sha1": str(r_sha1 or ""),
            "start": req_start,
            "end": max(0, req_start - 1),
            "truncated_by_bytes": False,
            "has_more": False,
            "next_start": None,
            "utf8_bytes": 0,
            "text": "",
        }

    req_end = min(total_lines, int(end)) if end is not None else total_lines
    if req_end < req_start:
        req_end = req_start

    buf: list[str] = []
    used_bytes = 0
    actual_end = req_start - 1
    truncated_by_bytes = False
    clamp_suffix = " ...[line clamped]"
    clamp_suffix_b = len(clamp_suffix.encode("utf-8"))

    for ln_no in range(req_start, req_end + 1):
        line_str = f"{ln_no}: {all_lines[ln_no - 1]}"
        line_b = len(line_str.encode("utf-8", errors="replace"))
        sep_b = 1 if buf else 0
        if used_bytes + sep_b + line_b > budget:
            if not buf:
                avail = max(32, budget - clamp_suffix_b)
                clamped = _truncate_utf8_head(line_str, avail, prefer_newline=False) + clamp_suffix
                buf.append(clamped)
                used_bytes = len(clamped.encode("utf-8", errors="replace"))
                actual_end = ln_no
            truncated_by_bytes = True
            break
        buf.append(line_str)
        used_bytes += sep_b + line_b
        actual_end = ln_no

    out_text = "\n".join(buf)
    has_more = actual_end < total_lines
    return {
        "handle_id": str(r_hid),
        "root_cid": str(r_rcid),
        "kind": str(r_kind),
        "label": str(r_label or ""),
        "total_lines": total_lines,
        "total_bytes": total_bytes,
        "sha1": str(r_sha1 or ""),
        "start": req_start,
        "end": actual_end,
        "truncated_by_bytes": truncated_by_bytes,
        "has_more": has_more,
        "next_start": (actual_end + 1) if has_more else None,
        "utf8_bytes": len(out_text.encode("utf-8", errors="replace")),
        "text": out_text,
    }


def clamp_utf8_bytes(
    text: str,
    max_bytes: int = MAX_MCP_UTF8_BYTES,
    spill_fn: Callable[..., Any] | None = None,
    label: str = "",
) -> str:
    """Strictly clamp text to <= max_bytes UTF-8 bytes preserving HEAD.

    Only triggers when len(text.encode('utf-8')) > max_bytes (never splits normal <=9.6 KB reads).
    When spill_fn is provided, persists full verbatim text to @h:xx and appends a 1-line pointer.
    """
    if text is None:
        return ""
    s = str(text)
    limit = max(0, int(max_bytes))
    raw = s.encode("utf-8", errors="replace")
    if len(raw) <= limit:
        return s
    if limit == 0:
        return ""

    total_lines = len(s.splitlines())
    kb_str = f"{len(raw) / 1024.0:.1f}"

    hid: str | None = None
    if spill_fn is not None:
        try:
            try:
                spilled = spill_fn(s, label)
            except TypeError:
                spilled = spill_fn(s)
            if isinstance(spilled, dict) and spilled.get("handle_id"):
                hid = str(spilled["handle_id"])
            elif isinstance(spilled, str) and spilled.strip():
                hid = spilled.strip()
        except Exception:
            hid = None

    def _make_pointer(next_start: int, next_end: int) -> str:
        if hid:
            return (
                f"\n... [truncated at {limit}B; full {total_lines} lines / {kb_str} KB saved to {hid}"
                f" -> mcp_ace_read(path='{hid}', start={next_start}, end={next_end}) or H.get('{hid}')]"
            )
        return f"\n... [truncated at {limit}B; full {total_lines} lines / {kb_str} KB; narrow request for more]"

    # Reserve worst-case pointer bytes (using max-digit total_lines) so head + pointer <= limit strictly
    worst_ptr = _make_pointer(max(1, total_lines), max(1, total_lines))
    worst_ptr_b = len(worst_ptr.encode("utf-8"))
    if worst_ptr_b >= limit:
        return _truncate_utf8_head(worst_ptr.lstrip("\n"), limit, prefer_newline=False)

    head_budget = limit - worst_ptr_b
    head = _truncate_utf8_head(s, head_budget, prefer_newline=True)
    kept_lines = len(head.splitlines())
    next_start = min(max(1, total_lines), kept_lines + 1) if total_lines > 0 else 1
    next_end = min(max(1, total_lines), next_start + 119) if total_lines > 0 else 1
    pointer = _make_pointer(next_start, next_end)
    ptr_b = len(pointer.encode("utf-8"))

    # Final invariant guard: guarantee len((head + pointer).encode('utf-8')) <= limit
    head_b = len(head.encode("utf-8", errors="replace"))
    if head_b + ptr_b > limit:
        head = _truncate_utf8_head(head, max(0, limit - ptr_b), prefer_newline=False)
    return head + pointer


# ---------------------------------------------------------------------------
# ACE v8.0 BufferedAceStatePool — Lock-Free WAL Readers + Batched seen_files
# ---------------------------------------------------------------------------
_STATE_POOLS_LOCK = threading.Lock()
_STATE_POOLS: dict[str, "BufferedAceStatePool"] = {}


def _atexit_flush_pool(pool_ref: "weakref.ReferenceType[BufferedAceStatePool]") -> None:
    pool = pool_ref()
    if pool is not None:
        try:
            pool.close()
        except Exception:
            pass


class BufferedAceStatePool:
    """Persistent thread-safe WAL pool + in-memory batched `seen_files` writer.

    Hardened invariants (GATE 2A P1-1):
      - Single persistent WAL writer (`busy_timeout=5000`, `synchronous=NORMAL`, `foreign_keys=ON`).
      - Thread-local read-only WAL connections tracking `PRAGMA data_version` STRICTLY per
        thread-local connection (`self._tls.data_ver` — NEVER shared across threads!).
      - `flush()` preserves the queued batch in `self._seen_buf` until `COMMIT` succeeds;
        on any transient exception executes explicit `ROLLBACK` and retains rows for retry.
      - Automatic `atexit` flush/close registered via weakref.
    """

    def __init__(
        self,
        db_path: str | Path = ACE_STATE_DB,
        flush_interval_sec: float = 0.25,
        register_atexit: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.flush_interval_sec = max(0.05, float(flush_interval_sec))
        self._tls = threading.local()
        self._read_conns: list[sqlite3.Connection] = []
        self._conn_lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._seen_buf: collections.deque[tuple[Any, ...]] = collections.deque()
        self._writer_lock = threading.Lock()
        self._closed = False
        self._writer_con = self._make_conn(readonly=False)
        self._ensure_base_tables(self._writer_con)
        self._stop_ev = threading.Event()
        self._flush_count = 0
        self._flushed_rows = 0
        self._refresh_count = 0

        self._flusher = threading.Thread(
            target=self._flush_loop,
            name="ace-seen-flusher",
            daemon=True,
        )
        self._flusher.start()
        if register_atexit:
            atexit.register(_atexit_flush_pool, weakref.ref(self))

    @staticmethod
    def _ensure_base_tables(con: sqlite3.Connection) -> None:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS seen_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_cid TEXT NOT NULL,
                norm_path TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                size_bytes INTEGER NOT NULL,
                agent_cid TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL DEFAULT 'outline',
                range_str TEXT NOT NULL DEFAULT '',
                ts REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_seen_files_path ON seen_files(norm_path, ts);
            CREATE INDEX IF NOT EXISTS idx_seen_files_root ON seen_files(root_cid, ts);
            CREATE TABLE IF NOT EXISTS file_mutations (
                norm_path TEXT PRIMARY KEY,
                mutated_at_ns INTEGER NOT NULL,
                cid TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS memory_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_cid TEXT NOT NULL,
                key TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'fact',
                value TEXT NOT NULL,
                files_json TEXT NOT NULL DEFAULT '[]',
                agent_cid TEXT NOT NULL DEFAULT '',
                agent_name TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE(root_cid, key)
            );
            """
        )

    def _make_conn(self, readonly: bool = True) -> sqlite3.Connection:
        if readonly:
            uri = "file:" + quote(str(self.db_path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
        else:
            con = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA temp_store=MEMORY")
        return con

    def _get_reader(self) -> sqlite3.Connection:
        con = getattr(self._tls, "con", None)
        if con is None:
            con = self._make_conn(readonly=True)
            self._tls.con = con
            self._tls.data_ver = -1
            self._tls.snap_mutations = {}
            self._tls.snap_mem_by_root = {}
            with self._conn_lock:
                self._read_conns.append(con)
        return con

    def _refresh_reader_if_needed(self) -> None:
        rcon = self._get_reader()
        dver = int(rcon.execute("PRAGMA data_version").fetchone()[0])
        if dver != self._tls.data_ver:
            try:
                muts = {str(r[0]): int(r[1]) for r in rcon.execute("SELECT norm_path, mutated_at_ns FROM file_mutations")}
            except sqlite3.OperationalError:
                muts = {}
            by_root: dict[str, list[tuple[str, str, str]]] = collections.defaultdict(list)
            try:
                mems = rcon.execute("SELECT root_cid, key, kind, files_json FROM memory_entries").fetchall()
                for rcid, k, kind, fj in mems:
                    by_root[str(rcid)].append((str(k), str(kind), str(fj or "[]")))
            except sqlite3.OperationalError:
                pass
            self._tls.snap_mutations = muts
            self._tls.snap_mem_by_root = dict(by_root)
            self._tls.data_ver = dver
            self._refresh_count += 1

    def get_mutations_snapshot(self) -> dict[str, int]:
        """Return per-thread-local cached file_mutations map (auto-refreshed on PRAGMA data_version change)."""
        self._refresh_reader_if_needed()
        return dict(self._tls.snap_mutations)

    def enqueue_seen(
        self,
        root_cid: str,
        abs_path: str,
        *,
        mode: str = "outline",
        range_str: str = "",
        agent_cid: str = "",
        mtime_ns: int | None = None,
        size_bytes: int | None = None,
    ) -> None:
        """Queue a `seen_files` observation in memory for lock-free batched WAL flushing."""
        if mtime_ns is None or size_bytes is None:
            st = os.stat(abs_path)
            mtime_ns = st.st_mtime_ns
            size_bytes = st.st_size
        np = norm_path_key(abs_path)
        row = (
            str(root_cid or "default"),
            np,
            int(mtime_ns),
            int(size_bytes),
            str(agent_cid or ""),
            str(mode or "outline"),
            str(range_str if range_str else mode),
            time.time(),
        )
        with self._buf_lock:
            self._seen_buf.append(row)

    def record_seen_and_check_mem(
        self,
        abs_path: str,
        root_cid: str = "default",
        *,
        mode: str = "outline",
        range_str: str = "",
        agent_cid: str = "",
    ) -> list[tuple[str, str, str]]:
        """Queue a `seen_files` row and return matching `(key, kind, files_json)` memory entries lock-free."""
        self.enqueue_seen(
            root_cid=root_cid,
            abs_path=abs_path,
            mode=mode,
            range_str=range_str,
            agent_cid=agent_cid,
        )
        self._refresh_reader_if_needed()
        base = os.path.basename(abs_path)
        return [x for x in self._tls.snap_mem_by_root.get(str(root_cid or "default"), ()) if base in x[2]]

    def flush(self) -> int:
        """Flush buffered `seen_files` rows in a single atomic BEGIN IMMEDIATE transaction.

        Preserves queued batch in `self._seen_buf` until COMMIT succeeds; rolls back explicitly on error.
        """
        with self._writer_lock:
            if self._closed:
                return 0
            with self._buf_lock:
                if not self._seen_buf:
                    return 0
                batch_len = len(self._seen_buf)
                batch = list(self._seen_buf)

            in_tx = False
            try:
                self._writer_con.execute("BEGIN IMMEDIATE")
                in_tx = True
                self._writer_con.executemany(
                    "INSERT INTO seen_files(root_cid, norm_path, mtime_ns, size_bytes, agent_cid, mode, range_str, ts) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    batch,
                )
                self._writer_con.execute("COMMIT")
                in_tx = False
            except Exception:
                if in_tx or self._writer_con.in_transaction:
                    try:
                        self._writer_con.execute("ROLLBACK")
                    except Exception:
                        pass
                raise

            # Pop ONLY the committed prefix after COMMIT succeeds (concurrently appended rows stay intact!)
            with self._buf_lock:
                for _ in range(batch_len):
                    if self._seen_buf:
                        self._seen_buf.popleft()
            self._flush_count += 1
            self._flushed_rows += batch_len
            return batch_len

    def _flush_loop(self) -> None:
        while not self._stop_ev.wait(self.flush_interval_sec):
            try:
                self.flush()
            except Exception:
                pass

    def stats(self) -> dict[str, int]:
        with self._buf_lock:
            pending = len(self._seen_buf)
        return {
            "pending_rows": pending,
            "flush_count": self._flush_count,
            "flushed_rows": self._flushed_rows,
            "reader_refreshes": self._refresh_count,
        }

    def close(self) -> None:
        if self._closed:
            return
        self._stop_ev.set()
        if self._flusher.is_alive() and threading.current_thread() is not self._flusher:
            self._flusher.join(timeout=2.0)
        try:
            self.flush()
        except Exception:
            pass
        finally:
            with self._writer_lock:
                self._closed = True
                try:
                    self._writer_con.close()
                except Exception:
                    pass
            with self._conn_lock:
                for c in self._read_conns:
                    try:
                        c.close()
                    except Exception:
                        pass
                self._read_conns.clear()


def get_state_pool(
    db_path: str | Path = ACE_STATE_DB,
    flush_interval_sec: float = 0.25,
) -> BufferedAceStatePool:
    """Return process-singleton BufferedAceStatePool for `db_path`."""
    key = norm_path_key(str(db_path))
    with _STATE_POOLS_LOCK:
        pool = _STATE_POOLS.get(key)
        if pool is None or pool._closed:
            pool = BufferedAceStatePool(db_path=db_path, flush_interval_sec=flush_interval_sec)
            _STATE_POOLS[key] = pool
        return pool


# -------------------- Comment-Aware Grep Match Classifier --------------------

_PREPROC_DIRECTIVE_RE = re.compile(
    r"^#\s*(?:include|define|if|ifdef|ifndef|elif|else|endif|version|extension|pragma|moj_import|undef|line|error|warning)\b"
)
_LUA_SQL_EXTS = frozenset({".lua", ".sql"})
_PY_EXTS = frozenset({".py", ".pyw", ".pyi"})
_MD_EXTS = frozenset({".md", ".markdown"})
_CHAR_LITERAL_ONLY_EXTS = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx",
    ".java", ".cs", ".rs", ".go", ".kt", ".kts",
    ".glsl", ".vsh", ".fsh", ".vert", ".frag", ".comp", ".geom", ".tesc", ".tese", ".wgsl",
})
_C_BLOCK_COMMENT_EXTS = _CHAR_LITERAL_ONLY_EXTS | frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css",
})


def _scan_line_comment_ranges(
    line: str,
    ext: str = "",
    in_block_comment: bool = False,
) -> tuple[list[tuple[int, int]], bool]:
    """Return (list of [start, end) comment spans on `line`, end_in_block_comment)."""
    use_lua_sql = ext in _LUA_SQL_EXTS
    use_slash = (not use_lua_sql) and (ext not in _PY_EXTS)
    use_c_block = ext in _C_BLOCK_COMMENT_EXTS
    char_only_sq = ext in _CHAR_LITERAL_ONLY_EXTS

    ranges: list[tuple[int, int]] = []
    n = len(line)
    i = 0
    in_q = ""
    in_blk = bool(in_block_comment and use_c_block)
    blk_start = 0 if in_blk else -1

    while i < n:
        if in_blk:
            end_i = line.find("*/", i)
            if end_i == -1:
                ranges.append((blk_start, n))
                return ranges, True
            ranges.append((blk_start, end_i + 2))
            in_blk = False
            blk_start = -1
            i = end_i + 2
            continue

        ch = line[i]
        if in_q:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_q:
                in_q = ""
            i += 1
            continue

        if ch == '"':
            in_q = '"'
            i += 1
            continue
        if ch == "'":
            if char_only_sq:
                if i + 2 < n and line[i + 1] != "\\" and line[i + 2] == "'":
                    i += 3
                    continue
                if i + 3 < n and line[i + 1] == "\\" and line[i + 3] == "'":
                    i += 4
                    continue
                i += 1
                continue
            in_q = "'"
            i += 1
            continue

        if use_slash and ch == "/" and i + 1 < n:
            nxt = line[i + 1]
            if nxt == "/":
                ranges.append((i, n))
                return ranges, False
            if use_c_block and nxt == "*":
                in_blk = True
                blk_start = i
                i += 2
                continue
        if use_lua_sql and ch == "-" and i + 1 < n and line[i + 1] == "-":
            ranges.append((i, n))
            return ranges, False
        i += 1

    if in_blk and blk_start >= 0:
        ranges.append((blk_start, n))
    return ranges, in_blk


def compute_block_comment_entry_flags(lines: list[str], rel_path: str = "") -> list[bool]:
    """Return per-line flag indicating whether line begins inside an open `/* ... */` block comment."""
    ext = os.path.splitext(rel_path)[1].lower() if rel_path else ""
    if ext not in _C_BLOCK_COMMENT_EXTS:
        return [False] * len(lines)
    flags: list[bool] = []
    in_blk = False
    for ln in lines:
        flags.append(in_blk)
        if in_blk or "/*" in ln:
            _, in_blk = _scan_line_comment_ranges(ln, ext, in_block_comment=in_blk)
    return flags


def is_comment_grep_match(
    line: str,
    match_start: int | None = None,
    rel_path: str = "",
    *,
    in_block_comment: bool = False,
    all_match_starts: list[int] | None = None,
) -> bool:
    """Return True if a grep match on `line` is comment-only (pure comment line or strictly inside comment)."""
    ext = os.path.splitext(rel_path)[1].lower() if rel_path else ""
    st = line.lstrip()
    if not st:
        return False
    if st.startswith(("//", "/*", "*/")):
        return True
    if ext not in _MD_EXTS:
        if st.startswith("*"):
            return True
        if st.startswith("#"):
            if ext in _PY_EXTS:
                return True
            if not st.startswith(("#[", "#![")) and not _PREPROC_DIRECTIVE_RE.match(st):
                return True
    if ext in _LUA_SQL_EXTS and st.startswith("--"):
        return True

    positions = (
        list(all_match_starts)
        if all_match_starts
        else ([match_start] if (match_start is not None and match_start >= 0) else [])
    )
    if not positions and not in_block_comment:
        return False
    ranges, _ = _scan_line_comment_ranges(line, ext, in_block_comment=in_block_comment)
    if not ranges:
        return False
    if not positions:
        return in_block_comment
    return all(any(lo <= pos < hi for lo, hi in ranges) for pos in positions)
