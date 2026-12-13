#!/usr/bin/env python3
"""Shared AntiLimity v0.1.1 (ACE) utilities: unified repo identity, source-aware
directory filtering, fail-closed security helpers, file-level repo fingerprinting,
handle-safe HotRepoCacheRegistry, hardened SQLite WAL + incremental vacuum,
cache LRU pruning, portable vendor_py312/venv Tree-sitter loading,
BufferedAceStatePool, symbol-body hashing, Virtual Context Handles (@h:xx),
and strict UTF-8 byte clamping.
"""

from __future__ import annotations

import atexit
import collections
import hashlib
import importlib
import os
import random
import re
import site
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import warnings
import weakref
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

ACE_VERSION: str = "0.1.1"

SCRIPTS_DIR = Path(__file__).resolve().parent


def resolve_ace_cache_dir() -> Path:
    """Resolve ACE cache directory, honoring non-empty ACE_CACHE_DIR env override."""
    raw = str(os.environ.get("ACE_CACHE_DIR", "") or "").strip()
    if raw:
        return Path(os.path.abspath(os.path.expanduser(raw)))
    return SCRIPTS_DIR / "ace_cache"


ACE_CACHE_DIR: Path = resolve_ace_cache_dir()
ACE_STATE_DB: Path = ACE_CACHE_DIR / "ace_state.db"
ACE_PIDS_DIR: Path = ACE_CACHE_DIR / "pids"
ACE_VENV_DIR = SCRIPTS_DIR / ".venv_ace"
ACE_BRANCHES_DIR = Path(tempfile.gettempdir()) / "ace_branches"


def refresh_cache_paths(cache_dir: str | Path | None = None) -> tuple[Path, Path, Path]:
    """Recompute module-level ACE_CACHE_DIR, ACE_STATE_DB, and ACE_PIDS_DIR."""
    global ACE_CACHE_DIR, ACE_STATE_DB, ACE_PIDS_DIR
    resolved = Path(os.path.abspath(os.path.expanduser(os.fspath(cache_dir)))) if cache_dir is not None else resolve_ace_cache_dir()
    ACE_CACHE_DIR = resolved
    ACE_STATE_DB = resolved / "ace_state.db"
    ACE_PIDS_DIR = resolved / "pids"
    return ACE_CACHE_DIR, ACE_STATE_DB, ACE_PIDS_DIR


DEFAULT_MAX_REPO_CACHES = 12
DEFAULT_MAX_CACHE_BYTES = 250 * 1024 * 1024  # 250 MiB

# Virtual Context Handles (@h:xx) & strict MCP UTF-8 transport cap.
# Safely under Antigravity's verified 10,240 B tool-output-max-bytes ceiling.
MAX_MCP_UTF8_BYTES = 9_600
DEFAULT_MAX_HANDLES = 200
DEFAULT_MAX_HANDLES_BYTES = 25 * 1024 * 1024  # 25 MiB
_HANDLE_AUTO_RE = re.compile(r"^@h:(\d+)$")

# Canonical source-tree-aware directory skip sets (shared across all walkers)
ALWAYS_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".gradle",
    ".venv", ".venv_ace", "venv", ".idea", ".vs", ".vscode", "ace_cache",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".nuxt",
    "coverage", "cmake-build-debug", "cmake-build-release", ".cache",
})
BUILD_ROOT_SKIP_DIRS: frozenset[str] = frozenset({
    "target", "build", "dist", "out", "bin", "obj", "run", "logs",
})
SOURCE_ANCESTOR_NAMES: frozenset[str] = frozenset({
    "src", "sources", "app", "pkg", "crates", "lib",
})

_FILE_ATTRIBUTE_REPARSE_POINT: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_WIN_RESERVED_STEMS: frozenset[str] = frozenset({
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
})
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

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


def norm_path_key(path: str | Path) -> str:
    """Canonical Windows case-folded path matching Win32 LCMapStringEx(INVARIANT, LOWERCASE)."""
    return os.path.normcase(os.path.abspath(os.fspath(path))).rstrip("\\/")


def should_skip_dir(dir_name: str, rel_parts_lower: tuple[str, ...] = ()) -> bool:
    """Return True if directory `dir_name` under ancestor parts `rel_parts_lower` should be skipped.

    Always skips VCS, dependency, IDE, and cache directories in ALWAYS_SKIP_DIRS.
    Skips build-root directories (target, build, dist, out, bin, obj, run, logs) ONLY when
    no ancestor in `rel_parts_lower` is in SOURCE_ANCESTOR_NAMES (src, sources, app, pkg, crates, lib).
    """
    low = str(dir_name or "").lower()
    if not low:
        return False
    if low in ALWAYS_SKIP_DIRS:
        return True
    if low in BUILD_ROOT_SKIP_DIRS:
        if not rel_parts_lower:
            return True
        return not any(str(p).lower() in SOURCE_ANCESTOR_NAMES for p in rel_parts_lower)
    return False


def is_reparse_or_link(path: str | Path) -> bool:
    """Fail-closed detection of symlinks, NTFS junctions, and Win32 reparse points.

    Returns False ONLY for non-existent paths (FileNotFoundError/NotADirectoryError) or
    verified normal files/directories. Fails closed (True) on PermissionError or any
    unexpected probe error on an existing path.
    """
    if not path:
        return False
    p_str = os.fspath(path)
    if not p_str:
        return False
    # Strip trailing slash (except drive root) so lstat inspects the link/junction itself on Windows.
    p_clean = p_str
    if len(p_clean) > 1 and p_clean[-1] in ("\\", "/"):
        stripped = p_clean.rstrip("\\/")
        if len(stripped) == 2 and stripped[1] == ":":
            p_clean = stripped + "\\"
        elif stripped:
            p_clean = stripped
    try:
        st = os.lstat(p_clean)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True

    if stat.S_ISLNK(st.st_mode):
        return True

    attrs = getattr(st, "st_file_attributes", None)
    if attrs is not None:
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            return True
    elif os.name == "nt":
        try:
            import ctypes
            w_attrs = ctypes.windll.kernel32.GetFileAttributesW(p_clean)
            if w_attrs == 0xFFFFFFFF:
                return True
            if w_attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                return True
        except Exception:
            return True

    try:
        if os.path.islink(p_clean):
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj) and isj(p_clean):
            return True
    except OSError:
        return True
    return False


def has_unsafe_win_name_or_ads(rel_posix: str) -> bool:
    """Return True if `rel_posix` contains NTFS ADS (':'), control chars, traversal ('..'),
    trailing dots/spaces, or Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
    """
    if not isinstance(rel_posix, str) or not rel_posix:
        return True
    if any(ord(ch) < 32 for ch in rel_posix):
        return True
    if ":" in rel_posix:
        return True
    if rel_posix.startswith("\\\\") or rel_posix.startswith("//"):
        return True
    parts = [seg for seg in re.split(r"[\\/]+", rel_posix) if seg]
    if not parts or all(seg == "." for seg in parts):
        return True
    for seg in parts:
        if seg == ".":
            continue
        if seg == "..":
            return True
        if seg.endswith(".") or seg.endswith(" "):
            return True
        stem = seg.split(".", 1)[0].rstrip(" ").lower()
        if stem in _WIN_RESERVED_STEMS:
            return True
    return False


def find_git_root_fast(path: str | Path) -> str | None:
    """Pure-Python upward .git walk (<0.05 ms; handles both .git dir and worktree .git file)."""
    try:
        cur = Path(os.path.realpath(os.path.abspath(os.fspath(path))))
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


def read_git_head_fast(repo_root: str | Path, *, short: bool = True) -> str:
    """Pure-Python (<0.1 ms) Git HEAD commit SHA reader (supports .git dir, worktree file, packed-refs)."""
    git_top = find_git_root_fast(repo_root)
    if not git_top:
        return ""
    dot_git = Path(git_top) / ".git"
    git_dir = dot_git
    try:
        if dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if raw.lower().startswith("gitdir:"):
                gd = raw.split(":", 1)[1].strip()
                git_dir = (Path(git_top) / gd).resolve() if not os.path.isabs(gd) else Path(gd)
            else:
                return ""
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""

        search_dirs: list[Path] = [git_dir]
        cd_file = git_dir / "commondir"
        if cd_file.is_file():
            cd_rel = cd_file.read_text(encoding="utf-8", errors="replace").strip()
            if cd_rel:
                common_dir = (git_dir / cd_rel).resolve() if not os.path.isabs(cd_rel) else Path(cd_rel)
                if common_dir != git_dir:
                    search_dirs.append(common_dir)

        head_txt = head_file.read_text(encoding="utf-8", errors="replace").strip()
        sha = ""
        for _ in range(4):
            if not head_txt:
                return ""
            if head_txt.lower().startswith("ref:"):
                ref_name = head_txt.split(":", 1)[1].strip()
                if not ref_name:
                    return ""
                next_txt = ""
                for sd in search_dirs:
                    ref_path = sd / ref_name
                    if ref_path.is_file():
                        next_txt = ref_path.read_text(encoding="utf-8", errors="replace").strip()
                        break
                if next_txt:
                    head_txt = next_txt
                    continue
                for sd in search_dirs:
                    pr = sd / "packed-refs"
                    if not pr.is_file():
                        continue
                    for ln in pr.read_text(encoding="utf-8", errors="replace").splitlines():
                        if not ln or ln[0] in ("#", "^"):
                            continue
                        parts = ln.split()
                        if len(parts) >= 2 and parts[1] == ref_name:
                            sha = parts[0].strip()
                            break
                    if sha:
                        break
                break
            sha = head_txt.split()[0]
            break

        if not sha or not _HEX_SHA_RE.match(sha):
            return ""
        return sha[:12].lower() if short else sha.lower()
    except OSError:
        return ""


def compute_repo_fingerprint(
    repo_root: str | Path,
    skip_fn: Callable[[str, tuple[str, ...]], bool] | None = should_skip_dir,
) -> tuple[str, list[tuple[str, int, int]]]:
    """Compute a deterministic file-level repo fingerprint via recursive os.scandir.

    Reads (rel_posix, st_mtime_ns, st_size) straight from DirEntry (WIN32_FIND_DATA on
    Windows NTFS — zero extra stat() syscalls, zero blind burst windows, instant invalidation
    on external in-place file edits). Skips symlinks, NTFS junctions, and Win32 reparse
    points, with cycle and depth protection.

    Returns (sha1_hex, [(rel_posix, st_mtime_ns, st_size), ...]) sorted by rel_posix.
    """
    root_str = os.path.abspath(os.fspath(repo_root))
    if not os.path.isdir(root_str):
        return hashlib.sha1(b"").hexdigest(), []

    files: list[tuple[str, int, int]] = []
    seen_dev_ino: set[tuple[int, int]] = set()
    try:
        rst = os.stat(root_str)
        if rst.st_ino and rst.st_dev:
            seen_dev_ino.add((rst.st_dev, rst.st_ino))
    except OSError:
        pass

    # Stack entries: (dir_abs_path, rel_prefix_posix, rel_parts_lower, depth)
    stack: list[tuple[str, str, tuple[str, ...], int]] = [(root_str, "", (), 0)]
    max_depth = 64

    while stack:
        cur_dir, rel_prefix, rel_parts_lower, depth = stack.pop()
        try:
            sc_it = os.scandir(cur_dir)
        except OSError:
            continue
        with sc_it:
            for ent in sc_it:
                name = ent.name
                try:
                    if ent.is_symlink():
                        continue
                    is_junc = getattr(ent, "is_junction", None)
                    if callable(is_junc) and is_junc():
                        continue
                    st = ent.stat(follow_symlinks=False)
                except OSError:
                    continue

                attrs = getattr(st, "st_file_attributes", 0)
                if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                    continue

                mode = st.st_mode
                if stat.S_ISLNK(mode):
                    continue

                if stat.S_ISDIR(mode):
                    if depth >= max_depth:
                        continue
                    if skip_fn is not None and skip_fn(name, rel_parts_lower):
                        continue
                    if st.st_ino and st.st_dev:
                        di = (st.st_dev, st.st_ino)
                        if di in seen_dev_ino:
                            continue
                        seen_dev_ino.add(di)
                    sub_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    stack.append((ent.path, sub_rel, rel_parts_lower + (name.lower(),), depth + 1))
                elif stat.S_ISREG(mode):
                    rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
                    files.append((rel_posix, int(st.st_mtime_ns), int(st.st_size)))

    files.sort(key=lambda item: item[0])
    h = hashlib.sha1()
    for rel, mtime_ns, size in files:
        h.update(f"{rel}\x00{mtime_ns}\x00{size}\n".encode("utf-8", errors="replace"))
    return h.hexdigest(), files


def ace_repo_id(root: str | Path) -> tuple[str, str]:
    """Return (repo_id_hex16, canonical_repo_root) unified across ace_graph, ace_fts, ace_state, ace_branch."""
    raw_root = os.fspath(root)
    try:
        real_p = os.path.realpath(os.path.abspath(raw_root))
        if os.path.isfile(real_p):
            real_p = os.path.dirname(real_p)
    except OSError:
        real_p = os.path.abspath(raw_root)
    git_top = find_git_root_fast(real_p)
    anchor = git_top if git_top else real_p
    canon = os.path.normcase(os.path.abspath(anchor)).rstrip("\\/")
    key_str = canon.replace("\\", "/")
    rid = hashlib.sha256(key_str.encode("utf-8", errors="replace")).hexdigest()[:16]
    return rid, canon


def _is_subpath_norm(child_norm: str, parent_norm: str) -> bool:
    if not child_norm or not parent_norm:
        return False
    c = child_norm.rstrip("\\/")
    p = parent_norm.rstrip("\\/")
    if c == p:
        return True
    return c.startswith(p + os.sep) or c.startswith(p + "/")


def is_ephemeral_repo_path(repo_root: str | Path) -> bool:
    """Return True if `repo_root` lies inside temp or ace_branches and must never be pinned."""
    if not repo_root:
        return True
    raw_str = os.fspath(repo_root)
    cand_norms: set[str] = {norm_path_key(raw_str)}
    try:
        cand_norms.add(norm_path_key(os.path.realpath(os.path.abspath(raw_str))))
    except OSError:
        pass

    for cn in cand_norms:
        parts = [seg for seg in re.split(r"[\\/]+", cn) if seg]
        if "ace_branches" in parts:
            return True

    ephemeral_roots: set[str] = set()
    raw_roots: list[str] = [str(ACE_BRANCHES_DIR)]
    try:
        raw_roots.append(tempfile.gettempdir())
    except Exception:
        pass
    for env_k in ("TEMP", "TMP", "TMPDIR"):
        val = str(os.environ.get(env_k, "") or "").strip()
        if val:
            raw_roots.append(val)
    for rt in raw_roots:
        ephemeral_roots.add(norm_path_key(rt))
        try:
            ephemeral_roots.add(norm_path_key(os.path.realpath(os.path.abspath(rt))))
        except OSError:
            pass

    for cn in cand_norms:
        for er in ephemeral_roots:
            if _is_subpath_norm(cn, er):
                return True
    return False


def _close_slot_value(value: Any) -> None:
    """Best-effort close of SQLite/cache handles held in a HotRepoCacheRegistry slot."""
    if value is None:
        return
    for method_name in ("close", "close_all", "shutdown"):
        fn = getattr(value, method_name, None)
        if callable(fn):
            try:
                fn()
            except Exception:
                pass
            return


class _HotRepoEntry:
    __slots__ = ("slots", "last_used")

    def __init__(self, now: float) -> None:
        self.slots: dict[str, Any] = {}
        self.last_used: float = now


def _atexit_close_hot_registry(reg_ref: "weakref.ReferenceType[HotRepoCacheRegistry]") -> None:
    reg = reg_ref()
    if reg is not None:
        try:
            reg.close_all()
        except Exception:
            pass


class HotRepoCacheRegistry:
    """Thread-safe bounded LRU holding warm per-repo cache handles with an idle TTL reaper.

    Handle-safety invariants:
      - Never pins ephemeral temp or branch directories (`tempfile.gettempdir()`, `ace_branches`),
        preventing Windows `WinError 32` sharing violations on `shutil.rmtree`.
      - Closes evicted/expired/replaced/invalidated handles strictly OUTSIDE the registry lock.
      - Lazy background daemon reaper automatically evicts & closes entries idle > `idle_ttl_sec`.
      - Automatic `atexit` cleanup registered via weakref.
    """

    def __init__(
        self,
        max_repos: int = 8,
        idle_ttl_sec: float = 180.0,
        *,
        allow_ephemeral: bool = False,
        register_atexit: bool = True,
    ) -> None:
        self.max_repos = max(1, int(max_repos))
        self.idle_ttl_sec = max(0.01, float(idle_ttl_sec))
        self.allow_ephemeral = bool(allow_ephemeral)
        self._lock = threading.RLock()
        self._entries: collections.OrderedDict[str, _HotRepoEntry] = collections.OrderedDict()
        self._slot_locks: dict[tuple[str, str], threading.RLock] = {}
        self._stop_ev = threading.Event()
        self._reaper_thread: threading.Thread | None = None
        self._evictions = 0
        self._reaped = 0
        self._ephemeral_skips = 0
        if register_atexit:
            atexit.register(_atexit_close_hot_registry, weakref.ref(self))

    @staticmethod
    def _repo_key(repo_root: str | Path) -> str:
        raw = os.fspath(repo_root)
        try:
            return norm_path_key(os.path.realpath(os.path.abspath(raw)))
        except OSError:
            return norm_path_key(raw)

    def _should_skip_pin(self, repo_root: str | Path) -> bool:
        if self.allow_ephemeral:
            return False
        return is_ephemeral_repo_path(repo_root)

    def _ensure_reaper_started(self) -> None:
        # Caller holds self._lock
        if self._reaper_thread is not None and self._reaper_thread.is_alive():
            return
        self._stop_ev.clear()
        t = threading.Thread(
            target=self._reaper_loop,
            name="ace-hot-repo-reaper",
            daemon=True,
        )
        self._reaper_thread = t
        t.start()

    def _reaper_loop(self) -> None:
        poll_sec = min(15.0, max(0.02, self.idle_ttl_sec * 0.5))
        while not self._stop_ev.wait(poll_sec):
            try:
                self.reap_idle()
            except Exception:
                pass

    def _get_slot_lock(self, repo_key: str, slot: str) -> threading.RLock:
        sk = (repo_key, slot)
        with self._lock:
            lk = self._slot_locks.get(sk)
            if lk is None:
                if len(self._slot_locks) > self.max_repos * 16:
                    stale_keys = [k for k in self._slot_locks if k[0] not in self._entries]
                    for k in stale_keys:
                        self._slot_locks.pop(k, None)
                lk = threading.RLock()
                self._slot_locks[sk] = lk
            return lk

    def _pop_expired_locked(self, repo_key: str, now: float, to_close: list[Any]) -> bool:
        entry = self._entries.get(repo_key)
        if entry is not None and (now - entry.last_used) > self.idle_ttl_sec:
            self._entries.pop(repo_key, None)
            to_close.extend(entry.slots.values())
            self._reaped += 1
            return True
        return False

    def _evict_overflow_locked(self, to_close: list[Any]) -> None:
        while len(self._entries) > self.max_repos:
            _old_k, old_entry = self._entries.popitem(last=False)
            to_close.extend(old_entry.slots.values())
            self._evictions += 1

    def get(self, repo_root: str | Path, slot: str, default: Any = None) -> Any:
        """Return cached value for (repo_root, slot) if pinned and within TTL, else `default`."""
        if self._should_skip_pin(repo_root):
            return default
        rk = self._repo_key(repo_root)
        to_close: list[Any] = []
        now = time.monotonic()
        val = default
        with self._lock:
            if not self._pop_expired_locked(rk, now, to_close):
                entry = self._entries.get(rk)
                if entry is not None:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    if slot in entry.slots:
                        val = entry.slots[slot]
        for obj in to_close:
            _close_slot_value(obj)
        return val

    def set(self, repo_root: str | Path, slot: str, value: Any) -> bool:
        """Pin `value` under (repo_root, slot). Returns False without pinning for ephemeral paths."""
        if self._should_skip_pin(repo_root):
            with self._lock:
                self._ephemeral_skips += 1
            return False
        rk = self._repo_key(repo_root)
        to_close: list[Any] = []
        now = time.monotonic()
        with self._lock:
            self._pop_expired_locked(rk, now, to_close)
            entry = self._entries.get(rk)
            if entry is None:
                entry = _HotRepoEntry(now)
                self._entries[rk] = entry
            else:
                entry.last_used = now
                self._entries.move_to_end(rk)
                old_val = entry.slots.get(slot)
                if old_val is not None and old_val is not value:
                    to_close.append(old_val)
            entry.slots[slot] = value
            self._evict_overflow_locked(to_close)
            self._ensure_reaper_started()
        for obj in to_close:
            _close_slot_value(obj)
        return True

    def get_or_create(self, repo_root: str | Path, slot: str, factory: Callable[[], Any]) -> Any:
        """Return pinned slot value or construct via `factory()`.

        For ephemeral temp/branch paths, calls `factory()` and returns the result WITHOUT
        pinning it in the registry so callers/GC release OS handles immediately.
        """
        if self._should_skip_pin(repo_root):
            with self._lock:
                self._ephemeral_skips += 1
            return factory()

        rk = self._repo_key(repo_root)
        to_close: list[Any] = []
        now = time.monotonic()
        with self._lock:
            if not self._pop_expired_locked(rk, now, to_close):
                entry = self._entries.get(rk)
                if entry is not None and slot in entry.slots:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    return entry.slots[slot]
        for obj in to_close:
            _close_slot_value(obj)
        to_close.clear()

        slot_lock = self._get_slot_lock(rk, slot)
        with slot_lock:
            now = time.monotonic()
            with self._lock:
                if not self._pop_expired_locked(rk, now, to_close):
                    entry = self._entries.get(rk)
                    if entry is not None and slot in entry.slots:
                        entry.last_used = now
                        self._entries.move_to_end(rk)
                        return entry.slots[slot]
            for obj in to_close:
                _close_slot_value(obj)
            to_close.clear()

            created = factory()

            now = time.monotonic()
            with self._lock:
                self._pop_expired_locked(rk, now, to_close)
                entry = self._entries.get(rk)
                if entry is None:
                    entry = _HotRepoEntry(now)
                    self._entries[rk] = entry
                else:
                    entry.last_used = now
                    self._entries.move_to_end(rk)
                    old_val = entry.slots.get(slot)
                    if old_val is not None and old_val is not created:
                        to_close.append(old_val)
                entry.slots[slot] = created
                self._evict_overflow_locked(to_close)
                self._ensure_reaper_started()
            for obj in to_close:
                _close_slot_value(obj)
            return created

    def invalidate(self, repo_root: str | Path | None = None, slot: str | None = None) -> int:
        """Evict and close cached slots for `repo_root` (or all repos if None)."""
        to_close: list[Any] = []
        removed = 0
        with self._lock:
            if repo_root is None:
                removed = len(self._entries)
                for entry in self._entries.values():
                    to_close.extend(entry.slots.values())
                self._entries.clear()
            else:
                rk = self._repo_key(repo_root)
                entry = self._entries.get(rk)
                if entry is not None:
                    if slot is None:
                        self._entries.pop(rk, None)
                        to_close.extend(entry.slots.values())
                        removed = 1
                    elif slot in entry.slots:
                        to_close.append(entry.slots.pop(slot))
                        removed = 1
                        if not entry.slots:
                            self._entries.pop(rk, None)
        for obj in to_close:
            _close_slot_value(obj)
        return removed

    def reap_idle(self, now: float | None = None) -> int:
        """Evict and close all repos idle longer than `idle_ttl_sec`. Returns evicted repo count."""
        now_t = time.monotonic() if now is None else float(now)
        to_close: list[Any] = []
        evicted_keys: list[str] = []
        with self._lock:
            for rk, entry in list(self._entries.items()):
                if (now_t - entry.last_used) > self.idle_ttl_sec:
                    evicted_keys.append(rk)
            for rk in evicted_keys:
                entry = self._entries.pop(rk, None)
                if entry is not None:
                    to_close.extend(entry.slots.values())
                    self._reaped += 1
        for obj in to_close:
            _close_slot_value(obj)
        return len(evicted_keys)

    def close_all(self) -> int:
        """Stop the idle reaper and close all pinned handles across every repo."""
        self._stop_ev.set()
        t = self._reaper_thread
        if t is not None and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=2.0)
        to_close: list[Any] = []
        with self._lock:
            closed_repos = len(self._entries)
            for entry in self._entries.values():
                to_close.extend(entry.slots.values())
            self._entries.clear()
            self._slot_locks.clear()
        for obj in to_close:
            _close_slot_value(obj)
        return closed_repos

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total_slots = sum(len(e.slots) for e in self._entries.values())
            return {
                "repos": len(self._entries),
                "slots": total_slots,
                "max_repos": self.max_repos,
                "idle_ttl_sec": self.idle_ttl_sec,
                "evictions": self._evictions,
                "reaped": self._reaped,
                "ephemeral_skips": self._ephemeral_skips,
            }


_HOT_REPO_REG_LOCK = threading.Lock()
_HOT_REPO_REGISTRY: HotRepoCacheRegistry | None = None


def get_hot_repo_registry() -> HotRepoCacheRegistry:
    """Return process-singleton HotRepoCacheRegistry (max_repos=8, idle_ttl_sec=180.0)."""
    global _HOT_REPO_REGISTRY
    with _HOT_REPO_REG_LOCK:
        if _HOT_REPO_REGISTRY is None:
            _HOT_REPO_REGISTRY = HotRepoCacheRegistry(max_repos=8, idle_ttl_sec=180.0)
        return _HOT_REPO_REGISTRY


_SQLITE_INIT_REGISTRY_LOCK = threading.Lock()
_SQLITE_INIT_PATH_LOCKS: dict[str, threading.Lock] = {}
_SQLITE_SCHEMA_READY: set[tuple[str, str]] = set()


def _sqlite_busy_sleep(attempt: int) -> None:
    """Bounded jittered sleep for SQLITE_BUSY / SQLITE_LOCKED retry loops."""
    base = min(0.005 * (attempt + 1), 0.15)
    time.sleep(base + random.uniform(0.001, 0.015))


def _is_sqlite_busy_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def get_sqlite_path_lock(db_path: str | Path) -> tuple[str, threading.Lock]:
    """Return canonical path key and process-local Lock for serializing WAL/DDL/write init."""
    key = os.path.normcase(os.path.abspath(str(db_path)))
    with _SQLITE_INIT_REGISTRY_LOCK:
        lk = _SQLITE_INIT_PATH_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _SQLITE_INIT_PATH_LOCKS[key] = lk
        return key, lk


def _db_file_empty_or_missing(p: Path) -> bool:
    try:
        return p.stat().st_size == 0
    except OSError:
        return True


def connect_sqlite_wal(
    db_path: str | Path,
    ddl: list[str] | tuple[str, ...] = (),
    schema_tag: str = "",
    timeout: float = 10.0,
    isolation_level: str | None = None,
    foreign_keys: bool = True,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open SQLite WAL DB safely under concurrent threads/processes without WAL-init races."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    key, lk = get_sqlite_path_lock(p)
    con = sqlite3.connect(
        str(p),
        timeout=timeout,
        isolation_level=isolation_level,
        check_same_thread=check_same_thread,
    )
    try:
        # Always set busy_timeout first before any other PRAGMA or DDL.
        con.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
        if foreign_keys:
            con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA synchronous=NORMAL")
        ready_key = (key, schema_tag) if schema_tag else None
        need_init = (ready_key is None) or (ready_key not in _SQLITE_SCHEMA_READY) or _db_file_empty_or_missing(p)
        if not need_init and ddl:
            try:
                sv = int((con.execute("PRAGMA schema_version").fetchone() or (0,))[0])
                if sv == 0:
                    need_init = True
            except Exception:
                need_init = True
        if need_init:
            with lk:
                need_again = (ready_key is None) or (ready_key not in _SQLITE_SCHEMA_READY) or _db_file_empty_or_missing(p)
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
                            if _is_sqlite_busy_error(exc) and attempt < 24:
                                try:
                                    con.rollback()
                                except Exception:
                                    pass
                                _sqlite_busy_sleep(attempt)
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
    """Execute a write batch inside BEGIN IMMEDIATE with per-path lock and jittered SQLITE_BUSY backoff."""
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
                if _is_sqlite_busy_error(exc) and attempt < 24:
                    _sqlite_busy_sleep(attempt)
                    continue
                raise
            except Exception:
                if started or con.in_transaction:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                raise


def open_sqlite_wal(
    db_path: str | Path,
    init_wal: bool = False,
    timeout: float = 10.0,
    check_same_thread: bool = False,
) -> sqlite3.Connection:
    """Open SQLite with busy_timeout, synchronous=NORMAL, foreign_keys=ON, and optional WAL+incremental vacuum."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(
        str(p),
        timeout=timeout,
        isolation_level=None,
        check_same_thread=check_same_thread,
    )
    try:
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
                        if _is_sqlite_busy_error(exc) and attempt < 24:
                            _sqlite_busy_sleep(attempt)
                            continue
                        raise
        return con
    except Exception:
        try:
            con.close()
        except Exception:
            pass
        raise


def maybe_incremental_vacuum(con: sqlite3.Connection, pages: int = 200) -> None:
    """Reclaim deleted pages cheaply when auto_vacuum=INCREMENTAL is active."""
    try:
        con.execute(f"PRAGMA incremental_vacuum({int(pages)})")
    except Exception:
        pass


def prune_repo_caches(
    cache_dir: str | Path | None = None,
    max_repos: int = DEFAULT_MAX_REPO_CACHES,
    max_total_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    protect_repo_ids: set[str] | None = None,
    min_age_sec: float = 600.0,
) -> dict[str, int]:
    """LRU-prune per-repo SQLite cache groups to enforce cache ceiling."""
    cdir = Path(cache_dir) if cache_dir is not None else ACE_CACHE_DIR
    if not cdir.is_dir():
        return {"evicted_repos": 0, "freed_bytes": 0}
    protect = set(protect_repo_ids or ())
    now = time.time()
    groups: dict[str, list[Path]] = {}
    for p in cdir.glob("*.db*"):
        nm = p.name
        if nm.startswith(("graph_", "fts_", "contracts_", "ext_oracle_", "batch_fts_")):
            stem = nm.split(".", 1)[0]
            parts = stem.rsplit("_", 1)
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


def ensure_ace_state_schema(con: sqlite3.Connection) -> None:
    """Idempotently create ACE state tables (repo_knowledge, repo_world_snapshots, ace_branches, ace_handles)."""
    schema_sql = """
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

        CREATE TABLE IF NOT EXISTS repo_world_snapshots (
            repo_id TEXT PRIMARY KEY,
            repo_root TEXT NOT NULL,
            git_head TEXT NOT NULL DEFAULT '',
            repo_fp TEXT NOT NULL DEFAULT '',
            summary_md TEXT NOT NULL,
            top_hubs_json TEXT NOT NULL DEFAULT '[]',
            recipes_json TEXT NOT NULL DEFAULT '[]',
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rws_updated ON repo_world_snapshots(updated_at DESC);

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
    for attempt in range(25):
        try:
            con.executescript(schema_sql)
            # Idempotent schema migrations for existing DBs
            cols = {r[1] for r in con.execute("PRAGMA table_info(ace_branches)").fetchall()}
            if "verify_patch_sha256" not in cols:
                con.execute("ALTER TABLE ace_branches ADD COLUMN verify_patch_sha256 TEXT NOT NULL DEFAULT ''")
            rws_cols = {r[1] for r in con.execute("PRAGMA table_info(repo_world_snapshots)").fetchall()}
            if "repo_fp" not in rws_cols:
                con.execute("ALTER TABLE repo_world_snapshots ADD COLUMN repo_fp TEXT NOT NULL DEFAULT ''")
            hcols = _migrate_handles_schema(con)
            db_key = _sqlite_db_cache_key(con)
            if db_key:
                with _HANDLES_SCHEMA_LOCK:
                    _HANDLES_SCHEMA_READY.add(db_key)
                    _HANDLES_SCHEMA_COLS[db_key] = set(hcols)
            break
        except sqlite3.OperationalError as exc:
            if _is_sqlite_busy_error(exc) and attempt < 24:
                _sqlite_busy_sleep(attempt)
                continue
            raise


# Backward-compatible alias preserved for existing callers
ensure_ace_state_v6_schema = ensure_ace_state_schema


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
    """Ensure all ace_handles columns & indexes exist (bidirectional interop with ace_vm)."""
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
# BufferedAceStatePool — Lock-Free WAL Readers + Batched seen_files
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

    Hardened invariants:
      - Single persistent WAL writer (`busy_timeout=5000` set BEFORE WAL/DDL,
        `synchronous=NORMAL`, `foreign_keys=ON`).
      - Thread-local read-only WAL connections tracking `PRAGMA data_version` STRICTLY per
        thread-local connection (`self._tls.data_ver` — NEVER shared across threads!).
      - Caches `file_mutations`, `memory_entries`, and `repo_knowledge_anchors` snapshots
        per thread-local reader with zero SQL queries on steady state.
      - `flush()` uses per-path locking + jittered `SQLITE_BUSY` retry, preserving the queued
        batch in `self._seen_buf` until `COMMIT` succeeds; rolls back explicitly on error.
      - Automatic `atexit` flush/close registered via weakref.
    """

    def __init__(
        self,
        db_path: str | Path | None = None,
        flush_interval_sec: float = 0.25,
        register_atexit: bool = True,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else ACE_STATE_DB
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
        _key, path_lk = get_sqlite_path_lock(self.db_path)
        with path_lk:
            for attempt in range(25):
                try:
                    self._ensure_base_tables(self._writer_con)
                    break
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_busy_error(exc) and attempt < 24:
                        _sqlite_busy_sleep(attempt)
                        continue
                    raise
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
        ensure_ace_state_schema(con)

    def _make_conn(self, readonly: bool = True) -> sqlite3.Connection:
        if readonly:
            uri = "file:" + quote(str(self.db_path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA temp_store=MEMORY")
            return con

        con = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        try:
            # Always configure busy_timeout BEFORE switching journal_mode to WAL.
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("PRAGMA synchronous=NORMAL")
            con.execute("PRAGMA temp_store=MEMORY")
            _key, path_lk = get_sqlite_path_lock(self.db_path)
            with path_lk:
                for attempt in range(25):
                    try:
                        cur = con.execute("PRAGMA journal_mode").fetchone()
                        if not cur or str(cur[0]).lower() != "wal":
                            con.execute("PRAGMA journal_mode=WAL")
                        break
                    except sqlite3.OperationalError as exc:
                        if _is_sqlite_busy_error(exc) and attempt < 24:
                            _sqlite_busy_sleep(attempt)
                            continue
                        raise
            return con
        except Exception:
            try:
                con.close()
            except Exception:
                pass
            raise

    def _get_reader(self) -> sqlite3.Connection:
        con = getattr(self._tls, "con", None)
        if con is None:
            con = self._make_conn(readonly=True)
            self._tls.con = con
            self._tls.data_ver = -1
            self._tls.snap_mutations = {}
            self._tls.snap_mem_by_root = {}
            self._tls.snap_repo_anchors_by_repo = {}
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
            anchors_by_repo: dict[str, dict[str, list[dict[str, Any]]]] = {}
            try:
                anc_rows = rcon.execute(
                    "SELECT rk.repo_id, rk.id, rk.key, rk.kind, rk.value, rk.verified_at, "
                    "       rka.rel_path, rka.norm_path, rka.symbol_name, rka.body_sha1, "
                    "       rka.file_mtime_ns, rka.file_size "
                    "FROM repo_knowledge_anchors rka "
                    "JOIN repo_knowledge rk ON rk.id = rka.entry_id "
                    "ORDER BY rk.verified_at DESC"
                ).fetchall()
                for row in anc_rows:
                    rid = str(row[0])
                    np_key = str(row[7])
                    repo_map = anchors_by_repo.setdefault(rid, {})
                    repo_map.setdefault(np_key, []).append(
                        {
                            "entry_id": int(row[1]),
                            "repo_id": rid,
                            "key": str(row[2]),
                            "kind": str(row[3]),
                            "value": str(row[4]),
                            "verified_at": float(row[5]),
                            "rel_path": str(row[6]),
                            "norm_path": np_key,
                            "symbol_name": str(row[8] or ""),
                            "body_sha1": str(row[9] or ""),
                            "file_mtime_ns": int(row[10] or 0),
                            "file_size": int(row[11] if row[11] is not None else -1),
                        }
                    )
            except sqlite3.OperationalError:
                pass
            self._tls.snap_mutations = muts
            self._tls.snap_mem_by_root = dict(by_root)
            self._tls.snap_repo_anchors_by_repo = anchors_by_repo
            self._tls.data_ver = dver
            self._refresh_count += 1

    def get_mutations_snapshot(self) -> dict[str, int]:
        """Return per-thread-local cached file_mutations map (auto-refreshed on PRAGMA data_version change)."""
        if self._closed:
            return {}
        self._refresh_reader_if_needed()
        return dict(self._tls.snap_mutations)

    def get_repo_invariants_snapshot(
        self,
        repo_id: str,
        *,
        kinds: tuple[str, ...] | frozenset[str] | None = ("invariant", "hotspot", "contract"),
    ) -> dict[str, list[dict[str, Any]]]:
        """Return PRAGMA data_version-guarded repo_knowledge_anchors snapshot keyed by `norm_path`."""
        if self._closed or not repo_id:
            return {}
        self._refresh_reader_if_needed()
        repo_map = self._tls.snap_repo_anchors_by_repo.get(str(repo_id))
        if not repo_map:
            return {}
        if kinds is None:
            return {np: [dict(item) for item in items] for np, items in repo_map.items()}
        kind_set = set(kinds)
        out: dict[str, list[dict[str, Any]]] = {}
        for np, items in repo_map.items():
            filtered = [dict(item) for item in items if item.get("kind") in kind_set]
            if filtered:
                out[np] = filtered
        return out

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
        if self._closed:
            return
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
        if self._closed:
            return []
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

        Preserves queued batch in `self._seen_buf` until COMMIT succeeds; retries transient
        SQLITE_BUSY with jittered backoff and rolls back explicitly on error.
        """
        _key, path_lk = get_sqlite_path_lock(self.db_path)
        with self._writer_lock:
            if self._closed:
                return 0
            with self._buf_lock:
                if not self._seen_buf:
                    return 0
                batch_len = len(self._seen_buf)
                batch = list(self._seen_buf)

            with path_lk:
                for attempt in range(16):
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
                        break
                    except sqlite3.OperationalError as exc:
                        if in_tx or self._writer_con.in_transaction:
                            try:
                                self._writer_con.execute("ROLLBACK")
                            except Exception:
                                pass
                        if _is_sqlite_busy_error(exc) and attempt < 15:
                            _sqlite_busy_sleep(attempt)
                            continue
                        raise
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
            if hasattr(self._tls, "con"):
                self._tls.con = None


def get_state_pool(
    db_path: str | Path | None = None,
    flush_interval_sec: float = 0.25,
) -> BufferedAceStatePool:
    """Return process-singleton BufferedAceStatePool for `db_path` (defaults to current ACE_STATE_DB)."""
    target = Path(db_path) if db_path is not None else ACE_STATE_DB
    key = norm_path_key(str(target))
    with _STATE_POOLS_LOCK:
        pool = _STATE_POOLS.get(key)
        if pool is None or pool._closed:
            pool = BufferedAceStatePool(db_path=target, flush_interval_sec=flush_interval_sec)
            _STATE_POOLS[key] = pool
        return pool


def close_all_state_pools() -> int:
    """Flush and close every process-singleton BufferedAceStatePool (releases all SQLite handles)."""
    with _STATE_POOLS_LOCK:
        pools = list(_STATE_POOLS.values())
        _STATE_POOLS.clear()
    closed = 0
    for pool in pools:
        try:
            pool.close()
            closed += 1
        except Exception:
            pass
    return closed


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
