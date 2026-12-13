"""AntiLimity v0.1.1 (ACE) — Unified Zero-Staleness SQLite WAL FTS5 Search Engine.

Zero external dependencies (Python 3.10-3.14 stdlib sqlite3 with FTS5 trigram).
Key invariants:
  - Single unified FTS5 database per repo (`fts_<repo_id>.db`, eliminating duplicate
    batch FTS databases) using `tokenize='trigram'` for camelCase & hex substrings.
  - Canonical source-tree-aware filtering via `ace_common.should_skip_dir` (never
    skips `src/.../target/` packages) and file-level `ace_common.compute_repo_fingerprint`
    for instant invalidation on external in-place NTFS edits with zero blind windows.
  - Handle-safe thread-local read-only connection pooling (`check_same_thread=False`,
    never pinning ephemeral temp/branch paths) with explicit `close()` cleanup.
  - Relevance-aware banded file-diversity round-robin hit budgeting, `[Class.method]`
    enclosing-symbol tagging, `[comment]` tagging, and inline omitted-files rollups.
"""

from __future__ import annotations

import fnmatch
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import ace_common

ACE_VERSION: str = ace_common.ACE_VERSION
SKIP_DIRS: frozenset[str] = ace_common.ALWAYS_SKIP_DIRS

MAX_FILE_BYTES = 1_048_576  # 1 MiB cap
SCHEMA_VERSION = "0.1.1-trigram-full"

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


def _hit_priority_tier(rel: str, ln: str, is_cmt: bool, is_exact_case: bool) -> int:
    """Rank hits so non-comment production code callers always outrank comments/docs."""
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
    """Banded file-diversity round-robin scheduler preventing alphabetical/comment starvation."""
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


def _fts_quote_trigram(literal: str) -> str:
    return '"' + literal.replace('"', '""') + '"'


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
        # (thread_id, db_key) -> (persistent RO sqlite3.Connection, per-conn RLock) for non-ephemeral repos ONLY
        self._ro_conns: dict[tuple[int, str], tuple[sqlite3.Connection, threading.RLock]] = {}

    def close(self) -> None:
        """Close all cached read-only SQLite connections cleanly (cross-thread safe)."""
        with self._state_lock:
            entries = list(self._ro_conns.values())
            self._ro_conns.clear()
            self._fp_cache.clear()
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
            return con
        except Exception:
            try:
                con.close()
            except Exception:
                pass
            raise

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
        with self._state_lock:
            old_entry = self._ro_conns.get(ck)
            self._ro_conns[ck] = (fresh, fresh_lk)
        if old_entry is not None and old_entry[0] is not fresh:
            with old_entry[1]:
                try:
                    old_entry[0].close()
                except Exception:
                    pass
        return fresh, fresh_lk, False

    def _open_db(self, db_path: str) -> sqlite3.Connection:
        con = ace_common.open_sqlite_wal(db_path, init_wal=True, timeout=10.0, check_same_thread=False)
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

    def _sync_internal(
        self,
        root_dir: str | Path,
        scan_dir: Optional[str | Path] = None,
        *,
        return_rw_conn: bool = False,
    ) -> tuple[sqlite3.Connection, threading.RLock, bool, dict[str, Any]]:
        """Incrementally sync workspace using file-level fingerprint + mutations check."""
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
        skip_fn = _build_skip_fn(repo_root, scan_abs)
        fp_sha1, walked_files = ace_common.compute_repo_fingerprint(scan_abs, skip_fn=skip_fn)
        mutations = self._load_mutations()

        max_mut_ns = 0
        if mutations:
            for m_np, m_ns in mutations.items():
                if m_np == scan_key or m_np.startswith(sub_prefix):
                    if m_ns > max_mut_ns:
                        max_mut_ns = m_ns

        # Fast path: file-level fingerprint matches cached state & no newer mutations -> ZERO write locks!
        if not return_rw_conn and os.path.isfile(db_path):
            ro_con: sqlite3.Connection | None = None
            ro_lk: threading.RLock | None = None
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
                            and max_mut_ns <= int(meta_rows.get("last_sync_ns") or "0")
                        ):
                            sync_ns = int(meta_rows.get("last_sync_ns") or "0")
                            idx_tot = int(meta_rows.get("indexed_total") or "0")
                            with self._state_lock:
                                self._fp_cache[(db_key, scan_key)] = (fp_sha1, sync_ns, idx_tot, cur_dver)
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
                    with self._state_lock:
                        self._fp_cache[(db_key, scan_key)] = (fp_sha1, scan_start_ns, indexed_total, cur_dver)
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
    ) -> tuple[list[tuple[str, str]], str]:
        """Fetch `(rel_path, content)` candidate rows directly from SQLite `files_fts`."""
        plan = "direct_scan"
        if anchor is not None:
            plan = "fts5_trigram"
            q_fts = _fts_quote_trigram(anchor)
            try:
                if is_subtree:
                    rows = con.execute(
                        "SELECT f.rel_path, ft.content FROM files_fts ft "
                        "JOIN files f ON f.id = ft.rowid "
                        "WHERE files_fts MATCH ? AND f.norm_path LIKE ? ESCAPE '\\'",
                        (q_fts, like_pat),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT f.rel_path, ft.content FROM files_fts ft "
                        "JOIN files f ON f.id = ft.rowid "
                        "WHERE files_fts MATCH ?",
                        (q_fts,),
                    ).fetchall()
                return [(str(r[0]), str(r[1])) for r in rows], plan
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
        return [(str(r[0]), str(r[1])) for r in rows], plan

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

        con, con_lk, must_close, _stats = self._sync_internal(root_abs, root_abs, return_rw_conn=False)
        per_q_results: list[dict[str, Any]] = []
        hit_code_rels: set[str] = set()
        total_hits_all = 0
        try:
            for pq in parsed_q:
                q_str = pq["query"]
                is_rx = bool(pq["regex"])
                q_glob = pq["glob"]
                q_lim = int(pq["limit"])

                rx_cs: re.Pattern[str] | None = None
                if is_rx:
                    try:
                        rx = re.compile(q_str, re.IGNORECASE)
                    except re.error as exc:
                        per_q_results.append({
                            "query": q_str,
                            "error": f"invalid regex: {exc}",
                            "total": 0,
                            "files_total": 0,
                            "selected": [],
                            "overflow": [],
                        })
                        continue
                    try:
                        rx_cs = re.compile(q_str)
                    except re.error:
                        rx_cs = None
                    anchor = _extract_regex_anchor(q_str)
                else:
                    rx = re.compile(re.escape(q_str), re.IGNORECASE)
                    anchor = q_str if len(q_str) >= 3 else None

                with con_lk:
                    candidates, _plan = self._query_candidates(con, anchor, is_subtree, like_pat)
                if q_glob:
                    gl = q_glob.lower()
                    filtered_cands: list[tuple[str, str]] = []
                    for rel_raw, txt in candidates:
                        rel_eff = rel_raw[len(sub_rel_strip):] if (sub_rel_strip and rel_raw.startswith(sub_rel_strip)) else rel_raw
                        if fnmatch.fnmatch(rel_eff.lower(), gl) or fnmatch.fnmatch(os.path.basename(rel_eff).lower(), gl):
                            filtered_cands.append((rel_eff, txt))
                    candidates = filtered_cands
                elif sub_rel_strip:
                    candidates = [
                        (rel_raw[len(sub_rel_strip):] if rel_raw.startswith(sub_rel_strip) else rel_raw, txt)
                        for rel_raw, txt in candidates
                    ]

                hits_by_file: dict[str, list[dict[str, Any]]] = {}
                q_total = 0
                for rel, text in candidates:
                    lines = text.splitlines()
                    blk_flags = ace_common.compute_block_comment_entry_flags(lines, rel) if "/*" in text else None
                    f_hits: list[dict[str, Any]] = []
                    for idx0, ln in enumerate(lines):
                        m = rx.search(ln)
                        if not m:
                            continue
                        q_total += 1
                        in_blk = blk_flags[idx0] if blk_flags is not None else False
                        starts = [mm.start() for mm in rx.finditer(ln)] if (in_blk or "/*" in ln) else [m.start()]
                        is_cmt = ace_common.is_comment_grep_match(
                            ln,
                            m.start(),
                            rel,
                            in_block_comment=in_blk,
                            all_match_starts=starts,
                        )
                        is_exact = bool(rx_cs.search(ln)) if rx_cs is not None else (q_str in ln)
                        tier = _hit_priority_tier(rel, ln, is_cmt, is_exact)
                        f_hits.append({
                            "rel": rel,
                            "line": idx0 + 1,
                            "snip": ln.strip()[:120],
                            "is_cmt": is_cmt,
                            "tier": tier,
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

        rx_cs: re.Pattern[str] | None = None
        if is_regex:
            try:
                rx = re.compile(query, re.IGNORECASE)
            except re.error as exc:
                return f"ERROR: invalid regex: {exc}"
            try:
                rx_cs = re.compile(query)
            except re.error:
                rx_cs = None
            anchor = _extract_regex_anchor(query)
        else:
            rx = re.compile(re.escape(query), re.IGNORECASE)
            anchor = query if len(query) >= 3 else None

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
            return self._format_matches(
                [(rel, text)], query, rx, rx_cs, limit, context, max_chars, time.perf_counter() - t0, "direct_file", {}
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
                candidates, plan = self._query_candidates(con, anchor, is_subtree, like_pat)
        finally:
            if must_close:
                with con_lk:
                    try:
                        con.close()
                    except Exception:
                        pass

        if glob_pat:
            gl = glob_pat.lower()
            candidates = [
                (rel, txt)
                for rel, txt in candidates
                if fnmatch.fnmatch(rel.lower(), gl) or fnmatch.fnmatch(os.path.basename(rel).lower(), gl)
            ]

        return self._format_matches(
            candidates, query, rx, rx_cs, limit, context, max_chars, time.perf_counter() - t0, plan, stats
        )

    def _format_matches(
        self,
        candidates: list[tuple[str, str]],
        query: str,
        rx: re.Pattern[str],
        rx_cs: Optional[re.Pattern[str]],
        limit: int,
        context: int,
        max_chars: int,
        elapsed_s: float,
        plan: str,
        stats: dict[str, Any],
    ) -> str:
        lines_by_rel: dict[str, list[str]] = {}
        hits_by_file: dict[str, list[dict[str, Any]]] = {}
        total_matches = 0

        for rel, text in candidates:
            lines = text.splitlines()
            blk_flags = ace_common.compute_block_comment_entry_flags(lines, rel) if "/*" in text else None
            file_hits: list[dict[str, Any]] = []
            for idx, ln in enumerate(lines):
                m = rx.search(ln)
                if m:
                    total_matches += 1
                    in_blk = blk_flags[idx] if blk_flags is not None else False
                    starts = [mm.start() for mm in rx.finditer(ln)] if (in_blk or "/*" in ln) else [m.start()]
                    is_cmt = ace_common.is_comment_grep_match(
                        ln,
                        m.start(),
                        rel,
                        in_block_comment=in_blk,
                        all_match_starts=starts,
                    )
                    is_exact = bool(rx_cs.search(ln)) if rx_cs is not None else (query in ln)
                    tier = _hit_priority_tier(rel, ln, is_cmt, is_exact)
                    file_hits.append({
                        "rel": rel,
                        "line": idx + 1,
                        "idx": idx,
                        "is_cmt": is_cmt,
                        "tier": tier,
                    })
            if file_hits:
                lines_by_rel[rel] = lines
                hits_by_file[rel] = file_hits

        files_hit = len(hits_by_file)
        selected, overflow = _schedule_diverse_hits(hits_by_file, limit)

        out_blocks: list[str] = []
        shown_files: set[str] = set()
        omitted_counts: dict[str, int] = {}
        cur_chars = 0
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
            if cur_chars + len(block) + 2 > max_chars - 240:
                cut_idx = i_h
                break
            out_blocks.append(block)
            shown_files.add(rel)
            cur_chars += len(block) + 2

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
            rollup, _ = _build_omitted_rollup(omitted_counts, shown_files, 190)
            res += f"\n{rollup}"
        return res
