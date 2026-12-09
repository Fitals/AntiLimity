"""Zero-Staleness SQLite WAL FTS5 (trigram full index) Workspace Search Engine for ACE v5.0.

Zero external dependencies (Python 3.12 stdlib sqlite3 3.49+ with FTS5 trigram).
Key invariants verified by GATE 2/3:
  - Uses full FTS5 tokenize='trigram' so camelCase substrings ('CallTool') and hex
    ('0x141b34') match cleanly via phrase queries (unlike unicode61 or detail='none').
  - Thread-safe + cross-process safe WAL sync (PRAGMA busy_timeout first, per-db Lock,
    in-transaction norm_path re-check, guaranteed handle close on exception).
  - Lazy os.scandir re-stat on every query + ace_state.db.file_mutations check guarantees
    zero staleness after edit_file/write_file/git checkout.
  - Subtree-scoped queries (path=subdir) strictly constrain deleted-file cleanup to
    `norm_path LIKE sub_prefix || '%' ESCAPE '\\'` (with trailing os.sep), never wiping
    sibling subtrees!
  - Automatic direct-scan fallback for <3-char literals or anchor-less regexes.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Optional

import ace_common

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

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "build", "target", "dist", "bin", "obj",
    "__pycache__", ".gradle", ".venv", ".venv_ace", "venv", ".idea", ".vs", "out", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".next", ".nuxt", "coverage", "cmake-build-debug",
    "cmake-build-release",
})

MAX_FILE_BYTES = 1_048_576  # 1 MB cap
SCHEMA_VERSION = "5.0-trigram-full"


def norm_path_key(path: str) -> str:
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
    def __init__(self, cache_dir: str, state_db_path: str):
        self.cache_dir = cache_dir
        self.state_db_path = state_db_path
        os.makedirs(self.cache_dir, exist_ok=True)

    def _db_path_for(self, root_dir: str) -> str:
        repo_id, _ = ace_common.ace_repo_id(os.path.abspath(root_dir))
        return os.path.join(self.cache_dir, f"fts_{repo_id}.db")

    def _open_db(self, db_path: str) -> sqlite3.Connection:
        con = ace_common.open_sqlite_wal(db_path, init_wal=True, timeout=10.0)
        try:
            con.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
            row = con.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
            if not row or row[0] != SCHEMA_VERSION:
                con.execute("BEGIN IMMEDIATE")
                try:
                    # Re-check inside exclusive write lock so racing cold threads never drop tables mid-sync!
                    row2 = con.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
                    if not row2 or row2[0] != SCHEMA_VERSION:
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
                        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
                    con.execute("COMMIT")
                except Exception:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
            return con
        except Exception:
            con.close()
            raise

    def _load_mutations(self) -> dict[str, int]:
        if not os.path.exists(self.state_db_path):
            return {}
        try:
            uri = Path(self.state_db_path).resolve().as_uri() + "?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                rows = con.execute("SELECT norm_path, mutated_at_ns FROM file_mutations").fetchall()
                return {r[0]: int(r[1]) for r in rows}
            finally:
                con.close()
        except Exception:
            return {}

    def sync(self, root_dir: str, scan_dir: Optional[str] = None) -> tuple[sqlite3.Connection, dict[str, int]]:
        """Incrementally sync workspace (or scoped subtree) with zero staleness & zero race crashes."""
        root_abs = os.path.abspath(root_dir)
        scan_abs = os.path.abspath(scan_dir) if scan_dir else root_abs
        repo_id, repo_root = ace_common.ace_repo_id(root_abs)
        db_path = os.path.join(self.cache_dir, f"fts_{repo_id}.db")

        with _get_db_lock(db_path):
            con = self._open_db(db_path)
            try:
                is_subtree = norm_path_key(scan_abs) != norm_path_key(repo_root)
                sub_prefix = norm_path_key(scan_abs)
                if not sub_prefix.endswith(os.sep):
                    sub_prefix += os.sep

                if is_subtree:
                    like_pat = _escape_like(sub_prefix) + "%"
                    existing_rows = con.execute(
                        "SELECT id, norm_path, mtime_ns, size_bytes, indexed_at_ns FROM files WHERE norm_path LIKE ? ESCAPE '\\'",
                        (like_pat,),
                    ).fetchall()
                else:
                    existing_rows = con.execute(
                        "SELECT id, norm_path, mtime_ns, size_bytes, indexed_at_ns FROM files"
                    ).fetchall()

                existing: dict[str, tuple[int, int, int, int]] = {
                    r[1]: (r[0], r[2], r[3], r[4]) for r in existing_rows
                }
                mutations = self._load_mutations()
                scan_start_ns = time.time_ns()

                seen: set[str] = set()
                to_upsert: list[tuple[str, str, int, int, str]] = []
                skipped_large = 0
                skipped_bin = 0

                visited_dirs: set[tuple[int, int]] = set()
                try:
                    rst = os.stat(scan_abs)
                    if rst.st_ino != 0:
                        visited_dirs.add((rst.st_dev, rst.st_ino))
                except OSError:
                    pass
                skip_dirs_lower = {d.lower() for d in SKIP_DIRS}
                stack = [scan_abs]
                while stack:
                    cur_dir = stack.pop()
                    try:
                        with os.scandir(cur_dir) as it:
                            for entry in it:
                                name = entry.name
                                try:
                                    # Defeat Windows NTFS junction infinite recursion (is_dir(follow_symlinks=False) is True on mklink /J!)
                                    if getattr(entry, "is_junction", lambda: False)():
                                        continue
                                    if entry.is_dir(follow_symlinks=False):
                                        if name.lower() not in skip_dirs_lower:
                                            dst = os.stat(entry.path)
                                            dk = (dst.st_dev, dst.st_ino)
                                            if dst.st_ino == 0 or dk not in visited_dirs:
                                                if dst.st_ino != 0:
                                                    visited_dirs.add(dk)
                                                stack.append(entry.path)
                                        continue
                                    if not entry.is_file(follow_symlinks=False):
                                        continue
                                    st = entry.stat(follow_symlinks=False)
                                except OSError:
                                    continue

                                if st.st_size > MAX_FILE_BYTES:
                                    skipped_large += 1
                                    continue

                                np = norm_path_key(entry.path)
                                prev = existing.get(np)
                                mut_ns = mutations.get(np, 0)
                                if (
                                    prev is not None
                                    and prev[1] == st.st_mtime_ns
                                    and prev[2] == st.st_size
                                    and mut_ns <= prev[3]
                                ):
                                    seen.add(np)
                                    continue

                                try:
                                    with open(entry.path, "rb") as fh:
                                        raw = fh.read(MAX_FILE_BYTES + 1)
                                except OSError:
                                    # Preserve existing index row on transient Windows lock/PermissionError
                                    if prev is not None:
                                        seen.add(np)
                                    continue
                                if len(raw) > MAX_FILE_BYTES:
                                    skipped_large += 1
                                    continue
                                if _is_binary_head(raw):
                                    skipped_bin += 1
                                    continue
                                seen.add(np)
                                rr_key = norm_path_key(repo_root)
                                rel_base = repo_root if (np == rr_key or np.startswith(rr_key + os.sep)) else root_abs
                                rel = os.path.relpath(entry.path, rel_base).replace("\\", "/")
                                to_upsert.append((np, rel, st.st_mtime_ns, st.st_size, _decode_text(raw)))
                    except OSError:
                        continue

                to_delete = [existing[np][0] for np in existing.keys() if np not in seen]

                if to_upsert or to_delete:
                    now_ns = scan_start_ns
                    con.execute("BEGIN IMMEDIATE")
                    try:
                        for rid in to_delete:
                            con.execute("DELETE FROM files_fts WHERE rowid=?", (rid,))
                            con.execute("DELETE FROM files WHERE id=?", (rid,))
                        for np, rel, mtime_ns, size_bytes, content in to_upsert:
                            # Cross-process safe: re-query current row id inside BEGIN IMMEDIATE!
                            cur_row = con.execute("SELECT id FROM files WHERE norm_path=?", (np,)).fetchone()
                            if cur_row is not None:
                                rid = cur_row[0]
                                con.execute("DELETE FROM files_fts WHERE rowid=?", (rid,))
                                con.execute(
                                    "UPDATE files SET rel_path=?, mtime_ns=?, size_bytes=?, indexed_at_ns=? WHERE id=?",
                                    (rel, mtime_ns, size_bytes, now_ns, rid),
                                )
                                con.execute(
                                    "INSERT INTO files_fts(rowid, rel_path, content) VALUES (?, ?, ?)",
                                    (rid, rel, content),
                                )
                            else:
                                cur = con.execute(
                                    "INSERT INTO files(norm_path, rel_path, mtime_ns, size_bytes, indexed_at_ns) VALUES (?, ?, ?, ?, ?)",
                                    (np, rel, mtime_ns, size_bytes, now_ns),
                                )
                                rid = cur.lastrowid
                                con.execute(
                                    "INSERT INTO files_fts(rowid, rel_path, content) VALUES (?, ?, ?)",
                                    (rid, rel, content),
                                )
                        con.execute("COMMIT")
                    except Exception:
                        try:
                            con.execute("ROLLBACK")
                        except Exception:
                            pass
                        raise
                    if to_delete:
                        ace_common.maybe_incremental_vacuum(con, 200)

                total_row = con.execute("SELECT COUNT(*) FROM files").fetchone()
                indexed_total = int(total_row[0]) if total_row else 0
                stats = {
                    "indexed_total": indexed_total,
                    "updated": len(to_upsert),
                    "deleted": len(to_delete),
                    "skipped_large": skipped_large,
                }
                return con, stats
            except Exception:
                con.close()
                raise

    def search(
        self,
        root_dir: str,
        query: str,
        scan_dir: Optional[str] = None,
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

        if is_regex:
            try:
                rx = re.compile(query, re.IGNORECASE)
            except re.error as exc:
                return f"ERROR: invalid regex: {exc}"
            anchor = _extract_regex_anchor(query)
        else:
            rx = re.compile(re.escape(query), re.IGNORECASE)
            anchor = query if len(query) >= 3 else None

        root_abs = os.path.abspath(root_dir)
        scan_abs = os.path.abspath(scan_dir) if scan_dir else root_abs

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
            return self._format_matches([(rel, text)], rx, limit, context, max_chars, time.perf_counter() - t0, "direct_file", {})

        con, stats = self.sync(root_abs, scan_abs)
        try:
            _, repo_root = ace_common.ace_repo_id(root_abs)
            is_subtree = norm_path_key(scan_abs) != norm_path_key(repo_root)
            sub_prefix = norm_path_key(scan_abs)
            if not sub_prefix.endswith(os.sep):
                sub_prefix += os.sep
            like_pat = _escape_like(sub_prefix) + "%"

            candidates: list[tuple[str, str]] = []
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
                    candidates = [(r[0], r[1]) for r in rows]
                except sqlite3.OperationalError:
                    plan = "direct_scan_fallback"
                    anchor = None

            if anchor is None:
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
                candidates = [(r[0], r[1]) for r in rows]
        finally:
            con.close()

        if glob_pat:
            gl = glob_pat.lower()
            candidates = [
                (rel, txt)
                for rel, txt in candidates
                if fnmatch.fnmatch(rel.lower(), gl) or fnmatch.fnmatch(os.path.basename(rel).lower(), gl)
            ]

        return self._format_matches(candidates, rx, limit, context, max_chars, time.perf_counter() - t0, plan, stats)

    def _format_matches(
        self,
        candidates: list[tuple[str, str]],
        rx: re.Pattern[str],
        limit: int,
        context: int,
        max_chars: int,
        elapsed_s: float,
        plan: str,
        stats: dict[str, int],
    ) -> str:
        out_blocks: list[str] = []
        total_matches = 0
        files_hit = 0
        shown = 0
        cur_chars = 0

        for rel, text in sorted(candidates, key=lambda x: x[0]):
            lines = text.splitlines()
            blk_flags = ace_common.compute_block_comment_entry_flags(lines, rel) if "/*" in text else None
            file_hits: list[tuple[int, bool]] = []
            for idx, ln in enumerate(lines):
                m = rx.search(ln)
                if m:
                    in_blk = blk_flags[idx] if blk_flags is not None else False
                    starts = [mm.start() for mm in rx.finditer(ln)] if (in_blk or "/*" in ln) else [m.start()]
                    is_cmt = ace_common.is_comment_grep_match(
                        ln,
                        m.start(),
                        rel,
                        in_block_comment=in_blk,
                        all_match_starts=starts,
                    )
                    file_hits.append((idx, is_cmt))
            if not file_hits:
                continue
            files_hit += 1
            total_matches += len(file_hits)

            for hit_idx, is_cmt in file_hits:
                if shown >= limit:
                    break
                lo = max(0, hit_idx - context)
                hi = min(len(lines) - 1, hit_idx + context)
                block_lines = []
                for j in range(lo, hi + 1):
                    marker = ">" if j == hit_idx else " "
                    tag = " [comment]" if (j == hit_idx and is_cmt) else ""
                    snippet = lines[j]
                    if len(snippet) > 240:
                        snippet = snippet[:237] + "..."
                    block_lines.append(f"{rel}:{j + 1}:{marker}{tag} {snippet}")
                block = "\n".join(block_lines)
                if cur_chars + len(block) + 2 > max_chars - 200:
                    shown = limit
                    break
                out_blocks.append(block)
                cur_chars += len(block) + 2
                shown += 1

        ms = int(elapsed_s * 1000)
        hdr = (
            f"GREP plan={plan} matches={total_matches} files={files_hit} shown={len(out_blocks)} "
            f"time={ms}ms (updated={stats.get('updated', 0)} deleted={stats.get('deleted', 0)})"
        )
        if not out_blocks:
            return hdr + "\n(no matches)"
        res = hdr + "\n" + "\n--\n".join(out_blocks)
        if total_matches > len(out_blocks):
            res += f"\n... ({total_matches - len(out_blocks)} more matches; narrow with path= or glob=)"
        return res
