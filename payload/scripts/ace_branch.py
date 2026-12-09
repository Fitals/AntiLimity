#!/usr/bin/env python3
"""ACE v6.0 Branch-and-Merge Isolation Engine (Pillar B).

Provides deterministic workspace isolation, persistent SQLite audit ledger,
6-gate 0-token merge validation, atomic apply/revert, and break-even economics
for:
  1. Clean Git repos (>= 1 commit) via detached Git worktrees.
  2. Dirty Git repos (uncommitted edits + staged + untracked files) via
     worktree + detached base snapshot commit + 3-way merge.
  3. Non-Git workspaces (including 1.3 GB / 21k-file trees) via Zero-Bloat
     Copy-on-Write (CoW) staging (<2 ms, 0 files upfront) + 3-way
     `git merge-file` (zero `.git` required).

Exposes:
  - Python API (`create_branch`, `auto_stage_cow_file`, `get_branch_jail`,
    `capture_branch_diff`, `run_branch_verify`, `merge_branch`,
    `revert_branch`, `abandon_branch`, `check_breakeven`, ...)
  - MCP tool handler: `handle_branch_tool(args: dict, meta: dict) -> str`
  - CLI entrypoint (`python ace_branch.py <action> ...`)
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from ace_common import (  # noqa: E402
    ACE_BRANCHES_DIR,
    ACE_STATE_DB,
    ace_repo_id,
    ensure_ace_state_v6_schema,
    find_git_root_fast,
    maybe_incremental_vacuum,
    norm_path_key,
    open_sqlite_wal,
)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
TEXT_HARD_CAP = 11_500
VERIFY_OUTPUT_CAP = 32_768
MAX_SRC_UPFRONT_BYTES = 25 * 1024 * 1024  # 25 MiB hard ceiling for explicit src/ CoW copy
MAX_FALLBACK_BINARY_BYTES = 2 * 1024 * 1024  # 2 MiB ceiling for binary files in non-src/ CoW fallback
MAX_UNTRACKED_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB per dirty untracked file
MAX_UNTRACKED_TOTAL_BYTES = 25 * 1024 * 1024  # 25 MiB total dirty untracked files
MAX_SHADOW_VERIFY_BYTES = 25 * 1024 * 1024  # 25 MiB max shadow verify tree copy
MAX_SHADOW_VERIFY_FILES = 2_500

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", ".venv_ace", "venv", "env",
    "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", "build", "dist", "target", ".gradle", ".idea",
    ".vscode", ".vs", "bin", "obj", "out", "logs", "ace_cache",
}
_SKIP_DIRS_LOWER = frozenset(d.lower() for d in SKIP_DIRS)
_BYTECODE_EXTS = (".pyc", ".pyo")

# Matches hardcoded secret/token literals without false-positiving on variable lookups
SECRET_REDACT_RE = re.compile(
    r"(?i)("
    r"bearer\s+[A-Za-z0-9\-._~+/]{16,}=*|"
    r"ya29\.[A-Za-z0-9\-._]{12,}|"
    r"(?:oauth\w*|access_token|refresh_token|api[_-]?key|aws_secret_access_key)\s*[:=]\s*['\"]?[A-Za-z0-9\-._~+/=]{16,}['\"]?|"
    r"(?:cookie|authorization):\s*(?:bearer\s+|basic\s+)?[A-Za-z0-9\-._~+/=;]{16,}|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"(?-i:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)|"
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
    r"\bsk-(?:proj-|svcacct-|ant-api\d+-)?[A-Za-z0-9_-]{20,}\b"
    r")"
)

_META_GIT_KEY = "__git_meta__"
_META_REVERT_KEY = "__revert_manifest__"
_RESERVED_STAGE_KEYS = {_META_GIT_KEY, _META_REVERT_KEY}


# -------------------- Low-Level Helpers --------------------

def _clean_path_arg(path_str: str) -> str:
    p = str(path_str or "").strip()
    if p.startswith("file:///"):
        from urllib.parse import unquote
        p = unquote(p[8:]).replace("/", os.sep)
    return os.path.abspath(p) if p else ""


def _is_subpath(child_norm: str, parent_norm: str) -> bool:
    if not child_norm or not parent_norm:
        return False
    c = child_norm.rstrip("\\/")
    p = parent_norm.rstrip("\\/")
    if c == p:
        return True
    return c.startswith(p + os.sep) or c.startswith(p + "/")


def _is_reparse_or_link(path: str | Path) -> bool:
    try:
        if os.path.islink(path):
            return True
        isj = getattr(os.path, "isjunction", None)
        if callable(isj) and isj(path):
            return True
    except OSError:
        pass
    return False


def _safe_relpath_posix(abs_path: str, root_path: str) -> str | None:
    """Return validated POSIX relpath strictly inside root_path, or None if invalid/escaping."""
    try:
        abs_p = os.path.abspath(abs_path)
        root_p = os.path.abspath(root_path)
        if not _is_subpath(norm_path_key(abs_p), norm_path_key(root_p)):
            return None
        # Also verify realpath of existing ancestor doesn't escape via symlink/junction
        probe = abs_p
        while not os.path.exists(probe):
            parent = os.path.dirname(probe)
            if parent == probe:
                break
            probe = parent
        if os.path.exists(probe):
            real_root = norm_path_key(os.path.realpath(root_p))
            real_probe = norm_path_key(os.path.realpath(probe))
            if not _is_subpath(real_probe, real_root):
                return None
        rel = os.path.relpath(abs_p, root_p).replace("\\", "/")
        if not rel or rel in (".", "..") or rel.startswith("../") or "/../" in rel:
            return None
        parts = rel.split("/")
        if any(part in ("", ".", "..") for part in parts):
            return None
        if parts[0].lower() == ".git":
            return None
        return rel
    except (ValueError, OSError):
        return None


def _is_binary_bytes(data: bytes) -> bool:
    if not data:
        return False
    return b"\x00" in data[:8192]


def _is_ignored_bytecode_path(rel_or_path: str) -> bool:
    """Return True if path resides inside __pycache__ or ends with .pyc/.pyo."""
    s = str(rel_or_path or "").replace("\\", "/")
    if not s:
        return False
    parts = [p.lower() for p in s.split("/") if p]
    if "__pycache__" in parts:
        return True
    return bool(parts) and parts[-1].endswith(_BYTECODE_EXTS)


def _is_binary_file_head(fp: str) -> bool:
    try:
        with open(fp, "rb") as fh:
            return _is_binary_bytes(fh.read(8192))
    except OSError:
        return True


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _decode_text_lossless(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("cp1251")
        except UnicodeDecodeError:
            return data.decode("utf-8", errors="replace")


def _atomic_write_bytes(target_path: str | Path, data: bytes) -> None:
    tp = Path(target_path)
    tp.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{tp.name}.ace_tmp_{os.getpid()}_{uuid.uuid4().hex[:8]}"
    tmp_path = tp.parent / tmp_name
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
        os.replace(tmp_path, tp)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _rmtree_force(path: str | Path) -> bool:
    p = Path(path)
    if not p.exists() and not _is_reparse_or_link(p):
        return True

    def _onexc(func: Any, fpath: str, _exc: Any) -> None:
        try:
            os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
            func(fpath)
        except OSError:
            pass

    for _ in range(2):
        try:
            if _is_reparse_or_link(p):
                if p.is_dir():
                    os.rmdir(p)
                else:
                    p.unlink(missing_ok=True)
            else:
                shutil.rmtree(p, onexc=_onexc)
            return True
        except OSError:
            time.sleep(0.05)
    return not p.exists()


def _redact_secrets(text: str) -> str:
    return SECRET_REDACT_RE.sub("<REDACTED_SECRET>", text)


def _clamp_text(text: str, cap: int = TEXT_HARD_CAP) -> str:
    if len(text) <= cap:
        return text
    return text[: cap - 80] + f"\n... [truncated at {cap} chars; narrow query/slice for more]"


def _run_git(
    args: list[str],
    cwd: str | Path | None = None,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[bytes]:
    cmd = ["git", "-c", "core.quotepath=false"] + args
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=input_bytes,
        stdin=subprocess.DEVNULL if input_bytes is None else None,
        capture_output=True,
        timeout=timeout,
        env=run_env,
        creationflags=CREATE_NO_WINDOW,
    )


def _git_has_head(repo_root: str) -> tuple[bool, str]:
    """Return (is_valid_git_with_head, head_sha)."""
    if not find_git_root_fast(repo_root):
        return False, ""
    try:
        proc = _run_git(["-C", repo_root, "rev-parse", "--verify", "HEAD"], timeout=10.0)
        if proc.returncode == 0:
            return True, proc.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        pass
    return False, ""


def _git_status_entries(repo_root: str) -> list[tuple[str, str, str]]:
    """Return list of (xy_status, path, orig_path) using porcelain v1 -z -uall."""
    proc = _run_git(["-C", repo_root, "status", "--porcelain=v1", "-z", "-uall"], timeout=20.0)
    if proc.returncode != 0 or not proc.stdout:
        return []
    tokens = proc.stdout.split(b"\x00")
    entries: list[tuple[str, str, str]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok or len(tok) < 4:
            continue
        xy = tok[:2].decode("ascii", errors="replace")
        path = tok[3:].decode("utf-8", errors="replace")
        orig = ""
        if xy[0] in ("R", "C") or xy[1] in ("R", "C"):
            if i < len(tokens):
                orig = tokens[i].decode("utf-8", errors="replace")
                i += 1
        entries.append((xy, path, orig))
    return entries


# -------------------- SQLite State Management --------------------

def _open_branch_db(init_schema: bool = True) -> sqlite3.Connection:
    con = open_sqlite_wal(ACE_STATE_DB, init_wal=init_schema, timeout=10.0)
    if init_schema:
        ensure_ace_state_v6_schema(con)
        con.execute(
            "CREATE TABLE IF NOT EXISTS file_mutations ("
            "  norm_path TEXT PRIMARY KEY,"
            "  mutated_at_ns INTEGER NOT NULL,"
            "  cid TEXT NOT NULL DEFAULT ''"
            ")"
        )
    return con


def _row_to_dict(cur: sqlite3.Cursor, row: sqlite3.Row | tuple[Any, ...] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    cols = [d[0] for d in cur.description]
    return dict(zip(cols, row))


def get_branch(branch_id: str) -> dict[str, Any] | None:
    con = _open_branch_db(init_schema=True)
    try:
        cur = con.execute("SELECT * FROM ace_branches WHERE branch_id=?", (branch_id,))
        return _row_to_dict(cur, cur.fetchone())
    finally:
        con.close()


def get_branch_jail(branch_id: str) -> dict[str, Any] | None:
    """Fast (<0.5 ms) lookup of jail parameters for quota_guard.py PreToolUse hook."""
    if not branch_id:
        return None
    try:
        con = open_sqlite_wal(ACE_STATE_DB, init_wal=False, timeout=5.0)
    except Exception:
        return None
    try:
        row = con.execute(
            "SELECT branch_id, repo_id, repo_root, mode, isolation_kind, jail_root, base_dir, status "
            "FROM ace_branches WHERE branch_id=?",
            (branch_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "branch_id": row[0],
            "repo_id": row[1],
            "repo_root": row[2],
            "mode": row[3],
            "isolation_kind": row[4],
            "jail_root": row[5],
            "base_dir": row[6],
            "status": row[7],
        }
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()


def _record_file_mutations(con: sqlite3.Connection, abs_paths: list[str], cid: str = "") -> int:
    if not abs_paths:
        return 0
    now_ns = time.time_ns()
    con.execute(
        "CREATE TABLE IF NOT EXISTS file_mutations ("
        "  norm_path TEXT PRIMARY KEY,"
        "  mutated_at_ns INTEGER NOT NULL,"
        "  cid TEXT NOT NULL DEFAULT ''"
        ")"
    )
    rows = [(norm_path_key(p), now_ns, cid) for p in abs_paths if p]
    con.executemany(
        "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) VALUES (?, ?, ?) "
        "ON CONFLICT(norm_path) DO UPDATE SET mutated_at_ns=excluded.mutated_at_ns, cid=excluded.cid",
        rows,
    )
    return len(rows)


def _load_staged_map(raw_json: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw_json or "{}")
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


# -------------------- Unified Diff & 3-Way Merge Helpers --------------------

def _make_unified_diff(rel_path: str, old_bytes: bytes | None, new_bytes: bytes | None) -> str:
    """Compute a deterministic unified diff snippet between old_bytes and new_bytes."""
    if old_bytes == new_bytes:
        return ""
    if (old_bytes is not None and _is_binary_bytes(old_bytes)) or (
        new_bytes is not None and _is_binary_bytes(new_bytes)
    ):
        old_s = f"sha256:{_sha256_bytes(old_bytes)[:12]}" if old_bytes is not None else "missing"
        new_s = f"sha256:{_sha256_bytes(new_bytes)[:12]}" if new_bytes is not None else "deleted"
        return f"diff --git a/{rel_path} b/{rel_path}\nBinary files ({old_s}) and ({new_s}) differ\n"

    old_lines = _decode_text_lossless(old_bytes).splitlines(keepends=True) if old_bytes is not None else []
    new_lines = _decode_text_lossless(new_bytes).splitlines(keepends=True) if new_bytes is not None else []
    fromfile = "/dev/null" if old_bytes is None else f"a/{rel_path}"
    tofile = "/dev/null" if new_bytes is None else f"b/{rel_path}"
    diff_lines = list(difflib.unified_diff(old_lines, new_lines, fromfile=fromfile, tofile=tofile, n=3))
    if not diff_lines:
        return ""
    header = f"diff --git a/{rel_path} b/{rel_path}\n"
    body = "".join(diff_lines)
    if not body.endswith("\n"):
        body += "\n"
    return header + body


def _diff_stats(patch_diff: str) -> tuple[int, int]:
    adds = 0
    dels = 0
    for ln in patch_diff.splitlines():
        if ln.startswith("+++") or ln.startswith("---") or ln.startswith("diff --git"):
            continue
        if ln.startswith("+"):
            adds += 1
        elif ln.startswith("-"):
            dels += 1
    return adds, dels


def _scan_secrets_in_diff(patch_diff: str) -> list[dict[str, Any]]:
    """Scan ONLY added lines in unified diff for secret patterns. Never returns raw secret text."""
    findings: list[dict[str, Any]] = []
    cur_file = "<unknown>"
    line_no = 0
    for ln in patch_diff.splitlines():
        if ln.startswith("+++ b/"):
            cur_file = ln[6:].strip()
            line_no = 0
            continue
        if ln.startswith("@@ "):
            m = re.search(r"\+(\d+)", ln)
            line_no = int(m.group(1)) - 1 if m else 0
            continue
        if ln.startswith("+") and not ln.startswith("+++"):
            line_no += 1
            added = ln[1:]
            m = SECRET_REDACT_RE.search(added)
            if m:
                token_head = m.group(0)[:12]
                kind = token_head.split()[0].split(":")[0].split("=")[0].lower()
                findings.append({"file": cur_file, "line": line_no, "pattern": kind})
                if len(findings) >= 10:
                    break
        elif not ln.startswith("-"):
            line_no += 1
    return findings


def _git_merge_file_3way(
    primary_bytes: bytes,
    base_bytes: bytes,
    branch_bytes: bytes,
    rel_path: str,
) -> tuple[int, bytes, str]:
    """Run 3-way text merge via `git merge-file -p` (works with ZERO `.git` dir!).

    Returns (returncode, merged_or_conflict_bytes, stderr_str).
    rc == 0 -> clean 3-way merge.
    rc > 0  -> number of conflicts (merged_or_conflict_bytes contains conflict markers).
    rc < 0  -> execution failure.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="ace_mf_"))
    try:
        p_cur = tmp_dir / "primary"
        p_base = tmp_dir / "base"
        p_oth = tmp_dir / "branch"
        p_cur.write_bytes(primary_bytes)
        p_base.write_bytes(base_bytes)
        p_oth.write_bytes(branch_bytes)
        proc = _run_git(
            [
                "merge-file",
                "-p",
                "-L", f"primary/{rel_path}",
                "-L", f"base/{rel_path}",
                "-L", f"branch/{rel_path}",
                str(p_cur),
                str(p_base),
                str(p_oth),
            ],
            cwd=tmp_dir,
            timeout=20.0,
        )
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return proc.returncode, proc.stdout, err
    finally:
        _rmtree_force(tmp_dir)


def _resolve_3way_file(
    rel_path: str,
    primary_bytes: bytes | None,
    base_bytes: bytes | None,
    branch_bytes: bytes | None,
) -> tuple[bool, bytes | None, str]:
    """3-way resolve a single file (CRLF/LF-safe for text, byte-exact for binaries).

    Returns (ok, resolved_bytes_or_None_for_delete, detail_msg).
    """
    if primary_bytes == base_bytes:
        return True, branch_bytes, "fast_path"
    if primary_bytes == branch_bytes:
        return True, branch_bytes, "already_converged"
    if base_bytes is None:
        return False, None, f"add/add conflict on {rel_path}: both primary and branch created different content"
    if branch_bytes is None:
        return False, None, f"modify/delete conflict on {rel_path}: branch deleted file modified in primary"
    if primary_bytes is None:
        return False, None, f"delete/modify conflict on {rel_path}: primary deleted file modified in branch"
    if _is_binary_bytes(primary_bytes) or _is_binary_bytes(base_bytes) or _is_binary_bytes(branch_bytes):
        return False, None, f"binary conflict on {rel_path}: primary and branch both modified binary file"

    # Normalize CRLF -> LF before comparing/merging so Git LF blobs never clash with Windows CRLF working trees
    prim_lf = primary_bytes.replace(b"\r\n", b"\n")
    base_lf = base_bytes.replace(b"\r\n", b"\n")
    br_lf = branch_bytes.replace(b"\r\n", b"\n")
    primary_uses_crlf = b"\r\n" in primary_bytes

    if prim_lf == base_lf:
        out_b = br_lf.replace(b"\n", b"\r\n") if primary_uses_crlf else branch_bytes
        return True, out_b, "fast_path_eol"
    if prim_lf == br_lf:
        return True, primary_bytes, "already_converged_eol"

    rc, merged, err = _git_merge_file_3way(prim_lf, base_lf, br_lf, rel_path)
    if rc == 0:
        if primary_uses_crlf:
            merged = merged.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        return True, merged, "3way_clean"
    return False, None, f"line conflict on {rel_path} (git merge-file rc={rc}{'; ' + err if err else ''})"


# -------------------- CoW File Staging --------------------

def _stage_one_cow_file(
    repo_root: str,
    base_dir: str,
    stage_dir: str,
    rel_path: str,
    staged_map: dict[str, Any],
) -> tuple[bool, str, str]:
    """Stage one validated rel_path inside CoW base/stage dirs (mutates staged_map)."""
    if _is_ignored_bytecode_path(rel_path):
        return False, "", f"ignored bytecode path: {rel_path}"
    primary_abs = os.path.join(repo_root, rel_path.replace("/", os.sep))
    base_abs = os.path.join(base_dir, rel_path.replace("/", os.sep))
    stage_abs = os.path.join(stage_dir, rel_path.replace("/", os.sep))

    existing = staged_map.get(rel_path)
    if isinstance(existing, dict) and existing.get("stage_abs"):
        # Ensure parent dir still exists
        Path(stage_abs).parent.mkdir(parents=True, exist_ok=True)
        return True, existing["stage_abs"], f"already staged: {rel_path}"

    Path(stage_abs).parent.mkdir(parents=True, exist_ok=True)
    if os.path.isfile(primary_abs):
        if _is_reparse_or_link(primary_abs):
            real_p = norm_path_key(os.path.realpath(primary_abs))
            if not _is_subpath(real_p, norm_path_key(os.path.realpath(repo_root))):
                return False, "", f"refusing symlink escaping repo_root: {rel_path}"
        st = os.stat(primary_abs)
        Path(base_abs).parent.mkdir(parents=True, exist_ok=True)
        if st.st_size <= 20 * 1024 * 1024:
            raw = Path(primary_abs).read_bytes()
            sha = _sha256_bytes(raw)
            is_bin = _is_binary_bytes(raw)
            Path(base_abs).write_bytes(raw)
            Path(stage_abs).write_bytes(raw)
        else:
            shutil.copy2(primary_abs, base_abs)
            shutil.copy2(primary_abs, stage_abs)
            sha = _sha256_file(primary_abs)
            with open(primary_abs, "rb") as fh:
                is_bin = _is_binary_bytes(fh.read(8192))
        staged_map[rel_path] = {
            "rel_path": rel_path,
            "primary_abs": os.path.abspath(primary_abs),
            "base_abs": os.path.abspath(base_abs),
            "stage_abs": os.path.abspath(stage_abs),
            "existed": True,
            "base_sha256": sha,
            "base_mtime_ns": int(st.st_mtime_ns),
            "base_size": int(st.st_size),
            "is_binary": is_bin,
            "staged_at": time.time(),
        }
        return True, os.path.abspath(stage_abs), f"staged {rel_path}"

    # Brand-new file not yet present in primary repo
    staged_map[rel_path] = {
        "rel_path": rel_path,
        "primary_abs": os.path.abspath(primary_abs),
        "base_abs": os.path.abspath(base_abs),
        "stage_abs": os.path.abspath(stage_abs),
        "existed": False,
        "base_sha256": "",
        "base_mtime_ns": 0,
        "base_size": 0,
        "is_binary": False,
        "staged_at": time.time(),
    }
    return True, os.path.abspath(stage_abs), f"staged new file slot {rel_path}"


def auto_stage_cow_file(branch_id: str, abs_path: str) -> tuple[bool, str, str]:
    """Fast (<5 ms cold, <1 ms warm), thread/process-safe (BEGIN IMMEDIATE) file staging for Path-Jail hook.

    Called by quota_guard.py PreToolUse hook whenever a branch child edits/writes a file
    inside `repo_root`. Also supports `git_worktree` branches by mapping `repo_root/<rel>`
    to `wt/<rel>`.

    Returns: (ok, staged_abs_path, message)
    """
    bid = str(branch_id or "").strip()
    if not bid:
        return False, "", "empty branch_id"
    target_abs = _clean_path_arg(abs_path)
    if not target_abs:
        return False, "", "empty path"

    con = open_sqlite_wal(ACE_STATE_DB, init_wal=False, timeout=10.0)
    in_tx = False
    try:
        # Fast lock-free read path for already-staged CoW files & git_worktree mappings
        try:
            fast_row = con.execute(
                "SELECT repo_root, isolation_kind, jail_root, base_dir, status, staged_files_json "
                "FROM ace_branches WHERE branch_id=?",
                (bid,),
            ).fetchone()
        except sqlite3.OperationalError:
            ensure_ace_state_v6_schema(con)
            fast_row = con.execute(
                "SELECT repo_root, isolation_kind, jail_root, base_dir, status, staged_files_json "
                "FROM ace_branches WHERE branch_id=?",
                (bid,),
            ).fetchone()

        if not fast_row:
            return False, "", f"branch {bid} not found"

        f_repo, f_iso, f_jail, _f_base, f_status, f_staged_json = fast_row
        if f_status not in ("active", "ready"):
            return False, "", f"branch {bid} has status='{f_status}' and is not writable"
        if f_iso == "readonly" or not f_jail:
            return False, "", f"branch {bid} is read-only (isolation={f_iso})"

        norm_target = norm_path_key(target_abs)
        norm_repo = norm_path_key(f_repo)
        norm_jail = norm_path_key(f_jail)

        if _is_subpath(norm_target, norm_jail):
            if f_iso == "git_worktree":
                return True, target_abs, "already inside git worktree jail"
            rel_in_jail = _safe_relpath_posix(target_abs, f_jail)
            if rel_in_jail and _is_ignored_bytecode_path(rel_in_jail):
                return True, target_abs, f"ignored bytecode inside CoW jail: {rel_in_jail}"
            if rel_in_jail and rel_in_jail in _load_staged_map(f_staged_json):
                return True, target_abs, f"ready inside CoW jail: {rel_in_jail}"
        elif _is_subpath(norm_target, norm_repo):
            rel_fast = _safe_relpath_posix(target_abs, f_repo)
            if not rel_fast:
                return False, "", f"disallowed path inside repo_root: {target_abs}"
            if _is_ignored_bytecode_path(rel_fast):
                return False, "", f"ignored bytecode path inside repo_root: {rel_fast}"
            if f_iso == "git_worktree":
                mapped = os.path.abspath(os.path.join(f_jail, rel_fast.replace("/", os.sep)))
                return True, mapped, f"mapped to git worktree: {mapped}"
            fast_map = _load_staged_map(f_staged_json)
            existing = fast_map.get(rel_fast)
            if isinstance(existing, dict) and existing.get("stage_abs"):
                return True, existing["stage_abs"], f"already staged: {rel_fast}"
        else:
            return False, "", f"path escapes repo_root and jail_root: {target_abs}"

        # Write path: serialize new file staging with BEGIN IMMEDIATE
        con.execute("BEGIN IMMEDIATE")
        in_tx = True
        row = con.execute(
            "SELECT repo_root, isolation_kind, jail_root, base_dir, status, staged_files_json "
            "FROM ace_branches WHERE branch_id=?",
            (bid,),
        ).fetchone()

        if not row:
            con.execute("ROLLBACK")
            return False, "", f"branch {bid} not found"

        repo_root, isolation_kind, jail_root, base_dir, status, staged_json = row
        if status not in ("active", "ready"):
            con.execute("ROLLBACK")
            return False, "", f"branch {bid} has status='{status}' and is not writable"
        if isolation_kind == "readonly" or not jail_root:
            con.execute("ROLLBACK")
            return False, "", f"branch {bid} is read-only (isolation={isolation_kind})"

        norm_repo = norm_path_key(repo_root)
        norm_jail = norm_path_key(jail_root)

        # Case 1: Target is already inside jail_root
        if _is_subpath(norm_target, norm_jail):
            if isolation_kind == "git_worktree":
                con.execute("COMMIT")
                return True, target_abs, "already inside git worktree jail"
            rel_in_jail = _safe_relpath_posix(target_abs, jail_root)
            if not rel_in_jail:
                con.execute("ROLLBACK")
                return False, "", f"invalid path inside jail_root: {target_abs}"
            if _is_ignored_bytecode_path(rel_in_jail):
                con.execute("COMMIT")
                return True, target_abs, f"ignored bytecode inside CoW jail: {rel_in_jail}"
            staged_map = _load_staged_map(staged_json)
            if rel_in_jail not in staged_map:
                # Register baseline before allowing write if file wasn't registered yet
                primary_abs = os.path.join(repo_root, rel_in_jail.replace("/", os.sep))
                base_abs = os.path.join(base_dir, rel_in_jail.replace("/", os.sep))
                if os.path.isfile(primary_abs):
                    st = os.stat(primary_abs)
                    Path(base_abs).parent.mkdir(parents=True, exist_ok=True)
                    if not os.path.isfile(base_abs):
                        shutil.copy2(primary_abs, base_abs)
                    raw_head = Path(primary_abs).read_bytes() if st.st_size <= 20 * 1024 * 1024 else None
                    sha = _sha256_bytes(raw_head) if raw_head is not None else _sha256_file(primary_abs)
                    is_bin = _is_binary_bytes(raw_head) if raw_head is not None else False
                    staged_map[rel_in_jail] = {
                        "rel_path": rel_in_jail,
                        "primary_abs": os.path.abspath(primary_abs),
                        "base_abs": os.path.abspath(base_abs),
                        "stage_abs": os.path.abspath(target_abs),
                        "existed": True,
                        "base_sha256": sha,
                        "base_mtime_ns": int(st.st_mtime_ns),
                        "base_size": int(st.st_size),
                        "is_binary": is_bin,
                        "staged_at": time.time(),
                    }
                else:
                    staged_map[rel_in_jail] = {
                        "rel_path": rel_in_jail,
                        "primary_abs": os.path.abspath(primary_abs),
                        "base_abs": os.path.abspath(base_abs),
                        "stage_abs": os.path.abspath(target_abs),
                        "existed": False,
                        "base_sha256": "",
                        "base_mtime_ns": 0,
                        "base_size": 0,
                        "is_binary": False,
                        "staged_at": time.time(),
                    }
                con.execute(
                    "UPDATE ace_branches SET staged_files_json=?, updated_at=? WHERE branch_id=?",
                    (json.dumps(staged_map, ensure_ascii=False), time.time(), bid),
                )
            con.execute("COMMIT")
            return True, target_abs, f"ready inside CoW jail: {rel_in_jail}"

        # Case 2: Target is inside repo_root -> map/stage into jail_root
        if _is_subpath(norm_target, norm_repo):
            rel = _safe_relpath_posix(target_abs, repo_root)
            if not rel:
                con.execute("ROLLBACK")
                return False, "", f"disallowed path inside repo_root: {target_abs}"
            if _is_ignored_bytecode_path(rel):
                con.execute("ROLLBACK")
                return False, "", f"ignored bytecode path inside repo_root: {rel}"
            if isolation_kind == "git_worktree":
                mapped = os.path.abspath(os.path.join(jail_root, rel.replace("/", os.sep)))
                con.execute("COMMIT")
                return True, mapped, f"mapped to git worktree: {mapped}"

            staged_map = _load_staged_map(staged_json)
            already = rel in staged_map
            ok, stage_abs, msg = _stage_one_cow_file(repo_root, base_dir, jail_root, rel, staged_map)
            if not ok:
                con.execute("ROLLBACK")
                return False, "", msg
            if not already:
                con.execute(
                    "UPDATE ace_branches SET staged_files_json=?, updated_at=? WHERE branch_id=?",
                    (json.dumps(staged_map, ensure_ascii=False), time.time(), bid),
                )
            con.execute("COMMIT")
            return True, stage_abs, msg

        con.execute("ROLLBACK")
        return False, "", f"path escapes repo_root and jail_root: {target_abs}"
    except Exception as exc:
        if in_tx:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
        return False, "", f"auto_stage_cow_file failed: {exc}"
    finally:
        con.close()


# -------------------- Branch Creation --------------------

def _collect_src_files_under_cap(
    repo_root: str,
    cap_bytes: int = MAX_SRC_UPFRONT_BYTES,
    fallback_clean_tree: bool = False,
) -> tuple[bool, list[str], int]:
    """Collect `<repo_root>/src` files under cap_bytes, or clean non-src/ repo files when fallback_clean_tree=True."""
    src_dir = Path(repo_root) / "src"
    use_fallback = not (src_dir.is_dir() and not _is_reparse_or_link(src_dir))
    if use_fallback and not fallback_clean_tree:
        return False, [], 0
    walk_root = Path(repo_root) if use_fallback else src_dir
    rels: list[str] = []
    total = 0
    for cur_root, dirs, files in os.walk(walk_root, topdown=True, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d.lower() not in _SKIP_DIRS_LOWER
            and not d.lower().endswith(".egg-info")
            and not _is_reparse_or_link(os.path.join(cur_root, d))
        )
        for fn in sorted(files):
            if _is_ignored_bytecode_path(fn):
                continue
            fp = os.path.join(cur_root, fn)
            if _is_reparse_or_link(fp):
                continue
            try:
                sz = os.path.getsize(fp)
            except OSError:
                continue
            if use_fallback and sz > MAX_FALLBACK_BINARY_BYTES and _is_binary_file_head(fp):
                continue
            rel = _safe_relpath_posix(fp, repo_root)
            if not rel or _is_ignored_bytecode_path(rel):
                continue
            total += sz
            if total > cap_bytes or (use_fallback and len(rels) >= 5_000):
                return False, [], total
            rels.append(rel)
    return True, rels, total


def create_branch(
    repo_root: str,
    goal: str = "isolated branch",
    mode: str = "implement",
    target_files: list[str] | None = None,
    stage_src: bool = False,
    verify_cmd: str = "",
    root_cid: str = "",
    parent_cid: str = "",
    child_cid: str = "",
    force_cow: bool = False,
) -> dict[str, Any]:
    """Create an isolated ACE branch (Git worktree, CoW staging, or read-only investigate)."""
    t0 = time.perf_counter()
    goal = str(goal or "").strip() or "isolated branch"
    raw_root = _clean_path_arg(repo_root)
    if not raw_root or not os.path.isdir(raw_root):
        raise ValueError(f"repo_root does not exist or is not a directory: {repo_root}")

    repo_id, canon_root = ace_repo_id(raw_root)
    # Preserve real filesystem casing for Git / display while anchoring to repo root
    git_top = find_git_root_fast(raw_root)
    actual_root = os.path.abspath(git_top if git_top else raw_root)

    branch_id = "br_" + uuid.uuid4().hex[:10]
    branch_dir = ACE_BRANCHES_DIR / branch_id
    now = time.time()

    isolation_kind = "cow"
    jail_root = ""
    base_dir = ""
    base_sha = ""
    dirty_base_patch = ""
    staged_map: dict[str, Any] = {}

    if mode == "investigate":
        isolation_kind = "readonly"
        has_head, head_sha = _git_has_head(actual_root)
        base_sha = head_sha if has_head else ""
    else:
        has_head, head_sha = (False, "") if force_cow else _git_has_head(actual_root)
        if has_head and head_sha:
            isolation_kind = "git_worktree"
            base_sha = head_sha
            wt_dir = branch_dir / "wt"
            base_snap_dir = branch_dir / "base_snap"
            branch_dir.mkdir(parents=True, exist_ok=True)
            base_snap_dir.mkdir(parents=True, exist_ok=True)
            jail_root = str(wt_dir)
            base_dir = str(base_snap_dir)

            wt_proc = _run_git(
                ["-C", actual_root, "worktree", "add", "--detach", str(wt_dir), head_sha],
                timeout=60.0,
            )
            if wt_proc.returncode != 0:
                # Fallback to CoW if git worktree creation fails for any environmental reason
                _rmtree_force(wt_dir)
                isolation_kind = "cow"
            else:
                # Check if primary Git repo is dirty (uncommitted tracked edits + staged + untracked)
                status_entries = _git_status_entries(actual_root)
                base_commit_oid = head_sha
                dirty_untracked: list[str] = []
                skipped_untracked: list[str] = []
                if status_entries:
                    diff_proc = _run_git(
                        ["-C", actual_root, "diff", "--binary", "HEAD"],
                        timeout=30.0,
                    )
                    dirty_bytes = diff_proc.stdout if diff_proc.returncode == 0 else b""
                    if dirty_bytes:
                        dirty_base_patch = _decode_text_lossless(dirty_bytes)
                        ap_proc = _run_git(
                            ["-C", str(wt_dir), "apply", "--whitespace=nowarn", "-"],
                            input_bytes=dirty_bytes,
                            timeout=30.0,
                        )
                        if ap_proc.returncode != 0:
                            # Fallback: sync tracked modified/added/deleted working-tree files directly
                            for xy, rel_p, _orig in status_entries:
                                if xy == "??":
                                    continue
                                src_f = Path(actual_root) / rel_p
                                dst_f = wt_dir / rel_p
                                if src_f.is_file():
                                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                                    shutil.copy2(src_f, dst_f)
                                elif not src_f.exists() and dst_f.exists():
                                    dst_f.unlink(missing_ok=True)

                    # Copy dirty untracked files (respecting size caps so huge binaries aren't copied)
                    untracked_total = 0
                    for xy, rel_p, _orig in status_entries:
                        if xy != "??" or _is_ignored_bytecode_path(rel_p):
                            continue
                        src_f = Path(actual_root) / rel_p
                        if not src_f.is_file() or _is_reparse_or_link(src_f):
                            continue
                        try:
                            sz = src_f.stat().st_size
                        except OSError:
                            continue
                        if sz > MAX_UNTRACKED_FILE_BYTES or (untracked_total + sz) > MAX_UNTRACKED_TOTAL_BYTES:
                            skipped_untracked.append(rel_p)
                            continue
                        untracked_total += sz
                        dst_f = wt_dir / rel_p
                        dst_f.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_f, dst_f)
                        dirty_untracked.append(rel_p)

                    # Commit dirty snapshot on detached HEAD inside wt_dir ONLY (never touches primary refs!)
                    wt_dirty_check = _git_status_entries(str(wt_dir))
                    if wt_dirty_check:
                        _run_git(["-C", str(wt_dir), "add", "-A"], timeout=30.0)
                        c_proc = _run_git(
                            [
                                "-C", str(wt_dir),
                                "-c", "user.name=ACE Branch",
                                "-c", "user.email=ace@local",
                                "-c", "commit.gpgsign=false",
                                "commit", "--no-verify", "--allow-empty",
                                "-m", f"ace-dirty-base-{branch_id}",
                            ],
                            timeout=30.0,
                        )
                        if c_proc.returncode == 0:
                            r_proc = _run_git(["-C", str(wt_dir), "rev-parse", "HEAD"], timeout=10.0)
                            if r_proc.returncode == 0:
                                base_commit_oid = r_proc.stdout.decode("utf-8", errors="replace").strip()

                staged_map[_META_GIT_KEY] = {
                    "primary_head_sha": head_sha,
                    "base_commit_oid": base_commit_oid,
                    "was_dirty": bool(status_entries),
                    "dirty_untracked": dirty_untracked,
                    "skipped_untracked": skipped_untracked,
                }

        if isolation_kind == "cow":
            base_p = branch_dir / "base"
            stage_p = branch_dir / "stage"
            base_p.mkdir(parents=True, exist_ok=True)
            stage_p.mkdir(parents=True, exist_ok=True)
            base_dir = str(base_p)
            jail_root = str(stage_p)

            files_to_stage: list[str] = []
            if target_files:
                for tf in target_files:
                    tf_s = str(tf or "").strip()
                    if not tf_s:
                        continue
                    abs_tf = _clean_path_arg(tf_s) if os.path.isabs(tf_s) else os.path.abspath(os.path.join(actual_root, tf_s))
                    rel = _safe_relpath_posix(abs_tf, actual_root)
                    if rel and not _is_ignored_bytecode_path(rel) and rel not in files_to_stage:
                        files_to_stage.append(rel)
            elif stage_src:
                ok_src, src_rels, _src_bytes = _collect_src_files_under_cap(
                    actual_root, MAX_SRC_UPFRONT_BYTES, fallback_clean_tree=True
                )
                if ok_src:
                    files_to_stage = src_rels

            for rel in files_to_stage:
                _stage_one_cow_file(actual_root, base_dir, jail_root, rel, staged_map)

    con = _open_branch_db(init_schema=True)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "INSERT INTO ace_branches("
            "  branch_id, root_cid, parent_cid, child_cid, repo_id, repo_root, mode,"
            "  isolation_kind, jail_root, base_dir, goal, status, base_sha,"
            "  dirty_base_patch, patch_diff, revert_diff, staged_files_json,"
            "  verify_cmd, verify_rc, verify_output, reasoning_summary, evidence_json,"
            "  created_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                branch_id,
                root_cid or parent_cid or "default",
                parent_cid or "",
                child_cid or "",
                repo_id,
                actual_root,
                mode,
                isolation_kind,
                jail_root,
                base_dir,
                goal,
                "active",
                base_sha,
                dirty_base_patch,
                "",
                "",
                json.dumps(staged_map, ensure_ascii=False),
                verify_cmd or "",
                None,
                "",
                "",
                "[]",
                now,
                now,
            ),
        )
        con.execute("COMMIT")
    except Exception:
        try:
            con.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        con.close()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "branch_id": branch_id,
        "repo_id": repo_id,
        "repo_root": actual_root,
        "mode": mode,
        "isolation_kind": isolation_kind,
        "jail_root": jail_root,
        "base_dir": base_dir,
        "base_sha": base_sha,
        "was_dirty": bool(dirty_base_patch or (staged_map.get(_META_GIT_KEY) or {}).get("was_dirty")),
        "staged_count": sum(1 for k in staged_map if k not in _RESERVED_STAGE_KEYS),
        "elapsed_ms": elapsed_ms,
    }


# -------------------- Deterministic Diff Capture --------------------

def _git_wt_snapshot_tree(wt_dir: str, base_commit_oid: str, tmp_idx: Path) -> tuple[str, list[tuple[str, str]], bytes]:
    """Snapshot wt_dir working tree (incl. untracked files) using a temp GIT_INDEX_FILE.

    Returns (tree_oid, [(status_char, rel_path), ...], binary_patch_bytes).
    Never modifies wt_dir's real index!
    """
    env = {"GIT_INDEX_FILE": str(tmp_idx)}
    try:
        tmp_idx.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        p1 = _run_git(["-C", wt_dir, "read-tree", base_commit_oid], env=env, timeout=20.0)
        if p1.returncode != 0:
            raise RuntimeError(f"git read-tree failed: {p1.stderr.decode('utf-8', errors='replace')}")
        p2 = _run_git(["-C", wt_dir, "add", "-A"], env=env, timeout=30.0)
        if p2.returncode != 0:
            raise RuntimeError(f"git add -A failed: {p2.stderr.decode('utf-8', errors='replace')}")
        p_tree = _run_git(["-C", wt_dir, "write-tree"], env=env, timeout=20.0)
        if p_tree.returncode != 0:
            raise RuntimeError(f"git write-tree failed: {p_tree.stderr.decode('utf-8', errors='replace')}")
        tree_oid = p_tree.stdout.decode("utf-8", errors="replace").strip()

        p_ns = _run_git(
            ["-C", wt_dir, "diff", "--cached", "--name-status", "-z", base_commit_oid],
            env=env,
            timeout=20.0,
        )
        changes: list[tuple[str, str]] = []
        if p_ns.returncode == 0 and p_ns.stdout:
            toks = p_ns.stdout.split(b"\x00")
            i = 0
            while i < len(toks):
                st_b = toks[i]
                i += 1
                if not st_b:
                    continue
                st_s = st_b.decode("ascii", errors="replace")
                if st_s.startswith(("R", "C")):
                    if i + 1 < len(toks):
                        old_p = toks[i].decode("utf-8", errors="replace")
                        new_p = toks[i + 1].decode("utf-8", errors="replace")
                        i += 2
                        changes.append(("D", old_p))
                        changes.append(("A", new_p))
                else:
                    if i < len(toks):
                        p_rel = toks[i].decode("utf-8", errors="replace")
                        i += 1
                        changes.append((st_s[0], p_rel))

        p_diff = _run_git(
            ["-C", wt_dir, "diff", "--cached", "--binary", base_commit_oid],
            env=env,
            timeout=30.0,
        )
        diff_bytes = p_diff.stdout if p_diff.returncode == 0 else b""
        bytecode_rels = [p_rel for _st, p_rel in changes if _is_ignored_bytecode_path(p_rel)]
        if bytecode_rels:
            _run_git(["-C", wt_dir, "rm", "--cached", "--ignore-unmatch", "-q", "--", *bytecode_rels], env=env, timeout=20.0)
            p_tree2 = _run_git(["-C", wt_dir, "write-tree"], env=env, timeout=20.0)
            if p_tree2.returncode == 0:
                tree_oid = p_tree2.stdout.decode("utf-8", errors="replace").strip()
            changes = [(st_c, p_rel) for st_c, p_rel in changes if not _is_ignored_bytecode_path(p_rel)]
            p_diff2 = _run_git(["-C", wt_dir, "diff", "--cached", "--binary", base_commit_oid], env=env, timeout=30.0)
            if p_diff2.returncode == 0:
                diff_bytes = p_diff2.stdout
        return tree_oid, changes, diff_bytes
    finally:
        try:
            tmp_idx.unlink(missing_ok=True)
        except OSError:
            pass


def capture_branch_diff(branch_id: str) -> dict[str, Any]:
    """Deterministically capture exact branch patch against branch base and persist to SQLite.

    Works cleanly even if the child agent timed out, threw, or never ran git add/commit.
    """
    row = get_branch(branch_id)
    if not row:
        raise ValueError(f"branch not found: {branch_id}")

    isolation = row["isolation_kind"]
    repo_root = row["repo_root"]
    jail_root = row["jail_root"]
    base_dir = row["base_dir"]
    staged_map = _load_staged_map(row["staged_files_json"])

    changed_files: list[str] = []
    added_files: list[str] = []
    modified_files: list[str] = []
    deleted_files: list[str] = []
    patch_diff = row["patch_diff"] or ""

    if isolation == "readonly":
        return {
            "branch_id": branch_id,
            "isolation_kind": isolation,
            "changed_files": [],
            "added_files": [],
            "modified_files": [],
            "deleted_files": [],
            "patch_diff": "",
            "line_additions": 0,
            "line_deletions": 0,
            "diff_stat": "0 files changed (readonly branch)",
        }

    if isolation == "git_worktree" and jail_root and os.path.isdir(jail_root):
        git_meta = staged_map.get(_META_GIT_KEY) or {}
        base_oid = git_meta.get("base_commit_oid") or row["base_sha"]
        tmp_idx = ACE_BRANCHES_DIR / branch_id / f"tmp_idx_{os.getpid()}_{uuid.uuid4().hex[:6]}"
        tree_oid, changes, diff_bytes = _git_wt_snapshot_tree(jail_root, base_oid, tmp_idx)
        patch_diff = _decode_text_lossless(diff_bytes)
        for st_ch, rel_p in changes:
            if _is_ignored_bytecode_path(rel_p):
                continue
            if rel_p not in changed_files:
                changed_files.append(rel_p)
            if st_ch == "A":
                added_files.append(rel_p)
            elif st_ch == "D":
                deleted_files.append(rel_p)
            else:
                modified_files.append(rel_p)
        git_meta["last_tree_oid"] = tree_oid
        git_meta["last_changes"] = changes
        staged_map[_META_GIT_KEY] = git_meta

    elif isolation == "cow" and jail_root and os.path.isdir(jail_root):
        # Discover any untracked new files written directly inside stage_dir
        stage_p = Path(jail_root)
        for cur_root, dirs, files in os.walk(stage_p, topdown=True, followlinks=False):
            dirs[:] = [
                d for d in dirs
                if d.lower() not in (".git", "__pycache__")
                and not _is_reparse_or_link(os.path.join(cur_root, d))
            ]
            for fn in files:
                if _is_ignored_bytecode_path(fn):
                    continue
                fp = os.path.join(cur_root, fn)
                if _is_reparse_or_link(fp):
                    continue
                rel = _safe_relpath_posix(fp, jail_root)
                if not rel or _is_ignored_bytecode_path(rel) or rel in staged_map:
                    continue
                primary_abs = os.path.join(repo_root, rel.replace("/", os.sep))
                base_abs = os.path.join(base_dir, rel.replace("/", os.sep))
                existed = os.path.isfile(base_abs) or os.path.isfile(primary_abs)
                if existed and not os.path.isfile(base_abs) and os.path.isfile(primary_abs):
                    Path(base_abs).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(primary_abs, base_abs)
                staged_map[rel] = {
                    "rel_path": rel,
                    "primary_abs": os.path.abspath(primary_abs),
                    "base_abs": os.path.abspath(base_abs),
                    "stage_abs": os.path.abspath(fp),
                    "existed": existed,
                    "base_sha256": _sha256_file(base_abs) if existed and os.path.isfile(base_abs) else "",
                    "base_mtime_ns": 0,
                    "base_size": 0,
                    "is_binary": False,
                    "staged_at": time.time(),
                }

        diff_chunks: list[str] = []
        for rel in sorted(k for k in staged_map if k not in _RESERVED_STAGE_KEYS):
            if _is_ignored_bytecode_path(rel):
                continue
            meta_f = staged_map[rel]
            existed = bool(meta_f.get("existed"))
            base_abs = meta_f.get("base_abs") or os.path.join(base_dir, rel.replace("/", os.sep))
            stage_abs = meta_f.get("stage_abs") or os.path.join(jail_root, rel.replace("/", os.sep))
            old_b = Path(base_abs).read_bytes() if existed and os.path.isfile(base_abs) else None
            new_b = Path(stage_abs).read_bytes() if os.path.isfile(stage_abs) else None
            if old_b == new_b:
                continue
            changed_files.append(rel)
            if old_b is None and new_b is not None:
                added_files.append(rel)
            elif old_b is not None and new_b is None:
                deleted_files.append(rel)
            else:
                modified_files.append(rel)
            chunk = _make_unified_diff(rel, old_b, new_b)
            if chunk:
                diff_chunks.append(chunk)
        patch_diff = "".join(diff_chunks)

    # Persist updated patch_diff & staged_files_json when workspace is live
    if jail_root and os.path.isdir(jail_root):
        con = _open_branch_db(init_schema=True)
        try:
            new_patch_sha = hashlib.sha256(patch_diff.encode("utf-8", errors="replace")).hexdigest()
            con.execute("BEGIN IMMEDIATE")
            prev = con.execute(
                "SELECT verify_patch_sha256 FROM ace_branches WHERE branch_id=?", (branch_id,)
            ).fetchone()
            prev_vsha = str(prev[0] or "") if prev else ""
            if prev_vsha and prev_vsha != new_patch_sha:
                # Patch mutated after last verification -> invalidate stale verify_rc!
                con.execute(
                    "UPDATE ace_branches SET patch_diff=?, staged_files_json=?, verify_rc=NULL, verify_patch_sha256='', updated_at=? WHERE branch_id=?",
                    (patch_diff, json.dumps(staged_map, ensure_ascii=False), time.time(), branch_id),
                )
            else:
                con.execute(
                    "UPDATE ace_branches SET patch_diff=?, staged_files_json=?, updated_at=? WHERE branch_id=?",
                    (patch_diff, json.dumps(staged_map, ensure_ascii=False), time.time(), branch_id),
                )
            con.execute("COMMIT")
        finally:
            con.close()

    adds, dels = _diff_stats(patch_diff)
    stat_str = f"{len(changed_files)} file(s) changed (+{adds}/-{dels})"
    return {
        "branch_id": branch_id,
        "isolation_kind": isolation,
        "changed_files": changed_files,
        "added_files": added_files,
        "modified_files": modified_files,
        "deleted_files": deleted_files,
        "patch_diff": patch_diff,
        "line_additions": adds,
        "line_deletions": dels,
        "diff_stat": stat_str,
    }


# -------------------- Isolated Verification --------------------

def _build_cow_shadow_verify_dir(
    branch_id: str,
    repo_root: str,
    stage_dir: str,
    staged_map: dict[str, Any],
    planned_ops: dict[str, tuple[str, bytes | None]] | None = None,
) -> str:
    """Create a lightweight shadow verify tree for CoW branches without touching primary repo_root."""
    shadow_dir = ACE_BRANCHES_DIR / branch_id / "shadow_verify"
    _rmtree_force(shadow_dir)

    # Measure lightweight tree size (skipping SKIP_DIRS and junctions)
    total_bytes = 0
    total_files = 0
    copy_list: list[tuple[str, str]] = []
    can_full_shadow = True
    for cur_root, dirs, files in os.walk(repo_root, topdown=True, followlinks=False):
        dirs[:] = [
            d for d in dirs
            if d.lower() not in _SKIP_DIRS_LOWER and not _is_reparse_or_link(os.path.join(cur_root, d))
        ]
        for fn in files:
            if _is_ignored_bytecode_path(fn):
                continue
            fp = os.path.join(cur_root, fn)
            if _is_reparse_or_link(fp):
                continue
            try:
                sz = os.path.getsize(fp)
            except OSError:
                continue
            total_bytes += sz
            total_files += 1
            if total_bytes > MAX_SHADOW_VERIFY_BYTES or total_files > MAX_SHADOW_VERIFY_FILES:
                can_full_shadow = False
                break
            rel = _safe_relpath_posix(fp, repo_root)
            if rel and not _is_ignored_bytecode_path(rel):
                copy_list.append((fp, rel))
        if not can_full_shadow:
            break

    if not can_full_shadow:
        # Try source-only shadow: top-level files + src/ (or clean fallback tree <= 25 MiB) + junctions for read-only heavy dirs
        ok_src, src_rels, _src_b = _collect_src_files_under_cap(
            repo_root, MAX_SRC_UPFRONT_BYTES, fallback_clean_tree=True
        )
        if not ok_src:
            return stage_dir
        shadow_dir.mkdir(parents=True, exist_ok=True)
        src_top_dirs = {r.split("/", 1)[0].lower() for r in src_rels if "/" in r}
        staged_top_dirs = {
            k.split("/", 1)[0].lower()
            for k in staged_map
            if k not in _RESERVED_STAGE_KEYS and "/" in k
        }
        for entry in os.scandir(repo_root):
            dst = shadow_dir / entry.name
            if entry.is_file(follow_symlinks=False):
                if _is_ignored_bytecode_path(entry.name):
                    continue
                shutil.copy2(entry.path, dst)
            elif entry.is_dir(follow_symlinks=False):
                low = entry.name.lower()
                if low == "src" or low in src_top_dirs or low in staged_top_dirs or low in (".git", "__pycache__"):
                    continue
                # Create NTFS directory junction for heavy read-only cache/build dirs
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(dst), entry.path],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    creationflags=CREATE_NO_WINDOW,
                )
        for rel in src_rels:
            src_f = Path(repo_root) / rel
            dst_f = shadow_dir / rel
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_f, dst_f)
    else:
        shadow_dir.mkdir(parents=True, exist_ok=True)
        for src_fp, rel in copy_list:
            dst_f = shadow_dir / rel
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_fp, dst_f)

    # Overlay ALL staged changes (or 3-way merged planned_ops when verifying drift merges!) on top of shadow_dir
    if planned_ops is not None:
        for rel, (op_kind, new_bytes) in planned_ops.items():
            dst_f = shadow_dir / rel
            if op_kind == "write" and new_bytes is not None:
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                dst_f.write_bytes(new_bytes)
            elif op_kind == "delete" and dst_f.exists():
                dst_f.unlink(missing_ok=True)
    else:
        for rel, meta_f in staged_map.items():
            if rel in _RESERVED_STAGE_KEYS or not isinstance(meta_f, dict):
                continue
            stage_f = Path(meta_f.get("stage_abs") or (Path(stage_dir) / rel))
            dst_f = shadow_dir / rel
            if stage_f.is_file():
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(stage_f, dst_f)
            elif bool(meta_f.get("existed")) and dst_f.exists():
                dst_f.unlink(missing_ok=True)

    return str(shadow_dir)


_SAFE_VERIFY_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "TEMP",
    "TMP",
    "LOCALAPPDATA",
    "USERPROFILE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "PYTHONDONTWRITEBYTECODE",
    "JAVA_HOME",
    "GRADLE_USER_HOME",
)

ALLOWED_ISOLATED_BINS: frozenset[str] = frozenset({
    "python", "python.exe",
    "py", "py.exe",
    "pytest", "pytest.exe",
    "gradlew", "gradlew.bat",
    "gradle", "gradle.bat",
    "mvn", "mvn.cmd",
    "cargo", "cargo.exe",
    "rustc", "rustc.exe",
    "npm", "npm.cmd",
    "npx", "npx.cmd",
    "node", "node.exe",
    "go", "go.exe",
    "dotnet", "dotnet.exe",
    "ctest", "ctest.exe",
    "cmake", "cmake.exe",
    "javac", "javac.exe",
    "java", "java.exe",
    "ruff", "ruff.exe",
    "mypy", "mypy.exe",
    "flake8", "flake8.exe",
    "tsc", "tsc.cmd",
    "eslint", "eslint.cmd",
    "vitest",
    "jest",
    "git", "git.exe",
})

ALLOWED_ISOLATED_PYTHON_MODULES: frozenset[str] = frozenset({
    "unittest",
    "pytest",
    "py_compile",
    "compileall",
    "mypy",
    "ruff",
    "flake8",
    "doctest",
    "json.tool",
})

ALLOWED_ISOLATED_GIT_SUBCOMMANDS: frozenset[str] = frozenset({
    "status",
    "diff",
    "log",
    "show",
})

_FORBIDDEN_SHELL_CHARS: frozenset[str] = frozenset(";&|><`$%!^(){}\n\r#~")
_SMART_QUOTE_CHARS: frozenset[str] = frozenset(
    "\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f\u00ab\u00bb\u2032\u2033"
)
_INLINE_EVAL_FLAGS_GLOBAL: frozenset[str] = frozenset({
    "-ec",
    "-en",
    "-enc",
    "/c",
    "/k",
    "/e",
    "--eval",
    "--print",
    "-command",
    "-encodedcommand",
})
_PY_INTERP_BINS: frozenset[str] = frozenset({"python", "python.exe", "py", "py.exe"})
_NODE_INTERP_BINS: frozenset[str] = frozenset({"node", "node.exe"})
_GIT_BINS: frozenset[str] = frozenset({"git", "git.exe"})
_PY_SAFE_SHORT_FLAGS: frozenset[str] = frozenset("BEIOsSuvqbhV")
_PY_VER_FLAG_RE = re.compile(r"^-[23](?:\.\d+)?(?:-(?:32|64))?$")
_DRIVE_ABS_RE = re.compile(r"[A-Za-z]:[\\/][^,;]*")
_DRIVE_REL_RE = re.compile(r"(?:^|[=@,:]|^-[A-Za-z])([A-Za-z]:)(?![\\/])")


def parse_and_validate_isolated_argv(
    cmd: str,
    repo_root: str,
    jail_root: str = "",
    allowed_cwd: str = "",
) -> tuple[bool, list[str], str]:
    """Parse and strictly validate an isolated branch command for direct shell=False argv execution.

    Returns (ok: bool, argv: list[str], reason: str).
    Rejects ALL shells, shell metacharacters, traversal ('..'), root/UNC/out-of-jail paths,
    and inline code-evaluation flags.
    """
    if not cmd or not str(cmd).strip():
        return False, [], "empty command"
    cmd_s = str(cmd)

    # 1. Control chars, non-ASCII whitespace, smart quotes, placeholders, ACE_REPO_ROOT
    for ch in cmd_s:
        code_pt = ord(ch)
        if code_pt < 32 or code_pt == 127:
            return False, [], f"control character (0x{code_pt:02x}) is blocked in isolated command"
        if ch.isspace() and ch != " ":
            return False, [], f"non-ASCII whitespace (U+{code_pt:04X}) is blocked in isolated command"
        if ch in _SMART_QUOTE_CHARS:
            return False, [], f"smart quote character (U+{code_pt:04X}) is blocked in isolated command"

    if re.search(r"\{repo_root\}", cmd_s, re.IGNORECASE):
        return False, [], "'{repo_root}' placeholder is forbidden in isolated command"
    if re.search(r"\bace_repo_root\b", cmd_s, re.IGNORECASE):
        return False, [], "ACE_REPO_ROOT reference is forbidden in isolated command"

    # 2. ALL shell metacharacters / redirection / chaining / expansion / scope operators / UNC
    for ch in cmd_s:
        if ch in _FORBIDDEN_SHELL_CHARS:
            return False, [], f"shell metacharacter '{ch}' is forbidden in isolated command"
    if "::" in cmd_s:
        return False, [], "operator '::' is forbidden in isolated command"
    if "\\\\" in cmd_s:
        return False, [], "UNC network/extended path ('\\\\') is blocked in isolated command"

    # 3. Parent-directory traversal ('..') ANYWHERE
    if ".." in cmd_s:
        return False, [], "parent-directory traversal ('..') is blocked in isolated command"

    # 4. Strict argv parsing via shlex.split(..., posix=False) with quote hygiene
    try:
        raw_tokens = shlex.split(cmd_s, posix=False)
    except ValueError as exc:
        return False, [], f"malformed or unclosed quote in isolated command: {exc}"
    if not raw_tokens:
        return False, [], "empty command"

    argv: list[str] = []
    for tok in raw_tokens:
        if not tok:
            continue
        if tok[0] in ('"', "'"):
            q = tok[0]
            if len(tok) < 2 or tok[-1] != q:
                return False, [], f"unclosed or malformed quote in argument '{tok[:40]}'"
            inner = tok[1:-1]
            if '"' in inner or "'" in inner:
                return False, [], f"embedded quote in quoted argument '{tok[:40]}'"
            if inner.endswith("\\"):
                return False, [], f"trailing backslash inside quoted argument '{tok[:40]}'"
            arg = inner
        else:
            if '"' in tok or "'" in tok:
                return False, [], f"embedded quote in unquoted argument '{tok[:40]}'"
            arg = tok
        if ".." in arg:
            return False, [], "parent-directory traversal ('..') is blocked in isolated command"
        argv.append(arg)

    if not argv or not argv[0]:
        return False, [], "empty executable name"

    # 5. Strict ALLOWED_ISOLATED_BINS executable basename allowlist
    exe_tok = argv[0]
    exe_base = os.path.basename(exe_tok.replace("\\", "/")).lower()
    if not exe_base or exe_base not in ALLOWED_ISOLATED_BINS:
        return (
            False,
            [],
            f"executable '{exe_tok[:60]}' is not in ALLOWED_ISOLATED_BINS (shell/interpreter/unknown binary blocked)",
        )

    # 6. Interpreter & subcommand restrictions (block inline eval, arbitrary modules, mutating git)
    for a in argv[1:]:
        al = a.lower()
        if al in _INLINE_EVAL_FLAGS_GLOBAL or al.startswith(
            ("-enc", "--eval=", "--print=", "-command=", "-encodedcommand=")
        ):
            return False, [], f"inline code-evaluation flag '{a[:40]}' is blocked in isolated command"

    if exe_base in _PY_INTERP_BINS:
        if len(argv) < 2:
            return False, [], "bare interactive python interpreter is blocked in isolated command"
        idx = 1
        while idx < len(argv):
            a = argv[idx]
            al = a.lower()
            if a == "-":
                return False, [], "stdin python script ('-') is blocked in isolated command"
            if a == "--":
                return False, [], "'--' interpreter option terminator is blocked in isolated command"
            if a.startswith("--"):
                if al in ("--version", "--help"):
                    idx += 1
                    continue
                return False, [], f"python long flag '{a[:40]}' is blocked in isolated command"
            if a.startswith("-"):
                if a == "-m":
                    if idx + 1 >= len(argv):
                        return False, [], "python '-m' requires an allowed module name"
                    mod_name = argv[idx + 1]
                    if mod_name not in ALLOWED_ISOLATED_PYTHON_MODULES:
                        return (
                            False,
                            [],
                            f"python module '-m {mod_name[:40]}' is not in ALLOWED_ISOLATED_PYTHON_MODULES",
                        )
                    break
                if a.startswith("-m") and len(a) > 2:
                    mod_name = a[2:]
                    if mod_name not in ALLOWED_ISOLATED_PYTHON_MODULES:
                        return (
                            False,
                            [],
                            f"python module '-m {mod_name[:40]}' is not in ALLOWED_ISOLATED_PYTHON_MODULES",
                        )
                    break
                if _PY_VER_FLAG_RE.match(a):
                    idx += 1
                    continue
                if al == "-c" or al.startswith("-c") or al == "-e" or al.startswith("-e") or al == "-p" or al.startswith("-p") or al == "-i" or al.startswith("-i"):
                    return False, [], f"inline python flag '{a[:40]}' is blocked in isolated command"
                flag_chars = a[1:]
                if not flag_chars or any(fc not in _PY_SAFE_SHORT_FLAGS for fc in flag_chars):
                    return False, [], f"python interpreter flag '{a[:40]}' is blocked in isolated command"
                idx += 1
                continue
            # First positional arg = script path inside jail (validated in step 7)
            break
    elif exe_base in _NODE_INTERP_BINS:
        if len(argv) < 2:
            return False, [], "bare interactive node interpreter is blocked in isolated command"
        for a in argv[1:]:
            al = a.lower()
            if al in (
                "-", "-e", "-p", "-c", "-i", "-r",
                "--eval", "--print", "--check", "--interactive",
                "--require", "--import", "--loader", "--experimental-loader",
            ) or al.startswith(
                ("-e", "-p", "-r", "--eval=", "--print=", "--require=", "--import=", "--loader=", "--experimental-loader=")
            ):
                return False, [], f"node flag '{a[:40]}' is blocked in isolated command"
    elif exe_base in _GIT_BINS:
        idx = 1
        while idx < len(argv) and argv[idx] == "--no-pager":
            idx += 1
        if idx >= len(argv):
            return False, [], "git requires an allowed read-only subcommand (status, diff, log, show)"
        subcmd = argv[idx].lower()
        if subcmd not in ALLOWED_ISOLATED_GIT_SUBCOMMANDS:
            return (
                False,
                [],
                f"git subcommand/flag '{argv[idx][:40]}' is blocked (allowed read-only: {', '.join(sorted(ALLOWED_ISOLATED_GIT_SUBCOMMANDS))})",
            )
        for a in argv[idx + 1:]:
            al = a.lower()
            if al in ("-c", "--ext-diff", "--textconv", "--output", "-o", "--exec", "--upload-pack", "--receive-pack") or al.startswith(
                ("--output=", "-o", "--exec=", "--config-env")
            ):
                return False, [], f"git flag '{a[:40]}' is blocked in isolated command"
    elif exe_base in ("npm", "npm.cmd"):
        if len(argv) < 2 or argv[1].lower() not in ("test", "run", "--version", "-v"):
            return False, [], f"npm subcommand '{argv[1][:40] if len(argv) > 1 else ''}' is blocked (allowed: test, run, --version)"
        for a in argv[1:]:
            al = a.lower()
            if al in ("-c", "--call", "-p", "--package", "-g", "--global", "-y", "--yes", "--script-shell", "--prefix", "--userconfig") or al.startswith(
                ("-c", "--call=", "-p", "--package=", "--script-shell=", "--prefix=", "--userconfig=")
            ):
                return False, [], f"npm flag '{a[:40]}' is blocked in isolated command"
    elif exe_base in ("npx", "npx.cmd"):
        for a in argv[1:]:
            al = a.lower()
            if al in ("-c", "--call", "-p", "--package", "-y", "--yes", "-g", "--global", "--script-shell", "--prefix", "--userconfig") or al.startswith(
                ("-c", "--call=", "-p", "--package=", "--script-shell=", "--prefix=", "--userconfig=")
            ):
                return False, [], f"npx flag '{a[:40]}' is blocked in isolated command"
    elif exe_base in ("cmake", "cmake.exe"):
        for a in argv[1:]:
            if a.startswith(("-P", "-E")):
                return False, [], f"cmake script/command flag '{a[:40]}' is blocked in isolated command"
    elif exe_base in ("go", "go.exe"):
        if len(argv) < 2 or argv[1].lower() not in ("test", "build", "vet", "version"):
            return False, [], f"go subcommand '{argv[1][:40] if len(argv) > 1 else ''}' is blocked (allowed: test, build, vet, version)"
        for a in argv[2:]:
            al = a.lower()
            if al in ("-exec", "-toolexec") or al.startswith(("-exec=", "-toolexec=")):
                return False, [], f"go flag '{a[:40]}' is blocked in isolated command"
    elif exe_base in ("dotnet", "dotnet.exe"):
        if len(argv) < 2 or argv[1].lower() not in ("test", "build", "--version"):
            return False, [], f"dotnet subcommand '{argv[1][:40] if len(argv) > 1 else ''}' is blocked (allowed: test, build, --version)"
    elif exe_base in ("cargo", "cargo.exe"):
        if len(argv) < 2 or argv[1].lower() not in ("test", "check", "build", "clippy", "--version"):
            return False, [], f"cargo subcommand '{argv[1][:40] if len(argv) > 1 else ''}' is blocked (allowed: test, check, build, clippy, --version)"

    # 7. Per-argument path, root-slash, drive-letter, and primary repo_root checks (including argv[0])
    def _norm_bs(p: str) -> str:
        return re.sub(r"\\+", r"\\", norm_path_key(p).replace("/", "\\")).lower() if p else ""

    norm_repo = _norm_bs(repo_root)
    norm_repo_real = _norm_bs(os.path.realpath(repo_root)) if repo_root else ""
    repo_norms = {r for r in (norm_repo, norm_repo_real) if r}
    for r_base in list(repo_norms):
        if len(r_base) > 2 and r_base[1] == ":":
            repo_norms.add(r_base[2:])  # Drive-less root-relative `\users\...`

    allowed_norms: list[str] = []
    for cand in (allowed_cwd, jail_root):
        if not cand:
            continue
        for c_path in (cand, os.path.realpath(cand)):
            cn = _norm_bs(c_path)
            if cn and cn not in repo_norms and cn not in allowed_norms:
                allowed_norms.append(cn)

    for arg in argv:
        if arg.startswith("/") or arg.startswith("\\"):
            return False, [], f"root/slash-prefixed path or switch '{arg[:60]}' is blocked in isolated command"
        if re.search(r"^-[A-Za-z0-9_-]+[\\/]", arg):
            return False, [], f"glued flag with root-slash path '{arg[:60]}' is blocked in isolated command"
        if re.search(r"(?:^|\s)[\\/]", arg):
            return False, [], f"embedded root-slash path '{arg[:60]}' is blocked in isolated command"
        if "=" in arg:
            _, val_part = arg.split("=", 1)
            if val_part.startswith("/") or val_part.startswith("\\"):
                return False, [], f"root-prefixed flag value '{arg[:60]}' is blocked in isolated command"

        for dm in _DRIVE_ABS_RE.finditer(arg):
            raw_tok = dm.group(0)
            tok_norm = re.sub(r"\\+", r"\\", raw_tok.replace("/", "\\")).rstrip(".,;:").lower()
            if not any(_is_subpath(tok_norm, an) for an in allowed_norms):
                return False, [], f"Windows drive-letter path outside jail_root is blocked ('{raw_tok[:60]}')"

        if _DRIVE_REL_RE.search(arg) or re.search(r"^-[A-Za-z0-9_-]+[A-Za-z]:(?![\\/])", arg):
            return False, [], f"drive-relative Windows path '{arg[:60]}' is blocked in isolated command"

        norm_arg = re.sub(r"\\+", r"\\", arg.replace("/", "\\")).lower()
        rem_arg = norm_arg
        for safe_p in sorted(allowed_norms, key=len, reverse=True):
            rem_arg = rem_arg.replace(safe_p, "")
        for rn in repo_norms:
            if rn and rn in rem_arg:
                return False, [], "isolated command references primary repo_root outside jail_root"

    norm_cmd = re.sub(r"\\+", r"\\", cmd_s.replace("/", "\\")).lower()
    rem_cmd = norm_cmd
    for safe_p in sorted(allowed_norms, key=len, reverse=True):
        rem_cmd = rem_cmd.replace(safe_p, "")
    for rn in repo_norms:
        if rn and rn in rem_cmd:
            return False, [], "isolated command references primary repo_root outside jail_root"

    return True, argv, ""


def _resolve_isolated_executable(
    exe_tok: str,
    run_cwd: str,
    run_env: dict[str, str],
    jail_root: str = "",
) -> tuple[str | None, str]:
    """Resolve an already-allowlisted argv[0] for shell=False execution without invoking cmd/PowerShell."""
    if not exe_tok:
        return None, "empty executable"
    has_sep = ("/" in exe_tok) or ("\\" in exe_tok) or (":" in exe_tok)
    if has_sep:
        cand = os.path.abspath(exe_tok if os.path.isabs(exe_tok) else os.path.join(run_cwd, exe_tok))
        if not os.path.isfile(cand) and os.name == "nt":
            for ext in (".exe", ".bat", ".cmd"):
                if os.path.isfile(cand + ext):
                    cand = cand + ext
                    break
        if not os.path.isfile(cand):
            return None, f"in-jail executable '{exe_tok}' not found"
        real_cand = norm_path_key(os.path.realpath(cand))
        allowed_roots = [
            norm_path_key(os.path.realpath(r))
            for r in (run_cwd, jail_root)
            if r and os.path.isdir(r)
        ]
        if not any(_is_subpath(real_cand, ar) for ar in allowed_roots):
            return None, f"executable '{exe_tok}' resolves outside isolated jail_root"
        return cand, ""

    low = exe_tok.lower()
    if low in ("python", "python.exe"):
        return sys.executable, ""
    found = shutil.which(exe_tok, path=run_env.get("PATH"))
    if not found:
        return None, f"executable '{exe_tok}' not found on PATH"
    return found, ""


def validate_isolated_cmd(
    cmd: str,
    repo_root: str,
    allowed_cwd: str = "",
    jail_root: str = "",
) -> tuple[bool, str]:
    """Unconditionally validate isolated branch commands via canonical strict argv allowlist.

    Returns (blocked: bool, reason: str). Zero shell execution / zero bypasses.
    """
    ok, _argv, reason = parse_and_validate_isolated_argv(
        cmd, repo_root, jail_root=jail_root, allowed_cwd=allowed_cwd
    )
    return (not ok), reason


def run_branch_verify(
    branch_id: str,
    verify_cmd: str | None = None,
    timeout: float = 180.0,
    planned_ops: dict[str, tuple[str, bytes | None]] | None = None,
    persist_verify: bool = True,
    allow_repo_root_placeholder: bool = True,
) -> dict[str, Any]:
    """Execute verify_cmd in isolated branch context (stdin=DEVNULL) and optionally persist verify_rc/output."""
    row = get_branch(branch_id)
    if not row:
        raise ValueError(f"branch not found: {branch_id}")

    cmd = (verify_cmd if verify_cmd is not None else row["verify_cmd"]) or ""
    cmd = cmd.strip()
    if not cmd:
        return {"branch_id": branch_id, "skipped": True, "verify_rc": 0, "verify_output": "", "duration_ms": 0.0, "persisted": False}

    isolation = row["isolation_kind"]
    repo_root = row["repo_root"]
    jail_root = row["jail_root"]

    if not allow_repo_root_placeholder:
        if re.search(r"\{repo_root\}", cmd, re.IGNORECASE):
            return {
                "branch_id": branch_id,
                "skipped": False,
                "verify_cmd": cmd,
                "verify_cwd": "",
                "verify_rc": 2,
                "verify_output": "ERROR: SECURITY_GATE: isolated verify command blocked: '{repo_root}' placeholder is forbidden in isolated command",
                "duration_ms": 0.0,
                "persisted": False,
            }
        if not any(ph in cmd for ph in ("{jail_root}", "{stage_dir}", "{verify_cwd}")):
            ok_pre, _argv_pre, why_pre = parse_and_validate_isolated_argv(
                cmd, repo_root, jail_root=jail_root or "", allowed_cwd=jail_root or ""
            )
            if not ok_pre:
                return {
                    "branch_id": branch_id,
                    "skipped": False,
                    "verify_cmd": cmd,
                    "verify_cwd": "",
                    "verify_rc": 2,
                    "verify_output": f"ERROR: SECURITY_GATE: isolated verify command blocked: {why_pre}",
                    "duration_ms": 0.0,
                    "persisted": False,
                }

    # Refresh exact branch patch hash before verifying so verify_patch_sha256 binds strictly to tested bytes
    verified_patch_sha = ""
    if persist_verify:
        if isolation in ("cow", "git_worktree") and jail_root and os.path.isdir(jail_root):
            try:
                diff_now = capture_branch_diff(branch_id)
                verified_patch_sha = hashlib.sha256(
                    (diff_now.get("patch_diff") or "").encode("utf-8", errors="replace")
                ).hexdigest()
                row = get_branch(branch_id) or row
            except Exception:
                verified_patch_sha = hashlib.sha256(
                    (row.get("patch_diff") or "").encode("utf-8", errors="replace")
                ).hexdigest()
        else:
            verified_patch_sha = hashlib.sha256(
                (row.get("patch_diff") or "").encode("utf-8", errors="replace")
            ).hexdigest()
    staged_map = _load_staged_map(row["staged_files_json"])

    if isolation == "git_worktree" and jail_root and os.path.isdir(jail_root):
        run_cwd = jail_root
    elif isolation == "cow" and jail_root and os.path.isdir(jail_root):
        run_cwd = _build_cow_shadow_verify_dir(branch_id, repo_root, jail_root, staged_map, planned_ops=planned_ops)
    else:
        run_cwd = repo_root

    if not allow_repo_root_placeholder:
        if norm_path_key(os.path.realpath(run_cwd)) == norm_path_key(os.path.realpath(repo_root)):
            return {
                "branch_id": branch_id,
                "skipped": False,
                "verify_cmd": cmd,
                "verify_cwd": run_cwd,
                "verify_rc": 2,
                "verify_output": "ERROR: SECURITY_GATE: refusing to execute isolated verify inside primary repo_root.",
                "duration_ms": 0.0,
                "persisted": False,
            }

    expanded_cmd = (
        cmd.replace("{jail_root}", jail_root or run_cwd)
        .replace("{stage_dir}", jail_root or run_cwd)
        .replace("{verify_cwd}", run_cwd)
    )
    parsed_isolated_argv: list[str] | None = None
    if not allow_repo_root_placeholder:
        ok_post, parsed_isolated_argv, why_post = parse_and_validate_isolated_argv(
            expanded_cmd, repo_root, jail_root=jail_root or "", allowed_cwd=run_cwd
        )
        if not ok_post:
            return {
                "branch_id": branch_id,
                "skipped": False,
                "verify_cmd": cmd,
                "verify_cwd": run_cwd,
                "verify_rc": 2,
                "verify_output": f"ERROR: SECURITY_GATE: isolated verify command blocked: {why_post}",
                "duration_ms": 0.0,
                "persisted": False,
            }
    if allow_repo_root_placeholder:
        expanded_cmd = expanded_cmd.replace("{repo_root}", repo_root)
        run_env = os.environ.copy()
        run_env["ACE_REPO_ROOT"] = repo_root
    else:
        run_env = {k: os.environ[k] for k in _SAFE_VERIFY_ENV_KEYS if k in os.environ}
        run_env["PYTHONUTF8"] = "1"
        run_env["PYTHONIOENCODING"] = "utf-8"
    run_env["ACE_BRANCH_ID"] = branch_id
    run_env["ACE_JAIL_ROOT"] = jail_root or ""
    run_env["ACE_VERIFY_CWD"] = run_cwd
    run_env["PYTHONDONTWRITEBYTECODE"] = "1"

    resolved_argv: list[str] | None = None
    if not allow_repo_root_placeholder:
        assert parsed_isolated_argv is not None
        resolved_exe, why_exe = _resolve_isolated_executable(
            parsed_isolated_argv[0], run_cwd, run_env, jail_root=jail_root or ""
        )
        if not resolved_exe:
            return {
                "branch_id": branch_id,
                "skipped": False,
                "verify_cmd": cmd,
                "verify_cwd": run_cwd,
                "verify_rc": 127,
                "verify_output": f"ERROR: SECURITY_GATE: isolated verify executable rejected: {why_exe}",
                "duration_ms": 0.0,
                "persisted": False,
            }
        resolved_argv = [resolved_exe, *parsed_isolated_argv[1:]]

    t0 = time.perf_counter()
    try:
        if resolved_argv is not None:
            proc = subprocess.Popen(
                resolved_argv,
                shell=False,
                cwd=run_cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=run_env,
                creationflags=CREATE_NO_WINDOW,
            )
        else:
            proc = subprocess.Popen(
                expanded_cmd,
                shell=True,
                cwd=run_cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=run_env,
                creationflags=CREATE_NO_WINDOW,
            )
        try:
            out_b, err_b = proc.communicate(timeout=timeout)
            rc = int(proc.returncode)
            combined = _decode_text_lossless(out_b or b"") + (
                "\n" + _decode_text_lossless(err_b) if err_b else ""
            )
        except subprocess.TimeoutExpired:
            rc = 124
            try:
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5.0,
                    creationflags=CREATE_NO_WINDOW,
                )
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                out_b, err_b = proc.communicate(timeout=2.0)
            except Exception:
                out_b, err_b = b"", b""
            combined = (
                f"TIMEOUT after {timeout}s executing verify_cmd.\n"
                + _decode_text_lossless(out_b or b"")
                + _decode_text_lossless(err_b or b"")
            )
    except Exception as exc:
        rc = 125
        combined = f"ERROR executing verify_cmd: {exc}"

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    clean_out = _redact_secrets(combined.strip())
    if len(clean_out) > VERIFY_OUTPUT_CAP:
        clean_out = clean_out[:8192] + "\n... [middle truncated] ...\n" + clean_out[-(VERIFY_OUTPUT_CAP - 8250):]

    if persist_verify:
        con = _open_branch_db(init_schema=True)
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                "UPDATE ace_branches SET verify_cmd=?, verify_rc=?, verify_patch_sha256=?, verify_output=?, updated_at=? WHERE branch_id=?",
                (cmd, rc, verified_patch_sha if rc == 0 else "", clean_out, time.time(), branch_id),
            )
            con.execute("COMMIT")
        finally:
            con.close()

    return {
        "branch_id": branch_id,
        "skipped": False,
        "verify_cmd": cmd,
        "verify_cwd": run_cwd,
        "verify_rc": rc,
        "verify_output": clean_out,
        "duration_ms": duration_ms,
        "persisted": bool(persist_verify),
    }


def update_branch_audit(
    branch_id: str,
    status: str | None = None,
    reasoning_summary: str | None = None,
    evidence: list[Any] | None = None,
    child_cid: str | None = None,
) -> None:
    """Update audit metadata on a branch row safely."""
    sets: list[str] = ["updated_at=?"]
    vals: list[Any] = [time.time()]
    if status is not None:
        sets.append("status=?")
        vals.append(status)
    if reasoning_summary is not None:
        sets.append("reasoning_summary=?")
        vals.append(_redact_secrets(reasoning_summary)[:8000])
    if evidence is not None:
        sets.append("evidence_json=?")
        vals.append(_redact_secrets(json.dumps(evidence, ensure_ascii=False))[:16000])
    if child_cid is not None:
        sets.append("child_cid=?")
        vals.append(child_cid)
    vals.append(branch_id)
    con = _open_branch_db(init_schema=True)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(f"UPDATE ace_branches SET {', '.join(sets)} WHERE branch_id=?", vals)
        con.execute("COMMIT")
    finally:
        con.close()


# -------------------- 6-Gate Deterministic 0-Token Merge Engine --------------------

def _git_blob_at(repo_root: str, commit_or_tree: str, rel_path: str) -> bytes | None:
    proc = _run_git(["-C", repo_root, "cat-file", "-p", f"{commit_or_tree}:{rel_path}"], timeout=15.0)
    if proc.returncode != 0:
        return None
    return proc.stdout


def merge_branch(
    branch_id: str,
    force: bool = False,
    dry_run: bool = False,
    cleanup_workspace: bool = True,
) -> dict[str, Any]:
    """Run the 6-Gate Deterministic 0-Token Merge Gate on `branch_id`.

    Gates:
      1. 3-way conflict & drift check (`git merge-tree --write-tree` or `git merge-file -p`)
      2. Patch sanity (non-empty, strictly inside `repo_root`, no `..`, secret-pattern scan)
      3. Verification (`verify_cmd` must pass `rc == 0`)
      4. Atomic apply + `revert_diff` & per-file backup persistence (`status='merged'`)
      5. Mandatory post-merge `ace_state.db:file_mutations` sync (`time.time_ns()`)
      6. Worktree/stage cleanup (preserving `revert/` backup + full SQLite audit row)
    """
    t0 = time.perf_counter()
    row = get_branch(branch_id)
    if not row:
        return {"ok": False, "gate": 0, "branch_id": branch_id, "error": f"branch not found: {branch_id}"}

    if row["status"] not in ("active", "ready", "conflict"):
        return {
            "ok": False,
            "gate": 0,
            "branch_id": branch_id,
            "status": row["status"],
            "error": f"cannot merge branch with status='{row['status']}'",
        }
    if row["isolation_kind"] == "readonly":
        return {"ok": False, "gate": 0, "branch_id": branch_id, "error": "cannot merge readonly investigate branch"}

    # Capture latest diff deterministically
    diff_info = capture_branch_diff(branch_id)
    row = get_branch(branch_id)  # reload after capture
    assert row is not None
    repo_root = row["repo_root"]
    jail_root = row["jail_root"]
    base_dir = row["base_dir"]
    isolation = row["isolation_kind"]
    staged_map = _load_staged_map(row["staged_files_json"])
    patch_diff = diff_info["patch_diff"]
    changed_files: list[str] = [
        r for r in diff_info["changed_files"] if not _is_ignored_bytecode_path(r)
    ]

    # ---------- GATE 2A: Patch Non-Empty & Path Traversal Sanity ----------
    if not changed_files or not patch_diff.strip():
        return {
            "ok": False,
            "gate": 2,
            "branch_id": branch_id,
            "error": "empty diff: branch made zero file changes",
        }

    for rel in changed_files:
        target_abs = os.path.abspath(os.path.join(repo_root, rel.replace("/", os.sep)))
        validated = _safe_relpath_posix(target_abs, repo_root)
        if validated != rel:
            return {
                "ok": False,
                "gate": 2,
                "branch_id": branch_id,
                "error": f"path-jail violation: unsafe path '{rel}' outside repo_root",
            }

    # ---------- GATE 2B: Secret Pattern Scan ----------
    secret_hits = _scan_secrets_in_diff(patch_diff)
    if secret_hits and not force:
        return {
            "ok": False,
            "gate": 2,
            "branch_id": branch_id,
            "secret_findings": secret_hits,
            "error": (
                f"secret pattern detected in {len(secret_hits)} added line(s) "
                f"(first: {secret_hits[0]['file']}:L{secret_hits[0]['line']} [{secret_hits[0]['pattern']}]); "
                "redact secret or pass force=True"
            ),
        }

    # ---------- GATE 1: 3-Way Conflict & Drift Check ----------
    # Planned operations: rel -> ("write", bytes) | ("delete", None)
    planned_ops: dict[str, tuple[str, bytes | None]] = {}
    conflicts: list[dict[str, str]] = []
    merge_strategy = ""
    did_3way_drift = False

    if isolation == "git_worktree":
        git_meta = staged_map.get(_META_GIT_KEY) or {}
        base_oid = git_meta.get("base_commit_oid") or row["base_sha"]
        tree_oid = git_meta.get("last_tree_oid") or ""
        if not tree_oid:
            tmp_idx = ACE_BRANCHES_DIR / branch_id / f"merge_idx_{os.getpid()}"
            tree_oid, _, _ = _git_wt_snapshot_tree(jail_root, base_oid, tmp_idx)

        primary_status = _git_status_entries(repo_root)
        if not primary_status and not git_meta.get("was_dirty"):
            # Clean Git repo -> native `git merge-tree --write-tree`
            merge_strategy = "git_merge_tree"
            head_proc = _run_git(["-C", repo_root, "rev-parse", "HEAD"], timeout=10.0)
            cur_head = head_proc.stdout.decode("utf-8", errors="replace").strip() if head_proc.returncode == 0 else ""
            if cur_head and base_oid and cur_head != base_oid:
                did_3way_drift = True
            c_proc = _run_git(
                [
                    "-C", repo_root,
                    "-c", "user.name=ACE Branch",
                    "-c", "user.email=ace@local",
                    "-c", "commit.gpgsign=false",
                    "commit-tree", tree_oid, "-p", base_oid, "-m", f"ace-branch-{branch_id}",
                ],
                timeout=15.0,
            )
            if c_proc.returncode != 0:
                return {
                    "ok": False,
                    "gate": 1,
                    "branch_id": branch_id,
                    "error": f"git commit-tree failed: {c_proc.stderr.decode('utf-8', errors='replace').strip()}",
                }
            branch_oid = c_proc.stdout.decode("utf-8", errors="replace").strip()
            mt_proc = _run_git(
                ["-C", repo_root, "merge-tree", "--write-tree", f"--merge-base={base_oid}", "HEAD", branch_oid],
                timeout=30.0,
            )
            if mt_proc.returncode != 0:
                mt_out = _decode_text_lossless(mt_proc.stdout + mt_proc.stderr).strip()
                conflicts.append({"file": "<merge-tree>", "reason": mt_out[:1200]})
            else:
                merged_tree = mt_proc.stdout.decode("utf-8", errors="replace").splitlines()[0].strip()
                ns_proc = _run_git(
                    ["-C", repo_root, "diff-tree", "-r", "--no-renames", "--name-status", "-z", "HEAD", merged_tree],
                    timeout=20.0,
                )
                toks = ns_proc.stdout.split(b"\x00") if ns_proc.returncode == 0 else []
                i = 0
                while i < len(toks):
                    st_b = toks[i]
                    i += 1
                    if not st_b:
                        continue
                    st_s = st_b.decode("ascii", errors="replace")
                    if i >= len(toks):
                        break
                    rel = toks[i].decode("utf-8", errors="replace")
                    i += 1
                    if _is_ignored_bytecode_path(rel):
                        continue
                    if st_s.startswith("D"):
                        planned_ops[rel] = ("delete", None)
                    else:
                        blob = _git_blob_at(repo_root, merged_tree, rel)
                        if blob is None:
                            return {"ok": False, "gate": 1, "branch_id": branch_id, "error": f"missing merged blob: {rel}"}
                        planned_ops[rel] = ("write", blob)
        else:
            # Dirty Git repo -> per-changed-file 3-way merge using `git merge-file -p`
            merge_strategy = "git_dirty_3way_merge_file"
            for rel in changed_files:
                if _is_ignored_bytecode_path(rel):
                    continue
                base_b = _git_blob_at(repo_root, base_oid, rel)
                wt_file = Path(jail_root) / rel
                branch_b = wt_file.read_bytes() if wt_file.is_file() else None
                prim_file = Path(repo_root) / rel
                primary_b = prim_file.read_bytes() if prim_file.is_file() else None
                ok_f, res_b, detail = _resolve_3way_file(rel, primary_b, base_b, branch_b)
                if primary_b != base_b:
                    did_3way_drift = True
                if not ok_f:
                    conflicts.append({"file": rel, "reason": detail})
                else:
                    if res_b is None:
                        planned_ops[rel] = ("delete", None)
                    else:
                        planned_ops[rel] = ("write", res_b)

    elif isolation == "cow":
        merge_strategy = "cow_git_merge_file"
        for rel in changed_files:
            if _is_ignored_bytecode_path(rel):
                continue
            meta_f = staged_map.get(rel) or {}
            existed = bool(meta_f.get("existed"))
            base_abs = meta_f.get("base_abs") or os.path.join(base_dir, rel.replace("/", os.sep))
            stage_abs = meta_f.get("stage_abs") or os.path.join(jail_root, rel.replace("/", os.sep))
            prim_abs = os.path.join(repo_root, rel.replace("/", os.sep))

            base_b = Path(base_abs).read_bytes() if existed and os.path.isfile(base_abs) else None
            branch_b = Path(stage_abs).read_bytes() if os.path.isfile(stage_abs) else None
            primary_b = Path(prim_abs).read_bytes() if os.path.isfile(prim_abs) else None

            ok_f, res_b, detail = _resolve_3way_file(rel, primary_b, base_b, branch_b)
            if primary_b != base_b:
                did_3way_drift = True
            if not ok_f:
                conflicts.append({"file": rel, "reason": detail})
            else:
                if res_b is None:
                    planned_ops[rel] = ("delete", None)
                else:
                    planned_ops[rel] = ("write", res_b)

    if conflicts:
        if not dry_run:
            update_branch_audit(
                branch_id,
                status="conflict",
                reasoning_summary=f"Merge conflict in {len(conflicts)} file(s): " + "; ".join(c["reason"] for c in conflicts[:4]),
            )
        return {
            "ok": False,
            "gate": 1,
            "branch_id": branch_id,
            "status": "conflict",
            "merge_strategy": merge_strategy,
            "conflicts": conflicts,
            "error": f"merge conflict in {len(conflicts)} file(s)",
        }

    # ---------- GATE 3: Verification (`verify_cmd`, bound to exact current patch hash + drift check) ----------
    verify_cmd = (row["verify_cmd"] or "").strip()
    verify_rc = row["verify_rc"]
    verified_sha = str(row.get("verify_patch_sha256") or "")
    cur_patch_sha = hashlib.sha256((diff_info.get("patch_diff") or "").encode("utf-8", errors="replace")).hexdigest()
    need_verify = bool(
        verify_cmd
        and not force
        and (verify_rc != 0 or not verified_sha or verified_sha != cur_patch_sha or did_3way_drift)
    )
    verify_res: dict[str, Any] | None = None
    if need_verify:
        verify_res = run_branch_verify(
            branch_id,
            planned_ops=planned_ops if (did_3way_drift and isolation == "cow") else None,
        )
        verify_rc = verify_res["verify_rc"]
        if verify_rc != 0:
            return {
                "ok": False,
                "gate": 3,
                "branch_id": branch_id,
                "verify_cmd": verify_cmd,
                "verify_rc": verify_rc,
                "verify_output": verify_res["verify_output"][-2000:],
                "error": f"verify_cmd failed with rc={verify_rc}; merge blocked",
            }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "branch_id": branch_id,
            "merge_strategy": merge_strategy,
            "gates_passed": [1, 2, 3],
            "files": sorted(planned_ops.keys()),
            "diff_stat": diff_info["diff_stat"],
            "verify_rc": verify_rc,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    # ---------- GATE 4: Atomic Apply + Exact `revert_diff` & Backup ----------
    revert_dir = ACE_BRANCHES_DIR / branch_id / "revert"
    _rmtree_force(revert_dir)
    revert_dir.mkdir(parents=True, exist_ok=True)

    revert_manifest: dict[str, Any] = {"repo_root": repo_root, "merged_at": time.time(), "files": {}}
    revert_diff_chunks: list[str] = []

    for rel, (op_kind, new_bytes) in sorted(planned_ops.items()):
        prim_abs = os.path.abspath(os.path.join(repo_root, rel.replace("/", os.sep)))
        pre_exists = os.path.isfile(prim_abs)
        pre_bytes = Path(prim_abs).read_bytes() if pre_exists else None
        backup_abs = ""
        if pre_exists and pre_bytes is not None:
            bk_p = revert_dir / rel
            bk_p.parent.mkdir(parents=True, exist_ok=True)
            bk_p.write_bytes(pre_bytes)
            backup_abs = str(bk_p)
        revert_manifest["files"][rel] = {
            "primary_abs": prim_abs,
            "pre_existed": pre_exists,
            "pre_sha256": _sha256_bytes(pre_bytes) if pre_bytes is not None else "",
            "backup_abs": backup_abs,
            "post_existed": op_kind == "write",
            "post_sha256": _sha256_bytes(new_bytes) if (op_kind == "write" and new_bytes is not None) else "",
        }
        # Reverse diff goes from post-merge state -> pre-merge state
        rev_chunk = _make_unified_diff(rel, new_bytes if op_kind == "write" else None, pre_bytes)
        if rev_chunk:
            revert_diff_chunks.append(rev_chunk)

    revert_diff = "".join(revert_diff_chunks)
    (revert_dir / "revert_manifest.json").write_text(
        json.dumps(revert_manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    applied_rels: list[str] = []
    mutated_abs_paths: list[str] = []
    try:
        for rel, (op_kind, new_bytes) in sorted(planned_ops.items()):
            prim_abs = os.path.abspath(os.path.join(repo_root, rel.replace("/", os.sep)))
            if op_kind == "write":
                assert new_bytes is not None
                _atomic_write_bytes(prim_abs, new_bytes)
            elif op_kind == "delete":
                if os.path.exists(prim_abs):
                    os.unlink(prim_abs)
            applied_rels.append(rel)
            mutated_abs_paths.append(prim_abs)
    except Exception as exc:
        # Roll back already-applied files from revert backup immediately
        for done_rel in reversed(applied_rels):
            finfo = revert_manifest["files"][done_rel]
            p_abs = finfo["primary_abs"]
            try:
                if finfo["pre_existed"] and finfo["backup_abs"] and os.path.isfile(finfo["backup_abs"]):
                    _atomic_write_bytes(p_abs, Path(finfo["backup_abs"]).read_bytes())
                elif not finfo["pre_existed"] and os.path.exists(p_abs):
                    os.unlink(p_abs)
            except Exception:
                pass
        return {
            "ok": False,
            "gate": 4,
            "branch_id": branch_id,
            "rolled_back": True,
            "error": f"atomic apply failed and rolled back cleanly: {exc}",
        }

    # ---------- GATE 5: Persist `status='merged'` + Mandatory `file_mutations` Sync ----------
    staged_map[_META_REVERT_KEY] = revert_manifest
    con = _open_branch_db(init_schema=True)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "UPDATE ace_branches SET status='merged', revert_diff=?, staged_files_json=?, updated_at=? "
            "WHERE branch_id=?",
            (revert_diff, json.dumps(staged_map, ensure_ascii=False), time.time(), branch_id),
        )
        mut_count = _record_file_mutations(con, mutated_abs_paths, cid=row["root_cid"] or branch_id)
        con.execute("COMMIT")
    finally:
        con.close()

    # ---------- GATE 6: Cleanup Temporary Worktree / CoW Stage (Keep `revert/`!) ----------
    cleaned = False
    if cleanup_workspace:
        cleaned = _cleanup_branch_temp_dirs(row, keep_revert=True)

    return {
        "ok": True,
        "branch_id": branch_id,
        "status": "merged",
        "merge_strategy": merge_strategy,
        "merged_files": applied_rels,
        "mutations_recorded": mut_count,
        "diff_stat": diff_info["diff_stat"],
        "verify_rc": verify_rc,
        "cleaned_workspace": cleaned,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _cleanup_branch_temp_dirs(row: dict[str, Any], keep_revert: bool = True) -> bool:
    bid = row["branch_id"]
    repo_root = row["repo_root"]
    isolation = row["isolation_kind"]
    jail_root = row["jail_root"]
    branch_dir = ACE_BRANCHES_DIR / bid

    if isolation == "git_worktree" and jail_root and os.path.exists(jail_root):
        proc = _run_git(["-C", repo_root, "worktree", "remove", "--force", jail_root], timeout=30.0)
        if proc.returncode != 0 or os.path.exists(jail_root):
            _rmtree_force(jail_root)
            _run_git(["-C", repo_root, "worktree", "prune"], timeout=15.0)

    for sub in ("wt", "stage", "base", "base_snap", "shadow_verify"):
        sub_p = branch_dir / sub
        if sub_p.exists():
            _rmtree_force(sub_p)

    if not keep_revert and branch_dir.exists():
        _rmtree_force(branch_dir)
    return True


# -------------------- Revert & Abandon --------------------

def revert_branch(branch_id: str, force: bool = False) -> dict[str, Any]:
    """Revert a merged branch using its saved revert manifest/backup (or revert_diff) and sync file_mutations."""
    t0 = time.perf_counter()
    row = get_branch(branch_id)
    if not row:
        return {"ok": False, "branch_id": branch_id, "error": f"branch not found: {branch_id}"}
    if row["status"] != "merged":
        return {
            "ok": False,
            "branch_id": branch_id,
            "status": row["status"],
            "error": f"only 'merged' branches can be reverted (current status='{row['status']}')",
        }

    repo_root = row["repo_root"]
    staged_map = _load_staged_map(row["staged_files_json"])
    manifest = staged_map.get(_META_REVERT_KEY)
    if not isinstance(manifest, dict):
        mf_file = ACE_BRANCHES_DIR / branch_id / "revert" / "revert_manifest.json"
        if mf_file.is_file():
            manifest = json.loads(mf_file.read_text(encoding="utf-8"))

    reverted_files: list[str] = []
    mutated_abs: list[str] = []

    if isinstance(manifest, dict) and isinstance(manifest.get("files"), dict):
        files_dict = manifest["files"]
        # Drift safety check unless force=True
        if not force:
            drifted: list[str] = []
            for rel, finfo in files_dict.items():
                if _is_ignored_bytecode_path(rel):
                    continue
                p_abs = finfo["primary_abs"]
                if finfo.get("post_existed"):
                    if not os.path.isfile(p_abs):
                        drifted.append(f"{rel} (deleted since merge)")
                    elif finfo.get("post_sha256") and _sha256_file(p_abs) != finfo["post_sha256"]:
                        drifted.append(f"{rel} (modified since merge)")
                else:
                    if os.path.isfile(p_abs):
                        drifted.append(f"{rel} (recreated since merge)")
            if drifted:
                return {
                    "ok": False,
                    "branch_id": branch_id,
                    "drifted_files": drifted,
                    "error": f"post-merge drift detected on {len(drifted)} file(s); pass force=True to overwrite",
                }

        for rel, finfo in sorted(files_dict.items()):
            if _is_ignored_bytecode_path(rel):
                continue
            p_abs = finfo["primary_abs"]
            if finfo.get("pre_existed"):
                bk = finfo.get("backup_abs") or ""
                if not bk or not os.path.isfile(bk):
                    return {
                        "ok": False,
                        "branch_id": branch_id,
                        "error": f"backup blob missing for {rel}; fallback to git apply revert_diff",
                    }
                _atomic_write_bytes(p_abs, Path(bk).read_bytes())
            else:
                if os.path.exists(p_abs):
                    os.unlink(p_abs)
            reverted_files.append(rel)
            mutated_abs.append(p_abs)
    elif row["revert_diff"]:
        # Fallback: apply stored revert_diff via git apply
        rev_bytes = row["revert_diff"].encode("utf-8")
        chk = _run_git(["-C", repo_root, "apply", "--check", "-"], input_bytes=rev_bytes, timeout=20.0)
        if chk.returncode != 0:
            return {
                "ok": False,
                "branch_id": branch_id,
                "error": f"revert_diff check failed: {chk.stderr.decode('utf-8', errors='replace').strip()}",
            }
        ap = _run_git(["-C", repo_root, "apply", "-"], input_bytes=rev_bytes, timeout=20.0)
        if ap.returncode != 0:
            return {
                "ok": False,
                "branch_id": branch_id,
                "error": f"revert_diff apply failed: {ap.stderr.decode('utf-8', errors='replace').strip()}",
            }
        for ln in row["revert_diff"].splitlines():
            if ln.startswith("diff --git a/"):
                rel = ln[len("diff --git a/"):].split(" b/", 1)[0]
                reverted_files.append(rel)
                mutated_abs.append(os.path.abspath(os.path.join(repo_root, rel.replace("/", os.sep))))
    else:
        return {"ok": False, "branch_id": branch_id, "error": "no revert manifest or revert_diff stored"}

    con = _open_branch_db(init_schema=True)
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("UPDATE ace_branches SET status='reverted', updated_at=? WHERE branch_id=?", (time.time(), branch_id))
        mut_count = _record_file_mutations(con, mutated_abs, cid=row["root_cid"] or branch_id)
        con.execute("COMMIT")
    finally:
        con.close()

    return {
        "ok": True,
        "branch_id": branch_id,
        "status": "reverted",
        "reverted_files": reverted_files,
        "mutations_recorded": mut_count,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def abandon_branch(branch_id: str, reason: str = "", status: str = "abandoned") -> dict[str, Any]:
    """Clean up branch worktree/temp stage while preserving the full audit row + patch_diff in SQLite."""
    row = get_branch(branch_id)
    if not row:
        return {"ok": False, "branch_id": branch_id, "error": f"branch not found: {branch_id}"}
    if status not in ("abandoned", "rejected"):
        status = "abandoned"

    # Capture final diff before tearing down worktree/stage so dead-end experiment stays replayable!
    preserved_diff_bytes = len(row["patch_diff"] or "")
    if row["isolation_kind"] != "readonly" and row["jail_root"] and os.path.isdir(row["jail_root"]):
        try:
            d = capture_branch_diff(branch_id)
            preserved_diff_bytes = len(d["patch_diff"])
        except Exception:
            pass

    cleaned = _cleanup_branch_temp_dirs(row, keep_revert=False)
    summary = reason.strip() if reason else (row["reasoning_summary"] or f"Marked {status}")
    update_branch_audit(branch_id, status=status, reasoning_summary=summary)

    return {
        "ok": True,
        "branch_id": branch_id,
        "status": status,
        "cleaned_workspace": cleaned,
        "preserved_diff_bytes": preserved_diff_bytes,
        "reason": summary,
    }


# -------------------- Conservative Break-Even Discipline --------------------

def check_breakeven(
    root_tokens: int,
    expected_turns: int,
    bloat_tokens: int = 0,
    parallel_n: int = 1,
    is_code_edit: bool = True,
    remaining_root_turns: int = 15,
) -> dict[str, Any]:
    """Team 1 + Critic B conservative break-even discipline for Branch-and-Merge."""
    r = max(0, int(root_tokens))
    k = max(1, int(expected_turns))
    b = max(0, int(bloat_tokens))
    n = max(1, int(parallel_n))
    t_rem = max(0, int(remaining_root_turns))

    c_cold = 17_000  # Empirically measured median run_workflow turn-1 cold-start
    s_ret = 1_200    # Compact branch return summary tokens
    out_tok = 1_500  # Typical Neon XHigh output+think tokens per turn
    nat_growth = 2_000

    def _turn_cost(ctx: float, new_in: float, out_t: float) -> tuple[float, float]:
        mult = 2.0 if (ctx + new_in) > 200_000 else 1.0
        w1 = (new_in + 0.10 * ctx + 5.0 * out_t) * mult
        w2 = (new_in + 0.25 * ctx + 6.0 * out_t) * mult
        return w1, w2

    # Simulate Inline execution (all k*n turns occur inside Root!)
    inl_w1 = 0.0
    inl_w2 = 0.0
    ctx = float(r)
    per_turn_bloat = float(b) / max(1, k)
    for _ in range(k * n):
        new_in = max(800.0, per_turn_bloat)
        dw1, dw2 = _turn_cost(ctx, new_in, out_tok)
        inl_w1 += dw1
        inl_w2 += dw2
        ctx += new_in + out_tok
    for _ in range(t_rem):
        dw1, dw2 = _turn_cost(ctx, nat_growth, out_tok)
        inl_w1 += dw1
        inl_w2 += dw2
        ctx += nat_growth + out_tok

    # Simulate Branch execution (n isolated branches + 1 compact return into Root)
    br_w1 = 0.0
    br_w2 = 0.0
    # 1 Root launch turn (returns compacted summary for all n parallel branches in 1 wakeup!)
    lw1, lw2 = _turn_cost(float(r), 400.0, 500.0)
    br_w1 += lw1
    br_w2 += lw2
    for _ in range(n):
        b_ctx = 0.0
        for turn_i in range(k):
            new_in = float(c_cold) if turn_i == 0 else max(800.0, per_turn_bloat)
            dw1, dw2 = _turn_cost(b_ctx, new_in, out_tok)
            br_w1 += dw1
            br_w2 += dw2
            b_ctx += new_in + out_tok
    r_after = float(r) + float(s_ret * min(n, 3))
    for _ in range(t_rem):
        dw1, dw2 = _turn_cost(r_after, nat_growth, out_tok)
        br_w1 += dw1
        br_w2 += dw2
        r_after += nat_growth + out_tok

    delta_w1_pct = round(((br_w1 - inl_w1) / max(1.0, inl_w1)) * 100.0, 2)
    delta_w2_pct = round(((br_w2 - inl_w2) / max(1.0, inl_w2)) * 100.0, 2)

    warning = ""
    if r >= 200_000 and n == 1:
        warning = (
            "ANTI-PATTERN WARNING: Root is already >=200k (2x tier). "
            "Batch independent tasks with parallel_n>=2 or call /compact instead of spawning 1-by-1 sequential branches."
        )

    # Apply Critic B conservative rules (Spec §5.6)
    if n >= 2:
        should_branch = True
        rule = "parallel_fanout"
        mode_hint = "compete" if is_code_edit else "investigate"
        reason = f"N={n} parallel branches eliminate {n - 1} expensive Root wakeups (W1 {delta_w1_pct:+.1f}%)."
    elif r < 90_000 and k <= 4 and b < 25_000:
        should_branch = False
        rule = "inline_small_clean"
        mode_hint = "inline"
        reason = f"Root ({r:,} tok) <90k and small scope (k={k}, bloat={b:,}); cold-start ({c_cold:,}) makes inline cheaper (W1 {delta_w1_pct:+.1f}%)."
    elif r >= 140_000 and k >= 3:
        should_branch = True
        rule = "cliff_shield_2x"
        mode_hint = "implement" if is_code_edit else "investigate"
        reason = f"Root ({r:,} tok) >=140k with k={k} turns; branching shields Root from >200k 2x cliff (W1 {delta_w1_pct:+.1f}%)."
    elif b >= 40_000 and k >= 8 and t_rem >= 15:
        should_branch = True
        rule = "high_bloat_isolation"
        mode_hint = "implement" if is_code_edit else "investigate"
        reason = f"High bloat ({b:,} tok) over k={k} turns with {t_rem} remaining Root turns; isolation saves W1 {delta_w1_pct:+.1f}%."
    elif delta_w1_pct <= -10.0:
        should_branch = True
        rule = "conservative_w1_savings"
        mode_hint = "implement" if is_code_edit else "investigate"
        reason = f"Net W1 savings {delta_w1_pct:+.1f}% exceeds conservative 10% threshold."
    else:
        should_branch = False
        rule = "inline_default_conservative"
        mode_hint = "inline"
        reason = f"Projected W1 delta ({delta_w1_pct:+.1f}%) does not clear conservative branch threshold; work inline."

    return {
        "should_branch": should_branch,
        "recommended_mode": mode_hint,
        "rule": rule,
        "reason": reason,
        "warning": warning,
        "inline_w1": int(round(inl_w1)),
        "branch_w1": int(round(br_w1)),
        "delta_w1_pct": delta_w1_pct,
        "inline_w2": int(round(inl_w2)),
        "branch_w2": int(round(br_w2)),
        "delta_w2_pct": delta_w2_pct,
        "inputs": {
            "root_tokens": r,
            "expected_turns": k,
            "bloat_tokens": b,
            "parallel_n": n,
            "is_code_edit": bool(is_code_edit),
            "remaining_root_turns": t_rem,
        },
    }


# -------------------- Query / List / Inspect --------------------

def list_branches(
    repo_root: str | None = None,
    status: str | None = None,
    query: str | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    con = _open_branch_db(init_schema=True)
    try:
        lim = max(1, min(int(limit or 20), 100))
        where: list[str] = []
        params: list[Any] = []

        if repo_root:
            rid, _ = ace_repo_id(repo_root)
            where.append("b.repo_id = ?")
            params.append(rid)
        if status:
            where.append("b.status = ?")
            params.append(status)

        if query and query.strip():
            q_terms = re.findall(r"[A-Za-z0-9_а-яА-ЯёЁ]+", query)
            fts_q = " ".join(f'"{t}"' for t in q_terms[:8])
            if fts_q:
                where_sql = (" AND " + " AND ".join(where)) if where else ""
                sql = (
                    "SELECT b.branch_id, b.status, b.mode, b.isolation_kind, b.repo_root, b.goal, "
                    "       b.verify_rc, b.reasoning_summary, b.created_at, b.updated_at "
                    "FROM ace_branches_fts f "
                    "JOIN ace_branches b ON b.rowid = f.rowid "
                    f"WHERE ace_branches_fts MATCH ?{where_sql} "
                    "ORDER BY bm25(ace_branches_fts), b.updated_at DESC LIMIT ?"
                )
                cur = con.execute(sql, [fts_q] + params + [lim])
                return [dict(zip([d[0] for d in cur.description], r)) for r in cur.fetchall()]

        where_sql = ("WHERE " + " AND ".join(where)) if where else ""
        sql = (
            "SELECT b.branch_id, b.status, b.mode, b.isolation_kind, b.repo_root, b.goal, "
            "       b.verify_rc, b.reasoning_summary, b.created_at, b.updated_at "
            f"FROM ace_branches b {where_sql} "
            "ORDER BY b.updated_at DESC LIMIT ?"
        )
        cur = con.execute(sql, params + [lim])
        return [dict(zip([d[0] for d in cur.description], r)) for r in cur.fetchall()]
    finally:
        con.close()


# -------------------- MCP Tool Handler --------------------

def _resolve_repo_root(args: dict[str, Any], meta: dict[str, Any]) -> str:
    raw = str(args.get("repo_root") or args.get("path") or "").strip()
    if raw:
        return _clean_path_arg(raw)
    ws = meta.get("workspace_paths") or []
    if isinstance(ws, list) and ws:
        return _clean_path_arg(str(ws[0]))
    return os.getcwd()


def handle_branch_tool(args: dict[str, Any], meta: dict[str, Any] | None = None) -> str:
    """MCP `branch` tool handler (`mcp_ace_branch`). Always returns compact text (errors start with 'ERROR:')."""
    meta = meta or {}
    action = str(args.get("action") or "list").strip().lower()
    bid = str(args.get("branch_id") or "").strip()

    try:
        if action in ("list", "search"):
            repo_filter = _resolve_repo_root(args, meta) if args.get("repo_root") or args.get("repo_only") else None
            rows = list_branches(
                repo_root=repo_filter,
                status=str(args.get("status") or "").strip() or None,
                query=str(args.get("query") or "").strip() or None,
                limit=int(args.get("limit") or 20),
            )
            if not rows:
                return "ACE BRANCHES (0): no matching branches in ledger."
            lines = [f"ACE BRANCHES ({len(rows)}):"]
            for r in rows:
                vrc = "n/a" if r["verify_rc"] is None else str(r["verify_rc"])
                goal_s = (r["goal"] or "").replace("\n", " ")[:90]
                lines.append(
                    f"- {r['branch_id']} | {r['status']} | {r['mode']}/{r['isolation_kind']} | "
                    f"verify_rc={vrc} | {goal_s}"
                )
            return _clamp_text("\n".join(lines))

        if action == "create":
            goal = str(args.get("goal") or "").strip() or "isolated branch"
            repo_root = _resolve_repo_root(args, meta)
            res = create_branch(
                repo_root=repo_root,
                goal=goal,
                mode=str(args.get("mode") or "implement"),
                target_files=args.get("target_files") if isinstance(args.get("target_files"), list) else None,
                stage_src=bool(args.get("stage_src", False)),
                verify_cmd=str(args.get("verify_cmd") or ""),
                root_cid=str(meta.get("root_cid") or ""),
                parent_cid=str(meta.get("cid") or ""),
                force_cow=bool(args.get("force_cow", False)),
            )
            return _clamp_text(json.dumps(res, ensure_ascii=False, indent=2))

        if action == "inspect":
            if not bid:
                return "ERROR: 'branch_id' is required for action='inspect'."
            row = get_branch(bid)
            if not row:
                return f"ERROR: branch not found: {bid}"
            staged_map = _load_staged_map(row["staged_files_json"])
            staged_files = [k for k in staged_map if k not in _RESERVED_STAGE_KEYS]
            adds, dels = _diff_stats(row["patch_diff"] or "")
            out = [
                f"BRANCH: {row['branch_id']}  status={row['status']}  mode={row['mode']}  isolation={row['isolation_kind']}",
                f"repo_root: {row['repo_root']}  (repo_id={row['repo_id']})",
                f"jail_root: {row['jail_root'] or '(none)'}",
                f"goal: {row['goal']}",
                f"base_sha: {row['base_sha'] or '(non-git)'}  dirty_base_bytes={len(row['dirty_base_patch'] or '')}",
                f"diff: {len(row['patch_diff'] or '')} B (+{adds}/-{dels})  revert_diff={len(row['revert_diff'] or '')} B",
                f"staged_files ({len(staged_files)}): {', '.join(staged_files[:20])}"
                + (f" (+{len(staged_files) - 20} more)" if len(staged_files) > 20 else ""),
                f"verify_cmd: {row['verify_cmd'] or '(none)'}  verify_rc={row['verify_rc']}",
            ]
            if row["reasoning_summary"]:
                out.append(f"reasoning: {row['reasoning_summary'][:1200]}")
            if row["evidence_json"] and row["evidence_json"] != "[]":
                out.append(f"evidence: {row['evidence_json'][:1200]}")
            if row["verify_output"]:
                out.append("verify_output_tail:\n" + row["verify_output"][-1500:])
            return _clamp_text("\n".join(out))

        if action == "stage":
            if not bid:
                return "ERROR: 'branch_id' is required for action='stage'."
            raw_paths = args.get("paths")
            if isinstance(raw_paths, str):
                raw_paths = [raw_paths]
            if not isinstance(raw_paths, list):
                single = args.get("path")
                raw_paths = [single] if single else []
            if not raw_paths:
                return "ERROR: 'paths' (or 'path') is required for action='stage'."
            row = get_branch(bid)
            if not row:
                return f"ERROR: branch not found: {bid}"
            lines = [f"STAGED FOR {bid}:"]
            any_err = False
            for p in raw_paths:
                p_s = str(p or "").strip()
                if not p_s:
                    continue
                abs_p = _clean_path_arg(p_s) if os.path.isabs(p_s) else os.path.abspath(os.path.join(row["repo_root"], p_s))
                ok, staged_abs, msg = auto_stage_cow_file(bid, abs_p)
                if ok:
                    lines.append(f"  OK: {staged_abs} ({msg})")
                else:
                    any_err = True
                    lines.append(f"  ERR: {p_s} -> {msg}")
            if any_err and len(lines) == 2:
                return "ERROR: " + lines[1].strip()
            return _clamp_text("\n".join(lines))

        if action == "diff":
            if not bid:
                return "ERROR: 'branch_id' is required for action='diff'."
            info = capture_branch_diff(bid)
            patch = info["patch_diff"]
            start = args.get("start")
            end = args.get("end")
            if start is not None or end is not None:
                p_lines = patch.splitlines()
                s_idx = max(1, int(start or 1)) - 1
                e_idx = min(len(p_lines), int(end or len(p_lines)))
                patch = "\n".join(p_lines[s_idx:e_idx])
            header = (
                f"BRANCH DIFF {bid} ({info['isolation_kind']}): {info['diff_stat']}\n"
                f"files: {', '.join(info['changed_files'][:30])}\n"
            )
            return _clamp_text(header + ("\n" + patch if patch else "\n(no diff)"))

        if action == "verify":
            if not bid:
                return "ERROR: 'branch_id' is required for action='verify'."
            v_cmd = args.get("verify_cmd")
            res = run_branch_verify(
                bid,
                verify_cmd=str(v_cmd) if v_cmd is not None else None,
                timeout=float(args.get("timeout") or 180.0),
            )
            return _clamp_text(json.dumps(res, ensure_ascii=False, indent=2))

        if action == "merge":
            if not bid:
                return "ERROR: 'branch_id' is required for action='merge'."
            res = merge_branch(
                bid,
                force=bool(args.get("force", False)),
                dry_run=bool(args.get("dry_run", False)),
            )
            if not res.get("ok"):
                return _clamp_text("ERROR: " + json.dumps(res, ensure_ascii=False))
            return _clamp_text(json.dumps(res, ensure_ascii=False, indent=2))

        if action == "revert":
            if not bid:
                return "ERROR: 'branch_id' is required for action='revert'."
            res = revert_branch(bid, force=bool(args.get("force", False)))
            if not res.get("ok"):
                return _clamp_text("ERROR: " + json.dumps(res, ensure_ascii=False))
            return _clamp_text(json.dumps(res, ensure_ascii=False, indent=2))

        if action == "abandon":
            if not bid:
                return "ERROR: 'branch_id' is required for action='abandon'."
            res = abandon_branch(bid, reason=str(args.get("reason") or ""))
            if not res.get("ok"):
                return _clamp_text("ERROR: " + json.dumps(res, ensure_ascii=False))
            return _clamp_text(json.dumps(res, ensure_ascii=False, indent=2))

        if action == "breakeven":
            res = check_breakeven(
                root_tokens=int(args.get("root_tokens") or 0),
                expected_turns=int(args.get("expected_turns") or 1),
                bloat_tokens=int(args.get("bloat_tokens") or 0),
                parallel_n=int(args.get("parallel_n") or 1),
                is_code_edit=bool(args.get("is_code_edit", True)),
                remaining_root_turns=int(args.get("remaining_root_turns") or 15),
            )
            return _clamp_text(json.dumps(res, ensure_ascii=False, indent=2))

        return f"ERROR: unknown branch action '{action}' (valid: list, inspect, stage, diff, merge, revert, abandon, breakeven, create, verify)"
    except Exception as exc:
        return f"ERROR: ace_branch {action} failed: {exc}"


# -------------------- CLI Entrypoint --------------------

def _cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ace_branch.py", description="ACE v6.0 Branch-and-Merge Isolation Engine")
    sub = parser.add_subparsers(dest="action", required=True)

    p_list = sub.add_parser("list", help="List/search branches")
    p_list.add_argument("--repo-root", default="")
    p_list.add_argument("--status", default="")
    p_list.add_argument("--query", default="")
    p_list.add_argument("--limit", type=int, default=20)

    p_create = sub.add_parser("create", help="Create isolated branch")
    p_create.add_argument("--repo-root", required=True)
    p_create.add_argument("--goal", default="isolated branch")
    p_create.add_argument("--mode", default="implement")
    p_create.add_argument("--target-file", action="append", default=[])
    p_create.add_argument("--stage-src", action="store_true")
    p_create.add_argument("--verify-cmd", default="")
    p_create.add_argument("--force-cow", action="store_true")

    p_ins = sub.add_parser("inspect", help="Inspect branch audit record")
    p_ins.add_argument("branch_id")

    p_stg = sub.add_parser("stage", help="Stage file(s) into CoW branch")
    p_stg.add_argument("branch_id")
    p_stg.add_argument("paths", nargs="+")

    p_diff = sub.add_parser("diff", help="Capture and print branch diff")
    p_diff.add_argument("branch_id")

    p_ver = sub.add_parser("verify", help="Run branch verify_cmd")
    p_ver.add_argument("branch_id")
    p_ver.add_argument("--verify-cmd", default=None)
    p_ver.add_argument("--timeout", type=float, default=180.0)

    p_mrg = sub.add_parser("merge", help="Run 6-gate merge on branch")
    p_mrg.add_argument("branch_id")
    p_mrg.add_argument("--force", action="store_true")
    p_mrg.add_argument("--dry-run", action="store_true")

    p_rev = sub.add_parser("revert", help="Revert a merged branch")
    p_rev.add_argument("branch_id")
    p_rev.add_argument("--force", action="store_true")

    p_ab = sub.add_parser("abandon", help="Abandon branch and preserve audit record")
    p_ab.add_argument("branch_id")
    p_ab.add_argument("--reason", default="")

    p_be = sub.add_parser("breakeven", help="Evaluate branch break-even economics")
    p_be.add_argument("--root-tokens", type=int, required=True)
    p_be.add_argument("--expected-turns", type=int, required=True)
    p_be.add_argument("--bloat-tokens", type=int, default=0)
    p_be.add_argument("--parallel-n", type=int, default=1)
    p_be.add_argument("--no-code-edit", action="store_true")

    ns = parser.parse_args(argv)
    call_args: dict[str, Any] = {"action": ns.action}
    if ns.action == "list":
        call_args.update({"repo_root": ns.repo_root, "status": ns.status, "query": ns.query, "limit": ns.limit})
    elif ns.action == "create":
        call_args.update({
            "repo_root": ns.repo_root,
            "goal": ns.goal,
            "mode": ns.mode,
            "target_files": ns.target_file,
            "stage_src": ns.stage_src,
            "verify_cmd": ns.verify_cmd,
            "force_cow": ns.force_cow,
        })
    elif ns.action in ("inspect", "diff"):
        call_args["branch_id"] = ns.branch_id
    elif ns.action == "stage":
        call_args.update({"branch_id": ns.branch_id, "paths": ns.paths})
    elif ns.action == "verify":
        call_args.update({"branch_id": ns.branch_id, "verify_cmd": ns.verify_cmd, "timeout": ns.timeout})
    elif ns.action == "merge":
        call_args.update({"branch_id": ns.branch_id, "force": ns.force, "dry_run": ns.dry_run})
    elif ns.action == "revert":
        call_args.update({"branch_id": ns.branch_id, "force": ns.force})
    elif ns.action == "abandon":
        call_args.update({"branch_id": ns.branch_id, "reason": ns.reason})
    elif ns.action == "breakeven":
        call_args.update({
            "root_tokens": ns.root_tokens,
            "expected_turns": ns.expected_turns,
            "bloat_tokens": ns.bloat_tokens,
            "parallel_n": ns.parallel_n,
            "is_code_edit": not ns.no_code_edit,
        })

    out = handle_branch_tool(call_args, {})
    print(out)
    return 1 if out.startswith("ERROR:") else 0


if __name__ == "__main__":
    raise SystemExit(_cli_main())
