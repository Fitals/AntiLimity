#!/usr/bin/env python3
"""Antigravity Context Engine (ACE v8.0) — Persistent Multi-Threaded Local Stdio MCP Server.

Zero external dependencies (Python 3.12 stdlib + optional vendored Tree-sitter via ace_common).
Binary-verified against Antigravity (`language_server.exe`):
  - Transport: strictly newline-delimited single-line UTF-8 JSON-RPC 2.0 on stdin/stdout (`b"\\n"`).
  - Raw tool names: "read", "grep", "exec", "memory", "graph", "vm" (6 eager, <=3,326 B)
    + "media", "branch" (2 lazy) -> exposed as `mcp_ace_<name>`.
  - Belt-and-suspenders eager loading: `_meta: {"antigravity/alwaysLoad": true}` + `mcp_config.json`.
  - Auto-scoping via `params._meta["antigravity.google/*"]` across root, subagents, swarm, and workflows.
  - Lock-free `BufferedAceStatePool` (thread-local WAL readers + batched seen_files flusher).
  - Multi-threaded `ThreadPoolExecutor(8)` + `stdout_lock` + `notifications/cancelled` process-tree kill.
  - Strict UTF-8 text cap <= 9,600 B (under Antigravity's 10,240 B ceiling) across ALL tools.
  - Proof-Carrying State Capsules (`PCSC v2`) for `memory(action='pack_handoff')` & `verify`.
"""

from __future__ import annotations

import atexit
import base64
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from typing import Any, Optional

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import ace_common
import ace_fts
import ace_outliner
import ace_ps_rewrite
import quota_media_sheets

CACHE_DIR = os.path.join(SCRIPTS_DIR, "ace_cache")
STATE_DB_PATH = os.path.join(CACHE_DIR, "ace_state.db")
PIDS_DIR = os.path.join(CACHE_DIR, "pids")
PID_FILE_PATH = os.path.join(PIDS_DIR, f"ace_mcp.{os.getpid()}.pid")
LEGACY_PID_FILE_PATH = os.path.join(CACHE_DIR, "ace_mcp.pid")

SUPPORTED_PROTOCOLS = {
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
}
DEFAULT_PROTOCOL = "2025-03-26"

MAX_MCP_UTF8_BYTES = ace_common.MAX_MCP_UTF8_BYTES  # 9,600 UTF-8 bytes (<10,240 B Antigravity cap)
TEXT_HARD_CAP = MAX_MCP_UTF8_BYTES  # Backward-compatible alias
EXEC_STREAM_CAP_BYTES = 20 * 1024 * 1024
EXEC_KEEP_RUNS = 150
EXEC_MAX_TOTAL_BYTES = 40 * 1024 * 1024

_STDOUT_LOCK = threading.Lock()
_ACTIVE_PROCS_LOCK = threading.Lock()
_ACTIVE_PROCS: dict[str, subprocess.Popen[bytes]] = {}
_SHUTTING_DOWN = threading.Event()
_FTS_ENGINE = ace_fts.AceFtsEngine(CACHE_DIR, STATE_DB_PATH)

_DIAG_RE = re.compile(
    r"(?i)(?:error\s+[A-Z]{1,4}\d+|fatal error|unresolved external|undefined reference|"
    r"traceback \(most recent call last\)|^\s*E\s+|FAILED\b|AssertionError|SyntaxError|"
    r"TypeError|ValueError|AttributeError|ImportError|NameError|RuntimeError|"
    r"Exception:|^\s*error(?:\[E\d+\])?:|FAILURE:|BUILD FAILED|CompileError|"
    r"\bwarning\s+[A-Z]{1,4}\d+|\berror:\s)"
)


def _log_err(msg: str) -> None:
    try:
        sys.stderr.write(f"[ace_mcp] {msg}\n")
        sys.stderr.flush()
    except Exception:
        pass


def _write_json_line(obj: dict[str, Any]) -> None:
    payload = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    with _STDOUT_LOCK:
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()


def _write_pid_file() -> None:
    try:
        os.makedirs(PIDS_DIR, exist_ok=True)
        tmp = PID_FILE_PATH + ".tmp"
        data = json.dumps({"pid": os.getpid(), "started_at": time.time(), "version": "8.0.0"})
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.replace(tmp, PID_FILE_PATH)
    except Exception as exc:
        _log_err(f"pid write failed: {exc}")


def _get_state_pool() -> ace_common.BufferedAceStatePool:
    return ace_common.get_state_pool(STATE_DB_PATH)


def _infer_repo_root_and_rel(abs_path: str, raw_root: str, meta: dict[str, Any]) -> tuple[str, str]:
    """Resolve repo_root containing abs_path and compute POSIX relative path."""
    cand_roots: list[str] = []
    if raw_root:
        cand_roots.append(_resolve_path(raw_root, meta))
    git_rt = ace_common.find_git_root_fast(abs_path)
    if git_rt:
        cand_roots.append(os.path.abspath(git_rt))
    ws_paths = meta.get("workspace_paths") or []
    if ws_paths:
        cand_roots.append(os.path.abspath(ws_paths[0]))
    cand_roots.append(os.path.dirname(abs_path))

    abs_norm = _norm_key(abs_path)
    for rt in cand_roots:
        if not rt or not os.path.isdir(rt):
            continue
        rt_abs = os.path.abspath(rt)
        rt_norm = _norm_key(rt_abs).rstrip("\\/")
        if abs_norm == rt_norm or abs_norm.startswith(rt_norm + os.sep) or abs_norm.startswith(rt_norm + "/"):
            try:
                rel = os.path.relpath(abs_path, rt_abs).replace("\\", "/")
                if rel and not rel.startswith(".."):
                    return rt_abs, rel
            except ValueError:
                continue
    parent = os.path.dirname(abs_path)
    return parent, os.path.basename(abs_path)


def _remove_pid_file() -> None:
    try:
        if os.path.exists(PID_FILE_PATH):
            os.unlink(PID_FILE_PATH)
    except Exception:
        pass
    try:
        if os.path.exists(LEGACY_PID_FILE_PATH):
            with open(LEGACY_PID_FILE_PATH, "r", encoding="utf-8") as fh:
                info = json.loads(fh.read())
            if info.get("pid") == os.getpid():
                os.unlink(LEGACY_PID_FILE_PATH)
    except Exception:
        pass


def _open_state_db(init_wal: bool = False) -> sqlite3.Connection:
    os.makedirs(CACHE_DIR, exist_ok=True)
    con = sqlite3.connect(STATE_DB_PATH, timeout=10.0, isolation_level=None)
    con.execute("PRAGMA busy_timeout=10000")
    con.execute("PRAGMA foreign_keys=ON")
    if init_wal:
        # Set auto_vacuum=INCREMENTAL BEFORE switching to WAL so brand-new DBs get auto_vacuum=2
        try:
            con.execute("PRAGMA auto_vacuum=INCREMENTAL")
        except Exception:
            pass
        con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    return con


def _init_state_db() -> None:
    con = _open_state_db(init_wal=True)
    try:
        try:
            con.execute("PRAGMA auto_vacuum=INCREMENTAL")
        except Exception:
            pass
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "CREATE TABLE IF NOT EXISTS memory_entries ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  root_cid TEXT NOT NULL,"
            "  key TEXT NOT NULL,"
            "  kind TEXT NOT NULL DEFAULT 'fact',"
            "  value TEXT NOT NULL,"
            "  files_json TEXT NOT NULL DEFAULT '[]',"
            "  agent_cid TEXT NOT NULL DEFAULT '',"
            "  agent_name TEXT NOT NULL DEFAULT '',"
            "  created_at REAL NOT NULL,"
            "  updated_at REAL NOT NULL,"
            "  UNIQUE(root_cid, key)"
            ")"
        )
        con.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5("
            "  key, kind, value, content='memory_entries', content_rowid='id', tokenize='unicode61'"
            ")"
        )
        con.execute(
            "CREATE TRIGGER IF NOT EXISTS memory_entries_ai AFTER INSERT ON memory_entries BEGIN "
            "  INSERT INTO memory_fts(rowid, key, kind, value) VALUES (new.id, new.key, new.kind, new.value); "
            "END"
        )
        con.execute(
            "CREATE TRIGGER IF NOT EXISTS memory_entries_ad AFTER DELETE ON memory_entries BEGIN "
            "  INSERT INTO memory_fts(memory_fts, rowid, key, kind, value) VALUES ('delete', old.id, old.key, old.kind, old.value); "
            "END"
        )
        con.execute(
            "CREATE TRIGGER IF NOT EXISTS memory_entries_au AFTER UPDATE ON memory_entries BEGIN "
            "  INSERT INTO memory_fts(memory_fts, rowid, key, kind, value) VALUES ('delete', old.id, old.key, old.kind, old.value); "
            "  INSERT INTO memory_fts(rowid, key, kind, value) VALUES (new.id, new.key, new.kind, new.value); "
            "END"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS seen_files ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  root_cid TEXT NOT NULL,"
            "  norm_path TEXT NOT NULL,"
            "  mtime_ns INTEGER NOT NULL,"
            "  size_bytes INTEGER NOT NULL,"
            "  agent_cid TEXT NOT NULL DEFAULT '',"
            "  mode TEXT NOT NULL DEFAULT 'outline',"
            "  range_str TEXT NOT NULL DEFAULT '',"
            "  ts REAL NOT NULL"
            ")"
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_seen_files_path ON seen_files(norm_path, ts)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_seen_files_root ON seen_files(root_cid, ts)")
        con.execute(
            "CREATE TABLE IF NOT EXISTS file_mutations ("
            "  norm_path TEXT PRIMARY KEY,"
            "  mutated_at_ns INTEGER NOT NULL,"
            "  cid TEXT NOT NULL DEFAULT ''"
            ")"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS exec_runs ("
            "  run_id TEXT PRIMARY KEY,"
            "  root_cid TEXT NOT NULL,"
            "  agent_cid TEXT NOT NULL DEFAULT '',"
            "  cmd TEXT NOT NULL,"
            "  cwd TEXT NOT NULL,"
            "  rc INTEGER NOT NULL,"
            "  duration_ms INTEGER NOT NULL,"
            "  total_lines INTEGER NOT NULL,"
            "  total_bytes INTEGER NOT NULL,"
            "  stdout_text TEXT NOT NULL,"
            "  stderr_text TEXT NOT NULL,"
            "  combined_text TEXT NOT NULL,"
            "  created_at REAL NOT NULL"
            ")"
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_exec_runs_root ON exec_runs(root_cid, created_at)")
        con.execute(
            "CREATE TABLE IF NOT EXISTS handoffs ("
            "  handoff_id TEXT PRIMARY KEY,"
            "  root_cid TEXT NOT NULL,"
            "  created_at REAL NOT NULL,"
            "  summary_md TEXT NOT NULL,"
            "  stats_json TEXT NOT NULL DEFAULT '{}'"
            ")"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS vm_runs ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  root_cid TEXT NOT NULL,"
            "  agent_cid TEXT NOT NULL DEFAULT '',"
            "  mode TEXT NOT NULL DEFAULT 'query',"
            "  branch_id TEXT NOT NULL DEFAULT '',"
            "  duration_ms INTEGER NOT NULL DEFAULT 0,"
            "  created_at REAL NOT NULL"
            ")"
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_vm_runs_root ON vm_runs(root_cid, created_at)")
        con.execute("COMMIT")
        ace_common.ensure_ace_state_v6_schema(con)
    finally:
        con.close()


def _extract_meta(params: dict[str, Any]) -> dict[str, Any]:
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        meta = {}
    cid = str(meta.get("antigravity.google/conversation_id") or "")
    root_cid = str(meta.get("antigravity.google/root_conversation_id") or cid or "default")
    parent_cid = str(meta.get("antigravity.google/parent_conversation_id") or "")
    artifacts_dir = str(meta.get("antigravity.google/artifacts_dir") or "")
    agent_name = str(meta.get("antigravity.google/agent_name") or "")
    ws = meta.get("antigravity.google/workspace_paths")
    ws_paths: list[str] = []
    if isinstance(ws, list):
        ws_paths = [str(p) for p in ws if p]
    elif isinstance(ws, str) and ws:
        ws_paths = [ws]
    return {
        "cid": cid,
        "root_cid": root_cid,
        "parent_cid": parent_cid,
        "artifacts_dir": artifacts_dir,
        "agent_name": agent_name,
        "workspace_paths": ws_paths,
    }


def _resolve_path(path_str: str, meta: dict[str, Any]) -> str:
    p = path_str.strip()
    if p.startswith("file:///"):
        from urllib.parse import unquote
        p = unquote(p[8:]).replace("/", os.sep)
    ws_paths = meta.get("workspace_paths") or []
    if not os.path.isabs(p) and ws_paths:
        p = os.path.join(ws_paths[0], p)
    return os.path.abspath(p)


def _norm_key(abs_path: str) -> str:
    return os.path.normcase(os.path.abspath(abs_path))


def _spill_to_handle(root_cid: str, content: str, label: str = "") -> str | None:
    con = _open_state_db()
    try:
        res = ace_common.store_handle(con, root_cid, content, kind="spill", label=label)
        return str(res.get("handle_id") or "") or None
    except Exception as exc:
        _log_err(f"handle spill err: {exc}")
        return None
    finally:
        con.close()


def _clamp_text(
    text: str,
    cap: int = MAX_MCP_UTF8_BYTES,
    meta: dict[str, Any] | None = None,
    label: str = "",
    allow_spill: bool = True,
) -> str:
    limit = min(int(cap), MAX_MCP_UTF8_BYTES)
    spill_fn = None
    if allow_spill and meta is not None:
        rcid = str(meta.get("root_cid") or "default")
        spill_fn = lambda full_txt, lbl="": _spill_to_handle(rcid, full_txt, lbl or label)
    return ace_common.clamp_utf8_bytes(text, max_bytes=limit, spill_fn=spill_fn, label=label)


def _check_files_staleness(files_json: str, mutations: dict[str, int]) -> list[str]:
    stale: list[str] = []
    try:
        items = json.loads(files_json or "[]")
    except Exception:
        return stale
    if not isinstance(items, list):
        return stale
    for it in items:
        if not isinstance(it, dict):
            continue
        p = it.get("path") or ""
        np = it.get("norm_path") or (_norm_key(p) if p else "")
        if not np:
            continue
        rec_mtime = int(it["mtime_ns"]) if it.get("mtime_ns") is not None else 0
        rec_size = int(it["size_bytes"]) if it.get("size_bytes") is not None else -1
        rec_ts_ns = int(it["recorded_at_ns"]) if it.get("recorded_at_ns") is not None else 0
        try:
            st = os.stat(p if p else np)
            if st.st_mtime_ns != rec_mtime or st.st_size != rec_size:
                stale.append(os.path.basename(p or np))
                continue
        except OSError:
            stale.append(os.path.basename(p or np) + "(missing)")
            continue
        if mutations.get(np, 0) > rec_ts_ns and rec_ts_ns > 0:
            stale.append(os.path.basename(p or np))
    return stale


def _load_mutations_map(con: sqlite3.Connection) -> dict[str, int]:
    rows = con.execute("SELECT norm_path, mutated_at_ns FROM file_mutations").fetchall()
    return {r[0]: int(r[1]) for r in rows}


def _decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1251")
        except UnicodeDecodeError:
            try:
                return raw.decode("cp866")
            except UnicodeDecodeError:
                return raw.decode("utf-8", errors="replace")


# -------------------- TOOL 1: read --------------------
def _tool_read(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    raw_items = args.get("items")
    if isinstance(raw_items, list) and len(raw_items) > 0:
        import ace_contracts
        ws_paths = meta.get("workspace_paths") or []
        ws_root = ws_paths[0] if ws_paths else os.getcwd()
        root_raw = str(args.get("root") or args.get("path") or "").strip()
        eff_root = _resolve_path(root_raw, meta) if root_raw else ws_root
        if os.path.isfile(eff_root):
            eff_root = os.path.dirname(eff_root)
        if not os.path.isdir(eff_root):
            return [{"type": "text", "text": f"ERROR: root directory not found: {eff_root}"}]
        def_mode = str(args.get("mode") or "contract").strip().lower()
        raw_mb = args.get("max_bytes")
        mb = min(max(512, int(raw_mb)), 9_200) if raw_mb is not None else 9_200
        str_items = [str(it) for it in raw_items if str(it or "").strip()]
        if not str_items:
            return [{"type": "text", "text": "ERROR: 'items' must contain at least one non-empty item spec."}]
        bres = ace_contracts.batch_read(eff_root, str_items, default_mode=def_mode, max_bytes=mb)
        try:
            pool = _get_state_pool()
            rcid_val = str(meta.get("root_cid") or meta.get("cid") or "default")
            acid_val = str(meta.get("cid") or meta.get("root_cid") or "")
            for pm in (bres.get("per_item_meta") or []):
                rel_p = str(pm.get("rel") or "")
                if not rel_p:
                    continue
                cand_abs = os.path.abspath(os.path.join(eff_root, rel_p.replace("/", os.sep)))
                if os.path.isfile(cand_abs):
                    pool.enqueue_seen(
                        root_cid=rcid_val,
                        abs_path=cand_abs,
                        mode=str(pm.get("mode") or def_mode),
                        range_str=str(pm.get("mode") or def_mode),
                        agent_cid=acid_val,
                    )
        except Exception as exc:
            _log_err(f"batch_read seen_files err: {exc}")
        return [{"type": "text", "text": _clamp_text(str(bres.get("text") or ""), cap=MAX_MCP_UTF8_BYTES, meta=meta, allow_spill=False)}]

    raw_path = str(args.get("path") or "").strip()
    if not raw_path:
        return [{"type": "text", "text": "ERROR: 'path' or non-empty 'items' is required."}]

    # ACE v7.0/v8.0: Virtual Context Handle dereferencing (@h:xx / vm_heap:<key>)
    if raw_path.startswith("@h:") or raw_path.startswith("vm_heap:"):
        start = max(1, int(args.get("start") or 1))
        end_arg = args.get("end")
        end = int(end_arg) if end_arg is not None else None
        con = _open_state_db()
        try:
            sl = ace_common.read_handle_slice(con, raw_path, start=start, end=end, max_utf8_bytes=8_900)
        finally:
            con.close()
        if sl is None:
            return [{"type": "text", "text": f"ERROR: handle not found: {raw_path}"}]
        lbl_part = f" label={sl['label']}" if sl["label"] else ""
        kb_str = f"{sl['total_bytes'] / 1024.0:.1f}"
        hdr = (
            f"HANDLE: {sl['handle_id']} [{sl['kind']}]{lbl_part} "
            f"(lines {sl['start']}-{sl['end']} of {sl['total_lines']}, {kb_str} KB / {sl['total_bytes']} B)"
        )
        parts = [hdr]
        if sl["text"]:
            parts.append(sl["text"])
        else:
            parts.append(f"(empty slice; total_lines={sl['total_lines']})")
        if sl["has_more"] and sl["next_start"] is not None:
            ns = int(sl["next_start"])
            ne = min(int(sl["total_lines"]), ns + 119)
            parts.append(
                f"... (next_start={ns}, total_lines={sl['total_lines']}; "
                f"mcp_ace_read(path='{sl['handle_id']}', start={ns}, end={ne}))"
            )
        return [{"type": "text", "text": _clamp_text("\n".join(parts), meta=meta, allow_spill=False)}]

    raw_root = str(args.get("root") or "").strip()
    if raw_root and not os.path.isabs(raw_path) and not raw_path.startswith("file:///"):
        abs_path = os.path.abspath(os.path.join(_resolve_path(raw_root, meta), raw_path))
    else:
        abs_path = _resolve_path(raw_path, meta)
    if not os.path.isfile(abs_path):
        return [{"type": "text", "text": f"ERROR: file not found: {abs_path}"}]

    mode = str(args.get("mode") or "outline").strip().lower()
    st = os.stat(abs_path)
    np = _norm_key(abs_path)

    # Lock-free BufferedAceStatePool: queue seen_files and check fresh ace_memory notes without BEGIN IMMEDIATE!
    mem_note = ""
    if mode == "lines":
        range_tag = f"{args.get('start', 1)}-{args.get('end', '')}"
    elif mode == "symbol":
        range_tag = f"sym:{args.get('symbol', '')}"
    else:
        range_tag = mode

    try:
        pool = _get_state_pool()
        mem_rows = pool.record_seen_and_check_mem(
            abs_path,
            root_cid=str(meta.get("root_cid") or meta.get("cid") or "default"),
            mode=mode,
            range_str=range_tag,
            agent_cid=str(meta.get("cid") or meta.get("root_cid") or ""),
        )
        mutations = pool.get_mutations_snapshot()
        fresh_keys = []
        for k, kind, fj in mem_rows:
            try:
                flist = json.loads(fj or "[]")
            except Exception:
                continue
            if any(isinstance(x, dict) and x.get("norm_path") == np for x in flist):
                if not _check_files_staleness(fj, mutations):
                    fresh_keys.append(f"{kind}:{k}")
        if fresh_keys:
            mem_note = (
                f"\n[ACE note: {len(fresh_keys)} fresh memory entries exist for this exact file version "
                f"({', '.join(fresh_keys[:4])}); call mcp_ace_memory(action='search', query='{os.path.basename(abs_path)}')]"
            )
    except Exception as exc:
        _log_err(f"seen_files/mem pool check err: {exc}")

    base_name = os.path.basename(abs_path)

    if mode == "contract":
        import ace_contracts
        repo_root, rel_p = _infer_repo_root_and_rel(abs_path, raw_root, meta)
        raw_mb = args.get("max_bytes")
        cap = min(max(512, int(raw_mb)), 9_200) if raw_mb is not None else 9_200
        ext = os.path.splitext(abs_path)[1].lower()
        if ext in ace_contracts.EXT_TO_LANG:
            with ace_contracts.ContractCache(repo_root) as ccache:
                cdict, card = ccache.get_contract(rel_p)
            if _utf8_len(card + mem_note) > cap:
                card1 = ace_contracts.format_contract_card(cdict, level=1)
                card = card1 if _utf8_len(card1 + mem_note) <= cap else ace_contracts.format_contract_card(cdict, level=2)
            return [{"type": "text", "text": _clamp_text(card + mem_note, cap=min(cap, MAX_MCP_UTF8_BYTES), meta=meta, label=f"contract:{base_name}", allow_spill=False)}]
        bc = ace_contracts.read_with_breadcrumbs(repo_root, rel_p, 1, 120)
        return [{"type": "text", "text": _clamp_text(bc + mem_note, cap=min(cap, MAX_MCP_UTF8_BYTES), meta=meta, label=f"contract:{base_name}", allow_spill=False)}]

    if mode == "diff":
        cwd = os.path.dirname(abs_path)
        cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        p = subprocess.run(
            ["git", "diff", "--", abs_path],
            cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=10.0, creationflags=cflags,
        )
        out = _decode_bytes(p.stdout).strip()
        if not out:
            p2 = subprocess.run(
                ["git", "diff", "HEAD", "--", abs_path],
                cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=10.0, creationflags=cflags,
            )
            out = _decode_bytes(p2.stdout).strip()
        if not out:
            out = f"DIFF {abs_path}: (no uncommitted changes)"
        return [{"type": "text", "text": _clamp_text(out + mem_note, meta=meta, label=f"diff:{base_name}")}]

    if mode == "lines":
        import ace_contracts
        repo_root, rel_p = _infer_repo_root_and_rel(abs_path, raw_root, meta)
        start = max(1, int(args.get("start") or 1))
        end_arg = args.get("end")
        end_req = int(end_arg) if end_arg is not None else (start + 149)
        if end_req < start:
            end_req = start
        bc_raw = ace_contracts.read_with_breadcrumbs(repo_root, rel_p, start, end_req)
        bc_lines = bc_raw.splitlines()
        raw_mb = args.get("max_bytes")
        cap = min(max(512, int(raw_mb)), MAX_MCP_UTF8_BYTES) if raw_mb is not None else MAX_MCP_UTF8_BYTES
        mem_note_b = _utf8_len(mem_note)
        byte_budget = max(1_200, cap - mem_note_b - 180)
        if _utf8_len(bc_raw) <= byte_budget:
            return [{"type": "text", "text": _clamp_text(bc_raw + mem_note, cap=cap, meta=meta, label=f"lines:{base_name}", allow_spill=False)}]
        # Preserve enclosing-symbol breadcrumb at line 0 and budget-fit lines cleanly
        buf = [bc_lines[0]] if bc_lines else []
        cur_bytes = (_utf8_len(buf[0]) + 1) if buf else 0
        last_shown = start - 1
        m_tot = re.search(r"\(total (\d+) lines\)", buf[0]) if buf else None
        total = int(m_tot.group(1)) if m_tot else len(bc_lines)
        for row in bc_lines[1:]:
            row_b = _utf8_len(row) + 1
            if cur_bytes + row_b > byte_budget:
                if last_shown < start:
                    avail = max(180, byte_budget - cur_bytes - 32)
                    buf.append(ace_common._truncate_utf8_head(row, avail) + " ...[line clamped]")
                    last_shown = start
                break
            buf.append(row)
            cur_bytes += row_b
            m_ln = re.match(r"^\s*(\d+):", row)
            if m_ln:
                last_shown = int(m_ln.group(1))
        if last_shown < total:
            buf.append(f"... (next_start={last_shown + 1}, total_lines={total})")
        return [{"type": "text", "text": _clamp_text("\n".join(buf) + mem_note, cap=cap, meta=meta, label=f"lines:{base_name}", allow_spill=False)}]

    res, text = ace_outliner.outline_file(abs_path)

    if mode == "symbol":
        sym_q_raw = str(args.get("symbol") or "").strip()
        if not sym_q_raw:
            return [{"type": "text", "text": "ERROR: 'symbol' is required for mode='symbol'."}]
        # ACE v7.0: Full multi-symbol batching; outputs >9,600 UTF-8 B automatically spill verbatim to @h:xx!
        sym_queries = [q.strip() for q in sym_q_raw.split(",") if q.strip()]
        all_lines = text.splitlines()
        sections: list[str] = []
        per_sym_cap = 48_000
        for sym_q in sym_queries[:8]:
            matches = ace_outliner.find_symbols(res, sym_q)
            if not matches:
                sections.append(f"No symbol matching '{sym_q}' in {abs_path} (total symbols={len(res.symbols)}).")
                continue
            if len(matches) > 1:
                lines_out = [f"Multiple symbols ({len(matches)}) match '{sym_q}' in {abs_path}:"]
                for m in matches[:20]:
                    lines_out.append(f"  L{m.start_line}-{m.end_line} [{m.kind}] {m.qualname}: {m.signature}")
                sections.append("\n".join(lines_out))
                continue
            m = matches[0]
            lo = max(1, m.start_line)
            hi = min(len(all_lines), m.end_line)
            buf = [f"SYMBOL: {m.qualname} [{m.kind}] L{lo}-{hi} in {abs_path}"]
            if res.warning and not sections:
                buf.append(res.warning)
            cur_bytes = sum(len(x.encode("utf-8", errors="replace")) + 1 for x in buf)
            last_shown = lo - 1
            for ln_no in range(lo, hi + 1):
                row = f"{ln_no}: {all_lines[ln_no - 1]}"
                row_b = len(row.encode("utf-8", errors="replace")) + 1
                if cur_bytes + row_b > per_sym_cap:
                    buf.append(f"... (capped at L{last_shown}; continue with mode='lines', start={last_shown + 1}, end={hi})")
                    break
                buf.append(row)
                cur_bytes += row_b
                last_shown = ln_no
            sections.append("\n".join(buf))
        return [{"type": "text", "text": _clamp_text("\n\n".join(sections) + mem_note, meta=meta, label=f"sym:{base_name}:{sym_q_raw[:32]}")}]

    # Default: outline (full outline up to 48 KB; >9,600 B auto-spills verbatim to @h:xx!)
    out = ace_outliner.format_outline(res, abs_path, max_chars=48_000)
    return [{"type": "text", "text": _clamp_text(out + mem_note, meta=meta, label=f"outline:{base_name}")}]


# -------------------- TOOL 2: grep --------------------
def _tool_grep(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    ws_paths = meta.get("workspace_paths") or []
    ws_root = ws_paths[0] if ws_paths else os.getcwd()
    raw_queries = args.get("queries")
    if isinstance(raw_queries, list) and len(raw_queries) > 0:
        import ace_contracts
        root_raw = str(args.get("root") or args.get("path") or "").strip()
        eff_root = _resolve_path(root_raw, meta) if root_raw else ws_root
        if os.path.isfile(eff_root):
            eff_root = os.path.dirname(eff_root)
        if not os.path.isdir(eff_root):
            return [{"type": "text", "text": f"ERROR: root directory not found: {eff_root}"}]
        raw_mb = args.get("max_bytes")
        mb = min(max(512, int(raw_mb)), 9_200) if raw_mb is not None else 9_200
        glob_pat = str(args.get("glob") or "").strip() or None
        is_regex = bool(args.get("regex", False))
        lim = int(args.get("limit") or 80)
        gres = ace_contracts.batch_grep(
            eff_root,
            raw_queries,
            max_bytes=mb,
            glob_pat=glob_pat,
            regex=is_regex,
            limit=lim,
        )
        return [{"type": "text", "text": _clamp_text(str(gres.get("text") or ""), cap=MAX_MCP_UTF8_BYTES, meta=meta, allow_spill=False)}]

    query = str(args.get("query") or "")
    if not query:
        return [{"type": "text", "text": "ERROR: 'query' or non-empty 'queries' is required."}]
    raw_path = str(args.get("path") or args.get("root") or "").strip()
    scan_dir: Optional[str] = None
    root_dir = ws_root
    if raw_path:
        resolved = _resolve_path(raw_path, meta)
        if not os.path.exists(resolved):
            return [{"type": "text", "text": f"ERROR: path not found: {resolved}"}]
        # If target is inside ws_root, keep workspace DB & scope scan_dir; else index target directly
        ws_norm = _norm_key(ws_root)
        res_norm = _norm_key(resolved)
        if res_norm == ws_norm or res_norm.startswith(ws_norm.rstrip(os.sep) + os.sep):
            root_dir = ws_root
            scan_dir = resolved
        else:
            root_dir = os.path.dirname(resolved) if os.path.isfile(resolved) else resolved
            scan_dir = resolved

    res = _FTS_ENGINE.search(
        root_dir=root_dir,
        query=query,
        scan_dir=scan_dir,
        is_regex=bool(args.get("regex", False)),
        glob_pat=str(args.get("glob") or "").strip() or None,
        limit=int(args.get("limit") or 25),
        context=int(args.get("context") if args.get("context") is not None else 1),
        max_chars=40_000,
    )
    return [{"type": "text", "text": _clamp_text(res, meta=meta, label=f"grep:{query[:40]}")}]


# -------------------- TOOL 3: exec --------------------
def _kill_proc_tree(pid: int) -> None:
    try:
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


def _dedup_diagnostics(lines: list[str], max_items: int = 35) -> list[str]:
    counts: Counter[str] = Counter()
    order: list[str] = []
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        if _DIAG_RE.search(s):
            norm = re.sub(r"\s+", " ", s)[:240]
            if norm not in counts:
                order.append(norm)
            counts[norm] += 1
    out = []
    for item in order[:max_items]:
        c = counts[item]
        out.append(f"  {item} (x{c})" if c > 1 else f"  {item}")
    return out


def _prune_exec_runs(con: sqlite3.Connection) -> None:
    rows = con.execute("SELECT run_id, total_bytes FROM exec_runs ORDER BY created_at DESC").fetchall()
    cum_bytes = 0
    to_del: list[str] = []
    for idx, (rid, tb) in enumerate(rows):
        cum_bytes += int(tb or 0)
        if idx == 0:
            continue
        if idx >= EXEC_KEEP_RUNS or cum_bytes > EXEC_MAX_TOTAL_BYTES:
            to_del.append(rid)
    for rid in to_del:
        con.execute("DELETE FROM exec_runs WHERE run_id=?", (rid,))


def _utf8_len(s: str) -> int:
    return len(s.encode("utf-8", errors="replace"))


def _format_exec_summary(
    hdr: str,
    diags: list[str],
    tail_slice: list[str],
    start_tail_ln: int,
    total_lines: int,
    footer: str,
    max_bytes: int = 8_200,
) -> str:
    """Assemble exec summary reserving UTF-8 bytes for header + footer BEFORE clamping diagnostics & tail."""
    cap = min(int(max_bytes), MAX_MCP_UTF8_BYTES)
    footer_b = _utf8_len(footer)
    body_budget = cap - footer_b - 1
    if body_budget <= 0:
        return ace_common._truncate_utf8_head(footer, cap, prefer_newline=False)

    hdr_clean = hdr
    if _utf8_len(hdr_clean) > body_budget:
        hdr_clean = ace_common._truncate_utf8_head(hdr_clean, body_budget, prefer_newline=False)

    rem = body_budget - _utf8_len(hdr_clean) - 1
    body_parts = [hdr_clean]

    if rem > 80:
        diag_hdr = "--- Diagnostics (deduplicated) ---"
        diag_full = ([diag_hdr] + diags) if diags else []
        tail_rows = [f"{start_tail_ln + i}: {ln[:260]}" for i, ln in enumerate(tail_slice)]
        tail_hdr = f"--- Tail (L{start_tail_ln}-{total_lines}) ---"
        tail_full = [tail_hdr] + tail_rows

        diag_full_s = "\n".join(diag_full)
        tail_full_s = "\n".join(tail_full)
        sep_b = 1 if (diag_full and tail_full) else 0
        total_need = _utf8_len(diag_full_s) + sep_b + _utf8_len(tail_full_s)

        if total_need <= rem:
            if diag_full:
                body_parts.extend(diag_full)
            body_parts.extend(tail_full)
        else:
            diag_used = 0
            if diag_full:
                tail_want = min(_utf8_len(tail_full_s), max(400, int(rem * 0.48)))
                diag_budget = max(240, rem - tail_want - 1)
                kept_d = [diag_hdr]
                cur_d = _utf8_len(diag_hdr)
                omit_reserve = 48
                omitted = 0
                for idx_d, dline in enumerate(diags):
                    lb = _utf8_len(dline) + 1
                    is_last = idx_d == len(diags) - 1
                    need_res = 0 if is_last else omit_reserve
                    if cur_d + lb + need_res > diag_budget:
                        if len(kept_d) == 1:
                            avail = max(64, diag_budget - cur_d - omit_reserve - 20)
                            kept_d.append(ace_common._truncate_utf8_head(dline, avail, prefer_newline=False) + " ...[clamped]")
                            cur_d = _utf8_len("\n".join(kept_d))
                            omitted = len(diags) - 1
                        else:
                            omitted = len(diags) - idx_d
                        break
                    kept_d.append(dline)
                    cur_d += lb
                if omitted > 0:
                    kept_d.append(f"  ... (+{omitted} more diagnostics omitted)")
                diag_block_s = "\n".join(kept_d)
                diag_used = _utf8_len(diag_block_s) + 1
                body_parts.extend(kept_d)

            tail_budget = rem - diag_used
            if tail_budget > 64 and tail_rows:
                kept_rev: list[tuple[int, str]] = []
                worst_th_b = _utf8_len(f"--- Tail (L{total_lines}-{total_lines}) ---") + 1
                cur_t = worst_th_b
                for i in range(len(tail_rows) - 1, -1, -1):
                    row = tail_rows[i]
                    rb = _utf8_len(row) + 1
                    if cur_t + rb > tail_budget:
                        if not kept_rev:
                            avail = max(32, tail_budget - worst_th_b - 18)
                            clamped_row = ace_common._truncate_utf8_head(row, avail, prefer_newline=False) + " ...[clamped]"
                            kept_rev.append((start_tail_ln + i, clamped_row))
                        break
                    kept_rev.append((start_tail_ln + i, row))
                    cur_t += rb
                if kept_rev:
                    kept_rev.reverse()
                    eff_start_ln = kept_rev[0][0]
                    body_parts.append(f"--- Tail (L{eff_start_ln}-{total_lines}) ---")
                    body_parts.extend(r for _, r in kept_rev)

    body = "\n".join(body_parts)
    if _utf8_len(body) > body_budget:
        note = "\n... [output clamped]"
        note_b = _utf8_len(note)
        if body_budget > note_b + 32:
            body = ace_common._truncate_utf8_head(body, body_budget - note_b, prefer_newline=True) + note
        else:
            body = ace_common._truncate_utf8_head(body, body_budget, prefer_newline=False)
    return f"{body}\n{footer}"


def _tool_exec(args: dict[str, Any], meta: dict[str, Any], req_id_key: str) -> list[dict[str, Any]]:
    action = str(args.get("action") or "run").strip().lower()

    if action == "list":
        con = _open_state_db()
        try:
            rows = con.execute(
                "SELECT run_id, rc, duration_ms, total_lines, cmd FROM exec_runs WHERE root_cid=? ORDER BY created_at DESC LIMIT 20",
                (str(meta.get("root_cid") or meta.get("cid") or "default"),),
            ).fetchall()
        finally:
            con.close()
        if not rows:
            return [{"type": "text", "text": "No exec runs recorded in this session tree."}]
        lines = [f"Recent exec runs ({len(rows)}):"]
        for rid, rc, dur, tlines, cmd in rows:
            lines.append(f"  {rid} rc={rc} {dur}ms lines={tlines} cmd={cmd[:100]}")
        return [{"type": "text", "text": _clamp_text("\n".join(lines), meta=meta, label="exec:list")}]

    if action in ("slice", "grep"):
        rid = str(args.get("run_id") or "").strip()
        if not rid:
            return [{"type": "text", "text": "ERROR: 'run_id' is required."}]
        con = _open_state_db()
        try:
            row = con.execute(
                "SELECT cmd, rc, duration_ms, total_lines, combined_text FROM exec_runs WHERE run_id=?",
                (rid,),
            ).fetchone()
        finally:
            con.close()
        if not row:
            return [{"type": "text", "text": f"ERROR: run_id '{rid}' not found."}]
        cmd_s, rc, dur_ms, tlines, combined = row
        all_lines = combined.splitlines()
        if action == "slice":
            start = max(1, int(args.get("start") or 1))
            end = min(len(all_lines), int(args.get("end") or (start + 119)))
            buf = [f"RUN {rid} rc={rc} (stdout#{start}-#{end} of {len(all_lines)} lines)"]
            cur_bytes = len(buf[0].encode("utf-8", errors="replace")) + 1
            slice_budget = 9_000
            for ln_no in range(start, end + 1):
                entry = f"stdout#{ln_no} | {all_lines[ln_no - 1]}"
                entry_b = len(entry.encode("utf-8", errors="replace")) + 1
                if cur_bytes + entry_b > slice_budget:
                    if ln_no == start:
                        avail = max(180, slice_budget - cur_bytes - 48)
                        buf.append(ace_common._truncate_utf8_head(entry, avail) + " ...[line clamped]")
                        if ln_no < len(all_lines):
                            buf.append(f"... (continue with start={ln_no + 1})")
                    else:
                        buf.append(f"... (continue with start={ln_no})")
                    break
                buf.append(entry)
                cur_bytes += entry_b
            return [{"type": "text", "text": _clamp_text("\n".join(buf), meta=meta, allow_spill=False)}]
        else:
            pat = str(args.get("pattern") or "")
            if not pat:
                return [{"type": "text", "text": "ERROR: 'pattern' is required for action='grep'."}]
            try:
                rx = re.compile(pat, re.IGNORECASE)
            except re.error as exc:
                return [{"type": "text", "text": f"ERROR: invalid regex: {exc}"}]
            hits = []
            for idx, ln in enumerate(all_lines, 1):
                if rx.search(ln):
                    hits.append(f"{idx}: {ln[:260]}")
                    if len(hits) >= 80:
                        break
            hdr = f"RUN {rid} grep /{pat}/ hits={len(hits)} (of {len(all_lines)} lines)"
            return [{"type": "text", "text": _clamp_text(hdr + "\n" + ("\n".join(hits) if hits else "(no matches)"), meta=meta, label=f"exec_grep:{rid}")}]

    if action == "diagnose":
        cmd = str(args.get("cmd") or "").strip()
        if not cmd:
            return [{"type": "text", "text": "ERROR: 'cmd' is required for action='diagnose'."}]
        cwd_raw = str(args.get("cwd") or "").strip()
        ws_paths = meta.get("workspace_paths") or []
        cwd_resolved = _resolve_path(cwd_raw, meta) if cwd_raw else (ws_paths[0] if ws_paths else os.getcwd())
        if not os.path.isdir(cwd_resolved):
            return [{"type": "text", "text": f"ERROR: cwd does not exist: {cwd_resolved}"}]
        branch_id = str(args.get("branch_id") or "").strip()
        raw_to = args.get("timeout")
        timeout = max(1.0, min(float(raw_to) if raw_to is not None else 60.0, 280.0))
        root_cid = str(meta.get("root_cid") or meta.get("cid") or "default")
        try:
            import ace_vm
        except ImportError as exc:
            return [{"type": "text", "text": f"ERROR: ace_vm module unavailable: {exc}"}]
        diag_text = ace_vm.run_verify_diagnose(
            repo_root=cwd_resolved,
            cmd=cmd,
            branch_id=branch_id,
            timeout=timeout,
            root_cid=root_cid,
            max_bytes=9200,
        )
        return [{
            "type": "text",
            "text": _clamp_text(str(diag_text), cap=MAX_MCP_UTF8_BYTES, meta=meta, label="exec:diagnose", allow_spill=False),
        }]

    if action == "patch_verify":
        import ace_branch
        import ace_vm
        edits = args.get("edits")
        if not isinstance(edits, list) or not edits:
            return [{
                "type": "text",
                "text": (
                    "ERROR: 'edits' (non-empty list of {path, ops}) is required for action='patch_verify'.\n"
                    + ace_vm.PATCH_VERIFY_SCHEMA_HINT
                ),
            }]
        cwd_raw = str(args.get("cwd") or "").strip()
        ws_paths = meta.get("workspace_paths") or []
        repo_root = _resolve_path(cwd_raw, meta) if cwd_raw else (ws_paths[0] if ws_paths else os.getcwd())
        if not os.path.isdir(repo_root):
            return [{"type": "text", "text": f"ERROR: cwd does not exist: {repo_root}"}]
        branch_id = str(args.get("branch_id") or "").strip()
        is_ro = bool(args.get("readonly")) or bool(meta.get("readonly"))
        jail_root = repo_root
        if branch_id:
            brow = ace_branch.get_branch(branch_id)
            if not brow:
                return [{"type": "text", "text": f"ERROR: SECURITY_GATE: branch_id '{branch_id}' not found."}]
            iso_kind = str(brow.get("isolation_kind") or "")
            if iso_kind == "readonly":
                return [{"type": "text", "text": f"ERROR: PermissionError: RO_SUBAGENT_WRITE_DENIED: branch_id '{branch_id}' is readonly."}]
            if str(brow.get("status") or "") not in ("active", "ready"):
                return [{"type": "text", "text": f"ERROR: SECURITY_GATE: branch_id '{branch_id}' has status='{brow.get('status')}'."}]
            row_repo = os.path.abspath(str(brow.get("repo_root") or ""))
            row_jail = os.path.abspath(str(brow.get("jail_root") or ""))
            if not row_jail or not os.path.isdir(row_jail):
                return [{"type": "text", "text": f"ERROR: SECURITY_GATE: branch_id '{branch_id}' jail_root unavailable."}]
            repo_norm = _norm_key(repo_root)
            row_repo_norm = _norm_key(row_repo)
            row_jail_norm = _norm_key(row_jail)
            if ace_branch._is_subpath(repo_norm, row_jail_norm) or ace_branch._is_subpath(
                _norm_key(os.path.realpath(repo_root)), _norm_key(os.path.realpath(row_jail))
            ):
                repo_root = row_repo
                repo_norm = row_repo_norm
            if repo_norm != row_repo_norm:
                return [{"type": "text", "text": f"ERROR: SECURITY_GATE: branch_id '{branch_id}' does not belong to repo '{repo_root}'."}]
            jail_root = row_jail

        raw_to = args.get("timeout")
        timeout = max(1.0, min(float(raw_to) if raw_to is not None else 30.0, 280.0))
        cmd_arg = args.get("cmd")
        pv = ace_vm.AtomicPatchAndVerify(repo_root=repo_root, jail_root=jail_root, readonly=is_ro)
        res = pv.apply(
            edits=edits,
            cmd=cmd_arg,
            auto_check=True,
            rollback_on_fail=True,
            timeout=timeout,
            is_ro_subagent=is_ro,
        )
        if res.get("ok"):
            # Record file_mutations for staleness tracking
            touched_abs = [d.get("abs_path") for d in (res.get("diffs") or []) if d.get("abs_path")]
            if touched_abs:
                now_ns = time.time_ns()
                con = _open_state_db()
                try:
                    con.execute("BEGIN IMMEDIATE")
                    for ap in touched_abs:
                        np_k = _norm_key(str(ap))
                        con.execute(
                            "INSERT INTO file_mutations(norm_path, mutated_at_ns, cid) VALUES (?, ?, ?) "
                            "ON CONFLICT(norm_path) DO UPDATE SET "
                            "mutated_at_ns = MAX(excluded.mutated_at_ns, file_mutations.mutated_at_ns), "
                            "cid = CASE WHEN excluded.mutated_at_ns >= file_mutations.mutated_at_ns THEN excluded.cid ELSE file_mutations.cid END",
                            (np_k, now_ns, str(meta.get("cid") or "")),
                        )
                    con.execute("COMMIT")
                except Exception as exc:
                    try:
                        con.execute("ROLLBACK")
                    except Exception:
                        pass
                    _log_err(f"patch_verify mutations err: {exc}")
                finally:
                    con.close()
            lines_out = [
                f"PATCH_VERIFY OK files={res['files_touched']} rc={res.get('verify_rc')} "
                f"apply_ms={res.get('apply_ms')} verify_ms={res.get('verify_ms')} branch={branch_id or 'none'}"
            ]
            if res.get("cow_staged_files"):
                lines_out.append("  cow_staged: " + ", ".join(res["cow_staged_files"]))
            for d in (res.get("diffs") or []):
                lines_out.append(f"  {d['path']}: +{d['added']}/-{d['removed']} ({len(d['hunks'])} hunks)")
            if res.get("verify_tail"):
                lines_out.append("--- Verify Tail ---")
                lines_out.extend(res["verify_tail"][-8:])
            return [{"type": "text", "text": _clamp_text("\n".join(lines_out), cap=9_200, meta=meta, allow_spill=False)}]

        err_lines = [
            f"ERROR: PATCH_VERIFY FAILED phase={res.get('phase')} rolled_back={res.get('rolled_back')} "
            f"rc={res.get('verify_rc')} elapsed_ms={res.get('elapsed_ms')}"
        ]
        if res.get("error"):
            err_lines.append(str(res["error"]))
        if res.get("diagnostics"):
            err_lines.append("--- Diagnostics ---")
            err_lines.extend(str(d) for d in res["diagnostics"][:20])
        elif res.get("verify_tail"):
            err_lines.append("--- Verify Tail ---")
            err_lines.extend(str(t) for t in res["verify_tail"][-12:])
        return [{"type": "text", "text": _clamp_text("\n".join(err_lines), cap=9_200, meta=meta, allow_spill=False)}]

    if action != "run":
        return [{"type": "text", "text": f"ERROR: unknown exec action '{action}' (use run|diagnose|patch_verify|slice|grep|list)."}]

    # action == "run"
    cmd = str(args.get("cmd") or "").strip()
    if not cmd:
        return [{"type": "text", "text": "ERROR: 'cmd' is required for action='run'."}]
    shell = str(args.get("shell") or "ps").strip().lower()
    timeout = max(1, min(int(args.get("timeout") or 120), 280))
    tail_n = max(5, min(int(args.get("tail") or 40), 250))
    cwd_raw = str(args.get("cwd") or "").strip()
    ws_paths = meta.get("workspace_paths") or []
    cwd = _resolve_path(cwd_raw, meta) if cwd_raw else (ws_paths[0] if ws_paths else os.getcwd())
    if not os.path.isdir(cwd):
        return [{"type": "text", "text": f"ERROR: cwd does not exist: {cwd}"}]

    rewritten_note = ""
    effective_cmd = cmd
    if shell == "ps":
        rw = ace_ps_rewrite.rewrite_ps51_and_chain(cmd)
        if rw is not None:
            effective_cmd = rw
            rewritten_note = " (ps51 && rewritten)"
        ps_full = "$OutputEncoding = [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + effective_cmd
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_full]
    elif shell == "cmd":
        argv = ["cmd.exe", "/d", "/s", "/c", effective_cmd]
    else:
        return [{"type": "text", "text": f"ERROR: unsupported shell '{shell}' (use 'ps' or 'cmd')."}]

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    t0 = time.perf_counter()
    cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with _ACTIVE_PROCS_LOCK:
        if _SHUTTING_DOWN.is_set():
            return [{"type": "text", "text": "ERROR: server shutting down; command not started."}]
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=cflags,
        )
        _ACTIVE_PROCS[req_id_key] = proc

    seq_lock = threading.Lock()
    seq_counter = [0]
    merged_events: list[tuple[int, str, str]] = []
    out_chunks: list[str] = []
    err_chunks: list[str] = []
    truncated_streams: list[str] = []

    def _reader(pipe: Any, stream_name: str, target_list: list[str]) -> None:
        total_b = 0
        try:
            while True:
                line_b = pipe.readline()
                if not line_b:
                    break
                total_b += len(line_b)
                if total_b > EXEC_STREAM_CAP_BYTES:
                    with seq_lock:
                        if stream_name not in truncated_streams:
                            truncated_streams.append(stream_name)
                    continue
                s = _decode_bytes(line_b).rstrip("\r\n")
                with seq_lock:
                    target_list.append(s)
                    seq_counter[0] += 1
                    merged_events.append((seq_counter[0], stream_name, s))
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_reader, args=(proc.stdout, "out", out_chunks), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, "err", err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_proc_tree(proc.pid)
        try:
            rc = proc.wait(timeout=2.0)
        except Exception:
            rc = -1
    finally:
        with _ACTIVE_PROCS_LOCK:
            _ACTIVE_PROCS.pop(req_id_key, None)

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    dur_ms = int((time.perf_counter() - t0) * 1000)

    with seq_lock:
        events_snap = list(merged_events)
        out_snap = list(out_chunks)
        err_snap = list(err_chunks)
        trunc_snap = list(truncated_streams)
    events_snap.sort(key=lambda x: x[0])
    combined_lines = [ev[2] for ev in events_snap]
    combined_text = "\n".join(combined_lines)
    stdout_text = "\n".join(out_snap)
    stderr_text = "\n".join(err_snap)
    total_bytes = len(combined_text.encode("utf-8", errors="replace"))
    total_lines = len(combined_lines)
    run_id = "r_" + uuid.uuid4().hex[:8]

    saved_ok = False
    con = _open_state_db()
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "INSERT INTO exec_runs(run_id, root_cid, agent_cid, cmd, cwd, rc, duration_ms, total_lines, total_bytes, stdout_text, stderr_text, combined_text, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                str(meta.get("root_cid") or meta.get("cid") or "default"),
                str(meta.get("cid") or meta.get("root_cid") or ""),
                cmd, cwd, int(rc), dur_ms, total_lines, total_bytes, stdout_text, stderr_text, combined_text, time.time(),
            ),
        )
        _prune_exec_runs(con)
        con.execute("COMMIT")
        saved_ok = True
    except Exception as exc:
        try:
            con.execute("ROLLBACK")
        except Exception:
            pass
        _log_err(f"exec_runs insert err: {exc}")
    finally:
        con.close()

    status_tag = "TIMEOUT" if timed_out else f"rc={rc}"
    trunc_note = f" [stream_capped:{','.join(trunc_snap)}]" if trunc_snap else ""
    hdr = f"EXEC run_id={run_id} {status_tag} dur={dur_ms}ms lines={total_lines} bytes={total_bytes}{rewritten_note}{trunc_note}"

    if total_bytes <= 4_500:
        body = combined_text if combined_text else "(no output)"
        return [{"type": "text", "text": _clamp_text(f"{hdr}\n{body}", meta=meta, allow_spill=False)}]

    diags = _dedup_diagnostics(combined_lines)
    tail_slice = combined_lines[-tail_n:]
    start_tail_ln = max(1, total_lines - len(tail_slice) + 1)
    if saved_ok:
        footer = (
            f"[Full verbatim log saved: mcp_ace_exec(action='slice', run_id='{run_id}', start=1, end=120) "
            f"or action='grep', run_id='{run_id}', pattern='...']"
        )
    else:
        footer = "[WARN: failed to persist full verbatim log to SQLite; only diagnostics/tail above are available]"
    summary = _format_exec_summary(
        hdr=hdr,
        diags=diags,
        tail_slice=tail_slice,
        start_tail_ln=start_tail_ln,
        total_lines=total_lines,
        footer=footer,
        max_bytes=8_200,
    )
    return [{"type": "text", "text": summary}]


# -------------------- TOOL 4: memory --------------------
def _resolve_scope(con: sqlite3.Connection, raw_scope: str, default_root: str) -> tuple[str, Optional[str], bool]:
    """Return (effective_root_cid, handoff_summary_md_or_None, handoff_missing)."""
    sc = raw_scope.strip()
    if not sc:
        return default_root, None, False
    if sc.startswith(("HO-", "HO2-")):
        row = None
        try:
            row = con.execute("SELECT root_cid, summary_md FROM handoff_capsules WHERE handoff_id=?", (sc,)).fetchone()
        except sqlite3.OperationalError:
            row = None
        if not row:
            row = con.execute("SELECT root_cid, summary_md FROM handoffs WHERE handoff_id=?", (sc,)).fetchone()
        if row:
            return str(row[0]), str(row[1]), False
        return sc, None, True
    return sc, None, False


REPO_KNOWLEDGE_KINDS = ("invariant", "decision", "hotspot", "recipe", "contract", "fact")
REPO_KNOWLEDGE_MAX_CHARS = 800
REPO_KNOWLEDGE_MAX_ENTRIES = 200
REPO_KNOWLEDGE_STALE_DECAY_SEC = 30.0 * 86400.0


def _check_repo_anchors_staleness(
    anchors: list[tuple[str, str, str, str, int, int]],
    repo_root: str,
    mutations: dict[str, int],
    verified_at_ns: int,
) -> tuple[list[str], bool]:
    """Check symbol-granular body_sha1 (or file mtime/size) staleness for repo_knowledge anchors."""
    stale_msgs: list[str] = []
    for rel_p, norm_p, sym_name, rec_sha1, rec_mtime, rec_size in anchors:
        abs_p = norm_p if os.path.isabs(norm_p) else os.path.join(repo_root, rel_p)
        try:
            st = os.stat(abs_p)
        except OSError:
            stale_msgs.append(f"{rel_p}(missing)")
            continue
        file_changed = (st.st_mtime_ns != rec_mtime or st.st_size != rec_size or mutations.get(norm_p, 0) > verified_at_ns)
        if not file_changed:
            continue
        if sym_name and rec_sha1:
            cur_sha1, found = ace_outliner.compute_symbol_body_sha1(abs_p, sym_name)
            if found and cur_sha1 == rec_sha1:
                # Unrelated lines edited elsewhere in file — symbol body untouched -> NOT stale!
                continue
            stale_msgs.append(f"{rel_p}::{sym_name}({'missing' if not found else 'changed'})")
        else:
            stale_msgs.append(rel_p)
    return stale_msgs, bool(stale_msgs)


def _handle_repo_memory(
    action: str,
    args: dict[str, Any],
    meta: dict[str, Any],
    con: sqlite3.Connection,
    raw_scope: str,
) -> list[dict[str, Any]]:
    """Persistent Layer-2 Repo World Model inside ace_state.db (scope='repo' or 'repo:<path>')."""
    ace_common.ensure_ace_state_v6_schema(con)
    scope_path = raw_scope[5:].strip() if raw_scope.lower().startswith("repo:") else ""
    ws_paths = meta.get("workspace_paths") or []
    base_root = _resolve_path(scope_path, meta) if scope_path else (ws_paths[0] if ws_paths else os.getcwd())
    repo_id, repo_root = ace_common.ace_repo_id(base_root)
    mutations = _load_mutations_map(con)
    now = time.time()

    if action == "put":
        key = str(args.get("key") or "").strip()
        value = str(args.get("value") or "").strip()
        kind = str(args.get("kind") or "invariant").strip().lower()
        if not key or not value:
            return [{"type": "text", "text": "ERROR: 'key' and 'value' are required for repo memory action='put'."}]
        if len(value) > REPO_KNOWLEDGE_MAX_CHARS:
            return [{"type": "text", "text": f"ERROR: repo knowledge value is {len(value)} chars (hard cap {REPO_KNOWLEDGE_MAX_CHARS} chars; keep entries crisp and anchored)."}]
        if kind not in REPO_KNOWLEDGE_KINDS:
            kind = "invariant"
        files_arg = args.get("files") or []
        if isinstance(files_arg, str):
            files_arg = [files_arg]
        if not files_arg:
            return [{"type": "text", "text": "ERROR: repo knowledge requires >=1 anchor in 'files' (e.g. ['src/foo.py::bar_fn'] or ['src/foo.py'])."}]

        anchors_data: list[tuple[str, str, str, str, int, int]] = []
        for raw_a in files_arg[:12]:
            s = str(raw_a or "").strip()
            if not s:
                continue
            if "::" in s:
                fp_part, sym_part = s.split("::", 1)
                fp_part, sym_part = fp_part.strip(), sym_part.strip()
            else:
                fp_part, sym_part = s, ""
            abs_p = fp_part if os.path.isabs(fp_part) else os.path.abspath(os.path.join(repo_root, fp_part))
            norm_p = ace_common.norm_path_key(abs_p)
            try:
                rel_p = os.path.relpath(abs_p, repo_root).replace("\\", "/")
            except ValueError:
                rel_p = abs_p.replace("\\", "/")
            try:
                st = os.stat(abs_p)
                mtime_ns, sz = st.st_mtime_ns, st.st_size
            except OSError:
                return [{"type": "text", "text": f"ERROR: anchor path does not exist: {abs_p}"}]
            b_sha1 = ""
            if sym_part:
                b_sha1, found = ace_outliner.compute_symbol_body_sha1(abs_p, sym_part)
                if not found:
                    return [{"type": "text", "text": f"ERROR: anchor symbol '{sym_part}' not found in '{rel_p}'."}]
            anchors_data.append((rel_p, norm_p, sym_part, b_sha1, mtime_ns, sz))

        if not anchors_data:
            return [{"type": "text", "text": "ERROR: at least one valid anchor is required."}]

        git_sha = ""
        if ace_common.find_git_root_fast(repo_root):
            try:
                p_sha = subprocess.run(
                    ["git", "-C", repo_root, "rev-parse", "--short", "HEAD"],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2.0,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if p_sha.returncode == 0:
                    git_sha = p_sha.stdout.strip()
            except Exception:
                pass

        con.execute("BEGIN IMMEDIATE")
        try:
            agent_cid = str(meta.get("cid") or meta.get("root_cid") or "")
            existing = con.execute("SELECT id FROM repo_knowledge WHERE repo_id=? AND key=?", (repo_id, key)).fetchone()
            if existing:
                eid = int(existing[0])
                con.execute(
                    "UPDATE repo_knowledge SET repo_root=?, kind=?, value=?, git_sha=?, agent_cid=?, updated_at=?, verified_at=? WHERE id=?",
                    (repo_root, kind, value, git_sha, agent_cid, now, now, eid),
                )
                con.execute("DELETE FROM repo_knowledge_anchors WHERE entry_id=?", (eid,))
                verb = "updated"
            else:
                cur = con.execute(
                    "INSERT INTO repo_knowledge(repo_id, repo_root, key, kind, value, git_sha, agent_cid, created_at, updated_at, verified_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (repo_id, repo_root, key, kind, value, git_sha, agent_cid, now, now, now),
                )
                eid = int(cur.lastrowid)
                verb = "saved"
            for rel_p, norm_p, sym_part, b_sha1, mtime_ns, sz in anchors_data:
                con.execute(
                    "INSERT INTO repo_knowledge_anchors(entry_id, rel_path, norm_path, symbol_name, body_sha1, file_mtime_ns, file_size) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (eid, rel_p, norm_p, sym_part, b_sha1, mtime_ns, sz),
                )
            # Enforce <=200 active entries cap per repo (evict oldest verified_at)
            cnt_row = con.execute("SELECT COUNT(*) FROM repo_knowledge WHERE repo_id=?", (repo_id,)).fetchone()
            if cnt_row and int(cnt_row[0]) > REPO_KNOWLEDGE_MAX_ENTRIES:
                excess = int(cnt_row[0]) - REPO_KNOWLEDGE_MAX_ENTRIES
                old_ids = [r[0] for r in con.execute(
                    "SELECT id FROM repo_knowledge WHERE repo_id=? AND id!=? ORDER BY verified_at ASC LIMIT ?",
                    (repo_id, eid, excess),
                ).fetchall()]
                for oid in old_ids:
                    con.execute("DELETE FROM repo_knowledge WHERE id=?", (oid,))
            con.execute("COMMIT")
        except Exception:
            try:
                con.execute("ROLLBACK")
            except Exception:
                pass
            raise
        anc_str = ", ".join(f"{r}::{s}" if s else r for r, _, s, _, _, _ in anchors_data)
        return [{"type": "text", "text": f"REPO_MEMORY {verb}: [{kind}] {key} (repo={repo_id}, anchors=[{anc_str}])"}]

    if action == "delete":
        key = str(args.get("key") or "").strip()
        if not key:
            return [{"type": "text", "text": "ERROR: 'key' is required for repo memory action='delete'."}]
        con.execute("BEGIN IMMEDIATE")
        cur = con.execute("DELETE FROM repo_knowledge WHERE repo_id=? AND key=?", (repo_id, key))
        con.execute("COMMIT")
        return [{"type": "text", "text": f"REPO_MEMORY deleted={cur.rowcount} key='{key}' (repo={repo_id})"}]

    if action == "verify":
        key = str(args.get("key") or "").strip()
        if key:
            rows = con.execute("SELECT id, key, kind, verified_at FROM repo_knowledge WHERE repo_id=? AND key=?", (repo_id, key)).fetchall()
        else:
            rows = con.execute("SELECT id, key, kind, verified_at FROM repo_knowledge WHERE repo_id=? ORDER BY verified_at DESC LIMIT 50", (repo_id,)).fetchall()
        if not rows:
            return [{"type": "text", "text": f"REPO_MEMORY verify (repo={repo_id}): 0 matching entries."}]
        lines = [f"REPO_MEMORY verify (repo={repo_id}, checked={len(rows)}):"]
        fresh_ids: list[int] = []
        for eid, k, kind, ver_at in rows:
            ancs = con.execute(
                "SELECT rel_path, norm_path, symbol_name, body_sha1, file_mtime_ns, file_size FROM repo_knowledge_anchors WHERE entry_id=?",
                (eid,),
            ).fetchall()
            stale_msgs, is_stale = _check_repo_anchors_staleness(ancs, repo_root, mutations, int(ver_at * 1e9))
            if is_stale:
                lines.append(f"  [STALE] [{kind}] {k}: {', '.join(stale_msgs)}")
            else:
                fresh_ids.append(int(eid))
                lines.append(f"  [FRESH] [{kind}] {k} ({len(ancs)} anchors)")
        if fresh_ids:
            con.execute("BEGIN IMMEDIATE")
            for eid in fresh_ids:
                con.execute("UPDATE repo_knowledge SET verified_at=? WHERE id=?", (now, eid))
            con.execute("COMMIT")
        return [{"type": "text", "text": _clamp_text("\n".join(lines), cap=6_000, meta=meta, label="repo:verify")}]

    if action == "get":
        key = str(args.get("key") or "").strip()
        if not key:
            return [{"type": "text", "text": "ERROR: 'key' is required for repo memory action='get'."}]
        row = con.execute(
            "SELECT id, key, kind, value, git_sha, verified_at FROM repo_knowledge WHERE repo_id=? AND key=?",
            (repo_id, key),
        ).fetchone()
        if not row:
            return [{"type": "text", "text": f"REPO_MEMORY key '{key}' not found in repo={repo_id}."}]
        eid, k, kind, val, gsha, ver_at = row
        ancs = con.execute(
            "SELECT rel_path, norm_path, symbol_name, body_sha1, file_mtime_ns, file_size FROM repo_knowledge_anchors WHERE entry_id=?",
            (eid,),
        ).fetchall()
        stale_msgs, is_stale = _check_repo_anchors_staleness(ancs, repo_root, mutations, int(ver_at * 1e9))
        st_tag = f" [STALE: {', '.join(stale_msgs)}]" if is_stale else " [FRESH]"
        anc_str = ", ".join(f"{r}::{s}" if s else r for r, _, s, _, _, _ in ancs)
        return [{"type": "text", "text": _clamp_text(f"[{kind}] {k}{st_tag} (repo={repo_id}, sha={gsha or '-'}, anchors=[{anc_str}]):\n{val}", meta=meta, label=f"repo:get:{key[:32]}")}]

    # action == "brief" or "search" (pull-only, hard-capped <= 1,500 tok / 6,000 chars default, max 2,000 tok / 8,000 chars)
    query = str(args.get("query") or "").strip()
    limit_raw = args.get("limit")
    limit = max(1, min(int(limit_raw), 25)) if limit_raw is not None else 15
    max_chars = 6_000 if action == "brief" else 7_500

    kind_prior = {"invariant": 1.35, "hotspot": 1.25, "contract": 1.20, "decision": 1.15, "recipe": 1.10, "fact": 1.0}
    candidates: list[tuple[int, str, str, str, str, float, float]] = []  # (id, key, kind, value, git_sha, verified_at, base_score)

    if query:
        fts_hits: list[tuple[Any, ...]] = []
        try:
            safe_q = '"' + query.replace('"', '""') + '"'
            fts_hits = con.execute(
                "SELECT r.id, r.key, r.kind, r.value, r.git_sha, r.verified_at, -bm25(repo_knowledge_fts) as sc "
                "FROM repo_knowledge_fts ft JOIN repo_knowledge r ON r.id = ft.rowid "
                "WHERE r.repo_id=? AND repo_knowledge_fts MATCH ? ORDER BY bm25(repo_knowledge_fts) LIMIT 40",
                (repo_id, safe_q),
            ).fetchall()
        except sqlite3.OperationalError:
            fts_hits = []
        if not fts_hits:
            tokens = [t for t in re.split(r"[^A-Za-z0-9_./:-]+", query) if len(t) >= 2][:6]
            all_rows = con.execute(
                "SELECT id, key, kind, value, git_sha, verified_at FROM repo_knowledge WHERE repo_id=? ORDER BY verified_at DESC LIMIT 80",
                (repo_id,),
            ).fetchall()
            for r in all_rows:
                hay = f"{r[1]} {r[2]} {r[3]}".lower()
                hits = sum(1 for t in tokens if t.lower() in hay)
                if hits > 0 or action == "brief":
                    candidates.append((int(r[0]), r[1], r[2], r[3], r[4], float(r[5]), 1.0 + hits * 1.5))
        else:
            for r in fts_hits:
                candidates.append((int(r[0]), r[1], r[2], r[3], r[4], float(r[5]), max(1.0, float(r[6]) + 2.0)))
    else:
        rows = con.execute(
            "SELECT id, key, kind, value, git_sha, verified_at FROM repo_knowledge WHERE repo_id=? ORDER BY verified_at DESC LIMIT 60",
            (repo_id,),
        ).fetchall()
        for r in rows:
            candidates.append((int(r[0]), r[1], r[2], r[3], r[4], float(r[5]), 1.0))

    scored: list[tuple[float, str, str, str, list[str], list[str]]] = []
    for eid, k, kind, val, gsha, ver_at, base_sc in candidates:
        ancs = con.execute(
            "SELECT rel_path, norm_path, symbol_name, body_sha1, file_mtime_ns, file_size FROM repo_knowledge_anchors WHERE entry_id=?",
            (eid,),
        ).fetchall()
        stale_msgs, is_stale = _check_repo_anchors_staleness(ancs, repo_root, mutations, int(ver_at * 1e9))
        age_sec = max(0.0, now - ver_at)
        if is_stale and age_sec > REPO_KNOWLEDGE_STALE_DECAY_SEC:
            # 30-day stale decay: drop ancient unverified stale entries from brief
            continue
        fresh_mult = 0.35 if is_stale else 1.0
        final_sc = base_sc * kind_prior.get(kind, 1.0) * fresh_mult
        anc_labels = [f"{r}::{s}" if s else r for r, _, s, _, _, _ in ancs[:3]]
        scored.append((final_sc, k, kind, val, stale_msgs, anc_labels))

    scored.sort(key=lambda x: x[0], reverse=True)
    out = [f"=== ACE REPO WORLD KNOWLEDGE (repo={repo_id}, root={os.path.basename(repo_root)}, cap<=1500tok) ==="]
    if not scored:
        out.append("(no anchored repo knowledge entries saved yet; use action='put', scope='repo', files=['path::Sym'])")
        return [{"type": "text", "text": "\n".join(out)}]
    used = len(out[0].encode("utf-8", errors="replace")) + 1
    shown = 0
    for _, k, kind, val, stale_msgs, anc_labels in scored[:limit]:
        st_tag = f" [STALE: {', '.join(stale_msgs)}]" if stale_msgs else ""
        anc_tag = f" ({', '.join(anc_labels)})" if anc_labels else ""
        line = f"- [{kind}] {k}{st_tag}{anc_tag}: {val}"
        line_b = len(line.encode("utf-8", errors="replace")) + 1
        if used + line_b > max_chars - 140:
            out.append(f"  ... ({len(scored) - shown} more entries omitted within 1500-tok cap; pass query='...' or action='get')")
            break
        out.append(line)
        used += line_b
        shown += 1
    return [{"type": "text", "text": _clamp_text("\n".join(out), cap=max_chars, meta=meta, label=f"repo:{action}")}]


def _tool_memory(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    action = str(args.get("action") or "").strip().lower()
    raw_scope = str(args.get("scope") or "").strip()
    limit_raw = args.get("limit")
    limit = max(1, min(int(limit_raw), 50)) if limit_raw is not None else 25

    con = _open_state_db()
    try:
        if raw_scope.lower() == "repo" or raw_scope.lower().startswith("repo:"):
            return _handle_repo_memory(action, args, meta, con, raw_scope)

        eff_root, ho_summary, ho_missing = _resolve_scope(con, raw_scope, str(meta.get("root_cid") or meta.get("cid") or "default"))
        if ho_missing and action in ("brief", "search", "get"):
            return [{"type": "text", "text": f"ERROR: Handoff ID '{raw_scope}' not found in ace_state.db."}]

        if action == "put":
            key = str(args.get("key") or "").strip()
            value = str(args.get("value") or "").strip()
            kind = str(args.get("kind") or "fact").strip().lower()
            if not key or not value:
                return [{"type": "text", "text": "ERROR: 'key' and 'value' are required for action='put'."}]
            if kind not in ("fact", "decision", "file_digest", "media_finding", "blocker", "todo", "invariant", "hotspot", "recipe", "contract"):
                kind = "fact"
            files_arg = args.get("files") or []
            if isinstance(files_arg, str):
                files_arg = [files_arg]
            files_meta = []
            now_ns = time.time_ns()
            for fp in files_arg:
                if not fp:
                    continue
                ap = _resolve_path(str(fp), meta)
                np = _norm_key(ap)
                try:
                    st = os.stat(ap)
                    files_meta.append({
                        "path": ap,
                        "norm_path": np,
                        "mtime_ns": st.st_mtime_ns,
                        "size_bytes": st.st_size,
                        "recorded_at_ns": now_ns,
                    })
                except OSError:
                    files_meta.append({"path": ap, "norm_path": np, "mtime_ns": 0, "size_bytes": -1, "recorded_at_ns": now_ns})

            now = time.time()
            fj = json.dumps(files_meta, ensure_ascii=False)
            agent_cid = str(meta.get("cid") or meta.get("root_cid") or "")
            agent_name = str(meta.get("agent_name") or "")
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT id FROM memory_entries WHERE root_cid=? AND key=?", (eff_root, key)
            ).fetchone()
            if existing:
                con.execute(
                    "UPDATE memory_entries SET kind=?, value=?, files_json=?, agent_cid=?, agent_name=?, updated_at=? WHERE id=?",
                    (kind, value, fj, agent_cid, agent_name, now, existing[0]),
                )
                verb = "updated"
            else:
                con.execute(
                    "INSERT INTO memory_entries(root_cid, key, kind, value, files_json, agent_cid, agent_name, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (eff_root, key, kind, value, fj, agent_cid, agent_name, now, now),
                )
                verb = "saved"
            con.execute("COMMIT")
            return [{"type": "text", "text": f"MEMORY {verb}: [{kind}] {key} (scope={eff_root[:12]}, attached_files={len(files_meta)})"}]

        if action == "delete":
            key = str(args.get("key") or "").strip()
            if not key:
                return [{"type": "text", "text": "ERROR: 'key' is required for action='delete'."}]
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute("DELETE FROM memory_entries WHERE root_cid=? AND key=?", (eff_root, key))
            con.execute("COMMIT")
            return [{"type": "text", "text": f"MEMORY deleted={cur.rowcount} key='{key}'"}]

        if action == "search":
            query = str(args.get("query") or "").strip()
            if not query:
                return [{"type": "text", "text": "ERROR: 'query' is required for action='search'."}]
            mutations = _load_mutations_map(con)
            rows = []
            try:
                # Safe FTS5 query (escape quotes)
                safe_q = '"' + query.replace('"', '""') + '"'
                rows = con.execute(
                    "SELECT m.key, m.kind, m.value, m.files_json, m.agent_name, m.updated_at "
                    "FROM memory_fts ft JOIN memory_entries m ON m.id = ft.rowid "
                    "WHERE m.root_cid=? AND memory_fts MATCH ? ORDER BY bm25(memory_fts) LIMIT ?",
                    (eff_root, safe_q, limit),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
            if not rows:
                like_q = f"%{query}%"
                rows = con.execute(
                    "SELECT key, kind, value, files_json, agent_name, updated_at FROM memory_entries "
                    "WHERE root_cid=? AND (key LIKE ? OR value LIKE ? OR files_json LIKE ?) "
                    "ORDER BY updated_at DESC LIMIT ?",
                    (eff_root, like_q, like_q, like_q, limit),
                ).fetchall()

            if not rows:
                return [{"type": "text", "text": f"MEMORY search '{query}' (scope={eff_root[:12]}): 0 matches."}]
            out = [f"MEMORY search '{query}' ({len(rows)} matches, scope={eff_root[:12]}):"]
            for k, kind, val, fj, ag, ts in rows:
                stale = _check_files_staleness(fj, mutations)
                st_tag = f" [STALE: {', '.join(stale)} modified]" if stale else ""
                out.append(f"- [{kind}] {k}{st_tag}: {val}")
            return [{"type": "text", "text": _clamp_text("\n".join(out), meta=meta, label=f"mem:search:{query[:32]}")}]

        if action == "get":
            key = str(args.get("key") or "").strip()
            if not key:
                return [{"type": "text", "text": "ERROR: 'key' is required for action='get'."}]
            mutations = _load_mutations_map(con)
            row = con.execute(
                "SELECT key, kind, value, files_json, agent_name, updated_at FROM memory_entries WHERE root_cid=? AND key=?",
                (eff_root, key),
            ).fetchone()
            if not row:
                return [{"type": "text", "text": f"MEMORY key '{key}' not found in scope={eff_root[:12]}."}]
            k, kind, val, fj, ag, ts = row
            stale = _check_files_staleness(fj, mutations)
            st_tag = f" [STALE: {', '.join(stale)} modified]" if stale else ""
            return [{"type": "text", "text": _clamp_text(f"[{kind}] {k}{st_tag} (by {ag or 'agent'}):\n{val}", meta=meta, label=f"mem:get:{key[:32]}")}]

        if action == "verify" and raw_scope.startswith(("HO-", "HO2-")):
            import ace_pcsc
            ws_paths = meta.get("workspace_paths") or []
            ws_root = ws_paths[0] if ws_paths else os.getcwd()
            ver = ace_pcsc.verify_pcsc(raw_scope, repo_root=ws_root)
            return [{"type": "text", "text": _clamp_text(ace_pcsc.format_verify_report(ver), meta=meta, label=f"pcsc:verify:{raw_scope}")}]

        if action == "brief":
            try:
                _get_state_pool().flush()
            except Exception as exc:
                _log_err(f"state pool flush before brief err: {exc}")
            mutations = _load_mutations_map(con)
            rows = con.execute(
                "SELECT key, kind, value, files_json, updated_at FROM memory_entries "
                "WHERE root_cid=? ORDER BY CASE kind "
                "WHEN 'blocker' THEN 1 WHEN 'decision' THEN 2 WHEN 'todo' THEN 3 "
                "WHEN 'file_digest' THEN 4 WHEN 'media_finding' THEN 5 ELSE 6 END, updated_at DESC LIMIT ?",
                (eff_root, limit),
            ).fetchall()
            seen = con.execute(
                "SELECT norm_path, mode, MAX(ts) as last_ts, COUNT(DISTINCT agent_cid) as n_ag "
                "FROM seen_files WHERE root_cid=? GROUP BY norm_path ORDER BY last_ts DESC LIMIT 15",
                (eff_root,),
            ).fetchall()

            out = [f"=== ACE SHARED MEMORY BRIEF (scope={raw_scope or eff_root[:12]}) ==="]
            if ho_summary:
                out.append("--- Persisted Handoff Summary ---")
                out.append(ho_summary)
            # ACE v7.0: UTF-8 byte-aware budget strictly <= 9,600 B (auto-spills to @h:xx if exceeded)
            seen_lines: list[str] = []
            if seen:
                seen_lines.append("--- Recently Inspected Files in Tree ---")
                for np, mode, _, n_ag in seen:
                    seen_lines.append(f"  {os.path.basename(np)} ({mode}, agents={n_ag}) -> {np}")
            seen_reserve = min(1_100, sum(len(x.encode("utf-8", errors="replace")) + 1 for x in seen_lines))
            if rows:
                out.append(f"--- Live Verified Entries ({len(rows)}) ---")
                used = sum(len(x.encode("utf-8", errors="replace")) + 1 for x in out)
                budget = max(3_500, MAX_MCP_UTF8_BYTES - seen_reserve - 320)
                omitted_keys: list[str] = []
                for k, kind, val, fj, ts in rows:
                    stale = _check_files_staleness(fj, mutations)
                    st_tag = f" [STALE: {', '.join(stale)} modified]" if stale else ""
                    prefix = f"- [{kind}] {k}{st_tag}: "
                    entry_txt = prefix + val
                    entry_b = len(entry_txt.encode("utf-8", errors="replace")) + 1
                    if used + entry_b <= budget:
                        out.append(entry_txt)
                        used += entry_b
                    else:
                        suffix = f"... [truncated; call action='get', key='{k}']"
                        pref_b = len(prefix.encode("utf-8", errors="replace"))
                        suf_b = len(suffix.encode("utf-8", errors="replace"))
                        rem = budget - used - pref_b - suf_b - 2
                        if rem > 240:
                            out.append(f"{prefix}{ace_common._truncate_utf8_head(val, rem)}{suffix}")
                            used = budget
                        else:
                            omitted_keys.append(k)
                if omitted_keys:
                    out.append(f"  [Full text available via action='get' for keys: {', '.join(omitted_keys)}]")
            else:
                out.append("(no memory entries saved yet in this tree)")
            if seen_lines:
                out.extend(seen_lines)
            return [{"type": "text", "text": _clamp_text("\n".join(out), cap=MAX_MCP_UTF8_BYTES, meta=meta, label=f"mem:brief:{raw_scope or eff_root[:8]}")}]

        if action == "pack_handoff":
            import ace_pcsc
            try:
                _get_state_pool().flush()
            except Exception as exc:
                _log_err(f"state pool flush before pack_handoff err: {exc}")
            note_extra = str(args.get("value") or "").strip()
            focus_arg = args.get("files") or None
            if isinstance(focus_arg, str):
                focus_arg = [focus_arg]
            ws_paths = meta.get("workspace_paths") or []
            ws_root = ws_paths[0] if ws_paths else os.getcwd()
            art_dir_raw = str(meta.get("artifacts_dir") or "").strip()
            art_dir = (
                art_dir_raw
                if (art_dir_raw and os.path.isdir(art_dir_raw))
                else str(ace_pcsc.resolve_handoff_artifacts_dir(None, eff_root))
            )
            res = ace_pcsc.pack_handoff(
                root_cid=eff_root,
                repo_root=ws_root,
                summary=note_extra,
                focus_files=focus_arg,
                max_bytes=9_000,
                artifacts_dir=art_dir,
                con=con,
                save=True,
            )
            ho_id = res["handoff_id"]
            summary_md = res["summary_md"]
            ver = res["verification"]

            artifact_note = ""
            art_path = str(res.get("artifact_path") or "")
            if art_path and res.get("artifact_written"):
                artifact_note = f"\nSaved artifact: {art_path} ({res.get('full_capsule_bytes', 0)} B)"
            elif art_dir:
                try:
                    ho_path = os.path.join(art_dir, f"ACE_HANDOFF_{ho_id}.md")
                    full_md = str(res.get("full_capsule_md") or summary_md)
                    with open(ho_path, "w", encoding="utf-8") as fh:
                        fh.write(full_md + "\n")
                    artifact_note = f"\nSaved artifact: {ho_path}"
                except Exception:
                    pass

            resume_cmd = f"mcp_ace_memory(action='brief', scope='{ho_id}')"
            payload = (
                f"HANDOFF PACKED (PCSC v2): {ho_id} "
                f"(anchors={ver['total']}, fresh={ver['fresh']}, stale={ver['stale']}, "
                f"missing={ver['missing']}, verify={ver['elapsed_ms']:.2f}ms){artifact_note}\n"
                f"RESUME COMMAND (new chat or post-/compact): {resume_cmd}\n\n{summary_md}"
            )
            return [{
                "type": "text",
                "text": _clamp_text(payload, cap=9_400, meta=meta, label=f"handoff:{ho_id}", allow_spill=False),
            }]

        return [{"type": "text", "text": f"ERROR: unknown memory action '{action}' (use put|get|search|brief|verify|pack_handoff|delete)."}]
    finally:
        con.close()


# -------------------- TOOL 5: media --------------------
def _tool_media(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    action = str(args.get("action") or "").strip().lower()
    raw_path = str(args.get("path") or "").strip()
    if not raw_path:
        return [{"type": "text", "text": "ERROR: 'path' is required."}]
    abs_path = _resolve_path(raw_path, meta)
    if not os.path.exists(abs_path):
        return [{"type": "text", "text": f"ERROR: path not found: {abs_path}"}]

    cols = int(args.get("cols") or 4)
    rows = int(args.get("rows") or 3)
    res: Optional[dict[str, Any]] = None
    desc = ""

    if action == "video_sheet":
        if not os.path.isfile(abs_path):
            return [{"type": "text", "text": f"ERROR: video file not found: {abs_path}"}]
        st = os.stat(abs_path)
        sig = f"{st.st_mtime_ns}:{st.st_size}"
        s_sec = float(args["start_sec"]) if args.get("start_sec") is not None else None
        e_sec = float(args["end_sec"]) if args.get("end_sec") is not None else None
        res = quota_media_sheets.generate_video_contact_sheet(
            abs_path, st.st_size, sig, cols=cols, rows=rows, start_sec=s_sec, end_sec=e_sec, max_bytes=350_000
        )
        if res:
            desc = (
                f"VIDEO_SHEET: {os.path.basename(abs_path)} dur={res['duration']}s range={res['range']} "
                f"grid={cols}x{rows} ({res['frames']} frames) jpg={res['kb']}KB cached={res['cached']} path={res['path']}"
            )
    elif action == "folder_sheet":
        if not os.path.isdir(abs_path):
            return [{"type": "text", "text": f"ERROR: folder not found: {abs_path}"}]
        res = quota_media_sheets.generate_folder_contact_sheet(
            abs_path, max_images=cols * rows, cols=cols, rows=rows, min_images=1, max_bytes=350_000
        )
        if res:
            flist = ", ".join(res.get("files") or [])
            desc = (
                f"FOLDER_SHEET: {abs_path} shown={res['count']}/{res['total_in_dir']} grid={cols}x{rows} "
                f"jpg={res['kb']}KB cached={res['cached']} path={res['path']}\nTiles: {flist}"
            )
    elif action == "crop":
        if not os.path.isfile(abs_path):
            return [{"type": "text", "text": f"ERROR: image file not found: {abs_path}"}]
        box = str(args.get("box") or "").strip() or None
        res = quota_media_sheets.generate_image_crop(abs_path, box=box, max_dim=1280, max_bytes=350_000)
        if res:
            desc = (
                f"IMAGE_CROP: {os.path.basename(abs_path)} orig={res['orig']} crop={res['crop']} "
                f"jpg={res['kb']}KB cached={res['cached']} path={res['path']}"
            )
    else:
        return [{"type": "text", "text": f"ERROR: unknown media action '{action}' (use video_sheet|folder_sheet|crop)."}]

    if not res or not os.path.isfile(res["path"]):
        return [{"type": "text", "text": f"ERROR: ffmpeg failed to generate media output for {abs_path} (ensure ffmpeg/ffprobe are on PATH)."}]

    # Check existing fresh media_findings in ace_memory
    finding_note = ""
    con = _open_state_db()
    try:
        rows_m = con.execute(
            "SELECT key, value FROM memory_entries WHERE root_cid=? AND kind='media_finding' "
            "AND (key LIKE ? OR files_json LIKE ?) ORDER BY updated_at DESC LIMIT 3",
            (str(meta.get("root_cid") or meta.get("cid") or "default"), f"%{os.path.basename(abs_path)}%", f"%{os.path.basename(abs_path)}%"),
        ).fetchall()
        if rows_m:
            finding_note = "\nExisting media_findings:\n" + "\n".join(f"- {k}: {v[:240]}" for k, v in rows_m)
    except Exception:
        pass
    finally:
        con.close()

    with open(res["path"], "rb") as fh:
        b64_img = base64.b64encode(fh.read()).decode("ascii")

    return [
        {"type": "text", "text": _clamp_text(desc + finding_note, meta=meta, label=f"media:{action}")},
        {"type": "image", "mimeType": "image/jpeg", "data": b64_img},
    ]


# -------------------- TOOL 6: graph (EAGER), TOOL 7: vm (EAGER) & LAZY TOOLS (media, branch) --------------------
def _tool_graph(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    import ace_graph
    act = str(args.get("action") or "status").strip().lower()
    call_args = dict(args)
    call_meta = dict(meta)
    call_meta["root_cid"] = str(meta.get("root_cid") or meta.get("cid") or "default")
    clamp_cap = MAX_MCP_UTF8_BYTES
    allow_spill = True
    if act == "bundle":
        raw_mb = call_args.get("max_bytes")
        req_mb = 9_200
        if raw_mb is not None:
            try:
                mb_int = int(raw_mb)
                if mb_int > 0:
                    req_mb = min(max(512, mb_int), 9_200)
            except (TypeError, ValueError):
                req_mb = 9_200
        call_args["max_bytes"] = req_mb
        clamp_cap = min(req_mb, MAX_MCP_UTF8_BYTES)
        allow_spill = False
    elif act in ("manifest", "ext_type", "verify"):
        allow_spill = False
    text = ace_graph.handle_graph_tool(call_args, call_meta)
    return [{"type": "text", "text": _clamp_text(str(text), cap=clamp_cap, meta=call_meta, label=f"graph:{act}", allow_spill=allow_spill)}]


def _record_vm_run(meta: dict[str, Any], mode: str, branch_id: str, duration_ms: int) -> None:
    con = _open_state_db()
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute(
            "INSERT INTO vm_runs(root_cid, agent_cid, mode, branch_id, duration_ms, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                str(meta.get("root_cid") or "default"),
                str(meta.get("cid") or ""),
                mode,
                branch_id,
                int(duration_ms),
                time.time(),
            ),
        )
        con.execute("COMMIT")
    except Exception as exc:
        try:
            con.execute("ROLLBACK")
        except Exception:
            pass
        _log_err(f"vm_runs insert err: {exc}")
    finally:
        con.close()


def _tool_vm(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        import ace_vm
    except ImportError as exc:
        return [{"type": "text", "text": f"ERROR: ace_vm module unavailable: {exc}"}]
    mode = str(args.get("mode") or "query").strip().lower()
    branch_id = str(args.get("branch_id") or "").strip()
    t0 = time.perf_counter()
    text = ace_vm.handle_vm_tool(args, meta)
    dur_ms = int((time.perf_counter() - t0) * 1000)
    _record_vm_run(meta, mode, branch_id, dur_ms)
    return [{"type": "text", "text": _clamp_text(str(text), cap=MAX_MCP_UTF8_BYTES, meta=meta, label=f"vm:{mode}")}]


def _tool_branch(args: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    import ace_branch
    text = ace_branch.handle_branch_tool(args, meta)
    act = str(args.get("action") or "branch")
    return [{"type": "text", "text": _clamp_text(text, cap=MAX_MCP_UTF8_BYTES, meta=meta, label=f"branch:{act}")}]


# -------------------- MCP TOOL DEFINITIONS (6 Eager <= 3,326 B + 2 Lazy) --------------------
TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "read",
        "description": "Batch/single code, contract, diff, or @h:xx reader. Prefer items=['rel:1-80','rel::sym']+root, mode=contract|symbol (<=9.2KB).",
        "_meta": {"antigravity/alwaysLoad": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "root": {"type": "string"},
                "items": {"type": "array", "items": {"type": "string"}},
                "mode": {"type": "string", "enum": ["outline", "symbol", "lines", "diff", "contract"]},
                "symbol": {"type": "string"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "max_bytes": {"type": "integer"},
            },
        },
    },
    {
        "name": "grep",
        "description": "Zero-staleness FTS5 trigram/regex search (query or batch queries+root) -> relpath:line.",
        "_meta": {"antigravity/alwaysLoad": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "queries": {"type": "array", "items": {"type": "string"}},
                "root": {"type": "string"},
                "path": {"type": "string"},
                "regex": {"type": "boolean"},
                "glob": {"type": "string"},
                "limit": {"type": "integer"},
                "context": {"type": "integer"},
                "max_bytes": {"type": "integer"},
            },
        },
    },
    {
        "name": "exec",
        "description": "Run/diagnose cmd or atomic patch_verify(edits+cmd); logs under run_id (slice: stdout#N |).",
        "_meta": {"antigravity/alwaysLoad": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["run", "diagnose", "slice", "grep", "list", "patch_verify"]},
                "cmd": {"type": "string"},
                "cwd": {"type": "string"},
                "shell": {"type": "string", "enum": ["ps", "cmd"]},
                "timeout": {"type": "integer"},
                "branch_id": {"type": "string"},
                "edits": {"type": "array", "items": {"type": "object"}},
                "run_id": {"type": "string"},
                "start": {"type": "integer"},
                "end": {"type": "integer"},
                "pattern": {"type": "string"},
                "tail": {"type": "integer"},
            },
        },
    },
    {
        "name": "memory",
        "description": "Tree/repo memory (scope='repo') & PCSC v2 pack_handoff/verify. Batch final write_file+send_message.",
        "_meta": {"antigravity/alwaysLoad": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["put", "get", "search", "brief", "verify", "pack_handoff", "delete"]},
                "key": {"type": "string"},
                "kind": {"type": "string", "enum": ["fact", "decision", "file_digest", "media_finding", "blocker", "todo", "invariant", "hotspot", "recipe", "contract"]},
                "value": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}},
                "query": {"type": "string"},
                "scope": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "graph",
        "description": "AST/oracle: dossier|impact|query|bundle(specs,<=9.2KB)|map|status|verify|ext_type(.jar/.jmod)|manifest(mixins/shaders).",
        "_meta": {"antigravity/alwaysLoad": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["dossier", "impact", "query", "bundle", "map", "status", "verify", "ext_type", "manifest"]},
                "target": {"type": "string"},
                "path": {"type": "string"},
                "depth": {"type": "integer"},
                "specs": {"type": "array", "items": {"type": "object"}},
                "max_bytes": {"type": "integer"},
                "lsp": {"type": "boolean"},
                "limit": {"type": "integer"},
                "force_sync": {"type": "boolean"},
            },
            "required": ["action"],
        },
    },
    {
        "name": "vm",
        "description": "Python VM (no import/os/dir; APIs: G/S/P/C/H) for multi-hop analysis & jailed patches.",
        "_meta": {"antigravity/alwaysLoad": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "mode": {"type": "string", "enum": ["query", "patch"]},
                "path": {"type": "string"},
                "branch_id": {"type": "string"},
                "timeout": {"type": "integer"},
            },
            "required": ["code"],
        },
    },
    {
        "name": "media",
        "description": "Inline HD JPEG contact-sheet (video/folder) or region crop returned as ImageContent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["video_sheet", "folder_sheet", "crop"]},
                "path": {"type": "string"},
                "cols": {"type": "integer"},
                "rows": {"type": "integer"},
                "start_sec": {"type": "number"},
                "end_sec": {"type": "number"},
                "box": {"type": "string"},
            },
            "required": ["action", "path"],
        },
    },
    {
        "name": "branch",
        "description": "Branch-and-Merge audit ledger: list, inspect, stage, diff, merge, revert, abandon, breakeven.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "search", "inspect", "stage", "diff", "verify", "merge", "revert", "abandon", "breakeven"]},
                "branch_id": {"type": "string"},
                "path": {"type": "string"},
                "paths": {"type": "array", "items": {"type": "string"}},
                "query": {"type": "string"},
                "reason": {"type": "string"},
                "force": {"type": "boolean"},
                "limit": {"type": "integer"},
            },
            "required": ["action"],
        },
    },
]


def _handle_tool_call(req_id: Any, params: dict[str, Any]) -> None:
    tool_name = str(params.get("name") or "")
    tool_args = params.get("arguments")
    if not isinstance(tool_args, dict):
        tool_args = {}
    meta = _extract_meta(params)
    req_id_key = str(req_id)

    try:
        if tool_name == "read":
            content = _tool_read(tool_args, meta)
        elif tool_name == "grep":
            content = _tool_grep(tool_args, meta)
        elif tool_name == "exec":
            content = _tool_exec(tool_args, meta, req_id_key)
        elif tool_name == "memory":
            content = _tool_memory(tool_args, meta)
        elif tool_name == "media":
            content = _tool_media(tool_args, meta)
        elif tool_name == "graph":
            content = _tool_graph(tool_args, meta)
        elif tool_name == "vm":
            content = _tool_vm(tool_args, meta)
        elif tool_name == "branch":
            content = _tool_branch(tool_args, meta)
        else:
            _write_json_line({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            })
            return

        # Universal belt-and-suspenders <= 9,600 UTF-8 B invariant on every text response
        is_handle_read = (
            tool_name == "read"
            and (
                str(tool_args.get("path") or "").strip().startswith("@h:")
                or str(tool_args.get("path") or "").strip().startswith("vm_heap:")
            )
        )
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                txt = str(item.get("text") or "")
                if len(txt.encode("utf-8", errors="replace")) > MAX_MCP_UTF8_BYTES:
                    item["text"] = _clamp_text(
                        txt,
                        cap=MAX_MCP_UTF8_BYTES,
                        meta=meta,
                        label=f"{tool_name}:out",
                        allow_spill=(not is_handle_read),
                    )

        is_err = (
            len(content) == 1
            and content[0].get("type") == "text"
            and str(content[0].get("text", "")).startswith("ERROR:")
        )
        _write_json_line({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": content, "isError": is_err},
        })
    except Exception as exc:
        _log_err(f"tool {tool_name} exception: {str(exc)[:600]}")
        err_raw = f"ERROR: internal {tool_name} error: {exc}"
        try:
            err_text = _clamp_text(
                err_raw,
                cap=MAX_MCP_UTF8_BYTES,
                meta=meta,
                label=f"{tool_name}:error",
                allow_spill=False,
            )
        except Exception:
            err_text = err_raw.encode("utf-8", errors="replace")[:MAX_MCP_UTF8_BYTES].decode("utf-8", errors="ignore")
        _write_json_line({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": err_text}], "isError": True},
        })


def main() -> int:
    _init_state_db()
    _write_pid_file()
    atexit.register(_remove_pid_file)

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="ace_mcp")
    try:
        stdin_buf = sys.stdin.buffer
        while True:
            raw_line = stdin_buf.readline()
            if not raw_line:
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line.decode("utf-8"))
            except Exception as exc:
                _log_err(f"invalid json line: {exc}")
                continue
            if not isinstance(msg, dict):
                continue

            method = msg.get("method")
            has_id = "id" in msg and msg["id"] is not None
            req_id = msg.get("id")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

            # Client JSON-RPC responses (no method) must NEVER trigger a -32601 error response
            if method is None:
                continue

            # Notifications (no id): handle cancellation (including requestId==0!), ignore others, NEVER send response!
            if not has_id:
                if method == "notifications/cancelled" and params.get("requestId") is not None:
                    cancel_id = str(params["requestId"])
                    with _ACTIVE_PROCS_LOCK:
                        proc = _ACTIVE_PROCS.get(cancel_id)
                    if proc is not None:
                        threading.Thread(target=_kill_proc_tree, args=(proc.pid,), daemon=True).start()
                continue

            if method == "initialize":
                req_ver = str(params.get("protocolVersion") or "")
                neg_ver = req_ver if req_ver in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
                _write_json_line({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": neg_ver,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "ace", "version": "8.0.0"},
                    },
                })
            elif method == "ping":
                _write_json_line({"jsonrpc": "2.0", "id": req_id, "result": {}})
            elif method == "tools/list":
                _write_json_line({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}})
            elif method == "tools/call":
                executor.submit(_handle_tool_call, req_id, params)
            else:
                _write_json_line({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                })
    finally:
        with _ACTIVE_PROCS_LOCK:
            _SHUTTING_DOWN.set()
            procs = list(_ACTIVE_PROCS.values())
        for p in procs:
            _kill_proc_tree(p.pid)
        executor.shutdown(wait=False, cancel_futures=True)
        # Prevent Python 3.12 concurrent.futures.thread._python_exit atexit from blocking up to 280s on stuck workers
        try:
            import concurrent.futures.thread as _cft
            for t in list(_cft._threads_queues.keys()):
                if getattr(t, "name", "").startswith("ace_mcp"):
                    _cft._threads_queues.pop(t, None)
        except Exception:
            pass
        try:
            _get_state_pool().close()
        except Exception:
            pass
        _remove_pid_file()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
