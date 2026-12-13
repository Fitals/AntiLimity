#!/usr/bin/env python3
"""
AntiLimity v0.1.4 Quota, Diagnostics, Admin Mode, UltraCode, Cache Lifecycle & Telemetry Audit CLI (agy_quota_audit.py)

Usage:
  python agy_quota_audit.py [--days 7] [--cid <prefix>] [--events] [--radar] [--db-mtime]
  python agy_quota_audit.py --doctor [--deep] [--fix] [--json]
  python agy_quota_audit.py --gc-cache [--dry-run] [--max-age-days 30] [--vacuum] [--purge-reverts] [--json]
  python agy_quota_audit.py --compare <cid_a> <cid_b> [--json]
  python agy_quota_audit.py --tools <cid|all> [--days 7] [--json]
  python agy_quota_audit.py --mode <request_review|default|auto|turbo|admin> [--root <dir>]... [--json]
  python agy_quota_audit.py --admin-status [--cid <cid>] [--root <dir>] [--json]
  python agy_quota_audit.py --admin-audit [--cid <cid>] [--root <dir>] [--json]
  python agy_quota_audit.py --admin-rollback <checkpoint_id> [--cid <cid>] [--json]
  python agy_quota_audit.py --ultracode <on|off|status> [--cid <cid>] [--root <dir>] [--json]

Features (v0.1.4):
  - Exact per-call timestamp (`call_ts`) filtering by default (pass --db-mtime for legacy DB mtime).
  - Exact `f9` (thinking) vs `f10` (visible output) split without double-counting.
  - Strict 511MB-blob immunity (`length(data) <= 16 MiB` streaming SQL).
  - 12-point (17-point with `--deep`) `--doctor [--deep] [--fix] [--json]` health, Admin Mode,
    UltraCode (`SEC-12A..12C`) & WAL v12 verification, PE32+ binary purity, Win32 watcher loopback,
    deep SQLite WAL/freelist integrity, cache disk breakdown, N=10 native hook bench (incl. `Stop`),
    and vendor SHA-256 check.
  - Admin Mode CLI (`--mode`, `--root`, `--admin-status`, `--admin-audit`, `--admin-rollback`) &
    UltraCode CLI (`--ultracode on|off|status`).
  - Lock-safe `--gc-cache [--dry-run] [--max-age-days 30] [--vacuum] [--purge-reverts] [--json]` lifecycle GC
    (including orphaned Admin checkpoint blob pruning).
  - WAL v12 `--compare <a> <b>` side-by-side A/B session comparator with Per-Tool Delta Matrix & Waste Delta.
  - WAL v12 `--tools <cid|all>` calibrated `bpt_ema` inflow heatmap, waste stats, ACE-vs-Raw ratio & hints.
  - Live QuotaGuard & ACE cache/telemetry breakdown + 50-min KV-cache expiry radar.
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

from quota_guard import (
    ACE_CACHE_DIR,
    BRAIN_DIRS,
    CONFIG_DIR,
    CONFIG_PATH,
    CONV_DIRS,
    EVENTS_LOG,
    STATE_DB,
    STATE_DIR,
    _detect_is_subagent,
    _parse_fields,
    list_live_ace_mcp_pids,
    parse_gen_metadata_blob,
    read_live_conv_stats,
    run_state_db_maintenance,
)


def _resolve_target_version() -> str:
    scripts_dir = Path(__file__).resolve().parent
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    try:
        import ace_common  # type: ignore[import-not-found]
        ver = str(getattr(ace_common, "ACE_VERSION", "") or "").strip()
        if ver:
            return ver
    except Exception:
        pass
    try:
        ver_file = scripts_dir.parent.parent / "VERSION"
        if ver_file.is_file():
            ver = ver_file.read_text(encoding="utf-8", errors="replace").strip()
            if ver:
                return ver
    except Exception:
        pass
    return "0.1.4"


TARGET_VERSION = _resolve_target_version()
_ADMIN_TABLES = (
    "admin_mode_state",
    "admin_sessions",
    "admin_decisions",
    "admin_checkpoints",
    "admin_recovery_log",
)
_ULTRACODE_TABLES = (
    "ultracode_state",
    "ultracode_sessions",
    "ultracode_missions",
    "ultracode_workstreams",
    "ultracode_hypotheses",
    "ultracode_reviews",
)
CONV_DIR = next((d for d in CONV_DIRS if d.is_dir()), CONV_DIRS[0])
MAX_GEN_BLOB_BYTES = 16 * 1024 * 1024
_EXPECTED_EXE_DLLS = ["winsqlite3.dll", "bcrypt.dll", "KERNEL32.dll"]
_EXPECTED_TS_LANGS = [
    "c", "cpp", "c_sharp", "glsl", "go", "java", "javascript",
    "json", "kotlin", "lua", "python", "rust", "typescript", "tsx",
]


def _resolve_ace_cache_dir() -> Path:
    env_dir = os.environ.get("ACE_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return ACE_CACHE_DIR


def weighted_cost(in_t: int, cr_t: int, out_t: int) -> tuple[float, float]:
    """Unified >200k 2x tier weighted cost proxy (W1=cache 0.1x/out 5x, W2=cache 0.25x/out 6x)."""
    mult = 2.0 if (in_t + cr_t) > 200_000 else 1.0
    w1 = (in_t + 0.1 * cr_t + 5.0 * out_t) * mult
    w2 = (in_t + 0.25 * cr_t + 6.0 * out_t) * mult
    return w1, w2


def _extract_step_ts(meta_blob: bytes | None) -> float:
    """Extract created_at epoch seconds from steps.metadata protobuf (field 1 -> Timestamp f1=seconds)."""
    if not meta_blob:
        return 0.0
    try:
        for fn, wt, val in _parse_fields(meta_blob):
            if fn == 1 and wt == 2:
                for sf, swt, sv in _parse_fields(val):
                    if sf == 1 and swt == 0 and sv > 1_600_000_000:
                        return float(sv)
    except Exception:
        pass
    return 0.0


def _resolve_call_ts(ls: int, step_ts_map: dict[int, float], sorted_idxs: list[int]) -> float:
    """Resolve call timestamp cleanly for ls+1, ls, ls+2, ls-1, or nearest valid step_type=15 timestamp."""
    if ls < 0 or not sorted_idxs:
        return 0.0
    for cand in (ls + 1, ls, ls + 2, ls - 1):
        ts = step_ts_map.get(cand)
        if ts:
            return ts
    pos = bisect.bisect_left(sorted_idxs, ls)
    if pos < len(sorted_idxs) and sorted_idxs[pos] - ls <= 4:
        return step_ts_map[sorted_idxs[pos]]
    if pos > 0:
        return step_ts_map[sorted_idxs[pos - 1]]
    return step_ts_map[sorted_idxs[0]]


def audit_db(path: Path, cutoff_ts: float = 0.0, use_call_ts: bool = True) -> dict[str, Any]:
    uri_path = "file:" + quote(str(path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
    con: sqlite3.Connection | None = None
    calls = 0
    oversized = 0
    cp_cnt = 0
    um_cnt = 0
    tot_in = tot_cr = tot_out = tot_th = tot_vis = max_prompt = over200k = 0
    w1_sum = w2_sum = 0.0
    min_ts = 0.0
    max_ts = 0.0
    models: Counter[str] = Counter()
    try:
        con = sqlite3.connect(uri_path, uri=True, timeout=1.0)
        oversized = int(
            con.execute(
                "SELECT COUNT(*) FROM gen_metadata WHERE length(data) > ?",
                (MAX_GEN_BLOB_BYTES,),
            ).fetchone()[0]
        )
        um_cnt = con.execute("SELECT COUNT(*) FROM steps WHERE step_type = 14").fetchone()[0]

        if use_call_ts and cutoff_ts > 0.0:
            for (mblob,) in con.execute("SELECT metadata FROM steps WHERE step_type = 23"):
                ts = _extract_step_ts(mblob)
                if ts <= 0.0 or ts >= cutoff_ts:
                    cp_cnt += 1
        else:
            cp_cnt = con.execute("SELECT COUNT(*) FROM steps WHERE step_type = 23").fetchone()[0]

        step_ts_map: dict[int, float] = {}
        sorted_step_idxs: list[int] = []
        for sidx, mblob in con.execute("SELECT idx, metadata FROM steps ORDER BY idx"):
            ts = _extract_step_ts(mblob)
            if ts > 0.0:
                if min_ts == 0.0 or ts < min_ts:
                    min_ts = ts
                if ts > max_ts:
                    max_ts = ts
                step_ts_map[int(sidx)] = ts
                sorted_step_idxs.append(int(sidx))

        cur = con.execute(
            "SELECT idx, data FROM gen_metadata WHERE length(data) <= ? ORDER BY idx",
            (MAX_GEN_BLOB_BYTES,),
        )
        for _, blob in cur:
            u = parse_gen_metadata_blob(blob)
            if use_call_ts and cutoff_ts > 0.0:
                ls = int(u.get("last_step_index", -1))
                cts = _resolve_call_ts(ls, step_ts_map, sorted_step_idxs)
                if cts > 0.0:
                    if cts < cutoff_ts:
                        continue
                elif sorted_step_idxs:
                    if step_ts_map[sorted_step_idxs[-1]] < cutoff_ts:
                        continue
                    if ls < 0 and step_ts_map[sorted_step_idxs[0]] < cutoff_ts:
                        continue
            calls += 1
            pt = u["prompt_tokens"]
            tot_in += u["in_tok"]
            tot_cr += u["cache_read"]
            tot_out += u["out_tok"]
            tot_th += u["think_tok"]
            tot_vis += u["vis_out_tok"]
            if pt > max_prompt:
                max_prompt = pt
            if pt > 200_000:
                over200k += 1
            w1, w2 = weighted_cost(u["in_tok"], u["cache_read"], u["out_tok"])
            w1_sum += w1
            w2_sum += w2
            models[u["model"] or "unknown"] += 1
    finally:
        if con is not None:
            con.close()

    hit = (100.0 * tot_cr / (tot_in + tot_cr)) if (tot_in + tot_cr) else 0.0
    wall_sec = max(0.0, max_ts - min_ts) if (min_ts > 0.0 and max_ts >= min_ts) else 0.0
    return {
        "cid": path.stem,
        "calls": calls,
        "oversized_skipped": oversized,
        "user_msgs": um_cnt,
        "checkpoints": cp_cnt,
        "in": tot_in,
        "cr": tot_cr,
        "hit_pct": hit,
        "out": tot_out,
        "think": tot_th,
        "vis_out": tot_vis,
        "max_prompt": max_prompt,
        "over200k_calls": over200k,
        "w1": w1_sum,
        "w2": w2_sum,
        "wall_sec": round(wall_sec, 1),
        "models": dict(models),
    }


def _find_conv_db_by_prefix(prefix: str) -> Path | None:
    def _safe_mtime(p: Path) -> float:
        try:
            return p.stat().st_mtime
        except OSError:
            return 0.0

    for d in CONV_DIRS:
        if not d.is_dir():
            continue
        matches = sorted(d.glob(f"{prefix}*.db"), key=_safe_mtime, reverse=True)
        if matches:
            return matches[0]
    return None


def _find_transcript_by_prefix(prefix: str) -> Path | None:
    def _safe_mtime(p: Path) -> float:
        try:
            return p.stat().st_mtime
        except OSError:
            return 0.0

    cands: list[Path] = []
    for base in BRAIN_DIRS:
        if not base.is_dir():
            continue
        for d in base.glob(f"{prefix}*"):
            for fname in ("transcript_full.jsonl", "transcript.jsonl"):
                tp = d / ".system_generated" / "logs" / fname
                if tp.is_file():
                    cands.append(tp)
                    break
    if not cands:
        return None
    cands.sort(key=_safe_mtime, reverse=True)
    return cands[0]


def print_expiry_radar(min_toks: int = 150_000) -> None:
    now = time.time()
    # Scan transcripts modified in last 2 hours for active heavy full-model subagents
    hits: list[tuple[float, int, str, str]] = []
    for base in BRAIN_DIRS:
        if not base.exists():
            continue
        for tp in base.glob("*/.system_generated/logs/transcript.jsonl"):
            try:
                if now - tp.stat().st_mtime > 7200:
                    continue
                cid = tp.parents[2].name
                if not _detect_is_subagent(cid, str(tp), ""):
                    continue
                st = read_live_conv_stats(cid, str(tp))
                if not st["found"]:
                    continue
                m = str(st.get("model") or "").lower()
                if "hydrogen" in m or "flash" in m:
                    continue
                tok = int(st.get("effective_tokens") or 0)
                idle_m = (now - float(st.get("last_ts") or 0.0)) / 60.0
                if tok >= min_toks and 25.0 <= idle_m <= 120.0:
                    hits.append((idle_m, tok, cid[:8], st.get("model", "")))
            except Exception:
                continue
    if not hits:
        print("\n=== 50-Min Cache Expiry Radar ===\n  No heavy (>=150k) subagents in 25-120m window.")
        return
    hits.sort()
    print("\n=== 50-Min Cache Expiry Radar (Heavy >=150k Subagents) ===")
    for idle_m, tok, scid, mdl in hits:
        status = "COLD (>50m! Spawn fresh)" if idle_m >= 50.0 else f"WARM ({50.0 - idle_m:.0f}m left)"
        print(f"  {scid}  tok={tok:7,d}  idle={idle_m:5.1f}m  [{status}]  {mdl}")


def collect_ace_telemetry(ace_cache_dir: Path, events_log: Path) -> dict[str, int]:
    """Read-only collection of AntiLimity ACE + QuotaGuard telemetry counters."""
    auto_park_p1 = 0
    precliff_advisories = 0
    read_batch_advisory = 0
    ev_vm_runs = 0
    db_vm_runs = 0
    handle_spills = 0

    if events_log.is_file():
        try:
            for ln in events_log.read_text(encoding="utf-8", errors="replace").splitlines():
                if not ln.strip():
                    continue
                try:
                    ev_obj = json.loads(ln)
                except Exception:
                    continue
                if not isinstance(ev_obj, dict):
                    continue
                ev_nm = str(ev_obj.get("event") or "")
                tool_nm = str(ev_obj.get("tool") or "")
                if ev_nm in ("subagent_auto_park", "auto_park_p1", "auto_park_child_send_message"):
                    auto_park_p1 += 1
                elif ev_nm in (
                    "precliff_175k_advisory",
                    "root_precliff_175k_advisory",
                    "precliff_175k",
                    "precliff_predictive_advisory",
                    "subagent_predictive_cliff_advisory",
                ):
                    precliff_advisories += 1
                elif ev_nm in ("read_batch_advisory", "parallel_read_batch_advisory"):
                    read_batch_advisory += 1
                if (
                    ev_nm in (
                        "vm_run",
                        "ace_vm_run",
                        "mcp_ace_vm_run",
                        "mcp_ace_vm_call",
                        "mcp_ace_vm",
                        "vm_exec",
                        "vm_invoked",
                        "mcp_ace_vm_allowed",
                    )
                    or (ev_nm.startswith("mcp_ace_vm_") and not ev_nm.endswith("_denied"))
                    or (tool_nm in ("mcp_ace_vm", "vm") and not ev_nm.endswith("_denied"))
                ):
                    ev_vm_runs += 1
        except Exception:
            pass

    ace_db = ace_cache_dir / "ace_state.db"
    if ace_db.is_file():
        try:
            acon = sqlite3.connect(ace_db.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
            try:
                tables = {
                    r[0] for r in acon.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                if "ace_handles" in tables:
                    handle_spills = int(acon.execute("SELECT COUNT(*) FROM ace_handles").fetchone()[0])
                if "vm_runs" in tables:
                    db_vm_runs = int(acon.execute("SELECT COUNT(*) FROM vm_runs").fetchone()[0])
            finally:
                acon.close()
        except Exception:
            pass

    return {
        "auto_park_p1": auto_park_p1,
        "precliff_advisories": precliff_advisories,
        "read_batch_advisory": read_batch_advisory,
        "vm_runs": max(ev_vm_runs, db_vm_runs),
        "handle_spills": handle_spills,
    }


def _parse_pe32plus_imports(raw: bytes) -> dict[str, list[str]]:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise ValueError("Not a valid MZ/PE executable")
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")
    num_sec = struct.unpack_from("<H", raw, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", raw, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20B), got {hex(magic)}")
    imp_rva, _imp_sz = struct.unpack_from("<II", raw, opt_off + 112 + 8)
    sec_off = opt_off + opt_sz
    secs: list[tuple[int, int, int]] = []
    for i in range(num_sec):
        s = sec_off + i * 40
        vsize, vrva, rsz, rptr = struct.unpack_from("<IIII", raw, s + 8)
        secs.append((vrva, max(vsize, rsz), rptr))

    def rva_to_off(rva: int) -> int:
        for vrva, vsz, rptr in secs:
            if vrva <= rva < vrva + vsz:
                return rptr + (rva - vrva)
        raise ValueError(f"RVA {hex(rva)} outside PE sections")

    def read_cstr(off: int) -> str:
        end = raw.index(b"\x00", off)
        return raw[off:end].decode("ascii", errors="replace")

    if imp_rva == 0:
        return {}
    off = rva_to_off(imp_rva)
    dlls: dict[str, list[str]] = {}
    while True:
        ilt, ts, fwd, name_rva, iat = struct.unpack_from("<IIIII", raw, off)
        if not (ilt or ts or fwd or name_rva or iat):
            break
        dll = read_cstr(rva_to_off(name_rva))
        thunk_rva = ilt or iat
        funcs: list[str] = []
        toff = rva_to_off(thunk_rva)
        while True:
            val = struct.unpack_from("<Q", raw, toff)[0]
            if val == 0:
                break
            if val & (1 << 63):
                funcs.append(f"ORD#{val & 0xFFFF}")
            else:
                funcs.append(read_cstr(rva_to_off(val & 0x7FFFFFFF) + 2))
            toff += 8
        dlls[dll] = funcs
        off += 20
    return dlls


def _find_native_exe() -> Path | None:
    scripts_dir = Path(__file__).resolve().parent
    cands = [
        scripts_dir / "quota_guard_fast.exe",
        scripts_dir.parent.parent / "build" / "prebuilt" / "quota_guard_fast.exe",
    ]
    for c in cands:
        if c.is_file():
            return c
    return None


def _percentile(vals: list[float], pct: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((pct / 100.0) * (len(s) - 1)))))
    return round(s[idx], 2)


def _dir_size_and_count(root: Path) -> tuple[int, int]:
    total_b = 0
    count = 0
    if not root.exists():
        return 0, 0
    if root.is_file():
        try:
            return root.stat().st_size, 1
        except OSError:
            return 0, 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            try:
                total_b += os.path.getsize(os.path.join(dirpath, fn))
                count += 1
            except OSError:
                pass
    return total_b, count


def _load_active_branches_map(ace_cache_dir: Path) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Read ace_branches from ace_state.db (RO) -> ({branch_id: info}, known_repo_roots)."""
    adb = ace_cache_dir / "ace_state.db"
    branches: dict[str, dict[str, str]] = {}
    repos: set[str] = set()
    if not adb.is_file():
        return branches, []
    try:
        con = sqlite3.connect(adb.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
        try:
            rows = con.execute(
                "SELECT branch_id, repo_root, jail_root, base_dir, status FROM ace_branches"
            ).fetchall()
            for r in rows:
                bid = str(r[0] or "")
                rr = str(r[1] or "")
                if bid:
                    branches[bid] = {
                        "repo_root": rr,
                        "jail_root": str(r[2] or ""),
                        "base_dir": str(r[3] or ""),
                        "status": str(r[4] or "").lower(),
                    }
                if rr:
                    repos.add(rr)
        finally:
            con.close()
    except Exception:
        pass
    return branches, sorted(repos)


def _find_vendor_dir(scripts_dir: Path) -> Path | None:
    env_v = os.environ.get("ACE_VENDOR_DIR", "").strip()
    cands: list[Path] = []
    if env_v:
        cands.append(Path(env_v))
    py_tag = f"vendor_py{sys.version_info.major}{sys.version_info.minor}"
    cands.extend([
        scripts_dir / py_tag,
        scripts_dir / "vendor_py312",
        scripts_dir.parent.parent / "build" / "prebuilt" / py_tag,
        scripts_dir.parent.parent / "build" / "prebuilt" / "vendor_py312",
    ])
    for d in cands:
        if d.is_dir():
            return d
    return None


def _run_doctor_deep_checks(
    checks: list[dict[str, Any]],
    add_check: Any,
    scripts_dir: Path,
    ace_cache_dir: Path,
    exe_path: Path | None,
    live_pids: list[dict[str, Any]],
    cflags: int,
) -> None:
    """Checks (13)-(17) executed under `agy_quota_audit.py --doctor --deep`."""
    # (13) Win32 ReadDirectoryChangesW Watcher Health & 150ms Loopback Probe
    try:
        if str(scripts_dir) not in sys.path:
            sys.path.insert(0, str(scripts_dir))
        import ace_common  # type: ignore[import-not-found]
        watcher_cls = getattr(ace_common, "Win32RepoWatcher", None)
        if os.name != "nt" or watcher_cls is None:
            add_check(
                13,
                "win32_watcher_health",
                "WARN",
                f"Win32RepoWatcher unavailable (os={os.name}, live_mcp_pids={len(live_pids)})",
                {"live_pids": len(live_pids), "supported": False},
            )
        else:
            td = tempfile.mkdtemp(prefix="antilimity_watch_doc_")
            w = None
            event_ms = -1.0
            close_ms = -1.0
            got_event = False
            rmtree_ok = False
            err_msg = ""
            try:
                w = watcher_cls(td, allow_ephemeral=True)
                started = bool(w.start(wait_ready_sec=0.5))
                seq0, hseq0 = w.current_gen()
                t0 = time.perf_counter()
                (Path(td) / "probe.txt").write_text("ok\n", encoding="utf-8")
                deadline = t0 + 0.25
                while time.perf_counter() < deadline:
                    delta = w.poll_since(seq0, hseq0)
                    if not delta.clean and ("probe.txt" in delta.dirty_rels or delta.needs_full_rescan):
                        event_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        got_event = True
                        break
                    time.sleep(0.005)
                tc0 = time.perf_counter()
                w.close()
                close_ms = round((time.perf_counter() - tc0) * 1000.0, 2)
                w = None
                shutil.rmtree(td)
                rmtree_ok = not os.path.exists(td)
            except Exception as exc:
                err_msg = str(exc)
            finally:
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass
                if os.path.exists(td):
                    shutil.rmtree(td, ignore_errors=True)
            ok_w = bool(got_event and rmtree_ok and not err_msg)
            add_check(
                13,
                "win32_watcher_health",
                "PASS" if ok_w else ("WARN" if (not err_msg and rmtree_ok) else "FAIL"),
                f"live_mcp_pids={len(live_pids)} loopback_event={got_event} ({event_ms}ms) teardown={close_ms}ms rmtree_clean={rmtree_ok}"
                + (f" err={err_msg[:80]}" if err_msg else ""),
                {
                    "live_pids": len(live_pids),
                    "loopback_event": got_event,
                    "event_ms": event_ms,
                    "teardown_ms": close_ms,
                    "rmtree_clean": rmtree_ok,
                },
            )
    except Exception as exc:
        add_check(13, "win32_watcher_health", "WARN", f"watcher check error: {exc}")

    # (14) Deep SQLite WAL + PRAGMA integrity_check + WAL v12 Admin (5/5) & UltraCode (6/6) Tables + Freelist Audit
    deep_dbs: dict[str, Any] = {}
    deep_fail = False
    deep_warn = False
    db_targets: list[tuple[str, Path]] = [("state.db", STATE_DB)]
    if ace_cache_dir.is_dir():
        for dbp in sorted(ace_cache_dir.glob("*.db")):
            db_targets.append((f"ace_cache/{dbp.name}", dbp))
    for lbl, dbp in db_targets:
        if not dbp.is_file():
            deep_dbs[lbl] = "absent"
            continue
        try:
            con = sqlite3.connect(dbp.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.5)
            try:
                ic_rows = [str(r[0]) for r in con.execute("PRAGMA integrity_check(5)").fetchall()]
                ic = ic_rows[0] if len(ic_rows) == 1 else "; ".join(ic_rows)
                pc = int(con.execute("PRAGMA page_count").fetchone()[0])
                fc = int(con.execute("PRAGMA freelist_count").fetchone()[0])
                av = int(con.execute("PRAGMA auto_vacuum").fetchone()[0])
                uv = int(con.execute("PRAGMA user_version").fetchone()[0])
                tbls = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            finally:
                con.close()
            fl_pct = round(100.0 * fc / max(1, pc), 1)
            wal_p = Path(str(dbp) + "-wal")
            wal_kb = round(wal_p.stat().st_size / 1024.0, 1) if wal_p.is_file() else 0.0
            admin_present = sum(1 for t in _ADMIN_TABLES if t in tbls)
            uc_present = sum(1 for t in _ULTRACODE_TABLES if t in tbls)
            deep_dbs[lbl] = {
                "integrity": ic,
                "user_version": uv,
                "admin_tables": f"{admin_present}/5",
                "ultracode_tables": f"{uc_present}/6",
                "pages": pc,
                "freelist": fc,
                "freelist_pct": fl_pct,
                "auto_vacuum": av,
                "wal_kb": wal_kb,
            }
            if ic != "ok":
                deep_fail = True
            if lbl == "state.db" and (uv != 12 or admin_present != 5 or uc_present != 6):
                deep_warn = True
            if lbl == "ace_cache/ace_state.db" and (admin_present != 5 or uc_present != 6):
                deep_warn = True
            if fl_pct > 20.0 or wal_kb > 4096.0:
                deep_warn = True
        except Exception as exc:
            deep_dbs[lbl] = f"LOCKED_OR_ERR:{exc}"
            deep_warn = True
    add_check(
        14,
        "sqlite_wal_deep_integrity",
        "FAIL" if deep_fail else ("WARN" if deep_warn else "PASS"),
        f"checked={len([v for v in deep_dbs.values() if v != 'absent'])} dbs fail={deep_fail} warn={deep_warn}",
        deep_dbs,
    )

    # (15) Cache Disk Footprint Breakdown (ace_cache, admin_checkpoints, STATE_DIR, %TEMP%/ace_branches)
    ace_by_kind: dict[str, int] = {
        "graph": 0, "fts": 0, "contracts": 0, "ext_oracle": 0, "ace_state": 0, "admin_checkpoints": 0, "memory": 0, "other": 0,
    }
    ace_total_b = 0
    if ace_cache_dir.is_dir():
        for p in ace_cache_dir.rglob("*"):
            if not p.is_file():
                continue
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            ace_total_b += sz
            rel_low = str(p.relative_to(ace_cache_dir)).replace("\\", "/").lower()
            nm = p.name.lower()
            if rel_low.startswith("admin_checkpoints/"):
                ace_by_kind["admin_checkpoints"] += sz
            elif nm.startswith("graph_"):
                ace_by_kind["graph"] += sz
            elif nm.startswith("fts_"):
                ace_by_kind["fts"] += sz
            elif nm.startswith("contracts_"):
                ace_by_kind["contracts"] += sz
            elif nm.startswith("ext_oracle_"):
                ace_by_kind["ext_oracle"] += sz
            elif nm.startswith("ace_state.db"):
                ace_by_kind["ace_state"] += sz
            elif "memory" in nm:
                ace_by_kind["memory"] += sz
            else:
                ace_by_kind["other"] += sz

    state_total_b, state_files = _dir_size_and_count(STATE_DIR)
    branches_root = Path(tempfile.gettempdir()) / "ace_branches"
    active_bmap, _ = _load_active_branches_map(ace_cache_dir)
    active_ids = {k for k, v in active_bmap.items() if v.get("status") in ("active", "open", "running", "staged", "")}
    br_total_b = 0
    br_active = 0
    br_orphan = 0
    br_revert = 0
    if branches_root.is_dir():
        for entry in branches_root.iterdir():
            eb, _ = _dir_size_and_count(entry)
            br_total_b += eb
            enm = entry.name.lower()
            if enm in ("revert", "reverts") or enm.startswith("revert"):
                br_revert += 1
            elif entry.name in active_ids:
                br_active += 1
            else:
                br_orphan += 1
    grand_mb = round((ace_total_b + state_total_b + br_total_b) / (1024.0 * 1024.0), 2)
    disk_data = {
        "total_mb": grand_mb,
        "ace_cache_mb": round(ace_total_b / (1024.0 * 1024.0), 2),
        "ace_cache_breakdown_kb": {k: round(v / 1024.0, 1) for k, v in ace_by_kind.items()},
        "state_dir_mb": round(state_total_b / (1024.0 * 1024.0), 2),
        "state_dir_files": state_files,
        "ace_branches_mb": round(br_total_b / (1024.0 * 1024.0), 2),
        "branches_active": br_active,
        "branches_orphan": br_orphan,
        "branches_revert": br_revert,
    }
    add_check(
        15,
        "cache_disk_breakdown",
        "WARN" if (grand_mb > 512.0 or br_orphan >= 5) else "PASS",
        f"total={grand_mb:.2f}MB (ace_cache={disk_data['ace_cache_mb']:.2f}MB state={disk_data['state_dir_mb']:.2f}MB branches={disk_data['ace_branches_mb']:.2f}MB orphan_branches={br_orphan})",
        disk_data,
    )

    # (16) N=10 Native Hook Micro-Bench + Stop Fast-Exit + 16-Way Contention Burst
    if exe_path is None:
        add_check(16, "hook_latency_deep_bench", "WARN", "skipped deep native bench (no .exe)")
    else:
        try:
            with tempfile.TemporaryDirectory(prefix="antilimity_deepbench_") as btd:
                bdp = Path(btd)
                b_state = bdp / "state.db"
                b_ace = bdp / "ace_state.db"
                f_json = bdp / "s.json"
                f_toml = bdp / "s.toml"
                f_xml = bdp / "s.xml"
                f_yaml = bdp / "s.yaml"
                f_json.write_text('{"ok": true, "v": "0.1.4"}\n', encoding="utf-8")
                f_toml.write_text('[pkg]\nname = "demo"\nver = 1\n', encoding="utf-8")
                f_xml.write_text('<root><item id="1">ok</item></root>\n', encoding="utf-8")
                f_yaml.write_text('name: ci\njobs:\n  test:\n    runs-on: windows-latest\n', encoding="utf-8")
                b_tp = bdp / "transcript_full.jsonl"
                b_tp.write_text(
                    '{"step_index":0,"type":"USER_INPUT","content":"hello"}\n'
                    '{"step_index":1,"type":"PLANNER_RESPONSE","input_tokens":6000,"cache_read_tokens":18000,"output_tokens":400,"tool_calls":[]}\n',
                    encoding="utf-8",
                )
                c = sqlite3.connect(str(b_state))
                from quota_guard import SCHEMA_SQL
                c.executescript(SCHEMA_SQL)
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA user_version=12")
                c.execute("INSERT OR IGNORE INTO admin_mode_state(id, mode, updated_at) VALUES(1, 'default', 0)")
                c.execute("INSERT OR IGNORE INTO ultracode_state(id, enabled, never_elevate_permissions, updated_at) VALUES(1, 0, 1, 0)")
                c.execute(
                    "INSERT INTO conv_state(cid, is_workflow_child, caller_is_ro, last_pr_step, last_pt, jail_line0_checked, updated_at) "
                    "VALUES('bench-cid', 0, 0, 1, 24000, 1, ?)",
                    (int(time.time()),),
                )
                c.commit()
                c.close()

                def _run_one(mode: str, raw_in: bytes) -> tuple[int, float]:
                    t0 = time.perf_counter()
                    cp = subprocess.run(
                        [str(exe_path), mode, "--state-db", str(b_state), "--ace-db", str(b_ace)],
                        input=raw_in,
                        capture_output=True,
                        timeout=5.0,
                        creationflags=cflags,
                    )
                    return cp.returncode, (time.perf_counter() - t0) * 1000.0

                def _bench_n(mode: str, obj: dict[str, Any], n: int = 10) -> dict[str, float]:
                    raw = json.dumps(obj).encode("utf-8")
                    # 1 warmup call
                    _run_one(mode, raw)
                    ts = [_run_one(mode, raw)[1] for _ in range(n)]
                    return {"p50": _percentile(ts, 50), "p95": _percentile(ts, 95)}

                b_res: dict[str, Any] = {}
                b_res["pre_tool_edit"] = _bench_n("pre_tool", {"conversationId": "bench-cid", "transcriptPath": str(b_tp), "toolCall": {"name": "edit_file", "args": {"Path": str(f_json)}}})
                b_res["pre_tool_cmd_and"] = _bench_n("pre_tool", {"conversationId": "bench-cid", "transcriptPath": str(b_tp), "toolCall": {"name": "run_command", "args": {"CommandLine": "echo a && echo b"}}})
                b_res["pre_inv_steady"] = _bench_n("pre_invocation", {"conversationId": "bench-cid", "transcriptPath": str(b_tp)})
                # Delta bench: append 1 step per call
                delta_ts: list[float] = []
                pi_raw = json.dumps({"conversationId": "bench-cid", "transcriptPath": str(b_tp)}).encode("utf-8")
                for k in range(10):
                    with open(b_tp, "a", encoding="utf-8") as tf:
                        tf.write(
                            f'{{"step_index":{2 + k},"type":"PLANNER_RESPONSE","input_tokens":{6100 + k * 50},"cache_read_tokens":18000,"output_tokens":200,"tool_calls":[]}}\n'
                        )
                    delta_ts.append(_run_one("pre_invocation", pi_raw)[1])
                b_res["pre_inv_delta"] = {"p50": _percentile(delta_ts, 50), "p95": _percentile(delta_ts, 95)}
                b_res["post_tool_json"] = _bench_n("post_tool", {"conversationId": "bench-cid", "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(f_json)}}})
                b_res["post_tool_toml"] = _bench_n("post_tool", {"conversationId": "bench-cid", "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(f_toml)}}})
                b_res["post_tool_xml"] = _bench_n("post_tool", {"conversationId": "bench-cid", "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(f_xml)}}})
                b_res["post_tool_yaml"] = _bench_n("post_tool", {"conversationId": "bench-cid", "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(f_yaml)}}})
                b_res["post_inv_prose"] = _bench_n("post_invocation", {"conversationId": "bench-cid", "transcriptPath": str(b_tp)})
                b_res["stop_fast_exit"] = _bench_n("stop", {"conversationId": "bench-cid", "transcriptPath": str(b_tp)})

                # 16-way burst contention
                burst_raw = json.dumps({"conversationId": "bench-cid", "transcriptPath": str(b_tp), "toolCall": {"name": "edit_file", "args": {"Path": str(f_json)}}}).encode("utf-8")
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    futs = [pool.submit(_run_one, "pre_tool", burst_raw) for _ in range(16)]
                    outs = [f.result() for f in futs]
                burst_errs = sum(1 for rc, _ in outs if rc != 0)
                burst_ts = [ms for _, ms in outs]
                b_res["burst_16way"] = {"p50": _percentile(burst_ts, 50), "p95": _percentile(burst_ts, 95), "errors": burst_errs}
                st_15 = "FAIL" if burst_errs > 0 else ("WARN" if (b_res["pre_tool_edit"]["p50"] > 30.0 or b_res["burst_16way"]["p95"] > 150.0) else "PASS")
                add_check(
                    16,
                    "hook_latency_deep_bench",
                    st_15,
                    f"pre_edit={b_res['pre_tool_edit']['p50']}ms steady={b_res['pre_inv_steady']['p50']}ms delta={b_res['pre_inv_delta']['p50']}ms "
                    f"stop={b_res['stop_fast_exit']['p50']}ms tier0(j/t/x/y)={b_res['post_tool_json']['p50']}/{b_res['post_tool_toml']['p50']}/{b_res['post_tool_xml']['p50']}/{b_res['post_tool_yaml']['p50']}ms "
                    f"16way={b_res['burst_16way']['p50']}/{b_res['burst_16way']['p95']}ms(err={burst_errs})",
                    b_res,
                )
        except Exception as exc:
            add_check(16, "hook_latency_deep_bench", "WARN", f"deep bench error: {exc}")

    # (17) vendor_py312/MANIFEST.sha256 Independent Verification
    vdir = _find_vendor_dir(scripts_dir)
    if vdir is None:
        add_check(17, "vendor_manifest_sha256", "WARN", "vendor_py312 absent (stdlib fallback active)", {"present": False})
    else:
        manifest = vdir / "MANIFEST.sha256"
        if not manifest.is_file():
            add_check(
                17,
                "vendor_manifest_sha256",
                "WARN",
                f"vendor dir={vdir.name} present, MANIFEST.sha256 absent",
                {"present": True, "manifest": False, "dir": str(vdir)},
            )
        else:
            checked = 0
            missing: list[str] = []
            mismatched: list[str] = []
            try:
                for raw_ln in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
                    ln = raw_ln.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", ln)
                    if not m:
                        continue
                    exp_hex = m.group(1).lower()
                    rel = m.group(2).strip().replace("\\", "/")
                    fp = vdir / rel
                    checked += 1
                    if not fp.is_file():
                        missing.append(rel)
                        continue
                    h = hashlib.sha256()
                    with open(fp, "rb") as fh:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            h.update(chunk)
                    if h.hexdigest().lower() != exp_hex:
                        mismatched.append(rel)
                ok_v = (checked > 0 and not missing and not mismatched)
                add_check(
                    17,
                    "vendor_manifest_sha256",
                    "PASS" if ok_v else ("FAIL" if mismatched or missing else "WARN"),
                    f"verified={checked} missing={len(missing)} mismatched={len(mismatched)} ({vdir.name})",
                    {"checked": checked, "missing": missing[:10], "mismatched": mismatched[:10]},
                )
            except Exception as exc:
                add_check(17, "vendor_manifest_sha256", "FAIL", f"manifest error: {exc}")


def run_doctor(fix: bool = False, as_json: bool = False, deep: bool = False) -> int:
    """12-point (17-point with --deep) AntiLimity v0.1.4 self-diagnostics with optional --fix maintenance."""
    scripts_dir = Path(__file__).resolve().parent
    ace_cache_dir = _resolve_ace_cache_dir()
    exe_path = _find_native_exe()
    cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    fixes_applied: list[str] = []

    if fix:
        pids_dir = ace_cache_dir / "pids"
        if pids_dir.is_dir():
            live_set = {int(x["pid"]) for x in list_live_ace_mcp_pids()}
            pruned_pids = 0
            for pf in pids_dir.glob("ace_mcp.*.pid"):
                try:
                    pdata = json.loads(pf.read_text(encoding="utf-8", errors="replace"))
                    if int(pdata.get("pid", -1)) not in live_set:
                        pf.unlink(missing_ok=True)
                        pruned_pids += 1
                except Exception:
                    try:
                        pf.unlink(missing_ok=True)
                        pruned_pids += 1
                    except OSError:
                        pass
            if pruned_pids:
                fixes_applied.append(f"pruned {pruned_pids} dead PID files")
        if STATE_DB.is_file():
            mstats = run_state_db_maintenance(STATE_DB, retention_days=30)
            fixes_applied.append(
                f"state.db maintenance: deleted={mstats['deleted_rows']} stale_diags={mstats['stale_diags']} wal_trunc={mstats['wal_truncated']}"
            )

    checks: list[dict[str, Any]] = []

    def add_check(idx: int, name: str, status: str, detail: str, extra: dict[str, Any] | None = None) -> None:
        item: dict[str, Any] = {"id": idx, "name": name, "status": status, "detail": detail}
        if extra:
            item["data"] = extra
        checks.append(item)

    # (1) Version parity across VERSION, ace_common.py, quota_guard_config.json, quota_guard_fast.exe, ace_mcp.py
    vers: dict[str, str] = {}
    repo_root_cand = scripts_dir.parent.parent
    ver_file = repo_root_cand / "VERSION"
    if ver_file.is_file():
        vers["VERSION"] = ver_file.read_text(encoding="utf-8", errors="replace").strip()
    ace_common_py = scripts_dir / "ace_common.py"
    if ace_common_py.is_file():
        try:
            c_txt = ace_common_py.read_text(encoding="utf-8", errors="replace")[:4000]
            mc = re.search(r'ACE_VERSION(?:\s*:\s*str)?\s*=\s*"([^"]+)"', c_txt)
            if mc:
                vers["ace_common.py"] = mc.group(1)
        except Exception:
            vers["ace_common.py"] = "unreadable"
    if CONFIG_PATH.is_file():
        try:
            cfg_d = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            vers["quota_guard_config"] = str(cfg_d.get("version") or cfg_d.get("release") or "?")
        except Exception as exc:
            vers["quota_guard_config"] = f"ERR:{exc}"
    if exe_path is not None:
        try:
            cp = subprocess.run([str(exe_path), "self_check", "--fast"], capture_output=True, text=True, timeout=3.0, creationflags=cflags)
            if cp.returncode == 0:
                sc = json.loads(cp.stdout)
                vers["quota_guard_fast.exe"] = str(sc.get("version") or "?")
            else:
                vers["quota_guard_fast.exe"] = f"RC={cp.returncode}"
        except Exception as exc:
            vers["quota_guard_fast.exe"] = f"ERR:{exc}"
    ace_mcp_py = scripts_dir / "ace_mcp.py"
    if ace_mcp_py.is_file():
        try:
            m_txt = ace_mcp_py.read_text(encoding="utf-8", errors="replace")[:8000]
            m = re.search(r'ACE_VERSION\s*=\s*"([^"]+)"|"version"\s*:\s*"(\d+\.\d+\.\d+)"', m_txt)
            vers["ace_mcp.py"] = (m.group(1) or m.group(2)) if m else "dynamic"
        except Exception:
            vers["ace_mcp.py"] = "unreadable"
    bad_vers = {k: v for k, v in vers.items() if v not in (TARGET_VERSION, "dynamic")}
    add_check(
        1,
        "version_parity",
        "PASS" if not bad_vers else "WARN",
        f"target={TARGET_VERSION} found={vers}",
        vers,
    )

    # (2) Native PE32+ import audit
    if exe_path is None:
        add_check(2, "native_binary_pe", "WARN", "quota_guard_fast.exe absent (running pure-Python fallback)")
    else:
        try:
            raw_exe = exe_path.read_bytes()
            imps = _parse_pe32plus_imports(raw_exe)
            dlls = list(imps.keys())
            k32 = imps.get("KERNEL32.dll", [])
            has_precise = "GetSystemTimePreciseAsFileTime" in k32
            has_pdb = b".pdb" in raw_exe.lower()
            ok_pe = (set(dlls) == set(_EXPECTED_EXE_DLLS) and len(dlls) == 3 and has_precise and not has_pdb)
            add_check(
                2,
                "native_binary_pe",
                "PASS" if ok_pe else "FAIL",
                f"exe={exe_path.name} ({len(raw_exe):,} B) dlls={dlls} precise_ts={has_precise} pdb_leak={has_pdb}",
                {"dlls": dlls, "size": len(raw_exe), "has_precise": has_precise, "pdb_leak": has_pdb},
            )
        except Exception as exc:
            add_check(2, "native_binary_pe", "FAIL", f"PE parse error: {exc}")

    # (3) Live isolated hook latency probe (pre_tool, pre_inv, post_tool .json)
    lat_data: dict[str, Any] = {}
    if exe_path is not None:
        try:
            with tempfile.TemporaryDirectory(prefix="antilimity_doc_") as td:
                tdp = Path(td)
                t_state = tdp / "state.db"
                t_ace = tdp / "ace_state.db"
                t_json = tdp / "sample.json"
                t_json.write_text('{"ok":true}\n', encoding="utf-8")
                t_tp = tdp / "transcript_full.jsonl"
                t_tp.write_text(
                    '{"step_index":0,"type":"USER_INPUT","content":"hello"}\n'
                    '{"step_index":1,"type":"PLANNER_RESPONSE","input_tokens":5000,"cache_read_tokens":20000,"output_tokens":500,"tool_calls":[]}\n',
                    encoding="utf-8",
                )
                c = sqlite3.connect(str(t_state))
                from quota_guard import SCHEMA_SQL
                c.executescript(SCHEMA_SQL)
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA user_version=12")
                c.execute("INSERT OR IGNORE INTO admin_mode_state(id, mode, updated_at) VALUES(1, 'default', 0)")
                c.execute("INSERT OR IGNORE INTO ultracode_state(id, enabled, never_elevate_permissions, updated_at) VALUES(1, 0, 1, 0)")
                c.execute(
                    "INSERT INTO conv_state(cid, is_workflow_child, caller_is_ro, last_pr_step, last_pt, jail_line0_checked, updated_at) "
                    "VALUES('doc-cid', 0, 0, 1, 25000, 1, ?)",
                    (int(time.time()),),
                )
                c.commit()
                c.close()

                def _bench(mode: str, payload_obj: dict[str, Any], n: int = 3) -> list[float]:
                    raw_in = json.dumps(payload_obj).encode("utf-8")
                    times: list[float] = []
                    for _ in range(n):
                        t0 = time.perf_counter()
                        subprocess.run(
                            [str(exe_path), mode, "--state-db", str(t_state), "--ace-db", str(t_ace)],
                            input=raw_in,
                            capture_output=True,
                            timeout=5.0,
                            creationflags=cflags,
                        )
                        times.append((time.perf_counter() - t0) * 1000.0)
                    return times

                pt_ms = _bench("pre_tool", {"conversationId": "doc-cid", "transcriptPath": str(t_tp), "toolCall": {"name": "edit_file", "args": {"Path": str(t_json)}}})
                pi_ms = _bench("pre_invocation", {"conversationId": "doc-cid", "transcriptPath": str(t_tp)})
                po_ms = _bench("post_tool", {"conversationId": "doc-cid", "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(t_json)}}})
                st_ms = _bench("stop", {"conversationId": "doc-cid", "transcriptPath": str(t_tp)})
                lat_data = {
                    "pre_tool_p50_ms": _percentile(pt_ms, 50),
                    "pre_inv_p50_ms": _percentile(pi_ms, 50),
                    "post_tool_json_p50_ms": _percentile(po_ms, 50),
                    "stop_p50_ms": _percentile(st_ms, 50),
                }
                add_check(
                    3,
                    "hook_latency_probe",
                    "PASS" if lat_data["pre_tool_p50_ms"] <= 30.0 else "WARN",
                    f"pre_tool={lat_data['pre_tool_p50_ms']}ms pre_inv={lat_data['pre_inv_p50_ms']}ms post_tool(.json)={lat_data['post_tool_json_p50_ms']}ms stop={lat_data['stop_p50_ms']}ms",
                    lat_data,
                )
        except Exception as exc:
            add_check(3, "hook_latency_probe", "WARN", f"probe error: {exc}")
    else:
        add_check(3, "hook_latency_probe", "WARN", "skipped native probe (no .exe)")

    # (4) SQLite PRAGMA quick_check + WAL size + corrupt artifact scan
    db_info: dict[str, Any] = {}
    db_ok = True
    for lbl, dbp in (("state.db", STATE_DB), ("ace_state.db", ace_cache_dir / "ace_state.db")):
        if not dbp.is_file():
            db_info[lbl] = "absent"
            continue
        try:
            con = sqlite3.connect(dbp.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
            try:
                qc = con.execute("PRAGMA quick_check").fetchone()[0]
                uv = con.execute("PRAGMA user_version").fetchone()[0]
            finally:
                con.close()
            wal_p = Path(str(dbp) + "-wal")
            wal_kb = round(wal_p.stat().st_size / 1024.0, 1) if wal_p.is_file() else 0.0
            db_info[lbl] = {"quick_check": qc, "user_version": uv, "kb": round(dbp.stat().st_size / 1024.0, 1), "wal_kb": wal_kb}
            if qc != "ok":
                db_ok = False
        except Exception as exc:
            db_info[lbl] = f"ERR:{exc}"
            db_ok = False
    corrupt_files = [p.name for p in STATE_DIR.glob("*.corrupt.*")] if STATE_DIR.is_dir() else []
    if corrupt_files:
        db_info["corrupt_quarantined"] = corrupt_files
    add_check(
        4,
        "sqlite_integrity",
        "PASS" if db_ok else "FAIL",
        f"state={db_info.get('state.db')} ace={db_info.get('ace_state.db')} corrupt_files={len(corrupt_files)}",
        db_info,
    )

    # (5) Live ace_mcp PIDs + isolated schema byte check + ace_vm smoke
    live_pids = list_live_ace_mcp_pids()
    schema_bytes = -1
    vm_ok = False
    try:
        if str(scripts_dir) not in sys.path:
            sys.path.insert(0, str(scripts_dir))
        if (scripts_dir / "ace_mcp.py").is_file():
            with tempfile.TemporaryDirectory(prefix="antilimity_mcp_doc_") as mtd:
                env = dict(os.environ)
                env["ACE_CACHE_DIR"] = mtd
                smoke_code = (
                    "import json, sys; sys.path.insert(0, sys.argv[1]); "
                    "import ace_mcp, ace_vm; "
                    "tools = getattr(ace_mcp, 'TOOL_DEFINITIONS', None) or getattr(ace_mcp, 'TOOLS', []); "
                    "eager = [t for t in tools if isinstance(t, dict) and (t.get('_meta') or {}).get('antigravity/alwaysLoad')]; "
                    "target = eager or tools; "
                    "tb = len(json.dumps(target, separators=(',', ':'), ensure_ascii=False).encode('utf-8')) if target else -1; "
                    "print(json.dumps({'eager_bytes': tb, 'vm_ok': hasattr(ace_vm, 'AtomicPatchAndVerify') or hasattr(ace_vm, 'run_vm')}))"
                )
                cp = subprocess.run(
                    [sys.executable, "-B", "-c", smoke_code, str(scripts_dir)],
                    capture_output=True, text=True, env=env, timeout=4.0, creationflags=cflags,
                )
                if cp.returncode == 0 and cp.stdout.strip():
                    sd = json.loads(cp.stdout.strip().splitlines()[-1])
                    schema_bytes = int(sd.get("eager_bytes", -1))
                    vm_ok = bool(sd.get("vm_ok", False))
    except Exception:
        pass
    mcp_ok = (schema_bytes <= 3400) if schema_bytes > 0 else True
    add_check(
        5,
        "ace_mcp_health",
        "PASS" if mcp_ok else "FAIL",
        f"live_pids={len(live_pids)} eager_schema_bytes={schema_bytes} vm_ready={vm_ok}",
        {"live_pids": len(live_pids), "eager_schema_bytes": schema_bytes, "vm_ready": vm_ok},
    )

    # (6) Tree-sitter 14/14 grammar verification
    loaded_langs: list[str] = []
    try:
        from quota_guard import _load_diag_ts_parser
        for lg in _EXPECTED_TS_LANGS:
            if _load_diag_ts_parser(lg) is not None:
                loaded_langs.append(lg)
    except Exception:
        pass
    ts_status = "PASS" if len(loaded_langs) == len(_EXPECTED_TS_LANGS) else "WARN"
    add_check(
        6,
        "treesitter_grammars",
        ts_status,
        f"{len(loaded_langs)}/{len(_EXPECTED_TS_LANGS)} offline grammars loaded (stdlib fallback always active)",
        {"loaded": loaded_langs, "total": len(_EXPECTED_TS_LANGS)},
    )

    # (7) Config & hooks.json zero-BOM JSON check
    cfg_issues: list[str] = []
    for jp in (CONFIG_PATH, CONFIG_DIR / "hooks.json"):
        if not jp.is_file():
            continue
        raw = jp.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            cfg_issues.append(f"{jp.name}:UTF8-BOM")
        try:
            json.loads(raw.decode("utf-8"))
        except Exception as exc:
            cfg_issues.append(f"{jp.name}:JSON_ERR({exc})")
    add_check(
        7,
        "config_and_hooks",
        "PASS" if not cfg_issues else "FAIL",
        "zero-BOM valid JSON" if not cfg_issues else "; ".join(cfg_issues),
        {"issues": cfg_issues},
    )

    # (8) Async edit-diagnostic toolchains matrix
    tc_matrix = {
        "cpp20_tier0_inline": exe_path is not None,
        "cpp20_json_inline": exe_path is not None,
        "python_compile": True,
        "toml_stdlib": sys.version_info >= (3, 11),
        "xml_svg_stdlib": True,
        "yaml_structural": True,
        "treesitter_14": len(loaded_langs) > 0,
        "powershell": bool(shutil.which("pwsh") or shutil.which("powershell.exe") or shutil.which("powershell")),
        "node": bool(shutil.which("node")),
        "ruff": bool(shutil.which("ruff")),
        "gofmt": bool(shutil.which("gofmt")),
        "glslangValidator": bool(shutil.which("glslangValidator")),
    }
    avail = [k for k, v in tc_matrix.items() if v]
    add_check(8, "async_diag_toolchains", "PASS", f"{len(avail)}/{len(tc_matrix)} checkers ready: {', '.join(avail)}", tc_matrix)

    # (9) Media pipeline & contact-sheets cache footprint
    ff = bool(shutil.which("ffmpeg"))
    ffp = bool(shutil.which("ffprobe"))
    sheets_dir = STATE_DIR / "sheets"
    sh_cnt = 0
    sh_kb = 0.0
    if sheets_dir.is_dir():
        for sp in sheets_dir.glob("*.jpg"):
            try:
                sh_cnt += 1
                sh_kb += sp.stat().st_size / 1024.0
            except OSError:
                pass
    add_check(
        9,
        "media_pipeline",
        "PASS" if (ff and ffp) else "WARN",
        f"ffmpeg={ff} ffprobe={ffp} cached_sheets={sh_cnt} ({sh_kb:.1f} KB)",
        {"ffmpeg": ff, "ffprobe": ffp, "sheets": sh_cnt, "kb": round(sh_kb, 1)},
    )

    # (10) Recent errors.log (last 24h) + events summary
    err_log = STATE_DIR / "errors.log"
    recent_errs = 0
    if err_log.is_file():
        cutoff_24h = int(time.time()) - 86400
        try:
            for ln in err_log.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = ln.strip().split()
                if parts and parts[0].isdigit() and int(parts[0]) >= cutoff_24h:
                    recent_errs += 1
                elif ln.startswith("--- ") and len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) >= cutoff_24h:
                    recent_errs += 1
        except Exception:
            pass
    add_check(
        10,
        "errors_and_health",
        "PASS" if recent_errs == 0 else "WARN",
        f"recent_24h_errors={recent_errs} log={err_log.name}",
        {"recent_24h_errors": recent_errs},
    )

    # (11) Admin Mode, WAL v11 & Stop Hook Health
    admin_info: dict[str, Any] = {
        "ace_admin_ok": False,
        "mode": "unknown",
        "forbid_os_elevation": True,
        "authorized_roots_count": 0,
        "ui_panel_present": False,
        "stop_hook_registered": None,
        "state_db_v11": None,
    }
    admin_status_lbl = "PASS"
    admin_notes: list[str] = []
    try:
        if str(scripts_dir) not in sys.path:
            sys.path.insert(0, str(scripts_dir))
        import ace_admin as _aa  # type: ignore[import-not-found]
        admin_info["ace_admin_ok"] = True
        st_a = _aa.get_status(
            config_path=str(CONFIG_PATH),
            state_db=str(STATE_DB),
            ace_db=str(ace_cache_dir / "ace_state.db"),
            limit=3,
        )
        auto_d = st_a.get("autonomy") or {}
        admin_info["mode"] = str(st_a.get("mode") or auto_d.get("mode") or "default")
        admin_info["forbid_os_elevation"] = bool(auto_d.get("forbid_os_elevation", True))
        admin_info["authorized_roots_count"] = len(auto_d.get("authorized_roots") or [])
        if not admin_info["forbid_os_elevation"]:
            admin_status_lbl = "FAIL"
            admin_notes.append("forbid_os_elevation!=True")
    except Exception as exc:
        admin_status_lbl = "WARN"
        admin_notes.append(f"ace_admin_err={exc}")

    ui_cands = [
        scripts_dir / "ui" / "admin_panel.html",
        scripts_dir.parent / "ui" / "admin_panel.html",
    ]
    admin_info["ui_panel_present"] = any(p.is_file() for p in ui_cands)

    hooks_json_p = CONFIG_DIR / "hooks.json"
    if hooks_json_p.is_file():
        try:
            hj = json.loads(hooks_json_p.read_text(encoding="utf-8-sig"))
            has_stop = isinstance(hj, dict) and (
                "Stop" in hj
                or any(isinstance(v, dict) and "Stop" in v for v in hj.values())
            )
            admin_info["stop_hook_registered"] = bool(has_stop)
            if not has_stop and admin_status_lbl == "PASS":
                admin_status_lbl = "WARN"
                admin_notes.append("Stop hook not registered in hooks.json")
        except Exception:
            admin_info["stop_hook_registered"] = False

    if STATE_DB.is_file():
        try:
            scon = sqlite3.connect(STATE_DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
            try:
                suv = int(scon.execute("PRAGMA user_version").fetchone()[0])
                stbls = {str(r[0]) for r in scon.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                acnt = sum(1 for t in _ADMIN_TABLES if t in stbls)
            finally:
                scon.close()
            admin_info["state_db_v11"] = (suv >= 11 and acnt == 5)
            admin_info["state_db_user_version"] = suv
            admin_info["state_db_admin_tables"] = f"{acnt}/5"
            if suv < 11 or acnt < 5:
                if admin_status_lbl == "PASS":
                    admin_status_lbl = "WARN"
                admin_notes.append(f"state.db uv={suv} admin_tables={acnt}/5")
        except Exception:
            pass

    add_check(
        11,
        "admin_mode_health",
        admin_status_lbl,
        f"mode={admin_info['mode']} roots={admin_info['authorized_roots_count']} forbid_elev={admin_info['forbid_os_elevation']} "
        f"ui_panel={admin_info['ui_panel_present']} stop_hook={admin_info['stop_hook_registered']}"
        + (f" ({'; '.join(admin_notes)})" if admin_notes else ""),
        admin_info,
    )

    # (12) UltraCode Health, SEC-12A Invariant, WAL v12 (6/6 tables), UI Switch (<56 KiB), Skill & Hooks
    uc_info: dict[str, Any] = {
        "ace_ultracode_ok": False,
        "enabled": False,
        "max_tier": "T3",
        "never_elevate_permissions": True,
        "state_db_v12": None,
        "state_db_ultracode_tables": "n/a",
        "ui_ultracode_switch": False,
        "ui_panel_bytes": 0,
        "skill_present": False,
        "rule_present": False,
        "hooks_matcher_ok": None,
    }
    uc_status_lbl = "PASS"
    uc_notes: list[str] = []

    # Config schema & SEC-12A check
    if CONFIG_PATH.is_file():
        try:
            raw_cfg_u = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
            uc_blk = raw_cfg_u.get("ultracode") if isinstance(raw_cfg_u, dict) else None
            if isinstance(uc_blk, dict):
                uc_info["enabled"] = bool(uc_blk.get("enabled", False))
                uc_info["max_tier"] = str(uc_blk.get("max_tier") or "T3")
                if uc_blk.get("never_elevate_permissions") is False:
                    uc_info["never_elevate_permissions"] = False
                    uc_status_lbl = "FAIL"
                    uc_notes.append("SEC-12A: never_elevate_permissions!=True in config")
            else:
                if uc_status_lbl == "PASS":
                    uc_status_lbl = "WARN"
                uc_notes.append("ultracode config block missing (defaults active)")
        except Exception as exc:
            uc_status_lbl = "WARN"
            uc_notes.append(f"config_read_err={exc}")

    # ace_ultracode importable check
    try:
        if str(scripts_dir) not in sys.path:
            sys.path.insert(0, str(scripts_dir))
        import ace_ultracode as _auc  # type: ignore[import-not-found]
        uc_info["ace_ultracode_ok"] = True
        st_u = _auc.get_ultracode_status(
            config_path=str(CONFIG_PATH),
            state_db=str(STATE_DB),
            ace_db=str(ace_cache_dir / "ace_state.db"),
            limit=3,
        )
        uc_cfg_live = st_u.get("config") or {}
        uc_info["enabled"] = bool(st_u.get("enabled", uc_info["enabled"]))
        uc_info["max_tier"] = str(uc_cfg_live.get("max_tier") or uc_info["max_tier"])
        if uc_cfg_live.get("never_elevate_permissions") is not True:
            uc_info["never_elevate_permissions"] = False
            uc_status_lbl = "FAIL"
            uc_notes.append("SEC-12A: runtime never_elevate_permissions!=True")
    except Exception as exc:
        if uc_status_lbl == "PASS":
            uc_status_lbl = "WARN"
        uc_notes.append(f"ace_ultracode_err={exc}")

    # state.db WAL v12 + 6/6 ultracode_* tables check
    if STATE_DB.is_file():
        try:
            scon = sqlite3.connect(STATE_DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
            try:
                suv = int(scon.execute("PRAGMA user_version").fetchone()[0])
                stbls = {str(r[0]) for r in scon.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                ucnt = sum(1 for t in _ULTRACODE_TABLES if t in stbls)
            finally:
                scon.close()
            uc_info["state_db_v12"] = (suv >= 12 and ucnt == 6)
            uc_info["state_db_user_version"] = suv
            uc_info["state_db_ultracode_tables"] = f"{ucnt}/6"
            if suv < 12 or ucnt < 6:
                if uc_status_lbl == "PASS":
                    uc_status_lbl = "WARN"
                uc_notes.append(f"state.db uv={suv} ultracode_tables={ucnt}/6")
        except Exception:
            pass

    # /ultracode skill & rules/ultracode_mode.md presence
    skill_cands = [
        scripts_dir.parent / "skills" / "ultracode" / "SKILL.md",
        scripts_dir.parent / "plugin" / "skills" / "ultracode" / "SKILL.md",
        CONFIG_DIR / "skills" / "ultracode" / "SKILL.md",
    ]
    rule_cands = [
        scripts_dir.parent / "plugin" / "rules" / "ultracode_mode.md",
        CONFIG_DIR / "plugins" / "antilimity" / "rules" / "ultracode_mode.md",
        CONFIG_DIR / "rules" / "ultracode_mode.md",
    ]
    uc_info["skill_present"] = any(p.is_file() for p in skill_cands)
    uc_info["rule_present"] = any(p.is_file() for p in rule_cands)
    if not uc_info["skill_present"]:
        if uc_status_lbl == "PASS":
            uc_status_lbl = "WARN"
        uc_notes.append("ultracode SKILL.md absent")
    if not uc_info["rule_present"]:
        if uc_status_lbl == "PASS":
            uc_status_lbl = "WARN"
        uc_notes.append("ultracode_mode.md rule absent")

    # admin_panel.html UltraCode switch + < 56 KiB budget
    for uip in ui_cands:
        if uip.is_file():
            try:
                raw_ui = uip.read_bytes()
                uc_info["ui_panel_bytes"] = len(raw_ui)
                txt_ui = raw_ui.decode("utf-8", errors="replace")
                has_sw = ("ultracodeToggle" in txt_ui) and ("data-ultracode" in txt_ui)
                uc_info["ui_ultracode_switch"] = has_sw
                if len(raw_ui) >= 57344:
                    uc_status_lbl = "FAIL"
                    uc_notes.append(f"admin_panel.html {len(raw_ui)} B >= 57344 B")
                elif not has_sw:
                    if uc_status_lbl == "PASS":
                        uc_status_lbl = "WARN"
                    uc_notes.append("admin_panel.html missing ultracodeToggle")
            except Exception:
                pass
            break

    # hooks.json mcp_ace_ultracode matcher check
    if hooks_json_p.is_file():
        try:
            hj_txt = hooks_json_p.read_text(encoding="utf-8-sig")
            has_uc_m = ("mcp_ace_ultracode" in hj_txt)
            uc_info["hooks_matcher_ok"] = has_uc_m
            if not has_uc_m and uc_status_lbl == "PASS":
                uc_status_lbl = "WARN"
                uc_notes.append("hooks.json missing mcp_ace_ultracode matcher")
        except Exception:
            uc_info["hooks_matcher_ok"] = False

    add_check(
        12,
        "ultracode_health",
        uc_status_lbl,
        f"enabled={uc_info['enabled']} max_tier={uc_info['max_tier']} never_elev={uc_info['never_elevate_permissions']} "
        f"tables={uc_info['state_db_ultracode_tables']} ui_switch={uc_info['ui_ultracode_switch']}({uc_info['ui_panel_bytes']}B) "
        f"skill={uc_info['skill_present']} rule={uc_info['rule_present']}"
        + (f" ({'; '.join(uc_notes)})" if uc_notes else ""),
        uc_info,
    )

    if deep:
        _run_doctor_deep_checks(checks, add_check, scripts_dir, ace_cache_dir, exe_path, live_pids, cflags)

    fail_cnt = sum(1 for c in checks if c["status"] == "FAIL")
    warn_cnt = sum(1 for c in checks if c["status"] == "WARN")
    pass_cnt = sum(1 for c in checks if c["status"] == "PASS")
    summary = {
        "product": "AntiLimity",
        "version": TARGET_VERSION,
        "deep": deep,
        "total_checks": len(checks),
        "pass": pass_cnt,
        "warn": warn_cnt,
        "fail": fail_cnt,
        "fixes_applied": fixes_applied,
        "checks": checks,
    }
    if as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        mode_tag = " Deep Doctor" if deep else " Doctor"
        print(f"=== AntiLimity v{TARGET_VERSION}{mode_tag} ({pass_cnt}/{len(checks)} PASS, {warn_cnt} WARN, {fail_cnt} FAIL) ===")
        for c in checks:
            print(f"  [{c['status']:4s}] ({c['id']:2d}) {c['name']:26s} {c['detail']}")
        if fixes_applied:
            print("Fixes applied:")
            for fx in fixes_applied:
                print(f"  - {fx}")
    return 1 if fail_cnt > 0 else 0


def run_gc_cache(
    dry_run: bool = False,
    max_age_days: int = 30,
    vacuum: bool = False,
    purge_reverts: bool = False,
    as_json: bool = False,
) -> int:
    """Lock-safe cache & branch lifecycle garbage collector (never crashes on live ace_mcp locks)."""
    now = time.time()
    max_age_sec = max(1, int(max_age_days)) * 86400
    cutoff_ts = now - max_age_sec
    ace_cache_dir = _resolve_ace_cache_dir()
    cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    report: dict[str, Any] = {
        "product": "AntiLimity",
        "version": TARGET_VERSION,
        "dry_run": dry_run,
        "max_age_days": max_age_days,
        "vacuum": vacuum,
        "purge_reverts": purge_reverts,
        "reclaimable_bytes": 0,
        "reclaimed_bytes": 0,
        "locked_skipped": 0,
        "stale_cache_dbs": 0,
        "wal_vacuumed_dbs": 0,
        "orphan_branches": 0,
        "pruned_sheets": 0,
        "pruned_corrupt_files": 0,
        "pruned_dead_pids": 0,
        "pruned_admin_blobs": 0,
        "state_db_rows_deleted": 0,
        "events_log_truncated": False,
        "details": [],
    }

    def _account(sz: int, removed: bool) -> None:
        report["reclaimable_bytes"] += max(0, sz)
        if not dry_run and removed:
            report["reclaimed_bytes"] += max(0, sz)

    def _probe_db_repo_root(dbp: Path) -> str:
        try:
            con = sqlite3.connect(dbp.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
            try:
                tbls = {str(r[0]).lower() for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                for cand in ("meta", "kv", "repo_meta", "graph_meta"):
                    if cand in tbls:
                        cols = [str(c[1]).lower() for c in con.execute(f"PRAGMA table_info({cand})").fetchall()]
                        if "key" in cols and "value" in cols:
                            row = con.execute(f"SELECT value FROM {cand} WHERE key IN ('repo_root','root') LIMIT 1").fetchone()
                            if row and row[0]:
                                return str(row[0])
                        elif "k" in cols and "v" in cols:
                            row = con.execute(f"SELECT v FROM {cand} WHERE k IN ('repo_root','root') LIMIT 1").fetchone()
                            if row and row[0]:
                                return str(row[0])
                        elif "repo_root" in cols:
                            row = con.execute(f"SELECT repo_root FROM {cand} LIMIT 1").fetchone()
                            if row and row[0]:
                                return str(row[0])
            finally:
                con.close()
        except Exception:
            pass
        return ""

    # 1. Stale ACE cache DB triplets (graph_*, fts_*, contracts_*, ext_oracle_*)
    stale_prefixes = ("graph_", "fts_", "contracts_", "ext_oracle_")
    live_dbs_for_wal: list[Path] = []
    if STATE_DB.is_file():
        live_dbs_for_wal.append(STATE_DB)
    if ace_cache_dir.is_dir():
        for dbp in sorted(ace_cache_dir.glob("*.db")):
            nm = dbp.name.lower()
            if not nm.startswith(stale_prefixes):
                live_dbs_for_wal.append(dbp)
                continue
            try:
                mt = dbp.stat().st_mtime
            except OSError:
                continue
            repo_r = _probe_db_repo_root(dbp)
            repo_gone = bool(repo_r and not os.path.exists(repo_r))
            is_stale = repo_gone or (mt < cutoff_ts)
            if not is_stale:
                live_dbs_for_wal.append(dbp)
                continue
            triplet = [dbp, Path(str(dbp) + "-wal"), Path(str(dbp) + "-shm")]
            trip_b = sum(p.stat().st_size for p in triplet if p.is_file())
            if dry_run:
                report["stale_cache_dbs"] += 1
                _account(trip_b, False)
                report["details"].append(f"stale_db:{dbp.name} ({trip_b // 1024} KB, repo_gone={repo_gone})")
            else:
                removed_any = False
                locked = False
                for tp in triplet:
                    if not tp.is_file():
                        continue
                    try:
                        tp.unlink()
                        removed_any = True
                    except (PermissionError, OSError):
                        locked = True
                if locked and not removed_any:
                    report["locked_skipped"] += 1
                elif removed_any:
                    report["stale_cache_dbs"] += 1
                    _account(trip_b, True)
                    report["details"].append(f"removed_stale_db:{dbp.name} ({trip_b // 1024} KB)")

    # 2. WAL checkpoint + incremental_vacuum / optional full VACUUM on live DBs
    for dbp in live_dbs_for_wal:
        if not dbp.is_file():
            continue
        try:
            wal_p = Path(str(dbp) + "-wal")
            wal_b = wal_p.stat().st_size if wal_p.is_file() else 0
            con_ro = sqlite3.connect(dbp.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
            try:
                pc = int(con_ro.execute("PRAGMA page_count").fetchone()[0])
                fc = int(con_ro.execute("PRAGMA freelist_count").fetchone()[0])
                ps = int(con_ro.execute("PRAGMA page_size").fetchone()[0])
            finally:
                con_ro.close()
            fl_pct = (100.0 * fc / max(1, pc))
            est_free = wal_b + (fc * ps if (vacuum or fc > 0) else 0)
            if dry_run:
                if est_free > 0:
                    report["wal_vacuumed_dbs"] += 1
                    _account(est_free, False)
                continue
            before_b = dbp.stat().st_size + (wal_p.stat().st_size if wal_p.is_file() else 0)
            con = sqlite3.connect(str(dbp), timeout=1.5, isolation_level=None)
            try:
                con.execute("PRAGMA busy_timeout=1500")
                con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                con.execute("PRAGMA incremental_vacuum(500)")
                if vacuum and fl_pct > 15.0:
                    con.execute("VACUUM")
            finally:
                con.close()
            after_b = dbp.stat().st_size + (wal_p.stat().st_size if wal_p.is_file() else 0)
            saved = max(0, before_b - after_b)
            report["wal_vacuumed_dbs"] += 1
            _account(saved, True)
        except (sqlite3.OperationalError, PermissionError, OSError):
            report["locked_skipped"] += 1
        except Exception:
            report["locked_skipped"] += 1

    # 3. Orphaned %TEMP%/ace_branches/* cross-checked against ace_state.db:ace_branches
    branches_root = Path(tempfile.gettempdir()) / "ace_branches"
    active_bmap, known_repos = _load_active_branches_map(ace_cache_dir)
    active_ids = {k for k, v in active_bmap.items() if v.get("status") in ("active", "open", "running", "staged", "")}
    pruned_any_branch = False
    if branches_root.is_dir():
        for entry in list(branches_root.iterdir()):
            try:
                mt = entry.stat().st_mtime
            except OSError:
                continue
            enm_low = entry.name.lower()
            is_revert = (enm_low in ("revert", "reverts") or enm_low.startswith("revert"))
            if is_revert:
                if not purge_reverts and (now - mt) < 7 * 86400:
                    continue
            else:
                if entry.name in active_ids or (now - mt) < 3600:
                    continue
            eb, _ = _dir_size_and_count(entry)
            if dry_run:
                report["orphan_branches"] += 1
                _account(eb, False)
                report["details"].append(f"orphan_branch:{entry.name} ({eb // 1024} KB)")
            else:
                try:
                    if entry.is_dir():
                        shutil.rmtree(entry)
                    else:
                        entry.unlink(missing_ok=True)
                    report["orphan_branches"] += 1
                    pruned_any_branch = True
                    _account(eb, True)
                except (PermissionError, OSError):
                    report["locked_skipped"] += 1
        if pruned_any_branch and not dry_run and shutil.which("git"):
            for rr in known_repos[:12]:
                if os.path.isdir(os.path.join(rr, ".git")):
                    try:
                        subprocess.run(
                            ["git", "-C", rr, "worktree", "prune"],
                            capture_output=True, timeout=3.0, creationflags=cflags,
                        )
                    except Exception:
                        pass

    # 4. Media sheets (*.tmp.* > 10min + enforce 80-sheet cap on *.jpg)
    sheets_dir = STATE_DIR / "sheets"
    if sheets_dir.is_dir():
        for tmpf in sheets_dir.glob("*.tmp.*"):
            try:
                st_f = tmpf.stat()
                if (now - st_f.st_mtime) > 600:
                    if dry_run:
                        report["pruned_sheets"] += 1
                        _account(st_f.st_size, False)
                    else:
                        tmpf.unlink(missing_ok=True)
                        report["pruned_sheets"] += 1
                        _account(st_f.st_size, True)
            except OSError:
                pass
        jpgs: list[tuple[float, int, Path]] = []
        for jp in sheets_dir.glob("*.jpg"):
            if ".tmp." in jp.name:
                continue
            try:
                st_j = jp.stat()
                jpgs.append((st_j.st_mtime, st_j.st_size, jp))
            except OSError:
                pass
        jpgs.sort(key=lambda x: x[0], reverse=True)
        for _mt, sz, jp in jpgs[80:]:
            if dry_run:
                report["pruned_sheets"] += 1
                _account(sz, False)
            else:
                try:
                    jp.unlink(missing_ok=True)
                    report["pruned_sheets"] += 1
                    _account(sz, True)
                except OSError:
                    report["locked_skipped"] += 1

    # 5. Corrupt quarantine files (cap to newest 3)
    if STATE_DIR.is_dir():
        cfiles: list[tuple[float, int, Path]] = []
        for cf in STATE_DIR.glob("*.corrupt.*"):
            try:
                st_c = cf.stat()
                cfiles.append((st_c.st_mtime, st_c.st_size, cf))
            except OSError:
                pass
        cfiles.sort(key=lambda x: x[0], reverse=True)
        for _mt, sz, cf in cfiles[3:]:
            if dry_run:
                report["pruned_corrupt_files"] += 1
                _account(sz, False)
            else:
                try:
                    cf.unlink(missing_ok=True)
                    report["pruned_corrupt_files"] += 1
                    _account(sz, True)
                except OSError:
                    report["locked_skipped"] += 1

    # 6. Dead PID files in ace_cache/pids
    pids_dir = ace_cache_dir / "pids"
    if pids_dir.is_dir():
        live_set = {int(x["pid"]) for x in list_live_ace_mcp_pids()}
        for pf in pids_dir.glob("ace_mcp.*.pid"):
            is_dead = False
            try:
                pdata = json.loads(pf.read_text(encoding="utf-8", errors="replace"))
                if int(pdata.get("pid", -1)) not in live_set:
                    is_dead = True
            except Exception:
                is_dead = True
            if is_dead:
                sz = pf.stat().st_size if pf.is_file() else 0
                if dry_run:
                    report["pruned_dead_pids"] += 1
                    _account(sz, False)
                else:
                    try:
                        pf.unlink(missing_ok=True)
                        report["pruned_dead_pids"] += 1
                        _account(sz, True)
                    except OSError:
                        report["locked_skipped"] += 1

    # 7. state.db row retention maintenance
    if STATE_DB.is_file():
        if dry_run:
            try:
                con_ro = sqlite3.connect(STATE_DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
                try:
                    c_sec = int(cutoff_ts)
                    est_rows = 0
                    for q in (
                        "SELECT COUNT(*) FROM conv_state WHERE updated_at < ?",
                        "SELECT COUNT(*) FROM warned_events WHERE ts < ?",
                        "SELECT COUNT(*) FROM tool_history WHERE ts < ?",
                        "SELECT COUNT(*) FROM text_reads WHERE updated_at < ?",
                    ):
                        try:
                            est_rows += int(con_ro.execute(q, (c_sec,)).fetchone()[0])
                        except sqlite3.OperationalError:
                            pass
                    report["state_db_rows_deleted"] = est_rows
                finally:
                    con_ro.close()
            except Exception:
                pass
        else:
            try:
                ms = run_state_db_maintenance(STATE_DB, retention_days=max_age_days)
                report["state_db_rows_deleted"] = int(ms.get("deleted_rows", 0))
            except Exception:
                report["locked_skipped"] += 1

    # 8. Ring-truncate quota_guard_events.jsonl if > 10 MiB (keep newest 20,000 lines)
    if EVENTS_LOG.is_file():
        try:
            ev_sz = EVENTS_LOG.stat().st_size
            if ev_sz > 10 * 1024 * 1024:
                lines = EVENTS_LOG.read_bytes().splitlines(keepends=True)
                keep = b"".join(lines[-20000:])
                saved_ev = max(0, ev_sz - len(keep))
                if dry_run:
                    report["events_log_truncated"] = True
                    _account(saved_ev, False)
                else:
                    tmp_ev = EVENTS_LOG.with_suffix(".jsonl.gc_tmp")
                    tmp_ev.write_bytes(keep)
                    os.replace(tmp_ev, EVENTS_LOG)
                    report["events_log_truncated"] = True
                    _account(saved_ev, True)
        except OSError:
            report["locked_skipped"] += 1

    # 8b. Prune orphaned Admin Mode checkpoint blobs not referenced by active/clean admin_checkpoints
    admin_blobs_dir = ace_cache_dir / "admin_checkpoints" / "blobs"
    if admin_blobs_dir.is_dir():
        ref_shas: set[str] = set()
        adb_p = ace_cache_dir / "ace_state.db"
        if adb_p.is_file():
            try:
                con_ab = sqlite3.connect(adb_p.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.5)
                try:
                    for (mjson,) in con_ab.execute(
                        "SELECT manifest_json FROM admin_checkpoints WHERE status IN ('clean','active')"
                    ).fetchall():
                        try:
                            md = json.loads(str(mjson or "{}"))
                            files_m = md.get("files") if isinstance(md, dict) else None
                            if isinstance(files_m, dict):
                                for entry in files_m.values():
                                    if isinstance(entry, dict) and entry.get("sha256"):
                                        ref_shas.add(str(entry["sha256"]).lower())
                        except Exception:
                            pass
                finally:
                    con_ab.close()
            except Exception:
                pass
        for bp in admin_blobs_dir.rglob("*"):
            if not bp.is_file():
                continue
            bname = bp.name.lower()
            if bname in ref_shas:
                continue
            try:
                st_b = bp.stat()
                if (now - st_b.st_mtime) < 300:
                    continue
                if dry_run:
                    report["pruned_admin_blobs"] += 1
                    _account(st_b.st_size, False)
                else:
                    bp.unlink(missing_ok=True)
                    report["pruned_admin_blobs"] += 1
                    _account(st_b.st_size, True)
            except OSError:
                report["locked_skipped"] += 1

    report["reclaimable_mb"] = round(report["reclaimable_bytes"] / (1024.0 * 1024.0), 2)
    report["reclaimed_mb"] = round(report["reclaimed_bytes"] / (1024.0 * 1024.0), 2)
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        tag = "DRY-RUN" if dry_run else "EXECUTED"
        print(f"=== AntiLimity v{TARGET_VERSION} Cache GC ({tag}, max_age={max_age_days}d) ===")
        print(
            f"  Reclaimable: {report['reclaimable_mb']:.2f} MB | Reclaimed: {report['reclaimed_mb']:.2f} MB | "
            f"Locked skipped: {report['locked_skipped']}"
        )
        print(
            f"  Stale DBs={report['stale_cache_dbs']} WAL/Vac DBs={report['wal_vacuumed_dbs']} "
            f"Orphan branches={report['orphan_branches']} Sheets={report['pruned_sheets']} "
            f"Corrupt={report['pruned_corrupt_files']} Dead PIDs={report['pruned_dead_pids']} "
            f"State rows={report['state_db_rows_deleted']} Events truncated={report['events_log_truncated']}"
        )
    return 0


def _load_state_db_session_telemetry(cid: str) -> tuple[dict[str, Any], dict[str, dict[str, int]]]:
    """Read WAL v12 conv_state + tool_waste_stats for `cid` (or all if cid=='') from STATE_DB (RO)."""
    conv_meta: dict[str, Any] = {"bpt_ema": 3.1, "est_turns_to_200k": -1, "last_velocity": 0}
    waste_map: dict[str, dict[str, int]] = {}
    if not STATE_DB.is_file():
        return conv_meta, waste_map
    try:
        con = sqlite3.connect(STATE_DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
        try:
            if cid:
                try:
                    row = con.execute(
                        "SELECT bpt_ema, est_turns_to_200k, last_velocity FROM conv_state WHERE cid = ? OR cid LIKE ? LIMIT 1",
                        (cid, f"{cid}%"),
                    ).fetchone()
                    if row is not None:
                        bpt = float(row[0]) if row[0] is not None else 3.1
                        conv_meta["bpt_ema"] = max(2.4, min(4.2, bpt if bpt > 0.1 else 3.1))
                        conv_meta["est_turns_to_200k"] = int(row[1]) if row[1] is not None else -1
                        conv_meta["last_velocity"] = int(row[2]) if row[2] is not None else 0
                except sqlite3.OperationalError:
                    pass
                try:
                    rows = con.execute(
                        "SELECT tool_name, SUM(calls), SUM(total_bytes), SUM(bloat_events), "
                        "SUM(reread_blocks), SUM(loop_blocks), SUM(thrash_warnings) "
                        "FROM tool_waste_stats WHERE cid = ? OR cid LIKE ? GROUP BY tool_name",
                        (cid, f"{cid}%"),
                    ).fetchall()
                    for r in rows:
                        waste_map[str(r[0])] = {
                            "calls": int(r[1] or 0),
                            "total_bytes": int(r[2] or 0),
                            "bloat_events": int(r[3] or 0),
                            "reread_blocks": int(r[4] or 0),
                            "loop_blocks": int(r[5] or 0),
                            "thrash_warnings": int(r[6] or 0),
                        }
                except sqlite3.OperationalError:
                    pass
            else:
                try:
                    row = con.execute("SELECT AVG(bpt_ema) FROM conv_state WHERE bpt_ema BETWEEN 2.4 AND 4.2").fetchone()
                    if row and row[0]:
                        conv_meta["bpt_ema"] = max(2.4, min(4.2, float(row[0])))
                except sqlite3.OperationalError:
                    pass
                try:
                    rows = con.execute(
                        "SELECT tool_name, SUM(calls), SUM(total_bytes), SUM(bloat_events), "
                        "SUM(reread_blocks), SUM(loop_blocks), SUM(thrash_warnings) "
                        "FROM tool_waste_stats GROUP BY tool_name"
                    ).fetchall()
                    for r in rows:
                        waste_map[str(r[0])] = {
                            "calls": int(r[1] or 0),
                            "total_bytes": int(r[2] or 0),
                            "bloat_events": int(r[3] or 0),
                            "reread_blocks": int(r[4] or 0),
                            "loop_blocks": int(r[5] or 0),
                            "thrash_warnings": int(r[6] or 0),
                        }
                except sqlite3.OperationalError:
                    pass
        finally:
            con.close()
    except Exception:
        pass
    return conv_meta, waste_map


def _stream_transcript_tool_inflow(tp: Path) -> tuple[Counter[str], Counter[str], int]:
    """Stream one transcript JSONL -> (calls_cnt, bytes_cnt, user_msg_cnt)."""
    calls_cnt: Counter[str] = Counter()
    bytes_cnt: Counter[str] = Counter()
    user_msgs = 0
    pending_tcs: list[str] = []
    post_idx = 0
    with open(tp, "r", encoding="utf-8", errors="replace") as fh:
        for ln in fh:
            if not ln.startswith("{"):
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            stype = str(obj.get("type") or "")
            if stype == "USER_INPUT":
                user_msgs += 1
            elif stype == "PLANNER_RESPONSE":
                tcs = obj.get("tool_calls") or []
                pending_tcs = [str(tc.get("name") or "unknown") for tc in tcs if isinstance(tc, dict)]
                for nm in pending_tcs:
                    calls_cnt[nm] += 1
                post_idx = 0
            elif stype not in ("CHECKPOINT", "EPHEMERAL_MESSAGE", "SYSTEM_MESSAGE"):
                content = obj.get("content")
                if isinstance(content, str):
                    b = len(content.encode("utf-8", errors="replace"))
                else:
                    b = len(ln.encode("utf-8", errors="replace"))
                tnm = str(obj.get("tool_name") or obj.get("name") or "").strip()
                if not tnm:
                    tnm = pending_tcs[post_idx] if post_idx < len(pending_tcs) else stype
                post_idx += 1
                bytes_cnt[tnm] += b
                if calls_cnt[tnm] == 0:
                    calls_cnt[tnm] += 1
    return calls_cnt, bytes_cnt, user_msgs


def _ascii_bar(pct: float, width: int = 10) -> str:
    filled = max(0, min(width, int(round((pct / 100.0) * width))))
    return "[" + ("#" * filled) + ("." * (width - filled)) + "]"


def run_compare(cid_a: str, cid_b: str, as_json: bool = False) -> int:
    pa = _find_conv_db_by_prefix(cid_a)
    pb = _find_conv_db_by_prefix(cid_b)
    if pa is None or pb is None:
        missing = cid_a if pa is None else cid_b
        print(f"Conversation DB not found for prefix: {missing}")
        return 1
    ra = audit_db(pa, cutoff_ts=0.0, use_call_ts=False)
    rb = audit_db(pb, cutoff_ts=0.0, use_call_ts=False)

    def _pct_delta(a: float, b: float) -> str:
        if a == 0:
            return "n/a" if b == 0 else "+inf"
        return f"{((b - a) / a) * 100.0:+.1f}%"

    tpa = _find_transcript_by_prefix(ra["cid"]) or _find_transcript_by_prefix(cid_a)
    tpb = _find_transcript_by_prefix(rb["cid"]) or _find_transcript_by_prefix(cid_b)
    ca_calls, ca_bytes, ua_msgs = _stream_transcript_tool_inflow(tpa) if tpa else (Counter(), Counter(), 0)
    cb_calls, cb_bytes, ub_msgs = _stream_transcript_tool_inflow(tpb) if tpb else (Counter(), Counter(), 0)
    _, waste_a = _load_state_db_session_telemetry(ra["cid"])
    _, waste_b = _load_state_db_session_telemetry(rb["cid"])

    def _sum_waste(wm: dict[str, dict[str, int]]) -> dict[str, int]:
        out = {"bloat_events": 0, "reread_blocks": 0, "loop_blocks": 0, "thrash_warnings": 0}
        for v in wm.values():
            for k in out:
                out[k] += int(v.get(k, 0))
        return out

    wa_tot = _sum_waste(waste_a)
    wb_tot = _sum_waste(waste_b)
    wa_sum = sum(wa_tot.values())
    wb_sum = sum(wb_tot.values())

    tier1x_a = round(100.0 * max(0, ra["calls"] - ra["over200k_calls"]) / max(1, ra["calls"]), 1)
    tier1x_b = round(100.0 * max(0, rb["calls"] - rb["over200k_calls"]) / max(1, rb["calls"]), 1)
    w1_per_msg_a = round(ra["w1"] / max(1, ua_msgs or ra["calls"]), 1)
    w1_per_msg_b = round(rb["w1"] / max(1, ub_msgs or rb["calls"]), 1)
    tok_per_turn_a = round((ra["in"] + ra["out"]) / max(1, ra["calls"]), 1)
    tok_per_turn_b = round((rb["in"] + rb["out"]) / max(1, rb["calls"]), 1)

    metrics = [
        ("Calls", ra["calls"], rb["calls"]),
        ("Checkpoints", ra["checkpoints"], rb["checkpoints"]),
        (">200k Calls", ra["over200k_calls"], rb["over200k_calls"]),
        ("1x Tier %", tier1x_a, tier1x_b),
        ("Peak Prompt Tok", ra["max_prompt"], rb["max_prompt"]),
        ("Input Tokens", ra["in"], rb["in"]),
        ("Cache-Read Tok", ra["cr"], rb["cr"]),
        ("Cache Hit %", round(ra["hit_pct"], 1), round(rb["hit_pct"], 1)),
        ("Output Tokens", ra["out"], rb["out"]),
        ("Thinking Tok", ra["think"], rb["think"]),
        ("Visible Out Tok", ra["vis_out"], rb["vis_out"]),
        ("W1 Weighted", round(ra["w1"]), round(rb["w1"])),
        ("W2 Weighted", round(ra["w2"]), round(rb["w2"])),
        ("W1 / Msg", w1_per_msg_a, w1_per_msg_b),
        ("In+Out / Turn", tok_per_turn_a, tok_per_turn_b),
        ("Waste Events", wa_sum, wb_sum),
        ("Wall-Clock (s)", ra["wall_sec"], rb["wall_sec"]),
    ]

    all_tools = sorted(
        set(ca_bytes.keys()) | set(cb_bytes.keys()),
        key=lambda t: -(ca_bytes[t] + cb_bytes[t]),
    )[:12]
    tool_deltas = [
        {
            "tool": t,
            "a_calls": ca_calls[t],
            "b_calls": cb_calls[t],
            "a_kb": round(ca_bytes[t] / 1024.0, 1),
            "b_kb": round(cb_bytes[t] / 1024.0, 1),
            "delta_kb_pct": _pct_delta(ca_bytes[t] / 1024.0, cb_bytes[t] / 1024.0),
        }
        for t in all_tools
    ]

    if as_json:
        print(
            json.dumps(
                {
                    "a": ra,
                    "b": rb,
                    "deltas": {k: _pct_delta(float(va), float(vb)) for k, va, vb in metrics},
                    "efficiency": {
                        "tier_1x_pct": [tier1x_a, tier1x_b],
                        "w1_per_user_msg": [w1_per_msg_a, w1_per_msg_b],
                        "tok_per_turn": [tok_per_turn_a, tok_per_turn_b],
                    },
                    "waste_delta": {"a": wa_tot, "b": wb_tot},
                    "tool_inflow_delta": tool_deltas,
                },
                indent=2,
            )
        )
        return 0
    print(f"=== AntiLimity v{TARGET_VERSION} Session A/B Compare ===")
    print(f"  A: {ra['cid']}   vs   B: {rb['cid']}")
    print(f"{'Metric':18s} {'Session A':>14s} {'Session B':>14s} {'Delta':>10s}")
    for lbl, va, vb in metrics:
        sa = f"{va:,.1f}" if isinstance(va, float) else f"{va:,d}"
        sb = f"{vb:,.1f}" if isinstance(vb, float) else f"{vb:,d}"
        print(f"{lbl:18s} {sa:>14s} {sb:>14s} {_pct_delta(float(va), float(vb)):>10s}")
    if tool_deltas:
        print("\nPer-Tool Inflow Delta Matrix:")
        print(f"{'Tool':24s} {'A KB':>10s} {'B KB':>10s} {'Delta':>10s} {'Calls A->B':>12s}")
        for td in tool_deltas:
            print(
                f"{td['tool']:24s} {td['a_kb']:10.1f} {td['b_kb']:10.1f} "
                f"{td['delta_kb_pct']:>10s} {td['a_calls']:>5d}->{td['b_calls']:<5d}"
            )
    if wa_sum or wb_sum:
        print("\nWaste Events Delta (WAL v12):")
        for wk in ("bloat_events", "reread_blocks", "loop_blocks", "thrash_warnings"):
            print(f"  {wk:18s} A={wa_tot[wk]:4d}  B={wb_tot[wk]:4d}  ({_pct_delta(wa_tot[wk], wb_tot[wk])})")
    return 0


def run_tools_roi(cid_prefix: str, as_json: bool = False, days: float = 7.0) -> int:
    is_all = cid_prefix.strip().lower() == "all"
    calls_cnt: Counter[str] = Counter()
    bytes_cnt: Counter[str] = Counter()
    tps_used: list[Path] = []

    if is_all:
        cutoff = time.time() - max(0.1, float(days)) * 86400
        for base in BRAIN_DIRS:
            if not base.is_dir():
                continue
            for d in base.iterdir():
                if not d.is_dir():
                    continue
                for fname in ("transcript_full.jsonl", "transcript.jsonl"):
                    tp_c = d / ".system_generated" / "logs" / fname
                    if tp_c.is_file():
                        try:
                            if tp_c.stat().st_mtime >= cutoff:
                                tps_used.append(tp_c)
                        except OSError:
                            pass
                        break
        if not tps_used:
            print(f"No transcripts found in last {days:g} days")
            return 1
        for tp_c in tps_used:
            try:
                cc, bc, _ = _stream_transcript_tool_inflow(tp_c)
                calls_cnt.update(cc)
                bytes_cnt.update(bc)
            except Exception:
                continue
        conv_meta, waste_map = _load_state_db_session_telemetry("")
        label = f"ALL ({len(tps_used)} sessions, last {days:g}d)"
    else:
        tp = _find_transcript_by_prefix(cid_prefix)
        if tp is None:
            print(f"Transcript not found for prefix: {cid_prefix}")
            return 1
        tps_used.append(tp)
        try:
            calls_cnt, bytes_cnt, _ = _stream_transcript_tool_inflow(tp)
        except Exception as exc:
            print(f"Failed to stream transcript {tp}: {exc}")
            return 1
        cid_full = tp.parents[2].name
        conv_meta, waste_map = _load_state_db_session_telemetry(cid_full)
        label = f"{cid_full[:12]}, {tp.name}"

    bpt_ema = float(conv_meta.get("bpt_ema", 3.1) or 3.1)
    tot_bytes = max(1, sum(bytes_cnt.values()))
    all_names = set(calls_cnt.keys()) | set(bytes_cnt.keys()) | set(waste_map.keys())
    rows: list[dict[str, Any]] = []
    ace_calls = raw_calls = ace_bytes = raw_bytes = 0
    for tnm in sorted(all_names, key=lambda k: (-bytes_cnt[k], -calls_cnt[k])):
        wm = waste_map.get(tnm, {})
        cnt = max(calls_cnt[tnm], int(wm.get("calls", 0)))
        tb = max(bytes_cnt[tnm], int(wm.get("total_bytes", 0)))
        kb = tb / 1024.0
        est_tok = int(round(tb / bpt_ema))
        avg_kb = kb / max(1, cnt)
        pct = 100.0 * tb / tot_bytes
        w_cnt = int(wm.get("bloat_events", 0)) + int(wm.get("reread_blocks", 0)) + int(wm.get("loop_blocks", 0)) + int(wm.get("thrash_warnings", 0))
        w_pct = round(100.0 * w_cnt / max(1, cnt), 1)
        if tnm.startswith("mcp_ace_"):
            ace_calls += cnt
            ace_bytes += tb
        elif tnm in ("read_file", "grep_search", "find_by_name", "run_command", "list_dir"):
            raw_calls += cnt
            raw_bytes += tb
        rows.append({
            "tool": tnm,
            "calls": cnt,
            "total_kb": round(kb, 1),
            "est_tokens": est_tok,
            "avg_kb": round(avg_kb, 2),
            "inflow_pct": round(pct, 1),
            "heatmap": _ascii_bar(pct),
            "waste_events": w_cnt,
            "waste_pct": w_pct,
            "waste_detail": wm,
        })

    ace_raw_tot = max(1, ace_calls + raw_calls)
    ace_share_pct = round(100.0 * ace_calls / ace_raw_tot, 1)
    hints: list[str] = []
    if bytes_cnt["read_file"] >= 100_000:
        hints.append(
            f"read_file loaded {bytes_cnt['read_file'] / 1024.0:.1f} KB — route code inspection through mcp_ace_read(mode='contract'|'symbol')."
        )
    if bytes_cnt["run_command"] >= 80_000:
        hints.append(
            f"run_command emitted {bytes_cnt['run_command'] / 1024.0:.1f} KB — bound stdout/stderr or use mcp_ace_exec(action='diagnose'|'patch_verify')."
        )
    top_waste = sorted((r for r in rows if r["waste_events"] > 0), key=lambda r: -r["waste_events"])
    if top_waste:
        tw = top_waste[0]
        hints.append(
            f"{tw['tool']} triggered {tw['waste_events']} waste events ({tw['waste_pct']}% of calls) — inspect reread/loop/thrash patterns."
        )
    if not hints:
        hints.append("Inflow profile looks clean — ACE-first routing is preserving 1x KV runway.")
    hints = hints[:3]

    payload_out = {
        "scope": "all" if is_all else str(tps_used[0]),
        "sessions": len(tps_used),
        "bpt_ema": round(bpt_ema, 2),
        "est_turns_to_200k": int(conv_meta.get("est_turns_to_200k", -1)),
        "last_velocity": int(conv_meta.get("last_velocity", 0)),
        "total_kb": round(tot_bytes / 1024.0, 1),
        "est_total_tokens": int(round(tot_bytes / bpt_ema)),
        "ace_vs_raw": {
            "ace_calls": ace_calls,
            "raw_calls": raw_calls,
            "ace_kb": round(ace_bytes / 1024.0, 1),
            "raw_kb": round(raw_bytes / 1024.0, 1),
            "ace_call_share_pct": ace_share_pct,
        },
        "hints": hints,
        "tools": rows,
    }
    if as_json:
        print(json.dumps(payload_out, indent=2))
        return 0
    runway_s = (
        f" | runway={conv_meta['est_turns_to_200k']} turns @ +{conv_meta['last_velocity']:,} tok/turn"
        if conv_meta.get("est_turns_to_200k", -1) >= 0 and conv_meta.get("last_velocity", 0) > 0
        else ""
    )
    print(f"=== AntiLimity v{TARGET_VERSION} Per-Tool Inflow ROI ({label}, bpt={bpt_ema:.2f}{runway_s}) ===")
    print(f"{'Tool':24s} {'Calls':>5s} {'KB':>8s} {'EstTok':>9s} {'AvgKB':>6s} {'Inflow%':>7s} {'Heatmap':12s} {'Waste%':>7s}")
    for r in rows:
        print(
            f"{r['tool']:24s} {r['calls']:5d} {r['total_kb']:8.1f} "
            f"{r['est_tokens']:9,d} {r['avg_kb']:6.1f} {r['inflow_pct']:6.1f}% {r['heatmap']:12s} {r['waste_pct']:6.1f}%"
        )
    print(
        f"TOTAL INFLOW: {tot_bytes / 1024.0:.1f} KB (~{int(round(tot_bytes / bpt_ema)):,} est. tokens) | "
        f"ACE vs Raw calls: {ace_calls}/{raw_calls} ({ace_share_pct:.1f}% ACE)"
    )
    print("Actionable hints:")
    for h in hints:
        print(f"  - {h}")
    return 0


def _load_ace_admin_mod() -> Any:
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import ace_admin  # type: ignore[import-not-found]
    return ace_admin


def run_admin_mode_switch(mode: str, roots: list[str] | None = None, as_json: bool = False) -> int:
    ace_cache_dir = _resolve_ace_cache_dir()
    aa = _load_ace_admin_mod()
    res = aa.set_mode(
        mode,
        authorized_roots=(roots if roots else None),
        updated_by="doctor",
        config_path=str(CONFIG_PATH),
        state_db=str(STATE_DB),
        ace_db=str(ace_cache_dir / "ace_state.db"),
    )
    if as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res.get("ok"):
            auto_d = res.get("autonomy") or {}
            print(
                f"=== AntiLimity v{TARGET_VERSION} Autonomy Mode Updated ===\n"
                f"  mode={res.get('mode')} epoch={res.get('contract_epoch')} "
                f"forbid_os_elevation={auto_d.get('forbid_os_elevation', True)} "
                f"roots={auto_d.get('authorized_roots', [])}"
            )
        else:
            print(f"ERROR: {res.get('error', 'mode switch failed')}")
    return 0 if res.get("ok") else 1


def run_admin_status_cmd(cid: str = "", root: str = "", as_json: bool = False, audit_mode: bool = False) -> int:
    ace_cache_dir = _resolve_ace_cache_dir()
    aa = _load_ace_admin_mod()
    st = aa.get_status(
        cid=cid,
        root=root,
        config_path=str(CONFIG_PATH),
        state_db=str(STATE_DB),
        ace_db=str(ace_cache_dir / "ace_state.db"),
        limit=(25 if audit_mode else 10),
    )
    if as_json:
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0 if st.get("ok") else 1
    auto_d = st.get("autonomy") or {}
    tel = st.get("telemetry") or {}
    hdr = "Admin Audit Ledger" if audit_mode else "Admin Mode Status"
    print(f"=== AntiLimity v{TARGET_VERSION} {hdr} ===")
    print(
        f"  mode={st.get('mode')} epoch={auto_d.get('contract_epoch', 1)} "
        f"phase={tel.get('phase', 'PLAN')} needs_verify={tel.get('needs_verify', False)} "
        f"forbid_os_elevation={auto_d.get('forbid_os_elevation', True)}"
    )
    print(f"  authorized_roots={auto_d.get('authorized_roots', [])}")
    print(
        f"  telemetry: auto_approved={tel.get('auto_approved_count', 0)} blocked={tel.get('blocked_ops_count', 0)} "
        f"edits={tel.get('edited_files_count', 0)} recoveries={tel.get('recovery_attempts', 0)} "
        f"nudges={tel.get('auto_nudge_count', 0)}"
    )
    chks = st.get("checkpoints") or []
    decs = st.get("decisions") or []
    recs = st.get("recoveries") or []
    print(f"  checkpoints={len(chks)} decisions={len(decs)} recoveries={len(recs)}")
    if audit_mode:
        for d in decs[:15]:
            print(f"  [DEC] {d.get('decision_id')} ({d.get('status')}): {d.get('title')} -> {d.get('choice')}")
        for c in chks[:15]:
            print(f"  [CHK] {c.get('checkpoint_id')} ({c.get('kind')}/{c.get('status')}): {c.get('label')} files={c.get('file_count')}")
        for r in recs[:15]:
            print(f"  [REC] #{r.get('attempt_no')} ({r.get('outcome')}): {r.get('error_kind')} -> {r.get('action_taken')}")
    return 0 if st.get("ok") else 1


def run_admin_rollback_cmd(checkpoint_id: str, cid: str = "", as_json: bool = False) -> int:
    ace_cache_dir = _resolve_ace_cache_dir()
    aa = _load_ace_admin_mod()
    res = aa.rollback_checkpoint(
        checkpoint_id,
        cid=cid,
        config_path=str(CONFIG_PATH),
        state_db=str(STATE_DB),
        ace_db=str(ace_cache_dir / "ace_state.db"),
    )
    if as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res.get("ok"):
            print(
                f"=== AntiLimity v{TARGET_VERSION} Admin Rollback Complete ===\n"
                f"  checkpoint={res.get('checkpoint_id')} pre_rollback={res.get('pre_rollback_checkpoint_id')} "
                f"restored={len(res.get('restored_files') or [])} removed={len(res.get('removed_files') or [])}"
            )
        else:
            print(f"ERROR: {res.get('error', 'rollback failed')}")
    return 0 if res.get("ok") else 1


def _load_ace_ultracode_mod() -> Any:
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import ace_ultracode  # type: ignore[import-not-found]
    return ace_ultracode


def run_ultracode_cmd(action: str, cid: str = "", root: str = "", as_json: bool = False) -> int:
    ace_cache_dir = _resolve_ace_cache_dir()
    uc = _load_ace_ultracode_mod()
    act = action.strip().lower()
    if act in ("on", "off"):
        res = uc.set_ultracode_enabled(
            act == "on",
            updated_by="doctor",
            config_path=str(CONFIG_PATH),
            state_db=str(STATE_DB),
            ace_db=str(ace_cache_dir / "ace_state.db"),
        )
        if as_json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            if res.get("ok"):
                uc_d = res.get("ultracode") or {}
                print(
                    f"=== AntiLimity v{TARGET_VERSION} UltraCode Updated ===\n"
                    f"  enabled={res.get('enabled')} epoch={res.get('config_epoch')} "
                    f"max_tier={uc_d.get('max_tier', 'T3')} pinned_tier={uc_d.get('pinned_tier', '') or 'auto'} "
                    f"never_elevate_permissions={uc_d.get('never_elevate_permissions', True)}"
                )
            else:
                print(f"ERROR: {res.get('error', 'ultracode update failed')}")
        return 0 if res.get("ok") else 1

    st = uc.get_ultracode_status(
        cid=cid,
        root=root,
        config_path=str(CONFIG_PATH),
        state_db=str(STATE_DB),
        ace_db=str(ace_cache_dir / "ace_state.db"),
        limit=10,
    )
    if as_json:
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0 if st.get("ok") else 1
    cfg_u = st.get("config") or {}
    tel = st.get("telemetry") or {}
    print(f"=== AntiLimity v{TARGET_VERSION} UltraCode Status ===")
    print(
        f"  enabled={st.get('enabled')} epoch={cfg_u.get('config_epoch', 1)} "
        f"tier={tel.get('tier', 'T0')}({tel.get('tier_score', 0)}) max_tier={cfg_u.get('max_tier', 'T3')} "
        f"pinned={tel.get('pinned_tier') or 'auto'} never_elevate_permissions={cfg_u.get('never_elevate_permissions', True)}"
    )
    print(
        f"  mission={tel.get('mission_id') or 'none'} ({tel.get('criteria_done', 0)}/{tel.get('criteria_total', 0)}) "
        f"workstreams={tel.get('active_workstreams', 0)} hypotheses={tel.get('active_hypotheses', 0)} "
        f"reviews={tel.get('reviews_count', 0)}"
    )
    print(
        f"  thrash: osc={tel.get('oscillation_count', 0)} reread={tel.get('reread_thrash_count', 0)} "
        f"errs={tel.get('consecutive_errors', 0)} pivot={tel.get('pivot_required', False)}"
    )
    return 0 if st.get("ok") else 1


def main() -> None:
    ap = argparse.ArgumentParser(description=f"AntiLimity v{TARGET_VERSION} Quota & Diagnostics Audit CLI")
    ap.add_argument("--days", type=float, default=7.0)
    ap.add_argument("--cid", type=str, default="")
    ap.add_argument("--events", action="store_true")
    ap.add_argument("--radar", action="store_true")
    ap.add_argument("--db-mtime", action="store_true", help="Legacy DB mtime filter instead of exact call_ts")
    ap.add_argument("--doctor", action="store_true", help="Run 12-point (17-point with --deep) AntiLimity self-diagnostics")
    ap.add_argument("--deep", action="store_true", help="Enable deep checks (13-17) with --doctor")
    ap.add_argument("--fix", action="store_true", help="Safe maintenance with --doctor (prune dead PIDs, GC state.db)")
    ap.add_argument("--gc-cache", action="store_true", help="Lock-safe garbage collection across ACE cache, WAL, branches & sheets")
    ap.add_argument("--dry-run", action="store_true", help="Report reclaimable bytes without mutating files (with --gc-cache)")
    ap.add_argument("--max-age-days", type=int, default=30, help="Age cutoff in days for --gc-cache (default: 30)")
    ap.add_argument("--vacuum", action="store_true", help="Run full SQLite VACUUM when freelist_pct > 15%% (with --gc-cache)")
    ap.add_argument("--purge-reverts", action="store_true", help="Also purge <7d branch revert backups (with --gc-cache)")
    ap.add_argument("--compare", nargs=2, metavar=("CID_A", "CID_B"), help="Side-by-side A/B session comparison")
    ap.add_argument("--tools", type=str, default="", help="Per-tool inflow heatmap & waste ROI for CID prefix or 'all'")
    ap.add_argument(
        "--mode",
        type=str,
        choices=["request_review", "default", "auto", "turbo", "admin"],
        default="",
        help="Switch AntiLimity autonomy mode (request_review|default|auto|turbo|admin)",
    )
    ap.add_argument(
        "--root",
        action="append",
        default=[],
        help="Authorized workspace root directory (repeatable with --mode, or filter with --admin-status/--admin-audit/--ultracode)",
    )
    ap.add_argument("--admin-status", action="store_true", help="Display Admin Mode status, locked roots, and session telemetry")
    ap.add_argument("--admin-audit", action="store_true", help="Display Admin Mode decision ledger, checkpoints, and recovery log")
    ap.add_argument("--admin-rollback", type=str, default="", metavar="CHECKPOINT_ID", help="Atomically roll back an Admin checkpoint")
    ap.add_argument(
        "--ultracode",
        type=str,
        choices=["on", "off", "status"],
        default="",
        help="Toggle or inspect orthogonal UltraCode layer (on|off|status)",
    )
    ap.add_argument("--json", action="store_true", help="Machine-readable JSON output for --doctor/--gc-cache/--compare/--tools/--mode/--admin-*/--ultracode")
    args = ap.parse_args()

    if args.mode:
        raise SystemExit(run_admin_mode_switch(args.mode, roots=args.root, as_json=args.json))
    if args.ultracode:
        raise SystemExit(run_ultracode_cmd(args.ultracode, cid=args.cid, root=(args.root[0] if args.root else ""), as_json=args.json))
    if args.admin_status:
        raise SystemExit(run_admin_status_cmd(cid=args.cid, root=(args.root[0] if args.root else ""), as_json=args.json, audit_mode=False))
    if args.admin_audit:
        raise SystemExit(run_admin_status_cmd(cid=args.cid, root=(args.root[0] if args.root else ""), as_json=args.json, audit_mode=True))
    if args.admin_rollback:
        raise SystemExit(run_admin_rollback_cmd(args.admin_rollback, cid=args.cid, as_json=args.json))
    if args.doctor:
        raise SystemExit(run_doctor(fix=args.fix, as_json=args.json, deep=args.deep))
    if args.gc_cache:
        raise SystemExit(
            run_gc_cache(
                dry_run=args.dry_run,
                max_age_days=args.max_age_days,
                vacuum=args.vacuum,
                purge_reverts=args.purge_reverts,
                as_json=args.json,
            )
        )
    if args.compare:
        raise SystemExit(run_compare(args.compare[0], args.compare[1], as_json=args.json))
    if args.tools:
        raise SystemExit(run_tools_roi(args.tools, as_json=args.json, days=args.days))

    if args.cid:
        match = _find_conv_db_by_prefix(args.cid)
        if match is None:
            print(f"No DB matching {args.cid}")
            return
        r = audit_db(match, cutoff_ts=0.0, use_call_ts=False)
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return

    cutoff = datetime.datetime.now().timestamp() - args.days * 86400
    db_items: list[tuple[float, Path]] = []
    if CONV_DIR.is_dir():
        for p in CONV_DIR.glob("*.db"):
            try:
                mt = p.stat().st_mtime
            except OSError:
                continue
            db_items.append((mt, p))
    db_items.sort(key=lambda x: x[0], reverse=True)
    tot_calls = tot_over200k = tot_cp = tot_skipped = 0
    tot_w1 = tot_w2 = 0.0
    tot_in = tot_cr = tot_out = tot_th = tot_vis = 0
    model_tot: Counter[str] = Counter()

    mode_lbl = "DB mtime" if args.db_mtime else "exact call_ts"
    print(f"=== AntiLimity v{TARGET_VERSION} Quota Audit (last {args.days:g} days, {mode_lbl}) ===")
    print(f"{'CID':10} {'Calls':5} {'CP':3} {'>200k':5} {'MaxTok':8} {'Hit%':5} {'W1(M)':7} {'Models'}")
    shown = 0
    for mt, p in db_items:
        if mt < cutoff:
            break
        try:
            r = audit_db(p, cutoff_ts=cutoff, use_call_ts=(not args.db_mtime))
        except Exception:
            continue
        tot_skipped += r.get("oversized_skipped", 0)
        if r["calls"] == 0:
            continue
        tot_calls += r["calls"]
        tot_over200k += r["over200k_calls"]
        tot_cp += r["checkpoints"]
        tot_w1 += r["w1"]
        tot_w2 += r["w2"]
        tot_in += r["in"]
        tot_cr += r["cr"]
        tot_out += r["out"]
        tot_th += r["think"]
        tot_vis += r["vis_out"]
        model_tot.update(r["models"])
        if shown < 35:
            mstr = ", ".join(f"{k}:{v}" for k, v in sorted(r["models"].items(), key=lambda x: -x[1])[:2])
            print(
                f"{r['cid'][:8]:10} {r['calls']:5d} {r['checkpoints']:3d} "
                f"{r['over200k_calls']:5d} {r['max_prompt']:8,d} {r['hit_pct']:4.0f}% "
                f"{r['w1']/1e6:7.2f} {mstr}"
            )
            shown += 1

    hit_all = (100.0 * tot_cr / (tot_in + tot_cr)) if (tot_in + tot_cr) else 0.0
    th_pct = (100.0 * tot_th / max(1, tot_out))
    skip_note = f"  oversized_blobs_skipped={tot_skipped}" if tot_skipped else ""
    print(
        f"\nTOTAL: calls={tot_calls:,}  checkpoints={tot_cp}  >200k_calls={tot_over200k} "
        f"({100.0*tot_over200k/max(1,tot_calls):.1f}%)  hit={hit_all:.1f}%  "
        f"out={tot_out/1e6:.2f}M (think={th_pct:.1f}%)  W1={tot_w1/1e6:.2f}M  W2={tot_w2/1e6:.2f}M{skip_note}"
    )
    print("MODELS:", dict(model_tot.most_common(6)))

    if args.events and EVENTS_LOG.exists():
        print("\n=== QuotaGuard Events ===")
        ev_cnt: Counter[str] = Counter()
        lines = EVENTS_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        for ln in lines:
            try:
                ev_cnt[json.loads(ln).get("event", "?")] += 1
            except Exception:
                pass
        print("Counts:", dict(ev_cnt))
        for ln in lines[-15:]:
            print(" ", ln)

    ace_cache_dir = _resolve_ace_cache_dir()
    ace_db = ace_cache_dir / "ace_state.db"
    ace_pid = ace_cache_dir / "ace_mcp.pid"
    ace_pids_dir = ace_cache_dir / "pids"
    if ace_db.is_file() or ace_pid.is_file() or ace_pids_dir.is_dir() or STATE_DB.is_file() or EVENTS_LOG.is_file():
        live_pids = list_live_ace_mcp_pids()
        if live_pids:
            pid_state = "ALIVE " + ", ".join(f"pid={x['pid']} v={x.get('version', '?')}" for x in live_pids)
        elif ace_pid.is_file() or (ace_pids_dir.is_dir() and any(ace_pids_dir.glob("ace_mcp.*.pid"))):
            pid_state = "STALE_PID (stopped)"
        else:
            pid_state = "stopped"

        counts_str = ""
        rk_cnt = 0
        branch_summary = "0"
        if ace_db.is_file():
            try:
                acon = sqlite3.connect(ace_db.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
                try:
                    tables = {
                        r[0] for r in acon.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    c_mem = acon.execute("SELECT COUNT(*) FROM memory_entries").fetchone()[0] if "memory_entries" in tables else 0
                    c_seen = acon.execute("SELECT COUNT(*) FROM seen_files").fetchone()[0] if "seen_files" in tables else 0
                    c_exec = acon.execute("SELECT COUNT(*) FROM exec_runs").fetchone()[0] if "exec_runs" in tables else 0
                    c_ho = acon.execute("SELECT COUNT(*) FROM handoffs").fetchone()[0] if "handoffs" in tables else 0
                    c_mut = acon.execute("SELECT COUNT(*) FROM file_mutations").fetchone()[0] if "file_mutations" in tables else 0
                    counts_str = f"memory={c_mem} seen_files={c_seen} exec_runs={c_exec} handoffs={c_ho} mutations={c_mut}"
                    if "repo_knowledge" in tables:
                        rk_cnt = int(acon.execute("SELECT COUNT(*) FROM repo_knowledge").fetchone()[0])
                    if "ace_branches" in tables:
                        b_rows = acon.execute(
                            "SELECT status, COUNT(*) FROM ace_branches GROUP BY status ORDER BY COUNT(*) DESC"
                        ).fetchall()
                        b_tot = sum(int(r[1]) for r in b_rows)
                        if b_tot > 0:
                            b_parts = ", ".join(f"{r[0]}:{r[1]}" for r in b_rows)
                            branch_summary = f"{b_tot} ({b_parts})"
                finally:
                    acon.close()
            except Exception as exc:
                counts_str = f"db-err={exc}"

        graph_cnt = fts_cnt = 0
        graph_bytes = fts_bytes = 0
        if ace_cache_dir.is_dir():
            for p in ace_cache_dir.iterdir():
                nm = p.name
                try:
                    sz = p.stat().st_size if p.is_file() else 0
                except OSError:
                    sz = 0
                if nm.startswith("graph_"):
                    if nm.endswith(".db"):
                        graph_cnt += 1
                    graph_bytes += sz
                elif nm.startswith("fts_"):
                    if nm.endswith(".db"):
                        fts_cnt += 1
                    fts_bytes += sz

        wf_summary = "n/a"
        if STATE_DB.is_file():
            try:
                qcon = sqlite3.connect(STATE_DB.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
                try:
                    qcols = {r[1] for r in qcon.execute("PRAGMA table_info(conv_state)").fetchall()}
                    if "is_workflow_child" in qcols:
                        wf_counts: dict[int, int] = {-1: 0, 0: 0, 1: 0}
                        for k, cnt in qcon.execute(
                            "SELECT is_workflow_child, COUNT(*) FROM conv_state GROUP BY is_workflow_child"
                        ).fetchall():
                            wf_counts[int(k)] = int(cnt)
                        jailed_cnt = (
                            int(qcon.execute("SELECT COUNT(*) FROM conv_state WHERE has_branch_jail = 1").fetchone()[0])
                            if "has_branch_jail" in qcols
                            else 0
                        )
                        wf_summary = (
                            f"wf={wf_counts.get(1, 0)} root/std={wf_counts.get(0, 0)} "
                            f"unk={wf_counts.get(-1, 0)} jailed={jailed_cnt}"
                        )
                finally:
                    qcon.close()
            except Exception as exc:
                wf_summary = f"err={exc}"

        fp_downgrades = 0
        routed_flash = 0
        graph_nodes = 0
        advisory_160k = 0
        jail_events = 0
        if EVENTS_LOG.is_file():
            try:
                for ln in EVENTS_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not ln.strip():
                        continue
                    try:
                        ev_obj = json.loads(ln)
                    except Exception:
                        continue
                    ev_nm = str(ev_obj.get("event") or "")
                    if ev_nm == "subagent_routed_flash":
                        routed_flash += 1
                        if str(ev_obj.get("reason") or "") == "builtin_research":
                            fp_downgrades += 1
                    elif ev_nm in ("subagent_160k_advisory", "subagent_advisory_160k"):
                        advisory_160k += 1
                    elif ev_nm.startswith("branch_jail_"):
                        jail_events += 1
            except Exception:
                pass
        if ace_cache_dir.is_dir():
            for gf in ace_cache_dir.glob("graph_*.db"):
                try:
                    gcon = sqlite3.connect(gf.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
                    try:
                        row_n = gcon.execute("SELECT COUNT(*) FROM nodes").fetchone()
                        if row_n:
                            graph_nodes += int(row_n[0])
                    finally:
                        gcon.close()
                except Exception:
                    pass
        ace_tel = collect_ace_telemetry(ace_cache_dir, EVENTS_LOG)

        print(f"\n=== AntiLimity v{TARGET_VERSION} ACE Telemetry ===")
        print(f"  mcp_server: {pid_state}  {counts_str}")
        print(
            f"  caches: graph={graph_cnt} ({graph_bytes / (1024*1024):.2f} MB) "
            f"fts={fts_cnt} ({fts_bytes / (1024*1024):.2f} MB)  "
            f"repo_knowledge={rk_cnt}  branches={branch_summary}  "
            f"is_workflow_child: {wf_summary}"
        )
        print(
            f"  graph_metrics: indexed_nodes={graph_nodes} graph_dbs={graph_cnt} "
            f"advisory_160k={advisory_160k} jail_events={jail_events}  "
            f"fp_downgrades={fp_downgrades} (routed_flash_total={routed_flash})"
        )
        print(
            f"  lifecycle: auto_park_p1={ace_tel['auto_park_p1']}  "
            f"precliff_advisories={ace_tel['precliff_advisories']}  "
            f"read_batch_advisory={ace_tel['read_batch_advisory']}  "
            f"vm_runs={ace_tel['vm_runs']}  "
            f"handle_spills={ace_tel['handle_spills']}"
        )

    if args.radar or args.events:
        print_expiry_radar()


if __name__ == "__main__":
    main()
