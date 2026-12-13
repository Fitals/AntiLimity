#!/usr/bin/env python3
"""
AntiLimity v0.1.1 Quota, Diagnostics & Telemetry Audit CLI (agy_quota_audit.py)

Usage:
  python agy_quota_audit.py [--days 7] [--cid <prefix>] [--events] [--radar] [--db-mtime]
  python agy_quota_audit.py --doctor [--fix] [--json]
  python agy_quota_audit.py --compare <cid_a> <cid_b> [--json]
  python agy_quota_audit.py --tools <cid> [--json]

Features (v0.1.1):
  - Exact per-call timestamp (`call_ts`) filtering by default (pass --db-mtime for legacy DB mtime).
  - Exact `f9` (thinking) vs `f10` (visible output) split without double-counting.
  - Strict 511MB-blob immunity (`length(data) <= 16 MiB` streaming SQL).
  - 10-point `--doctor [--fix] [--json]` health, PE32+ binary purity, latency & DB audit.
  - `--compare <a> <b>` side-by-side A/B session comparator with `% Delta` & wall-clock timing.
  - `--tools <cid>` per-tool call count & token-inflow ROI breakdown.
  - Live QuotaGuard & ACE cache/telemetry breakdown + 50-min KV-cache expiry radar.
"""

from __future__ import annotations

import argparse
import bisect
import datetime
import json
import os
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

TARGET_VERSION = "0.1.1"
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


def run_doctor(fix: bool = False, as_json: bool = False) -> int:
    """10-point AntiLimity v0.1.1 self-diagnostics (<1.5s) with optional --fix maintenance."""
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

    # (1) Version parity across VERSION, quota_guard_config.json, quota_guard_fast.exe, ace_mcp.py
    vers: dict[str, str] = {}
    repo_root_cand = scripts_dir.parent.parent
    ver_file = repo_root_cand / "VERSION"
    if ver_file.is_file():
        vers["VERSION"] = ver_file.read_text(encoding="utf-8", errors="replace").strip()
    if CONFIG_PATH.is_file():
        try:
            cfg_d = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            vers["quota_guard_config"] = str(cfg_d.get("version") or cfg_d.get("release") or "?")
        except Exception as exc:
            vers["quota_guard_config"] = f"ERR:{exc}"
    if exe_path is not None:
        try:
            cp = subprocess.run([str(exe_path), "self_check"], capture_output=True, text=True, timeout=3.0, creationflags=cflags)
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
            import re as _re
            m = _re.search(r'ACE_VERSION\s*=\s*"([^"]+)"|"version"\s*:\s*"(\d+\.\d+\.\d+)"', m_txt)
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
                c.execute("PRAGMA user_version=9")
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
                lat_data = {
                    "pre_tool_p50_ms": _percentile(pt_ms, 50),
                    "pre_inv_p50_ms": _percentile(pi_ms, 50),
                    "post_tool_json_p50_ms": _percentile(po_ms, 50),
                }
                add_check(
                    3,
                    "hook_latency_probe",
                    "PASS" if lat_data["pre_tool_p50_ms"] <= 30.0 else "WARN",
                    f"pre_tool={lat_data['pre_tool_p50_ms']}ms pre_inv={lat_data['pre_inv_p50_ms']}ms post_tool(.json)={lat_data['post_tool_json_p50_ms']}ms",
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
        "cpp20_json_inline": exe_path is not None,
        "python_compile": True,
        "toml_stdlib": sys.version_info >= (3, 11),
        "xml_stdlib": True,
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

    fail_cnt = sum(1 for c in checks if c["status"] == "FAIL")
    warn_cnt = sum(1 for c in checks if c["status"] == "WARN")
    pass_cnt = sum(1 for c in checks if c["status"] == "PASS")
    summary = {
        "product": "AntiLimity",
        "version": TARGET_VERSION,
        "pass": pass_cnt,
        "warn": warn_cnt,
        "fail": fail_cnt,
        "fixes_applied": fixes_applied,
        "checks": checks,
    }
    if as_json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"=== AntiLimity v{TARGET_VERSION} Doctor ({pass_cnt}/10 PASS, {warn_cnt} WARN, {fail_cnt} FAIL) ===")
        for c in checks:
            print(f"  [{c['status']:4s}] ({c['id']:2d}) {c['name']:22s} {c['detail']}")
        if fixes_applied:
            print("Fixes applied:")
            for fx in fixes_applied:
                print(f"  - {fx}")
    return 1 if fail_cnt > 0 else 0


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

    metrics = [
        ("Calls", ra["calls"], rb["calls"]),
        ("Checkpoints", ra["checkpoints"], rb["checkpoints"]),
        (">200k Calls", ra["over200k_calls"], rb["over200k_calls"]),
        ("Peak Prompt Tok", ra["max_prompt"], rb["max_prompt"]),
        ("Input Tokens", ra["in"], rb["in"]),
        ("Cache-Read Tok", ra["cr"], rb["cr"]),
        ("Cache Hit %", round(ra["hit_pct"], 1), round(rb["hit_pct"], 1)),
        ("Output Tokens", ra["out"], rb["out"]),
        ("Thinking Tok", ra["think"], rb["think"]),
        ("Visible Out Tok", ra["vis_out"], rb["vis_out"]),
        ("W1 Weighted", round(ra["w1"]), round(rb["w1"])),
        ("W2 Weighted", round(ra["w2"]), round(rb["w2"])),
        ("Wall-Clock (s)", ra["wall_sec"], rb["wall_sec"]),
    ]
    if as_json:
        print(json.dumps({"a": ra, "b": rb, "deltas": {k: _pct_delta(float(va), float(vb)) for k, va, vb in metrics}}, indent=2))
        return 0
    print(f"=== AntiLimity v{TARGET_VERSION} Session A/B Compare ===")
    print(f"  A: {ra['cid']}   vs   B: {rb['cid']}")
    print(f"{'Metric':18s} {'Session A':>14s} {'Session B':>14s} {'Delta':>10s}")
    for lbl, va, vb in metrics:
        sa = f"{va:,.1f}" if isinstance(va, float) else f"{va:,d}"
        sb = f"{vb:,.1f}" if isinstance(vb, float) else f"{vb:,d}"
        print(f"{lbl:18s} {sa:>14s} {sb:>14s} {_pct_delta(float(va), float(vb)):>10s}")
    return 0


def run_tools_roi(cid_prefix: str, as_json: bool = False) -> int:
    tp = _find_transcript_by_prefix(cid_prefix)
    if tp is None:
        print(f"Transcript not found for prefix: {cid_prefix}")
        return 1
    calls_cnt: Counter[str] = Counter()
    bytes_cnt: Counter[str] = Counter()
    pending_tcs: list[str] = []
    post_idx = 0
    try:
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
                if stype == "PLANNER_RESPONSE":
                    tcs = obj.get("tool_calls") or []
                    pending_tcs = [str(tc.get("name") or "unknown") for tc in tcs if isinstance(tc, dict)]
                    for nm in pending_tcs:
                        calls_cnt[nm] += 1
                    post_idx = 0
                elif stype not in ("CHECKPOINT", "EPHEMERAL_MESSAGE", "SYSTEM_MESSAGE", "USER_INPUT"):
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
    except Exception as exc:
        print(f"Failed to stream transcript {tp}: {exc}")
        return 1

    tot_bytes = max(1, sum(bytes_cnt.values()))
    rows = []
    for tnm in sorted(set(calls_cnt.keys()) | set(bytes_cnt.keys()), key=lambda k: (-bytes_cnt[k], -calls_cnt[k])):
        cnt = calls_cnt[tnm]
        tb = bytes_cnt[tnm]
        kb = tb / 1024.0
        est_tok = int(round(tb / 3.1))
        avg_kb = kb / max(1, cnt)
        pct = 100.0 * tb / tot_bytes
        rows.append({
            "tool": tnm,
            "calls": cnt,
            "total_kb": round(kb, 1),
            "est_tokens": est_tok,
            "avg_kb": round(avg_kb, 2),
            "inflow_pct": round(pct, 1),
        })

    if as_json:
        print(json.dumps({"transcript": str(tp), "total_kb": round(tot_bytes / 1024.0, 1), "tools": rows}, indent=2))
        return 0
    print(f"=== AntiLimity v{TARGET_VERSION} Per-Tool Inflow ROI ({tp.parents[2].name[:12]}, {tp.name}) ===")
    print(f"{'Tool':26s} {'Calls':>6s} {'Total KB':>10s} {'Est Tok':>10s} {'Avg KB':>8s} {'Inflow%':>8s}")
    for r in rows:
        print(
            f"{r['tool']:26s} {r['calls']:6d} {r['total_kb']:10.1f} "
            f"{r['est_tokens']:10,d} {r['avg_kb']:8.2f} {r['inflow_pct']:7.1f}%"
        )
    print(f"TOTAL INFLOW: {tot_bytes / 1024.0:.1f} KB (~{int(round(tot_bytes / 3.1)):,} est. tokens)")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description=f"AntiLimity v{TARGET_VERSION} Quota & Diagnostics Audit CLI")
    ap.add_argument("--days", type=float, default=7.0)
    ap.add_argument("--cid", type=str, default="")
    ap.add_argument("--events", action="store_true")
    ap.add_argument("--radar", action="store_true")
    ap.add_argument("--db-mtime", action="store_true", help="Legacy DB mtime filter instead of exact call_ts")
    ap.add_argument("--doctor", action="store_true", help="Run 10-point AntiLimity self-diagnostics")
    ap.add_argument("--fix", action="store_true", help="Safe maintenance with --doctor (prune dead PIDs, GC state.db)")
    ap.add_argument("--compare", nargs=2, metavar=("CID_A", "CID_B"), help="Side-by-side A/B session comparison")
    ap.add_argument("--tools", type=str, default="", help="Per-tool call & token inflow ROI breakdown for CID prefix")
    ap.add_argument("--json", action="store_true", help="Machine-readable JSON output for --doctor/--compare/--tools")
    args = ap.parse_args()

    if args.doctor:
        raise SystemExit(run_doctor(fix=args.fix, as_json=args.json))
    if args.compare:
        raise SystemExit(run_compare(args.compare[0], args.compare[1], as_json=args.json))
    if args.tools:
        raise SystemExit(run_tools_roi(args.tools, as_json=args.json))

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
