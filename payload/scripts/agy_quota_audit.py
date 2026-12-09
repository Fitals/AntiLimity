#!/usr/bin/env python3
"""
Antigravity Quota & Cache Telemetry Audit CLI v8.0 (agy_quota_audit.py)

Usage:
  python agy_quota_audit.py [--days 7] [--cid <prefix>] [--events] [--radar] [--db-mtime]

Features (v8.0):
  - Exact per-call timestamp (`call_ts`) filtering by default (eliminates long-lived
    DB mtime inflation; pass --db-mtime for legacy DB-level cohort).
  - Exact `f9` (thinking) vs `f10` (visible output) split without double-counting.
  - Strict 511MB-blob immunity (`length(data) <= 16 MiB` streaming SQL).
  - Live QuotaGuard v7.0 savings event breakdown (`--events`).
  - ACE v7.0 cache & telemetry (`graph_*.db` / `fts_*.db`, `repo_knowledge`, `ace_branches`,
    `is_workflow_child`, `v7_auto_park_p1`, `v7_precliff_175k`, `v7_read_batch_advisory`,
    `v7_vm_runs`, `v7_handle_spills`).
  - Active Neon/Opus 50-min KV-cache expiry radar (`--radar` / shown by default).
"""

from __future__ import annotations

import argparse
import bisect
import datetime
import json
import sqlite3
import time
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from quota_guard import (
    BRAIN_DIRS,
    CONV_DIRS,
    EVENTS_LOG,
    STATE_DB,
    _detect_is_subagent,
    _parse_fields,
    is_ace_mcp_alive,
    list_live_ace_mcp_pids,
    parse_gen_metadata_blob,
    read_live_conv_stats,
)

CONV_DIR = next((d for d in CONV_DIRS if d.is_dir()), CONV_DIRS[0])
MAX_GEN_BLOB_BYTES = 16 * 1024 * 1024


def weighted_cost(in_t: int, cr_t: int, out_t: int) -> tuple[float, float]:
    """Unified Gemini >200k 2x tier weighted cost proxy (W1=cache 0.1x/out 5x, W2=cache 0.25x/out 6x)."""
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
    # Prefer a closely following step (within +4 steps), otherwise nearest preceding step
    if pos < len(sorted_idxs) and sorted_idxs[pos] - ls <= 4:
        return step_ts_map[sorted_idxs[pos]]
    if pos > 0:
        return step_ts_map[sorted_idxs[pos - 1]]
    return step_ts_map[sorted_idxs[0]]


def audit_db(path: Path, cutoff_ts: float = 0.0, use_call_ts: bool = True) -> dict:
    uri_path = "file:" + quote(str(path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
    con: sqlite3.Connection | None = None
    calls = 0
    oversized = 0
    cp_cnt = 0
    um_cnt = 0
    tot_in = tot_cr = tot_out = tot_th = tot_vis = max_prompt = over200k = 0
    w1_sum = w2_sum = 0.0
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
        if use_call_ts and cutoff_ts > 0.0:
            for sidx, mblob in con.execute("SELECT idx, metadata FROM steps WHERE step_type = 15 ORDER BY idx"):
                ts = _extract_step_ts(mblob)
                if ts > 0.0:
                    step_ts_map[int(sidx)] = ts
                    sorted_step_idxs.append(int(sidx))
            # Fallback if DB has timestamps only on non-15 steps
            if not sorted_step_idxs:
                for sidx, mblob in con.execute("SELECT idx, metadata FROM steps ORDER BY idx"):
                    ts = _extract_step_ts(mblob)
                    if ts > 0.0:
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
                    # ls == -1 or unmapped generation in a DB whose latest recorded step is older than cutoff -> exclude!
                    if step_ts_map[sorted_step_idxs[-1]] < cutoff_ts:
                        continue
                    # Even if DB has newer activity, ls < 0 pre-step generation shouldn't leak from old DBs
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
        "models": dict(models),
    }


def print_expiry_radar(min_toks: int = 150_000) -> None:
    now = time.time()
    # Scan transcripts modified in last 2 hours for active heavy Neon/Opus subagents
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
        print("\n=== 50-Min Cache Expiry Radar ===\n  No heavy (>=150k) Neon/Opus subagents in 25-120m window.")
        return
    hits.sort()
    print("\n=== 50-Min Cache Expiry Radar (Heavy >=150k Neon/Opus Subagents) ===")
    for idle_m, tok, scid, mdl in hits:
        status = "COLD (>50m! Spawn fresh)" if idle_m >= 50.0 else f"WARM ({50.0 - idle_m:.0f}m left)"
        print(f"  {scid}  tok={tok:7,d}  idle={idle_m:5.1f}m  [{status}]  {mdl}")


def collect_v7_telemetry(ace_cache_dir: Path, events_log: Path) -> dict[str, int]:
    """Read-only collection of ACE v7.0 + QuotaGuard v7.0 telemetry counters."""
    v7_auto_park_p1 = 0
    v7_precliff_175k = 0
    v7_read_batch_advisory = 0
    ev_vm_runs = 0
    db_vm_runs = 0
    v7_handle_spills = 0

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
                    v7_auto_park_p1 += 1
                elif ev_nm in ("precliff_175k_advisory", "root_precliff_175k_advisory", "precliff_175k"):
                    v7_precliff_175k += 1
                elif ev_nm in ("read_batch_advisory", "parallel_read_batch_advisory"):
                    v7_read_batch_advisory += 1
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
                    v7_handle_spills = int(acon.execute("SELECT COUNT(*) FROM ace_handles").fetchone()[0])
                if "vm_runs" in tables:
                    db_vm_runs = int(acon.execute("SELECT COUNT(*) FROM vm_runs").fetchone()[0])
            finally:
                acon.close()
        except Exception:
            pass

    return {
        "v7_auto_park_p1": v7_auto_park_p1,
        "v7_precliff_175k": v7_precliff_175k,
        "v7_read_batch_advisory": v7_read_batch_advisory,
        "v7_vm_runs": max(ev_vm_runs, db_vm_runs),
        "v7_handle_spills": v7_handle_spills,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=float, default=7.0)
    ap.add_argument("--cid", type=str, default="")
    ap.add_argument("--events", action="store_true")
    ap.add_argument("--radar", action="store_true")
    ap.add_argument("--db-mtime", action="store_true", help="Legacy DB mtime filter instead of exact call_ts")
    args = ap.parse_args()

    if args.cid:
        def _safe_mtime(p: Path) -> float:
            try:
                return p.stat().st_mtime
            except OSError:
                return 0.0
        matches = sorted(CONV_DIR.glob(f"{args.cid}*.db"), key=_safe_mtime, reverse=True)
        if not matches:
            print(f"No DB matching {args.cid}")
            return
        if len(matches) > 1:
            print(f"Note: {len(matches)} DBs matched prefix '{args.cid}'; showing most recent: {matches[0].stem}")
        r = audit_db(matches[0], cutoff_ts=0.0, use_call_ts=False)
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return

    cutoff = datetime.datetime.now().timestamp() - args.days * 86400
    db_items: list[tuple[float, Path]] = []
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
    print(f"=== Antigravity Quota Audit v7.0 + ACE v7.0 (last {args.days:g} days, {mode_lbl}) ===")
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
        print("\n=== QuotaGuard v7.0 Events ===")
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

    # ACE v7.0 Shared State, Caches, Repo Knowledge, Branches & Workflow-Child Telemetry
    ace_cache_dir = Path(__file__).resolve().parent / "ace_cache"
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

        # Compute ACE v6.0 KPI telemetry: v6_turn_compression (graph/read efficiency) and v6_fp_downgrades
        v6_fp_downgrades = 0
        v6_routed_flash = 0
        v6_graph_calls = 0
        v6_advisory_160k = 0
        v6_jail_events = 0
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
                        v6_routed_flash += 1
                        if str(ev_obj.get("reason") or "") == "builtin_research":
                            v6_fp_downgrades += 1
                    elif ev_nm in ("subagent_160k_advisory", "subagent_advisory_160k"):
                        v6_advisory_160k += 1
                    elif ev_nm.startswith("branch_jail_"):
                        v6_jail_events += 1
            except Exception:
                pass
        if ace_cache_dir.is_dir():
            for gf in ace_cache_dir.glob("graph_*.db"):
                try:
                    gcon = sqlite3.connect(gf.resolve().as_uri() + "?mode=ro", uri=True, timeout=1.0)
                    try:
                        row_n = gcon.execute("SELECT COUNT(*) FROM nodes").fetchone()
                        if row_n:
                            v6_graph_calls += int(row_n[0])
                    finally:
                        gcon.close()
                except Exception:
                    pass
        v6_turn_compression = (
            f"indexed_nodes={v6_graph_calls} graph_dbs={graph_cnt} "
            f"advisory_160k={v6_advisory_160k} jail_events={v6_jail_events}"
        )

        v7_tel = collect_v7_telemetry(ace_cache_dir, EVENTS_LOG)

        print(f"\n=== ACE v7.0 Telemetry ===")
        print(f"  mcp_server: {pid_state}  {counts_str}")
        print(
            f"  v6_caches: graph={graph_cnt} ({graph_bytes / (1024*1024):.2f} MB) "
            f"fts={fts_cnt} ({fts_bytes / (1024*1024):.2f} MB)  "
            f"repo_knowledge={rk_cnt}  branches={branch_summary}  "
            f"is_workflow_child: {wf_summary}"
        )
        print(
            f"  v6_turn_compression: {v6_turn_compression}  "
            f"v6_fp_downgrades={v6_fp_downgrades} (routed_flash_total={v6_routed_flash})"
        )
        print(
            f"  v7_telemetry: v7_auto_park_p1={v7_tel['v7_auto_park_p1']}  "
            f"v7_precliff_175k={v7_tel['v7_precliff_175k']}  "
            f"v7_read_batch_advisory={v7_tel['v7_read_batch_advisory']}  "
            f"v7_vm_runs={v7_tel['v7_vm_runs']}  "
            f"v7_handle_spills={v7_tel['v7_handle_spills']}"
        )

    if args.radar or args.events:
        print_expiry_radar()


if __name__ == "__main__":
    main()
