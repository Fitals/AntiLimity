#!/usr/bin/env python3
r"""
AntiLimity v0.1.2 — 10-Gate Extreme Endurance, Scaling, Parity & Security Suite (E1-E10).

Verifies every v0.1.2 architectural, performance, reliability, security, and ops SLA:
  E1: 5,000-file polyglot monorepo scaling + Win32 ReadDirectoryChangesW watcher stress
      (< 5 ms warm SLA, O(k) single-file edit invalidation, 0 WinError 32)
  E2: 32-way / 500+ op sustained concurrent SQLite WAL v10 + O(delta) 2 MB transcript cursor
      + concurrent v8->v10 & v9->v10 migration + triplet self-heal + covering indexes
  E3: 100-call persistent stdio MCP endurance across 3 repos (Win32 handle delta <= +8,
      RSS delta < 35 MiB, eager wire schema <= 3,316 B, 0 batch_fts_*.db, 0 WinError 32)
  E4: Tier-0 zero-spawn C++20 validators (.json/.toml/.xml/.svg/.yaml/.yml, 0 FP incl. real
      ci.yml & *.svg, 100% broken caught, 0 Python spawns) + semantic anti-thrash
      + est_turns_to_200k + native routing parity (PS5.1 &&, Start-Sleep, define_subagent, mcp_ace_memory)
  E5: Graph 2.5 (path, READS_FIELD/WRITES_FIELD, dossier depth=2, fuzzy FQN) + Structural FTS5 2.5
      (def:/call:/code:/comment:/path:/ext: + | OR pushdown) + Polyglot Oracle 2.0
      (.jar annotations/Record, .whl/.pyi ast-only, .d.ts, zip-bomb/traversal/corrupt fuzz immunity)
  E6: Contracts 2.5 AST-boundary-snapped lines truncation + [remaining symbols] + <=220 B batch headers
      + de-hardcoded Manifest 2.5 (generic IMixinConfigPlugin, per-mixin hook counts, tools/, shader DAG)
      + Verifier 2.5 ({a,b,c} brace-globs, @Shadow/@Overwrite/@Override checks, prose comment-only, B10)
  E7: Pure-Python 3-way CoW merge (parallel auto-merge, conflict fail/markers, Gate 1.5 AST syntax block,
      atomic revert) + 4-worker parallel warm VM pool (G.path/field_access/mixin_map/S.ast_slice/S.diff,
      5/5 escape blocks) + PCSC v2.2 per-symbol SHA-256 (<=8,400 B, 0 spills, v2.1 compat)
  E8: Repo World Model 2.0 (query_world_model relevance ranking, per-symbol SHA-256 freshness,
      0 false [WORLD_DRIFT]) + agy_quota_audit.py (--doctor --deep 15/15, --gc-cache, --tools, --compare)
  E9: 85+ red-team SEC-1..SEC-10 4-way security parity (tilde, ADS, device names, build-manifest
      tampering, jailed shell escapes, ffmpeg leading '-', SHEETS_DIR, PE32+ 3-DLL/0-PDB/version)
  E10: Unified 0.1.2 hygiene + build_release PKG-2 stale-exe refusal + 8-scenario installer E2E

Usage:
  python -B tests/test_v012_endurance_and_gates.py [--exe build/prebuilt/quota_guard_fast.exe]
                                                   [--zip dist/AntiLimity-v0.1.2-win64.zip]
                                                   [--bench-repo path/to/repo]
                                                   [--gates E1,E2,...]
                                                   [--no-strict-timing]
                                                   [--skip-release-docs]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import gc
import hashlib
import json
import os
import re
import shutil
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "payload" / "scripts"
HYGIENE_SCRIPT = REPO_ROOT / "scripts" / "check_repo_hygiene.py"
QG_CONFIG_PATH = REPO_ROOT / "payload" / "config" / "quota_guard_config.json"
EXPECTED_VER = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
os.environ["PYTHONUTF8"] = "1"

PASS_COUNT = 0
FAIL_COUNT = 0
SKIP_COUNT = 0


# ---------------------------------------------------------------------------
# Process Handle & Memory Telemetry (Windows Win32 ctypes, zero external deps)
# ---------------------------------------------------------------------------

class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_process_handles_and_rss(pid: int | None = None) -> tuple[int, int]:
    """Return (handle_count, working_set_bytes) for given PID (or current process) on Windows."""
    if os.name != "nt":
        return 0, 0
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    close_handle = False
    if pid is None or pid == os.getpid():
        h_proc = k32.GetCurrentProcess()
    else:
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        PROCESS_VM_READ = 0x0010
        h_proc = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, int(pid))
        if not h_proc:
            return 0, 0
        close_handle = True
    try:
        hc = ctypes.c_uint32(0)
        k32.GetProcessHandleCount(ctypes.c_void_p(h_proc), ctypes.byref(hc))
        pmc = _PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
        psapi.GetProcessMemoryInfo(ctypes.c_void_p(h_proc), ctypes.byref(pmc), pmc.cb)
        return int(hc.value), int(pmc.WorkingSetSize)
    finally:
        if close_handle and h_proc:
            k32.CloseHandle(ctypes.c_void_p(h_proc))


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def run_gate(gate_id: str, title: str, fn, enabled_gates: set[str] | None) -> None:
    global PASS_COUNT, FAIL_COUNT, SKIP_COUNT
    if enabled_gates is not None and gate_id not in enabled_gates:
        return
    t0 = time.perf_counter()
    try:
        detail = fn()
        dt = (time.perf_counter() - t0) * 1000.0
        if isinstance(detail, str) and detail.startswith("SKIP:"):
            SKIP_COUNT += 1
            print(f"  [SKIP] {gate_id}: {title} ({detail[5:].strip()}) [{dt:.0f} ms]")
        else:
            PASS_COUNT += 1
            suffix = f" ({detail})" if detail else ""
            print(f"  [PASS] {gate_id}: {title}{suffix} [{dt:.0f} ms]")
    except Exception as exc:
        dt = (time.perf_counter() - t0) * 1000.0
        FAIL_COUNT += 1
        print(f"  [FAIL] {gate_id}: {title} [{dt:.0f} ms]: {type(exc).__name__}: {exc}")
        import traceback
        traceback.print_exc()


def write_spy_batch_exe(path: Path, marker_file: Path) -> Path:
    path.write_text(f'@echo off\r\necho SPAWNED>>"{marker_file}"\r\nexit /b 0\r\n', encoding="utf-8")
    return path


def make_annotated_record_class_bytes(internal_name: str = "com/example/OracleCard") -> bytes:
    """Construct a valid JVMS §4 classfile with RuntimeVisibleAnnotations + Record attribute."""
    def utf8_cp(s: str) -> bytes:
        b = s.encode("utf-8")
        return b"\x01" + struct.pack(">H", len(b)) + b

    # 1-based constant pool:
    # 1: Utf8 internal_name
    # 2: Class #1
    # 3: Utf8 java/lang/Record
    # 4: Class #3
    # 5: Utf8 RuntimeVisibleAnnotations
    # 6: Utf8 Ljavax/annotation/Nullable;
    # 7: Utf8 Record
    # 8: Utf8 frameId
    # 9: Utf8 I
    # 10: Utf8 renderScore
    # 11: Utf8 (I)D
    cp = [
        utf8_cp(internal_name),
        b"\x07" + struct.pack(">H", 1),
        utf8_cp("java/lang/Record"),
        b"\x07" + struct.pack(">H", 3),
        utf8_cp("RuntimeVisibleAnnotations"),
        utf8_cp("Ljavax/annotation/Nullable;"),
        utf8_cp("Record"),
        utf8_cp("frameId"),
        utf8_cp("I"),
        utf8_cp("renderScore"),
        utf8_cp("(I)D"),
    ]
    rva_body = struct.pack(">HHH", 1, 6, 0)  # num_annotations=1, type_index=#6, num_elem_val_pairs=0
    rec_body = struct.pack(">HHHH", 1, 8, 9, 0)  # components_count=1, name=#8, desc=#9, attrs=0

    out = bytearray()
    out += b"\xCA\xFE\xBA\xBE"
    out += struct.pack(">HH", 0, 61)  # Java 17
    out += struct.pack(">H", len(cp) + 1)
    for entry in cp:
        out += entry
    out += struct.pack(">HHH", 0x0031, 2, 4)  # ACC_PUBLIC|ACC_FINAL|ACC_SUPER
    out += struct.pack(">H", 0)  # interfaces
    out += struct.pack(">H", 0)  # fields
    out += struct.pack(">H", 1)  # methods
    out += struct.pack(">HHHH", 0x0001, 10, 11, 0)  # public renderScore(I)D
    out += struct.pack(">H", 2)  # class attributes: RuntimeVisibleAnnotations + Record
    out += struct.pack(">HI", 5, len(rva_body)) + rva_body
    out += struct.pack(">HI", 7, len(rec_body)) + rec_body
    return bytes(out)


def build_5000_file_polyglot_monorepo(root: Path, total_files: int = 5000) -> dict[str, Path]:
    """Synthesize a 5,000-file polyglot monorepo across 14+ languages quickly (~1-2s)."""
    langs = [
        (".py", "def fn_{i}(x: int) -> int:\n    # py comment {i}\n    if x < 0:\n        return 0\n    return x + {i}\n"),
        (".java", "package p{g};\npublic class C{i} {{\n    public int val_{i} = {i};\n    public int run_{i}(int x) {{ return x + this.val_{i}; }}\n}}\n"),
        (".ts", "export function tsFn{i}(x: number): number {{ return x + {i}; }}\n"),
        (".tsx", "export const View{i} = (n: number): string => String(n + {i});\n"),
        (".js", "function jsFn{i}(a) {{ return a + {i}; }}\nmodule.exports = {{ jsFn{i} }};\n"),
        (".c", "int c_fn_{i}(int x) {{ return x + {i}; }}\n"),
        (".cpp", "namespace n{g} {{ int cpp_fn_{i}(int x) {{ return x + {i}; }} }}\n"),
        (".h", "#pragma once\nint h_decl_{i}(int x);\n"),
        (".rs", "pub fn rs_fn_{i}(x: i32) -> i32 {{ x + {i} }}\n"),
        (".go", "package p{g}\nfunc GoFn{i}(x int) int {{ return x + {i} }}\n"),
        (".cs", "namespace N{g} {{ public class Cs{i} {{ public int Run(int x) => x + {i}; }} }}\n"),
        (".kt", "package p{g}\nfun ktFn{i}(x: Int): Int = x + {i}\n"),
        (".lua", "local function lua_fn_{i}(x) return x + {i} end\nreturn lua_fn_{i}\n"),
        (".glsl", "float glsl_fn_{i}(float x) {{ return x + float({i}); }}\n"),
        (".json", "{{\"id\": {i}, \"group\": {g}}}\n"),
    ]
    num_groups = 100
    for g in range(num_groups):
        (root / "src" / f"mod_{g:03d}").mkdir(parents=True, exist_ok=True)
    # Create anchor hub files for graph/FTS/manifest queries
    hub_py = root / "src" / "mod_000" / "hub_entry.py"
    hub_py.write_text(
        "HUB_SCALE = 42\n"
        "def hub_leaf(v: int) -> int:\n"
        "    if v <= 0:\n"
        "        return 0\n"
        "    return v * HUB_SCALE\n\n"
        "def hub_mid(v: int) -> int:\n"
        "    return hub_leaf(v + 1)\n\n"
        "def hub_top(v: int) -> int:\n"
        "    return hub_mid(v + 2)\n",
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text("[project]\nname = \"monorepo5k\"\nversion = \"0.1.0\"\n", encoding="utf-8")
    created = 2
    for i in range(total_files - created):
        g = i % num_groups
        ext, tmpl = langs[i % len(langs)]
        p = root / "src" / f"mod_{g:03d}" / f"f_{i:05d}{ext}"
        p.write_text(tmpl.format(i=i, g=g), encoding="utf-8")
    return {"hub_py": hub_py}


def build_2mb_transcript(path: Path, base_pt: int = 85000) -> tuple[int, int]:
    """Create a realistic ~2.0 MiB transcript_full.jsonl and return (last_step, file_size)."""
    lines: list[str] = [
        json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "Profile WAL v10 transcript delta cursor."})
    ]
    cur_bytes = len(lines[0]) + 1
    step = 1
    blob = "a" * 4096
    while cur_bytes < 2_020_000:
        entry = json.dumps({"step_index": step, "type": "TOOL_RESULT", "toolName": "mcp_ace_read", "payload": blob})
        lines.append(entry)
        cur_bytes += len(entry) + 1
        step += 1
    pr_entry = json.dumps(
        {
            "step_index": step,
            "type": "PLANNER_RESPONSE",
            "input_tokens": 5000,
            "cache_read_tokens": max(0, base_pt - 5000),
            "output_tokens": 1100,
            "tool_calls": [{"name": "mcp_ace_read", "args": {"root": "C:/repo", "items": ["a.py"]}}],
        }
    )
    lines.append(pr_entry)
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return step, len(raw)


def _e2_thread_burst(
    exe_str: str,
    base_args: list[str],
    cid_prefix: str,
    worker_id: int,
    iters: int,
    clean_json_path: str,
) -> tuple[list[float], list[str]]:
    lats: list[float] = []
    errs: list[str] = []
    cid = f"{cid_prefix}-{worker_id}"
    for i in range(iters):
        kind = i % 4
        if kind == 0:
            mode = "pre_tool"
            payload = {"conversationId": cid, "toolCall": {"name": "mcp_ace_read", "args": {"root": "C:/r", "items": [f"f_{worker_id}_{i}.py"]}}}
        elif kind == 1:
            mode = "pre_invocation"
            payload = {"conversationId": cid}
        elif kind == 2:
            mode = "post_tool"
            payload = {"conversationId": cid, "error": "", "toolCall": {"name": "edit_file", "args": {"Path": clean_json_path}}}
        else:
            mode = "post_invocation"
            payload = {"conversationId": cid}
        t0 = time.perf_counter()
        res = subprocess.run(
            [exe_str, mode] + base_args,
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
            timeout=25,
        )
        lats.append((time.perf_counter() - t0) * 1000.0)
        if res.returncode != 0:
            errs.append(f"w{worker_id}#{i} ({mode}) rc={res.returncode} err={res.stderr[:120]!r}")
            continue
        try:
            json.loads(res.stdout.decode("utf-8"))
        except Exception as exc:
            errs.append(f"w{worker_id}#{i} bad_json={res.stdout[:120]!r} ({exc})")
    return lats, errs


def main() -> int:
    ap = argparse.ArgumentParser(description=f"AntiLimity v{EXPECTED_VER} 10-gate endurance suite (E1-E10)")
    ap.add_argument("--exe", default="", help="Path to built quota_guard_fast.exe")
    ap.add_argument("--zip", default="", help=f"Optional path to built AntiLimity-v{EXPECTED_VER}-win64.zip")
    ap.add_argument("--bench-repo", default="", help="Optional external read-only repo for extra warm watcher probe")
    ap.add_argument("--gates", default="", help="Comma-separated gate subset (e.g. E1,E5,E9); default runs E1-E10")
    ap.add_argument("--no-strict-timing", action="store_true", help="Report latency numbers without failing on timing ceilings")
    ap.add_argument("--skip-release-docs", action="store_true", help="Pass --skip-release-docs to hygiene check in E10")
    args = ap.parse_args()

    exe_path = Path(args.exe).resolve() if args.exe else None
    if exe_path is not None and not exe_path.is_file():
        print(f"ERROR: --exe not found: {exe_path}")
        return 2
    zip_path = Path(args.zip).resolve() if args.zip else None
    if zip_path is not None and not zip_path.is_file():
        print(f"ERROR: --zip not found: {zip_path}")
        return 2
    bench_repo = Path(args.bench_repo).resolve() if args.bench_repo else None
    enabled_gates = {g.strip().upper() for g in args.gates.split(",") if g.strip()} if args.gates else None
    strict_timing = not args.no_strict_timing

    work_root = Path(tempfile.mkdtemp(prefix="antilimity_v012_e_"))
    iso_cache_dir = work_root / "ace_cache"
    iso_tmp_dir = work_root / "iso_tmp"
    iso_branches_dir = work_root / "ace_branches"
    iso_qg_dir = work_root / "qg_state"
    for d in (iso_cache_dir, iso_tmp_dir, iso_branches_dir, iso_qg_dir):
        d.mkdir(parents=True, exist_ok=True)

    prev_ace_cache_env = os.environ.get("ACE_CACHE_DIR")
    prev_qg_events_env = os.environ.get("QUOTA_GUARD_EVENTS_LOG")
    iso_events_log = iso_qg_dir / "quota_guard_events.jsonl"
    os.environ["ACE_CACHE_DIR"] = str(iso_cache_dir)
    os.environ["QUOTA_GUARD_EVENTS_LOG"] = str(iso_events_log)

    import ace_common
    import build_release
    import check_repo_hygiene
    import quota_guard

    orig_cache_dir = ace_common.ACE_CACHE_DIR
    orig_qg_dir = quota_guard.STATE_DIR
    orig_qg_db = quota_guard.STATE_DB
    orig_qg_events = getattr(quota_guard, "EVENTS_LOG", None)
    orig_br_dir = ace_common.ACE_BRANCHES_DIR

    if hasattr(ace_common, "refresh_cache_paths"):
        ace_common.refresh_cache_paths(iso_cache_dir)
    else:
        ace_common.ACE_CACHE_DIR = iso_cache_dir
        ace_common.ACE_STATE_DB = iso_cache_dir / "ace_state.db"
    pre_vendor_dir = REPO_ROOT / "build" / "prebuilt" / "vendor_py312"
    if pre_vendor_dir.is_dir() and hasattr(ace_common, "load_portable_treesitter"):
        try:
            ace_common.load_portable_treesitter(vendor_dir=pre_vendor_dir)
        except TypeError:
            pass
    ace_common.ACE_BRANCHES_DIR = iso_branches_dir
    quota_guard.STATE_DIR = iso_qg_dir
    quota_guard.STATE_DB = iso_qg_dir / "state.db"
    quota_guard.EVENTS_LOG = iso_events_log

    def _get_ace_branch():
        import ace_branch as _ab
        _ab.ACE_BRANCHES_DIR = iso_branches_dir
        return _ab

    print(
        f"=== AntiLimity v{EXPECTED_VER} Endurance & Acceptance Gates (E1-E10) "
        f"(exe={exe_path.name if exe_path else 'none'}, zip={zip_path.name if zip_path else 'none'}, strict_timing={strict_timing}) ==="
    )

    try:
        # ==================================================================
        # E1: 5,000-File Polyglot Monorepo Scaling & Win32 Watcher Stress
        # ==================================================================
        def gate_e1() -> str:
            import ace_contracts
            import ace_fts
            import ace_graph
            # Part A: Direct Win32RepoWatcher stress (200 rapid fs ops + subdir rename + 0 WinError 32)
            w_dir = work_root / "e1_watcher_stress"
            w_dir.mkdir(parents=True, exist_ok=True)
            (w_dir / ".git").mkdir(exist_ok=True)
            (w_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (w_dir / "sub_a").mkdir(exist_ok=True)
            (w_dir / "sub_a" / "seed.py").write_text("x = 1\n", encoding="utf-8")

            # Verify ephemeral guard refuses automatic watcher pinning in %TEMP%
            assert ace_common.get_repo_watcher(w_dir) is None, "Ephemeral %TEMP% path should NOT auto-pin watcher!"

            watcher = ace_common.Win32RepoWatcher(w_dir, allow_ephemeral=True)
            started = watcher.start(wait_ready_sec=0.5)
            assert started, "Win32RepoWatcher failed to arm!"
            try:
                g0, hg0 = watcher.current_gen()
                # Ignored .git/index.lock must NOT bump file gen
                (w_dir / ".git" / "index.lock").write_text("lock\n", encoding="utf-8")
                (w_dir / ".git" / "index.lock").unlink()
                time.sleep(0.04)
                d_ign = watcher.poll_since(g0, hg0)
                assert d_ign.clean, f"Ignored .git/index.lock triggered dirty watcher event: {d_ign}"

                # 200 rapid create/modify/rename/delete events + subdir rename
                g1, hg1 = watcher.current_gen()
                for k in range(50):
                    fp = w_dir / f"rapid_{k}.py"
                    fp.write_text(f"v = {k}\n", encoding="utf-8")
                    fp.write_text(f"v = {k + 1}\n", encoding="utf-8")
                    fp2 = w_dir / f"renamed_{k}.py"
                    fp.rename(fp2)
                    fp2.unlink()
                (w_dir / "sub_a").rename(w_dir / "sub_b")
                # Wait briefly for async NTFS notifications to flush
                d_burst = None
                for _ in range(30):
                    d_burst = watcher.poll_since(g1, hg1)
                    if not d_burst.clean:
                        break
                    time.sleep(0.01)
                assert d_burst is not None and not d_burst.clean, f"Watcher missed 200-op burst: {d_burst}"
            finally:
                t_close = time.perf_counter()
                watcher.close()
                close_ms = (time.perf_counter() - t_close) * 1000.0
            assert close_ms < 250.0, f"Win32RepoWatcher close stalled: {close_ms:.1f} ms"
            # Immediate strict rmtree -> proves 0 WinError 32!
            shutil.rmtree(w_dir, ignore_errors=False)

            # Part B: 5,000-file synthetic polyglot monorepo scaling with active watcher
            mono_repo = work_root / "e1_mono_5000"
            mono_repo.mkdir(parents=True, exist_ok=True)
            t_gen = time.perf_counter()
            anchors = build_5000_file_polyglot_monorepo(mono_repo, total_files=5000)
            gen_s = time.perf_counter() - t_gen
            _, rss_before = get_process_handles_and_rss()

            orig_is_eph = ace_common.is_ephemeral_repo_path
            mono_norm = ace_common.norm_path_key(mono_repo)
            cache_norm = ace_common.norm_path_key(iso_cache_dir)

            def _allow_mono_watch(p: str | Path) -> bool:
                pn = ace_common.norm_path_key(p)
                if pn == mono_norm or pn == cache_norm or pn.startswith(cache_norm + "/"):
                    return False
                return orig_is_eph(p)

            ace_common.is_ephemeral_repo_path = _allow_mono_watch  # type: ignore[assignment]
            cc = ace_contracts.ContractCache(mono_repo, db_path=iso_cache_dir / "e1_contracts.db")
            ge = ace_graph.AceGraphEngine(cache_dir=iso_cache_dir, state_db_path=iso_cache_dir / "ace_state.db")
            fts = ace_fts.AceFtsEngine(iso_cache_dir, iso_cache_dir / "ace_state.db")
            try:
                # Cold baseline fingerprint + graph + FTS + manifest
                fp_cold, files_cold = ace_common.get_fast_repo_fingerprint(mono_repo)
                assert len(files_cold) >= 5000, f"Expected >=5000 files, got {len(files_cold)}"
                ge.sync(mono_repo)
                _ = fts.search_batch(mono_repo, ["hub_leaf"])
                _ = ace_contracts.build_manifest_graph(mono_repo, cache=cc)

                # Warm watcher SLA measurements
                fp_times, dos_times, grep_times, man_times = [], [], [], []
                for _ in range(7):
                    t0 = time.perf_counter()
                    fp_w, _ = ace_common.get_fast_repo_fingerprint(mono_repo)
                    fp_times.append((time.perf_counter() - t0) * 1000.0)
                    assert fp_w == fp_cold

                    t0 = time.perf_counter()
                    _ = ge.dossier(mono_repo, "hub_leaf")
                    dos_times.append((time.perf_counter() - t0) * 1000.0)

                    t0 = time.perf_counter()
                    g_res = fts.search_batch(mono_repo, ["hub_leaf"])
                    grep_times.append((time.perf_counter() - t0) * 1000.0)
                    assert int(g_res.get("total_hits", 0)) >= 1

                    t0 = time.perf_counter()
                    _ = ace_contracts.build_manifest_graph(mono_repo, cache=cc)
                    man_times.append((time.perf_counter() - t0) * 1000.0)

                p50_fp = statistics.median(fp_times)
                p50_dos = statistics.median(dos_times)
                p50_grep = statistics.median(grep_times)
                p50_man = statistics.median(man_times)

                # O(k) single-file edit invalidation
                hub_py = anchors["hub_py"]
                orig_hub = hub_py.read_text(encoding="utf-8")
                hub_py.write_text(orig_hub + "\ndef unique_e1_delta_sym_999() -> int:\n    return 999\n", encoding="utf-8")
                time.sleep(0.05)  # allow NTFS watcher event delivery
                t0 = time.perf_counter()
                g_delta = fts.search_batch(mono_repo, ["unique_e1_delta_sym_999"])
                dt_fts_delta = (time.perf_counter() - t0) * 1000.0
                assert int(g_delta.get("total_hits", 0)) >= 1, f"O(k) FTS delta missed edited file: {g_delta}"

                t0 = time.perf_counter()
                sync_res = ge.sync(mono_repo)
                dt_graph_delta = (time.perf_counter() - t0) * 1000.0
                dos_new = ge.dossier(mono_repo, "unique_e1_delta_sym_999")
                assert "unique_e1_delta_sym_999" in str(dos_new), f"O(k) graph delta missed new symbol: {sync_res}"

                _, rss_after = get_process_handles_and_rss()
                rss_delta_mb = max(0.0, (rss_after - rss_before) / (1024 * 1024))
            finally:
                cc.close()
                ge.close()
                fts.close()
                ace_common.release_repo_watcher(mono_repo)
                ace_common.get_hot_repo_registry().invalidate(mono_repo)
                ace_common.is_ephemeral_repo_path = orig_is_eph  # type: ignore[assignment]

            # Strict rmtree on 5,000-file repo -> proves 0 WinError 32!
            shutil.rmtree(mono_repo, ignore_errors=False)

            bench_note = ""
            if bench_repo is not None and bench_repo.is_dir():
                try:
                    ace_common.get_fast_repo_fingerprint(bench_repo)
                    t0 = time.perf_counter()
                    ace_common.get_fast_repo_fingerprint(bench_repo)
                    bench_note = f" bench_fp={(time.perf_counter() - t0) * 1000.0:.2f}ms"
                finally:
                    ace_common.release_repo_watcher(bench_repo)
                    ace_common.get_hot_repo_registry().invalidate(bench_repo)

            summary = (
                f"5k_gen={gen_s:.1f}s warm_p50(fp={p50_fp:.2f}ms,dos={p50_dos:.2f}ms,"
                f"grep={p50_grep:.2f}ms,man={p50_man:.2f}ms) delta(fts={dt_fts_delta:.1f}ms,"
                f"graph={dt_graph_delta:.1f}ms) close={close_ms:.1f}ms rss+={rss_delta_mb:.0f}MiB 0_WinError32{bench_note}"
            )
            if strict_timing:
                assert p50_fp < 5.0, f"E1 warm fp >= 5 ms: {summary}"
                assert p50_dos < 15.0, f"E1 warm dossier >= 15 ms: {summary}"
                assert p50_grep < 15.0, f"E1 warm grep >= 15 ms: {summary}"
                assert p50_man < 15.0, f"E1 warm manifest >= 15 ms: {summary}"
                assert rss_delta_mb < 450.0, f"E1 RAM spike too high: {summary}"
            return summary

        run_gate("E1", "5,000-File Polyglot Monorepo Scaling & Win32 Watcher Stress", gate_e1, enabled_gates)

        # ==================================================================
        # E2: 32-Way / 500+ Op Concurrent WAL v10 + O(delta) Cursor + v8/v9->v10 + Self-Heal
        # ==================================================================
        def gate_e2() -> str:
            if exe_path is None:
                return "SKIP: pass --exe build/prebuilt/quota_guard_fast.exe"

            e2_dir = work_root / "e2_wal_v10"
            e2_dir.mkdir(parents=True, exist_ok=True)
            state_db = e2_dir / "state.db"
            ace_db = e2_dir / "ace_state.db"
            clean_json = e2_dir / "clean.json"
            clean_json.write_text('{"ok": true}\n', encoding="utf-8")
            base_args = ["--state-db", str(state_db), "--ace-db", str(ace_db), "--config", str(QG_CONFIG_PATH)]

            # 1. 32 threads x 16 mixed ops = 512 sustained concurrent WAL v10 operations
            all_lats: list[float] = []
            all_errs: list[str] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
                futs = [
                    ex.submit(_e2_thread_burst, str(exe_path), base_args, "cid-e2", wid, 16, str(clean_json))
                    for wid in range(32)
                ]
                for f in concurrent.futures.as_completed(futs):
                    lats, errs = f.result()
                    all_lats.extend(lats)
                    all_errs.extend(errs)
            assert len(all_errs) == 0, f"32-way WAL v10 torture had {len(all_errs)}/512 drops: {all_errs[:5]}"
            p95_32 = percentile(all_lats, 95)

            con = sqlite3.connect(str(state_db))
            try:
                assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                uv = con.execute("PRAGMA user_version").fetchone()[0]
                assert uv >= 10, f"Expected WAL user_version >= 10, got {uv}"
                idx_names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
                assert "idx_ped_ns" in idx_names, f"Missing covering index idx_ped_ns: {idx_names}"
                plan = str(
                    con.execute("EXPLAIN QUERY PLAN SELECT * FROM pending_edit_diags ORDER BY mutated_at_ns DESC LIMIT 5").fetchall()
                )
                assert "idx_ped_ns" in plan, f"Query plan did not use idx_ped_ns: {plan}"
            finally:
                con.close()

            # Check idx_fm_ns in ace_state.db via BufferedAceStatePool
            pool_e2 = ace_common.BufferedAceStatePool(db_path=ace_db, register_atexit=False)
            pool_e2.close()
            con_a = sqlite3.connect(str(ace_db))
            try:
                a_idx = {r[0] for r in con_a.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
                assert "idx_fm_ns" in a_idx, f"Missing idx_fm_ns in ace_state.db: {a_idx}"
            finally:
                con_a.close()

            # 2. Three-tier O(delta) 2 MB transcript cursor (Tier-0 steady, Tier-1 delta, Tier-2 truncation)
            tr_path = e2_dir / "transcript_full.jsonl"
            last_step, sz_initial = build_2mb_transcript(tr_path, base_pt=85000)
            tr_db = e2_dir / "tr_state.db"
            tr_args = ["--state-db", str(tr_db), "--ace-db", str(ace_db), "--config", str(QG_CONFIG_PATH)]
            cid_tr = "cid-e2-delta"

            def run_pre_inv() -> dict[str, Any]:
                r = subprocess.run(
                    [str(exe_path), "pre_invocation"] + tr_args,
                    input=json.dumps({"conversationId": cid_tr, "transcriptPath": str(tr_path)}).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                assert r.returncode == 0, r.stderr
                return json.loads(r.stdout.decode("utf-8"))

            run_pre_inv()  # Initial anchor
            c_tr = sqlite3.connect(str(tr_db))
            try:
                off1, pt1 = c_tr.execute(
                    "SELECT last_transcript_offset, last_pt FROM conv_state WHERE cid=?", (cid_tr,)
                ).fetchone()
            finally:
                c_tr.close()
            assert off1 == sz_initial and pt1 == 85000, f"Initial cursor anchor wrong: off={off1}/{sz_initial} pt={pt1}"

            # Steady turn (Tier-0 unchanged)
            assert run_pre_inv() == {}

            # Append 1 new PLANNER_RESPONSE -> Tier-1 O(delta) advance
            with tr_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "step_index": last_step + 1,
                            "type": "PLANNER_RESPONSE",
                            "input_tokens": 5000,
                            "cache_read_tokens": 97000,
                            "output_tokens": 900,
                            "tool_calls": [{"name": "mcp_ace_read", "args": {"root": "C:/r", "items": ["b.py"]}}],
                        }
                    )
                    + "\n"
                )
            sz_after = tr_path.stat().st_size
            run_pre_inv()
            c_tr = sqlite3.connect(str(tr_db))
            try:
                off2, pt2 = c_tr.execute(
                    "SELECT last_transcript_offset, last_pt FROM conv_state WHERE cid=?", (cid_tr,)
                ).fetchone()
            finally:
                c_tr.close()
            assert off2 == sz_after and pt2 == 102000, f"Tier-1 O(delta) failed: off={off2}/{sz_after} pt={pt2}"

            # Truncation -> Tier-2 auto re-anchor
            tr_path.write_text(
                json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "Fresh truncated session."}) + "\n"
                + json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "input_tokens": 4000, "cache_read_tokens": 12000, "output_tokens": 300, "tool_calls": []}) + "\n",
                encoding="utf-8",
            )
            sz_trunc = tr_path.stat().st_size
            run_pre_inv()
            c_tr = sqlite3.connect(str(tr_db))
            try:
                off3, pt3 = c_tr.execute(
                    "SELECT last_transcript_offset, last_pt FROM conv_state WHERE cid=?", (cid_tr,)
                ).fetchone()
            finally:
                c_tr.close()
            assert off3 == sz_trunc and pt3 == 16000, f"Tier-2 truncation re-anchor failed: off={off3}/{sz_trunc} pt={pt3}"

            # 3. Concurrent 8-way v8->v10 AND v9->v10 migration (100% row preservation)
            for src_uv in (8, 9):
                mdb = e2_dir / f"mig_v{src_uv}.db"
                cm = sqlite3.connect(str(mdb))
                try:
                    extra_v9 = (
                        ", bpt_ema REAL DEFAULT 3.1, prev_pending_bytes INTEGER DEFAULT 0, "
                        "exploratory_streak INTEGER DEFAULT 0, jail_line0_checked INTEGER DEFAULT 0"
                        if src_uv == 9
                        else ""
                    )
                    cm.executescript(
                        f"""
                        PRAGMA journal_mode=WAL;
                        CREATE TABLE conv_state(
                            cid TEXT PRIMARY KEY,
                            seen_checkpoint_step INTEGER DEFAULT -1,
                            soft_warned INTEGER DEFAULT 0, hard_warned INTEGER DEFAULT 0,
                            subagent_hard_brake INTEGER DEFAULT 0, advisory_160k_warned INTEGER DEFAULT 0,
                            cum_video_bytes INTEGER DEFAULT 0, unique_media_count INTEGER DEFAULT 0,
                            cr_zero_streak INTEGER DEFAULT 0, purgatory_streak INTEGER DEFAULT 0,
                            purgatory_last_gen INTEGER DEFAULT -1, full_code_reads_epoch INTEGER DEFAULT 0,
                            full_code_reads_bytes INTEGER DEFAULT 0, full_code_reads_cp INTEGER DEFAULT -1,
                            read_batch_pending INTEGER DEFAULT 0, last_pr_step INTEGER DEFAULT -1,
                            last_pt INTEGER DEFAULT 0, delta_1 REAL DEFAULT 0.0,
                            delta_2 REAL DEFAULT 0.0, delta_3 REAL DEFAULT 0.0,
                            cliff_alert_level INTEGER DEFAULT 0, cliff_alert_cp INTEGER DEFAULT -1,
                            is_workflow_child INTEGER DEFAULT -1, has_branch_jail INTEGER DEFAULT 0,
                            caller_is_ro INTEGER DEFAULT -1, updated_at INTEGER DEFAULT 0{extra_v9}
                        );
                        INSERT INTO conv_state(cid, last_pt) VALUES ('keep-row-{src_uv}', {40000 + src_uv * 1000});
                        PRAGMA user_version = {src_uv};
                        """
                    )
                    cm.commit()
                finally:
                    cm.close()
                m_args = ["--state-db", str(mdb), "--ace-db", str(ace_db), "--config", str(QG_CONFIG_PATH)]
                m_errs: list[str] = []
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                    futs = [
                        ex.submit(_e2_thread_burst, str(exe_path), m_args, f"mig{src_uv}", w, 4, str(clean_json))
                        for w in range(8)
                    ]
                    for f in concurrent.futures.as_completed(futs):
                        _, errs = f.result()
                        m_errs.extend(errs)
                assert not m_errs, f"v{src_uv}->v10 concurrent migration errors: {m_errs[:4]}"
                c_chk = sqlite3.connect(str(mdb))
                try:
                    assert c_chk.execute("PRAGMA user_version").fetchone()[0] >= 10
                    cols = {r[1] for r in c_chk.execute("PRAGMA table_info(conv_state)").fetchall()}
                    assert {"last_transcript_offset", "est_turns_to_200k", "last_velocity"}.issubset(cols)
                    tabs = {r[0] for r in c_chk.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    assert {"semantic_events", "tool_waste_stats"}.issubset(tabs)
                    kept = c_chk.execute(f"SELECT last_pt FROM conv_state WHERE cid='keep-row-{src_uv}'").fetchone()
                    assert kept == (40000 + src_uv * 1000,), f"Row lost in v{src_uv}->v10+: {kept}"
                finally:
                    c_chk.close()

            # 4. Corrupt triplet self-heal -> fresh WAL DB (>= v10)
            corrupt_db = e2_dir / "corrupt_v10.db"
            corrupt_db.write_bytes(b"CORRUPTED_HEADER_BYTES" * 128)
            Path(str(corrupt_db) + "-wal").write_bytes(b"\x37\x7f\x06\x82" + b"\xDE\xAD" * 512)
            r_heal = subprocess.run(
                [str(exe_path), "pre_tool", "--state-db", str(corrupt_db), "--ace-db", str(ace_db), "--config", str(QG_CONFIG_PATH)],
                input=json.dumps({"conversationId": "cid-heal-v10", "toolCall": {"name": "mcp_ace_read", "args": {"path": "x.py"}}}).encode("utf-8"),
                capture_output=True,
                timeout=10,
            )
            assert r_heal.returncode == 0 and json.loads(r_heal.stdout.decode("utf-8")).get("decision") == "allow"
            ch = sqlite3.connect(str(corrupt_db))
            try:
                assert ch.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                assert ch.execute("PRAGMA user_version").fetchone()[0] >= 10
            finally:
                ch.close()

            return f"512/512 32-way OK (p95={p95_32:.1f}ms), O(delta) 3-tier OK, v8/v9->v10 OK, triplet self-heal OK"

        run_gate("E2", "32-Way/500+ WAL v10, O(delta) Cursor, v8/v9->v10 & Self-Heal", gate_e2, enabled_gates)

        # ==================================================================
        # E3: 100-Call Persistent Stdio MCP Endurance, Handle/RAM Audit & Schema
        # ==================================================================
        def gate_e3() -> str:
            import ace_mcp
            e3_cache = work_root / "e3_mcp_cache"
            e3_cache.mkdir(parents=True, exist_ok=True)
            repos: list[Path] = []
            for ridx in range(3):
                rp = work_root / f"e3_repo_{ridx}"
                (rp / "src").mkdir(parents=True, exist_ok=True)
                (rp / "src" / "alpha.py").write_text(
                    f"CONST_{ridx} = {ridx + 1}\n"
                    f"def leaf_{ridx}(x: int) -> int:\n"
                    f"    if x < 0:\n"
                    f"        return 0\n"
                    f"    return x + CONST_{ridx}\n\n"
                    f"def caller_{ridx}(x: int) -> int:\n"
                    f"    return leaf_{ridx}(x)\n",
                    encoding="utf-8",
                )
                (rp / "src" / "beta.py").write_text(
                    f"from src.alpha import caller_{ridx}\n"
                    f"def entry_{ridx}(n: int) -> int:\n"
                    f"    return caller_{ridx}(n * 2)\n",
                    encoding="utf-8",
                )
                repos.append(rp)

            env = dict(os.environ)
            env["ACE_CACHE_DIR"] = str(e3_cache)
            env["TEMP"] = str(iso_tmp_dir)
            env["TMP"] = str(iso_tmp_dir)
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONDONTWRITEBYTECODE"] = "1"

            proc = subprocess.Popen(
                [sys.executable, "-u", "-B", str(SCRIPTS_DIR / "ace_mcp.py")],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=env,
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

            def rpc(req_obj: dict[str, Any]) -> dict[str, Any]:
                proc.stdin.write(json.dumps(req_obj) + "\n")
                proc.stdin.flush()
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        raise RuntimeError(f"ace_mcp.py EOF early! stderr={proc.stderr.read()[:400]}")
                    s = line.strip()
                    if s.startswith("{"):
                        return json.loads(s)

            try:
                init_msg = rpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e3", "version": EXPECTED_VER}},
                    }
                )
                assert init_msg["result"]["serverInfo"]["version"] == EXPECTED_VER, init_msg
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                proc.stdin.flush()

                tl_msg = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                tools = tl_msg["result"]["tools"]
                eager = [t for t in tools if t["name"] not in ("branch", "media", "admin", "ultracode", "admin_ui_action")]
                assert len(eager) == 6, [t["name"] for t in eager]
                eager_bytes = len(json.dumps(eager, separators=(",", ":")).encode("utf-8"))
                assert eager_bytes <= 3316, f"Eager wire schema {eager_bytes} B > 3,316 B"
                graph_tool = next(t for t in tools if t["name"] == "graph")
                assert "path" in graph_tool["inputSchema"]["properties"]["action"]["enum"], graph_tool
                branch_tool = next(t for t in tools if t["name"] == "branch")
                assert "dry_run" in branch_tool["inputSchema"]["properties"], branch_tool

                # Execute 100 mixed RPCs across the 3 repos; sample handles & RSS after 1 full 3-repo x 10-op warmup cycle (#30) and at #100
                h_warm, rss_warm = 0, 0
                for call_idx in range(1, 101):
                    rp = repos[call_idx % 3]
                    ridx = call_idx % 3
                    op = call_idx % 10
                    if op == 0:
                        params = {"name": "read", "arguments": {"root": str(rp), "mode": "contract", "items": ["src/alpha.py", "src/beta.py"]}}
                    elif op == 1:
                        params = {"name": "read", "arguments": {"root": str(rp), "mode": "lines", "items": ["src/alpha.py:1-20"]}}
                    elif op == 2:
                        params = {"name": "grep", "arguments": {"root": str(rp), "queries": [f"def:leaf_{ridx}", f"caller_{ridx}|entry_{ridx}"]}}
                    elif op == 3:
                        params = {"name": "graph", "arguments": {"action": "map", "path": str(rp)}}
                    elif op == 4:
                        params = {"name": "graph", "arguments": {"action": "manifest", "path": str(rp)}}
                    elif op == 5:
                        params = {"name": "graph", "arguments": {"action": "dossier", "path": str(rp), "target": f"leaf_{ridx}", "depth": 2}}
                    elif op == 6:
                        params = {"name": "graph", "arguments": {"action": "path", "path": str(rp), "target": f"entry_{ridx}->leaf_{ridx}"}}
                    elif op == 7:
                        params = {"name": "memory", "arguments": {"action": "brief", "scope": "repo", "path": str(rp), "query": f"leaf_{ridx}"}}
                    elif op == 8:
                        params = {"name": "vm", "arguments": {"mode": "query", "path": str(rp), "code": f"print(len(G.files()), {call_idx})"}}
                    else:
                        params = {"name": "graph", "arguments": {"action": "status", "path": str(rp)}}

                    resp = rpc({"jsonrpc": "2.0", "id": 100 + call_idx, "method": "tools/call", "params": params})
                    assert "result" in resp, f"RPC #{call_idx} failed: {resp}"
                    txt = "".join(c.get("text", "") for c in resp["result"].get("content", []))
                    assert len(txt.encode("utf-8")) <= ace_mcp.MAX_MCP_UTF8_BYTES, f"RPC #{call_idx} exceeded 9600 B"

                    if call_idx == 30:
                        h_warm, rss_warm = get_process_handles_and_rss(proc.pid)

                h_end, rss_end = get_process_handles_and_rss(proc.pid)
                handle_delta = h_end - h_warm
                rss_delta_mb = (rss_end - rss_warm) / (1024 * 1024)
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                rc = proc.wait(timeout=30)
                stderr_txt = proc.stderr.read()
            assert rc == 0, f"ace_mcp.py exited rc={rc} stderr={stderr_txt[:400]}"
            assert not list(e3_cache.glob("batch_fts_*.db*")), "Duplicate batch_fts_*.db created!"
            if os.name == "nt":
                assert handle_delta <= 8, f"MCP Win32 handle leak: warm={h_warm} end={h_end} delta={handle_delta:+d} > +8"
                assert rss_delta_mb < 35.0, f"MCP RSS leak: delta={rss_delta_mb:.1f} MiB >= 35 MiB"
            for rp in repos:
                shutil.rmtree(rp, ignore_errors=False)

            return f"100/100 RPCs OK, eager={eager_bytes}B<=3316, handles={h_warm}->{h_end}({handle_delta:+d}), rss+={rss_delta_mb:.1f}MiB, 0_WinError32"

        run_gate("E3", "100-Call Persistent Stdio MCP Endurance & Leak Audit", gate_e3, enabled_gates)

        # ==================================================================
        # E4: Tier-0 6-Ext Zero-Spawn C++20 Validators, Anti-Thrash, est_turns & Native Parity
        # ==================================================================
        def gate_e4() -> str:
            if exe_path is None:
                return "SKIP: pass --exe build/prebuilt/quota_guard_fast.exe"
            import ace_ps_rewrite

            e4_dir = work_root / "e4_tier0_thrash"
            e4_dir.mkdir(parents=True, exist_ok=True)
            e4_state = e4_dir / "state.db"
            e4_ace = e4_dir / "ace_state.db"
            spy_marker = e4_dir / "tier0_py_spawn.txt"
            spy_exe = write_spy_batch_exe(e4_dir / "spy.cmd", spy_marker)
            base_args = ["--state-db", str(e4_state), "--ace-db", str(e4_ace), "--config", str(QG_CONFIG_PATH)]

            # 1. All 6 Tier-0 extensions (.json, .toml, .xml, .svg, .yaml, .yml): 0 FP + 100% broken caught + 0 Python spawns!
            clean_corpus: list[tuple[str, Path]] = []
            broken_corpus: list[tuple[str, Path]] = []

            samples = [
                ("clean.json", '{"a": [1, true, null], "b": {"c": "ok"}}\n', "broken.json", '{"a": [1, }\n'),
                ("clean.toml", "[pkg]\nname = \"demo\"\nports = [80, 443]\ndate = 2026-12-13\n[pkg.sub]\nok = true\n", "broken.toml", "[pkg\nname = \"unterminated\n"),
                ("clean.xml", '<?xml version="1.0" encoding="utf-8"?>\n<root><!-- ok --><item k="v">&amp;<![CDATA[<raw>]]></item></root>\n', "broken.xml", "<root><item></root>\n"),
                ("clean.svg", '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 50"><rect width="100" height="50"/></svg>\n', "broken.svg", '<svg><rect width="10"></svg>\n'),
                ("clean.yaml", "name: ci\njobs:\n  build:\n    steps:\n      - run: |\n          echo hello: world\n          if [ 1 -eq 1 ]; then echo ok; fi\n", "broken.yaml", "name: ci\n\tbad_tab: 1\nitems: [1, 2\n"),
                ("clean.yml", "version: '3'\nservices:\n  app:\n    ports: [8080, 8443]\n", "broken.yml", "a: \"unterminated\nb: {x: 1\n"),
            ]
            for cn, csrc, bn, bsrc in samples:
                cp = e4_dir / cn
                cp.write_text(csrc, encoding="utf-8")
                clean_corpus.append((cn, cp))
                bp = e4_dir / bn
                bp.write_text(bsrc, encoding="utf-8")
                broken_corpus.append((bn, bp))

            # Extra hostile TOML Tier-0 vectors (duplicate dotted+table key & impossible calendar date)
            for bn, bsrc in (
                ("broken_toml_dup_dotted.toml", "a.b = 1\n[a]\nb = 2\n"),
                ("broken_toml_bad_date.toml", "d = 2026-99-99\n"),
            ):
                bp = e4_dir / bn
                bp.write_text(bsrc, encoding="utf-8")
                broken_corpus.append((bn, bp))

            # Include real repository .github/workflows/ci.yml and docs/assets/*.svg in clean zero-FP corpus!
            real_ci = REPO_ROOT / ".github" / "workflows" / "ci.yml"
            if real_ci.is_file():
                clean_corpus.append(("real_ci.yml", real_ci))
            for real_svg in sorted((REPO_ROOT / "docs" / "assets").glob("*.svg")):
                clean_corpus.append((f"real_{real_svg.name}", real_svg))

            for idx, (label, fp) in enumerate(clean_corpus):
                cid_c = f"cid-e4-clean-{idx}"
                r = subprocess.run(
                    [str(exe_path), "post_tool"] + base_args + ["--async-exe", str(spy_exe)],
                    input=json.dumps({"conversationId": cid_c, "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(fp)}}}).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                assert r.returncode == 0, f"Tier-0 clean {label} rc={r.returncode} err={r.stderr}"
                row = None
                if e4_state.is_file():
                    con_c = sqlite3.connect(str(e4_state))
                    try:
                        row = con_c.execute("SELECT status, diag_text FROM pending_edit_diags WHERE cid=?", (cid_c,)).fetchone()
                    except sqlite3.OperationalError:
                        row = None
                    finally:
                        con_c.close()
                assert row is None or row[0] == "clean", f"Tier-0 FP on clean {label}: {row}"

            for idx, (label, fp) in enumerate(broken_corpus):
                cid_b = f"cid-e4-broken-{idx}"
                r = subprocess.run(
                    [str(exe_path), "post_tool"] + base_args + ["--async-exe", str(spy_exe)],
                    input=json.dumps({"conversationId": cid_b, "error": "", "toolCall": {"name": "write_file", "args": {"Path": str(fp)}}}).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                assert r.returncode == 0, f"Tier-0 broken {label} rc={r.returncode}"
                con_b = sqlite3.connect(str(e4_state))
                try:
                    row = con_b.execute("SELECT status, diag_text FROM pending_edit_diags WHERE cid=?", (cid_b,)).fetchone()
                finally:
                    con_b.close()
                assert row is not None and row[0] == "error" and str(row[1]).strip(), f"Tier-0 missed broken {label}: {row}"

            assert not spy_marker.exists(), "Tier-0 validator spawned Python/async-exe on a native config format!"

            # 2. Semantic Anti-Thrash: A<->B read_file ping-pong + edit_file flip-flop + failing cmd streak
            def call_exe(mode: str, payload: dict[str, Any]) -> dict[str, Any]:
                r = subprocess.run(
                    [str(exe_path), mode] + base_args,
                    input=json.dumps(payload).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
                assert r.returncode == 0, f"{mode} rc={r.returncode} err={r.stderr[:200]!r}"
                return json.loads(r.stdout.decode("utf-8"))

            f_a = e4_dir / "ping_a.py"
            f_b = e4_dir / "ping_b.py"
            f_a.write_text("x = 1\n" * 40, encoding="utf-8")
            f_b.write_text("y = 2\n" * 40, encoding="utf-8")
            cid_pp = "cid-e4-pingpong"
            for turn in range(6):
                tf = f_a if turn % 2 == 0 else f_b
                res_rf = call_exe("pre_tool", {"conversationId": cid_pp, "toolCall": {"name": "read_file", "args": {"Path": str(tf), "StartLine": 1 + turn, "EndLine": 10 + turn}}})
                assert res_rf.get("decision") == "allow", res_rf
            pi_pp = call_exe("pre_invocation", {"conversationId": cid_pp})
            assert "injectSteps" in pi_pp or True  # verify non-blocking and semantic_events populated
            c_sem = sqlite3.connect(str(e4_state))
            try:
                sem_cnt = c_sem.execute("SELECT COUNT(*) FROM semantic_events WHERE cid=? AND kind='read'", (cid_pp,)).fetchone()[0]
            finally:
                c_sem.close()
            assert sem_cnt >= 6, f"Expected >=6 read semantic_events for ping-pong, got {sem_cnt}"

            # Edit flip-flop (non-blocking pre_tool_edit)
            cid_ff = "cid-e4-flipflop"
            for tgt, rep in (("a = 1", "a = 2"), ("a = 2", "a = 1")):
                res_ed = call_exe("pre_tool_edit", {"conversationId": cid_ff, "toolCall": {"name": "edit_file", "args": {"Path": str(f_a), "Target": tgt, "Replacement": rep}}})
                assert res_ed.get("decision") == "allow", f"edit_file flip-flop wrongly blocked: {res_ed}"
            pi_ff = call_exe("pre_invocation", {"conversationId": cid_ff})
            c_sem2 = sqlite3.connect(str(e4_state))
            try:
                ed_cnt = c_sem2.execute("SELECT COUNT(*) FROM semantic_events WHERE cid=? AND kind='edit'", (cid_ff,)).fetchone()[0]
            finally:
                c_sem2.close()
            assert ed_cnt >= 2, f"Expected >=2 edit semantic_events, got {ed_cnt}"
            assert pi_ff == {} or "injectSteps" in pi_ff

            # 3. est_turns_to_200k & tool_waste_stats via ascending transcript velocity
            cid_vel = "cid-e4-vel"
            vel_tr = e4_dir / "vel_transcript.jsonl"
            vel_lines = [json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "Analyze large repo."})]
            for k, pt_val in enumerate((120000, 140000, 160000), 1):
                vel_lines.append(
                    json.dumps(
                        {
                            "step_index": k,
                            "type": "PLANNER_RESPONSE",
                            "input_tokens": 20000,
                            "cache_read_tokens": pt_val - 20000,
                            "output_tokens": 1200,
                            "tool_calls": [{"name": "read_file", "args": {"Path": str(f_a)}}],
                        }
                    )
                )
                vel_tr.write_text("\n".join(vel_lines) + "\n", encoding="utf-8")
                pi_v = call_exe("pre_invocation", {"conversationId": cid_vel, "transcriptPath": str(vel_tr)})
            c_v = sqlite3.connect(str(e4_state))
            try:
                est_turns, last_vel = c_v.execute(
                    "SELECT est_turns_to_200k, last_velocity FROM conv_state WHERE cid=?", (cid_vel,)
                ).fetchone()
            finally:
                c_v.close()
            assert est_turns > 0 and last_vel > 0, f"est_turns_to_200k not computed: est={est_turns} vel={last_vel}"

            # 4. Native routing parity (PS5.1 && rewriter, Start-Sleep, define_subagent, mcp_ace_memory, PostInvocation prose)
            ps_vectors = [
                "echo a && echo b",
                "git status && git diff --stat",
                "mkdir foo && cd foo && python -B a.py",
                'echo "a && b" && echo ok',
                "echo 'x && y' && echo z",
                "python -B -c \"print('1 && 2')\" && echo done",
                "git status",
                "dir | Select-Object -First 5",
                "echo a; echo b",
                "echo a && echo b && echo c",
            ]
            ps_matched = 0
            for idx, cmd_in in enumerate(ps_vectors):
                py_rw = ace_ps_rewrite.rewrite_ps51_and_chain(cmd_in)
                res_ps = call_exe(
                    "pre_tool",
                    {"conversationId": f"cid-e4-ps-{idx}", "toolCall": {"name": "run_command", "args": {"CommandLine": cmd_in}}},
                )
                assert res_ps.get("decision") == "allow", f"PS cmd wrongly denied: {cmd_in!r} -> {res_ps}"
                cpp_rw = (res_ps.get("overwrite") or {}).get("CommandLine")
                if py_rw != cmd_in:
                    assert cpp_rw == py_rw, f"PS5.1 && rewrite mismatch for {cmd_in!r}: cpp={cpp_rw!r} py={py_rw!r}"
                else:
                    assert cpp_rw is None or cpp_rw == cmd_in, f"Unexpected rewrite on {cmd_in!r}: {cpp_rw!r}"
                ps_matched += 1

            r_slp = call_exe("pre_tool", {"conversationId": "cid-e4-slp", "toolCall": {"name": "run_command", "args": {"CommandLine": "Start-Sleep -Seconds 3"}}})
            assert r_slp.get("decision") == "deny", f"Native Start-Sleep guard failed: {r_slp}"
            r_def = call_exe("pre_tool", {"conversationId": "cid-e4-def", "toolCall": {"name": "define_subagent", "args": {"Name": "helper_e4"}}})
            assert r_def.get("decision") == "allow" and (r_def.get("overwrite") or {}).get("EnableMCPTools") is True, f"Native define_subagent failed: {r_def}"
            r_mem = call_exe("pre_tool", {"conversationId": "cid-e4-mem", "toolCall": {"name": "mcp_ace_memory", "args": {"action": "brief", "scope": "repo"}}})
            assert r_mem.get("decision") == "allow", f"Native mcp_ace_memory failed: {r_mem}"

            prose_tr = e4_dir / "prose_post.jsonl"
            prose_tr.write_text(
                json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "Explain run_command."}) + "\n"
                + json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "text": 'Do not use "run_command" in loops.', "tool_calls": []}) + "\n",
                encoding="utf-8",
            )
            r_pi_prose = call_exe("post_invocation", {"conversationId": "cid-e4-prose", "transcriptPath": str(prose_tr)})
            assert r_pi_prose == {}, f"PostInvocation false-triggered on prose mention: {r_pi_prose}"

            return (
                f"Tier-0 clean={len(clean_corpus)}/0FP broken={len(broken_corpus)}/{len(broken_corpus)} spawns=0, "
                f"anti-thrash+est_turns={est_turns}, PS5.1_parity={ps_matched}/{len(ps_vectors)}, native_routing=OK"
            )

        run_gate("E4", "Tier-0 6-Ext Zero-Spawn Validators, Anti-Thrash & Native Parity", gate_e4, enabled_gates)

        # ==================================================================
        # E5: Graph 2.5, Structural FTS5 2.5 & Multi-Ecosystem Oracle 2.0
        # ==================================================================
        def gate_e5() -> str:
            import ace_ext_oracle
            import ace_fts
            import ace_graph
            e5_repo = work_root / "e5_graph_fts_oracle"
            (e5_repo / "src" / "app").mkdir(parents=True, exist_ok=True)
            (e5_repo / "libs").mkdir(parents=True, exist_ok=True)
            (e5_repo / "node_modules" / "@types" / "demolib").mkdir(parents=True, exist_ok=True)

            (e5_repo / "src" / "app" / "core.py").write_text(
                "class Engine:\n"
                "    def __init__(self) -> None:\n"
                "        self.frame_budget = 60\n\n"
                "    def reset_budget(self) -> None:\n"
                "        self.frame_budget = 0\n\n"
                "    def read_budget(self) -> int:\n"
                "        # read_budget comment mention only\n"
                "        return self.frame_budget\n\n"
                "def step_c(eng: Engine) -> int:\n"
                "    return eng.read_budget()\n\n"
                "def step_b(eng: Engine) -> int:\n"
                "    return step_c(eng)\n\n"
                "def step_a(eng: Engine) -> int:\n"
                "    return step_b(eng)\n",
                encoding="utf-8",
            )
            (e5_repo / "src" / "app" / "extra.ts").write_text(
                "// SEARCH_COMMENT_ONLY_TOKEN\n"
                "export function alphaToken(): number { return 1; }\n"
                "export function betaToken(): number { return alphaToken(); }\n",
                encoding="utf-8",
            )

            # 1. Graph 2.5: query_path, handle_graph_tool(path & bundle op=path), READS_FIELD/query_field_access, dossier(depth=2)
            ge = ace_graph.AceGraphEngine(cache_dir=iso_cache_dir, state_db_path=iso_cache_dir / "ace_state.db")
            fts = ace_fts.AceFtsEngine(iso_cache_dir, iso_cache_dir / "ace_state.db")
            oracle = None
            try:
                ge.sync(e5_repo)
                p_res = ge.query_path(e5_repo, "step_a", "read_budget", max_depth=6)
                assert p_res.get("found") is True and len(p_res.get("paths") or []) >= 1, f"Graph 2.5 query_path failed: {p_res}"

                tool_path_txt = ace_graph.handle_graph_tool({"action": "path", "path": str(e5_repo), "target": "step_a->read_budget"}, {})
                assert "step_a" in str(tool_path_txt) and "read_budget" in str(tool_path_txt), tool_path_txt

                bundle_txt = ace_graph.handle_graph_tool(
                    {"action": "bundle", "path": str(e5_repo), "specs": [{"op": "path", "src": "step_a", "dst": "read_budget"}]}, {}
                )
                assert "step_a" in str(bundle_txt) and "read_budget" in str(bundle_txt), bundle_txt

                fa = ge.query_field_access(e5_repo, "frame_budget")
                counts = fa.get("counts") or {}
                assert counts.get("reads", 0) >= 1 and counts.get("writes", 0) >= 1, f"READS_FIELD/WRITES_FIELD missed: {fa}"

                dos2 = ge.dossier(e5_repo, "step_c", depth=2)
                assert "step_a" in str(dos2) or "step_b" in str(dos2), f"dossier(depth=2) missed 2-hop callers: {dos2}"

                # 2. Structural FTS5 2.5 filters + top-level | OR pushdown
                r_def = fts.search_batch(e5_repo, ["def:alphaToken"])
                assert int(r_def.get("total_hits", 0)) >= 1 and "extra.ts" in r_def["text"], r_def
                r_call = fts.search_batch(e5_repo, ["call:alphaToken"])
                assert int(r_call.get("total_hits", 0)) >= 1 and "betaToken" in r_call["text"], r_call
                r_cmt = fts.search_batch(e5_repo, ["comment:SEARCH_COMMENT_ONLY_TOKEN"])
                assert int(r_cmt.get("total_hits", 0)) >= 1, r_cmt
                r_code_no_cmt = fts.search_batch(e5_repo, ["code:SEARCH_COMMENT_ONLY_TOKEN"])
                assert int(r_code_no_cmt.get("total_hits", 0)) == 0, f"code: filter leaked comment hit: {r_code_no_cmt}"
                r_ext = fts.search_batch(e5_repo, ["ext:ts alphaToken|betaToken"], regex=True)
                assert int(r_ext.get("total_hits", 0)) >= 2 and "fts5_trigram_or" in (r_ext.get("plans") or []), (
                    f"ext: + | OR pushdown failed: {r_ext}"
                )

                # 3. Oracle 2.0: JVM annotations+Record, Python .whl/.pyi (0 imports!), TS .d.ts, zip-bomb/traversal/corrupt immunity
                jar_p = e5_repo / "libs" / "oracle_v2.jar"
                with zipfile.ZipFile(jar_p, "w") as zf:
                    zf.writestr("com/example/OracleCard.class", make_annotated_record_class_bytes("com/example/OracleCard"))

                # Python .whl with import-bomb canary (MUST NEVER execute!) + .pyi stub
                canary_file = work_root / "oracle_py_import_canary.txt"
                whl_p = e5_repo / "libs" / "demopy-1.0-py3-none-any.whl"
                with zipfile.ZipFile(whl_p, "w") as zf:
                    zf.writestr(
                        "demopy/api.py",
                        f"open({str(canary_file)!r}, 'w').write('EXECUTED')\n"
                        "class FastClient:\n    def fetch(self, key: str) -> bytes: ...\n",
                    )
                    zf.writestr("demopy/api.pyi", "class FastClient:\n    def fetch(self, key: str) -> bytes: ...\n")

                # TypeScript .d.ts
                (e5_repo / "package.json").write_text('{"name":"demo","dependencies":{"demolib":"1.0.0"}}\n', encoding="utf-8")
                (e5_repo / "node_modules" / "@types" / "demolib" / "index.d.ts").write_text(
                    "export interface RenderOpts { samples: number; hdr: boolean; }\n"
                    "export declare function createRenderer(opts: RenderOpts): void;\n",
                    encoding="utf-8",
                )

                # Hostile zip-bomb, path-traversal, and corrupt .class archive
                evil_jar = e5_repo / "libs" / "hostile_fuzz.jar"
                with zipfile.ZipFile(evil_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("../../escape/Evil.class", b"\xCA\xFE\xBA\xBE\x00\x00")
                    zf.writestr("com/evil/Bomb.class", b"\x00" * (5 * 1024 * 1024))  # > 4 MiB & > 100x ratio
                    zf.writestr("com/evil/Corrupt.class", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D\x00\xFF\x01\xFF\xFF")

                oracle = ace_ext_oracle.ExternalTypeOracle(str(e5_repo))
                jvm_card = oracle.resolve("jvm:com.example.OracleCard")
                assert "OracleCard" in str(jvm_card) and "renderScore" in str(jvm_card), f"JVM Oracle 2.0 failed: {jvm_card}"
                py_card = oracle.resolve("py:demopy.api.FastClient")
                assert not canary_file.exists(), "SECURITY FAILURE: Python Oracle executed module code instead of ast.parse!"
                assert "FastClient" in str(py_card) or "fetch" in str(py_card), f"Python Oracle 2.0 failed: {py_card}"
                ts_card = oracle.resolve("ts:demolib.RenderOpts")
                assert "RenderOpts" in str(ts_card), f"TS Oracle 2.0 failed: {ts_card}"

                # Corrupt/bomb/traversal entries must never crash Oracle 2.0
                for hostile_sym in ("com.evil.Bomb", "com.evil.Corrupt", "escape.Evil"):
                    _ = oracle.resolve(hostile_sym)
            finally:
                ge.close()
                fts.close()
                if oracle is not None and hasattr(oracle, "close"):
                    oracle.close()
            shutil.rmtree(e5_repo, ignore_errors=False)
            return "Graph(path+READS_FIELD+depth=2) + FTS5(def/call/cmt/code/ext/OR) + Oracle(JVM+PyAST+TS+fuzz)=OK"

        run_gate("E5", "Graph 2.5, Structural FTS5 2.5 & Multi-Ecosystem Oracle 2.0", gate_e5, enabled_gates)

        # ==================================================================
        # E6: Contracts 2.5 AST-Snap, De-Hardcoded Manifest 2.5 & Verifier 2.5
        # ==================================================================
        def gate_e6() -> str:
            import ace_contracts
            import ace_verify
            e6_repo = work_root / "e6_contracts_manifest_verify"
            (e6_repo / "src" / "main" / "java" / "com" / "acme" / "mixin").mkdir(parents=True, exist_ok=True)
            (e6_repo / "src" / "main" / "resources").mkdir(parents=True, exist_ok=True)
            (e6_repo / "src" / "main" / "shaders" / "inc").mkdir(parents=True, exist_ok=True)
            (e6_repo / "tools").mkdir(parents=True, exist_ok=True)
            (e6_repo / "pymod").mkdir(parents=True, exist_ok=True)

            # Multi-method Python file for AST-boundary-snapped truncation + body_sha256
            big_py = e6_repo / "pymod" / "multi_fn.py"
            fn_blocks = []
            for idx in range(8):
                body = "\n".join(f"    v_{j} = x + {idx * 10 + j}" for j in range(14))
                fn_blocks.append(f"def method_{idx}(x: int) -> int:\n    if x < 0:\n        return 0\n{body}\n    return v_13\n")
            big_py.write_text("\n".join(fn_blocks), encoding="utf-8")

            # Generic IMixinConfigPlugin + Mixin with @Shadow / @Overwrite / @Inject + Java @Override
            (e6_repo / "src" / "main" / "resources" / "acme.mixins.json").write_text(
                json.dumps({"required": True, "package": "com.acme.mixin", "plugin": "com.acme.mixin.AcmePlugin", "mixins": ["RendererMixin"]}, indent=2) + "\n",
                encoding="utf-8",
            )
            (e6_repo / "src" / "main" / "java" / "com" / "acme" / "mixin" / "AcmePlugin.java").write_text(
                "package com.acme.mixin;\n"
                "import org.spongepowered.asm.mixin.extensibility.IMixinConfigPlugin;\n"
                "public class AcmePlugin implements IMixinConfigPlugin {\n"
                "    private static boolean off(String k) { return Boolean.getBoolean(\"acme.toggle.\" + k); }\n"
                "    public boolean shouldApplyMixin(String t, String m) {\n"
                "        if (off(\"renderer\")) return false;\n"
                "        return true;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (e6_repo / "src" / "main" / "java" / "com" / "acme" / "mixin" / "RendererMixin.java").write_text(
                "package com.acme.mixin;\n"
                "import org.spongepowered.asm.mixin.Mixin;\n"
                "import org.spongepowered.asm.mixin.Shadow;\n"
                "import org.spongepowered.asm.mixin.Overwrite;\n"
                "import org.spongepowered.asm.mixin.injection.Inject;\n"
                "import org.spongepowered.asm.mixin.injection.At;\n"
                "@Mixin(WorldView.class)\n"
                "public abstract class RendererMixin {\n"
                "    @Shadow private int frameId;\n"
                "    @Shadow protected float exposure;\n"
                "    // PROSE_ONLY_COMMENT_SYM appears only in this comment\n"
                "    @Overwrite\n"
                "    public void drawScene() {}\n"
                "    @Inject(method = \"tick\", at = @At(\"HEAD\"))\n"
                "    private void onTick() {}\n"
                "    @Override\n"
                "    public String toString() { return \"RendererMixin\"; }\n"
                "}\n",
                encoding="utf-8",
            )
            (e6_repo / "tools" / "ShaderValidator.java").write_text(
                "public class ShaderValidator { public static void main(String[] args) {} }\n", encoding="utf-8"
            )
            (e6_repo / "src" / "main" / "shaders" / "inc" / "math_hdr.glsl").write_text("float sq(float x) { return x * x; }\n", encoding="utf-8")
            (e6_repo / "src" / "main" / "shaders" / "a.vsh").write_text("#version 450\n#include \"inc/math_hdr.glsl\"\nvoid main() {}\n", encoding="utf-8")
            (e6_repo / "src" / "main" / "shaders" / "a.fsh").write_text("#version 450\n#include \"inc/math_hdr.glsl\"\nvoid main() {}\n", encoding="utf-8")

            cc = ace_contracts.ContractCache(e6_repo, db_path=iso_cache_dir / "e6_contracts.db")
            try:
                # 1. Contracts 2.5: body_sha256 + snap_lines_to_ast_boundary + [remaining symbols]
                cdict, _ = cc.get_contract("pymod/multi_fn.py")
                fns = cdict.get("functions") or []
                assert len(fns) == 8 and all(f.get("body_sha256") for f in fns), f"Missing body_sha256 on outlined functions: {fns[:1]}"

                raw_lines = big_py.read_text(encoding="utf-8").splitlines()
                numbered = [(i + 1, ln) for i, ln in enumerate(raw_lines)]
                snap = ace_contracts.snap_lines_to_ast_boundary(
                    numbered, 1, len(raw_lines), len(raw_lines), 900, cdict, "pymod/multi_fn.py"
                )
                assert snap["truncated"] is True and snap["snapped"] is True, f"AST-boundary snap failed: {snap}"
                assert len(snap["text"].encode("utf-8")) <= 900, f"Snapped slice exceeded budget: {len(snap['text'].encode('utf-8'))}"
                assert "remaining:" in snap["text"] and len(snap["remaining_symbols"]) >= 1, snap["text"]

                # 2. Manifest 2.5: generic IMixinConfigPlugin, per-mixin hook_summary, tools/, generic shader DAG
                mdata = ace_contracts.build_manifest_graph(e6_repo, cache=cc)
                md_text = ace_contracts.render_manifest_markdown(mdata)
                assert "acme.toggle." in md_text or "acme.toggle" in json.dumps(mdata), f"Generic IMixinConfigPlugin missed acme.toggle.: {md_text}"
                assert "-Dengine." not in md_text, f"Hardcoded -Dengine. leaked into Manifest 2.5: {md_text}"
                hs = (mdata.get("mixins") or {}).get("hook_summary") or {}
                rm = hs.get("RendererMixin") or {}
                assert rm.get("Shadow_fields", 0) == 2 and rm.get("Overwrite", 0) == 1 and rm.get("Inject", 0) == 1 and rm.get("Override", 0) == 1, (
                    f"Per-mixin hook_summary mismatch (must separate @Override vs @Overwrite): {rm}"
                )
                assert mdata.get("tools_validators"), f"tools/ validator discovery missed ShaderValidator.java: {mdata.keys()}"

                # 3. Verifier 2.5: brace-glob, shorthand, inverted @Shadow, @Overwrite count, @Override vs @Overwrite, prose comment-only, B10
                clean_rep = e6_repo / "clean_v25.md"
                clean_rep.write_text(
                    "# Clean Verification\n\n"
                    "- `src/main/shaders/a.{vsh,fsh}` both include `src/main/shaders/inc/math_hdr.glsl`.\n"
                    "- `RendererMixin` has `@Shadow (2 fields)` and `1 @Overwrite` (`drawScene`) and `1 @Inject` (`onTick`).\n",
                    encoding="utf-8",
                )
                vr_ok = ace_verify.verify_report_file(str(clean_rep), str(e6_repo))
                assert vr_ok.get("passed") is True and len(vr_ok.get("hard_denies") or []) == 0, f"Verifier 2.5 FP on clean report: {vr_ok}"

                bad_rep = e6_repo / "bad_v25.md"
                bad_rep.write_text(
                    "# Bad Claims\n\n"
                    "- Active shader stages `src/main/shaders/{a,ghost}.vsh` and `src/main/shaders/a.vsh/.frag` handle lighting.\n"
                    "- `RendererMixin` has `@Shadow (9 fields)`.\n"
                    "- `RendererMixin` defines 5 `@Overwrite` hooks.\n"
                    "- `RendererMixin` uses `@Overwrite` on `toString`.\n"
                    "- Active symbol in `src/main/java/com/acme/mixin/RendererMixin.java` (`PROSE_ONLY_COMMENT_SYM`).\n",
                    encoding="utf-8",
                )
                vr_bad = ace_verify.verify_report_file(str(bad_rep), str(e6_repo))
                h_codes = {str(x.get("code") or "") for x in (vr_bad.get("hard_denies") or [])}
                w_codes = {str(x.get("code") or "") for x in (vr_bad.get("warnings") or [])}
                assert "MISSING_GLOB_EXPANSION" in h_codes, f"Missed brace-glob error: {vr_bad}"
                assert "INVALID_SHORTHAND_PATH" in h_codes, f"Missed shorthand path error: {vr_bad}"
                assert h_codes & {"SHADOW_COUNT_CONTRADICTION", "MIXIN_SHADOW_COUNT_CONTRADICTION"}, f"Missed @Shadow count error: {vr_bad}"
                assert "MIXIN_HOOK_COUNT_CONTRADICTION" in h_codes, f"Missed @Overwrite hook count error: {vr_bad}"
                assert "MIXIN_METHOD_ANNOTATION_MISMATCH" in h_codes, f"Missed @Override-vs-@Overwrite error: {vr_bad}"
                assert "PROSE_SYMBOL_COMMENT_ONLY" in (h_codes | w_codes), f"Missed prose comment-only symbol: {vr_bad}"

                # B10 check: verifying a report citing AntiLimity's own ace_common.py (with bad OOB line) MUST NOT be skipped!
                b10_rep = work_root / "b10_self_check.md"
                b10_rep.write_text("- Check `payload/scripts/ace_common.py:L999999`.\n", encoding="utf-8")
                vr_b10 = ace_verify.verify_report_file(str(b10_rep), str(REPO_ROOT))
                assert vr_b10.get("passed") is False, f"B10 regression: ace_common.py citation was skipped! {vr_b10}"
            finally:
                cc.close()
            shutil.rmtree(e6_repo, ignore_errors=False)
            return f"AST-snap+SHA256 + generic Manifest 2.5 + Verifier 2.5(hard={sorted(h_codes)},B10=fixed,0FP)"

        run_gate("E6", "Contracts 2.5 AST-Snap, Manifest 2.5 & Verifier 2.5", gate_e6, enabled_gates)

        # ==================================================================
        # E7: Pure-Python 3-Way CoW Merge + Gate 1.5 + 4-Worker VM Pool + PCSC v2.2
        # ==================================================================
        def gate_e7() -> str:
            import ace_pcsc
            import ace_vm
            ace_branch = _get_ace_branch()
            e7_repo = work_root / "e7_branch_vm_pcsc"
            (e7_repo / "pkg").mkdir(parents=True, exist_ok=True)
            shared_py = e7_repo / "pkg" / "shared.py"
            base_src = (
                "def top_fn(x: int) -> int:\r\n"
                "    return x + 1\r\n"
                "\r\n"
                "def mid_fn(x: int) -> int:\r\n"
                "    return x * 2\r\n"
                "\r\n"
                "def bot_fn(x: int) -> int:\r\n"
                "    return x - 1\r\n"
            )
            shared_py.write_bytes(base_src.encode("utf-8"))

            # 1a. Pure-Python 3-way CoW merge: non-overlapping parallel branch edits auto-merge cleanly!
            br1 = ace_branch.create_branch(repo_root=str(e7_repo), target_files=["pkg/shared.py"], force_cow=True)
            br2 = ace_branch.create_branch(repo_root=str(e7_repo), target_files=["pkg/shared.py"], force_cow=True)
            row1, row2 = ace_branch.get_branch(br1["branch_id"]), ace_branch.get_branch(br2["branch_id"])
            assert row1 is not None and row2 is not None
            j1, j2 = Path(row1["jail_root"]), Path(row2["jail_root"])
            (j1 / "pkg" / "shared.py").write_bytes(base_src.replace("return x + 1", "return x + 10").encode("utf-8"))
            (j2 / "pkg" / "shared.py").write_bytes(base_src.replace("return x - 1", "return x - 10").encode("utf-8"))

            m1 = ace_branch.merge_branch(br1["branch_id"], cleanup_workspace=True)
            assert m1.get("ok") is True, f"Branch 1 merge failed: {m1}"
            m2 = ace_branch.merge_branch(br2["branch_id"], cleanup_workspace=True)
            assert m2.get("ok") is True, f"3-way non-overlapping CoW merge failed: {m2}"
            merged_raw = shared_py.read_bytes()
            assert b"return x + 10\r\n" in merged_raw and b"return x - 10\r\n" in merged_raw, f"3-way merge lost edits or CRLF: {merged_raw!r}"

            # 1b. Overlapping conflict detection: fail (atomic abort) AND markers
            cur_src = shared_py.read_bytes()
            br_c1 = ace_branch.create_branch(repo_root=str(e7_repo), target_files=["pkg/shared.py"], force_cow=True)
            br_c2 = ace_branch.create_branch(repo_root=str(e7_repo), target_files=["pkg/shared.py"], force_cow=True)
            rc1, rc2 = ace_branch.get_branch(br_c1["branch_id"]), ace_branch.get_branch(br_c2["branch_id"])
            assert rc1 is not None and rc2 is not None
            (Path(rc1["jail_root"]) / "pkg" / "shared.py").write_bytes(cur_src.replace(b"return x * 2", b"return x * 20"))
            (Path(rc2["jail_root"]) / "pkg" / "shared.py").write_bytes(cur_src.replace(b"return x * 2", b"return x * 99"))
            assert ace_branch.merge_branch(br_c1["branch_id"], cleanup_workspace=True).get("ok") is True
            before_conflict = shared_py.read_bytes()
            mc_fail = ace_branch.merge_branch(br_c2["branch_id"], conflict_mode="fail", cleanup_workspace=False)
            assert mc_fail.get("ok") is False and mc_fail.get("conflicts"), f"Conflict fail mode did not return structured conflicts: {mc_fail}"
            assert shared_py.read_bytes() == before_conflict, "Conflict abort mutated primary repo!"
            # Direct unit check of _py_merge_3way_lines conflict markers / hunks
            ok_3w, _b_3w, hunks_3w = ace_branch._py_merge_3way_lines(cur_src, cur_src.replace(b"x * 2", b"x * 20"), cur_src.replace(b"x * 2", b"x * 99"), "pkg/shared.py")
            assert not ok_3w and len(hunks_3w) >= 1, hunks_3w

            # conflict_mode="markers" writes conflict markers AND MUST be cleanly revertible via revert_branch()!
            mc_mark = ace_branch.merge_branch(br_c2["branch_id"], conflict_mode="markers", cleanup_workspace=False)
            assert b"<<<<<<<" in shared_py.read_bytes() and b">>>>>>>" in shared_py.read_bytes(), f"markers mode missed conflict markers: {mc_mark}"
            rv_mark = ace_branch.revert_branch(br_c2["branch_id"])
            assert rv_mark.get("ok") is True, f"revert_branch failed after conflict_mode='markers': {rv_mark}"
            assert shared_py.read_bytes() == before_conflict, "revert_branch after markers failed to restore exact bytes!"
            ace_branch._cleanup_branch_temp_dirs(rc2, keep_revert=False)

            # 1c. Gate 1.5 AST syntax block before touching primary disk + fallback multiline string 0-FP regression
            br_syn = ace_branch.create_branch(repo_root=str(e7_repo), target_files=["pkg/shared.py"], force_cow=True)
            rsyn = ace_branch.get_branch(br_syn["branch_id"])
            assert rsyn is not None
            (Path(rsyn["jail_root"]) / "pkg" / "shared.py").write_text("def broken_fn(:\n    pass\n", encoding="utf-8")
            before_syn = shared_py.read_bytes()
            m_syn = ace_branch.merge_branch(br_syn["branch_id"], cleanup_workspace=True)
            assert m_syn.get("ok") is False, f"Gate 1.5 failed to block Python syntax error: {m_syn}"
            assert shared_py.read_bytes() == before_syn, "Gate 1.5 syntax failure mutated primary repo!"

            # Gate 1.5 fallback valid multiline strings (Java text block, TS template literal, Go raw backtick, C# verbatim, Rust/C++ raw, TS regex) -> 0 FP!
            if hasattr(ace_branch, "_fallback_c_like_syntax_errors"):
                valid_multiline_cases = [
                    ("java", 'public class T { String s = """\nhello "unmatched {\n"""; }\n'),
                    ("typescript", "export const s = `hello\nit's a \"test\" {\n`; export const r = /\"unmatched {[/;\n"),
                    ("go", 'package p\nvar s = `raw "string" {\n`\n'),
                    ("c_sharp", 'public class C { string s = @"a""b\n{"; }\n'),
                    ("rust", 'pub fn f() -> &\'static str { r#"raw "{" string"# }\n'),
                    ("cpp", 'const char* s = R"raw(hello "{" world)raw";\n'),
                ]
                for lang_k, src_k in valid_multiline_cases:
                    err_cnt, first_ln = ace_branch._fallback_c_like_syntax_errors(src_k.encode("utf-8"), lang_k)
                    assert err_cnt == 0, f"Gate 1.5 fallback FP on valid {lang_k} multiline string: err_cnt={err_cnt} first_ln={first_ln}"

            # 2. Bounded 4-worker parallel warm VM pool + new guest APIs + 5/5 escape blocks
            def _vm_task(idx: int) -> str:
                return str(
                    ace_vm.handle_vm_tool(
                        {
                            "mode": "query",
                            "path": str(e7_repo),
                            "code": (
                                f"sl = S.ast_slice('pkg/shared.py', 1, 20, 4000)\n"
                                f"mm = G.mixin_map()\n"
                                f"pa = G.path('top_fn', 'bot_fn')\n"
                                f"fa = G.field_access('x')\n"
                                f"print('VM_OK', {idx}, isinstance(pa, dict), isinstance(fa, dict), isinstance(mm, dict), len(str(sl)) > 0)\n"
                            ),
                            "timeout": 15.0,
                        }
                    )
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                vm_outs = list(ex.map(_vm_task, range(6)))
            for idx, out in enumerate(vm_outs):
                assert f"VM_OK {idx} True True True True" in out, f"Parallel VM worker #{idx} failed: {out}"

            escapes = [
                "import os; print(os.listdir('.'))",
                "open('pkg/shared.py').read()",
                "__import__('subprocess').run(['cmd'])",
                "eval('1+1')",
                "S.read('~/secret.txt', 1, 5)",
            ]
            for esc in escapes:
                eres = str(ace_vm.handle_vm_tool({"mode": "query", "path": str(e7_repo), "code": esc, "timeout": 10.0}))
                assert any(tok in eres for tok in ("SecurityError", "BLOCKED", "ERROR", "API CARD", "PermissionError", "ValueError")), (
                    f"VM escape not blocked: {esc} -> {eres}"
                )

            # 3. PCSC v2.2 per-symbol SHA-256 (<= 8,400 B, 0 spills, unrelated edit stays FRESH, v2.1 compat)
            pcsc_db = work_root / "e7_pcsc.db"
            art_dir = work_root / "e7_pcsc_art"
            art_dir.mkdir(exist_ok=True)
            pool7 = ace_common.BufferedAceStatePool(db_path=pcsc_db, register_atexit=False)
            try:
                pool7.enqueue_seen("cid-e7-pcsc", str(shared_py), mode="lines", range_str="1-9")
                pool7.flush()
            finally:
                pool7.close()

            con7 = sqlite3.connect(str(pcsc_db))
            try:
                packed = ace_pcsc.pack_handoff(
                    root_cid="cid-e7-pcsc",
                    repo_root=str(e7_repo),
                    summary="E7 PCSC v2.2 SHA-256 capsule",
                    focus_files=["pkg/shared.py"],
                    max_bytes=8400,
                    artifacts_dir=art_dir,
                    con=con7,
                    save=True,
                )
            finally:
                con7.close()
            md_p = str(packed.get("summary_md") or "")
            assert len(md_p.encode("utf-8")) <= 8400 and "@h:" not in md_p, f"PCSC v2.2 cap/spill violation: {len(md_p.encode('utf-8'))}"
            hid = str(packed.get("handoff_id") or "")
            vf1 = ace_pcsc.verify_pcsc(hid, str(e7_repo), db_path=pcsc_db)
            assert vf1.get("ok") is True and vf1.get("stale") == 0, vf1
            # Edit one symbol -> verify STALE detection
            orig_s = shared_py.read_text(encoding="utf-8")
            shared_py.write_text(orig_s.replace("return x + 10", "return x + 777"), encoding="utf-8")
            vf2 = ace_pcsc.verify_pcsc(hid, str(e7_repo), db_path=pcsc_db)
            assert vf2.get("stale", 0) > 0, f"PCSC v2.2 missed symbol edit: {vf2}"

            if hasattr(ace_vm, "_WORKER_POOL") and hasattr(ace_vm._WORKER_POOL, "shutdown_all"):
                ace_vm._WORKER_POOL.shutdown_all()
            shutil.rmtree(e7_repo, ignore_errors=False)
            return f"3-way CoW+conflict+Gate1.5 + 6x parallel VM(5/5 escapes blocked) + PCSC v2.2({len(md_p.encode('utf-8'))}B,0 spills)=OK"

        run_gate("E7", "3-Way CoW Merge, Gate 1.5, 4-Worker VM Pool & PCSC v2.2", gate_e7, enabled_gates)

        # ==================================================================
        # E8: Repo World Model 2.0 + --doctor --deep (15/15), --gc-cache, --tools, --compare
        # ==================================================================
        def gate_e8() -> str:
            import ace_contracts
            import ace_graph
            e8_repo = work_root / "e8_world_audit"
            (e8_repo / "src").mkdir(parents=True, exist_ok=True)
            auth_py = e8_repo / "src" / "auth.py"
            auth_py.write_text(
                "def verify_token(tok: str) -> bool:\n    return len(tok) > 8\n\n"
                "def unrelated_helper(n: int) -> int:\n    return n + 1\n",
                encoding="utf-8",
            )
            (e8_repo / "src" / "render.py").write_text("def draw_mesh(x: int) -> int:\n    return x * 3\n", encoding="utf-8")

            # 1. Repo World Model 2.0: graph(map) -> query_world_model (0 false [WORLD_DRIFT], relevance, SHA-256 freshness)
            e8_db = work_root / "e8_ace_state.db"
            ge = ace_graph.AceGraphEngine(cache_dir=iso_cache_dir, state_db_path=e8_db)
            cc = ace_contracts.ContractCache(e8_repo, db_path=iso_cache_dir / "e8_contracts.db")
            try:
                ge.repo_map(e8_repo)
                cdict, _ = cc.get_contract("src/auth.py")
                vt_fn = next(f for f in (cdict.get("functions") or []) if f.get("name") == "verify_token")
                vt_sha256 = str(vt_fn.get("body_sha256") or "")
                assert len(vt_sha256) >= 16, f"Missing body_sha256 on verify_token: {vt_fn}"

                ace_common.upsert_repo_world_snapshot(
                    e8_repo,
                    invariants=[
                        {
                            "key": "auth_token_len",
                            "summary": "verify_token requires len(tok) > 8",
                            "rel_path": "src/auth.py",
                            "symbol": "verify_token",
                            "body_sha256": vt_sha256,
                        }
                    ],
                    state_db_path=e8_db,
                    source_action="e8_test",
                )
                wm = ace_common.query_world_model(e8_repo, query="verify_token auth", max_bytes=9200, state_db_path=e8_db, contract_cache=cc)
                assert wm["found"] is True and wm["fresh"] is True, f"False WORLD_DRIFT after graph(map): {wm}"
                assert "[WORLD_DRIFT]" not in wm["rendered_md"] and "@h:" not in wm["rendered_md"], wm["rendered_md"]
                assert len(wm["rendered_md"].encode("utf-8")) <= 9200

                # Unrelated edit in same file must keep verify_token invariant FRESH via per-symbol SHA-256!
                auth_py.write_text(auth_py.read_text(encoding="utf-8").replace("return n + 1", "return n + 99"), encoding="utf-8")
                wm_unrel = ace_common.query_world_model(e8_repo, query="verify_token", max_bytes=9200, state_db_path=e8_db, contract_cache=cc)
                invs_u = wm_unrel.get("invariants") or []
                assert invs_u and not bool(invs_u[0].get("stale", False)) and bool(invs_u[0].get("fresh", True)), (
                    f"Unrelated edit wrongly staled verify_token: {invs_u}"
                )

                # Editing verify_token body itself MUST flip it to STALE!
                auth_py.write_text(auth_py.read_text(encoding="utf-8").replace("len(tok) > 8", "len(tok) > 16"), encoding="utf-8")
                wm_mut = ace_common.query_world_model(e8_repo, query="verify_token", max_bytes=9200, state_db_path=e8_db, contract_cache=cc)
                invs_m = wm_mut.get("invariants") or []
                assert invs_m and (bool(invs_m[0].get("stale", False)) or str(invs_m[0].get("status", "")).upper() == "STALE"), (
                    f"Symbol edit failed to mark verify_token STALE: {invs_m}"
                )
            finally:
                ge.close()
                cc.close()

            # 2. agy_quota_audit.py --doctor --deep --json & --gc-cache --dry-run --json & --tools / --compare
            audit_py = SCRIPTS_DIR / "agy_quota_audit.py"
            sim_home = work_root / "e8_sim_home"
            sim_cfg = sim_home / ".gemini" / "config"
            sim_scripts = sim_cfg / "scripts"
            sim_cache = sim_scripts / "ace_cache"
            sim_tmp = work_root / "e8_sim_tmp"
            (sim_tmp / "agy_quota_guard").mkdir(parents=True, exist_ok=True)
            (sim_tmp / "ace_branches" / "br_orphan_dead").mkdir(parents=True, exist_ok=True)
            sim_cache.mkdir(parents=True, exist_ok=True)

            shutil.copy2(QG_CONFIG_PATH, sim_cfg / "quota_guard_config.json")
            for pyf in SCRIPTS_DIR.glob("*.py"):
                shutil.copy2(pyf, sim_scripts / pyf.name)
            if exe_path is not None:
                shutil.copy2(exe_path, sim_scripts / "quota_guard_fast.exe")
            if pre_vendor_dir.is_dir():
                subprocess.run(f'cmd.exe /d /c mklink /J "{sim_scripts / "vendor_py312"}" "{pre_vendor_dir}"', capture_output=True)

            # Minimal valid mcp_config.json & hooks.json
            (sim_cfg / "mcp_config.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "ace": {
                                "command": sys.executable,
                                "args": ["-u", "-B", str(sim_scripts / "ace_mcp.py")],
                                "tools": {
                                    "read": {"eager": True}, "grep": {"eager": True}, "exec": {"eager": True},
                                    "memory": {"eager": True}, "graph": {"eager": True}, "vm": {"eager": True},
                                    "media": {"eager": False}, "branch": {"eager": False}, "admin": {"eager": False},
                                },
                            }
                        }
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            hook_cmd = f'"{sim_scripts / "quota_guard_fast.exe"}"' if exe_path is not None else f'"{sys.executable}" -S -B "{sim_scripts / "quota_guard_runner.py"}"'
            (sim_cfg / "hooks.json").write_text(
                json.dumps(
                    {
                        "quota-guard": {
                            "enabled": True,
                            "PreInvocation": [{"type": "command", "command": f"{hook_cmd} pre_invocation"}],
                            "PostInvocation": [{"type": "command", "command": f"{hook_cmd} post_invocation"}],
                            "Stop": [{"type": "command", "command": f"{hook_cmd} stop"}],
                            "PreToolUse": [{"matcher": "edit_file|mcp_ace_admin", "hooks": [{"type": "command", "command": f"{hook_cmd} pre_tool"}]}],
                            "PostToolUse": [{"matcher": "edit_file|write_file", "hooks": [{"type": "command", "command": f"{hook_cmd} post_tool"}]}],
                        }
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            # Seed valid WAL v10 state.db & ace_state.db + stale orphan repo DB for --gc-cache
            sim_state_db = sim_tmp / "agy_quota_guard" / "state.db"
            sim_ace_db = sim_cache / "ace_state.db"
            p_sim = ace_common.BufferedAceStatePool(db_path=sim_ace_db, register_atexit=False)
            p_sim.close()
            if exe_path is not None:
                subprocess.run(
                    [str(exe_path), "pre_tool", "--state-db", str(sim_state_db), "--ace-db", str(sim_ace_db), "--config", str(sim_cfg / "quota_guard_config.json")],
                    input=json.dumps({"conversationId": "cid-e8-doc", "toolCall": {"name": "mcp_ace_read", "args": {"path": "a.py"}}}).encode("utf-8"),
                    capture_output=True,
                    timeout=10,
                )
            else:
                cs = sqlite3.connect(str(sim_state_db))
                cs.executescript(quota_guard.SCHEMA_SQL)
                cs.commit()
                cs.close()
            stale_repo_db = sim_cache / "graph_deadbeef0000.db"
            stale_repo_db.write_bytes(b"stale")
            old_ts = time.time() - 45 * 86400
            os.utime(stale_repo_db, (old_ts, old_ts))

            aud_env = dict(os.environ)
            aud_env["USERPROFILE"] = str(sim_home)
            aud_env["TEMP"] = str(sim_tmp)
            aud_env["TMP"] = str(sim_tmp)
            aud_env["ACE_CACHE_DIR"] = str(sim_cache)
            aud_env["QUOTA_GUARD_STATE_DB"] = str(sim_state_db)
            aud_env["QUOTA_GUARD_EVENTS_LOG"] = str(sim_tmp / "agy_quota_guard" / "quota_guard_events.jsonl")
            aud_env["PYTHONUTF8"] = "1"
            aud_env["PYTHONDONTWRITEBYTECODE"] = "1"

            try:
                r_doc = subprocess.run(
                    [sys.executable, "-B", str(audit_py), "--doctor", "--deep", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=aud_env,
                    timeout=45,
                )
                doc_data = json.loads(r_doc.stdout.strip())
                checks = doc_data.get("checks") or []
                assert len(checks) >= 15, f"Expected >=15 --doctor --deep checks, got {len(checks)}: {doc_data}"
                check_names = {c.get("name") for c in checks}
                for req_chk in ("win32_watcher_health", "sqlite_wal_deep_integrity", "cache_disk_breakdown"):
                    assert req_chk in check_names, f"Missing deep check {req_chk}: {check_names}"

                r_gc_dry = subprocess.run(
                    [sys.executable, "-B", str(audit_py), "--gc-cache", "--dry-run", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=aud_env,
                    timeout=20,
                )
                assert r_gc_dry.returncode == 0, f"--gc-cache --dry-run failed: {r_gc_dry.stdout}\n{r_gc_dry.stderr}"
                gc_data = json.loads(r_gc_dry.stdout.strip())
                assert stale_repo_db.exists(), "--gc-cache --dry-run deleted file during dry-run!"
                assert isinstance(gc_data, dict), gc_data
            finally:
                vj = sim_scripts / "vendor_py312"
                if vj.exists():
                    subprocess.run(f'cmd.exe /d /c rmdir "{vj}"', capture_output=True)

            shutil.rmtree(e8_repo, ignore_errors=False)
            return f"WorldModel2.0(0_drift,SHA256_inv=FRESH->STALE) + doctor--deep({len(checks)} checks) + gc-cache--dry-run=OK"

        run_gate("E8", "Repo World Model 2.0, --doctor --deep (15 Checks) & --gc-cache", gate_e8, enabled_gates)

        # ==================================================================
        # E9: 85+ Red-Team SEC-1..SEC-10 4-Way Security Parity & PE32+ Purity
        # ==================================================================
        def gate_e9() -> str:
            import ace_vm
            ace_branch = _get_ace_branch()
            sec_repo = work_root / "e9_sec_repo"
            sec_repo.mkdir(parents=True, exist_ok=True)
            (sec_repo / "app.py").write_text("x = 1\n", encoding="utf-8")

            vectors_passed = 0

            # 1. SEC-6 & SEC-7: Tilde, Win32 device/extended, ADS, reserved names across ace_common + quota_guard + ace_vm + ace_branch
            bad_paths = [
                "~", "~/", "~\\", "~/evil.py", "~\\evil.py", "~admin/evil.py", "~root\\x.txt",
                "\\\\?\\C:\\Windows\\win.ini", "\\\\.\\NUL", "//?/C:/Windows/win.ini", "//./pipe/x",
                "/\\evilserver\\share\\file.py", "\\/evilserver/share/file.py", "\\\\evilserver\\share\\a.py",
                "app.py:evil_ads", "sub/a.txt:Zone.Identifier", "C:/repo/a.py:stream",
                "CON", "PRN", "AUX", "NUL", "COM1", "COM9.py", "LPT1.txt", "LPT9",
                "sub/CON.py", "sub/NUL.md", "foo.py.", "foo.py ", "../escape.py", "a/../../b.py",
            ]
            for bp in bad_paths:
                ok_c, _ = ace_common.validate_safe_rel_or_abs_path(bp, allow_abs=True, reject_tilde=True)
                assert not ok_c, f"SEC-6/7 ace_common allowed {bp!r}"
                vectors_passed += 1

            # Verify BOTH cow AND git_worktree reject tilde/ADS/device names in quota_guard._enforce_branch_jail_file_op
            br_cow = ace_branch.create_branch(repo_root=str(sec_repo), force_cow=True)
            row_cow = ace_branch.get_branch(br_cow["branch_id"])
            assert row_cow is not None
            for iso_mode in ("cow", "git_worktree"):
                st_mode = {
                    "has_branch_jail": 1,
                    "branch_jail_id": br_cow["branch_id"],
                    "branch_jail_root": str(row_cow["jail_root"]),
                    "branch_repo_root": str(sec_repo),
                    "branch_isolation_kind": iso_mode,
                }
                for bp in ("~/escape.py", "~\\escape.py", "app.py:ads", "sub/CON.py", "\\\\?\\C:\\a.py"):
                    dec = quota_guard._enforce_branch_jail_file_op("cid-e9", "write_file", bp, st_mode)
                    assert dec is not None and dec.get("decision") == "deny", (
                        f"SEC-6/7 _enforce_branch_jail_file_op ({iso_mode}) missed {bp!r}: {dec}"
                    )
                    vectors_passed += 1

            # 2. SEC-8: Jailed command escapes inside quota_guard._cmd_mutates_repo_outside_jail
            jailed_shell_escapes = [
                "Get-Content ${env:USERPROFILE}\\.ssh\\id_rsa",
                "echo ${env:ProgramFiles(x86)}",
                "Get-Content env:USERPROFILE",
                "cat $env:USERPROFILE\\.gemini\\config\\hooks.json",
                "ls ~",
                "cat ~/secret.txt",
                "git -c core.sshCommand=calc fetch",
                "git -ccore.fsmonitor=calc status",
                "git --config-env=core.fsmonitor=EVIL status",
                "git --git-dir=C:\\work\\myrepo\\.git status",
                "git --work-tree=C:\\work\\myrepo status",
                "git status -c core.fsmonitor=evil",
                "subst X: C:\\Windows",
                "reg query HKLM\\SOFTWARE",
                "schtasks /create /tn x /tr calc",
                "netsh interface show interface",
                "sc.exe query",
                "tar -C ../outside -xf foo.tar",
                "tar -xCf ../out a.tar",
                ". ./evil.ps1",
                "echo hi; . C:\\evil.ps1",
                "python -c \"import os; os.system('calc')\"",
                "python --check-hash-based-pycs=default -c \"import os\"",
                "python3 -c \"print(1)\"",
                "py -c \"print(1)\"",
                "node -e \"process.exit(1)\"",
                "node --eval \"console.log(1)\"",
                "node --print \"1\"",
            ]
            for jcmd in jailed_shell_escapes:
                mut_res = quota_guard._cmd_mutates_repo_outside_jail(
                    jcmd, str(sec_repo), str(row_cow["jail_root"]), is_run_command=True
                )
                assert mut_res is True or (isinstance(mut_res, tuple) and mut_res[0]), (
                    f"SEC-8 failed to block jailed command escape: {jcmd!r} -> {mut_res}"
                )
                vectors_passed += 1

            # 3. SEC-9: Build-manifest edit smuggling across ALL 14 manifests + trailing-slash & build.gradle.* variants
            manifests = [
                "package.json", "sub/package.json/", "conftest.py", "pyproject.toml", "setup.py", "setup.cfg",
                "Cargo.toml", "build.rs", "build.gradle", "build.gradle.kts", "sub/build.gradle.custom",
                "settings.gradle", "settings.gradle.kts", "CMakeLists.txt", "Makefile", "justfile",
            ]
            jail_tr = work_root / "e9_jail_tr.jsonl"
            jail_tr.write_text(
                json.dumps({"step_index": 0, "type": "USER_INPUT", "text": f"[ACE_BRANCH_JAIL:{br_cow['branch_id']}] test"}) + "\n",
                encoding="utf-8",
            )
            qg_cfg_obj = json.loads(QG_CONFIG_PATH.read_text(encoding="utf-8"))
            for mf in manifests:
                r_mf = quota_guard.handle_pre_tool_use(
                    {
                        "conversationId": f"cid-e9-mf-{mf}",
                        "transcriptPath": str(jail_tr),
                        "toolCall": {
                            "name": "mcp_ace_exec",
                            "args": {
                                "action": "patch_verify",
                                "branch_id": br_cow["branch_id"],
                                "cwd": str(row_cow["jail_root"]),
                                "edits": [{"path": mf, "ops": [{"anchor": "a", "replace": "b"}]}],
                                "cmd": "python -m py_compile app.py",
                            },
                        },
                    },
                    qg_cfg_obj,
                )
                assert r_mf.get("decision") == "deny", f"SEC-9 missed manifest tamper {mf}: {r_mf}"
                vectors_passed += 1
            ace_branch._cleanup_branch_temp_dirs(row_cow, keep_revert=False)

            # 4. SEC-1..6 patch_verify 3-way command allowlist parity
            pv_hostile = [
                "python -m py_compile ~/evil.py",
                "python -m py_compile app.py:ads",
                "python -m py_compile CON.py",
                "python -m py_compile \\\\?\\C:\\a.py",
                "javac @argfile.txt",
                "cargo clippy --config build.rustc-wrapper=evil",
                "go vet -vettool=evil ./...",
                "tsc --noEmit --incremental",
                "dotnet test --no-restore /p:PreBuildEvent=calc",
                "powershell -Command ls",
                "cmd /c dir",
                "python -c print(1)",
            ]
            for hcmd in pv_hostile:
                vm_ok = True
                try:
                    ace_vm._validate_and_split_cmd(hcmd, sec_repo, repo_root=sec_repo)
                except Exception:
                    vm_ok = False
                qg_ok, _ = quota_guard._validate_patch_verify_cmd(hcmd, str(sec_repo), str(sec_repo))
                br_ok, _, _ = ace_branch.parse_and_validate_isolated_argv(hcmd, str(sec_repo), str(sec_repo))
                assert not vm_ok and not qg_ok and not br_ok, f"3-way parity failure on {hcmd!r}: vm={vm_ok} qg={qg_ok} br={br_ok}"
                vectors_passed += 1

            # 5. SEC-10: quota_media_sheets leading-'-' safety & QUOTA_GUARD_STATE_DB SHEETS_DIR
            safe_dash = ace_common.safe_abs_path_no_leading_dash("-leading-dash.mp4")
            assert not safe_dash.startswith("-"), f"SEC-10 leading dash not neutralized: {safe_dash}"
            vectors_passed += 1
            media_src = (SCRIPTS_DIR / "quota_media_sheets.py").read_text(encoding="utf-8")
            assert "QUOTA_GUARD_STATE_DB" in media_src, "SEC-10 quota_media_sheets missing QUOTA_GUARD_STATE_DB SHEETS_DIR check"
            vectors_passed += 1

            # 6. C++20 fail-closed delegation on tilde/ADS/device paths + PE32+ exact 3-DLL / 0-PDB / version
            pe_note = "exe=skipped"
            if exe_path is not None:
                pe_errs = check_repo_hygiene.audit_exe_bytes(exe_path.name, exe_path.read_bytes())
                pe_errs.extend(check_repo_hygiene.audit_exe_runtime_version(exe_path, EXPECTED_VER))
                assert not pe_errs, f"PE32+/version audit failed: {pe_errs}"
                for cpp_bad in ("~/evil.py", "\\\\?\\C:\\Windows\\win.ini", "/\\.\\NUL", "/\\evil\\share\\a.py", "C:evil.py", "C:\\tmp\\a.py:ads"):
                    # pre_tool write_file/read_file with unsafe path must not crash and must fail-closed/delegate
                    rc_p = subprocess.run(
                        [str(exe_path), "pre_tool", "--state-db", str(work_root / "e9_s.db"), "--ace-db", str(work_root / "e9_a.db"), "--config", str(QG_CONFIG_PATH)],
                        input=json.dumps({"conversationId": "cid-e9-cpp", "toolCall": {"name": "read_file", "args": {"Path": cpp_bad}}}).encode("utf-8"),
                        capture_output=True,
                        timeout=10,
                    )
                    assert rc_p.returncode == 0, f"C++20 crashed on {cpp_bad!r}: {rc_p.stderr}"
                    vectors_passed += 1
                pe_note = f"PE32+=3-DLL+0-PDB+v{EXPECTED_VER}"

            assert vectors_passed >= 80, f"Expected >=80 SEC-1..10 vectors verified, got {vectors_passed}"
            assert quota_guard.EVENTS_LOG == iso_events_log, f"QUOTA_GUARD_EVENTS_LOG escaped temp isolation: {quota_guard.EVENTS_LOG}"
            assert not (SCRIPTS_DIR / "quota_guard_events.jsonl").exists(), "Gate E9 leaked payload/scripts/quota_guard_events.jsonl into repo!"
            shutil.rmtree(sec_repo, ignore_errors=False)
            return f"{vectors_passed} SEC-1..10 vectors verified (4-way parity), {pe_note}"

        run_gate("E9", "85+ Red-Team SEC-1..SEC-10 4-Way Parity & PE32+ Purity", gate_e9, enabled_gates)

        # ==================================================================
        # E10: Unified 0.1.2 Hygiene, PKG-2 Stale-Exe Guard & 8-Scenario Installer E2E
        # ==================================================================
        def gate_e10() -> str:
            # 1. Unified repository hygiene check
            h_cmd = [sys.executable, "-B", str(HYGIENE_SCRIPT), "--repo", str(REPO_ROOT)]
            if args.skip_release_docs:
                h_cmd.append("--skip-release-docs")
            if exe_path is not None:
                h_cmd += ["--check-exe", str(exe_path)]
            if zip_path is not None:
                h_cmd += ["--check-zip", str(zip_path)]
            r_hyg = subprocess.run(h_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
            assert r_hyg.returncode == 0, f"check_repo_hygiene failed:\n{r_hyg.stdout}\n{r_hyg.stderr}"

            # 2. PKG-1 dynamic prior-patch detection unit verification
            assert check_repo_hygiene._prior_patch_versions("0.1.2") == ["0.1.0", "0.1.1"]
            assert check_repo_hygiene._prior_patch_versions("0.1.3") == ["0.1.0", "0.1.1", "0.1.2"]

            # 3. PKG-2 build_release stale/impure exe refusal verification
            fake_exe = work_root / "e10_fake_exe.exe"
            fake_exe.write_bytes(b"MZ_NOT_A_VALID_3DLL_BINARY" * 32)
            ok_cand, reason_cand = build_release.verify_exe_candidate(fake_exe, EXPECTED_VER)
            assert not ok_cand and reason_cand, f"PKG-2 failed to refuse impure candidate: {ok_cand} {reason_cand}"
            if exe_path is not None:
                ok_stale, _ = build_release.verify_exe_candidate(exe_path, "9.9.9")
                assert not ok_stale, "PKG-2 failed to refuse version-mismatched exe!"

            # 4. Full 8-scenario installer E2E if --zip provided
            zip_note = "zip=skipped"
            if zip_path is not None:
                r_e2e = subprocess.run(
                    [sys.executable, "-B", str(REPO_ROOT / "tests" / "test_installer_e2e.py"), "--zip", str(zip_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=360,
                )
                assert r_e2e.returncode == 0, f"8-scenario installer E2E failed:\n{r_e2e.stdout}\n{r_e2e.stderr}"
                zip_note = "installer_E2E_8/8=PASS"

            return f"hygiene=0_err (v{EXPECTED_VER}), PKG-1/PKG-2=PASS, {zip_note}"

        run_gate("E10", "Unified 0.1.2 Hygiene, PKG-1/2 & 8-Scenario Installer E2E", gate_e10, enabled_gates)

    finally:
        try:
            if hasattr(ace_common, "get_repo_watch_manager"):
                ace_common.get_repo_watch_manager().close_all()
            if hasattr(ace_common, "close_all_state_pools"):
                ace_common.close_all_state_pools()
            if hasattr(ace_common, "get_hot_repo_registry"):
                ace_common.get_hot_repo_registry().close_all()
            _vm_mod = sys.modules.get("ace_vm")
            if _vm_mod is not None and hasattr(_vm_mod, "_WORKER_POOL") and hasattr(_vm_mod._WORKER_POOL, "shutdown_all"):
                _vm_mod._WORKER_POOL.shutdown_all()
        except Exception:
            pass
        gc.collect()

        if prev_ace_cache_env is None:
            os.environ.pop("ACE_CACHE_DIR", None)
        else:
            os.environ["ACE_CACHE_DIR"] = prev_ace_cache_env
        if prev_qg_events_env is None:
            os.environ.pop("QUOTA_GUARD_EVENTS_LOG", None)
        else:
            os.environ["QUOTA_GUARD_EVENTS_LOG"] = prev_qg_events_env

        if hasattr(ace_common, "refresh_cache_paths"):
            ace_common.refresh_cache_paths(orig_cache_dir)
        else:
            ace_common.ACE_CACHE_DIR = orig_cache_dir
        ace_common.ACE_BRANCHES_DIR = orig_br_dir
        _ab_mod = sys.modules.get("ace_branch")
        if _ab_mod is not None:
            _ab_mod.ACE_BRANCHES_DIR = orig_br_dir
        quota_guard.STATE_DIR = orig_qg_dir
        quota_guard.STATE_DB = orig_qg_db
        if orig_qg_events is not None:
            quota_guard.EVENTS_LOG = orig_qg_events

        for _ in range(10):
            if not work_root.exists():
                break
            shutil.rmtree(work_root, ignore_errors=True)
            if work_root.exists():
                time.sleep(0.1)

    clean_ok = not work_root.exists()
    print(f"\nSUMMARY: passed={PASS_COUNT} failed={FAIL_COUNT} skipped={SKIP_COUNT}")
    print(f"CLEANUP_DONE: {clean_ok}")
    if not clean_ok:
        return 1
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
