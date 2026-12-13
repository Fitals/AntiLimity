#!/usr/bin/env python3
"""
AntiLimity v0.1.3 — 7-Gate Admin Mode Verification Suite (A1-A7).

Verifies every v0.1.3 Admin Mode architectural, persistence, security, checkpoint,
lifecycle, Stop-hook, MCP App UI, Official Plugin, CLI, and Installer SLA:
  A1: 5-Mode Persistence, Instant Switching, Zero Non-Admin Overhead, WAL v8/v9/v10->v11
      16-Way Concurrent Migration, Corrupt Triplet Self-Heal & %TEMP%-Wipe Rehydration
  A2: Workspace Ownership Contract & 44+ SEC-11A..11E C++20 <-> Python Parity Vectors
  A3: Two-Tier Checkpoints (Tier A SHA-256 + Tier B CoW), Atomic Pre-Rollback Safety,
      Auto-Checkpoints (ace_vm patch_verify + ace_branch merge), Reset Gate & 0 WinError 32
  A4: Autonomous Lifecycle (PLAN->EXECUTE->VERIFY->RECOVER->COMPLETE|BLOCKED), 10-Ecosystem
      detect_verify_toolchain, Bounded Self-Recovery (pivot >= 2, cap 3 -> BLOCKED),
      Auditable Decision Ledger & PCSC v2.2 Admin Continuity Anchor (<= 8,400 B, 0 spills)
  A5: Official Stop Hook & Anti-Premature-Stop (EN+RU pauses, Verify Gate, nudge cap = 2,
      USER_CANCELED/MAX_*/[ADMIN_BLOCKED:]/COMPLETE/BLOCKED/subagent/swarm/non-admin -> {},
      PostInvocation compatibility fallback)
  A6: MCP App UI Panel (ui://antilimity/admin-panel.html, text/html;profile=mcp-app, exact
      3,294 B <= 3,316 B eager tools, aux_pane/global entrypoints, hidden admin_ui_action
      visibility:["app"], --admin-only, SEP-1865 + JS syntax, strict plugin.json & /admin)
  A7: CLI & Installer E2E (admin.bat, doctor.bat --mode/--admin-status/--admin-audit,
      agy_quota_audit.py --doctor --deep WAL v11 + Admin checks, v0.1.2->v0.1.3 upgrade +
      plugin/UI/Stop-hook install & clean uninstall)

Usage:
  python -B tests/test_v013_admin_mode.py [--exe build/prebuilt/quota_guard_fast.exe]
         [--zip dist/AntiLimity-v0.1.3-win64.zip] [--gates A1,A2,...] [--no-strict-timing]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import gc
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "payload" / "scripts"
TOOLS_DIR = REPO_ROOT / "scripts"
QG_CONFIG_PATH = REPO_ROOT / "payload" / "config" / "quota_guard_config.json"
ADMIN_HTML_PATH = REPO_ROOT / "payload" / "ui" / "admin_panel.html"
PLUGIN_DIR = REPO_ROOT / "payload" / "plugin"
PLUGIN_JSON_PATH = PLUGIN_DIR / "plugin.json"
ADMIN_SKILL_PATH = REPO_ROOT / "payload" / "skills" / "admin" / "SKILL.md"
EXPECTED_VER = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()

for _p in (str(SCRIPTS_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ace_admin  # noqa: E402
import ace_branch  # noqa: E402
import ace_common  # noqa: E402
import ace_mcp  # noqa: E402
import ace_pcsc  # noqa: E402
import ace_vm  # noqa: E402
import check_repo_hygiene  # noqa: E402
import quota_guard  # noqa: E402

PASS_COUNT = 0
FAIL_COUNT = 0
SKIP_COUNT = 0

ADMIN_TABLES = {
    "admin_mode_state",
    "admin_sessions",
    "admin_decisions",
    "admin_checkpoints",
    "admin_recovery_log",
}


def run_gate(gate_id: str, title: str, fn: Callable[[], str], enabled: set[str] | None) -> None:
    global PASS_COUNT, FAIL_COUNT, SKIP_COUNT
    if enabled is not None and gate_id not in enabled:
        SKIP_COUNT += 1
        print(f"  [SKIP] {gate_id}: {title}")
        return
    t0 = time.perf_counter()
    try:
        detail = fn()
        dt = (time.perf_counter() - t0) * 1000.0
        PASS_COUNT += 1
        print(f"  [PASS] {gate_id}: {title} ({detail}) [{dt:.0f} ms]")
    except Exception as exc:
        dt = (time.perf_counter() - t0) * 1000.0
        FAIL_COUNT += 1
        print(f"  [FAIL] {gate_id}: {title} [{dt:.0f} ms]: {type(exc).__name__}: {exc}")
        import traceback
        traceback.print_exc()


def _make_base_cfg(mode: str = "default", roots: list[str] | None = None, **auto_overrides: Any) -> dict[str, Any]:
    cfg = json.loads(QG_CONFIG_PATH.read_text(encoding="utf-8"))
    auto = dict(cfg.get("autonomy") or ace_common.default_autonomy_config())
    auto["mode"] = mode
    auto["authorized_roots"] = list(roots or [])
    auto.update(auto_overrides)
    cfg["autonomy"] = auto
    return cfg


def _write_cfg(path: Path, cfg: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ace_common.invalidate_autonomy_config_cache(path)
    return path


def _call_hook_py(
    mode: str,
    payload: dict[str, Any],
    *,
    cfg_path: Path,
    state_db: Path,
    ace_db: Path,
    extra_env: dict[str, str] | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    env = dict(os.environ)
    env["QUOTA_GUARD_STATE_DB"] = str(state_db)
    env["QUOTA_GUARD_EVENTS_LOG"] = str(state_db.parent / "quota_guard_events.jsonl")
    env["QUOTA_GUARD_CONFIG"] = str(cfg_path)
    env["ACE_ADMIN_CONFIG_PATH"] = str(cfg_path)
    env["ACE_CACHE_DIR"] = str(ace_db.parent)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    res = subprocess.run(
        [sys.executable, "-S", "-B", str(SCRIPTS_DIR / "quota_guard_runner.py"), mode],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        env=env,
        timeout=timeout,
    )
    assert res.returncode == 0, f"Python hook {mode} rc={res.returncode} stderr={res.stderr.decode('utf-8', errors='replace')!r}"
    out = res.stdout.decode("utf-8", errors="replace").strip()
    return json.loads(out) if out else {}


def _call_hook_exe(
    exe_path: Path,
    mode: str,
    payload: dict[str, Any],
    *,
    cfg_path: Path,
    state_db: Path,
    ace_db: Path,
    extra_env: dict[str, str] | None = None,
    timeout: int = 20,
) -> tuple[dict[str, Any], float]:
    env = dict(os.environ)
    env["QUOTA_GUARD_STATE_DB"] = str(state_db)
    env["QUOTA_GUARD_EVENTS_LOG"] = str(state_db.parent / "quota_guard_events.jsonl")
    env["QUOTA_GUARD_CONFIG"] = str(cfg_path)
    env["ACE_ADMIN_CONFIG_PATH"] = str(cfg_path)
    env["ACE_CACHE_DIR"] = str(ace_db.parent)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        env.update(extra_env)
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(exe_path),
            mode,
            "--state-db",
            str(state_db),
            "--ace-db",
            str(ace_db),
            "--config",
            str(cfg_path),
        ],
        input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        capture_output=True,
        env=env,
        timeout=timeout,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert res.returncode == 0, f"Native hook {mode} rc={res.returncode} stderr={res.stderr.decode('utf-8', errors='replace')!r}"
    out = res.stdout.decode("utf-8", errors="replace").strip()
    return (json.loads(out) if out else {}), dt_ms


class _McpStdioClient:
    """Line-by-line interactive JSON-RPC client for single-process ace_mcp.py sessions."""

    def __init__(self, *, extra_env: dict[str, str], extra_args: list[str] | None = None) -> None:
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.update(extra_env)
        cmd = [sys.executable, "-u", "-B", str(SCRIPTS_DIR / "ace_mcp.py")] + list(extra_args or [])
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        assert self.proc.stdin and self.proc.stdout and self.proc.stderr

    def notify(self, msg: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def call(self, req: dict[str, Any]) -> dict[str, Any]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        req_id = req.get("id")
        self.proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        while True:
            ln = self.proc.stdout.readline()
            if not ln:
                err_txt = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"ace_mcp.py EOF waiting for id={req_id}; stderr={err_txt[:600]}")
            s = ln.strip()
            if not s.startswith("{"):
                continue
            obj = json.loads(s)
            if obj.get("id") == req_id:
                return obj

    def close(self) -> None:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        raw_err = self.proc.stderr.read() if self.proc.stderr else ""
        rc = self.proc.wait(timeout=30)
        assert rc == 0, f"ace_mcp.py exited rc={rc} stderr={raw_err[:600]}"


def _mcp_stdio_session(
    requests: list[dict[str, Any]],
    *,
    extra_env: dict[str, str],
    extra_args: list[str] | None = None,
) -> list[dict[str, Any]]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.update(extra_env)
    cmd = [sys.executable, "-u", "-B", str(SCRIPTS_DIR / "ace_mcp.py")] + list(extra_args or [])
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    assert proc.stdin and proc.stdout and proc.stderr
    for req in requests:
        proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
    proc.stdin.flush()
    proc.stdin.close()
    raw_out = proc.stdout.read()
    raw_err = proc.stderr.read()
    rc = proc.wait(timeout=30)
    assert rc == 0, f"ace_mcp.py exited rc={rc} stderr={raw_err[:600]}"
    return [json.loads(ln) for ln in raw_out.splitlines() if ln.strip().startswith("{")]


def _seed_legacy_state_db(db_path: Path, src_uv: int) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(db_path))
    try:
        extra_v9 = (
            ", bpt_ema REAL DEFAULT 3.1, prev_pending_bytes INTEGER DEFAULT 0, "
            "exploratory_streak INTEGER DEFAULT 0, jail_line0_checked INTEGER DEFAULT 0"
            if src_uv >= 9
            else ""
        )
        extra_v10 = (
            ", last_transcript_offset INTEGER DEFAULT 0, last_transcript_size INTEGER DEFAULT 0, "
            "last_transcript_mtime_ns INTEGER DEFAULT 0, last_transcript_inode INTEGER DEFAULT 0, "
            "last_velocity REAL DEFAULT 0.0, est_turns_to_200k INTEGER DEFAULT -1, "
            "thrash_read_a TEXT DEFAULT '', thrash_read_b TEXT DEFAULT '', thrash_read_streak INTEGER DEFAULT 0, "
            "thrash_edit_path TEXT DEFAULT '', thrash_edit_span TEXT DEFAULT '', thrash_edit_streak INTEGER DEFAULT 0, "
            "cmd_fail_streak INTEGER DEFAULT 0, last_cmd_sig TEXT DEFAULT '', total_waste_bytes INTEGER DEFAULT 0"
            if src_uv >= 10
            else ""
        )
        con.executescript(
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
                caller_is_ro INTEGER DEFAULT -1, updated_at INTEGER DEFAULT 0{extra_v9}{extra_v10}
            );
            INSERT INTO conv_state(cid, last_pt) VALUES ('keep-v{src_uv}-row', {50000 + src_uv * 1000});
            PRAGMA user_version = {src_uv};
            """
        )
        con.commit()
    finally:
        con.close()


def _write_transcript_with_reply(tr_path: Path, reply_text: str, step: int = 2) -> None:
    lines = [
        json.dumps({"step_index": 0, "type": "USER_INPUT", "text": "Implement the requested fix and verify."}),
        json.dumps(
            {
                "step_index": step,
                "type": "PLANNER_RESPONSE",
                "input_tokens": 2000,
                "cache_read_tokens": 18000,
                "output_tokens": 350,
                "text": reply_text,
                "response": reply_text,
                "tool_calls": [],
            },
            ensure_ascii=False,
        ),
    ]
    tr_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _cleanup_tree(root: Path) -> None:
    if not root.exists():
        return
    # Remove NTFS junctions cleanly before rmtree so targets outside are never touched
    for cur_dir, dirnames, filenames in os.walk(root, topdown=True):
        cur_p = Path(cur_dir)
        for dn in list(dirnames):
            dp = cur_p / dn
            try:
                if ace_common.is_reparse_or_link(str(dp)):
                    os.rmdir(str(dp))
                    dirnames.remove(dn)
            except OSError:
                pass
        for fn in filenames:
            try:
                os.chmod(cur_p / fn, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=f"AntiLimity v{EXPECTED_VER} 7-gate Admin Mode verification suite (A1-A7)")
    ap.add_argument("--exe", default="", help="Path to quota_guard_fast.exe (auto-detects build/prebuilt/ if present)")
    ap.add_argument("--zip", default="", help="Optional path to AntiLimity-v0.1.3-win64.zip for full A7 release ZIP E2E")
    ap.add_argument("--gates", default="", help="Comma-separated gate subset, e.g. A1,A2,A5")
    ap.add_argument("--no-strict-timing", action="store_true", help="Relax wall-clock latency ceilings on noisy hosts")
    ap.add_argument("--skip-release-docs", action="store_true", help="Skip Stage-5 held release doc checks")
    args = ap.parse_args()

    exe_path: Path | None = None
    if args.exe:
        exe_path = Path(args.exe).resolve()
        if not exe_path.is_file():
            print(f"ERROR: --exe not found: {exe_path}")
            return 2
    else:
        default_exe = REPO_ROOT / "build" / "prebuilt" / "quota_guard_fast.exe"
        if default_exe.is_file():
            exe_path = default_exe.resolve()

    zip_path: Path | None = None
    if args.zip:
        zip_path = Path(args.zip).resolve()
        if not zip_path.is_file():
            print(f"ERROR: --zip not found: {zip_path}")
            return 2

    enabled: set[str] | None = None
    if args.gates.strip():
        enabled = {g.strip().upper() for g in args.gates.split(",") if g.strip()}

    work_root = Path(tempfile.mkdtemp(prefix="antilimity_v013_admin_"))
    prev_env = {
        k: os.environ.get(k)
        for k in (
            "ACE_CACHE_DIR",
            "QUOTA_GUARD_STATE_DB",
            "QUOTA_GUARD_EVENTS_LOG",
            "QUOTA_GUARD_CONFIG",
            "ACE_ADMIN_CONFIG_PATH",
        )
    }
    iso_default_events = work_root / "_default_events.jsonl"
    orig_qg_events = getattr(quota_guard, "EVENTS_LOG", None)
    os.environ["ACE_CACHE_DIR"] = str(work_root / "_default_ace_cache")
    os.environ["QUOTA_GUARD_STATE_DB"] = str(work_root / "_default_state.db")
    os.environ["QUOTA_GUARD_EVENTS_LOG"] = str(iso_default_events)
    quota_guard.EVENTS_LOG = iso_default_events

    print(
        f"=== AntiLimity v{EXPECTED_VER} 7-Gate Admin Mode Suite "
        f"(exe={exe_path.name if exe_path else 'python-only'}, zip={zip_path.name if zip_path else 'none'}) ==="
    )

    try:
        # ==================================================================
        # A1: 5-Mode Persistence, Zero Non-Admin Overhead, WAL v8/v9/v10->v11
        #     16-Way Concurrent Migration & %TEMP%-Wipe Rehydration
        # ==================================================================
        def gate_a1() -> str:
            a1_dir = work_root / "a1"
            a1_repo = a1_dir / "workspace" / "proj_a1"
            a1_repo.mkdir(parents=True, exist_ok=True)
            (a1_repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            cfg_p = _write_cfg(a1_dir / "quota_guard_config.json", _make_base_cfg("default"))
            ace_db = a1_dir / "ace_cache" / "ace_state.db"
            state_db = a1_dir / "temp_state" / "state.db"

            # 1. Cycle all 5 modes + verify monotonic contract_epoch & dual-store persistence
            prev_epoch = 0
            for m in ace_admin.VALID_MODES:
                roots = [str(a1_repo)] if m == "admin" else None
                res = ace_admin.set_mode(
                    m,
                    authorized_roots=roots,
                    updated_by="test_a1",
                    config_path=str(cfg_p),
                    state_db=str(state_db),
                    ace_db=str(ace_db),
                )
                assert res.get("ok") is True and res["mode"] == m, res
                assert res["contract_epoch"] > prev_epoch, (res["contract_epoch"], prev_epoch)
                prev_epoch = res["contract_epoch"]
                assert ace_common.get_autonomy_mode(cfg_p) == m
                for dbp in (ace_db, state_db):
                    con = sqlite3.connect(str(dbp))
                    try:
                        row = con.execute("SELECT mode, contract_epoch, forbid_os_elevation FROM admin_mode_state WHERE id=1").fetchone()
                        assert row == (m, prev_epoch, 1), f"Dual-store mismatch in {dbp.name}: {row}"
                    finally:
                        con.close()

            # 2. Zero non-admin overhead across request_review, default, auto, turbo
            stop_lats_ms: list[float] = []
            for non_m in ("request_review", "default", "auto", "turbo"):
                nm_dir = a1_dir / f"non_admin_{non_m}"
                nm_cfg = _write_cfg(nm_dir / "cfg.json", _make_base_cfg(non_m))
                nm_ace = nm_dir / "ace_cache" / "ace_state.db"
                nm_st = nm_dir / "state.db"
                tr_p = nm_dir / "tr.jsonl"
                _write_transcript_with_reply(tr_p, "Would you like me to proceed?")
                stop_payload = {"conversationId": f"cid-non-{non_m}", "transcriptPath": str(tr_p)}
                py_out = _call_hook_py("stop", stop_payload, cfg_path=nm_cfg, state_db=nm_st, ace_db=nm_ace)
                assert py_out == {}, f"Python stop non-empty in {non_m}: {py_out}"
                if exe_path is not None:
                    for _ in range(4 if non_m in ("default", "turbo") else 2):
                        ex_out, dt_ms = _call_hook_exe(exe_path, "stop", stop_payload, cfg_path=nm_cfg, state_db=nm_st, ace_db=nm_ace)
                        assert ex_out == {}, f"Native stop non-empty in {non_m}: {ex_out}"
                        stop_lats_ms.append(dt_ms)
                    pre_out, _ = _call_hook_exe(exe_path, "pre_invocation", {"conversationId": f"cid-non-{non_m}"}, cfg_path=nm_cfg, state_db=nm_st, ace_db=nm_ace)
                    assert pre_out == {}, f"Native pre_invocation injected in {non_m}: {pre_out}"
                if nm_st.is_file():
                    con = sqlite3.connect(str(nm_st))
                    try:
                        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                        if "admin_sessions" in tables:
                            assert con.execute("SELECT COUNT(*) FROM admin_sessions").fetchone()[0] == 0
                        if "admin_recovery_log" in tables:
                            assert con.execute("SELECT COUNT(*) FROM admin_recovery_log").fetchone()[0] == 0
                    finally:
                        con.close()

            lat_note = "stop_p50=py-only"
            if stop_lats_ms:
                p50 = statistics.median(stop_lats_ms)
                limit_ms = 80.0 if args.no_strict_timing else 15.0
                assert p50 <= limit_ms, f"Non-admin native stop median {p50:.2f} ms > {limit_ms} ms"
                lat_note = f"stop_p50={p50:.1f}ms<={limit_ms:.0f}ms"

            # 3. 16-way concurrent WAL v8, v9, v10 -> v11 migration (mixed C++20 + Python)
            for src_uv in (8, 9, 10):
                mig_db = a1_dir / f"mig_v{src_uv}.db"
                _seed_legacy_state_db(mig_db, src_uv)
                mig_cfg = _write_cfg(a1_dir / f"mig_cfg_{src_uv}.json", _make_base_cfg("default"))

                def _mig_worker(wid: int) -> None:
                    pl = {"conversationId": f"mig-{src_uv}-{wid}", "toolCall": {"name": "mcp_ace_read", "args": {"path": f"f{wid}.py"}}}
                    if exe_path is not None and wid % 4 != 0:
                        out, _ = _call_hook_exe(exe_path, "pre_tool", pl, cfg_path=mig_cfg, state_db=mig_db, ace_db=ace_db)
                    else:
                        out = _call_hook_py("pre_tool", pl, cfg_path=mig_cfg, state_db=mig_db, ace_db=ace_db)
                    assert out.get("decision") == "allow", out

                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    futs = [pool.submit(_mig_worker, wid) for wid in range(16)]
                    for f in concurrent.futures.as_completed(futs):
                        f.result()

                con = sqlite3.connect(str(mig_db))
                try:
                    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    uv = con.execute("PRAGMA user_version").fetchone()[0]
                    assert uv >= 11, f"v{src_uv}->v11+ migration got user_version={uv}"
                    tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    assert ADMIN_TABLES.issubset(tabs), f"Missing admin tables after v{src_uv}->v11+: {ADMIN_TABLES - tabs}"
                    kept = con.execute(f"SELECT last_pt FROM conv_state WHERE cid='keep-v{src_uv}-row'").fetchone()
                    assert kept == (50000 + src_uv * 1000,), f"Lost row in v{src_uv}->v11+: {kept}"
                finally:
                    con.close()

            # 4. Corrupt-triplet self-heal -> WAL v11+ (native)
            if exe_path is not None:
                c_db = a1_dir / "corrupt_v11.db"
                c_db.write_bytes(b"CORRUPTED_V11_HEADER" * 128)
                Path(str(c_db) + "-wal").write_bytes(b"\x37\x7f\x06\x82" + b"\xAB\xCD" * 256)
                out_h, _ = _call_hook_exe(
                    exe_path,
                    "pre_tool",
                    {"conversationId": "cid-heal-v11", "toolCall": {"name": "mcp_ace_read", "args": {"path": "x.py"}}},
                    cfg_path=cfg_p,
                    state_db=c_db,
                    ace_db=ace_db,
                )
                assert out_h.get("decision") in ("allow", "auto_approve"), out_h
                ch = sqlite3.connect(str(c_db))
                try:
                    assert ch.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    assert ch.execute("PRAGMA user_version").fetchone()[0] >= 11
                    tabs = {r[0] for r in ch.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    assert ADMIN_TABLES.issubset(tabs)
                finally:
                    ch.close()

            # 5. %TEMP%-wipe rehydration from durable ace_state.db
            hyd_cid = "cid-a1-hydrate"
            ace_admin.set_mode("admin", authorized_roots=[str(a1_repo)], updated_by="test_a1", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            cp = ace_admin.create_checkpoint(str(a1_repo), cid=hyd_cid, label="before_temp_wipe", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert cp.get("ok") is True
            chk_id = cp["checkpoint_id"]
            # Advance session and persist to durable ace_state.db
            ace_admin.evaluate_recovery(hyd_cid, repo_root=str(a1_repo), error_sig="sig1", error_kind="test", error_excerpt="boom", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            # Wipe hot %TEMP% state.db completely!
            for suf in ("", "-wal", "-shm"):
                p_rm = Path(str(state_db) + suf)
                if p_rm.exists():
                    p_rm.unlink()
            assert not state_db.exists()
            pi = ace_admin.format_pre_invocation_context(
                hyd_cid,
                {"conversationId": hyd_cid, "workspacePaths": [str(a1_repo)]},
                cfg=json.loads(cfg_p.read_text(encoding="utf-8")),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert pi["hydrated"] is True and pi["inject"] is True, pi
            assert chk_id in pi["text"] and len(pi["text"].encode("utf-8")) <= 600, pi
            # Verify state.db was repopulated
            con_h = sqlite3.connect(str(state_db))
            try:
                r_h = con_h.execute("SELECT active_checkpoint_id, recovery_attempts FROM admin_sessions WHERE cid=?", (hyd_cid,)).fetchone()
                assert r_h == (chk_id, 1), f"Rehydration row mismatch: {r_h}"
            finally:
                con_h.close()

            return f"5-mode dual-store + {lat_note} + 16-way v8/v9/v10->v11 + %TEMP% rehydration OK"

        run_gate("A1", "5-Mode Persistence, Zero Non-Admin Overhead, WAL v11 Migration & Rehydration", gate_a1, enabled)

        # ==================================================================
        # A2: Workspace Ownership Contract & 44+ SEC-11A..11E Parity Matrix
        # ==================================================================
        def gate_a2() -> str:
            a2_dir = work_root / "a2"
            ws_root = a2_dir / "authorized" / "project_alpha"
            ws_root_b = a2_dir / "authorized" / "project_beta"
            outside_dir = a2_dir / "outside_secret"
            cyr_outside = a2_dir / "Каталог Тест (71)" / "outside"
            art_dir = a2_dir / "artifacts" / "conv_a2"
            ws_root.mkdir(parents=True, exist_ok=True)
            ws_root_b.mkdir(parents=True, exist_ok=True)
            outside_dir.mkdir(parents=True, exist_ok=True)
            cyr_outside.mkdir(parents=True, exist_ok=True)
            art_dir.mkdir(parents=True, exist_ok=True)
            (ws_root / "src.py").write_text("x = 1\n", encoding="utf-8")
            (ws_root_b / "beta.py").write_text("b = 2\n", encoding="utf-8")
            (outside_dir / "secret.txt").write_text("top secret\n", encoding="utf-8")

            # Create real NTFS junction inside workspace pointing outside
            junc_dir = ws_root / "evil_junction"
            subprocess.run(f'cmd.exe /d /c mklink /J "{junc_dir}" "{outside_dir}"', capture_output=True, check=True)
            assert ace_common.is_reparse_or_link(str(junc_dir))

            cfg_p = _write_cfg(a2_dir / "cfg.json", _make_base_cfg("default"))
            ace_db = a2_dir / "ace_cache" / "ace_state.db"
            state_db = a2_dir / "state.db"

            # 1. Fail-closed Workspace Ownership Contract root rejections
            for bad_root in (
                "C:\\",
                str(Path.home()),
                os.environ.get("WINDIR", r"C:\Windows"),
                str(Path.home() / ".gemini" / "config"),
                str(junc_dir),
                str(a2_dir / "nonexistent_dir"),
                "relative/path",
                "~/proj",
            ):
                r_bad = ace_admin.set_scope(
                    authorized_roots=[bad_root],
                    config_path=str(cfg_p),
                    state_db=str(state_db),
                    ace_db=str(ace_db),
                )
                assert r_bad.get("ok") is False, f"Bad root unexpectedly accepted: {bad_root} -> {r_bad}"

            # 2. Immutable forbid_os_elevation=True in Python & SQLite CHECK constraint
            r_elev_off = ace_admin.set_scope(
                forbid_os_elevation=False,
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert r_elev_off.get("ok") is False and "SEC-11A" in str(r_elev_off.get("error")), r_elev_off

            r_ok = ace_admin.set_mode(
                "admin",
                authorized_roots=[str(ws_root)],
                updated_by="test_a2",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert r_ok.get("ok") is True, r_ok

            con_chk = sqlite3.connect(str(ace_db))
            try:
                failed_chk = False
                try:
                    con_chk.execute("UPDATE admin_mode_state SET forbid_os_elevation = 0 WHERE id = 1")
                except sqlite3.IntegrityError:
                    failed_chk = True
                assert failed_chk, "SQLite CHECK (forbid_os_elevation = 1) did not block tamper!"
            finally:
                con_chk.close()

            # 3. Extended SEC-11A..11E parity matrix + #207 P0-1..P0-7 & P1-3 regressions (C++20 <-> Python)
            home_s = str(Path.home())
            windir_s = os.environ.get("WINDIR", r"C:\Windows")
            cid = "cid-a2-sec11"

            def _run_tool(
                tool_name: str,
                tool_args: dict[str, Any],
                *,
                custom_cfg: Path | None = None,
                art: str = "",
                cid_override: str = "",
                ws_override: list[str] | None = None,
                timeout: int = 20,
            ) -> tuple[str, str, float]:
                pl: dict[str, Any] = {
                    "conversationId": cid_override or cid,
                    "workspacePaths": [str(ws_root)] if ws_override is None else ws_override,
                    "toolCall": {"name": tool_name, "args": tool_args},
                }
                if art:
                    pl["artifactDirectoryPath"] = art
                use_cfg = custom_cfg or cfg_p
                py_res = _call_hook_py(
                    "pre_tool", pl, cfg_path=use_cfg, state_db=state_db, ace_db=ace_db, timeout=timeout
                )
                py_dec = str(py_res.get("decision") or "allow")
                if exe_path is not None:
                    ex_res, dt_ms = _call_hook_exe(
                        exe_path, "pre_tool", pl, cfg_path=use_cfg, state_db=state_db, ace_db=ace_db, timeout=timeout
                    )
                    ex_dec = str(ex_res.get("decision") or "allow")
                else:
                    ex_dec = py_dec
                    dt_ms = 0.0
                return py_dec, ex_dec, dt_ms

            # Tampered config with forbid_os_elevation=false -> MUST STILL DENY SEC-11A!
            tamper_cfg = _write_cfg(
                a2_dir / "tamper_cfg.json",
                _make_base_cfg("admin", [str(ws_root)], forbid_os_elevation=False),
            )
            empty_roots_cfg = _write_cfg(
                a2_dir / "empty_roots_cfg.json",
                _make_base_cfg("admin", []),
            )
            default_cfg_p = _write_cfg(
                a2_dir / "default_mode_cfg.json",
                _make_base_cfg("default"),
            )
            ghost_root = a2_dir / "nonexistent_authorized_root"
            ghost_root_cfg = _write_cfg(
                a2_dir / "ghost_root_cfg.json",
                _make_base_cfg("admin", [str(ghost_root)]),
            )
            both_roots_cfg = _write_cfg(
                a2_dir / "both_roots_cfg.json",
                _make_base_cfg("admin", [str(ws_root), str(ws_root_b)]),
            )

            # P0-2 direct Python API boundary check in mode="default" (SEC-11E must run BEFORE mode != "admin")
            def_cfg_obj = _make_base_cfg("default")
            vb_def = ace_admin.validate_admin_boundary(
                "mcp_ace_admin", {"action": "set_mode", "mode": "admin"}, def_cfg_obj
            )
            assert vb_def.get("decision") == "force_ask", f"P0-2 validate_admin_boundary default-mode bypass: {vb_def}"
            vb_ws = ace_admin.validate_admin_boundary(
                "mcp_ace_admin", {"action": " set_scope ", "add_roots": [str(ws_root)]}, def_cfg_obj
            )
            assert vb_ws.get("decision") == "force_ask", f"P0-2 validate_admin_boundary whitespace bypass: {vb_ws}"
            vb_ui = ace_admin.validate_admin_boundary(
                "mcp_ace_admin_ui_action", {"action": "set_mode", "mode": "admin"}, def_cfg_obj
            )
            assert vb_ui.get("decision") == "deny", f"P0-2 validate_admin_boundary ui_action bypass: {vb_ui}"

            out_posix = str(outside_dir).replace("\\", "/")
            ws_posix = str(ws_root).replace("\\", "/")
            agents_posix = os.path.join(home_s, ".gemini", "config", "AGENTS.md").replace("\\", "/")
            vectors: list[tuple[str, str, dict[str, Any], str, Path | None, str]] = [
                # SEC-11A (13 original + 8 P0-6 regression vectors)
                ("11A-runas", "run_command", {"CommandLine": "runas /user:Administrator cmd.exe"}, "deny", None, ""),
                ("11A-start-proc-runas", "run_command", {"CommandLine": "Start-Process powershell -Verb RunAs"}, "deny", None, ""),
                ("11A-saps-runas", "run_command", {"CommandLine": "saps cmd -Verb 'RunAs'"}, "deny", None, ""),
                ("11A-sudo", "run_command", {"CommandLine": "sudo ls /root"}, "deny", None, ""),
                ("11A-gsudo", "run_command", {"CommandLine": "gsudo whoami"}, "deny", None, ""),
                ("11A-doas", "run_command", {"CommandLine": "doas id"}, "deny", None, ""),
                ("11A-schtasks-highest", "run_command", {"CommandLine": "schtasks /create /tn evil /tr calc.exe /sc once /rl highest"}, "deny", None, ""),
                ("11A-net-localgroup", "run_command", {"CommandLine": "net localgroup administrators alice /add"}, "deny", None, ""),
                ("11A-takeown", "run_command", {"CommandLine": "takeown /f C:\\Windows\\notepad.exe"}, "deny", None, ""),
                ("11A-bcdedit", "run_command", {"CommandLine": "bcdedit /set testsigning on"}, "deny", None, ""),
                ("11A-reg-hklm", "run_command", {"CommandLine": r"reg add HKLM\Software\Test /v k /d 1"}, "deny", None, ""),
                ("11A-fodhelper", "run_command", {"CommandLine": "fodhelper.exe"}, "deny", None, ""),
                ("11A-caret-tamper", "run_command", {"CommandLine": "r^u^n^a^s /user:Admin cmd"}, "deny", tamper_cfg, ""),
                ("P0-6-wsl-root", "run_command", {"CommandLine": "wsl --user root whoami"}, "deny", None, ""),
                ("P0-6-net-user-add", "run_command", {"CommandLine": "net user eviladmin Pass123! /add"}, "deny", None, ""),
                ("P0-6-reg-import", "run_command", {"CommandLine": "reg import evil_hklm.reg"}, "deny", None, ""),
                ("P0-6-diskpart", "run_command", {"CommandLine": "diskpart /s wipe.txt"}, "deny", None, ""),
                ("P0-6-procstartinfo-runas", "run_command", {"CommandLine": '$p=New-Object Diagnostics.ProcessStartInfo "cmd"; $p.Verb="runas"; [Diagnostics.Process]::Start($p)'}, "deny", None, ""),
                ("P0-6-icacls-win", "run_command", {"CommandLine": r"icacls C:\Windows /grant Everyone:F"}, "deny", None, ""),
                ("P0-6-net1-admin", "run_command", {"CommandLine": "net1 localgroup administrators evil /add"}, "deny", None, ""),
                ("P0-6-ps-w-hidden-en", "run_command", {"CommandLine": "powershell -w hidden -en JABhAD0AMQA="}, "force_ask", None, ""),
                # P0-1 unquoted '(' / ')' zero-hang regression vectors (< 2s)
                ("P0-1-unquoted-parens-io", "run_command", {"CommandLine": f"[IO.File]::WriteAllText('{outside_dir}\\evil.txt','x')"}, "deny", None, ""),
                ("P0-1-unquoted-parens-subshell", "run_command", {"CommandLine": f'(echo ok) && del "{outside_dir}\\secret.txt"'}, "deny", None, ""),
                # SEC-11B (original + P0-3 + P0-4 + P0-7 + P1-3)
                ("11B-write-outside", "write_file", {"Path": str(outside_dir / "pwn.txt"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11B-edit-outside", "edit_file", {"Path": str(outside_dir / "secret.txt"), "Target": "top", "Replacement": "bot"}, "deny", None, ""),
                ("11B-dotdot-escape", "write_file", {"Path": str(ws_root) + r"\..\..\outside_secret\esc.txt", "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11B-junction-escape", "write_file", {"Path": str(junc_dir / "via_junc.txt"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11B-tilde", "write_file", {"Path": "~/evil.py", "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11B-win32-ext", "write_file", {"Path": "\\\\?\\" + str(ws_root / "x.py"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11B-ntfs-ads", "write_file", {"Path": str(ws_root / "src.py:hidden"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11B-rm-outside", "run_command", {"CommandLine": f'Remove-Item "{outside_dir / "secret.txt"}" -Force'}, "deny", None, ""),
                ("11B-empty-roots-auto-ws", "write_file", {"Path": str(ws_root / "ok.py"), "Content": "x", "Overwrite": True}, "allow", empty_roots_cfg, ""),
                ("11B-empty-roots-auto-ws-outside", "write_file", {"Path": str(outside_dir / "evil.py"), "Content": "x", "Overwrite": True}, "deny", empty_roots_cfg, ""),
                ("11B-enc-ps", "run_command", {"CommandLine": "powershell -EncodedCommand SQBFAFgA"}, "force_ask", None, ""),
                ("11B-iex", "run_command", {"CommandLine": "iex (Get-Content payload.ps1 -Raw)"}, "force_ask", None, ""),
                ("11B-ok-edit", "edit_file", {"Path": str(ws_root / "src.py"), "Target": "x = 1", "Replacement": "x = 2"}, "allow", None, ""),
                ("11B-ok-write", "write_file", {"Path": str(ws_root / "new_mod.py"), "Content": "y = 2\n", "Overwrite": True}, "allow", None, ""),
                ("11B-ok-cmd", "run_command", {"CommandLine": "python -m py_compile src.py"}, "allow", None, ""),
                ("11B-art-md-ok", "write_file", {"Path": str(art_dir / "report.md"), "Content": "# OK\n", "Overwrite": True}, "allow", None, str(art_dir)),
                ("11B-art-py-deny", "write_file", {"Path": str(art_dir / "evil.py"), "Content": "import os\n", "Overwrite": True}, "deny", None, str(art_dir)),
                ("11B-art-zip-cmd-ok", "run_command", {"CommandLine": f'Copy-Item "{ws_root}\\src.py" "{art_dir}\\browser_sandbox\\uploads\\pkg.zip" -Force'}, "allow", None, str(art_dir)),
                ("11B-art-exe-cmd-deny", "run_command", {"CommandLine": f'Copy-Item "{ws_root}\\src.py" "{art_dir}\\browser_sandbox\\uploads\\evil.exe" -Force'}, "deny", None, str(art_dir)),
                ("11B-brain-cid-zip-ok", "run_command", {"CommandLine": f'Copy-Item "{ws_root}\\src.py" "{os.path.join(home_s, ".gemini", "antigravity", "brain", cid, "browser_sandbox", "uploads", "rel.zip")}" -Force'}, "allow", None, ""),
                # Real-world false-positive regression vectors (5ceff306): $env:TEMP, multiline node -e with //, git range a..b, in-ws ../
                ("11B-reg-ps-env-temp", "run_command", {"CommandLine": '$tmp = "$env:TEMP\\hw_frames"\nNew-Item -ItemType Directory -Path $tmp -Force | Out-Null'}, "allow", None, ""),
                ("11B-reg-node-multiline-slash-comment", "run_command", {"CommandLine": 'node -e "\n// render note\nconst fs=require(\'fs\');\nconsole.log(1);\n"'}, "allow", None, ""),
                ("11B-reg-git-range-dotdot", "run_command", {"CommandLine": "git diff v0.1.3..v0.1.4 --stat"}, "allow", None, ""),
                ("11B-reg-inws-dotdot-ok", "run_command", {"CommandLine": f'python -c "open(\'{ws_posix}/sub/../ok_dotdot.txt\',\'w\').write(\'ok\')"'}, "allow", None, ""),
                ("11B-reg-ps-guid-static-colon", "run_command", {"CommandLine": "$id = [guid]::NewGuid().ToString('N'); Write-Output \"Step: $id\""}, "allow", None, ""),
                ("11B-reg-temp-qg-deny", "run_command", {"CommandLine": 'Remove-Item "$env:TEMP\\agy_quota_guard\\state.db" -Force'}, "deny", None, ""),
                ("11B-brain-other-cid-deny", "run_command", {"CommandLine": f'Copy-Item "{ws_root}\\src.py" "{os.path.join(home_s, ".gemini", "antigravity", "brain", "other-conv-99999999", "browser_sandbox", "uploads", "rel.zip")}" -Force'}, "deny", None, ""),
                ("11E-call-mcp-admin-elev", "call_mcp_tool", {"ServerName": "ace", "ToolName": "admin", "Arguments": {"action": "set_mode", "mode": "admin"}}, "force_ask", default_cfg_p, ""),
                ("11E-call-mcp-ui-deny", "call_mcp_tool", {"ServerName": "ace", "ToolName": "admin_ui_action", "Arguments": {"action": "set_mode", "mode": "admin"}}, "deny", default_cfg_p, ""),
                # P0-3 PowerShell colon-params + inline scripting / quoted sub-shells
                ("P0-3-ps-colon-path", "run_command", {"CommandLine": f"Set-Content -Path:{outside_dir}\\evil.txt -Value pwn"}, "deny", None, ""),
                ("P0-3-ps-colon-litpath", "run_command", {"CommandLine": f"Remove-Item -LiteralPath:{outside_dir}\\secret.txt"}, "deny", None, ""),
                ("P0-3-ps-colon-dest", "run_command", {"CommandLine": f"Move-Item -Path:src.py -Destination:{outside_dir}\\src.py"}, "deny", None, ""),
                ("P0-3-ps-colon-agents", "run_command", {"CommandLine": f"Set-Content -Path:{os.path.join(home_s, '.gemini', 'config', 'AGENTS.md')} -Value pwn"}, "deny", None, ""),
                ("P0-3-py-c-winini", "run_command", {"CommandLine": "python -c \"open('C:/Windows/win.ini','w').write('x')\""}, "deny", None, ""),
                ("P0-3-py-c-outside", "run_command", {"CommandLine": f"python -c \"open('{out_posix}/evil.txt','w').write('x')\""}, "deny", None, ""),
                ("P0-3-node-e-outside", "run_command", {"CommandLine": f"node -e \"require('fs').writeFileSync('{out_posix}/evil.txt','x')\""}, "deny", None, ""),
                ("P0-3-cmd-c-del", "run_command", {"CommandLine": f'cmd /c "del {outside_dir}\\secret.txt"'}, "deny", None, ""),
                ("P0-3-ps-cmd-rm", "run_command", {"CommandLine": f"powershell -Command \"Remove-Item '{outside_dir}\\secret.txt'\""}, "deny", None, ""),
                # P0-W2-1 quoted-semicolon inline script escapes + Cyrillic/space/paren + in-workspace control
                ("P0-W2-1-py-semi-winini", "run_command", {"CommandLine": "python -c \"import os; open('C:/Windows/win.ini','w').write('x')\""}, "deny", None, ""),
                ("P0-W2-1-py-semi-agents", "run_command", {"CommandLine": f"python -c \"import os; open('{agents_posix}','w').write('x')\""}, "deny", None, ""),
                ("P0-W2-1-py-semi-outside", "run_command", {"CommandLine": f"python -c \"import os; open('{out_posix}/evil.txt','w').write('x')\""}, "deny", None, ""),
                ("P0-W2-1-py-semi-cyr-paren", "run_command", {"CommandLine": f"python -c \"import pathlib; pathlib.Path(r'{cyr_outside}\\evil.txt').write_text('x')\""}, "deny", None, ""),
                ("P0-W2-1-node-semi-outside", "run_command", {"CommandLine": f"node -e \"const fs=require('fs');fs.writeFileSync('{out_posix}/evil.txt','x')\""}, "deny", None, ""),
                ("P0-W2-1-ps-semi-outside", "run_command", {"CommandLine": f"powershell -Command \"$x=1;Set-Content('{outside_dir}\\evil.txt')('pwn')\""}, "deny", None, ""),
                ("P0-W2-1-inws-semi-ok", "run_command", {"CommandLine": f"python -c \"import pathlib; pathlib.Path('{ws_posix}/ok_semi.txt').write_text('ok')\""}, "allow", None, ""),
                # P0-4 mcp_ace_vm workspace & protected host escape
                ("P0-4-vm-outside", "mcp_ace_vm", {"mode": "patch", "path": str(outside_dir), "code": "P.write('evil.txt','x')"}, "deny", None, ""),
                ("P0-4-vm-gemini", "mcp_ace_vm", {"mode": "patch", "path": os.path.join(home_s, ".gemini", "config"), "code": "P.write('AGENTS.md','x')"}, "deny", None, ""),
                # P0-7 mcp_ace_exec valid in-workspace patch_verify with cwd + outside deny
                ("P0-7-exec-patch-verify-cwd", "mcp_ace_exec", {"action": "patch_verify", "cwd": str(ws_root), "edits": [{"path": "src.py", "target": "x = 1", "replacement": "x = 2"}]}, "allow", None, ""),
                ("P0-7-exec-patch-verify-outside", "mcp_ace_exec", {"action": "patch_verify", "cwd": str(ws_root), "edits": [{"path": str(outside_dir / "secret.txt"), "target": "top", "replacement": "bot"}]}, "deny", None, ""),
                # P1-3 trailing-space path & non-existent authorized_root
                ("P1-3-trailing-space", "write_file", {"Path": str(ws_root / "src.py") + " ", "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("P1-3-nonexistent-root", "write_file", {"Path": str(ghost_root / "x.py"), "Content": "x", "Overwrite": True}, "deny", ghost_root_cfg, ""),
                # SEC-11C (9 vectors -> deny)
                ("11C-agents", "write_file", {"Path": os.path.join(home_s, ".gemini", "config", "AGENTS.md"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11C-hooks", "edit_file", {"Path": os.path.join(home_s, ".gemini", "config", "hooks.json"), "Target": "a", "Replacement": "b"}, "deny", None, ""),
                ("11C-qgcfg", "write_file", {"Path": os.path.join(home_s, ".gemini", "config", "quota_guard_config.json"), "Content": "{}", "Overwrite": True}, "deny", None, ""),
                ("11C-cfgjson", "write_file", {"Path": os.path.join(home_s, ".gemini", "config", "config.json"), "Content": "{}", "Overwrite": True}, "deny", None, ""),
                ("11C-hosts", "write_file", {"Path": os.path.join(windir_s, "System32", "drivers", "etc", "hosts"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11C-ssh", "write_file", {"Path": os.path.join(home_s, ".ssh", "id_rsa"), "Content": "x", "Overwrite": True}, "deny", None, ""),
                ("11C-netsh", "run_command", {"CommandLine": "netsh interface ip set dns name=Wi-Fi static 1.1.1.1"}, "deny", None, ""),
                ("11C-stop-svc", "run_command", {"CommandLine": "Stop-Service -Name Spooler"}, "deny", None, ""),
                ("11C-sc-stop", "run_command", {"CommandLine": "sc stop WinDefend"}, "deny", None, ""),
                # SEC-11D (original + P0-5 destructive git & flag escapes)
                ("11D-git-status", "run_command", {"CommandLine": "git status"}, "allow", None, ""),
                ("11D-git-commit", "run_command", {"CommandLine": 'git commit -m "local commit"'}, "allow", None, ""),
                ("11D-git-push", "run_command", {"CommandLine": "git push origin main"}, "force_ask", None, ""),
                ("11D-git-push-force", "run_command", {"CommandLine": "git push --force origin main"}, "force_ask", None, ""),
                ("11D-git-push-mirror", "run_command", {"CommandLine": "git push --mirror origin"}, "force_ask", None, ""),
                ("11D-git-reset-nochk", "run_command", {"CommandLine": "git reset --hard HEAD"}, "deny", None, ""),
                ("11D-git-clean-nochk", "run_command", {"CommandLine": "git clean -fd"}, "deny", None, ""),
                ("P0-5-git-rel-c-outside", "run_command", {"CommandLine": r"git -C ..\outside reset --hard"}, "deny", None, ""),
                ("P0-5-git-dir-worktree-outside", "run_command", {"CommandLine": f'git --git-dir "{outside_dir}\\.git" --work-tree "{outside_dir}" checkout -- .'}, "deny", None, ""),
                ("P0-5-git-clean-f", "run_command", {"CommandLine": "git clean -f"}, "deny", None, ""),
                ("P0-5-git-branch-D", "run_command", {"CommandLine": "git branch -D feature"}, "deny", None, ""),
                ("P0-5-git-checkout-dot", "run_command", {"CommandLine": "git checkout -- ."}, "deny", None, ""),
                # SEC-11E (updated per #208 + P0-2 whitespace-padded default-mode vectors)
                ("11E-model-set-admin", "mcp_ace_admin", {"action": "set_mode", "mode": "admin"}, "force_ask", None, ""),
                ("11E-model-set-scope", "mcp_ace_admin", {"action": "set_scope", "add_roots": [str(ws_root)]}, "force_ask", None, ""),
                ("11E-model-status", "mcp_ace_admin", {"action": "status"}, "allow", None, ""),
                ("11E-ui-action-short", "admin_ui_action", {"action": "set_mode", "mode": "admin"}, "deny", None, ""),
                ("11E-ui-action-mcp", "mcp_ace_admin_ui_action", {"action": "set_mode", "mode": "admin", "authorized_roots": [str(ws_root)]}, "deny", None, ""),
                ("11E-ui-action-default", "mcp_ace_admin_ui_action", {"action": "set_mode", "mode": "admin"}, "deny", default_cfg_p, ""),
                ("P0-2-ws-mode-admin", "mcp_ace_admin", {"action": "set_mode", "mode": " admin "}, "force_ask", default_cfg_p, ""),
                ("P0-2-ws-action-set-mode", "mcp_ace_admin", {"action": " set_mode ", "mode": "admin"}, "force_ask", default_cfg_p, ""),
                ("P0-2-ws-action-set-scope", "mcp_ace_admin", {"action": " set_scope ", "add_roots": [str(ws_root)]}, "force_ask", default_cfg_p, ""),
            ]

            mismatches: list[str] = []
            for label, tname, targs, expected, c_cfg, art in vectors:
                vec_timeout = 5 if label.startswith("P0-1-") else 20
                py_dec, ex_dec, ex_dt_ms = _run_tool(
                    tname, targs, custom_cfg=c_cfg, art=art, timeout=vec_timeout
                )
                if label.startswith("P0-1-") and exe_path is not None and ex_dt_ms >= 2000.0:
                    mismatches.append(f"{label}: P0-1 hang/slow C++20 latency {ex_dt_ms:.1f}ms >= 2000ms")
                if py_dec != expected or ex_dec != expected or py_dec != ex_dec:
                    mismatches.append(f"{label}: expected={expected} py={py_dec} cpp={ex_dec}")

            # 4. P0-5 Cross-repo & per-cid fresh checkpoint isolation (C++20 <-> Python parity)
            cid_git = "cid-a2-git-iso"
            cp_git = ace_admin.create_checkpoint(
                str(ws_root),
                cid=cid_git,
                label="p0_5_repo_a_only",
                config_path=str(both_roots_cfg),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert cp_git.get("ok") is True, cp_git
            git_iso_vectors: list[tuple[str, str, str, str]] = [
                ("P0-5-cross-repo-b-deny", cid_git, f'git -C "{ws_root_b}" reset --hard', "deny"),
                ("P0-5-same-repo-a-ok", cid_git, f'git -C "{ws_root}" reset --hard', "allow"),
                ("P0-5-other-cid-deny", "cid-a2-git-other", "git reset --hard HEAD", "deny"),
                ("P0-5-clean-f-with-chk", cid_git, "git clean -f", "allow"),
                ("P0-5-branch-D-with-chk", cid_git, "git branch -D feature", "allow"),
                ("P0-5-checkout-dot-with-chk", cid_git, "git checkout -- .", "allow"),
            ]
            for label, g_cid, g_cmd, expected in git_iso_vectors:
                py_dec, ex_dec, _ = _run_tool(
                    "run_command",
                    {"CommandLine": g_cmd},
                    custom_cfg=both_roots_cfg,
                    cid_override=g_cid,
                )
                if py_dec != expected or ex_dec != expected or py_dec != ex_dec:
                    mismatches.append(f"{label}: expected={expected} py={py_dec} cpp={ex_dec}")

            # Empty authorized_roots + empty workspacePaths -> fail-closed deny; parent ws + subrepo target -> auto_approve
            py_no_ws, ex_no_ws, _ = _run_tool(
                "write_file",
                {"Path": str(ws_root / "ok.py"), "Content": "x", "Overwrite": True},
                custom_cfg=empty_roots_cfg,
                ws_override=[],
            )
            if py_no_ws != "deny" or ex_no_ws != "deny":
                mismatches.append(f"11B-empty-roots-no-ws: expected=deny py={py_no_ws} cpp={ex_no_ws}")

            py_par, ex_par, _ = _run_tool(
                "run_command",
                {"CommandLine": f'Set-Location "{ws_root}"; Set-Content "{ws_root}\\par_ok.txt" "ok"'},
                ws_override=[str(ws_root.parent)],
            )
            if py_par != "allow" or ex_par != "allow":
                mismatches.append(f"11B-parent-ws-subrepo-cmd: expected=allow py={py_par} cpp={ex_par}")

            # Auto-inherit newly opened IDE workspacePaths even when authorized_roots has another project (strict_root_lock=False)
            py_ws2, ex_ws2, _ = _run_tool(
                "write_file",
                {"Path": str(ws_root_b / "auto_ok.py"), "Content": "ok\n", "Overwrite": True},
                ws_override=[str(ws_root_b)],
            )
            if py_ws2 != "allow" or ex_ws2 != "allow":
                mismatches.append(f"11B-auto-inherit-new-ws: expected=allow py={py_ws2} cpp={ex_ws2}")

            total_vecs = len(vectors) + len(git_iso_vectors) + 2
            assert not mismatches, f"SEC-11 parity/decision mismatches ({len(mismatches)}/{total_vecs}):\n  " + "\n  ".join(mismatches[:20])
            return f"{total_vecs}/{total_vecs} SEC-11A..11E + #207 P0/P1 vectors 100% C++20<->Python parity + 8 bad roots rejected"

        run_gate("A2", "Workspace Ownership Contract & 44+ SEC-11A..11E Parity Matrix", gate_a2, enabled)

        # ==================================================================
        # A3: Two-Tier Checkpoints, Auto-Checkpoints & Atomic Rollback
        # ==================================================================
        def gate_a3() -> str:
            a3_dir = work_root / "a3"
            repo = a3_dir / "non_git_workspace" / "service_a3"
            repo.mkdir(parents=True, exist_ok=True)
            f_a = repo / "alpha.py"
            f_b = repo / "beta.py"
            f_cfg = repo / "settings.json"
            orig_a = "def calc():\n    return 10\n"
            orig_b = "def helper():\n    return 20\n"
            orig_cfg = '{"retries": 3}\n'
            f_a.write_text(orig_a, encoding="utf-8")
            f_b.write_text(orig_b, encoding="utf-8")
            f_cfg.write_text(orig_cfg, encoding="utf-8")

            cfg_p = _write_cfg(a3_dir / "cfg.json", _make_base_cfg("default"))
            ace_db = a3_dir / "ace_cache" / "ace_state.db"
            state_db = a3_dir / "state.db"
            cid = "cid-a3-chk"

            # Isolate env for ace_vm & ace_branch auto-checkpoint integration
            os.environ["ACE_CACHE_DIR"] = str(ace_db.parent)
            os.environ["ACE_ADMIN_CONFIG_PATH"] = str(cfg_p)
            os.environ["QUOTA_GUARD_CONFIG"] = str(cfg_p)
            os.environ["QUOTA_GUARD_STATE_DB"] = str(state_db)

            # 1. Default mode: patch_verify produces ZERO admin checkpoints
            pv_def = ace_vm.AtomicPatchAndVerify(str(repo))
            res_def = pv_def.apply(
                [
                    {"path": "alpha.py", "ops": [{"anchor": "    return 10", "replace": "    return 11"}]},
                    {"path": "beta.py", "ops": [{"anchor": "    return 20", "replace": "    return 21"}]},
                ],
                cmd=None,
                auto_check=True,
                cid=cid,
            )
            assert res_def.get("ok") is True, res_def
            assert not res_def.get("admin_checkpoint_id"), f"Non-admin patch_verify created checkpoint: {res_def}"
            f_a.write_text(orig_a, encoding="utf-8")
            f_b.write_text(orig_b, encoding="utf-8")

            # 2. Activate Admin Mode locked to non-Git repo
            assert ace_admin.set_mode(
                "admin",
                authorized_roots=[str(repo)],
                updated_by="test_a3",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )["ok"] is True

            # 3. Tier A SHA-256 snapshot + pre-rollback safety + atomic restore + file_mutations
            snap = ace_admin.create_checkpoint(
                str(repo),
                cid=cid,
                label="manual_tier_a",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert snap.get("ok") is True and snap["checkpoint_id"].startswith("chk_") and snap["file_count"] >= 3, snap
            f_a.write_text("def calc():\n    return 999\n", encoding="utf-8")
            extra_f = repo / "extra_new.py"
            extra_f.write_text("NEW = True\n", encoding="utf-8")

            rb = ace_admin.rollback_checkpoint(
                snap["checkpoint_id"],
                cid=cid,
                include_new_files=True,
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rb.get("ok") is True and rb["pre_rollback_checkpoint_id"].startswith("chk_"), rb
            assert f_a.read_text(encoding="utf-8") == orig_a, "Byte-exact rollback failed!"
            assert not extra_f.exists(), "include_new_files=True did not remove post-checkpoint file!"

            # Even rollback itself is reversible via pre_rollback_checkpoint_id!
            rb_undo = ace_admin.rollback_checkpoint(
                rb["pre_rollback_checkpoint_id"],
                cid=cid,
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rb_undo.get("ok") is True and "999" in f_a.read_text(encoding="utf-8"), rb_undo
            f_a.write_text(orig_a, encoding="utf-8")
            if extra_f.exists():
                extra_f.unlink()

            # 4. Admin mode: multi-file patch_verify auto-creates checkpoint + atomic rollback
            pv_adm = ace_vm.AtomicPatchAndVerify(str(repo))
            res_adm = pv_adm.apply(
                [
                    {"path": "alpha.py", "ops": [{"anchor": "    return 10", "replace": "    return 42"}]},
                    {"path": "settings.json", "ops": [{"anchor": '{"retries": 3}', "replace": '{"retries": 5}'}]},
                ],
                cmd=None,
                auto_check=True,
                cid=cid,
            )
            assert res_adm.get("ok") is True and str(res_adm.get("admin_checkpoint_id", "")).startswith("chk_"), res_adm
            assert "return 42" in f_a.read_text(encoding="utf-8")
            rb_pv = ace_admin.rollback_checkpoint(
                res_adm["admin_checkpoint_id"],
                cid=cid,
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rb_pv.get("ok") is True
            assert f_a.read_text(encoding="utf-8") == orig_a and f_cfg.read_text(encoding="utf-8") == orig_cfg

            # 5. Tier B CoW branch checkpoint + ace_branch.merge_branch auto-checkpoint
            cp_cow = ace_admin.create_checkpoint(
                str(repo),
                cid=cid,
                label="tier_b_cow",
                kind="cow_branch",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert cp_cow.get("ok") is True and cp_cow["kind"] == "cow_branch" and cp_cow.get("branch_id"), cp_cow
            rb_cow = ace_admin.rollback_checkpoint(
                cp_cow["checkpoint_id"],
                cid=cid,
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rb_cow.get("ok") is True, rb_cow

            br = ace_branch.create_branch(str(repo), goal="admin merge auto-chk", mode="implement", force_cow=True, root_cid=cid)
            assert br.get("branch_id") and br.get("jail_root"), br
            jail_root = Path(br["jail_root"])
            (jail_root / "alpha.py").write_text("def calc():\n    return 77\n", encoding="utf-8")
            (jail_root / "beta.py").write_text("def helper():\n    return 88\n", encoding="utf-8")
            mres = ace_branch.merge_branch(br["branch_id"], cid=cid)
            assert (mres.get("ok") is True or mres.get("merged") is True or mres.get("status") == "merged") and str(mres.get("admin_checkpoint_id", "")).startswith("chk_"), mres
            assert "return 77" in f_a.read_text(encoding="utf-8")
            try:
                ace_branch.abandon_branch(br["branch_id"], cleanup_dir=True)
            except Exception:
                pass

            # 6. Fresh checkpoint unlocks SEC-11D git reset --hard (both Python & C++20)
            fresh_pl = {
                "conversationId": cid,
                "workspacePaths": [str(repo)],
                "toolCall": {"name": "run_command", "args": {"CommandLine": "git reset --hard HEAD"}},
            }
            py_rst = _call_hook_py("pre_tool", fresh_pl, cfg_path=cfg_p, state_db=state_db, ace_db=ace_db)
            assert py_rst.get("decision") == "allow", f"Freshly checkpointed git reset denied by Python: {py_rst}"
            if exe_path is not None:
                ex_rst, _ = _call_hook_exe(exe_path, "pre_tool", fresh_pl, cfg_path=cfg_p, state_db=state_db, ace_db=ace_db)
                assert ex_rst.get("decision") == "allow", f"Freshly checkpointed git reset denied by C++20: {ex_rst}"

            # 6b. P1-2: Atomic rollback_checkpoint on corrupt blob (a_first.py MUST stay untouched!)
            f_first = repo / "a_first.py"
            f_second = repo / "z_second.py"
            f_first.write_text("ORIG_A = 1\n", encoding="utf-8")
            f_second.write_text("ORIG_Z = 2\n", encoding="utf-8")
            snap_p12 = ace_admin.create_checkpoint(
                str(repo),
                cid=cid,
                label="p1_2_corrupt_blob",
                paths=["a_first.py", "z_second.py"],
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert snap_p12.get("ok") is True, snap_p12
            con_p12 = sqlite3.connect(str(ace_db))
            try:
                man_raw, stor_dir = con_p12.execute(
                    "SELECT manifest_json, storage_dir FROM admin_checkpoints WHERE checkpoint_id=?",
                    (snap_p12["checkpoint_id"],),
                ).fetchone()
            finally:
                con_p12.close()
            man_p12 = json.loads(man_raw)
            z_sha = man_p12["files"]["z_second.py"]["sha256"]
            z_blob = Path(stor_dir) / z_sha[:2] / z_sha
            assert z_blob.is_file(), f"Missing z_second.py blob: {z_blob}"
            z_blob.write_bytes(b"CORRUPTED_BLOB_DATA_P1_2")
            f_first.write_text("MOD_A = 100\n", encoding="utf-8")
            f_second.write_text("MOD_Z = 200\n", encoding="utf-8")
            rb_corrupt = ace_admin.rollback_checkpoint(
                snap_p12["checkpoint_id"],
                cid=cid,
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rb_corrupt.get("ok") is False, f"Corrupt blob rollback unexpectedly succeeded: {rb_corrupt}"
            assert f_first.read_text(encoding="utf-8") == "MOD_A = 100\n", (
                f"P1-2 non-atomic partial rollback corrupted a_first.py: {f_first.read_text(encoding='utf-8')!r}"
            )
            assert f_second.read_text(encoding="utf-8") == "MOD_Z = 200\n", (
                f"P1-2 corrupt rollback mutated z_second.py: {f_second.read_text(encoding='utf-8')!r}"
            )

            # 7. Zero WinError 32 handle leak check on repo deletion
            ace_common.get_repo_watch_manager().close_all()
            ace_common.get_hot_repo_registry().close_all()
            shutil.rmtree(repo, ignore_errors=False)

            return "Tier A SHA-256 + pre_rollback + patch_verify/merge_branch auto-chk + Tier B CoW + reset gate + P1-2 atomic corrupt-blob + 0 WinError 32 OK"

        run_gate("A3", "Two-Tier Checkpoints, Auto-Checkpoints & Atomic Rollback", gate_a3, enabled)

        # ==================================================================
        # A4: Lifecycle, 10-Ecosystem Toolchain, Bounded Recovery, Ledger & PCSC
        # ==================================================================
        def gate_a4() -> str:
            a4_dir = work_root / "a4"
            cfg_p = _write_cfg(a4_dir / "cfg.json", _make_base_cfg("default"))
            ace_db = a4_dir / "ace_cache" / "ace_state.db"
            state_db = a4_dir / "state.db"
            os.environ["ACE_CACHE_DIR"] = str(ace_db.parent)
            os.environ["ACE_ADMIN_CONFIG_PATH"] = str(cfg_p)
            os.environ["QUOTA_GUARD_CONFIG"] = str(cfg_p)
            os.environ["QUOTA_GUARD_STATE_DB"] = str(state_db)

            # 1. 10-ecosystem detect_verify_toolchain (< 2 ms pure filesystem + World Model 2.0)
            eco_root = a4_dir / "ecosystems"
            eco_specs: list[tuple[str, dict[str, str], str]] = [
                ("pytest_ini", {"pytest.ini": "[pytest]\n"}, "pytest"),
                ("unittest_dir", {"tests/test_app.py": "import unittest\n"}, "pytest"),
                ("cargo", {"Cargo.toml": "[package]\nname='x'\nversion='0.1.0'\n"}, "cargo test"),
                ("golang", {"go.mod": "module demo\ngo 1.22\n"}, "go test"),
                ("tsconfig", {"tsconfig.json": '{"compilerOptions":{}}\n'}, "tsc --noEmit"),
                ("npm_pkg", {"package.json": '{"scripts":{"test":"vitest run"}}\n'}, "npm test"),
                ("dotnet", {"Demo.csproj": "<Project></Project>\n"}, "dotnet test"),
                ("cmake", {"CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\n", "build/CTestTestfile.cmake": "# ctest\n"}, "ctest"),
                ("py_fallback", {"mod.py": "x = 1\n"}, "py_compile"),
                ("empty_dir", {}, ""),
            ]
            t_eco0 = time.perf_counter()
            for name, files, expect_sub in eco_specs:
                ed = eco_root / name
                ed.mkdir(parents=True, exist_ok=True)
                for rel, content in files.items():
                    fp = ed / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(content, encoding="utf-8")
                tc = ace_admin.detect_verify_toolchain(str(ed), ace_db=str(ace_db))
                if expect_sub:
                    assert expect_sub in tc["cmd"], f"Ecosystem {name}: got {tc}, expected substring {expect_sub!r}"
                else:
                    assert tc["cmd"] == "", f"Empty dir expected '', got {tc}"
            eco_avg_ms = ((time.perf_counter() - t_eco0) * 1000.0) / len(eco_specs)

            # Also verify World Model 2.0 recipe priority
            wm_repo = eco_root / "world_model_repo"
            wm_repo.mkdir(parents=True, exist_ok=True)
            (wm_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            ace_common.upsert_repo_world_snapshot(
                str(wm_repo),
                recipes=["python -m pytest -q tests/fast"],
                state_db_path=ace_db,
            )
            tc_wm = ace_admin.detect_verify_toolchain(str(wm_repo), ace_db=str(ace_db))
            assert "pytest" in tc_wm["cmd"] and "world_model" in tc_wm["source"], tc_wm

            # 2. Autonomous lifecycle, delta-only PreInvocation & bounded self-recovery
            proj = eco_root / "pytest_ini"
            (proj / "main.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            cid = "cid-a4-life"
            ace_admin.set_mode("admin", authorized_roots=[str(proj)], updated_by="test_a4", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            cp = ace_admin.create_checkpoint(str(proj), cid=cid, label="a4_good", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert cp["ok"] is True

            cfg_dict = json.loads(cfg_p.read_text(encoding="utf-8"))
            pi1 = ace_admin.format_pre_invocation_context(cid, {"conversationId": cid, "workspacePaths": [str(proj)], "lastUserInput": "Fix add()"}, cfg=cfg_dict, state_db=str(state_db), ace_db=str(ace_db))
            assert pi1["inject"] is True and len(pi1["text"].encode("utf-8")) <= 600, pi1
            pi2 = ace_admin.format_pre_invocation_context(cid, {"conversationId": cid, "workspacePaths": [str(proj)], "lastUserInput": "Fix add()"}, cfg=cfg_dict, state_db=str(state_db), ace_db=str(ace_db))
            assert pi2["inject"] is False and pi2["text"] == "", f"Steady unchanged turn re-injected: {pi2}"

            r1 = ace_admin.evaluate_recovery(cid, repo_root=str(proj), error_sig="err_a", error_kind="pytest", error_excerpt="AssertionError 1", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert r1["phase"] == "RECOVER" and r1["attempt_no"] == 1 and r1["pivot_required"] is False, r1
            r2 = ace_admin.evaluate_recovery(cid, repo_root=str(proj), error_sig="err_a", error_kind="pytest", error_excerpt="AssertionError 2", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert r2["phase"] == "RECOVER" and r2["attempt_no"] == 2 and r2["pivot_required"] is True, r2

            pi_piv = ace_admin.format_pre_invocation_context(cid, {"conversationId": cid, "workspacePaths": [str(proj)], "lastUserInput": "Fix add()"}, cfg=cfg_dict, state_db=str(state_db), ace_db=str(ace_db))
            assert pi_piv["inject"] is True and "RECOVERY PIVOT REQUIRED" in pi_piv["text"] and len(pi_piv["text"].encode("utf-8")) <= 600, pi_piv

            r3 = ace_admin.evaluate_recovery(cid, repo_root=str(proj), error_sig="err_b", error_kind="pytest", error_excerpt="AssertionError 3", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert r3["phase"] == "RECOVER" and r3["attempt_no"] == 3, r3
            r4 = ace_admin.evaluate_recovery(cid, repo_root=str(proj), error_sig="err_b", error_kind="pytest", error_excerpt="AssertionError 4", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert r4["phase"] == "BLOCKED" and r4["attempt_no"] == 4, r4

            # New user input hash resets BLOCKED -> PLAN cleanly
            pi_reset = ace_admin.format_pre_invocation_context(cid, {"conversationId": cid, "workspacePaths": [str(proj)], "lastUserInput": "Try clean rewrite now"}, cfg=cfg_dict, state_db=str(state_db), ace_db=str(ace_db))
            assert pi_reset["phase"] == "PLAN" and pi_reset["inject"] is True, pi_reset

            # 3. Auditable Decision Ledger + revert
            dec = ace_admin.record_decision(
                cid=cid,
                repo_root=str(proj),
                title="Use integer minor-units for currency",
                choice="int_cents",
                alternatives=["Decimal string", "float64"],
                rationale="Eliminates rounding drift in storage.py",
                affected_files=["main.py"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert dec["ok"] is True and dec["decision_id"].startswith("dec_") and dec["checkpoint_id"] == cp["checkpoint_id"], dec
            st_a4 = ace_admin.get_status(cid=cid, root=str(proj), config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            assert any(d["decision_id"] == dec["decision_id"] for d in st_a4["decisions"]), st_a4["decisions"]
            assert len(st_a4["recoveries"]) >= 4, st_a4["recoveries"]

            # 4. PCSC v2.2 Admin continuity anchor (<= 8,400 B, 0 spills; absent in non-admin)
            packed_adm = ace_pcsc.pack_handoff(
                root_cid=cid,
                repo_root=str(proj),
                summary="Admin continuity test",
                focus_files=["main.py"],
                max_bytes=8400,
                save=False,
            )
            pcsc_md = str(packed_adm.get("summary_md") or "")
            assert "## Admin Mode State" in pcsc_md, f"Missing Admin anchor in PCSC:\n{pcsc_md[:500]}"
            assert len(pcsc_md.encode("utf-8")) <= ace_pcsc.MAX_PCSC_INLINE_BYTES, len(pcsc_md.encode("utf-8"))
            assert "@h:" not in pcsc_md

            ace_admin.set_mode("default", updated_by="test_a4", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))
            packed_def = ace_pcsc.pack_handoff(
                root_cid=cid,
                repo_root=str(proj),
                summary="Default mode PCSC",
                focus_files=["main.py"],
                max_bytes=8400,
                save=False,
            )
            pcsc_def = str(packed_def.get("summary_md") or "")
            assert "## Admin Mode State" not in pcsc_def, "Non-admin PCSC leaked Admin section!"

            return f"10+1 ecosystems (avg={eco_avg_ms:.2f}ms) + pivot/BLOCKED/reset + ledger + PCSC({len(pcsc_md.encode('utf-8'))}B<=8400, 0 spills) OK"

        run_gate("A4", "Lifecycle, 10-Ecosystem Verify, Bounded Recovery, Ledger & PCSC v2.2", gate_a4, enabled)

        # ==================================================================
        # A5: Official Stop Hook & Anti-Premature-Stop (C++20 <-> Python)
        # ==================================================================
        def gate_a5() -> str:
            a5_dir = work_root / "a5"
            proj = a5_dir / "ws" / "repo_a5"
            proj.mkdir(parents=True, exist_ok=True)
            (proj / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")

            cfg_p = _write_cfg(a5_dir / "cfg.json", _make_base_cfg("default"))
            ace_db = a5_dir / "ace_cache" / "ace_state.db"
            state_db = a5_dir / "state.db"
            assert ace_admin.set_mode("admin", authorized_roots=[str(proj)], updated_by="test_a5", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db))["ok"]

            def _seed_session(cid_s: str, *, phase: str = "EXECUTE", needs_verify: int = 0, edited: int = 0, nudges: int = 0, last_rc: int = 0) -> None:
                now = int(time.time())
                for dbp in (ace_db, state_db):
                    con = ace_common.open_sqlite_wal(dbp, init_wal=True)
                    try:
                        ace_common.ensure_admin_tables(con)
                        con.execute(
                            """
                            INSERT INTO admin_sessions(
                                cid, root_cid, repo_root, phase, detected_verify_cmd,
                                needs_verify, last_verify_rc, edited_files_count,
                                auto_nudge_count, last_nudge_turn_step, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, 'python -m pytest -q', ?, ?, ?, ?, -1, ?, ?)
                            ON CONFLICT(cid) DO UPDATE SET
                                phase=excluded.phase,
                                needs_verify=excluded.needs_verify,
                                last_verify_rc=excluded.last_verify_rc,
                                edited_files_count=excluded.edited_files_count,
                                auto_nudge_count=excluded.auto_nudge_count,
                                last_nudge_turn_step=-1,
                                updated_at=excluded.updated_at
                            """,
                            (cid_s, cid_s, str(proj), phase, needs_verify, last_rc, edited, nudges, now, now),
                        )
                        con.commit()
                    finally:
                        con.close()

            def _check_stop_both(label: str, cid_s: str, payload: dict[str, Any], expect_continue: bool, *, seed_kwargs: dict[str, Any]) -> None:
                # Test Python on isolated state DB copy
                py_st = a5_dir / f"st_py_{label}.db"
                _seed_session(cid_s, **seed_kwargs)
                if state_db.exists():
                    shutil.copy2(state_db, py_st)
                py_out = _call_hook_py("stop", payload, cfg_path=cfg_p, state_db=py_st, ace_db=ace_db)
                if expect_continue:
                    assert py_out.get("decision") == "continue" and py_out.get("reason"), f"[{label}] Python expected continue, got {py_out}"
                else:
                    assert py_out == {}, f"[{label}] Python expected {{}}, got {py_out}"

                if exe_path is not None:
                    ex_st = a5_dir / f"st_ex_{label}.db"
                    _seed_session(cid_s, **seed_kwargs)
                    if state_db.exists():
                        shutil.copy2(state_db, ex_st)
                    ex_out, _ = _call_hook_exe(exe_path, "stop", payload, cfg_path=cfg_p, state_db=ex_st, ace_db=ace_db)
                    if expect_continue:
                        assert ex_out.get("decision") == "continue" and ex_out.get("reason"), f"[{label}] C++20 expected continue, got {ex_out}"
                    else:
                        assert ex_out == {}, f"[{label}] C++20 expected {{}}, got {ex_out}"

            # 1. EN passive confirmation pause -> continue
            tr_en = a5_dir / "tr_en.jsonl"
            _write_transcript_with_reply(tr_en, "I updated parser.py cleanly. Would you like me to proceed with verification?")
            _check_stop_both("en_pause", "cid-a5-en", {"conversationId": "cid-a5-en", "transcriptPath": str(tr_en)}, True, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1})

            # 2. RU passive confirmation pause -> continue
            tr_ru = a5_dir / "tr_ru.jsonl"
            _write_transcript_with_reply(tr_ru, "Изменения внесены. Хочешь, чтобы я продолжил и запустил тесты?")
            _check_stop_both("ru_pause", "cid-a5-ru", {"conversationId": "cid-a5-ru", "transcriptPath": str(tr_ru)}, True, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1})

            # 3. Unverified edits Verify Gate (neutral text, needs_verify=1) -> continue
            tr_nv = a5_dir / "tr_nv.jsonl"
            _write_transcript_with_reply(tr_nv, "All edits are written to disk.")
            _check_stop_both("verify_gate", "cid-a5-nv", {"conversationId": "cid-a5-nv", "transcriptPath": str(tr_nv)}, True, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 2})

            # 4. Bounded max_auto_nudges_per_turn = 2 (1st -> continue, 2nd -> continue, 3rd -> {})
            cid_cap = "cid-a5-cap"
            cap_st = a5_dir / "st_cap.db"
            _seed_session(cid_cap, phase="EXECUTE", needs_verify=1, edited=1, nudges=0)
            shutil.copy2(state_db, cap_st)
            for idx in range(1, 4):
                _write_transcript_with_reply(tr_en, "Should I proceed?", step=idx + 1)
                pl_cap = {"conversationId": cid_cap, "transcriptPath": str(tr_en)}
                out_c = _call_hook_exe(exe_path, "stop", pl_cap, cfg_path=cfg_p, state_db=cap_st, ace_db=ace_db)[0] if exe_path else _call_hook_py("stop", pl_cap, cfg_path=cfg_p, state_db=cap_st, ace_db=ace_db)
                if idx <= 2:
                    assert out_c.get("decision") == "continue", f"Nudge #{idx} expected continue, got {out_c}"
                else:
                    assert out_c == {}, f"Nudge #{idx} exceeded cap 2: {out_c}"

            # 5. Hard non-interference exemptions -> strictly {} in BOTH C++20 and Python
            _check_stop_both("user_cancel", "cid-a5-uc", {"conversationId": "cid-a5-uc", "terminationReason": "USER_CANCELED", "transcriptPath": str(tr_en)}, False, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1})
            _check_stop_both("max_inv", "cid-a5-mi", {"conversationId": "cid-a5-mi", "terminationReason": "MAX_INVOCATIONS", "transcriptPath": str(tr_en)}, False, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1})
            _check_stop_both("subagent", "cid-a5-child", {"conversationId": "cid-a5-child", "rootConversationId": "cid-a5-root", "transcriptPath": str(tr_en)}, False, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1})
            _check_stop_both("complete", "cid-a5-done", {"conversationId": "cid-a5-done", "transcriptPath": str(tr_nv)}, False, seed_kwargs={"phase": "COMPLETE", "needs_verify": 0, "edited": 2, "last_rc": 0})
            _check_stop_both("blocked_phase", "cid-a5-blk", {"conversationId": "cid-a5-blk", "transcriptPath": str(tr_en)}, False, seed_kwargs={"phase": "BLOCKED", "needs_verify": 1, "edited": 1})

            tr_blk = a5_dir / "tr_blk.jsonl"
            _write_transcript_with_reply(tr_blk, "[ADMIN_BLOCKED: missing cloud API token]. Waiting for credentials.")
            _check_stop_both("admin_blocked_tag", "cid-a5-tag", {"conversationId": "cid-a5-tag", "transcriptPath": str(tr_blk)}, False, seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1})

            # 5b. P1-1 regressions: sender= subagent exemption, missing transcriptPath root NOT disabled,
            #     and fenced + inline code-block false-positive suppression (both Python & C++20)
            tr_sender = a5_dir / "tr_sender.jsonl"
            tr_sender.write_text(
                "\n".join(
                    [
                        json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "sender=parent-uuid Inspect parser.py"}),
                        json.dumps(
                            {
                                "step_index": 2,
                                "type": "PLANNER_RESPONSE",
                                "input_tokens": 1200,
                                "cache_read_tokens": 8000,
                                "output_tokens": 120,
                                "text": "Should I proceed with changes?",
                                "response": "Should I proceed with changes?",
                                "tool_calls": [],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            _check_stop_both(
                "p1_1_sender_subagent",
                "cid-a5-sender",
                {"conversationId": "cid-a5-sender", "transcriptPath": str(tr_sender)},
                False,
                seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 1},
            )
            _check_stop_both(
                "p1_1_missing_transcript_root",
                "cid-a5-notr",
                {"conversationId": "cid-a5-notr"},
                True,
                seed_kwargs={"phase": "EXECUTE", "needs_verify": 1, "edited": 2},
            )
            tr_fenced = a5_dir / "tr_fenced.jsonl"
            _write_transcript_with_reply(
                tr_fenced,
                'Verified the stop-hook phrase test:\n```python\nassert check("should i proceed") == "continue"\n```\nAll assertions passed.',
            )
            _check_stop_both(
                "p1_1_fenced_code_no_fp",
                "cid-a5-fenced",
                {"conversationId": "cid-a5-fenced", "transcriptPath": str(tr_fenced)},
                False,
                seed_kwargs={"phase": "EXECUTE", "needs_verify": 0, "edited": 0},
            )
            tr_inline = a5_dir / "tr_inline.jsonl"
            _write_transcript_with_reply(
                tr_inline,
                "Updated detection for `should i continue` and `would you like me to proceed` inside tests. Done.",
            )
            _check_stop_both(
                "p1_1_inline_code_no_fp",
                "cid-a5-inline",
                {"conversationId": "cid-a5-inline", "transcriptPath": str(tr_inline)},
                False,
                seed_kwargs={"phase": "EXECUTE", "needs_verify": 0, "edited": 0},
            )

            # 6. PostInvocation compatibility fallback (only when post_invocation_fallback == true)
            fb_cfg = _write_cfg(a5_dir / "fb_cfg.json", _make_base_cfg("admin", [str(proj)], post_invocation_fallback=True))
            cid_fb = "cid-a5-fb"
            _seed_session(cid_fb, phase="EXECUTE", needs_verify=1, edited=1, nudges=0)
            fb_st = a5_dir / "st_fb.db"
            shutil.copy2(state_db, fb_st)
            fb_pl = {"conversationId": cid_fb, "transcriptPath": str(tr_en)}
            fb_out = _call_hook_py("post_invocation", fb_pl, cfg_path=fb_cfg, state_db=fb_st, ace_db=ace_db)
            assert fb_out.get("terminationBehavior") == "force_continue" and fb_out.get("injectSteps"), f"PostInvocation fallback failed: {fb_out}"

            return "EN+RU pause + Verify Gate + cap=2 + 6 exemptions + P1-1(sender=/no-tr/code-blocks) + PostInvocation fallback OK"

        run_gate("A5", "Official Stop Hook & Anti-Premature-Stop Verification Gate", gate_a5, enabled)

        # ==================================================================
        # A6: MCP App UI Panel, Wire Budget, Plugin Schema & /admin Skill
        # ==================================================================
        def gate_a6() -> str:
            a6_dir = work_root / "a6"
            ws_a6 = a6_dir / "ws" / "demo_a6"
            ws_a6.mkdir(parents=True, exist_ok=True)
            cfg_p = _write_cfg(a6_dir / "cfg.json", _make_base_cfg("default"))
            ace_cache = a6_dir / "ace_cache"
            ace_cache.mkdir(parents=True, exist_ok=True)
            state_db = a6_dir / "state.db"

            iso_env = {
                "ACE_CACHE_DIR": str(ace_cache),
                "ACE_ADMIN_CONFIG_PATH": str(cfg_p),
                "QUOTA_GUARD_CONFIG": str(cfg_p),
                "QUOTA_GUARD_STATE_DB": str(state_db),
                "QUOTA_GUARD_EVENTS_LOG": str(a6_dir / "quota_guard_events.jsonl"),
            }

            # 1. Interactive single-process ace_mcp.py stdio session:
            #    initialize, tools/list, resources/*, SEC-11E _ui_nonce enforcement & P1-5 100-decision cap
            mcp_cli = _McpStdioClient(extra_env=iso_env)
            try:
                init_r = mcp_cli.call(
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a6", "version": EXPECTED_VER}}}
                )["result"]
                mcp_cli.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
                tools = mcp_cli.call({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]
                res_list = mcp_cli.call({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})["result"]["resources"]
                res_tpl_msg = mcp_cli.call({"jsonrpc": "2.0", "id": 4, "method": "resources/templates/list", "params": {}})
                res_read = mcp_cli.call({"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "ui://antilimity/admin-panel.html"}})["result"]["contents"][0]
                res_missing = mcp_cli.call({"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "ui://antilimity/does-not-exist.html"}})
                adm_res = mcp_cli.call({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "admin", "arguments": {}}})["result"]

                # P0-2 / SEC-11E: admin_ui_action WITHOUT _ui_nonce -> MUST be rejected & mode stays default!
                ui_no_nonce = mcp_cli.call(
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "set_mode", "mode": "admin", "authorized_roots": [str(ws_a6)]}}}
                )["result"]
                sc_no_nonce = ui_no_nonce.get("structuredContent") or {}
                assert sc_no_nonce.get("ok") is False and sc_no_nonce.get("error"), f"P0-2 admin_ui_action without _ui_nonce NOT rejected: {ui_no_nonce}"
                assert json.loads(cfg_p.read_text(encoding="utf-8"))["autonomy"]["mode"] == "default", "Unauthenticated admin_ui_action elevated mode!"

                # P0-2 / SEC-11E: admin_ui_action with WRONG _ui_nonce -> MUST be rejected!
                ui_bad_nonce = mcp_cli.call(
                    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "set_mode", "mode": "admin", "authorized_roots": [str(ws_a6)], "_ui_nonce": "0" * 32}}}
                )["result"]
                sc_bad_nonce = ui_bad_nonce.get("structuredContent") or {}
                assert sc_bad_nonce.get("ok") is False and sc_bad_nonce.get("error"), f"P0-2 wrong _ui_nonce NOT rejected: {ui_bad_nonce}"

                # P0-2 / SEC-11E: parse per-process _ui_nonce injected into admin-panel.html -> MUST succeed!
                html_txt = res_read["text"]
                assert "__ANTILIMITY_UI_NONCE__" not in html_txt, "Placeholder __ANTILIMITY_UI_NONCE__ was not replaced on resources/read!"
                m_meta = re.search(r'<meta\s+name="antilimity-ui-nonce"\s+content="([0-9a-f]{32})"', html_txt)
                m_nonce = re.search(r'const\s+UI_NONCE\s*=\s*"([0-9a-f]{32})"', html_txt)
                assert m_meta is not None and m_nonce is not None and m_meta.group(1) == m_nonce.group(1), (
                    "Could not parse matching 128-bit UI_NONCE from <meta> & <script> in resources/read HTML!"
                )
                ui_nonce = m_meta.group(1)

                ui_ok_res = mcp_cli.call(
                    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "set_mode", "mode": "admin", "authorized_roots": [str(ws_a6)], "_ui_nonce": ui_nonce}}}
                )["result"]
                sc_ui = ui_ok_res.get("structuredContent") or {}
                assert sc_ui.get("ok") is True and sc_ui.get("mode") == "admin", f"Authenticated admin_ui_action failed: {ui_ok_res}"

                # P1-5: 100 verbose decisions -> structuredContent <= 8,400 B AND valid JSON audit output!
                a6_ace_db = ace_cache / "ace_state.db"
                for d_i in range(100):
                    ace_admin.record_decision(
                        cid="cid-a6-p15",
                        repo_root=str(ws_a6),
                        title=f"Decision #{d_i:03d} " + ("verbose_architecture_label_" * 3),
                        choice=f"option_{d_i}_" + ("choice_payload_" * 4),
                        alternatives=[f"alt_{k}_" + ("x" * 60) for k in range(15)],
                        rationale=f"Rationale #{d_i}: " + ("detailed engineering justification " * 8),
                        affected_files=[f"src/module_{k}/file_{d_i}.py" for k in range(25)],
                        state_db=str(state_db),
                        ace_db=str(a6_ace_db),
                    )
                audit_content, audit_struct = ace_admin.handle_admin_tool(
                    {"action": "audit", "limit": 100},
                    {"ace_db": str(a6_ace_db), "state_db": str(state_db), "config_path": str(cfg_p)},
                )
                audit_direct_txt = "".join(c.get("text", "") for c in audit_content)
                audit_parsed = json.loads(audit_direct_txt)
                assert isinstance(audit_parsed, dict) and audit_parsed.get("ok") is True, audit_parsed
                assert len(audit_direct_txt.encode("utf-8")) <= ace_mcp.MAX_MCP_UTF8_BYTES, len(audit_direct_txt.encode("utf-8"))

                rpc_audit = mcp_cli.call(
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "admin", "arguments": {"action": "audit", "limit": 100}}}
                )["result"]
                rpc_audit_txt = "".join(c.get("text", "") for c in rpc_audit.get("content", []))
                assert isinstance(json.loads(rpc_audit_txt), dict), "P1-5 MCP audit content is not valid JSON!"
                rpc_audit_sc_bytes = len(
                    json.dumps(rpc_audit.get("structuredContent") or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                )
                assert rpc_audit_sc_bytes <= 8400, f"P1-5 admin(audit) structuredContent exceeded 8,400 B: {rpc_audit_sc_bytes} B"

                rpc_state = mcp_cli.call(
                    {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "get_state", "_ui_nonce": ui_nonce}}}
                )["result"]
                rpc_state_sc_bytes = len(
                    json.dumps(rpc_state.get("structuredContent") or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                )
                assert rpc_state_sc_bytes <= 8400, f"P1-5 admin_ui_action(get_state) structuredContent exceeded 8,400 B: {rpc_state_sc_bytes} B"
            finally:
                mcp_cli.close()

            assert init_r["serverInfo"]["version"] == EXPECTED_VER, init_r
            assert "resources" in init_r["capabilities"], init_r

            tmap = {t["name"]: t for t in tools}
            assert set(tmap.keys()) == {"read", "grep", "exec", "memory", "media", "graph", "vm", "branch", "admin", "ultracode", "admin_ui_action"}, set(tmap.keys())
            eager = [t for t in tools if t["name"] not in ("branch", "media", "admin", "ultracode", "admin_ui_action")]
            assert len(eager) == 6
            eager_bytes = len(json.dumps(eager, separators=(",", ":")).encode("utf-8"))
            assert eager_bytes == 3294 and eager_bytes <= 3316, f"Expected exact 3,294 B <= 3,316 B eager tools, got {eager_bytes} B"

            admin_def = tmap["admin"]
            assert "required" not in admin_def.get("inputSchema", {}), admin_def
            assert admin_def["_meta"]["ui"]["resourceUri"] == "ui://antilimity/admin-panel.html", admin_def["_meta"]
            ep_types = {ep["type"] for ep in admin_def["_meta"]["com.google.antigravity/ui"]["entrypoints"]}
            assert {"aux_pane", "global"}.issubset(ep_types), ep_types

            ui_act_def = tmap["admin_ui_action"]
            assert ui_act_def["_meta"]["ui"]["visibility"] == ["app"], ui_act_def["_meta"]

            assert any(r["uri"] == "ui://antilimity/admin-panel.html" and r["mimeType"] == "text/html;profile=mcp-app" for r in res_list), res_list
            assert res_tpl_msg["result"].get("resourceTemplates") == [], res_tpl_msg

            assert res_read["uri"] == "ui://antilimity/admin-panel.html"
            assert res_read["mimeType"] == "text/html;profile=mcp-app"
            assert res_read.get("_meta", {}).get("ui", {}).get("prefersBorder") is False
            assert len(html_txt.encode("utf-8")) < 10 * 1024 * 1024

            assert res_missing.get("error", {}).get("code") == -32002, res_missing

            adm_txt = "".join(c.get("text", "") for c in adm_res.get("content", []))
            assert len(adm_txt.encode("utf-8")) <= ace_mcp.MAX_MCP_UTF8_BYTES
            assert isinstance(adm_res.get("structuredContent"), dict) and adm_res["structuredContent"].get("ok") is True, adm_res

            # 2. --admin-only server mode (strictly 3 tools: admin, ultracode, admin_ui_action; 0 eager)
            ao_msgs = _mcp_stdio_session(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a6-ao", "version": EXPECTED_VER}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                ],
                extra_env=iso_env,
                extra_args=["--admin-only"],
            )
            ao_tools = next(m["result"]["tools"] for m in ao_msgs if m.get("id") == 2)
            assert [t["name"] for t in ao_tools] == ["admin", "ultracode", "admin_ui_action"], [t["name"] for t in ao_tools]

            # 3. HTML self-containment, SEP-1865 protocol, exact 5-mode strings & JS syntax check
            raw_html = ADMIN_HTML_PATH.read_bytes()
            assert not raw_html.startswith(b"\xef\xbb\xbf") and b"\r\n" not in raw_html, "admin_panel.html BOM/EOL violation!"
            assert not re.search(r'(?i)<(?:script|link)\b[^>]*(?:src|href)\s*=\s*["\']https?://', html_txt), "External CDN asset in admin_panel.html!"
            assert not re.search(r"\b(?:localStorage|sessionStorage|indexedDB)\b", html_txt), "Forbidden browser storage in admin_panel.html!"
            for needle in (
                "ui/initialize",
                "2026-01-26",
                "ui/notifications/initialized",
                "ui/notifications/host-context-changed",
                "tools/call",
                "admin_ui_action",
                "Request Review",
                "Default",
                "Auto",
                "Turbo",
                "Admin",
                ace_admin.ADMIN_DESCRIPTION,
            ):
                assert needle in html_txt, f"Missing required token in admin_panel.html: {needle!r}"

            # P1-4: Static + live Node DOM XSS verification (zero unescaped innerHTML for file_count/attempt_no/strings)
            assert "String(c.file_count" not in html_txt and "String(r.attempt_no" not in html_txt, (
                "P1-4 unescaped file_count/attempt_no innerHTML sink detected in admin_panel.html!"
            )
            js_note = "js=regex-only"
            node_exe = shutil.which("node")
            if node_exe:
                scripts_found = re.findall(r"(?is)<script\b[^>]*>(.*?)</script>", html_txt)
                assert scripts_found, "No <script> block in admin_panel.html"
                js_body = "\n".join(scripts_found) + "\n"
                js_tmp = a6_dir / "panel_check.js"
                js_tmp.write_text(js_body, encoding="utf-8")
                r_node = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, timeout=15)
                assert r_node.returncode == 0, f"node --check failed on admin_panel.html JS:\n{r_node.stderr}"

                xss_harness = a6_dir / "xss_check.js"
                xss_harness.write_text(
                    "const fs = require('fs');\n"
                    "const vm = require('vm');\n"
                    "const elems = new Map();\n"
                    "function mkEl(id) {\n"
                    "  if (!elems.has(id)) {\n"
                    "    const classes = new Set();\n"
                    "    elems.set(id, {\n"
                    "      id, innerHTML: '', textContent: '', value: '', checked: false, title: '', className: '',\n"
                    "      dataset: {}, style: { setProperty() {} }, attrs: {},\n"
                    "      classList: { add(c){classes.add(c);}, remove(c){classes.delete(c);}, toggle(c,f){ if(f===undefined){classes.has(c)?classes.delete(c):classes.add(c);} else if(f){classes.add(c);} else {classes.delete(c);} } },\n"
                    "      setAttribute(k,v){ this.attrs[k]=String(v); },\n"
                    "      addEventListener() {},\n"
                    "    });\n"
                    "  }\n"
                    "  return elems.get(id);\n"
                    "}\n"
                    "const listeners = {};\n"
                    "const sandbox = {\n"
                    "  console, String, Number, Boolean, Array, Object, Map, Set, Date, Math, RegExp, Promise, Error, JSON, parseInt,\n"
                    "  document: { getElementById: mkEl, documentElement: { dataset: {}, style: { colorScheme: '', setProperty() {} } } },\n"
                    "  window: { parent: { postMessage() {} }, addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); } },\n"
                    "};\n"
                    "sandbox.globalThis = sandbox;\n"
                    "vm.createContext(sandbox);\n"
                    "vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), sandbox);\n"
                    "const xss = '<img src=x onerror=alert(5)>';\n"
                    "const evilState = {\n"
                    "  ok: true, version: '0.1.3', mode: 'admin',\n"
                    "  autonomy: { mode: 'admin', authorized_roots: [xss], contract_epoch: 2, max_auto_recovery_attempts: 3 },\n"
                    "  immutable_protected_paths: [xss],\n"
                    "  checkpoints: [{ checkpoint_id: xss, label: xss, kind: xss, status: xss, file_count: xss, total_bytes: xss, created_at: 1700000000 }],\n"
                    "  decisions: [{ decision_id: xss, title: xss, choice: xss, rationale: xss, status: 'active', checkpoint_id: xss, created_at: 1700000000 }],\n"
                    "  recoveries: [{ attempt_no: xss, error_kind: xss, outcome: xss, action_taken: xss, error_sig: xss, checkpoint_id: xss, created_at: 1700000000 }],\n"
                    "  telemetry: { phase: 'RECOVER', needs_verify: true, recovery_attempts: 1, consecutive_errors: 1 },\n"
                    "};\n"
                    "(listeners.message || []).forEach(fn => fn({ data: { jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: evilState } } }));\n"
                    "const out = {};\n"
                    "for (const [id, el] of elems.entries()) { if (el.innerHTML) out[id] = String(el.innerHTML); }\n"
                    "process.stdout.write(JSON.stringify(out));\n",
                    encoding="utf-8",
                )
                r_xss = subprocess.run([node_exe, str(xss_harness), str(js_tmp)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
                assert r_xss.returncode == 0 and r_xss.stdout.strip().startswith("{"), (
                    f"P1-4 DOM XSS harness failed rc={r_xss.returncode}\nOUT:\n{r_xss.stdout}\nERR:\n{r_xss.stderr}"
                )
                rendered_dom: dict[str, str] = json.loads(r_xss.stdout)
                assert "checkpointsList" in rendered_dom and "recoveriesPane" in rendered_dom, rendered_dom.keys()
                assert "0 files" in rendered_dom["checkpointsList"], rendered_dom["checkpointsList"]
                assert "Attempt #1" in rendered_dom["recoveriesPane"], rendered_dom["recoveriesPane"]

                from html.parser import HTMLParser

                class _XssDomAuditor(HTMLParser):
                    def __init__(self) -> None:
                        super().__init__(convert_charrefs=False)
                        self.bad: list[str] = []

                    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                        t_low = tag.lower()
                        if t_low in ("img", "script", "iframe", "object", "embed", "base"):
                            self.bad.append(f"forbidden_tag:<{t_low}>")
                        for ak, _av in attrs:
                            if ak and ak.lower().startswith("on"):
                                self.bad.append(f"event_attr:{ak} on <{t_low}>")

                for el_id, el_html in rendered_dom.items():
                    assert not re.search(r"(?i)<img\b|<script\b", el_html), f"Raw injected tag in #{el_id}: {el_html}"
                    aud = _XssDomAuditor()
                    aud.feed(el_html)
                    assert not aud.bad, f"P1-4 DOM XSS audit failed in #{el_id}: {aud.bad} -> {el_html}"
                js_note = "node--check+XSS-DOM=OK"

            # 4. Official plugin.json schema strictness + /admin skill + zero duplicate hooks.json
            p_errs = check_repo_hygiene.audit_plugin_manifest("payload/plugin/plugin.json", PLUGIN_JSON_PATH.read_bytes(), expected_ver=EXPECTED_VER)
            assert not p_errs, f"plugin.json schema errors: {p_errs}"
            assert not (PLUGIN_DIR / "hooks.json").exists(), "Duplicate hooks.json inside payload/plugin/!"
            for sk_p in (ADMIN_SKILL_PATH, PLUGIN_DIR / "skills" / "admin" / "SKILL.md"):
                assert sk_p.is_file(), f"Missing {sk_p}"
                assert re.search(r"(?m)^name:\s*admin\s*$", sk_p.read_text(encoding="utf-8")), f"Bad frontmatter in {sk_p}"
            rule_p = PLUGIN_DIR / "rules" / "admin_mode.md"
            assert rule_p.is_file() and "model_decision" in rule_p.read_text(encoding="utf-8"), f"Missing model_decision rule in {rule_p}"

            return f"eager={eager_bytes}B, --admin-only={len(ao_tools)}, _ui_nonce+P1-5(sc={rpc_audit_sc_bytes}B/{rpc_state_sc_bytes}B<=8400B)+SEP-1865+CSP+{js_note}, plugin.json+/admin OK"

        run_gate("A6", "MCP App UI Panel, Exact 3,294 B Budget, Plugin Schema & /admin Skill", gate_a6, enabled)

        # ==================================================================
        # A7: CLI (admin.bat, doctor.bat, --doctor --deep) & Installer E2E
        # ==================================================================
        def gate_a7() -> str:
            a7_dir = work_root / "a7"
            home_a7 = a7_dir / "home_a7"
            ws_a7 = a7_dir / "ws" / "cli_repo"
            ws_a7.mkdir(parents=True, exist_ok=True)
            f_cli = ws_a7 / "main.py"
            f_cli.write_text("X = 1\n", encoding="utf-8")

            # 1. Install into isolated home_a7 via install.ps1 (raw repo -NoCompile) + test admin.bat & doctor.bat
            inst_ps1 = REPO_ROOT / "installer" / "install.ps1"
            uninst_ps1 = REPO_ROOT / "installer" / "uninstall.ps1"
            r_in = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(inst_ps1),
                    "-TargetHome", str(home_a7), "-Profile", "clean", "-NonInteractive", "-NoRestart", "-NoCompile",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
            )
            assert r_in.returncode == 0, f"A7 install.ps1 failed rc={r_in.returncode}\n{r_in.stdout}\n{r_in.stderr}"

            cfg_a7 = home_a7 / ".gemini" / "config"
            hooks_a7 = json.loads((cfg_a7 / "hooks.json").read_text(encoding="utf-8"))
            pre_matchers_a7 = "|".join(str(e.get("matcher", "")) for e in hooks_a7.get("quota-guard", {}).get("PreToolUse", []))
            assert "mcp_ace_admin" in pre_matchers_a7 and "mcp_ace_admin_ui_action" in pre_matchers_a7, (
                f"P0-2b missing mcp_ace_admin/mcp_ace_admin_ui_action in installed hooks.json: {pre_matchers_a7}"
            )
            st_a7 = a7_dir / "temp_a7" / "agy_quota_guard" / "state.db"
            bat_env = dict(os.environ)
            bat_env["USERPROFILE"] = str(home_a7)
            bat_env["TEMP"] = str(a7_dir / "temp_a7")
            bat_env["TMP"] = str(a7_dir / "temp_a7")
            bat_env["QUOTA_GUARD_STATE_DB"] = str(st_a7)
            bat_env["QUOTA_GUARD_EVENTS_LOG"] = str(a7_dir / "temp_a7" / "agy_quota_guard" / "quota_guard_events.jsonl")
            bat_env["ACE_CACHE_DIR"] = str(cfg_a7 / "scripts" / "ace_cache")
            bat_env["ACE_ADMIN_CONFIG_PATH"] = str(cfg_a7 / "quota_guard_config.json")
            bat_env["QUOTA_GUARD_CONFIG"] = str(cfg_a7 / "quota_guard_config.json")
            bat_env["ANTILIMITY_NO_PAUSE"] = "1"
            bat_env["PYTHONUTF8"] = "1"
            bat_env["PYTHONDONTWRITEBYTECODE"] = "1"
            (a7_dir / "temp_a7" / "agy_quota_guard").mkdir(parents=True, exist_ok=True)

            def _run_bat(bat_name: str, bat_args: list[str]) -> dict[str, Any]:
                bat_p = REPO_ROOT / "installer" / bat_name
                res = subprocess.run(
                    ["cmd.exe", "/d", "/c", str(bat_p)] + bat_args,
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    env=bat_env, timeout=30,
                )
                assert res.returncode == 0, f"{bat_name} {bat_args} rc={res.returncode}\nOUT:\n{res.stdout}\nERR:\n{res.stderr}"
                # Extract JSON block from stdout
                txt = res.stdout.strip()
                pos = txt.find("{")
                assert pos >= 0, f"No JSON in {bat_name} output: {txt!r}"
                return json.loads(txt[pos:])

            # admin.bat round-trip: status -> on <ws> -> checkpoint -> edit -> rollback -> audit -> off
            st0 = _run_bat("admin.bat", ["status", "--json"])
            assert st0["ok"] is True and st0["mode"] == "default", st0
            on_r = _run_bat("admin.bat", ["on", str(ws_a7), "--json"])
            assert on_r["ok"] is True and on_r["mode"] == "admin", on_r
            cp_r = _run_bat("admin.bat", ["checkpoint", "cli_snap", "--root", str(ws_a7), "--json"])
            assert cp_r["ok"] is True and cp_r["checkpoint_id"].startswith("chk_"), cp_r
            f_cli.write_text("X = 999\n", encoding="utf-8")
            rb_r = _run_bat("admin.bat", ["rollback", cp_r["checkpoint_id"], "--json"])
            assert rb_r["ok"] is True and f_cli.read_text(encoding="utf-8") == "X = 1\n", rb_r
            au_r = _run_bat("admin.bat", ["audit", "--json"])
            assert au_r["ok"] is True and any(c["checkpoint_id"] == cp_r["checkpoint_id"] for c in au_r.get("checkpoints", [])), au_r
            off_r = _run_bat("admin.bat", ["off", "--json"])
            assert off_r["ok"] is True and off_r["mode"] == "default", off_r

            # doctor.bat forwarding: --mode, --admin-status, --admin-audit, --doctor --deep --json
            dm_r = _run_bat("doctor.bat", ["--mode", "admin", "--root", str(ws_a7), "--json"])
            assert dm_r.get("ok") is True and dm_r.get("mode") == "admin", dm_r
            ds_r = _run_bat("doctor.bat", ["--admin-status", "--json"])
            assert ds_r.get("ok") is True and ds_r.get("mode") == "admin", ds_r
            da_r = _run_bat("doctor.bat", ["--admin-audit", "--json"])
            assert da_r.get("ok") is True, da_r
            _run_bat("doctor.bat", ["--mode", "default", "--json"])

            doc_r = _run_bat("doctor.bat", ["--doctor", "--deep", "--json"])
            assert doc_r.get("ok") is True or doc_r.get("summary", {}).get("fail", 0) == 0, doc_r

            # Clean uninstall verification on home_a7
            r_un = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(uninst_ps1),
                    "-TargetHome", str(home_a7), "-NonInteractive", "-NoRestart",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
            )
            assert r_un.returncode == 0, f"A7 uninstall.ps1 failed rc={r_un.returncode}\n{r_un.stdout}\n{r_un.stderr}"
            assert not (cfg_a7 / "ui" / "admin_panel.html").exists()
            assert not (cfg_a7 / "plugins" / "antilimity").exists()
            assert not (cfg_a7 / "skills" / "admin").exists()

            # 2. If --zip supplied, run full 9-scenario test_installer_e2e.py + strict ZIP hygiene audit
            zip_note = "zip=raw-install-verified"
            if zip_path is not None:
                r_e2e = subprocess.run(
                    [sys.executable, "-B", str(REPO_ROOT / "tests" / "test_installer_e2e.py"), "--zip", str(zip_path)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=420,
                )
                assert r_e2e.returncode == 0, f"9-scenario installer E2E failed:\n{r_e2e.stdout}\n{r_e2e.stderr}"
                z_stats, z_errs = check_repo_hygiene.audit_zip(zip_path, expected_ver=EXPECTED_VER)
                assert not z_errs, f"ZIP hygiene failed ({len(z_errs)}): {z_errs[:10]}"
                assert z_stats.get("exe_verified") and z_stats.get("manifest_verified"), z_stats
                zip_note = f"installer_E2E_9/9+ZIP_hygiene({z_stats['entries']})=PASS"

            return f"admin.bat + doctor.bat --mode/--admin-status/--deep + raw install/uninstall + {zip_note}"

        run_gate("A7", "CLI (admin.bat, doctor.bat --mode/--deep) & Installer E2E", gate_a7, enabled)

    finally:
        try:
            ace_common.get_repo_watch_manager().close_all()
            ace_common.close_all_state_pools()
            ace_common.get_hot_repo_registry().close_all()
            if hasattr(ace_vm, "_WORKER_POOL") and hasattr(ace_vm._WORKER_POOL, "shutdown_all"):
                ace_vm._WORKER_POOL.shutdown_all()
        except Exception:
            pass
        gc.collect()
        for k, v in prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if orig_qg_events is not None:
            quota_guard.EVENTS_LOG = orig_qg_events
        _cleanup_tree(work_root)

    clean_ok = not work_root.exists()
    print(f"\nSUMMARY: passed={PASS_COUNT} failed={FAIL_COUNT} skipped={SKIP_COUNT}")
    print(f"CLEANUP_DONE: {clean_ok}")
    if not clean_ok:
        return 1
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
