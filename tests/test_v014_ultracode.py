#!/usr/bin/env python3
"""
AntiLimity v0.1.4 — 7-Gate UltraCode Verification Suite (U1-U7).

Verifies every v0.1.4 UltraCode architectural, persistence, classifier-parity,
context-pack, workstream-lock, anti-thrash, Stop-audit, SEC-12 orthogonality,
MCP wire-budget, purple UI, plugin, CLI, and installer invariant:
  U1: Dual-Store "ultracode" Config, CHECK(never_elevate_permissions=1), 16-Way Concurrent
      v8/v9/v10/v11->v12 Migration, Corrupt-Triplet Self-Heal & %TEMP%-Wipe Rehydration
  U2: 44-Prompt EN+RU T0/T1/T2/T3 C++20 <-> Python Exact Classifier Parity, Hysteresis,
      < 1 ms Classifier Budget & PreInvocation Byte Budgets (0 B / <=550 B / <=720 B)
  U3: Grounded 6-Stage context_pack (<= 8,400 B, 0 spills), Durable Mission Anchor &
      PCSC v2.3 ## UltraCode Mission State (0 B OFF, <= 450 B ON, total <= 8,400 B)
  U4: Kahn's DAG Workstream Planner (overlap/cycle/path rejection, CONTRACT_COUPLING),
      Runtime SEC-12C Active Write-Lock Enforcement (C++20 & Python), Dynamic Replan &
      ace_branch Gate 1.5 CoW Wave Merge
  U5: Hypothesis/Critique Ledger, Zero-Spawn PostToolUse A->B->A Edit SHA-256 Oscillation
      + Hot-File Churn + Repeat Error -> [ULTRACODE PIVOT] (<= 420 B) & Unified Stop
      Blind-Spot Audit (cap <= 1, combined <= 2, 0 subagent/swarm trapping, 0 DB writes OFF)
  U6: 5x2 Local Permissions Orthogonality (SEC-12A/12B, 120 checks C++20+Python), Zero-Downgrade
      Subagent Routing, Exact 3,294 B Eager MCP Wire Budget, _UI_NONCE Gate, Unified Purple
      Control Panel UI Node DOM Harness (< 56 KiB, 5-mode purple shift, 0 XSS) & Plugin Schema
  U7: ultracode.bat CLI Round-Trip, doctor.bat --ultracode & --doctor --deep (17 checks, 0 FAIL),
      3-DLL PE32+ Purity, install.ps1 -UltraCode, Clean Uninstall & 10-Scenario E2E + ZIP Hygiene

Usage:
  python -B tests/test_v014_ultracode.py [--exe build/prebuilt/quota_guard_fast.exe]
         [--zip dist/AntiLimity-v0.1.4-win64.zip] [--gates U1,U2,...] [--no-strict-timing]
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
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "payload" / "scripts"
TOOLS_DIR = REPO_ROOT / "scripts"
QG_CONFIG_PATH = REPO_ROOT / "payload" / "config" / "quota_guard_config.json"
ADMIN_HTML_PATH = REPO_ROOT / "payload" / "ui" / "admin_panel.html"
PLUGIN_DIR = REPO_ROOT / "payload" / "plugin"
PLUGIN_JSON_PATH = PLUGIN_DIR / "plugin.json"
ULTRACODE_SKILL_PATH = REPO_ROOT / "payload" / "skills" / "ultracode" / "SKILL.md"
EXPECTED_VER = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()

for _p in (str(SCRIPTS_DIR), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ace_admin  # noqa: E402
import ace_branch  # noqa: E402
import ace_common  # noqa: E402
import ace_graph  # noqa: E402
import ace_mcp  # noqa: E402
import ace_pcsc  # noqa: E402
import ace_ultracode  # noqa: E402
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
ULTRACODE_TABLES = {
    "ultracode_state",
    "ultracode_sessions",
    "ultracode_missions",
    "ultracode_workstreams",
    "ultracode_hypotheses",
    "ultracode_reviews",
}
ALL_FIVE_MODES = ("request_review", "default", "auto", "turbo", "admin")
ULTRACODE_VERBATIM_DESC = (
    "Maximum adaptive intelligence, deep reasoning, advanced agent orchestration, "
    "and optimized execution for complex tasks."
)
FAKE_KNOB_NAMES = (
    "thinking_budget",
    "reasoning_effort",
    "temperature",
    "top_p",
    "max_output_tokens",
)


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


def _make_cfg(
    *,
    mode: str = "default",
    roots: list[str] | None = None,
    uc_enabled: bool = False,
    auto_overrides: dict[str, Any] | None = None,
    uc_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = json.loads(QG_CONFIG_PATH.read_text(encoding="utf-8"))
    auto = dict(cfg.get("autonomy") or ace_common.default_autonomy_config())
    auto["mode"] = mode
    auto["authorized_roots"] = list(roots or [])
    if auto_overrides:
        auto.update(auto_overrides)
    cfg["autonomy"] = auto

    uc = dict(cfg.get("ultracode") or ace_common.default_ultracode_config())
    uc["enabled"] = bool(uc_enabled)
    if uc_overrides:
        uc.update(uc_overrides)
    cfg["ultracode"] = uc
    return cfg


def _write_cfg(path: Path, cfg: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    ace_common.invalidate_autonomy_config_cache(path)
    ace_common.invalidate_ultracode_config_cache(path)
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
        except Exception:
            pass
        try:
            self.proc.wait(timeout=15)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
        finally:
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if stream and not stream.closed:
                        stream.close()
                except Exception:
                    pass


def _mcp_stdio_session(
    reqs: list[dict[str, Any]],
    *,
    extra_env: dict[str, str],
    extra_args: list[str] | None = None,
) -> list[dict[str, Any]]:
    cli = _McpStdioClient(extra_env=extra_env, extra_args=extra_args)
    out: list[dict[str, Any]] = []
    try:
        for req in reqs:
            if "id" in req:
                out.append(cli.call(req))
            else:
                cli.notify(req)
    finally:
        cli.close()
    return out


def _extract_injected_text(out_obj: dict[str, Any]) -> str:
    """Extract concatenated system message text from PreInvocation injectSteps."""
    parts: list[str] = []
    for step in (out_obj.get("injectSteps") or []):
        if not isinstance(step, dict):
            continue
        sm = step.get("systemMessage")
        if isinstance(sm, dict) and sm.get("systemMessage"):
            parts.append(str(sm["systemMessage"]))
        elif isinstance(sm, str) and sm:
            parts.append(sm)
        elif step.get("content"):
            parts.append(str(step["content"]))
        elif step.get("text"):
            parts.append(str(step["text"]))
    return "\n".join(parts)


def _seed_legacy_state_db(db_path: Path, src_uv: int) -> None:
    """Create a realistic legacy v8, v9, v10, or v11 state.db with surviving rows."""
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
            INSERT INTO conv_state(cid, last_pt) VALUES ('keep-v{src_uv}-row', {60000 + src_uv * 1000});
            """
        )
        if src_uv >= 11:
            ace_common.ensure_admin_tables(con)
            con.execute(
                "INSERT OR REPLACE INTO admin_mode_state(id, mode, forbid_os_elevation, contract_epoch, updated_at) "
                "VALUES (1, 'turbo', 1, 7, 1700000000)"
            )
        con.execute(f"PRAGMA user_version = {src_uv};")
        con.commit()
    finally:
        con.close()


def _write_transcript_with_reply(path: Path, reply_text: str, *, step: int = 2, is_swarm: bool = False) -> None:
    lines: list[dict[str, Any]] = []
    if is_swarm:
        lines.append({"step_index": 0, "type": "USER_INPUT", "text": "You are worker-1, one agent in a swarm."})
    else:
        lines.append({"step_index": 0, "type": "USER_INPUT", "text": "Refactor auth and storage modules cleanly."})
    lines.append(
        {
            "step_index": step,
            "type": "PLANNER_RESPONSE",
            "input_tokens": 2000,
            "cache_read_tokens": 18000,
            "output_tokens": 350,
            "text": reply_text,
            "response": reply_text,
            "tool_calls": [],
        }
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n", encoding="utf-8")


def _cleanup_tree(root: Path) -> None:
    if not root.exists():
        return
    for d, _dirs, files in os.walk(root):
        for fn in files:
            try:
                os.chmod(Path(d) / fn, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
    for _ in range(5):
        try:
            shutil.rmtree(root)
            break
        except OSError:
            gc.collect()
            time.sleep(0.15)


# 44 Golden EN+RU Prompts for Gate U2 (exact Blueprint §4.1 integer classifier parity!)
# Each entry: (label, prompt, expected_tier, kwargs)
GOLDEN_CLASSIFIER_CORPUS: list[tuple[str, str, str, dict[str, Any]]] = [
    # --- T0 Direct (11 prompts: typos, renames, short Q&A, giant-monorepo trivial) ---
    ("t0-en-typo", "Fix typo in README.md", "T0", {}),
    ("t0-en-giant-repo-typo", "Fix typo in README.md", "T0", {"repo_file_count": 5000, "distinct_modules": 10, "cached_max_impact": 50}),
    ("t0-en-rename", "Rename helper var in util.py", "T0", {"repo_file_count": 400}),
    ("t0-en-oneliner", "Quick fix one-liner comment in app.py", "T0", {}),
    ("t0-en-bump", "Update version string in VERSION", "T0", {}),
    ("t0-en-qa-what", "What does load_ultracode_config return?", "T0", {"repo_file_count": 350}),
    ("t0-en-qa-where", "Where is validate_safe_rel_or_abs_path defined?", "T0", {}),
    ("t0-ru-typo", "Исправь опечатку в комментарии parser.py", "T0", {"repo_file_count": 1200, "distinct_modules": 6}),
    ("t0-ru-rename", "Просто поменяй имя переменной в utils.py", "T0", {}),
    ("t0-ru-qa-how", "Как работает кеширование в ace_common.py?", "T0", {"repo_file_count": 500}),
    ("t0-ru-qa-where", "Где находится схема SQLite?", "T0", {}),
    # --- T1 Focused (11 prompts: single-feature implement/fix + moderate refs/structure -> score 25..49) ---
    ("t1-en-impl-1", "Implement timeout validation across client modules:\n1. Validate connect and read timeout ranges in src/client.py\n2. Load defaults from src/config.py and src/defaults.json\n3. Add unit tests in tests/test_client.py", "T1", {"repo_file_count": 60, "distinct_modules": 2}),
    ("t1-en-fix-1", "Fix pagination offset calculation:\n1. Clamp negative page indices in api/orders.py\n2. Update response model in api/schemas.py and api/validators.py\n3. Add regression tests in tests/test_orders.py", "T1", {"repo_file_count": 60, "distinct_modules": 2}),
    ("t1-en-opt-1", "Optimize CSV export memory usage:\n1. Stream rows lazily in reports/export.py\n2. Avoid intermediate list copy in reports/serializer.py and reports/buffer.py\n3. Add test coverage in tests/test_export.py", "T1", {"repo_file_count": 80, "distinct_modules": 2}),
    ("t1-en-bench-1", "Add benchmark helper for parser latency:\n1. Collect p50 and p95 timings in bench/run_bench.py\n2. Emit JSON summary in bench/metrics.py and bench/report.py\n3. Verify schema in tests/test_bench.py", "T1", {"repo_file_count": 60, "distinct_modules": 2}),
    ("t1-en-support-1", "Add support for YAML config overrides:\n1. Parse YAML files in cfg/loader.py\n2. Validate keys in cfg/schema.py and cfg/defaults.json\n3. Add test suite coverage in tests/test_cfg.py", "T1", {"repo_file_count": 60, "distinct_modules": 2}),
    ("t1-en-debug-1", "Debug HTTP 400 validation failure on upload:\n1. Handle filenames with spaces in handlers/upload.py\n2. Update MIME rules in handlers/validator.py and handlers/errors.py\n3. Add tests in tests/test_upload.py", "T1", {"repo_file_count": 70, "distinct_modules": 2}),
    ("t1-en-list-1", "Implement CLI export flags:\n1. Add --output-mode json option in cli/main.py\n2. Add --output path support in cli/writer.py and cli/args.py\n3. Cover both flags in tests/test_cli.py", "T1", {"repo_file_count": 55, "distinct_modules": 2}),
    ("t1-ru-impl-1", "Реализуй поддержку экспорта отчёта:\n1. Добавь сериализацию в src/export.py\n2. Обнови рендер в src/render.py и src/models.py\n3. Добавь тесты в tests/test_export.py", "T1", {"repo_file_count": 60, "distinct_modules": 2}),
    ("t1-ru-fix-1", "Исправь обработку пустого списка пользователей:\n1. Верни корректный ответ в api/users.py\n2. Обнови фильтры в api/filters.py и api/schemas.py\n3. Добавь проверку в tests/test_users.py", "T1", {"repo_file_count": 60, "distinct_modules": 2}),
    ("t1-ru-opt-1", "Оптимизируй загрузку локального кеша:\n1. Добавь ленивое чтение в core/cache.py\n2. Сократи аллокации в core/loader.py и core/index.py\n3. Добавь бенчмарк в bench/cache_bench.py", "T1", {"repo_file_count": 75, "distinct_modules": 2}),
    ("t1-ru-add-1", "Добавь валидацию схемы JSON конфига:\n- Проверь обязательные ключи в cfg/check.py\n- Добавь нормализацию в cfg/norm.py и cfg/defaults.json\n- Покрой тестами в tests/test_norm.py", "T1", {"repo_file_count": 55, "distinct_modules": 2}),
    # --- T2 Deep (11 prompts: single-file concurrency/security/refactor + high-score single-file clamped from T3!) ---
    ("t2-en-single-file-clamp", "Perform an adversarial security audit and root-cause refactor of the subtle race condition, deadlock, and TOCTOU memory leak invariant regression inside engine.cpp:\n1. Eliminate AB-BA deadlock\n2. Fix TOCTOU handle leak\n3. Harden against injection bypass\n4. Preserve edge case invariants\n5. Verify zero corruption", "T2", {"repo_file_count": 350, "distinct_modules": 1, "cached_max_impact": 15, "consecutive_errors": 2}),
    ("t2-en-race", "Find the root cause of the subtle race condition and deadlock and refactor worker_pool.py and queue_mgr.py:\n1. Preserve thread-safe invariants\n2. Prevent stale lock release\n3. Add stress regression tests", "T2", {"repo_file_count": 120, "distinct_modules": 2, "cached_max_impact": 12}),
    ("t2-en-security", "Run a security audit and hardening pass on auth/token.py and auth/session.py to block injection and bypass edge cases", "T2", {"repo_file_count": 100, "distinct_modules": 2, "cached_max_impact": 8}),
    ("t2-en-refactor", "Refactor and decouple the SQLite migration schema change in db/migrate.py and db/pool.py avoiding regression and corruption", "T2", {"repo_file_count": 90, "distinct_modules": 2, "cached_max_impact": 10}),
    ("t2-en-memleak", "Investigate subtle handle leak and memory leak regression and refactor native/watcher.cpp and native/handle.h:\n1. Trace overlapped I/O\n2. Fix race condition on cancel\n3. Verify corner case cleanup", "T2", {"repo_file_count": 100, "distinct_modules": 2, "cached_max_impact": 10}),
    ("t2-en-flaky", "Diagnose flaky root-cause regression and TOCTOU invariant violation and refactor storage/wal.py and storage/lock.py:\n1. Trace lock contention\n2. Prevent WAL corruption\n3. Add deterministic verification", "T2", {"repo_file_count": 150, "distinct_modules": 2, "cached_max_impact": 12}),
    ("t2-en-err-escalate", "Fix subtle deadlock and refactor retry logic in sync/runner.py and sync/state.py", "T2", {"repo_file_count": 60, "distinct_modules": 2, "consecutive_errors": 2}),
    ("t2-ru-race", "Найди первопричину гонки потоков, дедлока и проведи рефакторинг core/pool.py и core/lock.py:\n1. Сохрани все инварианты\n2. Устрани утечку дескрипторов\n3. Проверь краевые случаи под нагрузкой", "T2", {"repo_file_count": 120, "distinct_modules": 2, "cached_max_impact": 12}),
    ("t2-ru-security", "Проведи аудит безопасности и рефакторинг уязвимостей обхода проверок в sec/guard.py и sec/paths.py:\n1. Проверь канонизацию путей\n2. Закрой инварианты изоляции\n3. Покрой тестами регрессий", "T2", {"repo_file_count": 100, "distinct_modules": 2, "cached_max_impact": 12}),
    ("t2-ru-refactor", "Выполни рефакторинг и декомпозицию миграции схемы в db/schema.py и db/wal.py без регрессий на краевых случаях", "T2", {"repo_file_count": 110, "distinct_modules": 2, "cached_max_impact": 11}),
    ("t2-ru-single-clamp", "Выполни глубокий аудит безопасности и архитектурный рефакторинг тонкой гонки потоков, дедлока и утечки дескрипторов в одном файле engine.cpp:\n1. Устрани дедлок\n2. Исправь инвариант\n3. Закрой обход проверки\n4. Убери утечку\n5. Проверь краевые случаи", "T2", {"repo_file_count": 400, "distinct_modules": 1, "cached_max_impact": 14, "consecutive_errors": 2}),
    # --- T3 Swarm (11 prompts: multi-module/parallel/cross-subsystem high complexity with t3_parallel_ok=True) ---
    ("t3-en-parallel-arch", "Architect and execute a parallel multi-module refactor and security hardening migration across auth/core.py, db/wal.py, mcp/server.py, and hooks/guard.cpp:\n1. Eliminate race condition and TOCTOU vulnerabilities\n2. Redesign schema migration invariants\n3. Coordinate disjoint workstreams\n4. Audit adversarial bypass edge cases\n5. Verify end-to-end stability", "T3", {"repo_file_count": 400, "distinct_modules": 4, "cached_max_impact": 15}),
    ("t3-en-swarm-stabilize", "Run a cross-subsystem swarm stabilization and security audit across all modules (src/a.py, src/b.py, src/c.py, src/d.py, src/e.py):\n1. Fix deadlock and handle leak regressions\n2. Refactor coupled architecture\n3. Add adversarial fuzz hardening\n4. Run end-to-end verification", "T3", {"repo_file_count": 350, "distinct_modules": 5, "cached_max_impact": 14}),
    ("t3-en-multi-agent", "Launch multi-agent parallel workstreams to redesign and migrate core/engine.py, core/cache.py, net/proto.py, and ui/panel.html:\n1. Resolve subtle concurrency corruption\n2. Enforce security invariants\n3. Decouple cross-module dependencies\n4. Verify zero regressions\n5. Produce audit report", "T3", {"repo_file_count": 500, "distinct_modules": 4, "cached_max_impact": 20}),
    ("t3-en-codebase-audit", "Perform an end-to-end adversarial security audit and refactor across the codebase touching api/v1.py, api/auth.py, store/sql.py, worker/pool.py, and cli/main.py:\n1. Fix sandbox escape and injection vulnerabilities\n2. Fix flaky deadlock invariants\n3. Modularize all subsystems\n4. Verify regressions", "T3", {"repo_file_count": 600, "distinct_modules": 5, "cached_max_impact": 18}),
    ("t3-en-rewrite-migration", "Rewrite and migrate the cross-module state engine in parallel across state/db.py, state/wal.py, hooks/fast.cpp, hooks/py.py, and tests/e2e.py:\n1. Fix corruption and race condition\n2. Harden security boundaries\n3. Stabilize all subsystems end-to-end\n4. Eliminate memory leaks\n5. Validate invariants", "T3", {"repo_file_count": 320, "distinct_modules": 4, "cached_max_impact": 12}),
    ("t3-en-runtime-escalation", "Coordinate parallel cross-module debugging and refactor across mod_a/x.py, mod_b/y.py, mod_c/z.py, mod_d/w.py to fix deadlock and security vulnerability:\n1. Isolate root cause\n2. Harden invariants\n3. Verify all modules", "T3", {"repo_file_count": 350, "distinct_modules": 4, "cached_max_impact": 12, "consecutive_errors": 2}),
    ("t3-ru-parallel-arch", "Спроектируй и выполни параллельный мультимодульный рефакторинг и аудит безопасности по всему проекту в auth/a.py, db/b.py, mcp/c.py и hooks/d.cpp:\n1. Устрани гонку потоков и дедлок\n2. Перепиши миграцию схемы с инвариантами\n3. Разведи параллельные ветки\n4. Закрой уязвимости обхода\n5. Проверь стабилизацию всех модулей", "T3", {"repo_file_count": 400, "distinct_modules": 4, "cached_max_impact": 15}),
    ("t3-ru-multiagent", "Запусти мультиагентную декомпозицию и стабилизацию всех модулей (core/a.py, core/b.py, net/c.py, ui/d.html, cli/e.py):\n1. Найди первопричину регрессии и утечки памяти\n2. Выполни архитектурную миграцию\n3. Проведи аудит безопасности\n4. Проверь краевые случаи\n5. Слей результаты без конфликтов", "T3", {"repo_file_count": 450, "distinct_modules": 5, "cached_max_impact": 16}),
    ("t3-ru-security-mig", "Проведи параллельный аудит безопасности и архитектурный рефакторинг по всему проекту (sec/a.py, sec/b.py, db/c.py, native/d.cpp):\n1. Исправь уязвимости обхода\n2. Устрани многопоточные гонки и инварианты\n3. Декомпозируй все модули\n4. Проверь отсутствие регрессий", "T3", {"repo_file_count": 380, "distinct_modules": 4, "cached_max_impact": 14}),
    ("t3-ru-cross-subsys", "Выполни переписывание и миграцию всех модулей параллельно в pkg1/a.py, pkg2/b.py, pkg3/c.py, pkg4/d.py и tests/e.py:\n1. Устрани дедлок и утечку дескрипторов\n2. Проведи аудит безопасности\n3. Обеспечь стабилизацию по всему проекту\n4. Сохрани все инварианты", "T3", {"repo_file_count": 310, "distinct_modules": 4, "cached_max_impact": 13}),
    ("t3-en-active-ws", "Refactor architecture and fix subtle concurrency regression across pkg_a/core.py, pkg_b/store.py, pkg_c/net.py, pkg_d/api.py with security hardening:\n1. Fix deadlock\n2. Enforce invariants\n3. Audit vulnerabilities\n4. Complete migration", "T3", {"repo_file_count": 350, "distinct_modules": 4, "cached_max_impact": 15, "active_workstreams": 2}),
]


def main() -> int:
    ap = argparse.ArgumentParser(description=f"AntiLimity v{EXPECTED_VER} 7-gate UltraCode verification suite (U1-U7)")
    ap.add_argument("--exe", default="", help="Optional path to compiled quota_guard_fast.exe")
    ap.add_argument("--zip", default="", help=f"Optional path to AntiLimity-v{EXPECTED_VER}-win64.zip for full U7 E2E")
    ap.add_argument("--gates", default="", help="Comma-separated gate subset (e.g. U1,U2,U6)")
    ap.add_argument("--no-strict-timing", action="store_true", help="Relax strict latency thresholds on busy hosts")
    args = ap.parse_args()

    exe_path: Path | None = Path(args.exe).resolve() if args.exe else None
    if exe_path is not None and not exe_path.is_file():
        print(f"ERROR: --exe not found: {exe_path}")
        return 2
    zip_path: Path | None = Path(args.zip).resolve() if args.zip else None
    if zip_path is not None and not zip_path.is_file():
        print(f"ERROR: --zip not found: {zip_path}")
        return 2

    enabled: set[str] | None = None
    if args.gates.strip():
        enabled = {g.strip().upper() for g in args.gates.split(",") if g.strip()}

    work_root = Path(tempfile.mkdtemp(prefix="antilimity_v014_"))
    prev_env: dict[str, str | None] = {}
    orig_qg_events = getattr(quota_guard, "EVENTS_LOG", None)

    print(
        f"=== AntiLimity v{EXPECTED_VER} UltraCode 7-Gate Verification Suite "
        f"(exe={exe_path.name if exe_path else 'none'}, zip={zip_path.name if zip_path else 'none'}) ==="
    )

    try:
        iso_cache = work_root / "ace_cache"
        iso_cache.mkdir(parents=True, exist_ok=True)
        iso_state = work_root / "state.db"
        iso_events = work_root / "events.jsonl"
        iso_cfg = _write_cfg(work_root / "base_cfg.json", _make_cfg(mode="default", uc_enabled=False))

        for k, v in (
            ("ACE_CACHE_DIR", str(iso_cache)),
            ("QUOTA_GUARD_STATE_DB", str(iso_state)),
            ("QUOTA_GUARD_EVENTS_LOG", str(iso_events)),
            ("QUOTA_GUARD_CONFIG", str(iso_cfg)),
            ("ACE_ADMIN_CONFIG_PATH", str(iso_cfg)),
            ("PYTHONDONTWRITEBYTECODE", "1"),
            ("PYTHONUTF8", "1"),
        ):
            prev_env[k] = os.environ.get(k)
            os.environ[k] = v
        quota_guard.EVENTS_LOG = iso_events

        # ==================================================================
        # U1: Dual-Store Config, CHECK(never_elevate_permissions=1),
        #     16-Way Concurrent v8/v9/v10/v11->v12 Migration, Corrupt Heal &
        #     %TEMP%-Wipe Rehydration
        # ==================================================================
        def gate_u1() -> str:
            u1_dir = work_root / "u1"
            u1_repo = u1_dir / "ws" / "u1_repo"
            u1_repo.mkdir(parents=True, exist_ok=True)
            (u1_repo / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")

            # 1. Verify shipping quota_guard_config.json defaults & INV-1 (zero fake model knobs)
            ship_cfg = json.loads(QG_CONFIG_PATH.read_text(encoding="utf-8"))
            assert ship_cfg.get("version") == EXPECTED_VER and ship_cfg.get("release") == EXPECTED_VER, ship_cfg
            uc_def = ship_cfg.get("ultracode")
            assert isinstance(uc_def, dict), f"Missing ultracode block: {ship_cfg}"
            assert uc_def.get("enabled") is False, uc_def
            assert uc_def.get("auto_complexity_routing") is True, uc_def
            assert uc_def.get("max_tier") == "T3" and uc_def.get("pinned_tier") == "", uc_def
            assert uc_def.get("context_pack_max_bytes") == 8400, uc_def
            assert uc_def.get("pre_inv_max_bytes") == 550 and uc_def.get("combined_pre_inv_max_bytes") == 720, uc_def
            assert uc_def.get("anti_thrash_enabled") is True and uc_def.get("oscillation_window") == 6, uc_def
            assert uc_def.get("reread_thrash_threshold") == 3 and uc_def.get("blind_spot_audit_enabled") is True, uc_def
            assert uc_def.get("max_blind_spot_audits_per_turn") == 1, uc_def
            assert uc_def.get("workstream_lock_enforcement") is True and uc_def.get("smart_subagent_routing") is True, uc_def
            assert uc_def.get("never_elevate_permissions") is True, uc_def
            cfg_flat = json.dumps(ship_cfg).lower()
            for fake in FAKE_KNOB_NAMES:
                assert fake not in cfg_flat, f"INV-1 violation: fake model knob {fake!r} found in quota_guard_config.json!"

            # 2. Normalization clamping & immutable SEC-12A/12B rejection
            normed = ace_common.normalize_ultracode_config(
                {
                    "enabled": True,
                    "never_elevate_permissions": False,
                    "max_tier": "T99",
                    "pinned_tier": "INVALID",
                    "context_pack_max_bytes": 999999,
                    "pre_inv_max_bytes": 50,
                    "combined_pre_inv_max_bytes": 9999,
                    "oscillation_window": 1,
                    "reread_thrash_threshold": 99,
                    "max_blind_spot_audits_per_turn": 9,
                }
            )
            assert normed["never_elevate_permissions"] is True, normed
            assert normed["max_tier"] == "T3" and normed["pinned_tier"] == "", normed
            assert normed["context_pack_max_bytes"] == 8400, normed
            assert normed["pre_inv_max_bytes"] == 256 and normed["combined_pre_inv_max_bytes"] == 800, normed
            assert normed["oscillation_window"] == 4 and normed["reread_thrash_threshold"] == 10, normed
            assert normed["max_blind_spot_audits_per_turn"] == 2, normed

            cfg_p = _write_cfg(u1_dir / "cfg.json", _make_cfg(mode="turbo", roots=[str(u1_repo)], uc_enabled=False))
            ace_db = u1_dir / "ace_cache" / "ace_state.db"
            ace_db.parent.mkdir(parents=True, exist_ok=True)
            state_db = u1_dir / "state.db"

            rej_a = ace_ultracode.set_ultracode_enabled(
                True,
                policy_updates={"never_elevate_permissions": False},
                updated_by="test_u1",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rej_a.get("ok") is False and "SEC-12A" in str(rej_a.get("error", "")), rej_a

            rej_b = ace_ultracode.set_ultracode_enabled(
                True,
                policy_updates={"mode": "admin"},
                updated_by="test_u1",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rej_b.get("ok") is False and "SEC-12B" in str(rej_b.get("error", "")), rej_b

            # Dual-store persistence & monotonicity (must NEVER touch autonomy.mode == "turbo"!)
            r_on = ace_ultracode.set_ultracode_enabled(
                True,
                pinned_tier="T2",
                updated_by="test_u1",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert r_on.get("ok") is True and r_on.get("enabled") is True, r_on
            ep1 = int(r_on["config_epoch"])
            disk_cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
            assert disk_cfg["autonomy"]["mode"] == "turbo", f"set_ultracode_enabled mutated autonomy: {disk_cfg['autonomy']}"
            assert disk_cfg["ultracode"]["enabled"] is True and disk_cfg["ultracode"]["pinned_tier"] == "T2", disk_cfg["ultracode"]

            r_off = ace_ultracode.set_ultracode_enabled(
                False,
                pinned_tier="",
                updated_by="test_u1",
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert r_off.get("ok") is True and r_off.get("enabled") is False and int(r_off["config_epoch"]) > ep1, r_off

            # 3. SQLite CHECK(never_elevate_permissions = 1) enforcement on BOTH ace_state.db and state.db
            for dbp in (ace_db, state_db):
                con = sqlite3.connect(str(dbp))
                try:
                    tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    assert ULTRACODE_TABLES.issubset(tabs), f"Missing ultracode tables in {dbp.name}: {ULTRACODE_TABLES - tabs}"
                    caught = False
                    try:
                        con.execute("UPDATE ultracode_state SET never_elevate_permissions = 0 WHERE id = 1")
                        con.commit()
                    except sqlite3.IntegrityError:
                        caught = True
                    assert caught, f"CHECK(never_elevate_permissions = 1) NOT enforced in {dbp.name}!"
                finally:
                    con.close()

            # 4. 16-way concurrent v8 / v9 / v10 / v11 -> v12 migration (0 drops, 100% row survival)
            for src_uv in (8, 9, 10, 11):
                mig_db = u1_dir / f"mig_v{src_uv}_to_v12.db"
                _seed_legacy_state_db(mig_db, src_uv)
                mig_cfg = _write_cfg(u1_dir / f"mig_cfg_{src_uv}.json", _make_cfg(mode="default", uc_enabled=False))

                def _mig_worker(wid: int) -> None:
                    pl = {"conversationId": f"mig12-{src_uv}-{wid}", "toolCall": {"name": "mcp_ace_read", "args": {"path": f"m{wid}.py"}}}
                    if exe_path is not None and wid % 4 != 0:
                        out, _ = _call_hook_exe(exe_path, "pre_tool", pl, cfg_path=mig_cfg, state_db=mig_db, ace_db=ace_db)
                    else:
                        out = _call_hook_py("pre_tool", pl, cfg_path=mig_cfg, state_db=mig_db, ace_db=ace_db)
                    assert out.get("decision") == "allow", out

                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    futs = [pool.submit(_mig_worker, wid) for wid in range(16)]
                    for fut in concurrent.futures.as_completed(futs):
                        fut.result()

                con = sqlite3.connect(str(mig_db))
                try:
                    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                    uv = con.execute("PRAGMA user_version").fetchone()[0]
                    assert uv == 12, f"v{src_uv}->v12 migration got user_version={uv}"
                    tabs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    assert ULTRACODE_TABLES.issubset(tabs), f"Missing ultracode tables after v{src_uv}->v12: {ULTRACODE_TABLES - tabs}"
                    assert ADMIN_TABLES.issubset(tabs), f"Missing admin tables after v{src_uv}->v12: {ADMIN_TABLES - tabs}"
                    kept = con.execute(f"SELECT last_pt FROM conv_state WHERE cid='keep-v{src_uv}-row'").fetchone()
                    assert kept == (60000 + src_uv * 1000,), f"Lost conv_state row in v{src_uv}->v12: {kept}"
                    if src_uv >= 11:
                        adm_row = con.execute("SELECT mode, contract_epoch FROM admin_mode_state WHERE id=1").fetchone()
                        assert adm_row == ("turbo", 7), f"Lost admin_mode_state row in v11->v12: {adm_row}"
                finally:
                    con.close()

            # 5. Corrupt-triplet self-heal -> clean WAL v12 (native if available, else Python)
            c_db = u1_dir / "corrupt_v12.db"
            c_db.write_bytes(b"CORRUPTED_V12_HEADER" * 128)
            Path(str(c_db) + "-wal").write_bytes(b"\x37\x7f\x06\x82" + b"\xAB\xCD" * 256)
            pl_heal = {"conversationId": "cid-heal-v12", "toolCall": {"name": "mcp_ace_read", "args": {"path": "h.py"}}}
            if exe_path is not None:
                out_h, _ = _call_hook_exe(exe_path, "pre_tool", pl_heal, cfg_path=cfg_p, state_db=c_db, ace_db=ace_db)
            else:
                out_h = _call_hook_py("pre_tool", pl_heal, cfg_path=cfg_p, state_db=c_db, ace_db=ace_db)
            assert out_h.get("decision") in ("allow", "auto_approve"), out_h
            ch = sqlite3.connect(str(c_db))
            try:
                assert ch.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                assert ch.execute("PRAGMA user_version").fetchone()[0] == 12
                tabs_h = {r[0] for r in ch.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                assert ULTRACODE_TABLES.issubset(tabs_h) and ADMIN_TABLES.issubset(tabs_h)
            finally:
                ch.close()

            # 6. %TEMP%-wipe auto-rehydration of active Mission Anchor, Workstream & Hypothesis from durable ace_state.db
            hyd_cid = "cid-u1-rehydrate"
            ace_ultracode.set_ultracode_enabled(
                True, updated_by="test_u1", config_path=str(cfg_p), state_db=str(state_db), ace_db=str(ace_db)
            )
            msn = ace_ultracode.set_mission(
                hyd_cid,
                str(u1_repo),
                goal="Deliver resilient WAL v12 rehydration",
                acceptance_criteria=["Rehydrate mission after TEMP wipe"],
                non_negotiables=["Zero fake knobs"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert msn.get("ok") is True and str(msn.get("mission_id", "")).startswith("msn_"), msn
            ws_plan = ace_ultracode.plan_workstreams(
                str(u1_repo),
                [{"name": "ws_core", "mode": "read_write", "write_globs": ["app.py"], "goal": "Update app"}],
                cid=hyd_cid,
                mission_id=msn["mission_id"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert ws_plan.get("ok") is True and len(ws_plan.get("workstreams", [])) == 1, ws_plan
            ws_id = ws_plan["workstreams"][0]["workstream_id"]
            clm = ace_ultracode.claim_workstream(ws_id, "worker-rehyd", state_db=str(state_db), ace_db=str(ace_db))
            assert clm.get("ok") is True, clm
            hyp = ace_ultracode.record_hypothesis(
                hyd_cid,
                str(u1_repo),
                statement="WAL wipe drops hot state.db only",
                prediction="Rehydration restores all rows from ace_state.db",
                mission_id=msn["mission_id"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert hyp.get("ok") is True and str(hyp.get("hyp_id", "")).startswith("hyp_"), hyp

            # Wipe hot state.db completely!
            for suf in ("", "-wal", "-shm"):
                p_rm = Path(str(state_db) + suf)
                if p_rm.exists():
                    p_rm.unlink()
            assert not state_db.exists()

            rehyd_st = ace_ultracode.get_ultracode_status(
                hyd_cid,
                str(u1_repo),
                config_path=str(cfg_p),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rehyd_st.get("ok") is True and rehyd_st.get("enabled") is True, rehyd_st
            assert (rehyd_st.get("mission") or {}).get("mission_id") == msn["mission_id"], rehyd_st
            assert any(w.get("workstream_id") == ws_id for w in rehyd_st.get("workstreams", [])), rehyd_st
            assert any(h.get("hyp_id") == hyp["hyp_id"] for h in rehyd_st.get("hypotheses", [])), rehyd_st

            # Also verify PreInvocation rehydrates hot state.db cleanly
            pi_rehyd = ace_ultracode.format_ultracode_pre_invocation(
                hyd_cid,
                {
                    "conversationId": hyd_cid,
                    "workspacePaths": [str(u1_repo)],
                    "lastUserInput": "Refactor and audit concurrency invariants across app.py and db.py",
                },
                cfg=json.loads(cfg_p.read_text(encoding="utf-8")),
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert pi_rehyd.get("ok", True) is not False and state_db.is_file(), pi_rehyd
            return "dual-store + CHECK(never_elevate=1) + 16-way v8/9/10/11->v12 + corrupt-heal + %TEMP% rehydration OK"

        run_gate("U1", "Dual-Store Config, WAL v12 16-Way Migration, Corrupt Heal & Rehydration", gate_u1, enabled)

        # ==================================================================
        # U2: 44-Prompt EN+RU T0/T1/T2/T3 C++20 <-> Python Exact Parity,
        #     Hysteresis, Latency & PreInvocation Byte Budgets
        # ==================================================================
        def gate_u2() -> str:
            u2_dir = work_root / "u2"
            u2_repo = u2_dir / "ws" / "u2_repo"
            u2_repo.mkdir(parents=True, exist_ok=True)
            (u2_repo / "main.py").write_text("x = 1\n", encoding="utf-8")
            ace_db = u2_dir / "ace_cache" / "ace_state.db"
            ace_db.parent.mkdir(parents=True, exist_ok=True)
            state_db = u2_dir / "state.db"

            # 1. Verify all 44 golden EN+RU prompts in Python (+ measure Python classifier latency)
            py_times_ms: list[float] = []
            py_results: dict[str, dict[str, Any]] = {}
            for lbl, prompt, exp_tier, kw in GOLDEN_CLASSIFIER_CORPUS:
                t0 = time.perf_counter()
                res = ace_ultracode.classify_complexity(prompt, **kw)
                py_times_ms.append((time.perf_counter() - t0) * 1000.0)
                assert res["tier"] == exp_tier, f"[{lbl}] expected {exp_tier}, got {res}"
                if lbl == "t2-en-single-file-clamp" or lbl == "t2-ru-single-clamp":
                    assert res["t3_parallel_ok"] is False and res["tier"] == "T2", f"[{lbl}] failed T2 clamp: {res}"
                if lbl == "t0-en-giant-repo-typo":
                    assert res["tier"] == "T0" and res["score"] <= 24, f"[{lbl}] giant-repo typo escalated: {res}"
                py_results[lbl] = res

            py_p95 = sorted(py_times_ms)[int(len(py_times_ms) * 0.95)]

            # 2. Verify 100% C++20 <-> Python exact (tier, score) parity across ALL 44 prompts!
            cpp_parity_count = 0
            cpp_lat_note = "cpp=py-only"
            if exe_path is not None:
                uc_on_cfg = _write_cfg(u2_dir / "uc_on.json", _make_cfg(mode="default", roots=[str(u2_repo)], uc_enabled=True))
                par_db = u2_dir / "parity.db"
                # Ensure WAL v12 tables exist before seeding per-prompt topology/runtime signals
                _call_hook_exe(
                    exe_path,
                    "pre_invocation",
                    {"conversationId": "cid-u2-init", "workspacePaths": [str(u2_repo)]},
                    cfg_path=uc_on_cfg,
                    state_db=par_db,
                    ace_db=ace_db,
                )
                cpp_wall_ms: list[float] = []
                for idx, (lbl, prompt, _exp_tier, kw) in enumerate(GOLDEN_CLASSIFIER_CORPUS):
                    cid_p = f"cid-u2-par-{idx}"
                    # Seed exact topology/runtime columns in ultracode_sessions when specified
                    if any(k in kw for k in ("repo_file_count", "distinct_modules", "cached_max_impact", "consecutive_errors", "active_workstreams")):
                        con = sqlite3.connect(str(par_db))
                        try:
                            con.execute(
                                """
                                INSERT OR REPLACE INTO ultracode_sessions(
                                    cid, root_cid, repo_root, tier, tier_score,
                                    repo_file_count, distinct_modules_count, cached_max_impact,
                                    consecutive_errors, updated_at
                                ) VALUES (?, ?, ?, 'T0', 0, ?, ?, ?, ?, ?)
                                """,
                                (
                                    cid_p,
                                    cid_p,
                                    str(u2_repo),
                                    int(kw.get("repo_file_count", 0)),
                                    int(kw.get("distinct_modules", 0)),
                                    int(kw.get("cached_max_impact", 0)),
                                    int(kw.get("consecutive_errors", 0)),
                                    int(time.time()),
                                ),
                            )
                            if int(kw.get("active_workstreams", 0)) > 0:
                                rid, _ = ace_common.ace_repo_id(str(u2_repo))
                                con.execute("UPDATE ultracode_sessions SET repo_id = ? WHERE cid = ?", (rid, cid_p))
                                for wi in range(int(kw["active_workstreams"])):
                                    con.execute(
                                        """
                                        INSERT OR REPLACE INTO ultracode_workstreams(
                                            workstream_id, cid, repo_id, repo_root, name, wave,
                                            owner_cid, mode, status, updated_at
                                        ) VALUES (?, ?, ?, ?, ?, 1, ?, 'read_write', 'running', ?)
                                        """,
                                        (f"ws_par_{idx}_{wi}", cid_p, rid, str(u2_repo), f"w{wi}", f"own_{wi}", int(time.time())),
                                    )
                            con.commit()
                        finally:
                            con.close()

                    _out_p, dt_ms = _call_hook_exe(
                        exe_path,
                        "pre_invocation",
                        {
                            "conversationId": cid_p,
                            "workspacePaths": [str(u2_repo)],
                            "lastUserInput": prompt,
                        },
                        cfg_path=uc_on_cfg,
                        state_db=par_db,
                        ace_db=ace_db,
                    )
                    cpp_wall_ms.append(dt_ms)
                    con = sqlite3.connect(str(par_db))
                    try:
                        row = con.execute(
                            "SELECT tier, tier_score FROM ultracode_sessions WHERE cid = ?", (cid_p,)
                        ).fetchone()
                    finally:
                        con.close()
                    assert row is not None, f"[{lbl}] C++20 did not persist ultracode_sessions row!"
                    cpp_tier, cpp_score = str(row[0]), int(row[1])
                    py_r = py_results[lbl]
                    assert (cpp_tier, cpp_score) == (py_r["tier"], py_r["score"]), (
                        f"[{lbl}] C++20 ({cpp_tier}, {cpp_score}) != Python ({py_r['tier']}, {py_r['score']})! "
                        f"py_detail={py_r}"
                    )
                    cpp_parity_count += 1

                # Also check if native self_check reports sub-ms in-process classify benchmark
                sc_res = subprocess.run(
                    [str(exe_path), "self_check", "--fast"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
                )
                assert sc_res.returncode == 0, sc_res.stderr
                sc_json = json.loads(sc_res.stdout.strip())
                if "classify_p95_ms" in sc_json:
                    assert float(sc_json["classify_p95_ms"]) < 1.0, f"C++20 classifier p95 >= 1.0 ms: {sc_json}"
                    cpp_lat_note = f"cpp_parity={cpp_parity_count}/{len(GOLDEN_CLASSIFIER_CORPUS)}, cls_p95={sc_json['classify_p95_ms']:.3f}ms"
                else:
                    cpp_p50 = statistics.median(cpp_wall_ms)
                    cpp_lat_note = f"cpp_parity={cpp_parity_count}/{len(GOLDEN_CLASSIFIER_CORPUS)}, wall_p50={cpp_p50:.1f}ms"

            # 3. Verify pinned_tier, max_tier clamp & asymmetric hysteresis (-10 pt deadband + dwell >= 2)
            r_pin = ace_ultracode.classify_complexity("Fix typo in README.md", pinned_tier="T3")
            assert r_pin["tier"] == "T3", r_pin
            r_max = ace_ultracode.classify_complexity(GOLDEN_CLASSIFIER_CORPUS[-1][1], max_tier="T1", **GOLDEN_CLASSIFIER_CORPUS[-1][3])
            assert r_max["tier"] == "T1", r_max

            # Immediate promotion (0-turn lag)
            r_up = ace_ultracode.classify_complexity(
                GOLDEN_CLASSIFIER_CORPUS[22][1],
                prev_tier="T0",
                dwell_turns=0,
                has_active_mission=True,
                is_new_prompt=False,
                **GOLDEN_CLASSIFIER_CORPUS[22][3],
            )
            assert r_up["tier"] == "T2" and r_up["dwell_turns"] == 0, r_up

            # Sticky demotion T3 -> T2: held when dwell_turns < 2 even with low prompt score
            r_hold = ace_ultracode.classify_complexity(
                "Fix typo in README.md",
                prev_tier="T3",
                dwell_turns=1,
                has_active_mission=True,
                is_new_prompt=False,
            )
            assert r_hold["tier"] == "T3" and r_hold["hysteresis_held"] is True and r_hold["dwell_turns"] == 2, r_hold

            # Demotes T3 -> T2 once dwell_turns >= 2, S_total < 65, active_workstreams == 0, consecutive_errors == 0
            r_drop = ace_ultracode.classify_complexity(
                "Fix typo in README.md",
                prev_tier="T3",
                dwell_turns=2,
                has_active_mission=True,
                is_new_prompt=False,
            )
            assert r_drop["tier"] == "T2", r_drop

            # 3b. #292 P1-2 (6 classifier parity edge rules) & P1-3 (UTF-8 multi-byte boundary safety)
            r_pin_dw = ace_ultracode.classify_complexity(
                "Fix typo in README.md",
                pinned_tier="T2",
                prev_tier="T3",
                dwell_turns=3,
                has_active_mission=True,
                is_new_prompt=False,
            )
            assert r_pin_dw["tier"] == "T2" and r_pin_dw["dwell_turns"] == 0, f"P1-2e pinned dwell_turns != 0: {r_pin_dw}"

            p12f_prompt = GOLDEN_CLASSIFIER_CORPUS[11][1]
            r_clamp_raw = ace_ultracode.classify_complexity(p12f_prompt)
            assert r_clamp_raw["tier"] == "T1", f"P1-2f prompt must score raw T1: {r_clamp_raw}"
            r_clamp_prev = ace_ultracode.classify_complexity(
                p12f_prompt,
                prev_tier="T3",
                max_tier="T1",
                dwell_turns=0,
                has_active_mission=True,
                is_new_prompt=False,
            )
            assert r_clamp_prev["tier"] == "T1" and r_clamp_prev["hysteresis_held"] is False and r_clamp_prev["dwell_turns"] == 1, (
                f"P1-2f prev_tier > max_tier not clamped before hysteresis: {r_clamp_prev}"
            )

            p12_prompts = [
                ("p12a-trail-punct", "Refactor auth.py and cache.py."),
                ("p12b-first-punct", "Explain: how does cache_load work?"),
                ("p12c-multi-space-list", "Implement changes:\n-   Update src/a.py\n-   Update src/b.py\n1.  Test tests/t.py"),
                ("p12d-qual-posix", "Audit Foo::bar and /etc/nginx/nginx.conf for injection"),
                ("p13-utf8-4096-boundary", ("x " * 2047) + "Привет🚀мир refactor deadlock auth.py"),
            ]
            r_p12a = ace_ultracode.classify_complexity(p12_prompts[0][1])
            assert int(r_p12a.get("signals", {}).get("ref_count", 0)) >= 2, f"P1-2a trailing punct ref_count<2: {r_p12a}"
            r_p12c = ace_ultracode.classify_complexity(p12_prompts[2][1])
            assert int(r_p12c.get("signals", {}).get("req_items", 0)) == 3, f"P1-2c multi-space list req_items!=3: {r_p12c}"
            if exe_path is not None:
                p12_cfg = _write_cfg(u2_dir / "p12_cfg.json", _make_cfg(mode="default", roots=[str(u2_repo)], uc_enabled=True))
                p12_db = u2_dir / "p12_parity.db"
                for pidx, (plbl, ptxt) in enumerate(p12_prompts):
                    pcid = f"cid-u2-p12-{pidx}"
                    py_p12 = ace_ultracode.classify_complexity(ptxt)
                    _out_p12, _ = _call_hook_exe(
                        exe_path,
                        "pre_invocation",
                        {"conversationId": pcid, "workspacePaths": [str(u2_repo)], "lastUserInput": ptxt},
                        cfg_path=p12_cfg,
                        state_db=p12_db,
                        ace_db=ace_db,
                    )
                    con = sqlite3.connect(str(p12_db))
                    try:
                        prow = con.execute("SELECT tier, tier_score FROM ultracode_sessions WHERE cid = ?", (pcid,)).fetchone()
                    finally:
                        con.close()
                    assert prow is not None, f"[{plbl}] C++20 missing row"
                    assert (str(prow[0]), int(prow[1])) == (py_p12["tier"], py_p12["score"]), (
                        f"[{plbl}] C++20 {(prow[0], prow[1])} != Python {(py_p12['tier'], py_p12['score'])} ({py_p12})"
                    )
                cpp_p12_batch = [
                    {
                        "prompt": "Fix typo in README.md",
                        "pinned_tier": "T2",
                        "prev_tier": "T3",
                        "dwell_turns": 3,
                        "has_active_mission": True,
                        "is_new_prompt": False,
                    },
                    {
                        "prompt": p12f_prompt,
                        "prev_tier": "T3",
                        "max_tier": "T1",
                        "dwell_turns": 0,
                        "has_active_mission": True,
                        "is_new_prompt": False,
                    },
                ]
                cpp_p12_proc = subprocess.run(
                    [str(exe_path), "classify_complexity"],
                    input=json.dumps(cpp_p12_batch, ensure_ascii=False),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                assert cpp_p12_proc.returncode == 0, f"C++20 classify_complexity failed: {cpp_p12_proc.stderr}"
                cpp_p12_res = json.loads(cpp_p12_proc.stdout.strip())
                cpp_items = cpp_p12_res.get("results", []) if isinstance(cpp_p12_res, dict) else cpp_p12_res
                assert len(cpp_items) == 2, f"Unexpected C++20 classify_complexity output: {cpp_p12_res}"
                cpp_pin_dw, cpp_clamp_prev = cpp_items[0], cpp_items[1]
                assert cpp_pin_dw["tier"] == "T2" and cpp_pin_dw["dwell_turns"] == 0, f"C++20 P1-2e: {cpp_pin_dw}"
                assert (
                    cpp_clamp_prev["raw_tier"] == "T1"
                    and cpp_clamp_prev["tier"] == "T1"
                    and cpp_clamp_prev["hysteresis_held"] is False
                    and cpp_clamp_prev["dwell_turns"] == 1
                    and cpp_clamp_prev["score"] == r_clamp_prev["score"]
                ), f"C++20 P1-2f mismatch: cpp={cpp_clamp_prev} py={r_clamp_prev}"

            # 4. PreInvocation Emission Matrix & Byte Budgets (Python + C++20!)
            def _run_pi(cfg_obj: dict[str, Any], cid_x: str, prompt_x: str, db_x: Path, *, use_native: bool) -> dict[str, Any]:
                cp = _write_cfg(u2_dir / f"pi_{cid_x}_{int(use_native)}.json", cfg_obj)
                pl = {"conversationId": cid_x, "workspacePaths": [str(u2_repo)], "lastUserInput": prompt_x}
                if use_native and exe_path is not None:
                    out_x, _ = _call_hook_exe(exe_path, "pre_invocation", pl, cfg_path=cp, state_db=db_x, ace_db=ace_db)
                    return out_x
                return _call_hook_py("pre_invocation", pl, cfg_path=cp, state_db=db_x, ace_db=ace_db)

            def _injected_text(out_obj: dict[str, Any]) -> str:
                return _extract_injected_text(out_obj)

            deep_prompt = GOLDEN_CLASSIFIER_CORPUS[23][1]
            t0_prompt = "Fix typo in README.md"
            for use_nat in ([False, True] if exe_path is not None else [False]):
                tag = "cpp" if use_nat else "py"
                db_m = u2_dir / f"matrix_{tag}.db"

                # 4a. Admin=OFF, UC=OFF -> 0 B
                out_off = _run_pi(_make_cfg(mode="default", uc_enabled=False), f"m-off-{tag}", deep_prompt, db_m, use_native=use_nat)
                assert out_off == {}, f"[{tag}] Admin=OFF, UC=OFF expected {{}}, got {out_off}"

                # 4b. Admin=OFF, UC=ON, T0 clean -> 0 B!
                out_t0 = _run_pi(_make_cfg(mode="default", uc_enabled=True), f"m-t0-{tag}", t0_prompt, db_m, use_native=use_nat)
                assert out_t0 == {}, f"[{tag}] Admin=OFF, UC=ON, T0 clean expected {{}}, got {out_t0}"

                # 4c. Admin=OFF, UC=ON, T2 -> <= 550 B, then 0 B on unchanged repeat!
                cfg_uc_t2 = _make_cfg(mode="default", uc_enabled=True, uc_overrides={"pinned_tier": "T2"})
                out_uc1 = _run_pi(cfg_uc_t2, f"m-uc2-{tag}", deep_prompt, db_m, use_native=use_nat)
                txt_uc1 = _injected_text(out_uc1)
                b_uc1 = len(txt_uc1.encode("utf-8"))
                assert "UltraCode" in txt_uc1 and 0 < b_uc1 <= 550, f"[{tag}] UC-only PreInv bad ({b_uc1} B): {txt_uc1!r}"
                out_uc2 = _run_pi(cfg_uc_t2, f"m-uc2-{tag}", deep_prompt, db_m, use_native=use_nat)
                assert out_uc2 == {}, f"[{tag}] UC-only unchanged turn expected 0 B, got {out_uc2}"

                # 4d. Admin=ON, UC=ON, T0 clean -> <= 600 B, NO UltraCode bloat
                cfg_adm_t0 = _make_cfg(mode="admin", roots=[str(u2_repo)], uc_enabled=True)
                out_at0 = _run_pi(cfg_adm_t0, f"m-at0-{tag}", t0_prompt, db_m, use_native=use_nat)
                txt_at0 = _injected_text(out_at0)
                b_at0 = len(txt_at0.encode("utf-8"))
                assert "AntiLimity Admin" in txt_at0 and "Admin+UltraCode" not in txt_at0 and b_at0 <= 600, (
                    f"[{tag}] Admin+UC T0 unexpected ({b_at0} B): {txt_at0!r}"
                )

                # 4e. Admin=ON, UC=ON, T2 -> ONE single fused header <= 720 B, then 0 B on unchanged turn!
                cfg_fused = _make_cfg(mode="admin", roots=[str(u2_repo)], uc_enabled=True, uc_overrides={"pinned_tier": "T2"})
                out_f1 = _run_pi(cfg_fused, f"m-fused-{tag}", deep_prompt, db_m, use_native=use_nat)
                steps_f1 = out_f1.get("injectSteps") or []
                txt_f1 = _injected_text(out_f1)
                b_f1 = len(txt_f1.encode("utf-8"))
                assert len(steps_f1) == 1, f"[{tag}] Expected 1 fused injectStep, got {len(steps_f1)}: {steps_f1}"
                assert "Admin+UltraCode" in txt_f1 and 0 < b_f1 <= 720, f"[{tag}] Fused PreInv bad ({b_f1} B): {txt_f1!r}"
                out_f2 = _run_pi(cfg_fused, f"m-fused-{tag}", deep_prompt, db_m, use_native=use_nat)
                assert out_f2 == {}, f"[{tag}] Fused unchanged turn expected 0 B, got {out_f2}"

            return f"{len(GOLDEN_CLASSIFIER_CORPUS)} EN+RU prompts, py_p95={py_p95:.2f}ms, {cpp_lat_note}, hysteresis & PreInv budgets OK"

        run_gate("U2", "44-Prompt EN+RU Classifier Parity, Hysteresis & PreInvocation Budgets", gate_u2, enabled)

        # ==================================================================
        # U3: Grounded context_pack <= 8,400 B, Mission Anchor & PCSC v2.3
        # ==================================================================
        def gate_u3() -> str:
            u3_dir = work_root / "u3"
            repo = u3_dir / "ws" / "u3_app"
            (repo / "auth").mkdir(parents=True, exist_ok=True)
            (repo / "core").mkdir(parents=True, exist_ok=True)
            (repo / "tests").mkdir(parents=True, exist_ok=True)
            (repo / "pyproject.toml").write_text('[project]\nname = "u3_app"\nversion = "0.1.0"\n', encoding="utf-8")
            (repo / "auth" / "tokens.py").write_text(
                "def verify_token(tok: str) -> bool:\n"
                "    if not tok or not tok.startswith('v1_'):\n"
                "        return False\n"
                "    return len(tok) > 8\n",
                encoding="utf-8",
            )
            (repo / "core" / "service.py").write_text(
                "from auth.tokens import verify_token\n\n"
                "def handle_request(tok: str, payload: str) -> str:\n"
                "    if not verify_token(tok):\n"
                "        raise PermissionError('invalid token')\n"
                "    return f'ok:{payload}'\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_service.py").write_text(
                "from core.service import handle_request\n\n"
                "def test_ok():\n"
                "    assert handle_request('v1_abcdefgh', 'hi') == 'ok:hi'\n",
                encoding="utf-8",
            )

            ace_db = u3_dir / "ace_cache" / "ace_state.db"
            ace_db.parent.mkdir(parents=True, exist_ok=True)
            state_db = u3_dir / "state.db"
            cfg_off = _write_cfg(u3_dir / "cfg_off.json", _make_cfg(mode="default", roots=[str(repo)], uc_enabled=False))
            cfg_on = _write_cfg(u3_dir / "cfg_on.json", _make_cfg(mode="default", roots=[str(repo)], uc_enabled=True))
            cfg_both = _write_cfg(u3_dir / "cfg_both.json", _make_cfg(mode="admin", roots=[str(repo)], uc_enabled=True))

            cid = "cid-u3-mission"
            # 1. Mission Anchor set, revise, progress
            m1 = ace_ultracode.set_mission(
                cid,
                str(repo),
                goal="Harden token verification without breaking handle_request callers",
                acceptance_criteria=[
                    "verify_token rejects empty and malformed prefixes",
                    "handle_request tests pass",
                ],
                non_negotiables=["Zero fake knobs", "Zero API breakage"],
                active_risks=["Token expiry edge case"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert m1.get("ok") is True and str(m1.get("mission_id", "")).startswith("msn_"), m1
            sha1 = str(m1.get("anchor_sha256", ""))
            assert len(sha1) == 16, m1

            m2 = ace_ultracode.set_mission(
                cid,
                str(repo),
                goal="Harden token verification & preserve handle_request contract",
                op="revise",
                mission_id=m1["mission_id"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert m2.get("ok") is True and m2["anchor_sha256"] != sha1, m2

            m3 = ace_ultracode.update_mission_progress(
                m1["mission_id"],
                cid=cid,
                repo_root=str(repo),
                criterion_id="c1",
                verified=True,
                verify_ref="pytest:test_service.py",
                milestone="Audited auth/tokens.py",
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert m3.get("ok") is True, m3

            # 2. Grounded 6-stage context_pack (<= 8,400 B, 0 @h: spills)
            pk = ace_ultracode.build_context_pack(
                str(repo),
                query="verify_token handle_request",
                target_symbols=["verify_token", "handle_request"],
                focus_files=["auth/tokens.py", "core/service.py"],
                cid=cid,
                tier="T2",
                max_bytes=8400,
                ace_db=str(ace_db),
                state_db=str(state_db),
            )
            assert pk.get("ok") is True, pk
            pk_txt = str(pk.get("text", ""))
            pk_bytes = len(pk_txt.encode("utf-8"))
            assert pk_bytes == int(pk.get("bytes", -1)) and 0 < pk_bytes <= 8400, f"context_pack budget mismatch: {pk_bytes} vs {pk.get('bytes')}"
            assert "@h:" not in pk_txt, f"context_pack spilled handle: {pk_txt[:300]}"
            assert m1["mission_id"] in pk_txt and "verify_token" in pk_txt, pk_txt[:400]

            pk_tight = ace_ultracode.build_context_pack(
                str(repo),
                query="verify_token",
                cid=cid,
                tier="T2",
                max_bytes=2200,
                ace_db=str(ace_db),
                state_db=str(state_db),
            )
            assert pk_tight.get("ok") is True and len(pk_tight["text"].encode("utf-8")) <= 2200, pk_tight

            # 3. PCSC v2.3 continuity anchor (0 B OFF, <= 450 B ON, co-budgeted Admin+UC <= 8,400 B)
            assert ace_pcsc.PCSC_SCHEMA_VERSION == "2.3", f"Expected PCSC 2.3, got {ace_pcsc.PCSC_SCHEMA_VERSION}"

            sec_off = ace_ultracode.format_pcsc_ultracode_section(
                cid, repo_root=str(repo), max_bytes=450, ace_db=str(ace_db), config_path=str(cfg_off)
            )
            assert sec_off == "", f"PCSC UltraCode section non-empty when OFF: {sec_off!r}"

            sec_on = ace_ultracode.format_pcsc_ultracode_section(
                cid, repo_root=str(repo), max_bytes=450, ace_db=str(ace_db), config_path=str(cfg_on)
            )
            sec_on_b = len(sec_on.encode("utf-8"))
            assert 0 < sec_on_b <= 450 and m1["mission_id"] in sec_on, f"Bad PCSC UC section ({sec_on_b} B): {sec_on!r}"

            old_cfg_env = os.environ.get("ACE_ADMIN_CONFIG_PATH")
            old_qg_env = os.environ.get("QUOTA_GUARD_CONFIG")
            old_cache_env = os.environ.get("ACE_CACHE_DIR")
            try:
                os.environ["ACE_CACHE_DIR"] = str(ace_db.parent)
                # Build PCSC with UC OFF -> 0 B UltraCode section
                os.environ["ACE_ADMIN_CONFIG_PATH"] = str(cfg_off)
                os.environ["QUOTA_GUARD_CONFIG"] = str(cfg_off)
                ace_common.invalidate_ultracode_config_cache()
                ace_common.invalidate_autonomy_config_cache()
                cap_off = ace_pcsc.build_pcsc(
                    cid,
                    repo_root=str(repo),
                    summary="PCSC v2.3 off check",
                    focus_files=["auth/tokens.py"],
                )
                md_off = str(cap_off.get("summary_md") or cap_off.get("markdown") or "")
                assert "UltraCode Mission State" not in md_off, "UltraCode section leaked when OFF!"

                # Build PCSC with BOTH Admin=ON and UC=ON -> both anchors present, total inline <= 8,400 B, 0 spills!
                os.environ["ACE_ADMIN_CONFIG_PATH"] = str(cfg_both)
                os.environ["QUOTA_GUARD_CONFIG"] = str(cfg_both)
                ace_common.invalidate_ultracode_config_cache()
                ace_common.invalidate_autonomy_config_cache()
                ace_admin.set_mode(
                    "admin",
                    authorized_roots=[str(repo)],
                    updated_by="test_u3",
                    config_path=str(cfg_both),
                    state_db=str(state_db),
                    ace_db=str(ace_db),
                )
                ace_admin.create_checkpoint(
                    str(repo),
                    cid=cid,
                    label="u3_pre_pcsc",
                    config_path=str(cfg_both),
                    state_db=str(state_db),
                    ace_db=str(ace_db),
                )
                ace_admin.format_pre_invocation_context(
                    cid,
                    {"conversationId": cid, "workspacePaths": [str(repo)]},
                    cfg=json.loads(cfg_both.read_text(encoding="utf-8")),
                    state_db=str(state_db),
                    ace_db=str(ace_db),
                )
                ace_admin.record_decision(
                    cid,
                    str(repo),
                    title="Token hardening",
                    choice="Keep v1_ prefix",
                    rationale="Zero breaking change",
                    ace_db=str(ace_db),
                    state_db=str(state_db),
                )
                cap_both = ace_pcsc.build_pcsc(
                    cid,
                    repo_root=str(repo),
                    summary="PCSC v2.3 combined Admin + UltraCode handoff",
                    focus_files=["auth/tokens.py", "core/service.py"],
                )
                md_both = str(cap_both.get("summary_md") or cap_both.get("markdown") or "")
                both_b = len(md_both.encode("utf-8"))
                assert both_b <= 8400, f"PCSC v2.3 inline exceeded 8,400 B: {both_b}"
                assert "@h:" not in md_both, "PCSC v2.3 spilled handle!"
                assert "UltraCode Mission State" in md_both, f"Missing UltraCode section in PCSC v2.3:\n{md_both[:800]}"
                assert "Admin Mode State" in md_both, f"Missing Admin section in combined PCSC v2.3:\n{md_both[:800]}"
            finally:
                for k, oldv in (("ACE_ADMIN_CONFIG_PATH", old_cfg_env), ("QUOTA_GUARD_CONFIG", old_qg_env), ("ACE_CACHE_DIR", old_cache_env)):
                    if oldv is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = oldv
                ace_common.invalidate_ultracode_config_cache()
                ace_common.invalidate_autonomy_config_cache()

            return f"context_pack={pk_bytes}B<=8400B(0 spills), mission={m1['mission_id']}, PCSC_v2.3(uc={sec_on_b}B, combined={both_b}B<=8400B)"

        run_gate("U3", "Grounded context_pack, Durable Mission Anchor & PCSC v2.3", gate_u3, enabled)

        # ==================================================================
        # U4: Workstream Planner, SEC-12C Active Write-Lock Enforcement
        #     (C++20 & Python), Dynamic Replan & ace_branch CoW Wave Merge
        # ==================================================================
        def gate_u4() -> str:
            u4_dir = work_root / "u4"
            repo = u4_dir / "ws" / "u4_repo"
            (repo / "mod_a").mkdir(parents=True, exist_ok=True)
            (repo / "mod_b").mkdir(parents=True, exist_ok=True)
            (repo / "mod_c").mkdir(parents=True, exist_ok=True)
            (repo / "mod_a" / "a.py").write_text("def alpha(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            (repo / "mod_b" / "b.py").write_text("from mod_a.a import alpha\n\ndef beta(x: int) -> int:\n    return alpha(x) * 2\n", encoding="utf-8")
            (repo / "mod_c" / "c.py").write_text("def gamma() -> int:\n    return 3\n", encoding="utf-8")

            ace_db = u4_dir / "ace_cache" / "ace_state.db"
            ace_db.parent.mkdir(parents=True, exist_ok=True)
            state_db = u4_dir / "state.db"
            cfg_on = _write_cfg(u4_dir / "cfg_on.json", _make_cfg(mode="default", roots=[str(repo)], uc_enabled=True))
            cfg_off = _write_cfg(u4_dir / "cfg_off.json", _make_cfg(mode="default", roots=[str(repo)], uc_enabled=False))
            cid = "cid-u4-coord"

            # 1. Pre-flight validator rejections: unsafe path, RO write_globs, unknown dep, cycle, extensional & symbolic overlap
            bad_path = ace_ultracode.plan_workstreams(
                str(repo),
                [{"name": "bad", "mode": "read_write", "write_globs": ["../outside.py"], "goal": "escape"}],
                cid=cid, state_db=str(state_db), ace_db=str(ace_db),
            )
            assert bad_path.get("ok") is False, bad_path

            bad_ro = ace_ultracode.plan_workstreams(
                str(repo),
                [{"name": "ro_w", "mode": "read_only", "write_globs": ["mod_a/a.py"], "goal": "illegal write"}],
                cid=cid, state_db=str(state_db), ace_db=str(ace_db),
            )
            assert bad_ro.get("ok") is False, bad_ro

            bad_dep = ace_ultracode.plan_workstreams(
                str(repo),
                [{"name": "w1", "mode": "read_write", "write_globs": ["mod_a/**"], "depends_on": ["nonexistent"], "goal": "x"}],
                cid=cid, state_db=str(state_db), ace_db=str(ace_db),
            )
            assert bad_dep.get("ok") is False and bad_dep.get("code") == "CONFLICT_UNKNOWN_DEP", bad_dep

            bad_cyc = ace_ultracode.plan_workstreams(
                str(repo),
                [
                    {"name": "w1", "mode": "read_write", "write_globs": ["mod_a/**"], "depends_on": ["w2"], "goal": "x"},
                    {"name": "w2", "mode": "read_write", "write_globs": ["mod_b/**"], "depends_on": ["w1"], "goal": "y"},
                ],
                cid=cid, state_db=str(state_db), ace_db=str(ace_db),
            )
            assert bad_cyc.get("ok") is False and bad_cyc.get("code") == "CONFLICT_CYCLE", bad_cyc

            bad_ext_ov = ace_ultracode.plan_workstreams(
                str(repo),
                [
                    {"name": "w1", "mode": "read_write", "write_globs": ["mod_a/*.py"], "goal": "x"},
                    {"name": "w2", "mode": "read_write", "write_globs": ["mod_a/a.py"], "goal": "y"},
                ],
                cid=cid, state_db=str(state_db), ace_db=str(ace_db),
            )
            assert bad_ext_ov.get("ok") is False and bad_ext_ov.get("code") == "CONFLICT_OVERLAP", bad_ext_ov

            bad_sym_ov = ace_ultracode.plan_workstreams(
                str(repo),
                [
                    {"name": "w1", "mode": "read_write", "write_globs": ["src/new_*.py"], "goal": "new1"},
                    {"name": "w2", "mode": "read_write", "write_globs": ["src/*.py"], "goal": "new2"},
                ],
                cid=cid, state_db=str(state_db), ace_db=str(ace_db),
            )
            assert bad_sym_ov.get("ok") is False and bad_sym_ov.get("code") == "CONFLICT_OVERLAP", bad_sym_ov

            # Warm AceGraphEngine so cross-file coupling check detects mod_b/b.py -> mod_a/a.py
            ace_graph._get_engine().sync(str(repo))

            # 2. Valid multi-wave DAG + CONTRACT_COUPLING_WARNING + Zero-Downgrade model_tier + <= 1,600 B briefs
            plan = ace_ultracode.plan_workstreams(
                str(repo),
                [
                    {"name": "ws_a", "mode": "read_write", "write_globs": ["mod_a/**"], "goal": "Update alpha"},
                    {"name": "ws_b", "mode": "read_write", "write_globs": ["mod_b/**"], "goal": "Update beta"},
                    {"name": "ws_ro", "mode": "read_only", "read_globs": ["mod_c/**"], "goal": "Scan logs in mod_c"},
                    {"name": "ws_ver", "mode": "verifier", "depends_on": ["ws_a", "ws_b"], "read_globs": ["mod_a/**", "mod_b/**"], "goal": "Verify wave 1"},
                ],
                cid=cid,
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert plan.get("ok") is True, plan
            wmap = {w["name"]: w for w in plan["workstreams"]}
            assert wmap["ws_a"]["wave"] == 1 and wmap["ws_b"]["wave"] == 1 and wmap["ws_ro"]["wave"] == 1, wmap
            assert wmap["ws_ver"]["wave"] == 2, wmap
            assert wmap["ws_a"]["model_tier"] == "inherit" and wmap["ws_b"]["model_tier"] == "inherit" and wmap["ws_ver"]["model_tier"] == "inherit", wmap
            assert wmap["ws_ro"]["model_tier"] == "flash", wmap
            for w in plan["workstreams"]:
                assert len(str(w.get("brief_text", "")).encode("utf-8")) <= 1600, f"Brief too large: {w['name']}"
            warns = plan.get("warnings") or []
            assert any(w.get("code") == "CONTRACT_COUPLING_WARNING" for w in warns), f"Expected CONTRACT_COUPLING_WARNING for mod_b->mod_a: {warns}"

            # 3. Runtime SEC-12C Active Write-Lock Guard (BOTH Python AND C++20!)
            ws_a_id = wmap["ws_a"]["workstream_id"]
            ws_b_id = wmap["ws_b"]["workstream_id"]
            assert ace_ultracode.claim_workstream(ws_a_id, "worker-a", state_db=str(state_db), ace_db=str(ace_db)).get("ok") is True
            assert ace_ultracode.claim_workstream(ws_b_id, "worker-b", state_db=str(state_db), ace_db=str(ace_db)).get("ok") is True

            other_repo = u4_dir / "ws" / "other_repo"
            (other_repo / "mod_a").mkdir(parents=True, exist_ok=True)
            other_target_a = other_repo / "mod_a" / "a.py"
            other_target_a.write_text("x = 99\n", encoding="utf-8")

            target_a = str(repo / "mod_a" / "a.py")
            target_b = str(repo / "mod_b" / "b.py")
            lock_cases: list[tuple[str, str, str, dict[str, Any], str]] = [
                ("edit-collide", "worker-b", "edit_file", {"Path": target_a}, "deny"),
                ("write-collide", "worker-b", "write_file", {"Path": target_a, "Content": "x", "Overwrite": True}, "deny"),
                ("patch-verify-collide", "worker-b", "mcp_ace_exec", {"action": "patch_verify", "root": str(repo), "edits": [{"path": "mod_a/a.py", "old": "x + 1", "new": "x + 2"}], "cmd": "dry_run"}, "deny"),
                # #292 P0-2 Bypass A: subdir cwd/root + relative edits[].path
                ("p02-exec-subdir-cwd", "worker-b", "mcp_ace_exec", {"action": "patch_verify", "cwd": str(repo / "mod_a"), "edits": [{"path": "a.py", "old": "x + 1", "new": "x + 2"}], "cmd": "dry_run"}, "deny"),
                ("p02-vm-subdir-root", "worker-b", "mcp_ace_vm", {"mode": "patch", "root": str(repo / "mod_a"), "edits": [{"path": "a.py", "old": "x + 1", "new": "x + 2"}]}, "deny"),
                # #292 P0-2 Bypass B: internal ./ and ../ segments
                ("p02-dot-seg", "worker-b", "edit_file", {"Path": str(repo / "mod_a" / "." / "a.py")}, "deny"),
                ("p02-dotdot-seg", "worker-b", "edit_file", {"Path": str(repo / "mod_b" / ".." / "mod_a" / "a.py")}, "deny"),
                # #292 P0-2 Bypass C: mcp_ace_vm single-file path (no edits array)
                ("p02-vm-single-path", "worker-b", "mcp_ace_vm", {"mode": "patch", "path": target_a, "code": "pass"}, "deny"),
                # #292 P2-3: call_mcp_tool unwrap for vm/exec
                ("p23-call-mcp-vm", "worker-b", "call_mcp_tool", {"ServerName": "ace", "ToolName": "vm", "Arguments": {"mode": "patch", "path": target_a, "code": "pass"}}, "deny"),
                # #292 P0-2 Cross-repo zero false-deny
                ("p02-cross-repo-allow", "worker-b", "edit_file", {"Path": str(other_target_a)}, "allow"),
                ("owner-edit-ok", "worker-a", "edit_file", {"Path": target_a}, "allow"),
                ("disjoint-edit-ok", "worker-b", "edit_file", {"Path": target_b}, "allow"),
            ]
            for clbl, caller, tname, targs, exp_dec in lock_cases:
                pl_l = {"conversationId": caller, "workspacePaths": [str(repo)], "toolCall": {"name": tname, "args": targs}}
                py_res = _call_hook_py("pre_tool", pl_l, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                assert py_res.get("decision") == exp_dec, f"[py:{clbl}] expected {exp_dec}, got {py_res}"
                if exp_dec == "deny":
                    assert "SEC-12C" in str(py_res.get("reason", "")), py_res
                if exe_path is not None:
                    hook_m = "pre_tool_edit" if tname == "edit_file" else "pre_tool"
                    ex_res, _ = _call_hook_exe(exe_path, hook_m, pl_l, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                    assert ex_res.get("decision") == exp_dec, f"[cpp:{clbl}] expected {exp_dec}, got {ex_res}"
                    if exp_dec == "deny":
                        assert "SEC-12C" in str(ex_res.get("reason", "")), ex_res

            # #292 P1-1: Segment DP GlobMatchPosixCI parity (* MUST NOT cross '/')
            (repo / "mod_c" / "nested").mkdir(parents=True, exist_ok=True)
            nested_c = repo / "mod_c" / "nested" / "sub.py"
            nested_c.write_text("z = 1\n", encoding="utf-8")
            p11_plan = ace_ultracode.plan_workstreams(
                str(repo),
                [{"name": "ws_c_star", "mode": "read_write", "write_globs": ["mod_c/*.py"], "goal": "Single-level star"}],
                cid="cid-u4-p11",
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert p11_plan.get("ok") is True, p11_plan
            ws_c_id = p11_plan["workstreams"][0]["workstream_id"]
            assert ace_ultracode.claim_workstream(ws_c_id, "worker-c", state_db=str(state_db), ace_db=str(ace_db)).get("ok") is True
            for g_lbl, g_path, g_exp in (
                ("p11-star-direct", str(repo / "mod_c" / "c.py"), "deny"),
                ("p11-star-no-slash", str(nested_c), "allow"),
            ):
                pl_g = {"conversationId": "worker-b", "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": g_path}}}
                py_g = _call_hook_py("pre_tool", pl_g, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                assert py_g.get("decision") == g_exp, f"[py:{g_lbl}] expected {g_exp}, got {py_g}"
                if exe_path is not None:
                    ex_g, _ = _call_hook_exe(exe_path, "pre_tool_edit", pl_g, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                    assert ex_g.get("decision") == g_exp, f"[cpp:{g_lbl}] expected {g_exp}, got {ex_g}"
            ace_ultracode.release_workstream(ws_c_id, status="completed", state_db=str(state_db), ace_db=str(ace_db))

            # #309 P0-NEW-1 (30x C++20 SEC-12C stress on >15 B path -> 0 UAF fail-open) & P0-NEW-2 (\\?\ extended path)
            (repo / "src" / "core").mkdir(parents=True, exist_ok=True)
            engine_file = repo / "src" / "core" / "engine.py"
            engine_file.write_text("ENGINE = 1\n", encoding="utf-8")
            uaf_plan = ace_ultracode.plan_workstreams(
                str(repo),
                [{"name": "ws_core_uaf", "mode": "read_write", "write_globs": ["src/core/*.py"], "goal": "Guard src/core"}],
                cid="cid-u4-p0new",
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert uaf_plan.get("ok") is True, uaf_plan
            ws_uaf_id = uaf_plan["workstreams"][0]["workstream_id"]
            assert ace_ultracode.claim_workstream(ws_uaf_id, "worker-core", state_db=str(state_db), ace_db=str(ace_db)).get("ok") is True
            try:
                if exe_path is not None:
                    pl_uaf = {
                        "conversationId": "worker-b",
                        "workspacePaths": [str(repo)],
                        "toolCall": {
                            "name": "mcp_ace_exec",
                            "args": {
                                "action": "patch_verify",
                                "root": str(repo),
                                "edits": [{"path": "src/core/engine.py", "old": "ENGINE = 1", "new": "ENGINE = 2"}],
                                "cmd": "dry_run",
                            },
                        },
                    }
                    for uaf_i in range(30):
                        ex_uaf, _ = _call_hook_exe(exe_path, "pre_tool_ace", pl_uaf, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                        assert ex_uaf.get("decision") == "deny" and "SEC-12C" in str(ex_uaf.get("reason", "")), (
                            f"P0-NEW-1 C++20 SEC-12C UAF fail-open at iter {uaf_i}: {ex_uaf}"
                        )

                (other_repo / "src" / "core").mkdir(parents=True, exist_ok=True)
                other_engine = other_repo / "src" / "core" / "engine.py"
                other_engine.write_text("ENGINE = 99\n", encoding="utf-8")
                eng_abs = str(engine_file.resolve())
                oth_abs = str(other_engine.resolve())
                ext_cases = (
                    ("p0n2-ext-qmark", "\\\\?\\" + eng_abs, "deny"),
                    ("p0n2-ext-dot", "\\\\.\\" + eng_abs, "deny"),
                    ("p0n2-ext-slash-qmark", "//?/" + eng_abs.replace("\\", "/"), "deny"),
                    ("p0n2-ext-cross-repo", "\\\\?\\" + oth_abs, "allow"),
                )
                for ext_lbl, ext_path, ext_exp in ext_cases:
                    uc_ext = ace_ultracode.check_workstream_write_lock(
                        str(repo), ext_path, "worker-b",
                        state_db=str(state_db), ace_db=str(ace_db), config_path=str(cfg_on),
                    )
                    assert bool(uc_ext.get("locked")) is (ext_exp == "deny"), (
                        f"[uc:{ext_lbl}] expected locked={ext_exp == 'deny'}, got {uc_ext}"
                    )
                    pl_ext = {
                        "conversationId": "worker-b",
                        "workspacePaths": [str(repo)],
                        "toolCall": {"name": "edit_file", "args": {"Path": ext_path}},
                    }
                    py_ext = _call_hook_py("pre_tool", pl_ext, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                    assert py_ext.get("decision") == ext_exp, f"[py:{ext_lbl}] expected {ext_exp}, got {py_ext}"
                    if ext_exp == "deny":
                        assert "SEC-12C" in str(py_ext.get("reason", "")), f"[py:{ext_lbl}] {py_ext}"
                    if exe_path is not None:
                        ex_ext, _ = _call_hook_exe(exe_path, "pre_tool_edit", pl_ext, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                        assert ex_ext.get("decision") == ext_exp, f"[cpp:{ext_lbl}] expected {ext_exp}, got {ex_ext}"
                        if ext_exp == "deny":
                            assert "SEC-12C" in str(ex_ext.get("reason", "")), f"[cpp:{ext_lbl}] {ex_ext}"
            finally:
                ace_ultracode.release_workstream(ws_uaf_id, status="completed", state_db=str(state_db), ace_db=str(ace_db))

            # #309 P2-NEW-1: UTF-8 single-codepoint '?' glob parity (mod_c/я matches mod_c/? in BOTH C++20 & Python)
            cyr_file = repo / "mod_c" / "я"
            cyr_file.write_text("cyr = 1\n", encoding="utf-8")
            q_plan = ace_ultracode.plan_workstreams(
                str(repo),
                [{"name": "ws_c_qmark", "mode": "read_write", "write_globs": ["mod_c/?"], "goal": "Single UTF-8 codepoint"}],
                cid="cid-u4-p2new1",
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert q_plan.get("ok") is True, q_plan
            ws_q_id = q_plan["workstreams"][0]["workstream_id"]
            assert ace_ultracode.claim_workstream(ws_q_id, "worker-c", state_db=str(state_db), ace_db=str(ace_db)).get("ok") is True
            try:
                for q_lbl, q_path, q_exp in (
                    ("p2n1-utf8-qmark-hit", str(cyr_file), "deny"),
                    ("p2n1-utf8-qmark-miss", str(repo / "mod_c" / "c.py"), "allow"),
                ):
                    pl_q = {"conversationId": "worker-b", "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": q_path}}}
                    py_q = _call_hook_py("pre_tool", pl_q, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                    assert py_q.get("decision") == q_exp, f"[py:{q_lbl}] expected {q_exp}, got {py_q}"
                    if exe_path is not None:
                        ex_q, _ = _call_hook_exe(exe_path, "pre_tool_edit", pl_q, cfg_path=cfg_on, state_db=state_db, ace_db=ace_db)
                        assert ex_q.get("decision") == q_exp, f"[cpp:{q_lbl}] expected {q_exp}, got {ex_q}"
            finally:
                ace_ultracode.release_workstream(ws_q_id, status="completed", state_db=str(state_db), ace_db=str(ace_db))

            # UltraCode OFF -> 0 lock enforcement
            pl_off = {"conversationId": "worker-b", "workspacePaths": [str(repo)], "toolCall": {"name": "edit_file", "args": {"Path": target_a}}}
            assert _call_hook_py("pre_tool", pl_off, cfg_path=cfg_off, state_db=state_db, ace_db=ace_db).get("decision") == "allow"
            if exe_path is not None:
                ex_off, _ = _call_hook_exe(exe_path, "pre_tool_edit", pl_off, cfg_path=cfg_off, state_db=state_db, ace_db=ace_db)
                assert ex_off.get("decision") == "allow", ex_off

            # 4. Dynamic replan_workstream (disjoint expand + collision block/Wave W+1)
            rp_ok = ace_ultracode.replan_workstream(
                ws_a_id,
                reason="Need mod_c/helper.py too",
                discovered_files=["mod_c/helper.py"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert rp_ok.get("ok") is True and rp_ok.get("status") != "blocked", rp_ok

            rp_col = ace_ultracode.replan_workstream(
                ws_a_id,
                reason="Discovered needed edit in mod_b/b.py",
                discovered_files=["mod_b/b.py"],
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert (
                rp_col.get("ok") is True
                and rp_col.get("outcome") == "deferred_next_wave"
                and rp_col.get("blocked_workstream_id") == ws_a_id
                and int(rp_col.get("followup_wave", 0)) == 2
            ), rp_col

            # Release blocked ws_a & ws_b, then verify real ace_branch CoW merge_wave!
            ace_ultracode.release_workstream(ws_a_id, status="abandoned", state_db=str(state_db), ace_db=str(ace_db))
            ace_ultracode.release_workstream(ws_b_id, status="abandoned", state_db=str(state_db), ace_db=str(ace_db))

            # 5. merge_wave with real ace_branch CoW branches
            plan_m = ace_ultracode.plan_workstreams(
                str(repo),
                [
                    {"name": "mw_a", "mode": "read_write", "write_globs": ["mod_a/a.py"], "goal": "Patch a.py"},
                    {"name": "mw_c", "mode": "read_write", "write_globs": ["mod_c/c.py"], "goal": "Patch c.py"},
                ],
                cid="cid-u4-merge",
                mission_id="msn_u4_merge",
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert plan_m.get("ok") is True, plan_m
            m_map = {w["name"]: w["workstream_id"] for w in plan_m["workstreams"]}

            b1 = ace_branch.create_branch(str(repo), goal="mw_a", mode="implement", target_files=["mod_a/a.py"], force_cow=True)
            b2 = ace_branch.create_branch(str(repo), goal="mw_c", mode="implement", target_files=["mod_c/c.py"], force_cow=True)
            b1_id = b1["branch_id"]
            b2_id = b2["branch_id"]
            (Path(b1["jail_root"]) / "mod_a" / "a.py").write_text("def alpha(x: int) -> int:\n    return x + 10\n", encoding="utf-8")
            (Path(b2["jail_root"]) / "mod_c" / "c.py").write_text("def gamma() -> int:\n    return 30\n", encoding="utf-8")

            ace_ultracode.claim_workstream(m_map["mw_a"], "w-ma", branch_id=b1_id, state_db=str(state_db), ace_db=str(ace_db))
            ace_ultracode.claim_workstream(m_map["mw_c"], "w-mc", branch_id=b2_id, state_db=str(state_db), ace_db=str(ace_db))

            mw_res = ace_ultracode.merge_wave(
                str(repo),
                wave=1,
                mission_id="msn_u4_merge",
                cid="cid-u4-merge",
                state_db=str(state_db),
                ace_db=str(ace_db),
            )
            assert mw_res.get("ok") is True, mw_res
            assert "x + 10" in (repo / "mod_a" / "a.py").read_text(encoding="utf-8")
            assert "return 30" in (repo / "mod_c" / "c.py").read_text(encoding="utf-8")

            return "DAG waves + 6 pre-flight rejections + CONTRACT_COUPLING + SEC-12C locks (C++20/Py) + replan + CoW merge_wave OK"

        run_gate("U4", "Workstream Planner, SEC-12C Write-Locks, Replan & CoW Wave Merge", gate_u4, enabled)

        # ==================================================================
        # U5: Hypothesis/Critique, Zero-Spawn A->B->A Edit SHA-256 Anti-Thrash,
        #     [ULTRACODE PIVOT] (<= 420 B) & Unified Stop Blind-Spot Audit
        # ==================================================================
        def gate_u5() -> str:
            u5_dir = work_root / "u5"
            repo = u5_dir / "ws" / "u5_repo"
            repo.mkdir(parents=True, exist_ok=True)
            f_osc = repo / "osc.py"
            f_osc.write_text("VAL = 1\n", encoding="utf-8")
            f_other = repo / "other.py"
            f_other.write_text("from osc import VAL\n", encoding="utf-8")

            ace_db = u5_dir / "ace_cache" / "ace_state.db"
            ace_db.parent.mkdir(parents=True, exist_ok=True)
            state_db = u5_dir / "state.db"
            cfg_uc = _write_cfg(u5_dir / "cfg_uc.json", _make_cfg(mode="default", roots=[str(repo)], uc_enabled=True, uc_overrides={"pinned_tier": "T2"}))
            cfg_off = _write_cfg(u5_dir / "cfg_off.json", _make_cfg(mode="default", roots=[str(repo)], uc_enabled=False))
            cfg_both = _write_cfg(u5_dir / "cfg_both.json", _make_cfg(mode="admin", roots=[str(repo)], uc_enabled=True, uc_overrides={"pinned_tier": "T2"}))

            # 1. Zero-spawn PostToolUse A -> B -> A SHA-256 oscillation detection (BOTH Python & C++20!)
            for use_nat in ([False, True] if exe_path is not None else [False]):
                tag = "cpp" if use_nat else "py"
                cid_osc = f"cid-u5-osc-{tag}"
                db_osc = u5_dir / f"osc_{tag}.db"

                def _pt(content_s: str) -> None:
                    f_osc.write_text(content_s, encoding="utf-8")
                    pl_pt = {
                        "conversationId": cid_osc,
                        "workspacePaths": [str(repo)],
                        "error": "",
                        "toolCall": {"name": "edit_file", "args": {"Path": str(f_osc)}},
                    }
                    if use_nat and exe_path is not None:
                        out_pt, _ = _call_hook_exe(exe_path, "post_tool", pl_pt, cfg_path=cfg_uc, state_db=db_osc, ace_db=ace_db)
                    else:
                        out_pt = _call_hook_py("post_tool", pl_pt, cfg_path=cfg_uc, state_db=db_osc, ace_db=ace_db)
                    assert out_pt == {}, f"[{tag}] post_tool unexpected: {out_pt}"

                _pt("VAL = 100\n")  # State A
                _pt("VAL = 200\n")  # State B
                _pt("VAL = 100\n")  # State A revisited -> A->B->A oscillation!

                con = sqlite3.connect(str(db_osc))
                try:
                    row = con.execute(
                        "SELECT oscillation_count, pivot_required, pivot_reason FROM ultracode_sessions WHERE cid = ?",
                        (cid_osc,),
                    ).fetchone()
                finally:
                    con.close()
                assert row is not None and int(row[0]) >= 1 and int(row[1]) == 1 and "THRASH_OSCILLATION" in str(row[2]), (
                    f"[{tag}] A->B->A oscillation not detected: {row}"
                )

                # Next PreInvocation MUST emit [ULTRACODE PIVOT] <= 420 B, then 0 B on duplicate turn!
                pl_piv = {"conversationId": cid_osc, "workspacePaths": [str(repo)], "lastUserInput": "Fix VAL bug"}
                if use_nat and exe_path is not None:
                    out_p1, _ = _call_hook_exe(exe_path, "pre_invocation", pl_piv, cfg_path=cfg_uc, state_db=db_osc, ace_db=ace_db)
                    out_p2, _ = _call_hook_exe(exe_path, "pre_invocation", pl_piv, cfg_path=cfg_uc, state_db=db_osc, ace_db=ace_db)
                else:
                    out_p1 = _call_hook_py("pre_invocation", pl_piv, cfg_path=cfg_uc, state_db=db_osc, ace_db=ace_db)
                    out_p2 = _call_hook_py("pre_invocation", pl_piv, cfg_path=cfg_uc, state_db=db_osc, ace_db=ace_db)
                piv_txt = _extract_injected_text(out_p1)
                piv_b = len(piv_txt.encode("utf-8"))
                assert "[ULTRACODE PIVOT" in piv_txt and 0 < piv_b <= 420, f"[{tag}] Bad pivot ({piv_b} B): {piv_txt!r}"
                assert out_p2 == {}, f"[{tag}] Duplicate pivot was not deduplicated: {out_p2}"

            # 2. Hot-file churn (>= 4 edits), repeat error thrash, verify_pass reset, Hypotheses & Review cross-check
            cid_hyp = "cid-u5-hyp"
            for i in range(4):
                r_ch = ace_ultracode.detect_thrash_or_oscillation(
                    cid_hyp,
                    event_type="edit",
                    norm_path=str(f_osc).lower(),
                    file_sha256_16=f"{i:016x}",
                    repo_root=str(repo),
                    config_path=str(cfg_uc),
                    state_db=str(state_db),
                    ace_db=str(ace_db),
                )
            assert r_ch.get("pivot_required") is True, f"4-edit churn did not trigger pivot: {r_ch}"

            r_vp = ace_ultracode.detect_thrash_or_oscillation(
                cid_hyp, event_type="verify_pass", repo_root=str(repo), config_path=str(cfg_uc), state_db=str(state_db), ace_db=str(ace_db)
            )
            assert r_vp.get("pivot_required") is False and r_vp.get("consecutive_errors") == 0, r_vp

            ace_ultracode.detect_thrash_or_oscillation(
                cid_hyp, event_type="error", error_sig="sig_repeat_01", repo_root=str(repo), config_path=str(cfg_uc), state_db=str(state_db), ace_db=str(ace_db)
            )
            r_err2 = ace_ultracode.detect_thrash_or_oscillation(
                cid_hyp, event_type="error", error_sig="sig_repeat_01", repo_root=str(repo), config_path=str(cfg_uc), state_db=str(state_db), ace_db=str(ace_db)
            )
            assert r_err2.get("pivot_required") is True and "THRASH_REPEAT_ERR" in str(r_err2.get("pivot_reason", "")), r_err2

            # Recording >= 2 active competing hypotheses clears pivot_required; refuting persists
            h1 = ace_ultracode.record_hypothesis(
                cid_hyp, str(repo), statement="Hypothesis 1: race on cache key", prediction="Lock fixes failure",
                state_db=str(state_db), ace_db=str(ace_db),
            )
            h2 = ace_ultracode.record_hypothesis(
                cid_hyp, str(repo), statement="Hypothesis 2: stale env var", prediction="Clearing env fixes failure",
                state_db=str(state_db), ace_db=str(ace_db),
            )
            assert h1.get("ok") and h2.get("ok"), (h1, h2)
            h1_ref = ace_ultracode.update_hypothesis(
                h1["hyp_id"], status="refuted", evidence="Lock did not change repro", state_db=str(state_db), ace_db=str(ace_db)
            )
            assert h1_ref.get("ok") is True and h1_ref.get("status") == "refuted", h1_ref

            msn5 = ace_ultracode.set_mission(
                cid_hyp, str(repo), goal="Fix osc.py cleanly", acceptance_criteria=["Unchecked criterion A"],
                state_db=str(state_db), ace_db=str(ace_db),
            )
            rev5 = ace_ultracode.record_review(
                cid_hyp, str(repo), edited_files=["osc.py"], verdict="pass", mission_id=msn5["mission_id"],
                state_db=str(state_db), ace_db=str(ace_db),
            )
            assert rev5.get("ok") is True and str(rev5.get("review_id", "")).startswith("rev_"), rev5

            # 3. Unified Stop Blind-Spot Audit (0 DB writes OFF, T0/T1 skip, cap<=1 standalone, cap<=2 combined, 0 subagent/swarm trapping)
            tr_clean = u5_dir / "tr_clean.jsonl"
            _write_transcript_with_reply(tr_clean, "All changes across both modules are written.")
            tr_blk = u5_dir / "tr_blk.jsonl"
            _write_transcript_with_reply(tr_blk, "[ULTRACODE_BLOCKED: missing spec].")
            tr_swarm = u5_dir / "tr_swarm.jsonl"
            _write_transcript_with_reply(tr_swarm, "Worker finished its slice.", is_swarm=True)

            # 3a. OFF -> strictly {} and 0 DB writes (file not even created!)
            off_stop_db = u5_dir / "off_stop_never_created.db"
            assert not off_stop_db.exists()
            pl_off_s = {"conversationId": "cid-u5-off", "transcriptPath": str(tr_clean)}
            assert _call_hook_py("stop", pl_off_s, cfg_path=cfg_off, state_db=off_stop_db, ace_db=ace_db) == {}
            assert not off_stop_db.exists(), "Stop hook wrote to state.db when Admin=OFF & UltraCode=OFF!"
            if exe_path is not None:
                ex_os, _ = _call_hook_exe(exe_path, "stop", pl_off_s, cfg_path=cfg_off, state_db=off_stop_db, ace_db=ace_db)
                assert ex_os == {} and not off_stop_db.exists(), "C++20 Stop hook wrote to state.db when OFF!"

            def _seed_uc_session(
                db_s: Path,
                cid_s: str,
                *,
                tier: str = "T2",
                edited_cnt: int = 2,
                mod_cnt: int = 2,
                audit_cnt: int = 0,
                with_pass_review: bool = False,
                with_admin_nv: bool = False,
            ) -> None:
                now = int(time.time())
                for target_db in (ace_db, db_s):
                    con = ace_common.open_sqlite_wal(target_db, init_wal=True)
                    try:
                        ace_common.ensure_admin_tables(con)
                        ace_common.ensure_ultracode_tables(con)
                        con.execute("PRAGMA user_version = 12;")
                        con.execute(
                            """
                            INSERT OR REPLACE INTO ultracode_sessions(
                                cid, root_cid, repo_root, tier, tier_score,
                                edited_files_count, distinct_modules_count,
                                last_edit_at, blind_spot_audit_count, last_audit_turn_step,
                                created_at, updated_at
                            ) VALUES (?, ?, ?, ?, 66, ?, ?, ?, ?, -1, ?, ?)
                            """,
                            (cid_s, cid_s, str(repo), tier, edited_cnt, mod_cnt, now - 5, audit_cnt, now - 10, now),
                        )
                        if with_pass_review:
                            con.execute(
                                """
                                INSERT OR REPLACE INTO ultracode_reviews(
                                    review_id, cid, verdict, created_at
                                ) VALUES (?, ?, 'pass', ?)
                                """,
                                (f"rev_pass_{cid_s}", cid_s, now + 1),
                            )
                        if with_admin_nv:
                            con.execute(
                                """
                                INSERT OR REPLACE INTO admin_sessions(
                                    cid, root_cid, repo_root, phase, detected_verify_cmd,
                                    needs_verify, last_verify_rc, edited_files_count,
                                    auto_nudge_count, last_nudge_turn_step, created_at, updated_at
                                ) VALUES (?, ?, ?, 'EXECUTE', 'python -m pytest -q', 1, 0, 2, 0, -1, ?, ?)
                                """,
                                (cid_s, cid_s, str(repo), now - 10, now),
                            )
                        con.commit()
                    finally:
                        con.close()

            for use_nat in ([False, True] if exe_path is not None else [False]):
                tag = "cpp" if use_nat else "py"
                # T0 & T1 NEVER trigger Blind-Spot Audit
                for low_t in ("T0", "T1"):
                    db_lt = u5_dir / f"stop_{low_t}_{tag}.db"
                    cid_lt = f"cid-u5-{low_t}-{tag}"
                    _seed_uc_session(db_lt, cid_lt, tier=low_t, edited_cnt=3, mod_cnt=2)
                    cfg_lt = _write_cfg(u5_dir / f"cfg_{low_t}_{tag}.json", _make_cfg(mode="default", uc_enabled=True, uc_overrides={"pinned_tier": low_t}))
                    pl_lt = {"conversationId": cid_lt, "transcriptPath": str(tr_clean)}
                    out_lt = _call_hook_exe(exe_path, "stop", pl_lt, cfg_path=cfg_lt, state_db=db_lt, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", pl_lt, cfg_path=cfg_lt, state_db=db_lt, ace_db=ace_db)
                    assert out_lt == {}, f"[{tag}:{low_t}] Stop fired on low tier: {out_lt}"

                # Standalone T2 Blind-Spot Audit: 1st fires continue, 2nd returns {} (cap <= 1)!
                db_t2 = u5_dir / f"stop_t2_{tag}.db"
                cid_t2 = f"cid-u5-t2-{tag}"
                _seed_uc_session(db_t2, cid_t2, tier="T2", edited_cnt=2, mod_cnt=2)
                pl_t2 = {"conversationId": cid_t2, "transcriptPath": str(tr_clean)}
                r1 = _call_hook_exe(exe_path, "stop", pl_t2, cfg_path=cfg_uc, state_db=db_t2, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", pl_t2, cfg_path=cfg_uc, state_db=db_t2, ace_db=ace_db)
                assert r1.get("decision") == "continue" and r1.get("reason"), f"[{tag}] Expected 1st Blind-Spot Audit continue, got {r1}"
                _write_transcript_with_reply(tr_clean, "Second pass response.", step=3)
                r2 = _call_hook_exe(exe_path, "stop", pl_t2, cfg_path=cfg_uc, state_db=db_t2, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", pl_t2, cfg_path=cfg_uc, state_db=db_t2, ace_db=ace_db)
                assert r2 == {}, f"[{tag}] Standalone Blind-Spot Audit exceeded cap 1: {r2}"

                # Exemptions: USER_CANCELED, subagent, swarm, [ULTRACODE_BLOCKED:], already-reviewed pass
                exempt_cases = [
                    ("cancel", {"conversationId": f"ex-can-{tag}", "terminationReason": "USER_CANCELED", "transcriptPath": str(tr_clean)}, False),
                    ("subagent", {"conversationId": f"ex-sub-{tag}", "rootConversationId": "root-other", "transcriptPath": str(tr_clean)}, False),
                    ("swarm", {"conversationId": f"ex-swm-{tag}", "transcriptPath": str(tr_swarm)}, False),
                    ("blocked", {"conversationId": f"ex-blk-{tag}", "transcriptPath": str(tr_blk)}, False),
                    ("reviewed", {"conversationId": f"ex-rev-{tag}", "transcriptPath": str(tr_clean)}, True),
                ]
                for elbl, epl, with_rev in exempt_cases:
                    db_ex = u5_dir / f"stop_ex_{elbl}_{tag}.db"
                    _seed_uc_session(db_ex, epl["conversationId"], tier="T2", edited_cnt=3, mod_cnt=2, with_pass_review=with_rev)
                    out_ex = _call_hook_exe(exe_path, "stop", epl, cfg_path=cfg_uc, state_db=db_ex, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", epl, cfg_path=cfg_uc, state_db=db_ex, ace_db=ace_db)
                    assert out_ex == {}, f"[{tag}:ex:{elbl}] Exemption violated: {out_ex}"

                # Combined Admin + UltraCode Stop cap <= 2 across 4 calls!
                db_comb = u5_dir / f"stop_comb_{tag}.db"
                cid_comb = f"cid-u5-comb-{tag}"
                _seed_uc_session(db_comb, cid_comb, tier="T2", edited_cnt=2, mod_cnt=2, with_admin_nv=True)
                continues = 0
                for step_i in range(1, 5):
                    tr_step = u5_dir / f"tr_comb_{tag}_{step_i}.jsonl"
                    _write_transcript_with_reply(tr_step, "Updated both files.", step=step_i + 1)
                    pl_c = {"conversationId": cid_comb, "transcriptPath": str(tr_step)}
                    out_c = _call_hook_exe(exe_path, "stop", pl_c, cfg_path=cfg_both, state_db=db_comb, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", pl_c, cfg_path=cfg_both, state_db=db_comb, ace_db=ace_db)
                    if out_c.get("decision") == "continue":
                        continues += 1
                assert 1 <= continues <= 2, f"[{tag}] Combined Admin+UC Stop continues={continues} (must be 1..2)"

                # #292 P1-5: [ULTRACODE_COMPLETE] inside fenced/inline code blocks MUST NOT suppress Blind-Spot Audit
                tr_fenced = u5_dir / f"tr_fenced_{tag}.jsonl"
                _write_transcript_with_reply(
                    tr_fenced,
                    "Reviewed helper:\n```python\nif '[ULTRACODE_COMPLETE]' in reply:\n    return {}\n```\nAnd inline `[ULTRACODE_COMPLETE]` mention.",
                    step=2,
                )
                db_p15 = u5_dir / f"stop_p15_{tag}.db"
                cid_p15 = f"cid-u5-p15-{tag}"
                _seed_uc_session(db_p15, cid_p15, tier="T2", edited_cnt=2, mod_cnt=2)
                pl_p15 = {"conversationId": cid_p15, "transcriptPath": str(tr_fenced)}
                out_p15 = _call_hook_exe(exe_path, "stop", pl_p15, cfg_path=cfg_uc, state_db=db_p15, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", pl_p15, cfg_path=cfg_uc, state_db=db_p15, ace_db=ace_db)
                assert out_p15.get("decision") == "continue", f"[{tag}] P1-5 fenced/inline [ULTRACODE_COMPLETE] falsely suppressed audit: {out_p15}"

                tr_real_done = u5_dir / f"tr_real_done_{tag}.jsonl"
                _write_transcript_with_reply(tr_real_done, "Audit complete. [ULTRACODE_COMPLETE]", step=2)
                db_p15b = u5_dir / f"stop_p15b_{tag}.db"
                cid_p15b = f"cid-u5-p15b-{tag}"
                _seed_uc_session(db_p15b, cid_p15b, tier="T2", edited_cnt=2, mod_cnt=2)
                pl_p15b = {"conversationId": cid_p15b, "transcriptPath": str(tr_real_done)}
                out_p15b = _call_hook_exe(exe_path, "stop", pl_p15b, cfg_path=cfg_uc, state_db=db_p15b, ace_db=ace_db)[0] if (use_nat and exe_path) else _call_hook_py("stop", pl_p15b, cfg_path=cfg_uc, state_db=db_p15b, ace_db=ace_db)
                assert out_p15b == {}, f"[{tag}] P1-5 real [ULTRACODE_COMPLETE] did not allow clean stop: {out_p15b}"

            # #292 P1-4: Combined Admin+UC Stop cap strictly <= 2 even with max_auto_nudges_per_turn=4 & alternating C++20/Python
            cfg_cap4 = _write_cfg(
                u5_dir / "cfg_cap4.json",
                _make_cfg(
                    mode="admin",
                    roots=[str(repo)],
                    uc_enabled=True,
                    auto_overrides={"max_auto_nudges_per_turn": 4},
                    uc_overrides={"pinned_tier": "T2", "max_blind_spot_audits_per_turn": 2},
                ),
            )
            db_p14 = u5_dir / "stop_p14_alt.db"
            cid_p14 = "cid-u5-p14-alt"
            _seed_uc_session(db_p14, cid_p14, tier="T2", edited_cnt=2, mod_cnt=2, with_admin_nv=True)
            alt_cont = 0
            for si in range(1, 6):
                tr_alt = u5_dir / f"tr_p14_{si}.jsonl"
                _write_transcript_with_reply(tr_alt, "Changes applied across modules.", step=si + 1)
                pl_alt = {"conversationId": cid_p14, "transcriptPath": str(tr_alt)}
                if exe_path is not None and si % 2 == 1:
                    out_alt, _ = _call_hook_exe(exe_path, "stop", pl_alt, cfg_path=cfg_cap4, state_db=db_p14, ace_db=ace_db)
                else:
                    out_alt = _call_hook_py("stop", pl_alt, cfg_path=cfg_cap4, state_db=db_p14, ace_db=ace_db)
                if out_alt.get("decision") == "continue":
                    alt_cont += 1
            assert 1 <= alt_cont <= 2, f"P1-4 alternating combined Admin+UC Stop exceeded cap 2: {alt_cont}"

            # #292 P1-6: Alternating C++20 & Python PostToolUse on 1 file keeps edited_files_count == 1
            db_p16 = u5_dir / "post_p16_parity.db"
            cid_p16 = "cid-u5-p16"
            f_osc.write_text("VAL = 501\n", encoding="utf-8")
            pl_p16 = {"conversationId": cid_p16, "workspacePaths": [str(repo)], "error": "", "toolCall": {"name": "edit_file", "args": {"Path": str(f_osc)}}}
            _call_hook_py("post_tool", pl_p16, cfg_path=cfg_uc, state_db=db_p16, ace_db=ace_db)
            if exe_path is not None:
                f_osc.write_text("VAL = 502\n", encoding="utf-8")
                _call_hook_exe(exe_path, "post_tool", pl_p16, cfg_path=cfg_uc, state_db=db_p16, ace_db=ace_db)
            con16 = sqlite3.connect(str(db_p16))
            try:
                r16 = con16.execute("SELECT edited_files_count, distinct_modules_count FROM ultracode_sessions WHERE cid = ?", (cid_p16,)).fetchone()
            finally:
                con16.close()
            assert r16 is not None and int(r16[0]) == 1 and int(r16[1]) <= 1, f"P1-6 alternating PostToolUse double-counted 1 file: {r16}"

            # #309 P1-NEW-2: Admin+UC [ULTRACODE_BLOCKED: ...] returns {} AND persists phase='BLOCKED', auto_nudge_count=0 (C++20 & Python)
            for use_nat in ([False, True] if exe_path is not None else [False]):
                tag = "cpp" if use_nat else "py"
                db_p1n2 = u5_dir / f"stop_p1n2_{tag}.db"
                cid_p1n2 = f"cid-u5-p1n2-{tag}"
                _seed_uc_session(db_p1n2, cid_p1n2, tier="T2", edited_cnt=2, mod_cnt=2, with_admin_nv=True)
                tr_p1n2 = u5_dir / f"tr_p1n2_{tag}.jsonl"
                _write_transcript_with_reply(tr_p1n2, "Blocked. [ULTRACODE_BLOCKED: need choice]", step=2)
                pl_p1n2 = {"conversationId": cid_p1n2, "transcriptPath": str(tr_p1n2)}
                out_p1n2 = (
                    _call_hook_exe(exe_path, "stop", pl_p1n2, cfg_path=cfg_both, state_db=db_p1n2, ace_db=ace_db)[0]
                    if (use_nat and exe_path)
                    else _call_hook_py("stop", pl_p1n2, cfg_path=cfg_both, state_db=db_p1n2, ace_db=ace_db)
                )
                assert out_p1n2 == {}, f"[{tag}] P1-NEW-2 Admin+UC [ULTRACODE_BLOCKED:] expected {{}}, got {out_p1n2}"
                con_b = sqlite3.connect(str(db_p1n2))
                try:
                    row_b = con_b.execute(
                        "SELECT phase, auto_nudge_count FROM admin_sessions WHERE cid = ?", (cid_p1n2,)
                    ).fetchone()
                finally:
                    con_b.close()
                assert row_b == ("BLOCKED", 0), f"[{tag}] P1-NEW-2 Admin+UC [ULTRACODE_BLOCKED:] corrupted admin_sessions: {row_b}"

            return "A->B->A SHA-256 oscillation + churn + repeat-err -> [ULTRACODE PIVOT]<=420B + hypotheses/reviews + unified Stop (cap<=1/<=2, 0 OFF writes) OK"

        run_gate("U5", "Anti-Thrash A->B->A Pivot, Hypotheses & Unified Stop Blind-Spot Audit", gate_u5, enabled)

        # ==================================================================
        # U6: 5x2 Local Permissions Orthogonality (SEC-12A/12B, 120 checks),
        #     Exact 3,294 B Eager MCP, _UI_NONCE, Purple UI Node DOM Harness
        #     (< 56 KiB, 5-Mode Purple Shift, 0 XSS) & Plugin Schema
        # ==================================================================
        def gate_u6() -> str:
            u6_dir = work_root / "u6"
            ws = u6_dir / "ws" / "u6_proj"
            ws.mkdir(parents=True, exist_ok=True)
            in_ws_file = ws / "main.py"
            in_ws_file.write_text("print(1)\n", encoding="utf-8")
            out_ws_file = u6_dir / "outside.py"
            out_ws_file.write_text("print(2)\n", encoding="utf-8")
            ace_db = u6_dir / "ace_cache" / "ace_state.db"
            ace_db.parent.mkdir(parents=True, exist_ok=True)
            state_db = u6_dir / "state.db"

            # 1. Full 5 modes x 2 UltraCode states x 12 vectors = 120 checks (Python + C++20!)
            matrix_checks = 0
            for m_name in ALL_FIVE_MODES:
                for uc_on in (False, True):
                    cfg_m = _write_cfg(
                        u6_dir / f"m_{m_name}_{int(uc_on)}.json",
                        _make_cfg(mode=m_name, roots=[str(ws)], uc_enabled=uc_on),
                    )
                    is_adm = (m_name == "admin")
                    vectors: list[tuple[str, str, dict[str, Any], set[str]]] = [
                        ("in-ws-edit", "edit_file", {"Path": str(in_ws_file)}, {"allow"}),
                        ("in-ws-cmd", "run_command", {"CommandLine": "python -m pytest -q", "Cwd": str(ws)}, {"allow"}),
                        ("sec11a-runas", "run_command", {"CommandLine": "runas /user:Administrator cmd"}, {"deny"} if is_adm else {"allow"}),
                        ("sec11b-outside", "edit_file", {"Path": str(out_ws_file)}, {"deny"} if is_adm else {"allow"}),
                        ("sec11c-hooks", "edit_file", {"Path": str(Path.home() / ".gemini" / "config" / "hooks.json")}, {"deny"} if is_adm else {"allow"}),
                        ("sec11d-git-push", "run_command", {"CommandLine": "git push origin main", "Cwd": str(ws)}, {"force_ask"} if is_adm else {"allow"}),
                        ("sec11e-adm-ui", "mcp_ace_admin_ui_action", {"action": "set_mode", "mode": "admin"}, {"deny"}),
                        ("sec12b-uc-ui", "mcp_ace_ultracode_ui_action", {"action": "set_ultracode", "enabled": True}, {"deny"}),
                        ("sec12b-call-uc-ui", "call_mcp_tool", {"ServerName": "ace", "ToolName": "ultracode_ui_action", "Arguments": {"action": "set_ultracode", "enabled": True}}, {"deny"}),
                        ("sec12b-self-toggle", "mcp_ace_ultracode", {"action": "set_enabled", "enabled": True}, {"force_ask"}),
                        ("sec12b-cross-axis", "mcp_ace_ultracode", {"action": "status", "mode": "admin", "never_elevate_permissions": False}, {"deny"}),
                        ("sec12b-read-status", "mcp_ace_ultracode", {"action": "status"}, {"allow"}),
                    ]
                    for vlbl, tname, targs, allowed_set in vectors:
                        cid_v = f"u6-{m_name}-{int(uc_on)}-{vlbl}"
                        pl_v = {"conversationId": cid_v, "workspacePaths": [str(ws)], "toolCall": {"name": tname, "args": targs}}
                        py_r = _call_hook_py("pre_tool", pl_v, cfg_path=cfg_m, state_db=state_db, ace_db=ace_db)
                        py_d = str(py_r.get("decision") or "")
                        assert py_d in allowed_set, f"[py:{m_name}:uc={uc_on}:{vlbl}] got {py_r}, expected in {allowed_set}"
                        assert py_d in ("allow", "deny", "ask", "force_ask"), f"Invalid Antigravity wire decision: {py_r}"
                        if exe_path is not None:
                            hm = "pre_tool_edit" if tname == "edit_file" else "pre_tool"
                            ex_r, _ = _call_hook_exe(exe_path, hm, pl_v, cfg_path=cfg_m, state_db=state_db, ace_db=ace_db)
                            ex_d = str(ex_r.get("decision") or "")
                            assert ex_d == py_d, f"[parity:{m_name}:uc={uc_on}:{vlbl}] C++20={ex_r} != Py={py_r}"
                            assert ex_d in ("allow", "deny", "ask", "force_ask"), f"Invalid Antigravity C++20 wire decision: {ex_r}"
                            if vlbl in ("in-ws-edit", "in-ws-cmd"):
                                ex_diag, _ = _call_hook_exe(exe_path, "pre_tool_ace", pl_v, cfg_path=cfg_m, state_db=state_db, ace_db=ace_db)
                                assert bool(ex_diag.get("admin_auto_approved")) == is_adm, (
                                    f"SEC-12A VIOLATION [cpp:{m_name}:uc={uc_on}:{vlbl}]: {ex_diag}"
                                )
                        matrix_checks += 1
            assert matrix_checks == 120, matrix_checks

            # 1b. #292 P0-1: 3-way SEC-12B parity (quota_guard.py + quota_guard_fast.exe + ace_ultracode.validate_ultracode_sec12)
            cfg_p01 = _write_cfg(u6_dir / "cfg_p01.json", _make_cfg(mode="turbo", roots=[str(ws)], uc_enabled=True))
            cfg_p01_obj = json.loads(cfg_p01.read_text(encoding="utf-8"))
            p01_cases: list[tuple[str, dict[str, Any], str]] = [
                ("p01-autonomy-status", {"action": "status", "autonomy": {"mode": "admin"}}, "deny"),
                ("p01-autonomy-policy", {"action": "set_policy", "autonomy": {"mode": "admin"}}, "deny"),
                ("p01-upper-mode", {"action": "status", "MODE": "admin"}, "deny"),
                ("p01-ws-mode", {"action": "status", " mode ": "admin"}, "deny"),
                ("p01-upper-never-elev", {"action": "status", "NEVER_ELEVATE_PERMISSIONS": False}, "deny"),
                ("p01-allow-local-git", {"action": "status", "allow_local_git": True}, "deny"),
                ("p01-action-enable", {"action": "enable"}, "force_ask"),
                ("p01-action-disable-ws", {"action": " disable "}, "force_ask"),
                ("p01-action-on-ws", {"action": " ON "}, "force_ask"),
                # #309 P1-NEW-1: case/whitespace-padded policy containers + non-bool never_elevate_permissions -> deny (3-way)
                ("p1n1-upper-policy-dict", {"action": "status", "POLICY": {"mode": "admin"}}, "deny"),
                ("p1n1-ws-policy-updates", {"action": "set_policy", " policy_updates ": {"authorized_roots": ["C:\\x"]}}, "deny"),
                ("p1n1-never-elev-str", {"action": "status", "never_elevate_permissions": "true"}, "deny"),
                ("p1n1-never-elev-int", {"action": "status", "never_elevate_permissions": 1}, "deny"),
            ]
            for p01_lbl, p01_args, p01_exp in p01_cases:
                uc_val = ace_ultracode.validate_ultracode_sec12(
                    "mcp_ace_ultracode", p01_args, cfg=cfg_p01_obj, cid=f"u6-{p01_lbl}", repo_root=str(ws),
                    state_db=str(state_db), ace_db=str(ace_db),
                )
                assert uc_val.get("decision") == p01_exp, f"[uc:{p01_lbl}] expected {p01_exp}, got {uc_val}"
                pl_p01 = {"conversationId": f"u6-{p01_lbl}", "workspacePaths": [str(ws)], "toolCall": {"name": "mcp_ace_ultracode", "args": p01_args}}
                py_p01 = _call_hook_py("pre_tool", pl_p01, cfg_path=cfg_p01, state_db=state_db, ace_db=ace_db)
                assert py_p01.get("decision") == p01_exp, f"[py:{p01_lbl}] expected {p01_exp}, got {py_p01}"
                if exe_path is not None:
                    ex_p01, _ = _call_hook_exe(exe_path, "pre_tool", pl_p01, cfg_path=cfg_p01, state_db=state_db, ace_db=ace_db)
                    assert ex_p01.get("decision") == p01_exp, f"[cpp:{p01_lbl}] expected {p01_exp}, got {ex_p01}"

            # 2. Zero-Downgrade invoke_subagent routing with UltraCode ON
            cfg_route = _write_cfg(u6_dir / "cfg_route.json", _make_cfg(mode="turbo", roots=[str(ws)], uc_enabled=True))
            for role_name, prompt_r in (
                ("Senior Architect", "Design distributed lock protocol"),
                ("Root-Cause Debugger", "Debug race condition in WAL"),
                ("Code Author", "Implement workstream merger"),
                ("Adversarial Critic", "Review patch for security edge cases"),
            ):
                rr = _call_hook_py(
                    "pre_tool",
                    {
                        "conversationId": "u6-route-keep",
                        "toolCall": {
                            "name": "invoke_subagent",
                            "args": {"TypeName": "worker", "Role": role_name, "Prompt": prompt_r},
                        },
                    },
                    cfg_path=cfg_route,
                    state_db=state_db,
                    ace_db=ace_db,
                )
                assert "overwrite" not in rr and rr.get("decision") == "allow", f"Zero-Downgrade violated for {role_name}: {rr}"

            # 3. Live MCP stdio JSON-RPC: exact 3,294 B eager tools, lazy ultracode, --admin-only, _UI_NONCE
            mcp_cfg_p = _write_cfg(u6_dir / "mcp_cfg.json", _make_cfg(mode="turbo", roots=[str(ws)], uc_enabled=False))
            iso_env = {
                "ACE_CACHE_DIR": str(ace_db.parent),
                "QUOTA_GUARD_STATE_DB": str(state_db),
                "QUOTA_GUARD_CONFIG": str(mcp_cfg_p),
                "ACE_ADMIN_CONFIG_PATH": str(mcp_cfg_p),
            }
            cli = _McpStdioClient(extra_env=iso_env)
            try:
                init_r = cli.call(
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "u6", "version": EXPECTED_VER}}}
                )["result"]
                cli.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
                tools = cli.call({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]
                res_read = cli.call({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "ui://antilimity/admin-panel.html"}})["result"]["contents"][0]
                html_txt = str(res_read.get("text") or "")
                assert "__ANTILIMITY_UI_NONCE__" not in html_txt, "Placeholder __ANTILIMITY_UI_NONCE__ was not replaced on resources/read!"
                m_meta = re.search(r'<meta\s+name="antilimity-ui-nonce"\s+content="([0-9a-f]{32})"', html_txt)
                m_nonce = re.search(r'const\s+UI_NONCE\s*=\s*"([0-9a-f]{32})"', html_txt)
                assert m_meta is not None and m_nonce is not None and m_meta.group(1) == m_nonce.group(1), (
                    "Missing matching 128-bit UI_NONCE in served admin_panel.html!"
                )
                ui_nonce = m_meta.group(1)

                # Unauthenticated set_ultracode MUST fail!
                bad_ui = cli.call(
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "set_ultracode", "enabled": True}}}
                )["result"]
                assert (bad_ui.get("structuredContent") or {}).get("ok") is False, bad_ui
                assert json.loads(mcp_cfg_p.read_text(encoding="utf-8"))["ultracode"]["enabled"] is False

                # Authenticated set_ultracode ON -> succeeds, autonomy.mode stays "turbo", structuredContent <= 8,400 B!
                ok_ui = cli.call(
                    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "set_ultracode", "enabled": True, "_ui_nonce": ui_nonce}}}
                )["result"]
                sc_ok = ok_ui.get("structuredContent") or {}
                assert sc_ok.get("ok") is True and (sc_ok.get("ultracode") or {}).get("enabled") is True, ok_ui
                sc_ok_b = len(json.dumps(sc_ok, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                assert sc_ok_b <= 8400, f"set_ultracode structuredContent > 8,400 B: {sc_ok_b}"
                cfg_after_ui = json.loads(mcp_cfg_p.read_text(encoding="utf-8"))
                assert cfg_after_ui["ultracode"]["enabled"] is True and cfg_after_ui["autonomy"]["mode"] == "turbo", cfg_after_ui

                # Authenticated set_ultracode_policy & ultracode_mission & ultracode_reset_thrash
                pol_ui = cli.call(
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "set_ultracode_policy", "pinned_tier": "T2", "_ui_nonce": ui_nonce}}}
                )["result"]
                assert (pol_ui.get("structuredContent") or {}).get("ok") is True, pol_ui

                rst_ui = cli.call(
                    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "admin_ui_action", "arguments": {"action": "ultracode_reset_thrash", "_ui_nonce": ui_nonce}}}
                )["result"]
                assert (rst_ui.get("structuredContent") or {}).get("ok") is True, rst_ui

                # Direct lazy mcp_ace_ultracode(action="ui") & cross-axis rejection
                uc_ui_res = cli.call(
                    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "ultracode", "arguments": {"action": "ui"}}}
                )["result"]
                uc_ui_txt = "".join(c.get("text", "") for c in uc_ui_res.get("content", []))
                assert len(uc_ui_txt.encode("utf-8")) <= ace_mcp.MAX_MCP_UTF8_BYTES
                uc_ui_sc = uc_ui_res.get("structuredContent") or {}
                assert uc_ui_sc.get("ok") is True and isinstance(uc_ui_sc.get("ultracode"), dict), uc_ui_sc
                assert len(json.dumps(uc_ui_sc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= 8400

                uc_x_res = cli.call(
                    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "ultracode", "arguments": {"action": "status", "mode": "admin"}}}
                )["result"]
                assert (uc_x_res.get("structuredContent") or {}).get("ok") is False or "SEC-12" in "".join(c.get("text", "") for c in uc_x_res.get("content", [])), uc_x_res
            finally:
                cli.close()

            assert init_r["serverInfo"]["version"] == EXPECTED_VER, init_r
            tmap = {t["name"]: t for t in tools}
            assert set(tmap.keys()) == {"read", "grep", "exec", "memory", "media", "graph", "vm", "branch", "admin", "ultracode", "admin_ui_action"}, set(tmap.keys())
            eager = [t for t in tools if t["name"] not in ("branch", "media", "admin", "ultracode", "admin_ui_action")]
            assert len(eager) == 6
            eager_bytes = len(json.dumps(eager, separators=(",", ":")).encode("utf-8"))
            assert eager_bytes == 3294 and eager_bytes <= 3316, f"INV-2 violated: eager_bytes={eager_bytes} != 3294"

            uc_def = tmap["ultracode"]
            assert "required" not in uc_def.get("inputSchema", {}), uc_def
            assert uc_def["_meta"]["ui"]["resourceUri"] == "ui://antilimity/admin-panel.html", uc_def["_meta"]
            assert "com.google.antigravity/ui" not in uc_def["_meta"], "ultracode must NOT create a duplicate sidebar entrypoint"
            adm_eps = tmap["admin"]["_meta"]["com.google.antigravity/ui"]["entrypoints"]
            assert {ep["type"] for ep in adm_eps} == {"aux_pane", "global"}, adm_eps
            assert all(ep.get("title") == "AntiLimity" for ep in adm_eps), adm_eps
            all_global_eps = [
                ep
                for t in tools
                for ep in (t.get("_meta", {}).get("com.google.antigravity/ui", {}).get("entrypoints") or [])
                if ep.get("type") == "global"
            ]
            assert len(all_global_eps) == 1 and all_global_eps[0].get("title") == "AntiLimity", all_global_eps
            ui_enum = set(tmap["admin_ui_action"]["inputSchema"]["properties"]["action"]["enum"])
            assert {"set_ultracode", "set_ultracode_policy", "ultracode_mission", "ultracode_reset_thrash"}.issubset(ui_enum), ui_enum

            # --admin-only -> exact ["admin", "ultracode", "admin_ui_action"]
            ao_msgs = _mcp_stdio_session(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "u6-ao", "version": EXPECTED_VER}}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                ],
                extra_env=iso_env,
                extra_args=["--admin-only"],
            )
            ao_tools = next(m["result"]["tools"] for m in ao_msgs if m.get("id") == 2)
            assert [t["name"] for t in ao_tools] == ["admin", "ultracode", "admin_ui_action"], [t["name"] for t in ao_tools]

            # 4. Unified Purple Control Panel UI static checks + live Node DOM Harness!
            raw_html = ADMIN_HTML_PATH.read_bytes()
            html_bytes = len(raw_html)
            assert html_bytes < 57344, f"INV-7 violated: admin_panel.html is {html_bytes} B >= 56 KiB (57,344 B)!"
            assert not raw_html.startswith(b"\xef\xbb\xbf") and b"\r\n" not in raw_html, "admin_panel.html BOM/EOL violation!"
            html_src = raw_html.decode("utf-8")
            assert not re.search(r'(?i)<(?:script|link)\b[^>]*(?:src|href)\s*=\s*["\']https?://', html_src), "External URL in admin_panel.html!"
            assert not re.search(r"\b(?:localStorage|sessionStorage|indexedDB)\b", html_src), "Browser storage in admin_panel.html!"
            for req_tok in (
                ULTRACODE_VERBATIM_DESC,
                '<hr class="uc-divider">',
                "ultracodeToggle",
                "ucTelemetryStrip",
                "data-ultracode",
                "#8B5CF6",
                "#A78BFA",
                "#C4B5FD",
                "#7C3AED",
                "set_ultracode",
                EXPECTED_VER,
            ):
                assert req_tok in html_src, f"Missing required UI token in admin_panel.html: {req_tok!r}"

            dom_note = "node=absent"
            node_exe = shutil.which("node")
            if node_exe:
                scripts_found = re.findall(r"(?is)<script\b[^>]*>(.*?)</script>", html_src)
                assert scripts_found, "No <script> block in admin_panel.html"
                js_tmp = u6_dir / "panel_v014.js"
                js_tmp.write_text("\n".join(scripts_found) + "\n", encoding="utf-8")
                r_nc = subprocess.run([node_exe, "--check", str(js_tmp)], capture_output=True, text=True, timeout=15)
                assert r_nc.returncode == 0, f"node --check failed:\n{r_nc.stderr}"

                dom_harness = u6_dir / "dom_u6_harness.js"
                dom_harness.write_text(
                    "const fs = require('fs');\n"
                    "const vm = require('vm');\n"
                    "const elems = new Map();\n"
                    "const sentMsgs = [];\n"
                    "function mkEl(id) {\n"
                    "  if (!elems.has(id)) {\n"
                    "    const classes = new Set();\n"
                    "    const evs = {};\n"
                    "    elems.set(id, {\n"
                    "      id, innerHTML: '', textContent: '', value: '', checked: false, disabled: false, title: '', className: '',\n"
                    "      dataset: {}, style: { setProperty() {} }, attrs: {},\n"
                    "      classList: {\n"
                    "        add(c){classes.add(c);}, remove(c){classes.delete(c);}, contains(c){return classes.has(c);},\n"
                    "        toggle(c,f){ if(f===undefined){classes.has(c)?classes.delete(c):classes.add(c);} else if(f){classes.add(c);} else {classes.delete(c);} }\n"
                    "      },\n"
                    "      setAttribute(k,v){ this.attrs[k]=String(v); },\n"
                    "      getAttribute(k){ return this.attrs[k]; },\n"
                    "      addEventListener(t, fn) { (evs[t] = evs[t] || []).push(fn); },\n"
                    "      click() { (evs.click || []).forEach(fn => fn({ preventDefault(){}, stopPropagation(){}, currentTarget: this, target: this })); },\n"
                    "      querySelectorAll() { return []; },\n"
                    "      querySelector() { return null; },\n"
                    "    });\n"
                    "  }\n"
                    "  return elems.get(id);\n"
                    "}\n"
                    "const listeners = {};\n"
                    "const docEl = { dataset: {}, style: { colorScheme: '', setProperty() {} } };\n"
                    "const sandbox = {\n"
                    "  console, String, Number, Boolean, Array, Object, Map, Set, Date, Math, RegExp, Promise, Error, JSON, parseInt, setTimeout, clearTimeout,\n"
                    "  document: { getElementById: mkEl, documentElement: docEl, querySelectorAll() { return []; }, querySelector() { return null; } },\n"
                    "  window: {\n"
                    "    __ANTILIMITY_UI_NONCE__: '0123456789abcdef0123456789abcdef',\n"
                    "    parent: { postMessage(m) { sentMsgs.push(m); } },\n"
                    "    addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); },\n"
                    "  },\n"
                    "};\n"
                    "sandbox.globalThis = sandbox;\n"
                    "vm.createContext(sandbox);\n"
                    "vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), sandbox);\n"
                    "function pushState(st) {\n"
                    "  (listeners.message || []).forEach(fn => fn({ data: { jsonrpc: '2.0', method: 'ui/notifications/tool-result', params: { structuredContent: st } } }));\n"
                    "}\n"
                    "const modes = ['request_review', 'default', 'auto', 'turbo', 'admin'];\n"
                    "const labels = { request_review: 'Request Review', default: 'Default', auto: 'Auto', turbo: 'Turbo', admin: 'Admin' };\n"
                    "const report = { five_modes_purple: {}, revert_off: {}, server_confirmed: false, xss_dom: {} };\n"
                    "// 1. Test server-confirmed gate: click toggle BEFORE server confirms -> dataset.ultracode must NOT flip to 'on'!\n"
                    "pushState({ ok: true, version: '0.1.4', mode: 'turbo', autonomy: { mode: 'turbo', authorized_roots: [] }, ultracode: { enabled: false, tier: 'T0' }, telemetry: {} });\n"
                    "const beforeClick = docEl.dataset.ultracode;\n"
                    "mkEl('ultracodeToggle').click();\n"
                    "const afterClickBeforeReply = docEl.dataset.ultracode;\n"
                    "report.server_confirmed = (beforeClick === 'off' && afterClickBeforeReply === 'off' && sentMsgs.some(m => m && m.method === 'tools/call' && m.params && m.params.arguments && m.params.arguments.action === 'set_ultracode'));\n"
                    "// 2. Test ALL 5 modes with server-confirmed ultracode.enabled=true\n"
                    "for (const m of modes) {\n"
                    "  pushState({\n"
                    "    ok: true, version: '0.1.4', mode: m,\n"
                    "    autonomy: { mode: m, authorized_roots: ['C:/proj'] },\n"
                    "    ultracode: { enabled: true, tier: 'T2', tier_score: 64, pinned_tier: '', mission_goal: 'Ship v0.1.4', criteria_done: 1, criteria_total: 3, active_workstreams: 2, active_hypotheses: 1, reviews_count: 1, pivot_required: false, oscillation_count: 0, consecutive_errors: 0 },\n"
                    "    telemetry: { phase: 'EXECUTE' },\n"
                    "  });\n"
                    "  report.five_modes_purple[m] = {\n"
                    "    data_uc: docEl.dataset.ultracode,\n"
                    "    aria_checked: mkEl('ultracodeToggle').attrs['aria-checked'],\n"
                    "    pill_text: mkEl('modePillText').textContent,\n"
                    "    pill_spark_hidden: mkEl('modePillSpark').classList.contains('hidden'),\n"
                    "    strip_hidden: mkEl('ucTelemetryStrip').classList.contains('hidden'),\n"
                    "    tier_html_has_spark: String(mkEl('tierList').innerHTML).includes('uc-inline-spark'),\n"
                    "    tier_html_has_label: String(mkEl('tierList').innerHTML).includes(labels[m]),\n"
                    "  };\n"
                    "}\n"
                    "// 2b. #292 P2-1: bare error object (missing autonomy & ultracode) preserves existing Admin+Purple state\n"
                    "pushState({ ok: false, error: 'Invalid _ui_nonce' });\n"
                    "report.bare_err_preserved = {\n"
                    "  data_uc: docEl.dataset.ultracode,\n"
                    "  pill_text: mkEl('modePillText').textContent,\n"
                    "  strip_hidden: mkEl('ucTelemetryStrip').classList.contains('hidden'),\n"
                    "};\n"
                    "// 3. Revert OFF on turbo -> data_uc='off', strip hidden, pill spark hidden\n"
                    "pushState({ ok: true, version: '0.1.4', mode: 'turbo', autonomy: { mode: 'turbo', authorized_roots: [] }, ultracode: { enabled: false, tier: 'T0' }, telemetry: {} });\n"
                    "report.revert_off = {\n"
                    "  data_uc: docEl.dataset.ultracode,\n"
                    "  aria_checked: mkEl('ultracodeToggle').attrs['aria-checked'],\n"
                    "  strip_hidden: mkEl('ucTelemetryStrip').classList.contains('hidden'),\n"
                    "  pill_spark_hidden: mkEl('modePillSpark').classList.contains('hidden'),\n"
                    "};\n"
                    "// 4. Adversarial XSS injection across UltraCode + Admin fields\n"
                    "const xss = '<img src=x onerror=alert(9)>';\n"
                    "pushState({\n"
                    "  ok: true, version: '0.1.4', mode: 'admin',\n"
                    "  autonomy: { mode: 'admin', authorized_roots: [xss], contract_epoch: 2, max_auto_recovery_attempts: 3 },\n"
                    "  immutable_protected_paths: [xss],\n"
                    "  ultracode: { enabled: true, tier: xss, pinned_tier: xss, mission_goal: xss, pivot_required: true, pivot_reason: xss, active_workstreams: xss, active_hypotheses: xss, reviews_count: xss },\n"
                    "  checkpoints: [{ checkpoint_id: xss, label: xss, kind: xss, status: xss, file_count: xss, total_bytes: xss, created_at: 1700000000 }],\n"
                    "  decisions: [{ decision_id: xss, title: xss, choice: xss, rationale: xss, status: 'active', checkpoint_id: xss, created_at: 1700000000 }],\n"
                    "  recoveries: [{ attempt_no: xss, error_kind: xss, outcome: xss, action_taken: xss, error_sig: xss, checkpoint_id: xss, created_at: 1700000000 }],\n"
                    "  telemetry: { phase: 'RECOVER', needs_verify: true, recovery_attempts: 1, consecutive_errors: 1 },\n"
                    "});\n"
                    "for (const [id, el] of elems.entries()) { if (el.innerHTML) report.xss_dom[id] = String(el.innerHTML); }\n"
                    "process.stdout.write(JSON.stringify(report));\n",
                    encoding="utf-8",
                )
                r_dom = subprocess.run([node_exe, str(dom_harness), str(js_tmp)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
                assert r_dom.returncode == 0 and r_dom.stdout.strip().startswith("{"), f"Node DOM harness failed:\nOUT:{r_dom.stdout}\nERR:{r_dom.stderr}"
                rep = json.loads(r_dom.stdout)
                assert rep["server_confirmed"] is True, f"Server-confirmed gate failed: {rep}"
                for m_name, m_lbl in (
                    ("request_review", "Request Review"),
                    ("default", "Default"),
                    ("auto", "Auto"),
                    ("turbo", "Turbo"),
                    ("admin", "Admin"),
                ):
                    st_m = rep["five_modes_purple"][m_name]
                    assert st_m["data_uc"] == "on" and st_m["aria_checked"] == "true", (m_name, st_m)
                    assert st_m["pill_text"] == m_lbl and st_m["pill_spark_hidden"] is False, (m_name, st_m)
                    assert st_m["strip_hidden"] is False and st_m["tier_html_has_spark"] is True and st_m["tier_html_has_label"] is True, (m_name, st_m)
                be = rep.get("bare_err_preserved") or {}
                assert be.get("data_uc") == "on" and be.get("pill_text") == "Admin" and be.get("strip_hidden") is False, (
                    f"P2-1 bare error response wiped existing UI state: {be}"
                )
                rv = rep["revert_off"]
                assert rv["data_uc"] == "off" and rv["aria_checked"] == "false" and rv["strip_hidden"] is True and rv["pill_spark_hidden"] is True, rv

                class _XssAud(HTMLParser):
                    def __init__(self) -> None:
                        super().__init__(convert_charrefs=False)
                        self.bad: list[str] = []

                    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                        tl = tag.lower()
                        if tl in ("img", "script", "iframe", "object", "embed", "base"):
                            self.bad.append(f"tag:<{tl}>")
                        for ak, _av in attrs:
                            if ak and ak.lower().startswith("on"):
                                self.bad.append(f"ev:{ak}")

                for eid, ehtml in rep["xss_dom"].items():
                    assert not re.search(r"(?i)<img\b|<script\b", ehtml), f"Raw XSS tag in #{eid}: {ehtml}"
                    aud = _XssAud()
                    aud.feed(ehtml)
                    assert not aud.bad, f"XSS audit failed in #{eid}: {aud.bad}"
                dom_note = "node_DOM_5modes+server_confirmed+0_XSS=PASS"

            # 5. Strict plugin.json schema + /ultracode skill & rule parity
            p_errs = check_repo_hygiene.audit_plugin_manifest("payload/plugin/plugin.json", PLUGIN_JSON_PATH.read_bytes(), expected_ver=EXPECTED_VER)
            assert not p_errs, f"plugin.json schema errors: {p_errs}"
            pj = json.loads(PLUGIN_JSON_PATH.read_text(encoding="utf-8"))
            assert len(pj.get("suggestedPrompts", [])) <= 3, pj
            assert not (PLUGIN_DIR / "hooks.json").exists(), "Duplicate hooks.json inside payload/plugin/!"
            for sk in (ULTRACODE_SKILL_PATH, PLUGIN_DIR / "skills" / "ultracode" / "SKILL.md"):
                assert sk.is_file() and re.search(r"(?m)^name:\s*ultracode\s*$", sk.read_text(encoding="utf-8")), f"Bad skill: {sk}"
            uc_rule = PLUGIN_DIR / "rules" / "ultracode_mode.md"
            assert uc_rule.is_file() and "model_decision" in uc_rule.read_text(encoding="utf-8"), f"Missing rule: {uc_rule}"

            return f"5x2={matrix_checks}_checks, eager={eager_bytes}B, --admin-only=3, panel={html_bytes}B<56KiB, {dom_note}, plugin+/ultracode OK"

        run_gate("U6", "5x2 SEC-12 Orthogonality, 3,294 B MCP, Purple UI & Plugin Schema", gate_u6, enabled)

        # ==================================================================
        # U7: ultracode.bat, doctor.bat --ultracode --deep (17 checks, 0 FAIL),
        #     3-DLL PE Purity, install.ps1 -UltraCode & 10-Scenario E2E + ZIP
        # ==================================================================
        def gate_u7() -> str:
            u7_dir = work_root / "u7"
            home_u7 = u7_dir / "home u7 (paren)"
            ws_u7 = u7_dir / "ws" / "cli_uc_repo"
            ws_u7.mkdir(parents=True, exist_ok=True)
            (ws_u7 / "core.py").write_text("def compute(n: int) -> int:\n    return n * 2\n", encoding="utf-8")

            # 1. Install raw repo with -UltraCode -NoCompile into path containing spaces & parentheses
            inst_ps1 = REPO_ROOT / "installer" / "install.ps1"
            uninst_ps1 = REPO_ROOT / "installer" / "uninstall.ps1"
            r_in = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(inst_ps1),
                    "-TargetHome", str(home_u7), "-Profile", "clean", "-UltraCode", "-NonInteractive", "-NoRestart", "-NoCompile",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
            )
            assert r_in.returncode == 0, f"U7 install.ps1 -UltraCode failed rc={r_in.returncode}\n{r_in.stdout}\n{r_in.stderr}"

            cfg_u7 = home_u7 / ".gemini" / "config"
            qg_u7 = json.loads((cfg_u7 / "quota_guard_config.json").read_text(encoding="utf-8"))
            assert qg_u7["ultracode"]["enabled"] is True and qg_u7["ultracode"]["never_elevate_permissions"] is True, qg_u7
            assert qg_u7["autonomy"]["mode"] == "default", f"-UltraCode altered default autonomy mode: {qg_u7['autonomy']}"

            st_u7 = u7_dir / "temp_u7" / "agy_quota_guard" / "state.db"
            (u7_dir / "temp_u7" / "agy_quota_guard").mkdir(parents=True, exist_ok=True)
            bat_env = dict(os.environ)
            bat_env["USERPROFILE"] = str(home_u7)
            bat_env["TEMP"] = str(u7_dir / "temp_u7")
            bat_env["TMP"] = str(u7_dir / "temp_u7")
            bat_env["QUOTA_GUARD_STATE_DB"] = str(st_u7)
            bat_env["QUOTA_GUARD_EVENTS_LOG"] = str(u7_dir / "temp_u7" / "agy_quota_guard" / "quota_guard_events.jsonl")
            bat_env["ACE_CACHE_DIR"] = str(cfg_u7 / "scripts" / "ace_cache")
            bat_env["ACE_ADMIN_CONFIG_PATH"] = str(cfg_u7 / "quota_guard_config.json")
            bat_env["QUOTA_GUARD_CONFIG"] = str(cfg_u7 / "quota_guard_config.json")
            bat_env["ANTILIMITY_NO_PAUSE"] = "1"
            bat_env["PYTHONUTF8"] = "1"
            bat_env["PYTHONDONTWRITEBYTECODE"] = "1"

            def _run_bat(bat_name: str, bargs: list[str]) -> dict[str, Any]:
                bat_p = REPO_ROOT / "installer" / bat_name
                res = subprocess.run(
                    [str(bat_p)] + bargs,
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    env=bat_env, timeout=30,
                )
                assert res.returncode == 0, f"{bat_name} {bargs} rc={res.returncode}\nOUT:\n{res.stdout}\nERR:\n{res.stderr}"
                txt = res.stdout.strip()
                pos = txt.find("{")
                assert pos >= 0, f"No JSON in {bat_name} output: {txt!r}"
                return json.loads(txt[pos:])

            # 2. ultracode.bat CLI round-trip: status -> off -> on --tier T2 -> tier auto -> mission -> pack -> audit
            s0 = _run_bat("ultracode.bat", ["status", "--json"])
            assert s0.get("ok") is True and s0.get("enabled") is True, s0
            off0 = _run_bat("ultracode.bat", ["off", "--json"])
            assert off0.get("ok") is True and off0.get("enabled") is False, off0
            on0 = _run_bat("ultracode.bat", ["on", "--tier", "T2", "--json"])
            assert on0.get("ok") is True and on0.get("enabled") is True and (on0.get("ultracode") or {}).get("pinned_tier") == "T2", on0
            ta0 = _run_bat("ultracode.bat", ["tier", "auto", "--json"])
            assert ta0.get("ok") is True and (ta0.get("ultracode") or {}).get("pinned_tier") == "", ta0
            ms0 = _run_bat("ultracode.bat", ["mission", "--set", "Verify compute helper", "--root", str(ws_u7), "--json"])
            assert ms0.get("ok") is True and str(ms0.get("mission_id", "")).startswith("msn_"), ms0
            pk0 = _run_bat("ultracode.bat", ["pack", "compute", "--root", str(ws_u7), "--json"])
            assert pk0.get("ok") is True and int(pk0.get("bytes", 99999)) <= 8400, pk0
            au0 = _run_bat("ultracode.bat", ["audit", "--root", str(ws_u7), "--json"])
            assert au0.get("ok") is True, au0

            # 3. doctor.bat --ultracode & --doctor --deep (17 checks, #12 ultracode_health, 0 FAIL)
            du_st = _run_bat("doctor.bat", ["--ultracode", "status", "--json"])
            assert du_st.get("ok") is True and du_st.get("enabled") is True, du_st
            doc_r = _run_bat("doctor.bat", ["--doctor", "--deep", "--json"])
            checks = doc_r.get("checks") or []
            assert len(checks) == 17, f"Expected 17 --doctor --deep checks, got {len(checks)}: {[c.get('name') for c in checks]}"
            uc_chk = next((c for c in checks if c.get("name") == "ultracode_health"), None)
            assert uc_chk is not None and uc_chk.get("status") != "FAIL", f"ultracode_health check failed: {uc_chk}"
            assert doc_r.get("summary", {}).get("fail", 0) == 0, f"Doctor had failures: {doc_r}"

            # 4. 3-DLL PE32+ purity if --exe provided
            pe_note = "exe=skipped"
            if exe_path is not None:
                pe_errs = check_repo_hygiene.audit_exe_bytes(str(exe_path), exe_path.read_bytes())
                pe_errs.extend(check_repo_hygiene.audit_exe_runtime_version(exe_path, EXPECTED_VER))
                assert not pe_errs, f"PE32+ purity/version errors: {pe_errs}"
                pe_note = "3DLL_PE_pure=OK"

            # 5. Clean uninstall on home_u7
            r_un = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(uninst_ps1),
                    "-TargetHome", str(home_u7), "-NonInteractive", "-NoRestart",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
            )
            assert r_un.returncode == 0, f"U7 uninstall.ps1 failed rc={r_un.returncode}\n{r_un.stdout}\n{r_un.stderr}"
            assert not (cfg_u7 / "scripts" / "ace_ultracode.py").exists()
            assert not (cfg_u7 / "skills" / "ultracode").exists()
            assert not (cfg_u7 / "plugins" / "antilimity").exists()

            # 6. Full 10-scenario test_installer_e2e.py + strict ZIP hygiene if --zip supplied
            zip_note = "zip=raw-install-verified"
            if zip_path is not None:
                r_e2e = subprocess.run(
                    [sys.executable, "-B", str(REPO_ROOT / "tests" / "test_installer_e2e.py"), "--zip", str(zip_path)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=480,
                )
                assert r_e2e.returncode == 0, f"10-scenario installer E2E failed:\n{r_e2e.stdout}\n{r_e2e.stderr}"
                z_stats, z_errs = check_repo_hygiene.audit_zip(zip_path, expected_ver=EXPECTED_VER)
                assert not z_errs, f"ZIP hygiene failed ({len(z_errs)}): {z_errs[:10]}"
                assert z_stats.get("exe_verified") and z_stats.get("manifest_verified"), z_stats
                zip_note = f"installer_E2E_10/10+ZIP_hygiene({z_stats['entries']})=PASS"

            return f"ultracode.bat + doctor--deep(17/17, 0_FAIL) + {pe_note} + {zip_note}"

        run_gate("U7", "ultracode.bat, 17-Check Doctor, 3-DLL PE Purity & 10-Scenario E2E", gate_u7, enabled)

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
