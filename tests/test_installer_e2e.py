#!/usr/bin/env python3
"""
AntiLimity v0.1.4 — 10-Scenario Cyrillic+Spaces+Special-Chars Sandbox Installer, Admin Mode, UltraCode & Upgrade E2E Suite.

Scenarios:
  1. Clean Engine install (-Profile clean -NonInteractive) from Release ZIP (+ doctor.bat / admin.bat / ultracode.bat / Stop hook / UI & plugin / 19 native hooks)
  2. Full Engineering Profile install (-Profile engineer -NonInteractive) from Release ZIP
  3. Non-destructive upgrade over pre-existing user config (custom MCP, hooks, AGENTS.md, config.json)
  4. Idempotent 2x back-to-back re-install (millisecond-unique backups, zero duplicate blocks, MANIFEST skip)
  5. Clean Uninstall & Full Rollback (both upgraded custom config & fresh install, zero directory nesting, plugin/UI/Stop/ultracode cleanup)
  6. Raw git clone install without prebuilt binaries (6a: pure-Python + AST fallback; 6b: default auto-compile/fallback)
  7. Zero-Data-Loss v0.1.0 -> v0.1.4 upgrade (custom quota_guard_config.json deep-merge, live ace_state.db rows
     preserved across isolated self-test, missing MANIFEST.sha256 upgrade, locked quota_guard_fast.exe atomic
     rename-swap, --doctor check, and uninstall.ps1 -KeepMemory verification)
  8. v0.1.1 -> v0.1.4 Upgrade & Hardening (INS-1..5): pre-install backup pointer preservation across multi-hop
     upgrades, engineer -> clean unmodified rule/skill cleanup with user-edit preservation, ReadOnly file swap,
     mid-install self-test failure transactional auto-rollback, sibling mcp_config.json top-level key preservation
     on uninstall, and Cyrillic+&-path safety.
  9. v0.1.2 -> v0.1.4 Upgrade + Admin Mode Activation (-AutonomyMode admin -AdminRoot <repo>): deep-merge of
     "autonomy" block preserving v0.1.2 overrides, Stop hook & mcp_ace_admin matcher wiring, UI panel & /admin
     skill & zero-duplication plugins/antilimity/ deployment (0 dup mcp_config.json/hooks.json), invalid root
     rejection with transactional rollback, and clean uninstall teardown.
  10. v0.1.3 -> v0.1.4 Upgrade + UltraCode Activation (-UltraCode): preserves v0.1.3 autonomy settings & live
     ace_state.db rows, verifies SEC-12 orthogonality (never_elevate_permissions=true, autonomy.mode untouched),
     mcp_ace_ultracode matcher, lazy ultracode tool (exact 6 eager), /ultracode skill + plugin rule (0 dup),
     ultracode.bat CLI round-trip, and clean uninstall teardown.

Usage:
  python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.4-win64.zip
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_VER = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
PASS_COUNT = 0
FAIL_COUNT = 0


def run_ps(script: Path, extra_args: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
    ] + extra_args
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


def assert_zero_bom_json(path: Path) -> dict:
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), f"Unexpected UTF-8 BOM in {path}"
    return json.loads(raw.decode("utf-8"))


def run_scenario(name: str, fn) -> None:
    global PASS_COUNT, FAIL_COUNT
    t0 = time.perf_counter()
    try:
        detail = fn()
        dt = (time.perf_counter() - t0) * 1000.0
        PASS_COUNT += 1
        print(f"  [PASS] {name} ({detail}) [{dt:.0f} ms]")
    except Exception as exc:
        dt = (time.perf_counter() - t0) * 1000.0
        FAIL_COUNT += 1
        print(f"  [FAIL] {name} [{dt:.0f} ms]: {type(exc).__name__}: {exc}")
        import traceback
        traceback.print_exc()


def acquire_win_image_lock(path: Path) -> int:
    """Open path with GENERIC_READ + FILE_SHARE_READ|FILE_SHARE_DELETE (no write share),
    replicating the exact Windows image-loader lock on a running .exe where in-place overwrite
    fails with WinError 32 while atomic rename-swap succeeds.
    """
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    FILE_SHARE_DELETE = 0x00000004
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x00000080
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = ctypes.c_void_p
    handle = kernel32.CreateFileW(
        str(path),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        raise OSError(ctypes.get_last_error(), f"CreateFileW lock failed on {path}")
    return int(handle)


def release_win_handle(handle: int) -> None:
    if handle:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle(ctypes.c_void_p(handle))


def main() -> int:
    ap = argparse.ArgumentParser(description=f"AntiLimity v{EXPECTED_VER} 10-scenario installer & upgrade E2E test")
    ap.add_argument("--zip", required=True, help=f"Path to built AntiLimity-v{EXPECTED_VER}-win64.zip")
    args = ap.parse_args()

    zip_path = Path(args.zip).resolve()
    if not zip_path.is_file():
        print(f"ERROR: Release ZIP not found: {zip_path}")
        return 2

    # Sandbox root deliberately uses Cyrillic + spaces to verify Unicode Windows path safety!
    sandbox = Path(tempfile.mkdtemp(prefix="Тест Профиль AntiLimity "))
    extracted_dir = sandbox / "Распаковка Архива"
    extracted_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== AntiLimity v{EXPECTED_VER} Installer & Upgrade E2E Suite (ZIP={zip_path.name}) ===")

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extracted_dir)
        roots = [p for p in extracted_dir.iterdir() if p.is_dir()]
        assert len(roots) == 1, f"Expected single root dir in ZIP, got {roots}"
        pack_root = roots[0]
        install_ps1 = pack_root / "installer" / "install.ps1"
        uninstall_ps1 = pack_root / "installer" / "uninstall.ps1"
        assert install_ps1.is_file() and uninstall_ps1.is_file()

        # ------------------------------------------------------------------
        # Scenario 1: Clean Engine install from Release ZIP
        # ------------------------------------------------------------------
        home1 = sandbox / "Юзер 1 Чистый"
        home1.mkdir(parents=True, exist_ok=True)

        def s1_clean_engine() -> str:
            res = run_ps(install_ps1, ["-TargetHome", str(home1), "-Profile", "clean", "-NonInteractive", "-NoRestart"])
            assert res.returncode == 0, f"rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            cfg = home1 / ".gemini" / "config"
            agents = (cfg / "AGENTS.md").read_text(encoding="utf-8")
            assert "<!-- ANTILIMITY_START -->" in agents and "<!-- ANTILIMITY_END -->" in agents
            assert "Senior Engineering Profile" not in agents
            mcp = assert_zero_bom_json(cfg / "mcp_config.json")
            tools = mcp["mcpServers"]["ace"]["tools"]
            assert sum(1 for v in tools.values() if v.get("eager")) == 6
            assert tools["media"]["eager"] is False and tools["branch"]["eager"] is False and tools["admin"]["eager"] is False and tools["ultracode"]["eager"] is False
            hooks = assert_zero_bom_json(cfg / "hooks.json")
            assert "quota_guard_fast.exe" in hooks["quota-guard"]["PreInvocation"][0]["command"]
            assert "Stop" in hooks["quota-guard"] and "quota_guard_fast.exe" in hooks["quota-guard"]["Stop"][0]["command"]
            pre_matchers = {entry["matcher"]: entry["hooks"][0]["command"] for entry in hooks["quota-guard"]["PreToolUse"]}
            native_matcher = next((m for m in pre_matchers if "mcp_ace_read" in m), "")
            for newly_native in ("mcp_ace_memory", "mcp_ace_admin", "mcp_ace_admin_ui_action", "mcp_ace_ultracode", "mcp_ace_ultracode_ui_action", "define_subagent", "write_file", "run_command", "search_web", "manage_task", "send_message"):
                assert newly_native in native_matcher, f"{newly_native} missing from native PreToolUse matcher: {native_matcher}"
            assert "quota_guard_fast.exe" in pre_matchers[native_matcher]
            qg = assert_zero_bom_json(cfg / "quota_guard_config.json")
            assert qg["version"] == EXPECTED_VER and qg["product"] == "AntiLimity" and qg["test_overrides"] == {}
            assert isinstance(qg.get("autonomy"), dict) and qg["autonomy"].get("forbid_os_elevation") is True
            assert isinstance(qg.get("ultracode"), dict) and qg["ultracode"].get("enabled") is False and qg["ultracode"].get("never_elevate_permissions") is True
            assert (cfg / "scripts" / "quota_guard_fast.exe").is_file()
            assert (cfg / "scripts" / "ace_admin.py").is_file()
            assert (cfg / "scripts" / "ace_ultracode.py").is_file()
            assert (cfg / "ui" / "admin_panel.html").is_file() and (cfg / "scripts" / "ui" / "admin_panel.html").is_file()
            assert (cfg / "skills" / "admin" / "SKILL.md").is_file()
            assert (cfg / "skills" / "ultracode" / "SKILL.md").is_file()
            assert (cfg / "plugins" / "antilimity" / "plugin.json").is_file()
            assert (cfg / "plugins" / "antilimity" / "skills" / "ultracode" / "SKILL.md").is_file()
            assert (cfg / "plugins" / "antilimity" / "rules" / "ultracode_mode.md").is_file()
            assert not (cfg / "plugins" / "antilimity" / "mcp_config.json").exists(), "Duplicate mcp_config.json in plugin!"
            assert not (cfg / "plugins" / "antilimity" / "hooks.json").exists(), "Duplicate hooks.json in plugin!"
            assert (cfg / "scripts" / "vendor_py312" / "tree_sitter").is_dir()
            assert (cfg / "scripts" / "vendor_py312" / "MANIFEST.sha256").is_file()
            assert (pack_root / "doctor.bat").is_file() and (pack_root / "installer" / "doctor.bat").is_file()
            assert (pack_root / "admin.bat").is_file() and (pack_root / "installer" / "admin.bat").is_file()
            assert (pack_root / "ultracode.bat").is_file() and (pack_root / "installer" / "ultracode.bat").is_file()
            assert not list((cfg / "scripts" / "vendor_py312").rglob("__pycache__"))
            skill_txt = (cfg / "skills" / "ace-context-engine" / "SKILL.md").read_text(encoding="utf-8")
            assert "<USERPROFILE>" not in skill_txt and str(home1) in skill_txt
            return "native C++20 (19 native hooks + Stop) + UI/plugin (0 dup) + admin.bat + ultracode.bat + vendor_py312 MANIFEST + Clean AGENTS.md OK"

        run_scenario("Scenario 1: Clean Engine (Release ZIP)", s1_clean_engine)

        # ------------------------------------------------------------------
        # Scenario 2: Full Engineering Profile from Release ZIP
        # ------------------------------------------------------------------
        home2 = sandbox / "Юзер 2 Инженер"
        home2.mkdir(parents=True, exist_ok=True)

        def s2_engineering_profile() -> str:
            res = run_ps(install_ps1, ["-TargetHome", str(home2), "-Profile", "engineer", "-NonInteractive", "-NoRestart"])
            assert res.returncode == 0, f"rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            cfg = home2 / ".gemini" / "config"
            agents = (cfg / "AGENTS.md").read_text(encoding="utf-8")
            assert "# AntiLimity — Open-Source Senior Engineering Profile" in agents
            assert "Root-Cause First" in agents
            for rel in (
                "rules/game-re-checklists.md",
                "rules/glsl-spirv.md",
                "rules/multi-agent-orchestration.md",
                "skills/ace-context-engine/SKILL.md",
                "skills/deep-review/SKILL.md",
                "skills/root-cause-debug/SKILL.md",
                "workflows/ace_branch/__init__.py",
                "workflows/ace_branch/workflow.json",
            ):
                assert (cfg / rel).is_file(), f"Missing {rel}"
            return "Engineering AGENTS.md + all rules/skills/workflows installed"

        run_scenario("Scenario 2: Full Engineering Profile (Release ZIP)", s2_engineering_profile)

        # ------------------------------------------------------------------
        # Scenario 3: Non-destructive upgrade over existing custom config
        # ------------------------------------------------------------------
        home3 = sandbox / "Юзер 3 Апгрейд"
        cfg3 = home3 / ".gemini" / "config"
        cfg3.mkdir(parents=True, exist_ok=True)
        orig_agents = "# My Team Custom Rules\n- Keep custom style.\n"
        orig_mcp = {"mcpServers": {"custom-db": {"command": "node", "args": ["db.js"]}}}
        orig_hooks = {"my-custom-hook": {"enabled": True, "PreInvocation": []}}
        orig_cfg = {"theme": "dark", "userSettings": {"customFlag": 42}}
        (cfg3 / "AGENTS.md").write_text(orig_agents, encoding="utf-8")
        (cfg3 / "mcp_config.json").write_text(json.dumps(orig_mcp, indent=2) + "\n", encoding="utf-8")
        (cfg3 / "hooks.json").write_text(json.dumps(orig_hooks, indent=2) + "\n", encoding="utf-8")
        (cfg3 / "config.json").write_text(json.dumps(orig_cfg, indent=2) + "\n", encoding="utf-8")

        def s3_upgrade_existing() -> str:
            res = run_ps(install_ps1, ["-TargetHome", str(home3), "-Profile", "clean", "-NonInteractive", "-NoRestart"])
            assert res.returncode == 0, f"rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            agents = (cfg3 / "AGENTS.md").read_text(encoding="utf-8")
            assert "# My Team Custom Rules" in agents and "<!-- ANTILIMITY_START -->" in agents
            mcp = assert_zero_bom_json(cfg3 / "mcp_config.json")
            assert "custom-db" in mcp["mcpServers"] and "ace" in mcp["mcpServers"]
            hooks = assert_zero_bom_json(cfg3 / "hooks.json")
            assert "my-custom-hook" in hooks and "quota-guard" in hooks
            u_cfg = assert_zero_bom_json(cfg3 / "config.json")
            assert u_cfg["theme"] == "dark" and u_cfg["userSettings"]["customFlag"] == 42
            assert u_cfg["userSettings"]["contextUsageIndicatorEnabled"] is True
            backups = list((home3 / ".gemini").glob("_config_backup_*_before_antilimity"))
            assert len(backups) == 1, backups
            return "custom AGENTS/MCP/hooks/config preserved + backup created"

        run_scenario("Scenario 3: Non-destructive upgrade over existing config", s3_upgrade_existing)

        # ------------------------------------------------------------------
        # Scenario 4: Idempotent 2x back-to-back re-install
        # ------------------------------------------------------------------
        def s4_idempotent_reinstall() -> str:
            res = run_ps(install_ps1, ["-TargetHome", str(home3), "-Profile", "clean", "-NonInteractive", "-NoRestart"])
            assert res.returncode == 0, f"rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            agents = (cfg3 / "AGENTS.md").read_text(encoding="utf-8")
            assert agents.count("<!-- ANTILIMITY_START -->") == 1, "Duplicate AntiLimity block!"
            assert agents.count("# My Team Custom Rules") == 1, "Custom rules duplicated or lost!"
            backups = list((home3 / ".gemini").glob("_config_backup_*_before_antilimity"))
            assert len(backups) == 2, f"Expected 2 unique timestamped backups, got {backups}"
            mcp = assert_zero_bom_json(cfg3 / "mcp_config.json")
            hooks = assert_zero_bom_json(cfg3 / "hooks.json")
            assert "custom-db" in mcp["mcpServers"] and "my-custom-hook" in hooks
            return "2 unique backups + 0 duplicate AGENTS blocks + custom entries intact"

        run_scenario("Scenario 4: Idempotent 2x re-install", s4_idempotent_reinstall)

        # ------------------------------------------------------------------
        # Scenario 5: Clean Uninstall & Full Rollback (both custom & fresh)
        # ------------------------------------------------------------------
        home5 = sandbox / "Юзер 5 Откат"
        cfg5 = home5 / ".gemini" / "config"
        (cfg5 / "rules").mkdir(parents=True, exist_ok=True)
        (cfg5 / "rules" / "my_rule.md").write_text("# Keep My Rule\n", encoding="utf-8")
        (cfg5 / "AGENTS.md").write_text(orig_agents, encoding="utf-8")
        (cfg5 / "mcp_config.json").write_text(json.dumps(orig_mcp, indent=2) + "\n", encoding="utf-8")
        (cfg5 / "hooks.json").write_text(json.dumps(orig_hooks, indent=2) + "\n", encoding="utf-8")
        (cfg5 / "config.json").write_text(json.dumps(orig_cfg, indent=2) + "\n", encoding="utf-8")

        def s5_clean_uninstall() -> str:
            r_in = run_ps(install_ps1, ["-TargetHome", str(home5), "-Profile", "engineer", "-NonInteractive", "-NoRestart"])
            assert r_in.returncode == 0, f"install rc={r_in.returncode}\n{r_in.stdout}\n{r_in.stderr}"
            r_un = run_ps(uninstall_ps1, ["-TargetHome", str(home5), "-NonInteractive", "-NoRestart"])
            assert r_un.returncode == 0, f"uninstall rc={r_un.returncode}\n{r_un.stdout}\n{r_un.stderr}"

            # Original custom files restored verbatim, zero nested rules/rules directory!
            assert (cfg5 / "AGENTS.md").read_text(encoding="utf-8") == orig_agents
            assert (cfg5 / "rules" / "my_rule.md").is_file()
            assert not (cfg5 / "rules" / "rules").exists(), "Copy-TreeMerge nesting bug!"
            assert not (cfg5 / "quota_guard_config.json").exists()
            assert not (cfg5 / "scripts" / "ace_mcp.py").exists()
            assert not (cfg5 / "scripts" / "ace_admin.py").exists()
            assert not (cfg5 / "scripts" / "vendor_py312").exists()
            assert not (cfg5 / "scripts" / "ui").exists()
            assert not (cfg5 / "ui" / "admin_panel.html").exists()
            assert not (cfg5 / "skills" / "ace-context-engine").exists()
            assert not (cfg5 / "skills" / "admin").exists()
            assert not (cfg5 / "plugins" / "antilimity").exists()
            mcp = assert_zero_bom_json(cfg5 / "mcp_config.json")
            assert list(mcp["mcpServers"].keys()) == ["custom-db"]
            hooks = assert_zero_bom_json(cfg5 / "hooks.json")
            assert list(hooks.keys()) == ["my-custom-hook"]

            # Also verify clean uninstall on Scenario 1 (originally empty home)
            r_un1 = run_ps(uninstall_ps1, ["-TargetHome", str(home1), "-NonInteractive", "-NoRestart"])
            assert r_un1.returncode == 0, f"uninstall fresh rc={r_un1.returncode}\n{r_un1.stdout}\n{r_un1.stderr}"
            cfg1 = home1 / ".gemini" / "config"
            for gone in ("AGENTS.md", "mcp_config.json", "hooks.json", "config.json", "quota_guard_config.json"):
                assert not (cfg1 / gone).exists(), f"{gone} remained after fresh uninstall!"
            return "custom rollback verbatim + 0 nesting + fresh uninstall spotless"

        run_scenario("Scenario 5: Clean Uninstall & Full Rollback", s5_clean_uninstall)

        # ------------------------------------------------------------------
        # Scenario 6: Raw git clone install (NO prebuilt .exe, NO vendor_py312)
        # ------------------------------------------------------------------
        raw_clone = sandbox / "Сырой Клон Git"
        shutil.copytree(REPO_ROOT / "installer", raw_clone / "installer")
        shutil.copytree(
            REPO_ROOT / "payload",
            raw_clone / "payload",
            ignore=shutil.ignore_patterns("*.exe", "vendor_py312", "__pycache__", "*.pyc", "ace_cache"),
        )
        raw_install = raw_clone / "installer" / "install.ps1"
        assert not (raw_clone / "payload" / "scripts" / "quota_guard_fast.exe").exists()
        assert not (raw_clone / "payload" / "scripts" / "vendor_py312").exists()

        home6a = sandbox / "Юзер 6а Чистый Фоллбэк"
        home6a.mkdir(parents=True, exist_ok=True)
        home6b = sandbox / "Юзер 6б Дефолт Клон"
        home6b.mkdir(parents=True, exist_ok=True)

        def s6_raw_git_clone() -> str:
            # 6a: Force pure-Python + built-in AST fallback (-NoCompile)
            r6a = run_ps(
                raw_install,
                ["-TargetHome", str(home6a), "-Profile", "clean", "-NonInteractive", "-NoRestart", "-NoCompile"],
            )
            assert r6a.returncode == 0, f"6a rc={r6a.returncode}\nSTDOUT:\n{r6a.stdout}\nSTDERR:\n{r6a.stderr}"
            cfg6a = home6a / ".gemini" / "config"
            assert not (cfg6a / "scripts" / "quota_guard_fast.exe").exists()
            assert not (cfg6a / "scripts" / "vendor_py312").exists()
            hooks6a = assert_zero_bom_json(cfg6a / "hooks.json")
            assert "quota_guard_runner.py" in hooks6a["quota-guard"]["PreInvocation"][0]["command"]

            # 6b: Default raw git clone (auto-compiles MSVC if present, else clean Python fallback)
            r6b = run_ps(
                raw_install,
                ["-TargetHome", str(home6b), "-Profile", "clean", "-NonInteractive", "-NoRestart"],
            )
            assert r6b.returncode == 0, f"6b rc={r6b.returncode}\nSTDOUT:\n{r6b.stdout}\nSTDERR:\n{r6b.stderr}"
            cfg6b = home6b / ".gemini" / "config"
            hooks6b = assert_zero_bom_json(cfg6b / "hooks.json")
            pre_cmd = hooks6b["quota-guard"]["PreInvocation"][0]["command"]
            mode6b = "auto-compiled C++20" if "quota_guard_fast.exe" in pre_cmd else "python fallback"
            return f"6a=pure-Python+AST fallback PASS, 6b={mode6b} PASS"

        run_scenario("Scenario 6: Raw git clone install without prebuilt binaries", s6_raw_git_clone)

        # ------------------------------------------------------------------
        # Scenario 7: Zero-Data-Loss v0.1.0 -> v0.1.1 Upgrade + Locked .exe Swap + -KeepMemory
        # ------------------------------------------------------------------
        home7 = sandbox / "Юзер 7 Апгрейд 010 в 011"
        cfg7 = home7 / ".gemini" / "config"
        scripts7 = cfg7 / "scripts"
        ace_cache7 = scripts7 / "ace_cache"
        vendor7 = scripts7 / "vendor_py312" / "tree_sitter"
        ace_cache7.mkdir(parents=True, exist_ok=True)
        vendor7.mkdir(parents=True, exist_ok=True)

        # Seed v0.1.0 custom quota_guard_config.json
        seeded_qg = {
            "product": "AntiLimity",
            "version": "0.1.0",
            "enabled": True,
            "precliff_175k_tokens": 168000,
            "subagent_soft_tokens": 310000,
            "read_batch_threshold": 9,
            "custom_user_setting": "preserve_v010_override",
            "test_overrides": {},
        }
        (cfg7 / "quota_guard_config.json").write_text(json.dumps(seeded_qg, indent=2) + "\n", encoding="utf-8")

        # Seed populated v0.1.0 ace_state.db (vm_runs, exec_runs, repo_knowledge, seen_files, memory_entries)
        live_ace_db = ace_cache7 / "ace_state.db"
        con7 = sqlite3.connect(str(live_ace_db))
        try:
            con7.executescript(
                """
                CREATE TABLE IF NOT EXISTS vm_runs(run_id TEXT PRIMARY KEY, root TEXT, code_sha TEXT, created_at REAL);
                CREATE TABLE IF NOT EXISTS exec_runs(run_id TEXT PRIMARY KEY, cwd TEXT, cmd TEXT, rc INTEGER, created_at REAL);
                CREATE TABLE IF NOT EXISTS repo_knowledge(repo_id TEXT, key TEXT, kind TEXT, value TEXT, PRIMARY KEY(repo_id, key));
                CREATE TABLE IF NOT EXISTS seen_files(root_cid TEXT, norm_path TEXT, mode TEXT, range_str TEXT, updated_at REAL);
                CREATE TABLE IF NOT EXISTS memory_entries(root_cid TEXT, key TEXT, kind TEXT, value TEXT);
                INSERT INTO vm_runs VALUES ('vm_keep_1', 'C:/repo', 'deadbeef', 1700000000.0);
                INSERT INTO exec_runs VALUES ('exec_keep_1', 'C:/repo', 'pytest', 0, 1700000000.0);
                INSERT INTO repo_knowledge VALUES ('repo_keep', 'inv_1', 'invariant', 'NEVER_WIPE_ON_UPGRADE');
                INSERT INTO seen_files VALUES ('cid_keep', 'src/main.py', 'lines', '1-50', 1700000000.0);
                INSERT INTO memory_entries VALUES ('cid_keep', 'fact_1', 'fact', 'preserved_fact');
                """
            )
            con7.commit()
        finally:
            con7.close()
        (ace_cache7 / "graph_deadbeef.db").write_bytes(b"stale_graph_cache_placeholder")

        # Seed v0.1.0 vendor_py312 WITHOUT MANIFEST.sha256
        (vendor7 / "__init__.py").write_text("# old v0.1.0 vendor stub\n", encoding="utf-8")
        assert not (scripts7 / "vendor_py312" / "MANIFEST.sha256").exists()

        # Seed old quota_guard_fast.exe that will be actively locked during upgrade
        locked_exe = scripts7 / "quota_guard_fast.exe"
        old_exe_bytes = b"MZ_OLD_V010_LOCKED_BINARY_PLACEHOLDER" * 16
        locked_exe.write_bytes(old_exe_bytes)
        payload_exe_sha = hashlib.sha256((pack_root / "payload" / "scripts" / "quota_guard_fast.exe").read_bytes()).hexdigest()
        payload_manifest = (pack_root / "payload" / "scripts" / "vendor_py312" / "MANIFEST.sha256").read_text(encoding="utf-8").strip()

        def s7_zero_data_loss_upgrade_and_keep_memory() -> str:
            lock_handle = acquire_win_image_lock(locked_exe)
            try:
                res = run_ps(
                    install_ps1,
                    ["-TargetHome", str(home7), "-Profile", "clean", "-NonInteractive", "-NoRestart"],
                )
            finally:
                release_win_handle(lock_handle)

            assert res.returncode == 0, f"Upgrade failed while .exe locked: rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"

            # 1. Verify quota_guard_config.json upgraded to EXPECTED_VER AND preserved all custom overrides + added new defaults
            qg_up = assert_zero_bom_json(cfg7 / "quota_guard_config.json")
            assert qg_up["version"] == EXPECTED_VER and qg_up.get("release") == EXPECTED_VER, qg_up
            assert qg_up["precliff_175k_tokens"] == 168000, f"Lost precliff override: {qg_up}"
            assert qg_up["subagent_soft_tokens"] == 310000, f"Lost subagent_soft override: {qg_up}"
            assert qg_up["read_batch_threshold"] == 9, f"Lost read_batch override: {qg_up}"
            assert qg_up["custom_user_setting"] == "preserve_v010_override", f"Lost custom key: {qg_up}"
            for new_key in ("exploratory_streak_advisory_turns", "tool_bloat_warn_bytes", "state_db_retention_days"):
                assert new_key in qg_up, f"Missing new v0.1.1 default key {new_key}: {qg_up}"

            # 2. Verify live ace_state.db was NEVER wiped during isolated self-test
            c_chk = sqlite3.connect(str(live_ace_db))
            try:
                assert c_chk.execute("SELECT COUNT(*) FROM vm_runs WHERE run_id='vm_keep_1'").fetchone()[0] == 1
                assert c_chk.execute("SELECT COUNT(*) FROM exec_runs WHERE run_id='exec_keep_1'").fetchone()[0] == 1
                assert c_chk.execute("SELECT value FROM repo_knowledge WHERE key='inv_1'").fetchone()[0] == "NEVER_WIPE_ON_UPGRADE"
                assert c_chk.execute("SELECT COUNT(*) FROM seen_files WHERE root_cid='cid_keep'").fetchone()[0] == 1
                assert c_chk.execute("SELECT value FROM memory_entries WHERE key='fact_1'").fetchone()[0] == "preserved_fact"
            finally:
                c_chk.close()

            # 3. Verify locked quota_guard_fast.exe was atomically swapped to the new v0.1.1 binary
            new_exe_sha = hashlib.sha256(locked_exe.read_bytes()).hexdigest()
            assert new_exe_sha == payload_exe_sha, "Locked quota_guard_fast.exe was not swapped to v0.1.1 binary!"

            # 4. Verify vendor_py312 upgraded from missing MANIFEST.sha256 -> verified MANIFEST.sha256
            installed_manifest = (scripts7 / "vendor_py312" / "MANIFEST.sha256").read_text(encoding="utf-8").strip()
            assert installed_manifest == payload_manifest, "vendor_py312 MANIFEST.sha256 mismatch after upgrade!"

            # 5. Re-run installer to confirm MANIFEST up-to-date skip + stale .old cleanup
            res2 = run_ps(
                install_ps1,
                ["-TargetHome", str(home7), "-Profile", "clean", "-NonInteractive", "-NoRestart"],
            )
            assert res2.returncode == 0, f"Second upgrade run failed: {res2.stdout}\n{res2.stderr}"
            assert "already up-to-date" in res2.stdout, f"Expected MANIFEST up-to-date skip: {res2.stdout}"
            assert not list(scripts7.glob("quota_guard_fast.exe.old*")), "Stale .exe.old was not cleaned on next run!"

            # 6. Run --doctor if implemented in installed agy_quota_audit.py
            doc_note = "doctor=skipped"
            audit_py = scripts7 / "agy_quota_audit.py"
            if audit_py.is_file() and "--doctor" in audit_py.read_text(encoding="utf-8", errors="replace"):
                doc_env = dict(os.environ)
                doc_env["USERPROFILE"] = str(home7)
                doc_env["PYTHONUTF8"] = "1"
                doc_res = subprocess.run(
                    [sys.executable, "-B", str(audit_py), "--doctor", "--json"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=doc_env,
                    timeout=20,
                )
                assert doc_res.returncode == 0, f"--doctor failed rc={doc_res.returncode}: {doc_res.stdout}\n{doc_res.stderr}"
                doc_note = "doctor=PASS"

            # 7. Uninstall with -KeepMemory -> preserves ace_state.db while removing per-repo caches
            # Also verify on a single-install home that AntiLimity scripts are fully removed while ace_state.db stays
            home7_km = sandbox / "Юзер 7б KeepMemory"
            r_km_in = run_ps(
                install_ps1,
                ["-TargetHome", str(home7_km), "-Profile", "clean", "-NonInteractive", "-NoRestart"],
            )
            assert r_km_in.returncode == 0, f"home7_km install failed: {r_km_in.stdout}\n{r_km_in.stderr}"
            km_cache = home7_km / ".gemini" / "config" / "scripts" / "ace_cache"
            km_cache.mkdir(parents=True, exist_ok=True)
            km_db = km_cache / "ace_state.db"
            ckm = sqlite3.connect(str(km_db))
            try:
                ckm.execute("CREATE TABLE IF NOT EXISTS repo_knowledge(repo_id TEXT, key TEXT, kind TEXT, value TEXT)")
                ckm.execute("INSERT INTO repo_knowledge VALUES ('rk', 'keep_k', 'invariant', 'KEEP_ME_ACROSS_UNINSTALL')")
                ckm.commit()
            finally:
                ckm.close()
            (km_cache / "graph_deadbeef.db").write_bytes(b"stale_graph_cache_placeholder")

            r_un_km = run_ps(
                uninstall_ps1,
                ["-TargetHome", str(home7_km), "-KeepMemory", "-NonInteractive", "-NoRestart"],
            )
            assert r_un_km.returncode == 0, f"uninstall -KeepMemory failed: {r_un_km.stdout}\n{r_un_km.stderr}"
            assert km_db.is_file(), "uninstall -KeepMemory deleted ace_state.db!"
            assert not (km_cache / "graph_deadbeef.db").exists(), "uninstall -KeepMemory left stale per-repo graph DB!"
            assert not (home7_km / ".gemini" / "config" / "scripts" / "ace_mcp.py").exists()
            c_after = sqlite3.connect(str(km_db))
            try:
                assert c_after.execute("SELECT value FROM repo_knowledge WHERE key='keep_k'").fetchone()[0] == "KEEP_ME_ACROSS_UNINSTALL"
            finally:
                c_after.close()

            return f"config-merged + 5/5 DB tables intact + locked-exe-swapped + MANIFEST-upgraded + {doc_note} + KeepMemory OK"

        run_scenario(
            f"Scenario 7: Zero-Data-Loss v0.1.0 -> v{EXPECTED_VER} Upgrade & -KeepMemory Uninstall",
            s7_zero_data_loss_upgrade_and_keep_memory,
        )

        # ------------------------------------------------------------------
        # Scenario 8: v0.1.1 -> v0.1.2 Upgrade, engineer->clean Cleanup, ReadOnly Swap,
        #             Mid-Install Auto-Rollback & Sibling mcp_config.json Preservation (INS-1..5)
        # ------------------------------------------------------------------
        home8 = sandbox / "Юзер 8 A & B Роллбэк"
        gem8 = home8 / ".gemini"
        cfg8 = gem8 / "config"
        (cfg8 / "scripts").mkdir(parents=True, exist_ok=True)
        (cfg8 / "rules").mkdir(parents=True, exist_ok=True)
        (cfg8 / "skills" / "deep-review").mkdir(parents=True, exist_ok=True)
        (cfg8 / "skills" / "root-cause-debug").mkdir(parents=True, exist_ok=True)

        # Seed true pre-AntiLimity backup (as created by v0.1.1 initial install)
        orig_bak8 = gem8 / "_config_backup_2026-01-01_00-00-00_000_before_antilimity"
        orig_bak8.mkdir(parents=True, exist_ok=True)
        true_pre_agents = "# True Pre-AntiLimity Baseline\n- Keep original team rules.\n"
        true_pre_mcp = {
            "globalTimeout": 90,
            "inputs": [{"id": "api-token", "type": "promptString"}],
            "mcpServers": {"custom-srv": {"command": "node", "args": ["srv.js"]}},
        }
        (orig_bak8 / "AGENTS.md").write_text(true_pre_agents, encoding="utf-8")
        (orig_bak8 / "mcp_config.json").write_text(json.dumps(true_pre_mcp, indent=2) + "\n", encoding="utf-8")
        # v0.1.1 only wrote _antilimity_last_backup.txt (no _antilimity_preinstall_backup.txt yet)
        (gem8 / "_antilimity_last_backup.txt").write_text(str(orig_bak8), encoding="utf-8")

        # Seed active v0.1.1 engineer-profile installation
        (cfg8 / "quota_guard_config.json").write_text(
            json.dumps({"product": "AntiLimity", "version": "0.1.1", "release": "0.1.1", "read_batch_threshold": 11, "test_overrides": {}}, indent=2) + "\n",
            encoding="utf-8",
        )
        (cfg8 / "scripts" / "ace_mcp.py").write_text("# v0.1.1 stub\n", encoding="utf-8")
        (cfg8 / "AGENTS.md").write_text("# AntiLimity — Open-Source Senior Engineering Profile\n# v0.1.1\n", encoding="utf-8")
        (cfg8 / "mcp_config.json").write_text(
            json.dumps(
                {
                    "globalTimeout": 90,
                    "inputs": [{"id": "api-token", "type": "promptString"}],
                    "mcpServers": {
                        "custom-srv": {"command": "node", "args": ["srv.js"]},
                        "ace": {"command": "python", "args": ["-u", "ace_mcp.py"]},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        # Copy 4 engineer-only files: 3 unmodified (MUST be removed on engineer->clean) + 1 user-modified (MUST survive!)
        shutil.copy2(pack_root / "payload" / "rules" / "game-re-checklists.md", cfg8 / "rules" / "game-re-checklists.md")
        custom_glsl_rule = (pack_root / "payload" / "rules" / "glsl-spirv.md").read_text(encoding="utf-8") + "\n# USER CUSTOM RULE EDIT\n"
        (cfg8 / "rules" / "glsl-spirv.md").write_text(custom_glsl_rule, encoding="utf-8")
        shutil.copy2(pack_root / "payload" / "skills" / "deep-review" / "SKILL.md", cfg8 / "skills" / "deep-review" / "SKILL.md")
        shutil.copy2(pack_root / "payload" / "skills" / "root-cause-debug" / "SKILL.md", cfg8 / "skills" / "root-cause-debug" / "SKILL.md")
        shutil.copy2(pack_root / "payload" / "rules" / "multi-agent-orchestration.md", cfg8 / "rules" / "multi-agent-orchestration.md")

        # Mark critical files ReadOnly to verify INS-2 Clear-ReadOnlyAttr + atomic swap
        ro_targets = [
            cfg8 / "AGENTS.md",
            cfg8 / "quota_guard_config.json",
            cfg8 / "mcp_config.json",
            cfg8 / "rules" / "multi-agent-orchestration.md",
            cfg8 / "rules" / "game-re-checklists.md",
        ]
        for rt in ro_targets:
            os.chmod(rt, stat.S_IREAD)

        def s8_v011_upgrade_cleanup_readonly_rollback_siblings() -> str:
            # 8a. Upgrade v0.1.1 (engineer) -> v0.1.2 (clean) over ReadOnly files & '&' in TargetHome
            r8a = run_ps(install_ps1, ["-TargetHome", str(home8), "-Profile", "clean", "-NonInteractive", "-NoRestart"])
            assert r8a.returncode == 0, f"8a upgrade failed rc={r8a.returncode}\nSTDOUT:\n{r8a.stdout}\nSTDERR:\n{r8a.stderr}"

            qg8 = assert_zero_bom_json(cfg8 / "quota_guard_config.json")
            assert qg8["version"] == EXPECTED_VER and qg8.get("release") == EXPECTED_VER, qg8
            assert qg8["read_batch_threshold"] == 11, qg8

            # INS-3: Unmodified engineer-only files cleaned; user-modified glsl-spirv.md preserved!
            assert not (cfg8 / "rules" / "game-re-checklists.md").exists(), "Leaked unmodified game-re-checklists.md!"
            assert not (cfg8 / "skills" / "deep-review").exists(), "Leaked unmodified deep-review skill!"
            assert not (cfg8 / "skills" / "root-cause-debug").exists(), "Leaked unmodified root-cause-debug skill!"
            assert (cfg8 / "rules" / "glsl-spirv.md").read_text(encoding="utf-8") == custom_glsl_rule, "User-modified glsl-spirv.md was clobbered!"

            # INS-1: Pre-install backup pointer migrated from v0.1.1 last_backup & preserved!
            pre_ptr_file = gem8 / "_antilimity_preinstall_backup.txt"
            last_ptr_file = gem8 / "_antilimity_last_backup.txt"
            assert pre_ptr_file.is_file(), "Missing _antilimity_preinstall_backup.txt!"
            assert Path(pre_ptr_file.read_text(encoding="utf-8").strip()).resolve() == orig_bak8.resolve(), (
                f"Pre-install backup pointer clobbered: {pre_ptr_file.read_text(encoding='utf-8')}"
            )
            assert Path(last_ptr_file.read_text(encoding="utf-8").strip()).resolve() != orig_bak8.resolve(), (
                "Last backup pointer did not advance to v0.1.1 backup!"
            )

            # 8b. Transactional mid-install / self-test auto-rollback (INS-1)
            broken_pack = sandbox / "Сломанный Пакет"
            shutil.copytree(pack_root, broken_pack)
            (broken_pack / "payload" / "scripts" / "ace_outliner.py").write_text("def broken_syntax(:\n    pass\n", encoding="utf-8")
            snap_before = {
                "agents": (cfg8 / "AGENTS.md").read_bytes(),
                "qg": (cfg8 / "quota_guard_config.json").read_bytes(),
                "outliner": (cfg8 / "scripts" / "ace_outliner.py").read_bytes(),
                "pre_ptr": pre_ptr_file.read_text(encoding="utf-8"),
                "last_ptr": last_ptr_file.read_text(encoding="utf-8"),
            }
            r8b = run_ps(
                broken_pack / "installer" / "install.ps1",
                ["-TargetHome", str(home8), "-Profile", "engineer", "-NonInteractive", "-NoRestart"],
            )
            assert r8b.returncode != 0, f"Broken pack unexpectedly succeeded:\n{r8b.stdout}"
            assert (cfg8 / "AGENTS.md").read_bytes() == snap_before["agents"], "Auto-rollback failed to restore AGENTS.md!"
            assert (cfg8 / "quota_guard_config.json").read_bytes() == snap_before["qg"], "Auto-rollback failed to restore quota_guard_config.json!"
            assert (cfg8 / "scripts" / "ace_outliner.py").read_bytes() == snap_before["outliner"], "Auto-rollback left broken ace_outliner.py!"
            assert not (cfg8 / "rules" / "game-re-checklists.md").exists(), "Auto-rollback left newly added engineer rule behind!"
            assert pre_ptr_file.read_text(encoding="utf-8") == snap_before["pre_ptr"], "Failed install clobbered _antilimity_preinstall_backup.txt!"
            assert last_ptr_file.read_text(encoding="utf-8") == snap_before["last_ptr"], "Failed install clobbered _antilimity_last_backup.txt!"

            # 8c. INS-5: uninstall.ps1 preserves sibling top-level keys in mcp_config.json (even when backup is absent!)
            home8_sib = sandbox / "Юзер 8б Sibling Keys"
            r_sib_in = run_ps(install_ps1, ["-TargetHome", str(home8_sib), "-Profile", "clean", "-NonInteractive", "-NoRestart"])
            assert r_sib_in.returncode == 0, f"sib install failed:\n{r_sib_in.stdout}\n{r_sib_in.stderr}"
            sib_mcp_path = home8_sib / ".gemini" / "config" / "mcp_config.json"
            sib_mcp = assert_zero_bom_json(sib_mcp_path)
            sib_mcp["customRootSetting"] = {"mode": "strict", "version": 7}
            sib_mcp["inputs"] = [{"id": "db_pass"}]
            sib_mcp["mcpServers"]["other-srv"] = {"command": "node", "args": ["o.js"]}
            sib_mcp_path.write_text(json.dumps(sib_mcp, indent=2) + "\n", encoding="utf-8")
            # Remove backups so uninstall exercises live mcp_config.json stripping directly
            for p_rm in list((home8_sib / ".gemini").glob("_antilimity_*")) + list((home8_sib / ".gemini").glob("_config_backup_*")):
                if p_rm.is_dir():
                    shutil.rmtree(p_rm)
                else:
                    p_rm.unlink(missing_ok=True)
            r_sib_un = run_ps(uninstall_ps1, ["-TargetHome", str(home8_sib), "-NonInteractive", "-NoRestart"])
            assert r_sib_un.returncode == 0, f"sib uninstall failed:\n{r_sib_un.stdout}\n{r_sib_un.stderr}"
            sib_after = assert_zero_bom_json(sib_mcp_path)
            assert "ace" not in sib_after.get("mcpServers", {}), sib_after
            assert "other-srv" in sib_after.get("mcpServers", {}), sib_after
            assert sib_after.get("customRootSetting") == {"mode": "strict", "version": 7}, f"INS-5 dropped sibling key: {sib_after}"
            assert sib_after.get("inputs") == [{"id": "db_pass"}], f"INS-5 dropped inputs sibling key: {sib_after}"

            # 8d. Default uninstall on multi-hop upgraded home8 restores TRUE pre-AntiLimity baseline (not v0.1.1!)
            r8d = run_ps(uninstall_ps1, ["-TargetHome", str(home8), "-NonInteractive", "-NoRestart"])
            assert r8d.returncode == 0, f"8d uninstall failed:\n{r8d.stdout}\n{r8d.stderr}"
            assert (cfg8 / "AGENTS.md").read_text(encoding="utf-8") == true_pre_agents, "Uninstall restored v0.1.1 instead of true pre-install baseline!"
            mcp8_restored = assert_zero_bom_json(cfg8 / "mcp_config.json")
            assert mcp8_restored.get("globalTimeout") == 90 and "ace" not in mcp8_restored.get("mcpServers", {}) and "custom-srv" in mcp8_restored.get("mcpServers", {}), mcp8_restored

            return "v0.1.1->v0.1.2 + ReadOnly swap + engineer->clean (user edit kept) + auto-rollback + sibling mcp_config + pre-install restore OK"

        run_scenario(
            f"Scenario 8: v0.1.1 -> v{EXPECTED_VER} Hardening (ReadOnly, Cleanup, Auto-Rollback, Sibling Keys)",
            s8_v011_upgrade_cleanup_readonly_rollback_siblings,
        )

        # ------------------------------------------------------------------
        # Scenario 9: v0.1.2 -> v0.1.3 Upgrade + Admin Mode Activation, Stop Hook,
        #             Plugin/UI Zero-Duplication, Invalid-Root Rollback & Clean Uninstall
        # ------------------------------------------------------------------
        home9 = sandbox / "Юзер 9 Админ Режим"
        cfg9 = home9 / ".gemini" / "config"
        scripts9 = cfg9 / "scripts"
        ace_cache9 = scripts9 / "ace_cache"
        ace_cache9.mkdir(parents=True, exist_ok=True)

        # Seed realistic v0.1.2 installation (no autonomy block yet, custom MCP + hook + live ace_state.db)
        (cfg9 / "quota_guard_config.json").write_text(
            json.dumps(
                {
                    "product": "AntiLimity",
                    "release": "0.1.2",
                    "version": "0.1.2",
                    "enabled": True,
                    "read_batch_threshold": 13,
                    "custom_v012_flag": "keep_me_v013",
                    "test_overrides": {},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (cfg9 / "mcp_config.json").write_text(
            json.dumps(
                {
                    "customTopKey": "keep_top_v013",
                    "mcpServers": {
                        "custom-tools": {"command": "node", "args": ["t.js"]},
                        "ace": {"command": "python", "args": ["-u", "-B", "ace_mcp.py"]},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (cfg9 / "hooks.json").write_text(
            json.dumps(
                {
                    "my-team-hook": {"enabled": True, "PreInvocation": []},
                    "quota-guard": {"enabled": True, "PreInvocation": []},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (scripts9 / "ace_mcp.py").write_text("# v0.1.2 prior stub\n", encoding="utf-8")
        db9 = ace_cache9 / "ace_state.db"
        con9 = sqlite3.connect(str(db9))
        try:
            con9.execute("CREATE TABLE IF NOT EXISTS repo_knowledge(repo_id TEXT, key TEXT, kind TEXT, value TEXT)")
            con9.execute("INSERT INTO repo_knowledge VALUES ('repo_v012', 'k1', 'invariant', 'SURVIVES_V013_UPGRADE')")
            con9.commit()
        finally:
            con9.close()

        # Real locked workspace candidate (depth >= 2, real dir, non-protected)
        proj9 = sandbox / "Воркспейс Админ" / "app_repo"
        proj9.mkdir(parents=True, exist_ok=True)
        (proj9 / "main.py").write_text("print('hello admin')\n", encoding="utf-8")

        def s9_v012_to_v013_admin_mode_upgrade() -> str:
            # 9a. Upgrade v0.1.2 -> v0.1.3 with -AutonomyMode admin -AdminRoot <proj9>
            r9a = run_ps(
                install_ps1,
                [
                    "-TargetHome", str(home9),
                    "-Profile", "clean",
                    "-AutonomyMode", "admin",
                    "-AdminRoot", str(proj9),
                    "-NonInteractive",
                    "-NoRestart",
                ],
            )
            assert r9a.returncode == 0, f"9a upgrade failed rc={r9a.returncode}\nSTDOUT:\n{r9a.stdout}\nSTDERR:\n{r9a.stderr}"

            qg9 = assert_zero_bom_json(cfg9 / "quota_guard_config.json")
            assert qg9["version"] == EXPECTED_VER and qg9.get("release") == EXPECTED_VER, qg9
            assert qg9["read_batch_threshold"] == 13 and qg9["custom_v012_flag"] == "keep_me_v013", qg9
            auto9 = qg9.get("autonomy") or {}
            assert auto9.get("mode") == "admin", auto9
            assert auto9.get("forbid_os_elevation") is True, auto9
            assert auto9.get("activated_by") == "installer", auto9
            assert any(Path(r).resolve() == proj9.resolve() for r in auto9.get("authorized_roots", [])), auto9

            hooks9 = assert_zero_bom_json(cfg9 / "hooks.json")
            assert "my-team-hook" in hooks9 and "quota-guard" in hooks9, hooks9
            assert isinstance(hooks9["quota-guard"].get("Stop"), list) and "stop" in hooks9["quota-guard"]["Stop"][0]["command"].lower(), hooks9
            pre_m9 = "|".join(e.get("matcher", "") for e in hooks9["quota-guard"].get("PreToolUse", []))
            assert "mcp_ace_admin" in pre_m9, pre_m9

            mcp9 = assert_zero_bom_json(cfg9 / "mcp_config.json")
            assert mcp9.get("customTopKey") == "keep_top_v013" and "custom-tools" in mcp9["mcpServers"], mcp9
            assert mcp9["mcpServers"]["ace"]["tools"]["admin"]["eager"] is False, mcp9

            assert (cfg9 / "ui" / "admin_panel.html").is_file()
            assert (cfg9 / "scripts" / "ui" / "admin_panel.html").is_file()
            assert (cfg9 / "skills" / "admin" / "SKILL.md").is_file()
            plg9 = cfg9 / "plugins" / "antilimity"
            assert (plg9 / "plugin.json").is_file()
            assert (plg9 / "skills" / "admin" / "SKILL.md").is_file()
            assert not (plg9 / "mcp_config.json").exists(), "Duplicate mcp_config.json in installed plugin!"
            assert not (plg9 / "hooks.json").exists(), "Duplicate hooks.json in installed plugin!"

            c9 = sqlite3.connect(str(db9))
            try:
                assert c9.execute("SELECT value FROM repo_knowledge WHERE key='k1'").fetchone()[0] == "SURVIVES_V013_UPGRADE"
                row_m = c9.execute("SELECT mode, forbid_os_elevation FROM admin_mode_state WHERE id=1").fetchone()
                assert row_m == ("admin", 1), f"admin_mode_state mismatch: {row_m}"
            finally:
                c9.close()

            # 9b. Invalid protected -AdminRoot (C:\Windows) MUST fail closed & roll back cleanly
            snap_qg_before = (cfg9 / "quota_guard_config.json").read_bytes()
            r9b = run_ps(
                install_ps1,
                [
                    "-TargetHome", str(home9),
                    "-Profile", "clean",
                    "-AutonomyMode", "admin",
                    "-AdminRoot", r"C:\Windows",
                    "-NonInteractive",
                    "-NoRestart",
                ],
            )
            assert r9b.returncode != 0, f"Invalid protected AdminRoot unexpectedly succeeded!\n{r9b.stdout}"
            assert (cfg9 / "quota_guard_config.json").read_bytes() == snap_qg_before, "Failed invalid-root install mutated quota_guard_config.json!"

            # 9c. Clean uninstall removes Stop hook, UI panel, skills/admin, plugins/antilimity while preserving custom MCP/hooks
            for p_rm in list((home9 / ".gemini").glob("_antilimity_*")) + list((home9 / ".gemini").glob("_config_backup_*")):
                if p_rm.is_dir():
                    shutil.rmtree(p_rm)
                else:
                    p_rm.unlink(missing_ok=True)
            r9c = run_ps(uninstall_ps1, ["-TargetHome", str(home9), "-KeepMemory", "-NonInteractive", "-NoRestart"])
            assert r9c.returncode == 0, f"9c uninstall failed rc={r9c.returncode}\n{r9c.stdout}\n{r9c.stderr}"
            assert not (cfg9 / "ui" / "admin_panel.html").exists()
            assert not (cfg9 / "scripts" / "ui").exists()
            assert not (cfg9 / "skills" / "admin").exists()
            assert not (cfg9 / "plugins" / "antilimity").exists()
            assert not (cfg9 / "scripts" / "ace_admin.py").exists()
            assert db9.is_file(), "-KeepMemory deleted ace_state.db!"
            hooks9_after = assert_zero_bom_json(cfg9 / "hooks.json")
            assert list(hooks9_after.keys()) == ["my-team-hook"], hooks9_after
            mcp9_after = assert_zero_bom_json(cfg9 / "mcp_config.json")
            assert mcp9_after.get("customTopKey") == "keep_top_v013" and list(mcp9_after["mcpServers"].keys()) == ["custom-tools"], mcp9_after

            return "v0.1.2->v0.1.3 Admin Mode + Stop hook + UI/plugin (0 dup) + invalid-root rollback + clean uninstall OK"

        run_scenario(
            f"Scenario 9: v0.1.2 -> v{EXPECTED_VER} Admin Mode Upgrade, Stop Hook, Plugin/UI & Clean Uninstall",
            s9_v012_to_v013_admin_mode_upgrade,
        )

        # ------------------------------------------------------------------
        # Scenario 10: v0.1.3 -> v0.1.4 Upgrade + -UltraCode Orthogonality,
        #              /ultracode Skill, ultracode.bat CLI & Clean Uninstall
        # ------------------------------------------------------------------
        home10 = sandbox / "Юзер 10 УльтраКод (v0.1.4)"
        cfg10 = home10 / ".gemini" / "config"
        scripts10 = cfg10 / "scripts"
        ace_cache10 = scripts10 / "ace_cache"
        ace_cache10.mkdir(parents=True, exist_ok=True)

        proj10 = sandbox / "Проект УльтраКод" / "service_app"
        proj10.mkdir(parents=True, exist_ok=True)
        (proj10 / "engine.py").write_text("def run_job():\n    return 42\n", encoding="utf-8")

        # Seed realistic v0.1.3 installation (autonomy=turbo, NO ultracode block yet, custom MCP + hook + ace_state.db)
        (cfg10 / "quota_guard_config.json").write_text(
            json.dumps(
                {
                    "product": "AntiLimity",
                    "release": "0.1.3",
                    "version": "0.1.3",
                    "enabled": True,
                    "read_batch_threshold": 14,
                    "custom_v013_flag": "keep_me_v014",
                    "test_overrides": {},
                    "autonomy": {
                        "mode": "turbo",
                        "forbid_os_elevation": True,
                        "authorized_roots": [str(proj10)],
                        "contract_epoch": 3,
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (cfg10 / "mcp_config.json").write_text(
            json.dumps(
                {
                    "customTopKey10": "keep_top_v014",
                    "mcpServers": {
                        "custom-srv-10": {"command": "node", "args": ["s10.js"]},
                        "ace": {"command": "python", "args": ["-u", "-B", "ace_mcp.py"]},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (cfg10 / "hooks.json").write_text(
            json.dumps(
                {
                    "my-team-hook-10": {"enabled": True, "PreInvocation": []},
                    "quota-guard": {"enabled": True, "PreInvocation": []},
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (scripts10 / "ace_mcp.py").write_text("# v0.1.3 prior stub\n", encoding="utf-8")
        db10 = ace_cache10 / "ace_state.db"
        con10 = sqlite3.connect(str(db10))
        try:
            con10.execute("CREATE TABLE IF NOT EXISTS repo_knowledge(repo_id TEXT, key TEXT, kind TEXT, value TEXT)")
            con10.execute("INSERT INTO repo_knowledge VALUES ('repo_v013', 'k10', 'invariant', 'SURVIVES_V014_UPGRADE')")
            con10.commit()
        finally:
            con10.close()

        def s10_v013_to_v014_ultracode_upgrade() -> str:
            # 10a. Upgrade v0.1.3 -> v0.1.4 with -UltraCode ONLY (must preserve autonomy.mode == "turbo"!)
            r10a = run_ps(
                install_ps1,
                [
                    "-TargetHome", str(home10),
                    "-Profile", "clean",
                    "-UltraCode",
                    "-NonInteractive",
                    "-NoRestart",
                ],
            )
            assert r10a.returncode == 0, f"10a upgrade failed rc={r10a.returncode}\nSTDOUT:\n{r10a.stdout}\nSTDERR:\n{r10a.stderr}"

            qg10 = assert_zero_bom_json(cfg10 / "quota_guard_config.json")
            assert qg10["version"] == EXPECTED_VER and qg10.get("release") == EXPECTED_VER, qg10
            assert qg10["read_batch_threshold"] == 14 and qg10["custom_v013_flag"] == "keep_me_v014", qg10
            auto10 = qg10.get("autonomy") or {}
            assert auto10.get("mode") == "turbo", f"-UltraCode mutated Local Permissions mode: {auto10}"
            assert auto10.get("forbid_os_elevation") is True, auto10
            uc10 = qg10.get("ultracode") or {}
            assert uc10.get("enabled") is True, uc10
            assert uc10.get("never_elevate_permissions") is True, uc10
            assert uc10.get("updated_by") == "installer", uc10

            hooks10 = assert_zero_bom_json(cfg10 / "hooks.json")
            assert "my-team-hook-10" in hooks10 and "quota-guard" in hooks10, hooks10
            pre_m10 = "|".join(e.get("matcher", "") for e in hooks10["quota-guard"].get("PreToolUse", []))
            assert "mcp_ace_ultracode" in pre_m10 and "mcp_ace_ultracode_ui_action" in pre_m10, pre_m10
            assert "mcp_ace_admin" in pre_m10 and "mcp_ace_admin_ui_action" in pre_m10, pre_m10

            mcp10 = assert_zero_bom_json(cfg10 / "mcp_config.json")
            assert mcp10.get("customTopKey10") == "keep_top_v014" and "custom-srv-10" in mcp10["mcpServers"], mcp10
            ace_t10 = mcp10["mcpServers"]["ace"]["tools"]
            assert ace_t10["ultracode"]["eager"] is False and ace_t10["admin"]["eager"] is False, ace_t10
            assert sum(1 for v in ace_t10.values() if v.get("eager")) == 6, ace_t10

            assert (cfg10 / "scripts" / "ace_ultracode.py").is_file()
            assert (cfg10 / "skills" / "ultracode" / "SKILL.md").is_file()
            plg10 = cfg10 / "plugins" / "antilimity"
            assert (plg10 / "plugin.json").is_file()
            assert (plg10 / "skills" / "ultracode" / "SKILL.md").is_file()
            assert (plg10 / "rules" / "ultracode_mode.md").is_file()
            assert not (plg10 / "mcp_config.json").exists(), "Duplicate mcp_config.json in installed plugin!"
            assert not (plg10 / "hooks.json").exists(), "Duplicate hooks.json in installed plugin!"
            ui_html_p = cfg10 / "ui" / "admin_panel.html"
            assert ui_html_p.is_file() and ui_html_p.stat().st_size < 57344, f"admin_panel.html >= 56 KiB!"
            assert "ultracodeToggle" in ui_html_p.read_text(encoding="utf-8"), "Missing ultracodeToggle in installed panel!"

            c10 = sqlite3.connect(str(db10))
            try:
                assert c10.execute("SELECT value FROM repo_knowledge WHERE key='k10'").fetchone()[0] == "SURVIVES_V014_UPGRADE"
                row_u = c10.execute("SELECT enabled, never_elevate_permissions FROM ultracode_state WHERE id=1").fetchone()
                assert row_u == (1, 1), f"ultracode_state mismatch: {row_u}"
            finally:
                c10.close()

            # 10b. ultracode.bat CLI round-trip under Cyrillic+Spaces+Parens path (never mutates autonomy.mode!)
            uc_bat = pack_root / "ultracode.bat"
            assert uc_bat.is_file()
            tmp10 = sandbox / "tmp10_uc"
            (tmp10 / "agy_quota_guard").mkdir(parents=True, exist_ok=True)
            bat_env10 = dict(os.environ)
            bat_env10["USERPROFILE"] = str(home10)
            bat_env10["TEMP"] = str(tmp10)
            bat_env10["TMP"] = str(tmp10)
            bat_env10["QUOTA_GUARD_STATE_DB"] = str(tmp10 / "agy_quota_guard" / "state.db")
            bat_env10["QUOTA_GUARD_CONFIG"] = str(cfg10 / "quota_guard_config.json")
            bat_env10["ACE_ADMIN_CONFIG_PATH"] = str(cfg10 / "quota_guard_config.json")
            bat_env10["ACE_CACHE_DIR"] = str(ace_cache10)
            bat_env10["ANTILIMITY_NO_PAUSE"] = "1"
            bat_env10["PYTHONUTF8"] = "1"
            bat_env10["PYTHONDONTWRITEBYTECODE"] = "1"

            def _run_uc_bat(bargs: list[str]) -> dict:
                rb = subprocess.run(
                    [str(uc_bat)] + bargs,
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    env=bat_env10, timeout=30,
                )
                assert rb.returncode == 0, f"ultracode.bat {bargs} rc={rb.returncode}\nOUT:\n{rb.stdout}\nERR:\n{rb.stderr}"
                txt = rb.stdout.strip()
                pos = txt.find("{")
                assert pos >= 0, f"No JSON in ultracode.bat output: {txt!r}"
                return json.loads(txt[pos:])

            st10 = _run_uc_bat(["status", "--json"])
            assert st10.get("ok") is True and st10.get("enabled") is True, st10
            t2_10 = _run_uc_bat(["tier", "T2", "--json"])
            assert t2_10.get("ok") is True and (t2_10.get("ultracode") or {}).get("pinned_tier") == "T2", t2_10
            ta_10 = _run_uc_bat(["tier", "auto", "--json"])
            assert ta_10.get("ok") is True and (ta_10.get("ultracode") or {}).get("pinned_tier") == "", ta_10
            off10 = _run_uc_bat(["off", "--json"])
            assert off10.get("ok") is True and off10.get("enabled") is False, off10
            on10 = _run_uc_bat(["on", "--json"])
            assert on10.get("ok") is True and on10.get("enabled") is True, on10
            au10 = _run_uc_bat(["audit", "--json"])
            assert au10.get("ok") is True, au10

            qg10_post = assert_zero_bom_json(cfg10 / "quota_guard_config.json")
            assert qg10_post["autonomy"]["mode"] == "turbo", f"ultracode.bat touched autonomy.mode: {qg10_post['autonomy']}"

            # 10c. Clean uninstall removes ace_ultracode.py, skills/ultracode, plugins/antilimity, UI panel while preserving custom MCP/hooks & -KeepMemory
            for p_rm in list((home10 / ".gemini").glob("_antilimity_*")) + list((home10 / ".gemini").glob("_config_backup_*")):
                if p_rm.is_dir():
                    shutil.rmtree(p_rm)
                else:
                    p_rm.unlink(missing_ok=True)
            r10c = run_ps(uninstall_ps1, ["-TargetHome", str(home10), "-KeepMemory", "-NonInteractive", "-NoRestart"])
            assert r10c.returncode == 0, f"10c uninstall failed rc={r10c.returncode}\n{r10c.stdout}\n{r10c.stderr}"
            assert not (cfg10 / "scripts" / "ace_ultracode.py").exists()
            assert not (cfg10 / "skills" / "ultracode").exists()
            assert not (cfg10 / "skills" / "admin").exists()
            assert not (cfg10 / "plugins" / "antilimity").exists()
            assert not (cfg10 / "ui" / "admin_panel.html").exists()
            assert db10.is_file(), "-KeepMemory deleted ace_state.db!"
            hooks10_after = assert_zero_bom_json(cfg10 / "hooks.json")
            assert list(hooks10_after.keys()) == ["my-team-hook-10"], hooks10_after
            mcp10_after = assert_zero_bom_json(cfg10 / "mcp_config.json")
            assert mcp10_after.get("customTopKey10") == "keep_top_v014" and list(mcp10_after["mcpServers"].keys()) == ["custom-srv-10"], mcp10_after

            return "v0.1.3->v0.1.4 -UltraCode (turbo preserved) + /ultracode + ultracode.bat round-trip + zero-dup plugin + clean uninstall OK"

        run_scenario(
            f"Scenario 10: v0.1.3 -> v{EXPECTED_VER} UltraCode Upgrade, Orthogonality, ultracode.bat & Clean Uninstall",
            s10_v013_to_v014_ultracode_upgrade,
        )

    finally:
        # Clear any ReadOnly bits inside sandbox before rmtree
        for root_d, _dirs, files_d in os.walk(sandbox):
            for fn in files_d:
                try:
                    os.chmod(Path(root_d) / fn, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
        shutil.rmtree(sandbox, ignore_errors=True)

    clean_ok = not sandbox.exists()
    print(f"\nSUMMARY: passed={PASS_COUNT} failed={FAIL_COUNT}")
    print(f"CLEANUP_DONE: {clean_ok}")
    if not clean_ok:
        return 1
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
