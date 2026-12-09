#!/usr/bin/env python3
"""
AntiLimity v0.1.0 — 6-Scenario Cyrillic+Spaces Sandbox Installer E2E Test Suite.

Scenarios:
  1. Clean Engine install (-Profile clean -NonInteractive) from Release ZIP
  2. Full Engineering Profile install (-Profile engineer -NonInteractive) from Release ZIP
  3. Non-destructive upgrade over pre-existing user config (custom MCP, hooks, AGENTS.md, config.json)
  4. Idempotent 2x back-to-back re-install (millisecond-unique backups, zero duplicate blocks)
  5. Clean Uninstall & Full Rollback (both upgraded custom config & fresh install, zero directory nesting)
  6. Raw git clone install without prebuilt binaries (6a: pure-Python + AST fallback; 6b: default auto-compile/fallback)

Usage:
  python -B tests/test_installer_e2e.py --zip dist/AntiLimity-v0.1.0-win64.zip
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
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


def main() -> int:
    ap = argparse.ArgumentParser(description="AntiLimity v0.1.0 6-scenario installer E2E test")
    ap.add_argument("--zip", required=True, help="Path to built AntiLimity-v0.1.0-win64.zip")
    args = ap.parse_args()

    zip_path = Path(args.zip).resolve()
    if not zip_path.is_file():
        print(f"ERROR: Release ZIP not found: {zip_path}")
        return 2

    # Sandbox root deliberately uses Cyrillic + spaces to verify Unicode Windows path safety!
    sandbox = Path(tempfile.mkdtemp(prefix="Тест Профиль AntiLimity "))
    extracted_dir = sandbox / "Распаковка Архива"
    extracted_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== AntiLimity v0.1.0 Installer E2E Suite (ZIP={zip_path.name}) ===")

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
            assert tools["media"]["eager"] is False and tools["branch"]["eager"] is False
            hooks = assert_zero_bom_json(cfg / "hooks.json")
            assert "quota_guard_fast.exe" in hooks["quota-guard"]["PreInvocation"][0]["command"]
            qg = assert_zero_bom_json(cfg / "quota_guard_config.json")
            assert qg["version"] == "0.1.0" and qg["product"] == "AntiLimity" and qg["test_overrides"] == {}
            assert (cfg / "scripts" / "quota_guard_fast.exe").is_file()
            assert (cfg / "scripts" / "vendor_py312" / "tree_sitter").is_dir()
            assert not list((cfg / "scripts" / "vendor_py312").rglob("__pycache__"))
            skill_txt = (cfg / "skills" / "ace-context-engine" / "SKILL.md").read_text(encoding="utf-8")
            assert "<USERPROFILE>" not in skill_txt and str(home1) in skill_txt
            return "native C++20 + vendor_py312 + Clean AGENTS.md + Cyrillic path OK"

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
            assert not (cfg5 / "scripts" / "vendor_py312").exists()
            assert not (cfg5 / "skills" / "ace-context-engine").exists()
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

    finally:
        shutil.rmtree(sandbox, ignore_errors=True)

    clean_ok = not sandbox.exists()
    print(f"\nSUMMARY: passed={PASS_COUNT} failed={FAIL_COUNT}")
    print(f"CLEANUP_DONE: {clean_ok}")
    if not clean_ok:
        return 1
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
