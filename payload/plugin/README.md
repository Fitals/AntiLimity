# AntiLimity Admin & UltraCode (v0.1.4.1)

Official Antigravity Plugin and MCP App UI overlay for **AntiLimity v0.1.4.1 — Admin Mode & UltraCode**.

## What It Provides
- **Unified Interactive Control Panel (`ui://antilimity/admin-panel.html`)**: Single-file native dark/light themed MCP App accessible from the Antigravity side pane (`+` menu) and full-page left sidebar via both `/admin` and `/ultracode`.
- **Axis 1 — 5-Tier Local Permissions & Autonomy Selector**: Displays Antigravity's familiar permission tiers (`Request Review`, `Default`, `Auto`, `Turbo`) alongside **`Admin`** — AntiLimity's Autonomous Workspace Governance Overlay:
  > *"Full autonomous ownership of the authorized workspace. Independently plan, decide, execute, recover, and complete tasks without routine approval requests."*
- **Axis 2 — Orthogonal UltraCode Intelligence & Orchestration Toggle**: Separated cleanly beneath `Admin`, **`UltraCode`** is an independent overlay with server-confirmed purple active styling across all 5 Local Permissions tiers:
  > *"Maximum adaptive intelligence, deep reasoning, advanced agent orchestration, and optimized execution for complex tasks."*
  - Includes a compact **UltraCode Telemetry** strip inside Autonomy Status (visible only when active) showing active complexity tier (`T0–T3`), optional tier pin, Mission Anchor summary, active workstreams/hypotheses/reviews counts, and anti-thrash/pivot status.
- **Workspace Ownership Contract & `SEC-12` Orthogonality**: Lock explicit authorized project roots, enforce immutable `forbid_os_elevation: ON` (`SEC-11A`) and immutable `never_elevate_permissions: true` (`SEC-12A`), guard external `git push`, enforce runtime workstream file-ownership locks (`SEC-12C`), and inspect immutable protected host paths.
- **Checkpoints, 1-Click Rollback & Decision Ledger**: Create SHA-256 snapshots, roll back atomically in one click (with automatic `pre_rollback` safety capture), and audit autonomous technical decisions and recovery attempts.
- **`/admin` & `/ultracode` Slash Commands + Modular Rules**: Auto-registers `/admin` (`skills/admin/SKILL.md`) and `/ultracode` (`skills/ultracode/SKILL.md`), and ships zero-idle-cost `model_decision` rules (`rules/admin_mode.md` and `rules/ultracode_mode.md`).

## Honest Platform Boundary
Antigravity's built-in host permission presets remain controlled in Antigravity Settings, and host `Deny > Ask > Allow` rules always retain final authority. AntiLimity performs zero IDE binary patching and zero host `config.json` mutation; **Admin Mode** and **UltraCode** run exclusively across Antigravity's documented MCP App, Plugin, Skill, Rule, and Lifecycle Hook layers with `0 B` Turn-0 eager MCP schema bloat (exact `3,294 B <= 3,316 B` across the 6 eager tools).

## Global vs. Standalone Deployment
- **Full AntiLimity Install (`install.ps1`)**: Deploys this plugin bundle into `~/.gemini/config/plugins/antilimity/` without duplicating `mcp_config.json` or `hooks.json` because the global `ace` MCP server and native `quota_guard_fast.exe` hooks already serve the Admin Mode and UltraCode tools and unified UI panel.
- **Standalone Plugin Usage**: Includes `mcp_config.json` launching `scripts/admin_mcp_shim.py` (`ace_mcp.py --admin-only`, exposing strictly `["admin", "ultracode", "admin_ui_action"]` with `0` eager tools) so the unified Control Panel works cleanly even when the global `ace` server is not mounted.
