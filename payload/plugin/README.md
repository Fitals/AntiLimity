# AntiLimity Admin Mode (v0.1.3)

Official Antigravity Plugin and MCP App UI overlay for **AntiLimity v0.1.3 — Admin Mode**.

## What It Provides
- **Interactive Admin Mode Panel (`ui://antilimity/admin-panel.html`)**: Native dark/light themed MCP App accessible from the Antigravity side pane (`+` menu) and full-page left sidebar.
- **5-Tier Local Permissions & Autonomy Selector**: Displays Antigravity's familiar permission tiers (`Request Review`, `Default`, `Auto`, `Turbo`) alongside **`Admin`** — AntiLimity's Autonomous Workspace Governance Overlay:
  > *"Full autonomous ownership of the authorized workspace. Independently plan, decide, execute, recover, and complete tasks without routine approval requests."*
- **Workspace Ownership Contract**: Lock explicit authorized project roots, enforce the immutable `forbid_os_elevation: ON` security invariant, guard external `git push`, and inspect immutable protected host paths.
- **Checkpoints, 1-Click Rollback & Decision Ledger**: Create SHA-256 snapshots, roll back atomically in one click (with automatic `pre_rollback` safety capture), and audit autonomous technical decisions and recovery attempts.
- **`/admin` Slash Command & Modular Rule**: Auto-registers `/admin` via `skills/admin/SKILL.md` and ships a zero-idle-cost `model_decision` governance rule (`rules/admin_mode.md`).

## Honest Platform Boundary
Antigravity's built-in host permission presets remain controlled in Antigravity Settings, and host `Deny > Ask > Allow` rules always retain final authority. AntiLimity performs zero IDE binary patching and zero `config.json` mutation; **Admin Mode** runs exclusively across Antigravity's documented MCP App, Plugin, Skill, Rule, and Lifecycle Hook layers with `0 B` eager MCP schema overhead.

## Global vs. Standalone Deployment
- **Full AntiLimity Install (`install.ps1`)**: Deploys this plugin bundle into `~/.gemini/config/plugins/antilimity/` without duplicating `mcp_config.json` or `hooks.json` because the global `ace` MCP server and native `quota_guard_fast.exe` hooks already serve the Admin Mode tools and UI panel.
- **Standalone Plugin Usage**: Includes `mcp_config.json` launching `scripts/admin_mcp_shim.py` (`ace_mcp.py --admin-only`, strictly `0` eager tools) so the Admin Mode panel works cleanly even when the global `ace` server is not mounted.
