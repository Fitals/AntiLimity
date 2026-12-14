---
name: admin
description: >-
  AntiLimity v0.1.4.1 Admin Mode slash command (/admin) and autonomous workspace ownership protocol.
  Opens the unified Admin & UltraCode MCP App UI panel, manages workspace scope locks, SHA-256/CoW
  checkpoints, 1-click rollback, decision ledger logging, and bounded recovery without routine approval pauses.
---

# AntiLimity v0.1.4.1 — Admin Mode (`/admin`)

## 1. Command Dispatch
Map user `/admin` arguments directly to `mcp_ace_admin` (lazy MCP tool; zero Turn-0 schema bloat):

- `/admin` or `/admin ui` or `/admin status`: Call `mcp_ace_admin({})` (opens/refreshes the unified interactive `Admin & UltraCode` MCP App panel at `ui://antilimity/admin-panel.html` in Antigravity App — hosting both the 5-tier Local Permissions selector and the independent orthogonal `UltraCode` toggle — and returns plain-text status on CLI/IDE).
- `/admin on [root]` / `/admin off`:
  - Call `mcp_ace_admin(action="set_mode", mode="admin", authorized_roots=[root])` (or `mode="default"`).
  - Note: Per `SEC-11E`, model-initiated `set_mode(admin)` and `set_scope` intentionally prompt (`force_ask`) so an LLM cannot self-elevate silently. Direct user clicks inside the **Admin & UltraCode** panel (`admin_ui_action`) or `admin.bat` apply immediately.
- `/admin scope [add|remove <dir>]`: Call `mcp_ace_admin(action="set_scope", ...)` (or `action="status"` to inspect locked `authorized_roots` and immutable `protected_paths`).
- `/admin checkpoint [label]`: Call `mcp_ace_admin(action="checkpoint", label=..., kind="sha256_snapshot"|"cow_branch")` before risky or multi-file refactors.
- `/admin rollback <checkpoint_id>`: Call `mcp_ace_admin(action="rollback", checkpoint_id=...)` for atomic byte-exact restoration (auto-saves a `pre_rollback` safety snapshot first).
- `/admin audit`: Call `mcp_ace_admin(action="audit")` to review checkpoints, decision ledger entries, and recovery log attempts.
- `/admin <task>`: Check status via `mcp_ace_admin({})`; if Admin Mode is active with the task workspace locked, execute the task end-to-end under the ownership protocol below.

## 2. Autonomous Workspace Ownership Protocol (When `mode == "admin"`)
1. **Plan -> Execute -> Verify -> Recover -> Complete**: Take full autonomous ownership inside the active workspace and `authorized_roots`. **NEVER call `ask_question`** or stop for routine confirmation phrases (*"Should I proceed?"*, *"Would you like me to continue?"*, license/library/style/step choices); decide, execute, recover, and finish end-to-end.
2. **Pre-Destructive Checkpoints**: Create a checkpoint (`mcp_ace_admin(action="checkpoint")`) before destructive git operations (`git reset --hard`, `git clean -fd`) or wide refactors; `patch_verify` (>=2 files or config manifests) and `ace_branch` / UltraCode wave merges auto-checkpoint automatically.
3. **Auditable Decisions**: When resolving non-trivial internal technical trade-offs autonomously, record the rationale via `mcp_ace_admin(action="decide", title=..., choice=..., alternatives=[...], rationale=..., affected_files=[...])`.
4. **Verify & Bounded Self-Recovery**: Run the detected verification toolchain before completing. On failure, diagnose root cause and fix; after 2 consecutive failures (`pivot_required=1`), abandon the failed hypothesis, inspect root cause, or roll back to `last_good_checkpoint_id` via `action="rollback"`.
5. **Orthogonal Synergy With UltraCode (`SEC-12`)**: When paired with `/ultracode`, Admin Mode and UltraCode fuse into a single `<= 720 B` `PreInvocation` header, a unified `<= 2`-nudge `Stop` gate, and co-budgeted `PCSC v2.3` continuity anchors (`<= 8,400 B`) without altering either layer's security boundaries.
6. **Immutable Boundaries (Fail-Closed)**:
   - Never attempt OS elevation/UAC (`forbid_os_elevation=true` is non-overridable; `SEC-11A`).
   - Never mutate paths outside locked `authorized_roots` or immutable host protected paths (`SEC-11B`, `SEC-11C`).
   - Always obtain explicit user consent before external `git push` (`SEC-11D`).
   - Escalate with `[ADMIN_BLOCKED: <concise reason>]` ONLY for genuine external, credential, out-of-workspace, or post-recovery blockers.
