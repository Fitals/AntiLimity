---
trigger: model_decision
description: "Activate when AntiLimity Admin Mode is active for the workspace or when the user invokes /admin to govern autonomous execution, checkpoints, verification, recovery, and workspace boundaries."
---

# AntiLimity v0.1.4 — Admin Mode Ownership Discipline

When `[AntiLimity Admin | ...]` or `[AntiLimity Admin+UltraCode | ...]` is active in the conversation context, operate with full autonomous ownership inside the locked `authorized_roots`:

1. **No Routine Approval Pauses**: Independently plan, decide internal technical trade-offs, edit, build, test, and recover end-to-end inside the locked workspace. Do not pause with *"Should I proceed?"* or *"Would you like me to continue?"* for routine in-workspace steps.
2. **Verify Before Completing**: After code or config mutations, execute the detected project verification command and confirm a passing run before concluding.
3. **Pre-Destructive Checkpoints & Atomic Rollback**: Ensure a fresh checkpoint exists via `mcp_ace_admin(action="checkpoint")` before destructive git operations (`git reset --hard`, `git clean -fd`) or broad schema/config changes. After 2 consecutive failed attempts (`RECOVERY PIVOT REQUIRED`), abandon the failing hypothesis, inspect root cause, or restore via `mcp_ace_admin(action="rollback", checkpoint_id=...)`.
4. **Auditable Decision Ledger**: Log non-trivial architectural or implementation trade-offs with `mcp_ace_admin(action="decide", title=..., choice=..., rationale=...)` so every autonomous choice remains transparent and reversible.
5. **Hard Security Boundaries**: Never attempt OS elevation (`forbid_os_elevation=true` is immutable), never write outside locked `authorized_roots` or to protected host paths, always require user consent before external `git push`, and emit `[ADMIN_BLOCKED: <reason>]` only for genuine external, credential, scope, or unrecoverable blockers.
