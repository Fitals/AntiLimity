---
name: ultracode
description: >-
  AntiLimity v0.1.4.1 UltraCode slash command (/ultracode) and orthogonal adaptive intelligence
  and orchestration protocol. Opens the unified Admin & UltraCode MCP App UI panel, routes
  tasks across T0-T3 complexity tiers, builds grounded <=8,400 B context packs, maintains
  Mission Anchors, validates disjoint multi-agent workstreams and SEC-12C write locks,
  tracks competing hypotheses on anti-thrash pivots, and runs pre-completion blind-spot audits.
---

# AntiLimity v0.1.4.1 — UltraCode (`/ultracode`)

## 1. Command Dispatch
Map user `/ultracode` arguments directly to `mcp_ace_ultracode` (lazy MCP tool; `0 B` Turn-0 eager bloat):

- `/ultracode` or `/ultracode ui` or `/ultracode status`: Call `mcp_ace_ultracode({"action": "ui"})` (opens/refreshes the unified `Admin & UltraCode` MCP App panel at `ui://antilimity/admin-panel.html` with the independent purple UltraCode switch and returns status telemetry).
- `/ultracode on [T0|T1|T2|T3]` / `/ultracode off`:
  - Call `mcp_ace_ultracode(action="set_enabled", enabled=True|False, pinned_tier=...)`.
  - Note: Per `SEC-12B`, model-initiated `set_enabled` and `set_policy` intentionally prompt (`force_ask`) so an LLM cannot toggle UltraCode silently. Direct user clicks on the **UltraCode** toggle inside the unified Control Panel (`admin_ui_action`) or `ultracode.bat on|off` apply immediately with zero permission elevation.
- `/ultracode tier <T0|T1|T2|T3|auto>`: Call `mcp_ace_ultracode(action="set_policy", pinned_tier=...)` (pass `""` for `auto`).
- `/ultracode pack <query>`: Call `mcp_ace_ultracode(action="context_pack", root=..., query=..., target_symbols=[...], focus_files=[...], max_bytes=8400)` to fuse Mission Anchor, repo topology/verify command, warm AST graph dossier/impact/path, deduplicated FTS5 hits, verified SHA-256 invariants, and `next_reads` in one `<= 8,400 B` zero-spill pass.
- `/ultracode mission [set|revise|progress|complete|abandon|show]`: Call `mcp_ace_ultracode(action="mission", op=..., root=..., goal=..., acceptance_criteria=[...], non_negotiables=[...], ...)`.
- `/ultracode plan`: Call `mcp_ace_ultracode(action="plan_workstreams", root=..., workstreams=[...])` for Kahn DAG cycle checking, dual extensional + symbolic glob overlap rejection (`CONFLICT_OVERLAP`), coupling warnings, and `<= 1,600 B` role-scoped briefs. Coordinate active ownership via `claim_workstream`, `release_workstream`, `replan`, and Gate 1.5 CoW `merge_wave`.
- `/ultracode hypothesis [record|update|refute|support|list]`: Call `mcp_ace_ultracode(action="hypothesis", op=..., statement=..., prediction=..., evidence=...)`.
- `/ultracode review` / `/ultracode audit`: Call `mcp_ace_ultracode(action="review", edited_files=[...], checks={...}, blind_spots=[...], verdict="pass"|"fix_required")` or `action="audit"` for full mission/workstream/hypothesis/review/SEC-12 inspection.

## 2. Adaptive Intelligence & Orchestration Protocol (When `ultracode.enabled == true`)
1. **Deterministic `T0–T3` Complexity Routing**:
   - `T0` Direct: zero ceremony (`0 B` PreInvocation injection, `0` Stop nudges, `0` workstreams/subagents).
   - `T1` Focused: direct scoped execution without multi-agent overhead.
   - `T2` Deep: ground with `context_pack` (`<= 8,400 B`), anchor mission criteria, verify edge cases and callers before concluding.
   - `T3` Swarm: plan disjoint `read_write` workstreams (`plan_workstreams`), enforce runtime `SEC-12C` write locks (`claim_workstream`), preserve `Model: "inherit"` for all writers/architects/debuggers/verifiers/critics (`flash` strictly for mechanical read-only discovery), and merge waves cleanly via `merge_wave`.
2. **Anti-Thrash Pivot & Hypothesis Ledger**:
   - Zero-spawn `PostToolUse` edit SHA-256 tracking detects `A -> B -> A` oscillation, hot-file churn, and repeat errors, emitting a single deduplicated `[ULTRACODE PIVOT]` (`<= 420 B`). Refute the failing hypothesis, log `>= 2` competing hypotheses with falsifiable predictions, and re-ground before editing again.
3. **Continuity & Pre-Completion Blind-Spot Audit**:
   - Active Mission Anchor, hypotheses, and workstreams persist across `PCSC v2.3` (`## UltraCode Mission State`, `<= 450 B`) and auto-rehydrate from `ace_state.db` if `%TEMP%` `state.db` is cleared.
   - Substantial `T2`/`T3` changes trigger at most 1 root-only Blind-Spot Audit (`<= 2` combined when paired with Admin Mode); record passing verification with `mcp_ace_ultracode(action="review")`.
4. **Immutable `SEC-12` Permission Orthogonality & CLI**:
   - `never_elevate_permissions = true` is non-overridable in Python, C++20, and SQLite (`SEC-12A`); UltraCode never emits `auto_approve` outside Admin Mode and never mutates Local Permissions or workspace scope (`SEC-12B`).
   - CLI launchers: `ultracode.bat status|on|off|tier|mission|plan|pack|audit` and `doctor.bat --ultracode on|off|status`.
