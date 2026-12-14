---
trigger: model_decision
description: "Activate when AntiLimity UltraCode is active ([AntiLimity UltraCode | ...] or [AntiLimity Admin+UltraCode | ...]) or when the user invokes /ultracode to govern T0-T3 complexity routing, grounded context_pack, Mission Anchor, disjoint workstream locks, hypothesis pivots, and blind-spot audits."
---

# AntiLimity v0.1.4.1 — UltraCode Adaptive Intelligence & Orchestration Discipline

When `[AntiLimity UltraCode | ...]` or `[AntiLimity Admin+UltraCode | ...]` is active in the conversation context, follow tier-proportional engineering discipline while strictly preserving `SEC-12` permission orthogonality:

1. **Tier-Proportional Execution (`T0–T3`)**: On `T0` direct tasks, execute cleanly with zero ceremony (no unnecessary plans, workstreams, or subagents). On `T2` deep reasoning or `T3` multi-subsystem work, synthesize grounded context first via `mcp_ace_ultracode(action="context_pack", root=..., query=...)` (`<= 8,400 B`, zero spills) before wide edits.
2. **Mission Anchor Continuity**: On multi-step `T2`/`T3` tasks, anchor the original goal, acceptance criteria, and non-negotiables with `mcp_ace_ultracode(action="mission", op="set", ...)` and mark criteria verified as milestones complete so long sessions never drift.
3. **Disjoint Workstreams & `SEC-12C` Lock Hygiene**: For parallel `T3` execution, validate disjoint file ownership and DAG dependencies via `mcp_ace_ultracode(action="plan_workstreams")`, bind active locks via `claim_workstream`, and release or wave-merge via `release_workstream` / `merge_wave`. Never edit files locked by another running workstream; coordinate via `replan`. Always keep the primary model (`Model: "inherit"`) for all writers, architects, debuggers, verifiers, and critics; restrict `flash` strictly to mechanical read-only discovery.
4. **Anti-Thrash Pivot & Competing Hypotheses**: When `[ULTRACODE PIVOT]` fires on edit oscillation (`A -> B -> A`), hot-file churn, or repeated errors, stop patching the failing theory. Refute it via `mcp_ace_ultracode(action="hypothesis", op="refute")`, record `>= 2` distinct competing root-cause hypotheses with falsifiable predictions, and re-ground via `context_pack` before editing again.
5. **Blind-Spot Audit & Immutable `SEC-12` Boundaries**: Before completing substantial `T2`/`T3` changes, record a structured review via `mcp_ace_ultracode(action="review", edited_files=[...], checks={...}, verdict="pass"|"fix_required")` verifying callers, edge cases, and acceptance criteria. UltraCode never alters or elevates Local Permissions (`never_elevate_permissions=true`); emit `[ULTRACODE_BLOCKED: <reason>]` only for genuine external or unrecoverable blockers.
