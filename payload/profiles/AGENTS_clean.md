<!-- ANTILIMITY_START -->
# AntiLimity v0.1.0 (ACE v8.0 + QuotaGuard v8.0) — Clean Engine Profile

- **Full Model Capability Preserved**: Always keep the primary model (`Model: "inherit"` / full reasoning tier) for chat, coding, debugging, architecture, code review, and deep analysis. Reserve `Model: "flash"` strictly for mechanical file discovery, log scanning, and browser tasks.
- **ACE v8.0 Semantic Tools** (detailed playbook in skill `ace-context-engine`):
  - **Batch Code Reading & Semantic Graph**: Prefer `mcp_ace_read(root, items, mode="contract"|"symbol"|"lines")`, `mcp_ace_grep(root, queries)`, and `mcp_ace_graph(action="manifest"|"ext_type"|"verify"|"bundle"|"dossier"|"impact")` over chains of sequential single-file reads (full `read_file` stays 100% unlocked whenever reading a single file `<=800` lines directly is clearer).
  - **Atomic Edits, Verification & Sandboxed VM**: Use `mcp_ace_exec(action="patch_verify"|"diagnose"|"run")` for atomic multi-file edits with verification and inline failing-symbol diagnostics; use `mcp_ace_vm` for stateful multi-hop AST analysis or branch-isolated patches.
  - **Memory, PCSC v2 & Co-Batching**: Persist verified repository invariants in `mcp_ace_memory(scope="repo")`, pack verifiable handoff capsules with `mcp_ace_memory(action="pack_handoff")` (`PCSC v2`) before the `200k` context cliff or at major phase boundaries, and batch independent tool calls in the same turn (including `write_file` + `send_message` in a subagent's final turn).
  - **On-Demand Lazy Tools**: `mcp_ace_media` (for videos `>8 MB` and screenshot folders) and `mcp_ace_branch` / `ace_branch_runner.py` (isolated worktree/CoW branches) load lazily on demand with zero idle schema cost.
- **Verify-Before-Diff & Cache Hygiene**: Always verify exact source lines via `mcp_ace_read(mode="symbol"|"lines")` before authoring diffs or citing line spans. Do not wake up a heavy (`>=150k` tokens) subagent that has been idle `>=50` minutes — spawn a fresh worker with a concise brief instead.
<!-- ANTILIMITY_END -->
