---
name: ace-context-engine
description: >-
  AntiLimity v0.1.4.1 (ACE + QuotaGuard + Admin Mode + UltraCode) playbook for AST-boundary-snapped
  15-language batch reads (mcp_ace_read), watcher-driven O(k) structural FTS5 grep with
  def:/call:/comment:/code:/path:/ext: & a|b OR pushdown (mcp_ace_grep), semantic AST graph with
  path/field_access/dossier(depth=1..3)/manifest/polyglot ext_type/verify/bundle (mcp_ace_graph),
  polyglot atomic patch_verify & diagnose (mcp_ace_exec), bounded 4-worker warm sandboxed Python VM
  (mcp_ace_vm), Repo World Model 2.0 task-scoped brief & PCSC v2.3 SHA-256 handoffs (mcp_ace_memory),
  pure-Python 3-way CoW merge with Gate 1.5 AST syntax checks (mcp_ace_branch + ace_branch_runner.py),
  Admin Mode autonomous workspace governance (/admin, mcp_ace_admin), and orthogonal UltraCode
  adaptive intelligence & multi-agent orchestration (/ultracode, mcp_ace_ultracode, unified MCP App UI)
  with 100% full reasoning intelligence preserved.
---

# AntiLimity v0.1.4.1 — ACE, QuotaGuard, Admin Mode & UltraCode Playbook

## 0. Four Core Operating Laws (100% Full Intelligence, Zero Quality Compromise)
- **Law 1 — Batch & Declarative First, VM Escape Hatch Second**: Use `mcp_ace_read(root=..., items=[...], mode="contract"|"symbol"|"lines")`, `mcp_ace_grep(root=..., queries=[...])`, and `mcp_ace_graph(action="bundle"|"manifest"|"ext_type"|"dossier"|"impact"|"path"|"verify")` (or one-shot `mcp_ace_ultracode(action="context_pack")` when UltraCode is active) for 90%+ of exploration in 1–2 turns instead of dozens of single-file calls. Escalate to `mcp_ace_vm` ONLY for stateful multi-hop AST filtering, cross-file invariants, or complex multi-hunk branch patches.
- **Law 2 — Hard `<=9,600 B` Inline Cap & Zero Spill Spirals**: Every ACE tool budgets inline output strictly under `9,600` UTF-8 bytes (`memory(action="brief", scope="repo[:<path>]")` strictly `<=2,500 B`, `memory(action="brief", scope="HO2-...")` strictly `<=9,200 B` with `0` `@h:xx` spills, `pack_handoff` and `context_pack` inline `<=8,400 B`) so the host never silently middle-truncates responses or bloats the KV cache. Large command logs save under `run_id` (`stdout#<n> | ...`) for on-demand slicing.
- **Law 3 — Anti-Satisficing Verification**: Context savings eliminate *structural waste* (repeating headers, mid-method truncation cuts, cold re-exploration, noisy build dumps), NEVER skipping edge cases, dynamic/polymorphic callers, or real tests. Full `512k` context and full `read_file` ALWAYS remain 100% unlocked whenever genuinely needed.
- **Law 4 — Surgical Verify-Before-Diff & Verify-Before-Cite**: Before authoring a diff hunk, citing an exact `file:L<start>-L<end>` span, or asserting a missing-field/mixin/compile/runtime defect, ALWAYS verify exact source lines via `mcp_ace_read(mode="symbol"|"lines")` (or `rel:start-end@lines`) and run `mcp_ace_graph(action="verify", path=repo_root, target=report_path)` on critical audit reports.

## 1. AST-Snapped Batch Reads, Structural FTS5 Grep & Semantic Graph 2.5 (`mcp_ace_read`, `mcp_ace_grep`, `mcp_ace_graph`)
1. **Unambiguous `mcp_ace_read` Mode Precedence & AST-Boundary-Snapped Reads**:
   - **Mode & `@lines` Escape Rule**:
     - Explicit `@lines` suffix (`rel/File.java:10-80@lines`) ALWAYS returns raw numbered lines with enclosing breadcrumbs, even when `mode="contract"` is passed.
     - When `mode` is **omitted**: bare `rel` -> `contract`, `rel:10-80` -> `lines`, `rel::Sym` -> `symbol` (full mixed-DSL batching).
     - When `mode="contract"` (or `"outline"`) is **explicitly passed**: `rel:start-end` (without `@lines`) renders a compact **line-scoped AST contract** (file header + overlapping types/methods/functions with guards & constants), avoiding accidental raw-line dumps.
   - **AST-Boundary-Snapped Truncation & Guard Enrichment**: Budget-capped `lines` reads (both single-file and batch) snap cleanly to method/function boundaries and emit a compact `[remaining symbols: fnA(Ls-Le), ...]` trailer (with `[mid-symbol: ...]` tagging for giant single methods and `<=220 B` batch breadcrumb headers). Contract cards surface deterministic short-circuit guards, literal/runtime flag constants, per-symbol SHA-256 hashes, full nested-class/method breadcrumbs across 15 languages, warm-only `[callers(N): ...]` footers on `mode="symbol"`, and passive `[ACE invariant: ...]` annotations verified via per-symbol SHA-256.
2. **Watcher-Driven `O(k)` Structural FTS5 Grep (`mcp_ace_grep`)**:
   - Single unified SQLite WAL FTS5 trigram index (`fts_<repo_id>.db`, zero duplicate batch DBs) accelerated by a native Win32 `ReadDirectoryChangesW` watcher (`<5 ms` warm queries, `<3 ms` `O(k)` dirty-path delta sync on single-file edits, instant external NTFS invalidation, source-tree-aware `src/.../target/` filtering).
   - **Structural Query Filters** (inside `query` or every entry of `queries=[...]`, zero extra parameters):
     - `def:<term>` — declaration lines only (functions, methods, classes, types, macros, constants).
     - `call:<term>` — call sites & `::` method references only (excludes declarations and comments).
     - `comment:<term>` — comment matches only (ranked tier `#0`).
     - `code:<term>` — active non-comment code only (excludes comments and prose docs).
     - `path:<glob>` / `ext:<ext>` — per-query path/extension scoping (e.g. `path:src/render/* ext:java call:drawFrame`).
   - Top-level regex alternation (`a|b|c`) pushes down to SQLite FTS5 `OR` (`MATCH '"a" OR "b" OR "c"'`) instead of full-table scans, ranked via `bm25(files_fts, 2.0, 1.0)` + structural-tier file-diversity round-robin with `[Class.method(Ls-Le)]` tags, `[comment]` tags, and inline omitted-files rollups.
3. **Semantic Graph 2.5, Polyglot Oracle 2.0 & Verifier 2.5 (`mcp_ace_graph`)**:
   - `action="dossier"` (`depth=1..3`) / `action="impact"`: Resolves fully-qualified static calls, Java `::` references, `OVERRIDES` + polymorphic callers, selective AST `READS_FIELD`/`WRITES_FIELD` state mutations (`field_access` in `dossier`/`query`/`bundle`), TS/JS barrel `REEXPORTS`, Rust `mod`/`use`/`impl`, Go receivers/interfaces, C/C++ `#include` DAG, plus stdlib fallback.
   - `action="path"`: Bidirectional shortest call-path (`target="SrcSym->DstSym"`, `depth=1..8`, or `bundle` `op="path"`) traversing `CALLS`/`OVERRIDES`/`MIXIN_TARGETS`/`WRITES_FIELD`/`READS_FIELD`.
   - `action="manifest"`: Watcher-cached generic monorepo manifest (`*.mixins.json`, AST `IMixinConfigPlugin` property/rule extraction, per-mixin exact `@Shadow`/`@Overwrite`/`@Inject`/`@Redirect`/`@Override` hook counts, standalone tools/validators, generic shader `#include` DAG, polyglot workspaces & test inventory); seeds Repo World Model 2.0.
   - `action="ext_type"`: Hardened multi-ecosystem External-Type Oracle 2.0 — pure-Python `JVMS §4` `.class`/`.jar`/`.jmod` (annotations, `Record`, `InnerClasses`), Python `.whl`/`.pyi`/`.py` (`ast.parse`, zero execution), and TypeScript `.d.ts` (`py:`, `ts:`, `jvm:` prefixes or auto-detected).
   - `action="bundle"`: Combine up to 24 declarative AST/graph (`dossier`/`impact`/`path`/`field_access`)/read/grep ops in ONE `<=9,200 B` inline pass (`0` `@h:xx` spills).
   - `action="verify"`: Polyglot 15-language report verifier (`path=repo_root, target=report_path`) catching OOB/missing lines, `{a,b,c}` brace-glob & `.ext1/.ext2` shorthand paths, prose comment-only symbol cites, inverted `@Shadow` & Mixin hook count contradictions, `@Override`-vs-`@Overwrite` mismatches, and inner-class/sibling span errors.

## 2. Polyglot Atomic `patch_verify`, Dry-Run & Context-Window `diagnose` (`mcp_ace_exec`)
- **Atomic Multi-Hunk `action="patch_verify"`**:
  - Pass `cmd="dry_run"` for a zero-write unified diff preview + instant Tier-1 syntax/AST validation before touching disk.
  - Real `patch_verify(edits=[...], cmd=...)` applies multi-file edits atomically (inside incremental CoW shadow overlays when `branch_id` is active), runs offline Tier-1 syntax/Tree-sitter `auto_check` when `cmd` is omitted, creates automatic SHA-256 pre-destructive checkpoints when Admin Mode is active on multi-file or manifest edits, enforces strict positive verifier allowlists & build-manifest tamper protection inside branch jails, strips host secrets from subprocess env, and guarantees atomic rollback on failure.
- **Context-Window `action="diagnose"`**: Runs build/test verification and attaches multi-language structured error diagnostics with exact enclosing AST symbol bodies inside `<=9,200 B`.
- **Disjoint Log Slicing (`action="run"` / `action="slice"` / `action="grep"`)**: Full stdout+stderr saved under `run_id`; `slice` prefixes lines with `stdout#<n> | <text>` (disjoint from source `L<n>`).
- Read-only subagents (`EnableWriteTools=false`, `research`, `browser`) and `readonly` branches are denied `mcp_ace_exec` (enforced by QuotaGuard).

## 3. Bounded 4-Worker Warm Sandboxed Python VM (`mcp_ace_vm`)
- `mcp_ace_vm(mode="query", path="...", code="...")`: Win32 Job-Object-jailed guest API (`G`, `S`, `P`, `C`, `H`) backed by a bounded 4-worker warm pool (`BoundedSemaphore(4)`, `192 MiB` worker recycle, `180 s` idle TTL reaper, clean `shutdown_all`) and hot repo caches. Pre-injects sealed stdlib helpers (`collections`, `re`, `json`, `math`, `itertools`, `functools`); provides `G.path(src, dst)`, `G.field_access(target)`, `G.callees(target, depth=2)`, `G.mixin_map()`, `G.guards()`, `G.overrides()`, `G.contracts()`, `G.includes()`, `S.ast_slice(path, start, end)`, `S.diff(path, ref)`, and `S.read_raw()`.
- `mcp_ace_vm(mode="patch", branch_id="br_...", path="...", code="...")`: Active `cow`/`git_worktree` branches only; QuotaGuard pins `branch_id` strictly in ALL modes.

## 4. Pure-Python 3-Way CoW Branch-and-Merge Isolation (`mcp_ace_branch` + `ace_branch_runner.py`)
- Stay inline in Root for 1–3 file edits when Root `<90k`. Launch an isolated branch via `run_workflow(ScriptPath="<USERPROFILE>\\.gemini\\config\\scripts\\ace_branch_runner.py", Args={"mode": "implement|investigate|compete", "repo_root": "...", "goal": "...", "verify_cmd": "...", "target_files": [...]})` for heavy compile/debug loops, Root `>=140k`, or parallel tracks.
- **Pure-Python 3-Way Merge + Gate 1.5 AST Validation**: `mcp_ace_branch(action="verify", branch_id="br_...", verify_cmd="...", auto_merge=True)` or `action="merge"` (`dry_run=True`, `conflict_mode="fail"|"markers"`) executes pure-Python line-level 3-way merge (`<1 ms/file`, auto-merging non-overlapping parallel edits and reporting structured conflict hunks on overlap), runs Gate 1.5 pre-merge AST syntax checks across supported languages, auto-checkpoints before merge when Admin Mode is active, integrates with `mcp_ace_ultracode(action="merge_wave")`, and performs atomic write/rollback with immediate watcher & cache invalidation.

## 5. Repo World Model 2.0, PCSC v2.3 SHA-256 & Adaptive QuotaGuard WAL v12
- **Task-Scoped Repo World Model 2.0 (`mcp_ace_memory`)**:
  - `memory(action="brief", scope="repo[:<path>]", query="...")` validates `(git_head, repo_fp)` via watcher in `<5 ms` (`0` false `[WORLD_DRIFT]`), ranks hubs/modules/tests/recipes/invariants for the active task query, re-verifies every returned invariant's per-symbol **SHA-256** hash, and returns a crisp inline brief strictly `<=2,500 B` (`0` `@h:xx` spills).
  - Persist verified architectural invariants via `action="put", scope="repo", files=["rel/path.py::SymbolName"]`; they store per-symbol `body_sha256` and surface passively inline during future `mcp_ace_read` calls.
- **Universal Co-Batching (`write_file` + `send_message`)**: When delivering a final report artifact as a subagent, emit `write_file` and `send_message` in the SAME final turn to avoid a wasted closing turn at peak context.
- **Zero-Spill PCSC v2.3 SHA-256 Handoffs (`action="pack_handoff"` / `action="brief"`)**:
  - `pack_handoff` promotes seen files to guard-enriched, prefix-factored symbol cards with per-symbol `body_sha256` anchors (backward-compatible with v2.1/v2.2 capsules), appends co-budgeted `## Admin Mode State` and `## UltraCode Mission State` continuity anchors (`<= 450 B` standalone, `<= 400 B` each when both active), writes the full capsule atomically to `<artifacts_dir>/ACE_HANDOFF_<id>.md`, and returns a strict `<=8,400 B` inline capsule (`0` spills).
  - `memory(action="brief", scope="HO2-...")` enforces strict `<=9,200 B` with `allow_spill=False` (`0` `@h:xx` spills).
- **Adaptive QuotaGuard WAL v12 & Native Tier-0 Diagnostics**:
  - Native C++20 `quota_guard_fast.exe` (strictly 3 OS DLLs, `0` PDB leaks) delivers 3-tier `O(delta)` transcript reading, 1-in-16 PID WAL checkpoint election, Tier-0 zero-spawn inline syntax validators (`.json`, `.toml`, `.xml`/`.svg`, `.yaml`/`.yml`), semantic anti-thrash advisories (`A -> B -> A` edit SHA-256 oscillation, hot-file churn, repeat errors), `est_turns_to_200k` predictive telemetry, offline Tree-sitter AST checks across 14+ languages, and zero-overhead non-admin/non-UltraCode fast-exit (`0` tokens when clean, `512k` unlocked).
  - Run `antilimity doctor` (`agy_quota_audit.py --doctor [--deep] [--json]`, `--mode`, `--ultracode on|off|status`, `--gc-cache [--dry-run]`, `--tools`, `--compare`), `admin.bat`, or `ultracode.bat` for mode/overlay toggling, 17-point health (12 standard + 5 deep checks incl. `#12 ultracode_health`), WAL v12 diagnostics, and cache GC, or `python <USERPROFILE>\.gemini\config\scripts\ace_pcsc.py extract <cid> --repo <path>` for zero-token out-of-band handoff recovery.
- **Lazy Multimodal Sheets (`mcp_ace_media`)**: Use `video_sheet` (`>8 MB` videos), `folder_sheet` (screenshot folders), and `crop` (fine detail) on demand.

## 6. Admin Mode Autonomous Workspace Governance (`/admin`, `mcp_ace_admin`, Unified MCP App UI)
- **Zero Eager Bloat & Native MCP App UI (`ui://antilimity/admin-panel.html`)**:
  - `ace_mcp.py` keeps the 6 eager tools byte-identical (`3,294 B <= 3,316 B`) and exposes lazy `mcp_ace_admin` and `mcp_ace_ultracode` (`aux_pane` + `global` sidebar entrypoints) plus hidden app-only `admin_ui_action` (`_meta.ui.visibility: ["app"]`, protected by per-process `_UI_NONCE`) for direct user clicks in the unified native dark/light MCP App UI panel.
  - Supports standalone `--admin-only` mode (via the official `antilimity` Antigravity plugin bundle) exposing strictly `["admin", "ultracode", "admin_ui_action"]` (`0` eager tools).
- **5-Tier Overlay & Fail-Closed `SEC-11A..11E` Boundaries**:
  - Modes: `request_review`, `default`, `auto`, `turbo`, and `admin` (all 4 non-admin modes short-circuit with `0` extra queries/spawns/context).
  - In `admin` mode, `quota_guard_fast.exe` and `ace_admin.py` enforce immutable `forbid_os_elevation=true` (`SEC-11A`), locked `authorized_roots` containment (`SEC-11B`), immutable protected host paths (`SEC-11C`), external `git push` consent and pre-destructive checkpoint gating (`SEC-11D`), and model anti-self-elevation `force_ask` (`SEC-11E`), while auto-approving clean in-workspace engineering steps (`auto_approve`, always honoring host `Deny > Ask > Allow`).
- **Checkpoints, Decision Ledger & Bounded `Stop` Gate**:
  - Use `/admin` or `mcp_ace_admin(action="status"|"checkpoint"|"rollback"|"decide"|"recover"|"audit"|"ui")` to manage SHA-256 / CoW checkpoints, log reversible architectural decisions, and roll back atomically.
  - `PreInvocation` injects `<=600 B` delta-only Admin state (`<=720 B` fused with UltraCode; `0 B` when unchanged), and the bounded `Stop` hook prevents routine confirmation pauses or unverified edits while strictly honoring `USER_CANCELED`, `[ADMIN_BLOCKED: ...]`, subagents/swarm workers, and `max_auto_nudges_per_turn`.

## 7. UltraCode Adaptive Intelligence & Multi-Agent Orchestration (`/ultracode`, `mcp_ace_ultracode`, `SEC-12`)
- **Orthogonal Control Surface & Zero Idle Overhead**:
  - Default `ultracode.enabled = false` (`0 B` PreInvocation injection, `0` classifier runs, `0` `ultracode_*` SQLite I/O). Toggled independently beneath `Admin` in the unified `Admin & UltraCode` panel (shifting the active mode row and header pill into server-confirmed purple across all 5 Local Permissions tiers) or via `ultracode.bat on|off`.
- **Deterministic `T0–T3` Complexity Routing & Grounded `context_pack`**:
  - Pure integer C++20/Python parity classifier routes tasks across `T0` Direct (`0 B` zero-ceremony invariant), `T1` Focused, `T2` Deep, and `T3` Swarm (parallelizability-gated with asymmetric `-10 pt / dwell >= 2` hysteresis).
  - `mcp_ace_ultracode(action="context_pack")` synthesizes Mission Anchor, topology/verify cmd, warm AST graph dossier/impact/path, FTS5 hits, verified SHA-256 invariants, and `next_reads` into a single `<=8,400 B` zero-spill pack.
- **Mission Anchor, Disjoint Workstreams (`SEC-12C`), Anti-Thrash & Blind-Spot Audit**:
  - `action="mission"` anchors original goals, acceptance criteria, and non-negotiables across `PCSC v2.3` and `%TEMP%`-wipe rehydration.
  - `action="plan_workstreams"` rejects DAG cycles and extensional/symbolic write-glob overlaps (`CONFLICT_OVERLAP`), activates runtime `SEC-12C` file-ownership locks via `claim_workstream`, preserves `Model: "inherit"` for writers/architects/debuggers/verifiers/critics, and merges waves via `merge_wave` (Gate 1.5 + 3-way CoW merge).
  - Zero-spawn `PostToolUse` edit SHA-256 tracking catches `A -> B -> A` oscillation and hot-file churn, emitting `[ULTRACODE PIVOT]` (`<=420 B`) paired with `action="hypothesis"` refutation/competing hypotheses.
  - Root-only bounded Blind-Spot Audit (`action="review"`, `<=1` standalone / `<=2` combined with Admin) verifies callers and criteria on substantial `T2`/`T3` changes while `SEC-12A/12B` guarantees immutable `never_elevate_permissions = true`.
