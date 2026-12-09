---
name: ace-context-engine
description: >-
  AntiLimity v0.1.0 (ACE v8.0 + QuotaGuard v8.0) playbook for batch contract/symbol reads
  (mcp_ace_read root/items/contract), batch multi-query grep (mcp_ace_grep root/queries),
  semantic AST graph & manifest/ext_type/verify/bundle (mcp_ace_graph), atomic patch_verify &
  inline-symbol diagnose (mcp_ace_exec), self-healing sandboxed Python VM (mcp_ace_vm),
  PCSC v2 handoffs + predictive pre-cliff telemetry, Branch-and-Merge isolation (ace_branch_runner.py),
  and universal write_file + send_message co-batching with full reasoning capability preserved.
---

# AntiLimity v0.1.0 — ACE v8.0 + QuotaGuard v8.0 Playbook

## 0. The Four APEX Laws (Full Reasoning Depth, Zero Quality Compromise)
- **Law 1 — Batch & Declarative First, VM Escape Hatch Second**: Use `mcp_ace_read(root=..., items=[...], mode="contract"|"symbol"|"lines")`, `mcp_ace_grep(root=..., queries=[...])`, and `mcp_ace_graph(action="bundle"|"manifest"|"ext_type"|"dossier"|"impact"|"verify")` for 90%+ of exploration in 1–2 turns instead of dozens of single-file calls. Escalate to `mcp_ace_vm` ONLY for stateful multi-hop AST filtering, cross-file invariants, or complex multi-hunk branch patches.
- **Law 2 — Hard `<=9,600 B` Inline Cap + Zero Spill Spirals**: Every ACE tool budgets inline output strictly under `9,600` UTF-8 bytes so the host never silently middle-truncates responses or floods the KV cache. When large command logs spill to `@h:xx` or `run_id`, inspect exact slices (`stdout#<n> | ...`) on demand.
- **Law 3 — Anti-Satisficing Verification**: Context savings exist strictly to eliminate *waste* (repeated repo paths, noisy build dumps, redundant re-reads), NEVER to skip reading an edge case, checking dynamic callers, or running real tests. Full `512k` context and full `read_file` ALWAYS remain 100% unlocked whenever genuinely needed.
- **Law 4 — Surgical Verify-Before-Diff & Verify-Before-Cite**: Before authoring a diff hunk, citing an exact `file:L<start>-L<end>` span, or asserting a missing-field/mixin/compile/runtime defect, ALWAYS verify exact source lines via `mcp_ace_read(mode="symbol"|"lines")` (with automatic enclosing-symbol breadcrumbs) and run `mcp_ace_graph(action="verify", path=repo_root, target=report_path)` on critical audit reports.

## 1. Batch Exploration, Rich Contract Cards & Semantic Graph (`mcp_ace_read`, `mcp_ace_grep`, `mcp_ace_graph`)
1. **Batch Read & Rich Typed Contract Cards (`mcp_ace_read`)**:
   - Pass `root="<repo_or_dir>"` + `items=["rel/A.java@contract", "rel/B.java::methodName", "rel/C.java:40-120"]` (`items` is `string[]`, also accepts `:contract` and `#Symbol`).
   - `mode="contract"` emits full typed signatures, `public/private/protected/static/final/volatile` modifiers, ALL fields & annotations, `@Mixin/@Inject/@Redirect/@Overwrite/@Shadow/@At` spans, `<clinit>` hazards, and `[MIXIN:REGISTERED/UNREGISTERED]` status.
   - `mode="lines"` prepends an enclosing-symbol breadcrumb (`// [file: ... (total N lines) | enclosing: Class.method(Lstart-Lend)]`) and explicit `[CLAMPED]` markers.
2. **Batch Multi-Query Search (`mcp_ace_grep`)**:
   - Pass `root="<repo>"` + `queries=["symA", "symB", "patternC"]` to search multiple symbols/patterns in ONE turn with enclosing-symbol tags and adaptive `<=9,200 B` budgeting.
3. **Semantic Graph, Manifests, External Types & Verifier (`mcp_ace_graph`)**:
   - `action="manifest"`: AST-exact cross-ecosystem manifest & transitive GLSL `#include` DAG (`*.mixins.json`, `MixinPlugin.java`, `build.gradle`, `mods.toml`, `package.json`, `Cargo.toml`, `CMakeLists.txt`, `pyproject.toml`, shader families, test inventory).
   - `action="ext_type"`: Pure-Python `JVMS §4` `.class`/`.jar`/`.jmod` External-Type Oracle (instant SQLite-cached JDK/JAR bytecode signatures, zero `javap`).
   - `action="bundle"`: Combine up to 24 declarative AST/graph/read/grep ops in ONE `<=9,200 B` inline pass (`0%` `@h:xx` spill spirals).
   - `action="dossier"` / `action="impact"`: Single-symbol deep inspection (note `resolution_mode=static_ast_only` — confirm dynamic/reflection callers via `mcp_ace_grep`) and blast-radius tracing.
   - `action="verify"`: Deterministic on-demand citation/line-bound/mixin/shadow-count verifier (`path=repo_root, target=report_path`, zero false positives on EN/RU docs).

## 2. Atomic Patch-and-Verify & Inline-Symbol Diagnosis (`mcp_ace_exec`)
- **Atomic Multi-Hunk `action="patch_verify"`**: Apply multi-file edits (`edits=[...]`) and immediately verify via `cmd` (or auto syntax-check when `cmd` omitted), with automatic CoW branch-jail staging, strict positive executable allowlist (`python -m {unittest,pytest,py_compile}`, `javac -proc:none`, `cargo {check,test}`, `go test`, `npm test`), and guaranteed atomic rollback on apply/syntax/timeout failure.
- **Inline-Symbol `action="diagnose"`**: Runs build/test verification and automatically appends the exact enclosing AST symbol body for failing `file:line` stacktrace/compiler diagnostics inside `<=9,200 B`.
- **Disjoint Log Slicing (`action="run"` / `action="slice"` / `action="grep"`)**: Full stdout+stderr saved under `run_id`; `slice` prefixes lines with `stdout#<n> | <text>` (disjoint from source `L<n>`).
- Read-only subagents (`EnableWriteTools=false`, `research`, `browser`) and `readonly` branches are denied `mcp_ace_exec` (enforced by QuotaGuard).

## 3. Self-Healing Sandboxed Python VM (`mcp_ace_vm`)
- `mcp_ace_vm(mode="query", path="...", code="...")`: Win32 Job-Object-jailed guest API (`G`, `S`, `P`, `C`, `H`) including `G.mixin_audit()`, `G.files()`, `G.contracts()`, `G.includes()`, `G.count(..., regex=...)` (CoW overlay, junction-proof, timeout-isolated ReDoS protection). On any forbidden import/builtin, prints the full self-healing `G/S/P/C/H` API Card.
- `mcp_ace_vm(mode="patch", branch_id="br_...", path="...", code="...")`: Active `cow`/`git_worktree` branches only; QuotaGuard pins `branch_id` strictly in ALL modes.

## 4. Branch-and-Merge Isolation (`ace_branch_runner.py` + `mcp_ace_branch`)
- Stay inline in Root for 1–3 file edits when Root `<90k`. Launch an isolated branch via `run_workflow(ScriptPath="<USERPROFILE>\\.gemini\\config\\scripts\\ace_branch_runner.py", Args={"mode": "implement|investigate|compete", "repo_root": "...", "goal": "...", "verify_cmd": "...", "target_files": [...]})` for heavy compile/debug loops, Root `>=140k`, or parallel tracks.
- Git repos use detached `git worktree`; non-Git repos use zero-bloat CoW staging with 3-way merge & 6-gate `merge_branch` audit.

## 5. Persistent Memory, PCSC v2 Handoffs & QuotaGuard v8.0 Telemetry
- **Repo & Tree Memory (`mcp_ace_memory`)**: Store symbol-anchored repo invariants (`scope="repo"`, `files=["rel/path.py::SymbolName"]`) and share verified subagent findings via tree memory (`action="brief"` / `action="put"`).
- **Universal Co-Batching (`write_file` + `send_message`)**: When delivering a final report artifact as a subagent, emit `write_file` and `send_message` in the SAME final turn (avoiding a wasted extra closing turn at peak context).
- **PCSC v2 Handoff (`action="pack_handoff"`)**: Promotes ALL seen files (`lines`/`symbol`/`contract`/`read_file`) to exact enclosing-symbol `[Lstart-Lend]` + `body_sha1` cards, writes the full capsule atomically to `<artifacts_dir>/ACE_HANDOFF_<id>.md`, and returns a strict `<=9,400 B` inline summary + pointer.
- **Velocity-Aware Predictive Pre-Cliff & Detached Async Edit Diagnostics (QuotaGuard v8.0)**:
  - Native C++20 `quota_guard_fast.exe` handles hot `PreToolUse`, `PreInvocation` (`transcript_full.jsonl` 1 MiB tail + rolling velocity predictive L1/L2 advisories, `512k` unlocked, post-`CHECKPOINT` compaction reset), and detached async `PostToolUse(edit_file)` syntax checking (surfacing ONLY non-empty syntax errors via `PreInvocation.injectSteps`, `0` tokens when clean).
  - Out-of-band zero-token recovery: `python <USERPROFILE>\.gemini\config\scripts\ace_pcsc.py extract <cid> --repo <path>`.
- **Lazy Multimodal Sheets (`mcp_ace_media`)**: Use `video_sheet` (`>8 MB` videos), `folder_sheet` (screenshot folders), and `crop` (fine detail) on demand.
