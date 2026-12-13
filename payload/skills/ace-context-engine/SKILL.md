---
name: ace-context-engine
description: >-
  AntiLimity v0.1.1 (ACE + QuotaGuard) playbook for guard-enriched 15-language batch contract/symbol
  reads with @lines escape (mcp_ace_read), unified source-aware FTS5 batch grep (mcp_ace_grep),
  zero-blindspot semantic AST graph & manifest/ext_type/verify/bundle (mcp_ace_graph), polyglot
  atomic patch_verify/dry_run & context-window diagnose (mcp_ace_exec), warm sandboxed Python VM
  (mcp_ace_vm), zero-spill PCSC handoffs + validated repo world snapshots (mcp_ace_memory),
  unified branch verify/auto_merge (mcp_ace_branch + ace_branch_runner.py), and universal
  write_file + send_message co-batching with 100% full reasoning intelligence preserved.
---

# AntiLimity v0.1.1 — ACE & QuotaGuard Playbook

## 0. Four Core Operating Laws (100% Full Intelligence, Zero Quality Compromise)
- **Law 1 — Batch & Declarative First, VM Escape Hatch Second**: Use `mcp_ace_read(root=..., items=[...], mode="contract"|"symbol"|"lines")`, `mcp_ace_grep(root=..., queries=[...])`, and `mcp_ace_graph(action="bundle"|"manifest"|"ext_type"|"dossier"|"impact"|"verify")` for 90%+ of exploration in 1–2 turns instead of dozens of single-file calls. Escalate to `mcp_ace_vm` ONLY for stateful multi-hop AST filtering, cross-file invariants, or complex multi-hunk branch patches.
- **Law 2 — Hard `<=9,600 B` Inline Cap & Zero Spill Spirals**: Every ACE tool budgets inline output strictly under `9,600` UTF-8 bytes (`memory(action="brief")` strictly `<=9,200 B` with `0` `@h:xx` spills; `pack_handoff` inline `<=8,400 B`) so the host never silently middle-truncates responses or bloats the KV cache. Large command logs save under `run_id` (`stdout#<n> | ...`) for on-demand slicing.
- **Law 3 — Anti-Satisficing Verification**: Context savings eliminate *structural waste* (repeating headers, truncated import slices, cold re-exploration, noisy build dumps), NEVER skipping edge cases, dynamic/polymorphic callers, or real tests. Full `512k` context and full `read_file` ALWAYS remain 100% unlocked whenever genuinely needed.
- **Law 4 — Surgical Verify-Before-Diff & Verify-Before-Cite**: Before authoring a diff hunk, citing an exact `file:L<start>-L<end>` span, or asserting a missing-field/mixin/compile/runtime defect, ALWAYS verify exact source lines via `mcp_ace_read(mode="symbol"|"lines")` (or `rel:start-end@lines`) and run `mcp_ace_graph(action="verify", path=repo_root, target=report_path)` on critical audit reports.

## 1. Guard-Enriched Batch Reads, Unified FTS5 Grep & Semantic Graph (`mcp_ace_read`, `mcp_ace_grep`, `mcp_ace_graph`)
1. **Unambiguous `mcp_ace_read` Mode Precedence & Guard-Enriched 15-Language Contracts**:
   - **Mode & `@lines` Escape Rule**:
     - Explicit `@lines` suffix (`rel/File.java:10-80@lines`) ALWAYS returns raw numbered lines with enclosing breadcrumbs, even when `mode="contract"` is passed.
     - When `mode` is **omitted**: bare `rel` -> `contract`, `rel:10-80` -> `lines`, `rel::Sym` -> `symbol` (full mixed-DSL batching).
     - When `mode="contract"` (or `"outline"`) is **explicitly passed**: `rel:start-end` (without `@lines`) renders a compact **line-scoped AST contract** (file header + overlapping types/methods/functions with guards & constants), avoiding accidental raw-line dumps.
   - **Guard & Constant Enrichment**: Contract cards surface deterministic short-circuit guards (`[guards: L56:!config.has("vertex")->cont]`), literal & runtime flag constants (`ENABLE_VALIDATION_LAYERS = false`, `sysprop("...")`, `env("...")`), full enclosing nested-class/method breadcrumbs (`Outer.Inner.method(L175-L184) inside class Inner(L173-L185)`), and structured contracts across all 15 languages (Java, Python, C/C++, TS/JS/TSX, Rust, Go, C#, Kotlin, Lua, GLSL).
   - **Smart Overflow & Passive Context**: Over-tight `lines` slices auto-downgrade cleanly to guard-enriched contracts instead of dumping raw imports; `mode="symbol"` appends a compact warm-only `[callers(N): FileA:L10, ...]` footer when the AST graph is already warm; anchored repo invariants surface passively inline as `[ACE invariant: ...]` with zero extra turns.
2. **Unified Source-Aware Multi-Query Grep (`mcp_ace_grep`)**:
   - Single unified SQLite FTS5 trigram index (`fts_<repo_id>.db`) with file-level `os.scandir` fingerprint validation (instant detection of external in-place edits, zero blind burst windows) and source-tree-aware filtering (preserves `src/.../target/` packages).
   - Pass `root="<repo>"` + `queries=["symA", "symB", "patternC"]` for relevance-aware, non-alphabetical file-diversity hit budgeting with live `[Class.method(Ls-Le)]` enclosing tags, `[comment]` tags, and an inline omitted-files rollup (`[+N hits in M more files: FileA(1), ...]`) so late-alphabet callers are never starved behind comments or high-density files.
3. **Zero-Blindspot Semantic Graph, Polyglot Manifests & Verifier (`mcp_ace_graph`)**:
   - `action="dossier"` / `action="impact"`: Resolves fully-qualified static calls (`pkg.Type.method`), Java `::` method references, method-level `OVERRIDES` + polymorphic callers, TS/JS barrel `REEXPORTS` & `tsconfig.json` `paths`, Rust `mod`/`use`/`impl Trait for Type`, Go package-sibling receivers & interfaces, C/C++ `#include` DAG, plus high-recall stdlib Python `ast`/lexical fallback when Tree-sitter wheels are absent. (Confirm reflection/dynamic callers via `mcp_ace_grep`.)
   - `action="manifest"`: Fast file-level-validated cross-ecosystem monorepo manifest (`*.mixins.json`, `Mixin Target -> Mixin`, `DevFlags`, `build.gradle(.kts)`, `pom.xml`, `package.json`, `tsconfig.json`, `Cargo.toml`, `go.mod`, `*.csproj`/`*.sln`, `CMakeLists.txt`, `Makefile`, `pyproject.toml`, transitive GLSL `#include` DAG, polyglot test inventory); automatically seeds `repo_world_snapshots`.
   - `action="ext_type"`: Pure-Python `JVMS §4` `.class`/`.jar`/`.jmod` External-Type Oracle with ephemeral handle-safe archive reads.
   - `action="bundle"`: Combine up to 24 declarative AST/graph/read/grep ops in ONE `<=9,200 B` inline pass (`0` `@h:xx` spills).
   - `action="verify"`: Polyglot 15-language report verifier (`path=repo_root, target=report_path`) catching OOB/missing lines, unregistered mixins, `INNER_CLASS_SPAN_FOR_METHOD`, `SYMBOL_RANGE_BLEEDS_SIBLING`, `WRONG_FILE_LINE_COUNT`, `COMMENT_ONLY_CITE`, and `AMBIGUOUS_BASENAME_CITE` with zero false positives across EN/RU docs.

## 2. Polyglot Atomic `patch_verify`, Dry-Run & Context-Window `diagnose` (`mcp_ace_exec`)
- **Atomic Multi-Hunk `action="patch_verify"`**:
  - Pass `cmd="dry_run"` for a zero-write unified diff preview + instant Tier-1 syntax/AST validation before touching disk.
  - Real `patch_verify(edits=[...], cmd=...)` applies multi-file edits atomically (inside incremental CoW shadow overlays when `branch_id` is active), runs offline Tier-1 syntax/Tree-sitter `auto_check` when `cmd` is omitted, enforces strict positive verifier allowlists (`python -m {unittest,pytest,py_compile}`, `javac -proc:none`, `cargo {check,test,clippy}`, `go {test,vet}`, system-PATH `tsc --noEmit`, `dotnet {test,build} --no-restore`, `npm test`), strips host secrets from subprocess env, and guarantees atomic rollback on failure.
- **Context-Window `action="diagnose"`**: Runs build/test verification and attaches multi-language structured error diagnostics (Rust `error[E####]` + `help:`/`note:`, Java `symbol:`/`location:`, `pytest` repo-local frames, MSVC/clang/gcc, Go, TS) with exact enclosing AST symbol bodies inside `<=9,200 B`.
- **Disjoint Log Slicing (`action="run"` / `action="slice"` / `action="grep"`)**: Full stdout+stderr saved under `run_id`; `slice` prefixes lines with `stdout#<n> | <text>` (disjoint from source `L<n>`).
- Read-only subagents (`EnableWriteTools=false`, `research`, `browser`) and `readonly` branches are denied `mcp_ace_exec` (enforced by QuotaGuard).

## 3. Warm Sandboxed Python VM (`mcp_ace_vm`)
- `mcp_ace_vm(mode="query", path="...", code="...")`: Win32 Job-Object-jailed guest API (`G`, `S`, `P`, `C`, `H`) backed by a background pre-warmed worker pool (`180 s` idle TTL reaper) and hot repo caches. Pre-injects sealed stdlib helpers (`collections` incl. `Counter`/`defaultdict`/`OrderedDict`/`deque`, `re`, `json`, `math`, `itertools`, `functools`); provides `S.read_raw()` / `ReadResult.raw` for unprefixed source text, plus `G.guards()`, `G.overrides()`, `G.mixin_audit()`, `G.files()`, `G.contracts()`, `G.includes()`, and `G.count(..., regex=...)`.
- `mcp_ace_vm(mode="patch", branch_id="br_...", path="...", code="...")`: Active `cow`/`git_worktree` branches only; QuotaGuard pins `branch_id` strictly in ALL modes.

## 4. Unified Branch-and-Merge Isolation (`mcp_ace_branch` + `ace_branch_runner.py`)
- Stay inline in Root for 1–3 file edits when Root `<90k`. Launch an isolated branch via `run_workflow(ScriptPath="<USERPROFILE>\\.gemini\\config\\scripts\\ace_branch_runner.py", Args={"mode": "implement|investigate|compete", "repo_root": "...", "goal": "...", "verify_cmd": "...", "target_files": [...]})` for heavy compile/debug loops, Root `>=140k`, or parallel tracks.
- **Single-Turn Verify + Auto-Merge**: Call `mcp_ace_branch(action="verify", branch_id="br_...", verify_cmd="...", auto_merge=True)` (or `action="merge"` with `verify_cmd="..."`) to run fail-closed verification inside the incremental CoW shadow overlay / detached `git worktree` and immediately execute the 6-gate atomic merge on pass — collapsing multi-turn CoW lifecycles into 1–2 turns.

## 5. Persistent Repo World Model, Zero-Spill PCSC & Adaptive QuotaGuard
- **Self-Validating Repo World Model (`mcp_ace_memory`)**:
  - `memory(action="brief", scope="repo")` validates `(git_head, repo_fp)` in pure Python (`<0.1 ms` HEAD + file-level fingerprint) and returns the cached `repo_world_snapshots` architectural summary alongside fresh symbol-anchored `repo_knowledge` invariants in ONE turn.
  - Persist verified architectural invariants via `action="put", scope="repo", files=["rel/path.py::SymbolName"]`; they surface passively during future `mcp_ace_read` calls.
- **Universal Co-Batching (`write_file` + `send_message`)**: When delivering a final report artifact as a subagent, emit `write_file` and `send_message` in the SAME final turn to avoid a wasted closing turn at peak context.
- **Zero-Spill PCSC Handoff (`action="pack_handoff"` / `action="brief"`)**:
  - `pack_handoff` promotes seen files to guard-enriched, prefix-factored symbol cards, writes the full capsule atomically to `<artifacts_dir>/ACE_HANDOFF_<id>.md`, and returns a strict `<=8,400 B` inline capsule.
  - `memory(action="brief", scope="HO2-...")` omits duplicate `seen_files` prose and enforces strict `<=9,200 B` with `allow_spill=False` (`0` `@h:xx` spills!).
- **Adaptive Predictive Quota & Multi-Language Async Edit Diagnostics (QuotaGuard)**:
  - Native C++20 `quota_guard_fast.exe` accelerates hot `PreToolUse` (`mcp_ace_*`, paginated `read_file`, `write_file`, `run_command`, `search_web`, `manage_task`, child->parent `send_message`), `PreInvocation` (EWMA velocity + acceleration predictive pre-cliff, direct L2 jump, tool-bloat attribution, `exploratory_streak`, post-`CHECKPOINT` reset, `512k` unlocked), and detached async `PostToolUse(edit_file|write_file)` diagnostics (in-process C++20 `.json` parser with `0` Python spawns + offline bundled Tree-sitter AST checks across 14+ languages, `0` tokens when clean).
  - Run `antilimity doctor` (`agy_quota_audit.py --doctor` / `--compare` / `--tools`) for instant 10-point health & session A/B telemetry, or `python <USERPROFILE>\.gemini\config\scripts\ace_pcsc.py extract <cid> --repo <path>` for zero-token out-of-band handoff recovery.
- **Lazy Multimodal Sheets (`mcp_ace_media`)**: Use `video_sheet` (`>8 MB` videos), `folder_sheet` (screenshot folders), and `crop` (fine detail) on demand.
