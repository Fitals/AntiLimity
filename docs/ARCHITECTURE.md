# AntiLimity Architecture (`v0.1.0` — ACE v8.0 + QuotaGuard v8.0)

AntiLimity (`v0.1.0`) is a 100% local context engine and hook runtime for Antigravity IDE composed of two tightly coordinated subsystems:

1. **ACE v8.0 (Antigravity Context Engine)** — a consolidated stdio MCP server (`ace_mcp.py` v8.0.0) backed by Tree-sitter contract extraction, an incremental AST semantic graph, a pure-Python stdlib `JVMS §4` bytecode oracle, a zero-false-positive deterministic report verifier, atomic patch-and-verify execution, Copy-on-Write (CoW) / Git-worktree branch isolation, a hardened sandboxed Python VM, and Proof-Carrying State Capsules (`PCSC v2`).
2. **QuotaGuard v8.0** — a portable static-CRT native C++20 hook dispatcher (`quota_guard_fast.exe`) paired with a fail-closed Python slow-path (`quota_guard.py`) that enforces loop breaking, branch path-jails, velocity-aware predictive pre-cliff telemetry, and detached asynchronous edit syntax diagnostics.

**Non-Negotiable Quality Invariant:** AntiLimity operates exclusively through Antigravity's official `~/.gemini/config/` hooks and MCP server protocol — zero IDE binary patching, zero external network calls, zero token-diet prompts, zero Chain-of-Thought throttling, zero context truncation, and zero silent model downgrades. Full reasoning depth and the full `512k` context window remain permanently unlocked.

---

## 1. System Topology

```mermaid
flowchart LR
    Host["Antigravity IDE Host\n(Official Hooks + MCP Stdio JSON-RPC)"]

    subgraph Hooks["QuotaGuard v8.0 Hook Layer (~14-30 ms C++20)"]
        QGCPP["quota_guard_fast.exe\n(C++20 Static-CRT /MT)\nPreToolUse / PreInvocation / PostToolUse"]
        QGPY["quota_guard.py\n(Fail-Closed Python Slow-Path)\nBranch Path-Jail + Complex Policy"]
        QSTATE["state.db (SQLite WAL)\nconv_state / tool_history /\ntext_reads / pending_edit_diags"]
        TRANS["transcript_full.jsonl\n(1 MiB Tail Read ->\nPredictive Pre-Cliff L1/L2)"]
        ASYNC["Detached Syntax Worker\n(py_compile / javac / cl / node)\n-> PreInvocation.injectSteps"]
    end

    subgraph MCP["ACE v8.0 MCP Server (ace_mcp.py v8.0.0)"]
        EAGER["6 Eager Tools = 3,319 B Wire Schema\nread | grep | graph | exec | memory | vm\nHard Cap: MAX_MCP_UTF8_BYTES = 9,600"]
        LAZY["2 Lazy Tools (0 B Turn-0 Overhead)\nbranch | media"]
    end

    subgraph Core["Semantic Core & Storage"]
        CONTRACTS["ace_contracts.py + ace_fts.py\nTyped Contract Cards + [comment] Grep"]
        GRAPH["ace_graph.py\nAST Graph + Cross-Ecosystem Manifest + Shader DAG"]
        ORACLE["ace_ext_oracle.py\nPure-Python JVMS §4 (.class/.jar/.jmod)"]
        VERIFY["ace_verify.py\nZero-FP On-Demand Report Verifier"]
        PCSC["ace_pcsc.py\nPCSC v2 (<=9,400 B Inline + Disk Capsule)"]
        VM["ace_vm.py + ace_branch.py\nJob-Object + PEP 578 VM | Atomic patch_verify | CoW"]
        POOL["BufferedAceStatePool (ace_common.py)\nSingle WAL Writer + Per-TLS PRAGMA data_version"]
        VENDOR["vendor_py312 (14 Tree-sitter Grammars)\nZero-Crash Stdlib Fallback (3.11/3.13/3.14)"]
    end

    Host <-->|"PreToolUse / PreInvocation / PostToolUse"| QGCPP
    QGCPP -->|"Fail-Closed DELEGATE_PY:*"| QGPY
    QGCPP <--> QSTATE
    QGPY <--> QSTATE
    TRANS -->|"1 MiB Tail"| QGCPP
    QGCPP -->|"CreateProcessW Detached"| ASYNC
    ASYNC -->|"Stale-Guarded UPDATE"| QSTATE

    Host <-->|"Stdio JSON-RPC (<=9,600 B)"| EAGER
    Host -.->|"On-Demand Load"| LAZY
    EAGER --> CONTRACTS
    EAGER --> GRAPH
    EAGER --> ORACLE
    EAGER --> VERIFY
    EAGER --> PCSC
    EAGER --> VM
    LAZY --> VM
    CONTRACTS --> VENDOR
    GRAPH --> VENDOR
    CONTRACTS --> POOL
    PCSC --> POOL
    VM --> POOL
```

---

## 2. The Four Empirical Quota Laws

AntiLimity's 2x–4x weighted quota reduction is not achieved by starving the model of reasoning tokens or truncating files. It is derived directly from forensic telemetry across **913 real Antigravity session databases (68,658 LLM calls)** scored under canonical weighted quota models:

- `W1 = mult * (in_tok + 0.10 * cache_read_tok + 5.0 * out_tok)`
- `W2 = mult * (in_tok + 0.25 * cache_read_tok + 6.0 * out_tok)`
- `mult = 2.0` whenever `prompt_tokens > 200,000` (the `200k` 2x pricing cliff), otherwise `1.0`.
- `out_tok == think_tok + vis_out_tok` (verified with zero residual across all sessions).

### Law 1 — Persistent `think_tok + vis_out_tok` Self-Echo Amplification

Across **18,700** non-compacted intra-tool-loop transitions (`prev_think >= 500`), **`99.02%`** retain **100% of the previous turn's `think_tok + vis_out_tok`** inside `prompt_tokens` on the very next turn (`delta_pt == prev_out + delta_tool` to the exact token). Even across non-compacted user-input boundaries, **`96.27%`** retain prior thinking tokens until server compaction (`CHECKPOINT`).

Therefore, an intermediate output token emitted on turn `b` of a `T`-turn loop does **not** cost only `m_b * c_out`. Its true effective multiplier is:

```text
c_out_eff(b) = m_b * c_out + m_(b+1) * 1.0 + c_cr * SUM_{k = b+2 .. T}(m_k)
```

- Below `200k` (`m = 1x`) with `+3` remaining turns, every intermediate output token costs **`6.3x W1` / `7.75x W2`** (rising to `7.5x–10.75x` over 15 turns).
- Above the `200k` cliff (`m = 2x`) with `+3` remaining turns, every intermediate output token costs **`12.6x W1` / `15.5x W2`**.
- Splitting a final `write_file` report and its `send_message` notification across two turns forces the next turn to re-ingest the entire written report as uncached input at peak context.

**Architectural Countermeasure:** Collapse 15–22 single-file navigation turns into 2–4 batched declarative turns (`read(items)`, `grep(queries)`, `graph(bundle|manifest)`) and co-batch final `write_file` + `send_message` in the same turn. Every token of final analytical reasoning is preserved intact; only repeated navigation chatter and redundant path-JSON self-echo disappear.

### Law 2 — Exact `2,048`-Token KV-Cache Block Stepback

Whenever an incremental turn adds fewer than `2,048` new tokens (`0 <= delta_pt < 2,048`), implicit KV-cache prefix matching steps back by **exactly one `2,049`-token block** (`cache_read_i = prev_pt - 2,049`), forcing `2,049` previously cached tokens to be re-billed as uncached input (`+1,844 W1` at `1x`, `+3,688 W1` at `2x`):

| Incremental `delta_pt` Band | Observed `-2,049` Stepback Rate |
| :--- | :---: |
| `0 – 511` tokens | `91.3%` (`3,793 / 4,153` turns) |
| `512 – 1,023` tokens | `80.8%` (`5,524 / 6,838` turns) |
| `1,024 – 1,535` tokens | `55.5%` (`3,361 / 6,056` turns) |
| `1,536 – 2,047` tokens | `42.6%` (`1,973 / 4,627` turns) |
| `2,048 – 2,559` tokens | `0.3%` (`11 / 4,163` turns) |
| `>= 2,560` tokens | `0.0%` (`16 / 38,797` turns) |

**Architectural Countermeasure:** Keep the conversation strictly **append-only** (never mutating earlier prompt prefixes, avoiding `+38%–116%` cache-bust penalties), pack exploration batches cleanly toward `<= 9,200 B` (`~2,500–3,000` tokens per turn), and eliminate tiny closing turns and serial micro-reads.

### Law 3 — The CodeAct Output-Inversion & Summarization-Hallucination Paradox

Controlled benchmarks proved two failure modes when agents replace declarative tools with ad-hoc Python exploration scripts:

1. **Output Inversion:** Authoring `1–2 KB` of custom Python for routine queries or small edits burns `5x–6x` `vis_out_tok` plus script-authoring `think_tok` multiplied by Law 1 — inverting total quota cost by up to **`2.27x`** on small multi-file edits compared to direct declarative tooling.
2. **Summarization Hallucination:** Relying solely on lossy printed summaries from custom scripts without AST-anchored line verification causes out-of-bounds line citations and fabricated symbol names.

**Architectural Countermeasure:** Declarative batch tools (`read`, `grep`, `graph`) handle `90%+` of exploration in ~100 tokens of structured JSON. The sandboxed Python VM (`vm`) is strictly an **escape hatch** reserved for stateful multi-hop cross-joins, invariant audits, or programmatic branch patches where declarative batching cannot express the query.

### Law 4 — Surgical Verify-Before-Diff & Verify-Before-Cite

Contract cards, declarative graph bundles, and `PCSC v2` handoff capsules eliminate `90–95%` of full-file exploration and redundant re-reads, **never** targeted verification. Blanket bans on reading target lines cause signature/visibility mismatches in unified diffs and comment-as-code false positives in technical audits.

**Architectural Countermeasure:** Keep full `read_file` and `512k` context unlocked, attach automatic enclosing-symbol breadcrumbs to every `read(mode="lines")` slice, mark comment-line matches with `[comment]` in `grep`, and provide an explicit zero-false-positive report verifier (`graph(action="verify")`).

---

## 3. Consolidated MCP Protocol (`ace_mcp.py` v8.0.0)

`ace_mcp.py` (`serverInfo: {"name": "ace", "version": "8.0.0"}`) partitions all capabilities into **6 eager tools** (loaded at Turn 0) and **2 lazy tools** (`0 B` Turn-0 overhead):

| Tool | Load Tier | Wire Schema Size | Primary Capabilities |
| :--- | :---: | :---: | :--- |
| `read` | Eager | `535 B` | Batch `items: string[]` (`rel@contract`, `rel::Symbol`, `rel:start-end`), Typed Contract Cards, Enclosing-Symbol Breadcrumbs, `@h:xx` handle reads, diffs |
| `grep` | Eager | `474 B` | Zero-staleness SQLite FTS5 trigram/regex search, multi-query `queries: string[]` under `root`, enclosing-symbol + `[comment]` tagging |
| `graph` | Eager | `624 B` | `dossier`, `impact`, `query`, adaptive `bundle`, cross-ecosystem `manifest`, `ext_type` bytecode oracle, on-demand `verify`, `map`, `status` |
| `exec` | Eager | `636 B` | `run`, inline-symbol `diagnose`, atomic `patch_verify(edits + cmd)`, disjoint `slice` (`stdout#<n> \|`), `grep`, `list` |
| `memory` | Eager | `661 B` | Repo-scoped symbol-anchored invariants, multi-agent tree memory (`put`/`get`/`search`/`brief`), `PCSC v2` `pack_handoff` & `verify` |
| `vm` | Eager | `382 B` | Self-healing Job-Object + PEP 578 sandboxed Python VM (`mode="query"\|"patch"`, `G`/`S`/`P`/`C`/`H` APIs) |
| **Total Eager** | **6 tools** | **`3,319 B`** | Exact compact JSON array incl. `_meta` (`3,079 B` excl. `_meta`; `-167 B` vs prior 7-tool generation) |
| `media` | Lazy | `424 B` (`0 B` eager) | High-density `video_sheet`, `folder_sheet`, and `crop` visual inspection |
| `branch` | Lazy | `534 B` (`0 B` eager) | Isolated `git worktree` / CoW branch lifecycle (`create`, `status`, `diff`, `verify`, `merge`, `revert`) |

### Hard `MAX_MCP_UTF8_BYTES = 9,600` Transport Cap & Adaptive `<= 9,200 B` Budgeting

Antigravity enforces a `10,240 B` ceiling on individual MCP tool outputs, silently middle-truncating anything larger. AntiLimity enforces two layered invariants:

1. **Strict Global Ceiling (`MAX_MCP_UTF8_BYTES = 9,600`):** Enforced across **every** MCP tool return path (including `memory`, `vm`, and the outer exception handler). Measured worst-case stress payload across all tools is `9,500 B <= 9,600 B` (`0` silent host truncations).
2. **Adaptive `<= 9,200 B` Inline Batch Budgeting (`0` `@h:xx` Spill Spirals):** Prior versions frequently spilled `11–23 KB` compound responses into `@h:xx` Virtual Context Handles, triggering 6–9 sequential paging turns. In v8.0, `read(items)`, `grep(queries)`, and `graph(bundle)` dynamically partition their `min(max_bytes, 9,200)` UTF-8 budget across small and large items (granting small items full fidelity and proportionally capping oversized items with explicit continuation ranges). Exploration batches therefore return **`0` `@h:xx` spills**, while `@h:xx` handles stored in `ace_state.db` remain available for lossless paging of genuinely huge build logs or stdout captures.

---

## 4. Semantic Engine Subsystems

### 4.1 Tree-sitter Typed Contract Cards & `[comment]` Grep Tagging (`ace_contracts.py`, `ace_fts.py`)

- **Typed Contract Cards (`read(mode="contract")`):** Extracts the complete structural API surface of a source file in a single compact card (`~3.2 ms` warm stdio RPC): package/namespace, inheritance (`extends`/`implements`), **every field** with full modifiers (`public`, `private`, `protected`, `static`, `final`, `volatile`, `abstract`, `synchronized`) and types, **every method** with parameter signatures and `[Lstart-Lend]` spans, all annotations (`@Mixin`, `@Inject`, `@Redirect`, `@Overwrite`, `@Shadow`, `@At`, etc.) with exact counts, static initializer (`<clinit>`) hazards, and `[MIXIN:REGISTERED/UNREGISTERED]` status.
- **Canonical `string[]` Batch DSL:** `items` accepts a flat Gemini-safe `string[]` relative to `root` (`path/File.java@contract`, `path/File.java::methodName`, `path/File.java:40-120`, plus `:contract` and `#Symbol` aliases), avoiding deeply nested object arrays that inflate tool-call `vis_out_tok`.
- **Enclosing-Symbol Breadcrumbs (`mode="lines"`):** Every ranged slice prepends a one-line header:
  ```text
  // [file: src/main/java/com/example/Renderer.java (total 412 lines) | enclosing: Renderer.renderFrame(L120-L198)]
  ```
  If the requested end line exceeds the file length, an explicit `[CLAMPED: requested L>N]` marker is emitted so agents never cite out-of-bounds line numbers.
- **`[comment]` Grep Tagging:** Both `ace_contracts.batch_grep` and `ace_fts.py` classify matched lines against comment spans and append `[comment]` alongside the enclosing symbol tag (`rel:L42 [Class.method] [comment]: ...`), preventing commented-out references or docblocks from being cited as active code paths.
- **Portable Tree-sitter Loader (`vendor_py312`):** `ace_common.load_portable_treesitter()` resolves grammars lazily in deterministic priority order (`vendor_py{XY}` -> `vendor_core_{py_tag} + vendor_abi3` -> `.venv_ace` -> system `site-packages`), verifies `tree_sitter >= 0.25` (`LANGUAGE_VERSION >= 14`, `QueryCursor`), and activates 14 bundled offline grammars on Python 3.12 (`python`, `java`, `c`, `cpp`, `c_sharp`, `rust`, `go`, `javascript`, `typescript`, `tsx`, `lua`, `glsl`, `json`, `kotlin`). On Python 3.11 / 3.13 / 3.14 without matching native wheels, all modules degrade cleanly with zero crashes to stdlib AST/outliner parsers.

### 4.2 AST Semantic Graph & Cross-Ecosystem Manifest (`ace_graph.py`, `ace_contracts.py`)

- **Source-Tree-Aware Directory Filtering:** Build directories (`target`, `build`, `dist`, `out`, `bin`, `obj`) are skipped **only outside `src/`**, ensuring packages such as `src/main/java/.../render/target/*` are never silently dropped from the AST graph or mixin scans.
- **Full Modifier Fidelity:** Symbol nodes retain visibility and storage modifiers alongside annotations, eliminating visibility blind spots during refactoring and review.
- **Cross-Ecosystem Manifest (`graph(action="manifest")`):** Generates a compact (`<= 4,500 B`) repository map covering mixin manifests (including nested `$` classes and mixin plugin rules), build descriptors (`build.gradle`, `mods.toml`, `package.json`, `Cargo.toml`, `CMakeLists.txt`, `pyproject.toml`), transitive GLSL `#include` / `#moj_import` DAGs, and test-suite inventories with AST hints. On an open-source 614-file Java/Forge-Mixin/Vulkan-GLSL benchmark codebase, `manifest` returns complete AST mixin & shader DAGs in `~252–388 ms` (`cache_hit=True`) with `100%` bit-for-bit parity in its pure-Python fallback mode.

### 4.3 Pure-Python Stdlib `JVMS §4` External-Type Oracle (`ace_ext_oracle.py`)

External library classes (JDK standard library, Vulkan/LWJGL bindings, JOML math types, Fastutil collections, Minecraft/Forge APIs) live outside repository source trees. Rather than spawning slow `javap` subprocesses or heavy Java LSP daemons, `ace_ext_oracle.py` parses binary `JVMS §4` `.class` files directly inside `.jar` and `.jmod` archives using only Python's standard library (`struct` + `zipfile`):

- Decodes constant pools, class/field/method access flags, and JVM type descriptors (`([Ljava/nio/ByteBuffer;I)V` -> `void (ByteBuffer[], int)`).
- Auto-discovers JDK `jmods` (`JAVA_HOME`, `PATH`, standard vendor install paths, `~/.gradle/jdks`, `~/.jdks`), project-local mapped JARs (`.gradle/loom-cache`, `build/jarjar`, `libs`), Gradle module caches (`~/.gradle/caches/modules-2/files-2.1`), and local Maven repositories (`~/.m2/repository`).
- Caches decoded signatures in per-repo SQLite (`ext_oracle_<repo_id>.db`), achieving **`~0.33 ms`** warm in-process lookup (`3.4–6.6 ms` end-to-end over stdio JSON-RPC).

### 4.4 Zero-FP Deterministic Report Verifier (`ace_verify.py`)

`ace_verify.py` validates technical audit reports strictly **on demand** via `mcp_ace_graph(action="verify", path=repo_root, target=report_path)` (it never hard-denies `write_file`).

- **Lazy Cited-Files-Only Lookup + Live Disk Check:** Parses cited paths from the Markdown first and fetches only cited contracts and manifest metadata from SQLite (`~10–155 ms` warm), while running a mandatory live `os.path.isfile()` check so deleted files can never pass through stale cache rows.
- **Zero-False-Positive Markdown Context Engine:** Masks CommonMark 3+/4+ backtick fences, `~~~` tilde fences, and 4-space indented code blocks; tracks hierarchical section headings (distinguishing `### Unregistered`, proposed new files, patch plans, and defect quotes from active claims); recognizes English and Russian qualifiers; disambiguates `GENERIC_BASENAMES` (`build.gradle`, `settings.gradle`, `pom.xml`, etc.); and scopes table-row checks strictly to relevant columns.
- **Seven Aligned Hard-Error Codes:** `MISSING_FILE`, `OOB_LINE`, `UNREGISTERED_MIXIN_AS_ACTIVE`, `NONEXISTENT_SYMBOL_AT_RANGE`, `SYMBOL_RANGE_DISJOINT` (methods-only alignment), `SHADOW_COUNT_CONTRADICTION`, and `MIXIN_ANNOTATION_LINE_WRONG`. Verified at **`0 / 10` false positives** on bilingual EN/RU technical documentation and **`0 / 5` false positives** on ACE documentation while preserving full true-positive recall.

### 4.5 Atomic Multi-Hunk `patch_verify`, Inline-Symbol `diagnose`, & CoW Branches (`ace_mcp.py`, `ace_vm.py`, `ace_branch.py`)

- **`exec(action="patch_verify")`:** Applies multi-file structured hunks atomically and runs verification in one turn:
  - Resolves all edits against `active_root = jail_root if branch_id else repo_root`. In an active CoW branch, unstaged target files are staged on demand from `repo_root` into `jail_root` without touching `repo_root`.
  - Preserves exact original UTF-8 BOM, mixed per-line `\r\n` vs `\n` line endings (splitting via regex `\r\n|\n`, never lossy `splitlines()`), and empty-string blanking vs explicit `delete: true`.
  - Writes via **atomic temp file + `os.replace`**, runs an allowlisted verification command (or automatic syntax check when `cmd` is omitted), and executes **guaranteed SHA-256 rollback** (including unlinking newly created files) inside `try / except (TimeoutExpired, OSError, Exception)` on any apply, syntax, test, timeout, or OS error.
- **`exec(action="diagnose")`:** Runs the build/test command once, parses failing `file:line` stacktrace or compiler diagnostics, and automatically appends the exact enclosing AST symbol body for each failure site within `<= 9,200 B`.
- **`exec(action="slice")`:** Prefixes captured command logs with `stdout#<n> | <text>`, syntactically disjoint from source line numbers `L<n>` to prevent log-line vs source-line confusion.
- **Branch-and-Merge Isolation (`ace_branch.py`, `ace_branch_runner.py`):** Git repositories isolate parallel tracks in detached `git worktree` checkouts; non-Git repositories use zero-bloat CoW staging directories under `%TEMP%\ace_branches\` with `.ace_tombstones.json` deletion tracking, 3-way merge, and a 6-gate `merge_branch` verification audit.

### 4.6 Self-Healing Sandboxed Python VM (`ace_vm.py`)

- **Isolation:** Runs guest code inside a warm CPython worker confined by a Win32 Job Object (`ActiveProcessLimit=1`, `256 MiB` memory limit, `KILL_ON_JOB_CLOSE`), stripped `SAFE_IMPORTS`, and a permanent PEP 578 `sys.addaudithook`.
- **Self-Healing Diagnostics:** Whenever the AST sandbox blocks a forbidden import or builtin (e.g., `import os`, `pathlib`, `dir(G)`), it immediately returns the complete `G/S/P/C/H` API Card (including method signatures and allowed stdlib modules) so the agent recovers on the next turn without trial-and-error stalls.
- **Host-Broker `G.*` & `S.*` Helpers:** Preserves backward-compatible `G.mixins(target, limit) -> SymSet` while adding `G.mixin_audit()`, `G.files()`, `G.contracts()`, `G.includes()`, and `G.count(pattern, glob, regex)`. All host-broker file access enforces CoW branch overlay, `.ace_tombstones.json`, reparse/junction blocking, `2 MiB`/binary skips, and an isolated timeout-killed child worker (`1.5 s`, `CREATE_NO_WINDOW`) for `G.count(..., regex=True)`.

### 4.7 Proof-Carrying State Capsules (`PCSC v2`, `ace_pcsc.py`) & `BufferedAceStatePool` (`ace_common.py`)

- **`PCSC v2` (`memory(action="pack_handoff")`):**
  - Promotes **100%** of `seen_files` (`lines`, `symbol`, `contract`, `read_file`, `outline`) and focus files via AST `enclosing_symbols_for_range()` into exact `[Lstart-Lend]` + `body_sha1` cryptographic freshness anchors.
  - Drops the `47%` duplicate JSON blob from Markdown (persisting structured JSON in SQLite `handoff_capsules`).
  - Writes the full `~11.8 KB` 10-card capsule atomically to `<artifacts_dir>/ACE_HANDOFF_<id>.md` and enforces a strict **`<= 9,400 B`** inline MCP return (`< MAX_MCP_UTF8_BYTES = 9,600`) carrying the artifact pointer and top prefix-factored Core Contract Cards.
  - Pre-flight `verify` re-checks `body_sha1`, `mtime_ns`/`size_bytes`, and `Git HEAD` anchors in `< 15 ms` warm. Out-of-band CLI recovery (`ace_pcsc.py extract <cid> --repo <path>`) recovers cold conversations with **zero LLM tokens**.
- **`BufferedAceStatePool` (`ace_common.py`):**
  - Replaces per-call `BEGIN IMMEDIATE` SQLite connections (which caused 15 concurrent reads to run `23%` slower than sequential reads) with a single persistent thread-safe WAL writer (`busy_timeout=5000`, `synchronous=NORMAL`, `foreign_keys=ON`) backed by a daemon flusher deque (`0.25 s` interval + weakref `atexit` flush).
  - Read operations use thread-local read-only WAL connections tracking `PRAGMA data_version` **strictly per thread-local connection (`self._tls.data_ver`)** — never sharing version counters across threads — so file mutation caches auto-refresh cleanly across concurrent readers.
  - `flush()` retains the queued `seen_files` batch until `COMMIT` succeeds; on any transient exception it executes an explicit `ROLLBACK` and keeps rows queued for retry (`0` dropped rows, `0` wedged transactions).

---

## 5. QuotaGuard v8.0 Native C++20 Telemetry & Async Hook Engine

`quota_guard_fast.exe` (`payload/scripts/src/quota_guard_fast.cpp`) replaces Python startup overhead on hot Antigravity hook events (`p50 ~14.1 ms` `PreToolUse`, `p50 ~14.8 ms` `PreInvocation`, `p50 ~30.0 ms` `PostToolUse` vs `~157.6 ms` Python — a `> 5x` speedup) while delegating complex or edge-case decisions fail-closed to `quota_guard.py`.

### 5.1 Velocity-Aware Predictive Pre-Cliff Telemetry (`PreInvocation`)

Prior reactive monitors read Antigravity's truncated `transcript.jsonl` (`-39.5%` missing tool payload bytes) and lagged by one full turn behind `prompt_tokens`, causing sessions to cross the `200k` 2x cliff blind. QuotaGuard v8.0 fixes this structurally:

1. **Full Transcript `1 MiB` Tail Read:** Reads `transcript_full.jsonl` via a fast `1 MiB` (`1,048,576 B`) tail read (falling back to `transcript.jsonl` only if absent).
2. **Rolling Velocity Persistence:** Persists `(last_pr_step, last_pt, delta_1, delta_2, delta_3, cliff_alert_level, cliff_alert_cp)` inside SQLite `conv_state`.
3. **Guardrail #2 (Post-`CHECKPOINT` Compaction Reset):** Whenever compaction advances (`effective_cp >= 0` and `pr_step <= effective_cp`), QuotaGuard immediately resets rolling deltas and alert levels (`last_pr_step = -1`, `last_pt = 0`, `deltas = (0, 0, 0)`, `cliff_alert_level = 0`, `cliff_alert_cp = effective_cp`) and suppresses alerts (`0` false post-compaction advisories). Identical `pr_step` retries are deduplicated.
4. **Effective & Projected Prompt Estimation:**
   ```text
   effective_pt   = last_pt + last_out_tok + (pending_tool_bytes / 2.8)
   projected_next = effective_pt + max(mean(last_3_deltas), cur_delta) + 18,000
   ```
5. **Non-Blocking L1 / L2 Advisories:** Fires strictly non-blocking advisories via `PreInvocation.injectSteps` at **L1** (`effective_pt >= 175,000` or `effective_pt >= 160,000 && projected_next >= 198,000`) and **L2** (`effective_pt >= 185,000`), giving the agent clean headroom to checkpoint via `PCSC v2` or wrap up before crossing `200k` while keeping `512k` completely unlocked.

### 5.2 Detached Async `PostToolUse(edit_file)` Piggyback

When `edit_file` modifies a supported source file (`.py`, `.java`, `.c`/`.cpp`, `.js`/`.mjs`/`.cjs`):

1. `quota_guard_fast.exe` stamps `pending_edit_diags` in `state.db` and `file_mutations` in `ace_state.db` using `GetSystemTimePreciseAsFileTime` with SQLite `BEGIN IMMEDIATE` monotonic `MAX(?, COALESCE(old, 0) + 1)` guards.
2. It spawns a detached syntax checker (`py_compile`, `javac -proc:none`, `cl /Zs`, `node --check`) via `CreateProcessW` (`CREATE_NO_WINDOW | DETACHED_PROCESS`, explicit `lpApplicationName`) and returns immediately (`p50 ~30 ms`, `P99 < 50 ms`).
3. When the worker finishes, it updates `pending_edit_diags` guarded strictly by `WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?`.
4. On the next turn's `PreInvocation`, if the edit is clean, **`0` tokens** are injected (`{}`). Only if a real syntax error was detected is a concise diagnostic injected via `PreInvocation.injectSteps` — catching broken edits with **`0` extra tool turns** and **`0` KV-cache busts**.
