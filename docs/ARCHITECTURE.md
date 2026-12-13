# AntiLimity Architecture (`v0.1.2`)

AntiLimity (`v0.1.2`) is a 100% local context engine and hook runtime for Antigravity IDE composed of two tightly coordinated subsystems:

1. **ACE (Antigravity Context Engine)** — a consolidated stdio MCP server (`ace_mcp.py`, `<= 3,316 B` eager wire schema across 6 eager tools + 2 lazy tools) backed by a pure-stdlib Win32 `ReadDirectoryChangesW` repository watcher (`< 5 ms` warm SLA on 5,000+ file monorepos), 15-language AST-boundary-snapped Contracts 2.5 & generic Manifest 2.5, Graph 2.5 (`path`, `READS_FIELD`, `dossier(depth=1..3)`, `O(k)` delta sync), Structural FTS5 2.5 (`def:`/`call:`/`code:`/`comment:`/`path:`/`ext:` + `|` OR pushdown), Repo World Model 2.0 (relevance-ranked task-scoped `brief` + per-symbol SHA-256 invariant freshness), Polyglot External-Type Oracle 2.0 (JVM `.class`/`.jar`/`.jmod` + Python `.whl`/`.pyi` + TypeScript `.d.ts`), Verifier 2.5, pure-Python 3-way CoW merge + Gate 1.5 AST syntax check, a bounded 4-worker warm sandboxed Python VM, and PCSC v2.2 SHA-256 capsules.
2. **QuotaGuard** — a portable static-CRT native C++20 hook dispatcher (`quota_guard_fast.exe`, strictly 3 OS DLLs, `/DEBUG:NONE`) paired with a fail-closed Python slow-path (`quota_guard.py`) enforcing loop breaking, branch path-jails, WAL `user_version = 10` three-tier `O(delta)` transcript cursor & predictive telemetry (`est_turns_to_200k`, `tool_waste_stats`), semantic anti-thrash advisories, 14 native `PreToolUse` tool matchers (incl. native PowerShell 5.1 `&&` rewriter, `define_subagent`, `mcp_ace_memory`), and 4-format zero-spawn Tier-0 native C++20 syntax validators (`.json`, `.toml`, `.xml`/`.svg`, `.yaml`/`.yml`) + 14-language async AST diagnostics.

**Non-Negotiable Quality Invariant:** AntiLimity operates exclusively through Antigravity's official `~/.gemini/config/` hooks and MCP server protocol — zero IDE binary patching, zero external network calls, zero token-diet prompts, zero Chain-of-Thought throttling, zero context truncation, and zero silent model downgrades. Full reasoning depth and the full `512k` context window remain permanently unlocked.

---

## 1. System Topology

```mermaid
flowchart LR
    Host["Antigravity IDE Host\n(Official Hooks + MCP Stdio JSON-RPC)"]

    subgraph Hooks["QuotaGuard Hook Layer (C++20 WAL v10)"]
        QGCPP["quota_guard_fast.exe\n(C++20 Static-CRT /MT, /DEBUG:NONE)\n14 Native PreToolUse | O(delta) PreInvocation | Tier-0 PostToolUse"]
        QGPY["quota_guard.py\n(Fail-Closed Python Slow-Path)\nBranch Path-Jail + SEC-1..10 Policy + 9-Family Cmd Guard"]
        QSTATE["state.db (SQLite WAL, user_version=10)\nconv_state / tool_history / semantic_events /\ntool_waste_stats / pending_edit_diags + Triplet Self-Heal"]
        TRANS["transcript_full.jsonl\n(3-Tier O(delta) Cursor ->\nPre-Cliff L1/L2, est_turns_to_200k & Anti-Thrash)"]
        ASYNC["Two-Tier Post-Edit Diags (edit_file|write_file)\nTier-0 C++20 JSON/TOML/XML/SVG/YAML (0 spawns) + 14-Lang AST\n-> PreInvocation.injectSteps"]
    end

    subgraph MCP["ACE MCP Server (ace_mcp.py)"]
        EAGER["6 Eager Tools <= 3,316 B Wire Schema (3,294 B)\nread | grep | graph | exec | memory | vm\nHard Cap: MAX_MCP_UTF8_BYTES = 9,600"]
        LAZY["2 Lazy Tools (0 B Turn-0 Overhead)\nbranch (3-way CoW, Gate 1.5, dry_run, auto_merge) | media"]
    end

    subgraph Core["Semantic Core & Storage"]
        CONTRACTS["ace_contracts.py + ace_fts.py\nContracts 2.5 (AST-Snap) + Manifest 2.5 + Structural FTS5 2.5"]
        GRAPH["ace_graph.py\nGraph 2.5 (path, READS_FIELD, depth=1..3, O(k) Delta Sync)"]
        ORACLE["ace_ext_oracle.py\nPolyglot Oracle 2.0 (JVM + Python .whl/.pyi + TS .d.ts)"]
        VERIFY["ace_verify.py\n15-Lang Zero-FP Verifier 2.5 (Brace-Globs, Mixin Hooks)"]
        PCSC["ace_pcsc.py\nPCSC v2.2 SHA-256 (<=8,400 B / brief <=9,200 B)"]
        VM["ace_vm.py + ace_branch.py\n4-Worker Warm VM Pool | Pure-Py 3-Way CoW | Gate 1.5 AST"]
        POOL["ace_common.py\nWin32RepoWatcher + Ref-Counted HotRepoCacheRegistry +\nBufferedAceStatePool + Repo World Model 2.0"]
        VENDOR["vendor_py312 (14 Tree-sitter Grammars + MANIFEST.sha256)\nFirst-Class Stdlib Fallback (>=85% Recall / >=80% Prec)"]
    end

    Host <-->|"PreToolUse / PreInvocation / PostToolUse"| QGCPP
    QGCPP -->|"Fail-Closed DELEGATE_PY:*"| QGPY
    QGCPP <--> QSTATE
    QGPY <--> QSTATE
    TRANS -->|"O(delta) Cursor"| QGCPP
    QGCPP -->|"Tier-0 Native / Detached Worker"| ASYNC
    ASYNC -->|"Double mutated_at_ns CAS"| QSTATE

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

Contract cards, declarative graph bundles, and `PCSC` handoff capsules eliminate `90–95%` of full-file exploration and redundant re-reads, **never** targeted verification. Blanket bans on reading target lines cause signature/visibility mismatches in unified diffs and comment-as-code false positives in technical audits.

**Architectural Countermeasure:** Keep full `read_file` and `512k` context unlocked, attach automatic enclosing-symbol breadcrumbs to every `read(mode="lines")` slice, mark comment-line matches with `[comment]` in `grep`, and provide an explicit zero-false-positive report verifier (`graph(action="verify")`).

---

## 3. Consolidated MCP Protocol (`ace_mcp.py`)

`ace_mcp.py` partitions all capabilities into **6 eager tools** (loaded at Turn 0) and **2 lazy tools** (`0 B` Turn-0 overhead):

| Tool | Load Tier | Wire Schema Size | Primary Capabilities |
| :--- | :---: | :---: | :--- |
| `read` | Eager | `<= 535 B` | Batch `items: string[]` (`rel@contract`, `rel::Symbol`, `rel:start-end`, `rel:start-end@lines`), Contracts 2.5 + AST-boundary-snapped line truncation + `[remaining symbols]` trailer, `<= 220 B` capped batch headers, Warm Caller Footer, passive `[ACE invariant]` (SHA-256) |
| `grep` | Eager | `<= 474 B` | Structural FTS5 2.5 (`def:`, `call:`, `code:`, `comment:`, `path:`, `ext:`), top-level `\|` regex FTS5 `OR` pushdown, BM25 + code-tier ranking, `O(k)` watch delta sync, live `[Class.method(Ls-Le)]` + `[comment]` tags, omitted-file rollups |
| `graph` | Eager | `<= 602 B` | `dossier(depth=1..3)`, `impact`, bidirectional shortest `path`, `query`, adaptive `bundle`, de-hardcoded Manifest 2.5, Polyglot Oracle 2.0 `ext_type` (JVM/Python/TS), Verifier 2.5 `verify`, `map`, `status` |
| `exec` | Eager | `<= 636 B` | `run`, context-window inline-symbol `diagnose`, atomic `patch_verify(edits + cmd)` (incl. `cmd="dry_run"` and 9 positive command families), disjoint `slice` (`stdout#<n> \|`), `grep`, `list` |
| `memory` | Eager | `<= 658 B` | Repo World Model 2.0 (`brief`, `scope="repo"`, relevance-ranked task-scoped slices, per-symbol SHA-256 freshness, `0` false `[WORLD_DRIFT]`), multi-agent tree memory (`put`/`get`/`search`), non-spilling `PCSC` v2.2 SHA-256 (`<= 8,400 B` / `brief <= 9,200 B`, `0` spills) |
| `vm` | Eager | `<= 382 B` | Bounded 4-worker warm Job-Object + PEP 578 sandboxed Python VM (`mode="query"\|"patch"`, `G.path()`, `G.field_access()`, `G.callees()`, `G.mixin_map()`, `G.guards()`, `G.overrides()`, `S.ast_slice()`, `S.diff()`, `S.read_raw()`) |
| **Total Eager** | **6 tools** | **`<= 3,316 B`** | Exact `3,294 B` (`-22 B` vs `v0.1.1`, `-25 B` vs `v0.1.0`; `0 B` schema bloat) |
| `media` | Lazy | `0 B` eager | High-density `video_sheet`, `folder_sheet`, and `crop` visual inspection |
| `branch` | Lazy | `0 B` eager | Isolated `git worktree` / CoW branches with pure-Python 3-way line merge, Gate 1.5 AST syntax gate, structured conflict hunks, `dry_run`, `verify_cmd`, and `auto_merge` |

### Hard `MAX_MCP_UTF8_BYTES = 9,600` Transport Cap & Adaptive `<= 9,200 B` Budgeting

Antigravity enforces a `10,240 B` ceiling on individual MCP tool outputs, silently middle-truncating anything larger. AntiLimity enforces two layered invariants:

1. **Strict Global Ceiling (`MAX_MCP_UTF8_BYTES = 9,600`):** Enforced across **every** MCP tool return path (including `memory`, `vm`, and the outer exception handler). Measured worst-case stress payload across all tools is `9,500 B <= 9,600 B` (`0` silent host truncations).
2. **Adaptive `<= 9,200 B` Inline Batch Budgeting (`0` `@h:xx` Spill Spirals):** Naive compound responses frequently spill `11–23 KB` into `@h:xx` handles, triggering 6–9 sequential paging turns. `read(items)`, `grep(queries)`, and `graph(bundle)` dynamically partition their `min(max_bytes, 9,200)` UTF-8 budget across small and large items (granting small items full fidelity and proportionally capping oversized items with explicit continuation ranges). Exploration batches therefore return **`0` `@h:xx` spills**, while `@h:xx` handles stored in `ace_state.db` remain available for lossless paging of genuinely huge build logs or stdout captures.

---

## 4. Semantic Engine Subsystems

### 4.1 Contracts 2.5, De-Hardcoded Manifest 2.5 & Structural FTS5 2.5 (`ace_contracts.py`, `ace_outliner.py`, `ace_fts.py`)

- **Guard-Enriched 15-Language Contracts & Per-Symbol SHA-256 (`read(mode="contract")`):** Extracts full typed signatures, visibility/storage modifiers, annotations, `<clinit>` hazards, `[MIXIN:REGISTERED/UNREGISTERED]` status, deterministic control-flow guard summaries (`<= 3`/method, `<= 180 B`/file at `level=0`), constant values, and normalized `body_sha256` digests alongside `body_sha1`. Backed by internally thread-safe `ContractCache` (`get_hot_contract_cache()`, per-connection `RLock`, dead-thread pruning).
- **AST-Boundary-Snapped Line Truncation (`snap_lines_to_ast_boundary`):** Shared across single-file and batch `mode="lines"` reads. Reserves `180 B` upfront, snaps cuts cleanly to AST method/function boundaries (or emits `[mid-symbol: ...]` for giant single symbols), appends a compact `[remaining symbols: ...]` continuation trailer, and caps batch breadcrumb headers at `<= 220 B`.
- **De-Hardcoded Watcher-Cached Manifest 2.5 (`SLOT_MANIFEST_DATA` / `SLOT_MANIFEST_MD`):** Generically parses `IMixinConfigPlugin` `System.getProperty` prefixes via AST, collects exact per-mixin hook counts (`@Shadow`, `@Overwrite`, `@Inject`, `@Redirect`, distinct from Java `@Override`), discovers standalone `tools/`/`scripts/` validators, ranks generic shader include DAG headers, and extracts polyglot workspace dependency edges.
- **Structural FTS5 2.5 (`ace_fts.py`):** Supports `O(k)` watcher-driven dirty-path sync (`22.1 ms` single-file NTFS delta on a 5,000-file monorepo, `7.5x` faster than full rescans), leading structural query prefixes (`def:`, `call:`, `code:`, `comment:`, `path:`, `ext:`), top-level `|` regex alternation FTS5 `OR` pushdown, BM25 + code-tier hybrid ranking, strict UTF-8 byte-budget enforcement, and dead-thread RO connection pruning.

### 4.2 Win32 Watcher, Graph 2.5 & Handle-Safe Ref-Counted Hot Caches (`ace_common.py`, `ace_graph.py`)

- **Pure-Stdlib Win32 `ReadDirectoryChangesW` Watcher (`Win32RepoWatcher` / `RepoWatchManager`):** Zero-dependency `ctypes` overlapped I/O watcher with startup readiness barrier, `.git` HEAD/refs tracking, `should_skip_dir` filtering, kernel overflow / dir-rename fallback, strict ephemeral-path exclusion, and deterministic `CancelIoEx` + `GetOverlappedResult` + `CloseHandle` teardown (`0 WinError 32`). Powers `< 5 ms` warm fingerprints, manifests, graph queries, and FTS searches even on 5,000+ file monorepos.
- **Ref-Counted `HotRepoCacheRegistry` & Git-Root Keying:** Anchors subdirectories via `ace_repo_id()[1]` and protects active queries with ref-counted `checkout()` deferred closing so background idle reaping never closes an in-use SQLite handle cross-thread.
- **Graph 2.5 (`ace_graph.py`):** Adds bidirectional shortest call-path (`action="path"`, `bundle op="path"`, depth `1..8`), selective AST `READS_FIELD` edges & `query_field_access()`, multi-hop `dossier(depth=1..3)`, pooled thread-local RO SQLite connections, and `O(k)` watch-driven dirty-path incremental sync (`4.7 ms` warm / `113.3 ms` single-file NTFS delta on a 5,000-file monorepo, `3.4x` faster than full rescans).

### 4.3 Multi-Ecosystem External-Type Oracle 2.0 (`ace_ext_oracle.py`)

Hardened against zip-bombs (`MAX_ARCHIVE_ENTRIES = 200,000`, `MAX_ENTRY_BYTES = 4 MiB`, `MAX_COMPRESSION_RATIO = 100`), archive path traversal, and malformed `.class` bytecode, with non-blocking lock release during cold scans. Extends `JVMS §4` parsing with `RuntimeVisibleAnnotations`, `Record` components, `InnerClasses`, and ForgeGradle/NeoGradle caches, and adds pure-AST Python (`.whl`/`.pyi`/`.py`, `0` imports) and TypeScript (`.d.ts` in `node_modules/@types`) resolution under existing `graph(action="ext_type")`.

### 4.4 Polyglot Zero-FP Verifier 2.5 (`ace_verify.py`)

Watcher-cached (`SLOT_VERIFY_GT`) across all 15 languages with zero-FP EN/RU discipline and fixed self-repo basename filtering (`B10`). Adds backtick path + `{a,b,c}` brace-glob / `.ext1/.ext2` shorthand verification, prose comment-only symbol checks (`PROSE_SYMBOL_COMMENT_ONLY`), inverted `@Shadow` and Mixin hook count verification, and Java `@Override`-vs-Mixin `@Overwrite` mismatch detection.

### 4.5 Pure-Python 3-Way CoW Merge, Gate 1.5 AST Gate & Bounded 4-Worker VM (`ace_branch.py`, `ace_vm.py`)

- **Pure-Python 3-Way Line Merge (`_py_merge_3way_lines`):** Zero-subprocess (`< 1 ms/file`) deterministic line-level 3-way merge preserving CRLF/LF endings, auto-merging non-overlapping parallel branch edits, reporting structured conflict hunks (`conflict_mode="fail"|"markers"`), and enforcing **Gate 1.5** pre-merge AST syntax checks (`.py` + Tree-sitter langs) before touching primary disk, followed by atomic Gate-4 swap/rollback and watcher dirty notification.
- **Bounded 4-Worker Warm VM Pool (`ace_vm.py`):** Guards parallel guest execution with `BoundedSemaphore(4)` (`192 MiB` working-set worker recycle, `180 s` idle TTL) while preserving Win32 Job-Object (`ActiveProcessLimit=1`, `256 MiB`, `KILL_ON_JOB_CLOSE`) + PEP 578 isolation and exposing `G.path()`, `G.field_access()`, `G.callees(depth=1..4)`, `G.mixin_map()`, `S.ast_slice()`, and `S.diff()`.

### 4.6 Repo World Model 2.0, PCSC v2.2 SHA-256 & `BufferedAceStatePool` (`ace_common.py`, `ace_pcsc.py`, `ace_mcp.py`)

- **Canonical Repo World Model 2.0:** `upsert_repo_world_snapshot()` normalizes `git_head` to 12-char lowercase and `repo_fp` via canonical `should_skip_dir`, eliminating false `[WORLD_DRIFT]` and duplicate snapshot writes. `query_world_model()` ranks hubs, modules, `tests_for`, recipes, and per-symbol `body_sha256` invariants against the task query within `<= 9,200 B` (`0` spills).
- **PCSC v2.2 SHA-256 (`ace_pcsc.py`):** Upgrades handoff capsules (`<= 8,400 B` inline, `0` spills) with per-symbol `body_sha256` anchors (backward-compatible with legacy v2.0/v2.1 `body_sha1` capsules).
- **`BufferedAceStatePool` (`ace_common.py`):** Per-connection `RLock` (`_ro_conns`) with dead-thread pruning, `idx_fm_ns` covering index, and retry-safe `ROLLBACK` batch retention.

---

## 5. QuotaGuard Native C++20 WAL v10, `O(delta)` Cursor & Tier-0 Validators

`quota_guard_fast.exe` (`payload/scripts/src/quota_guard_fast.cpp`) delivers sub-millisecond in-process validation and low-contention WAL v10 hook routing across 14 native `PreToolUse` matchers (preserving strictly 3 Windows inbox DLLs and `/DEBUG:NONE` — see `docs/BENCHMARKS.md` for measured host numbers).

### 5.1 WAL v10 Concurrency, `O(delta)` Transcript Cursor & Semantic Anti-Thrash

1. **WAL `user_version = 10` & 32-Way Contention Immunity:** Concurrent zero-loss `v8/v9 -> v10` migration, 1-in-16 PID checkpoint leader election, single-call `ON CONFLICT DO UPDATE` collapses, covering `idx_ped_ns`/`idx_fm_ns` indexes, indexed `tool_history` pruning, and zero-write clean Tier-0 skip (eliminating `BEGIN IMMEDIATE` writes on clean config edits).
2. **Three-Tier `O(delta)` Transcript Reader:** Tier 0 (`0 B`, `0 CreateFileW` via `GetFileAttributesExW` cursor match on steady turns), Tier 1 (`SetFilePointerEx` incremental `\n`-aligned delta fold), Tier 2 (auto progressive tail re-anchor on truncation/jump).
3. **Semantic Anti-Thrash, `est_turns_to_200k` & 8 Native Routing Ports:** Non-blocking advisories for `read_file` A<->B ping-pong, `edit_file` region flip-flop, and failing `run_command` streaks; calibrated `est_turns_to_200k` projection and `tool_waste_stats` telemetry; native C++20 PowerShell 5.1 `&&` rewriter, `Start-Sleep` guard, `define_subagent` (`EnableMCPTools: true`), `mcp_ace_memory`, giant `read_file` line counting, and `self_check --fast`.

### 5.2 Four-Format Zero-Spawn Tier-0 Native Validators & 14-Language Async Diagnostics

Enabled for both `edit_file` and `write_file` (excluding `> 1 MiB`, binary, scratch, and `Append=true`):

1. **Zero-Spawn Tier-0 Native C++20 Validators (`<= 512 KiB`, `0` Python spawns):** In-process pure-stdlib C++20 parsers validate **`.json`** (RFC 8259), **`.toml`** (tables, arrays, strings, numbers, RFC 3339 dates, dup keys), **`.xml`/`.svg`** (stack tag matcher, CDATA, DTD, attributes, entities), and **`.yaml`/`.yml`** (block-scalar aware structural validator, `0%` FP on CI/K8s YAML). Clean edits perform zero `state.db` writes when no prior error exists.
2. **14-Language Offline AST & Stdlib Tier:** `.py`/`.ps1`/`.js` + `> 512 KiB` config files + Tree-sitter AST langs (`.ts`, `.tsx`, `.jsx`, `.c`, `.cpp`, `.h`, `.hpp`, `.rs`, `.go`, `.java`, `.cs`, `.kt`, `.lua`, `.glsl`) run detached offline workers guarded by double `mutated_at_ns` CAS checks (`0` tokens injected on clean edits).
