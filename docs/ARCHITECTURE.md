# AntiLimity Architecture (`v0.1.1`)

AntiLimity (`v0.1.1`) is a 100% local context engine and hook runtime for Antigravity IDE composed of two tightly coordinated subsystems:

1. **ACE (Antigravity Context Engine)** — a consolidated stdio MCP server (`ace_mcp.py`) backed by 15-language guard-enriched Tree-sitter contract extraction, a zero-blindspot incremental AST semantic graph, a unified source-aware SQLite FTS5 index, a self-validating Repo World Model, a pure-Python stdlib `JVMS §4` bytecode oracle, a polyglot zero-false-positive deterministic report verifier, atomic patch-and-verify execution (`dry_run` + polyglot verifiers), incremental Copy-on-Write (CoW) / Git-worktree branch isolation, a warm pre-injected sandboxed Python VM, and non-spilling Proof-Carrying State Capsules (`PCSC`).
2. **QuotaGuard** — a portable static-CRT native C++20 hook dispatcher (`quota_guard_fast.exe`, strictly 3 OS DLLs, `/DEBUG:NONE`) paired with a fail-closed Python slow-path (`quota_guard.py`) that enforces loop breaking, branch path-jails, adaptive velocity-aware predictive pre-cliff telemetry (`user_version = 9`), and two-tier 14-language detached asynchronous post-edit diagnostics (including zero-spawn in-process C++20 JSON validation).

**Non-Negotiable Quality Invariant:** AntiLimity operates exclusively through Antigravity's official `~/.gemini/config/` hooks and MCP server protocol — zero IDE binary patching, zero external network calls, zero token-diet prompts, zero Chain-of-Thought throttling, zero context truncation, and zero silent model downgrades. Full reasoning depth and the full `512k` context window remain permanently unlocked.

---

## 1. System Topology

```mermaid
flowchart LR
    Host["Antigravity IDE Host\n(Official Hooks + MCP Stdio JSON-RPC)"]

    subgraph Hooks["QuotaGuard Hook Layer (~11-22 ms C++20)"]
        QGCPP["quota_guard_fast.exe\n(C++20 Static-CRT /MT, /DEBUG:NONE)\nPreToolUse (12 native tools) / PreInvocation / PostToolUse"]
        QGPY["quota_guard.py\n(Fail-Closed Python Slow-Path)\nBranch Path-Jail + Complex Policy + 9-Family Cmd Guard"]
        QSTATE["state.db (SQLite WAL, user_version=9)\nconv_state / tool_history / text_reads /\npending_edit_diags + Triplet Self-Heal"]
        TRANS["transcript_full.jsonl\n(Progressive Tail Read ->\nAdaptive Pre-Cliff L1/L2 + Bloat Attribution)"]
        ASYNC["Two-Tier Async Edit Diags (edit_file|write_file)\nIn-Process C++20 JSON (0 spawns) + 14-Lang AST\n-> PreInvocation.injectSteps"]
    end

    subgraph MCP["ACE MCP Server (ace_mcp.py)"]
        EAGER["6 Eager Tools <= 3,316 B Wire Schema\nread | grep | graph | exec | memory | vm\nHard Cap: MAX_MCP_UTF8_BYTES = 9,600"]
        LAZY["2 Lazy Tools (0 B Turn-0 Overhead)\nbranch (verify_cmd/auto_merge) | media"]
    end

    subgraph Core["Semantic Core & Storage"]
        CONTRACTS["ace_contracts.py + ace_fts.py\nGuard-Enriched 15-Lang Contracts + Unified FTS5"]
        GRAPH["ace_graph.py\nFQN/:: Call-Graph + OVERRIDES + Monorepo Manifest"]
        ORACLE["ace_ext_oracle.py\nPure-Python JVMS §4 (Ephemeral ZipFile Reads)"]
        VERIFY["ace_verify.py\n15-Lang Zero-FP Report Verifier 2.0"]
        PCSC["ace_pcsc.py\nNon-Spilling PCSC (<=8,400 B / brief <=9,200 B)"]
        VM["ace_vm.py + ace_branch.py\nPre-Warmed Job-Object VM | dry_run | Incremental CoW"]
        POOL["ace_common.py\nBufferedAceStatePool + repo_world_snapshots +\nFile-Level Repo Fingerprint + TTL HotRepoCacheRegistry"]
        VENDOR["vendor_py312 (14 Tree-sitter Grammars + MANIFEST.sha256)\nFirst-Class Stdlib Fallback (>=85% Recall / >=80% Prec)"]
    end

    Host <-->|"PreToolUse / PreInvocation / PostToolUse"| QGCPP
    QGCPP -->|"Fail-Closed DELEGATE_PY:*"| QGPY
    QGCPP <--> QSTATE
    QGPY <--> QSTATE
    TRANS -->|"Tail Scan"| QGCPP
    QGCPP -->|"In-Process JSON / Detached Worker"| ASYNC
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
| `read` | Eager | `<= 535 B` | Batch `items: string[]` (`rel@contract`, `rel::Symbol`, `rel:start-end`, `rel:start-end@lines`), Guard-Enriched 15-Lang Contract Cards, Enclosing-Symbol Breadcrumbs (up to 12 methods + nested class), AST Overflow Downgrade, Warm Caller Footer, passive `[ACE invariant]` |
| `grep` | Eager | `<= 474 B` | Unified source-aware SQLite FTS5 trigram/regex search (zero duplicate `batch_fts_*.db`), multi-query `queries: string[]` under `root`, live `[Class.method(Ls-Le)]` + `[comment]` tags, omitted-file rollups |
| `graph` | Eager | `<= 624 B` | `dossier`, `impact`, `query`, adaptive `bundle`, polyglot monorepo `manifest`, `ext_type` bytecode oracle, 15-lang on-demand `verify`, `map`, `status` (auto-seeding `repo_world_snapshots`) |
| `exec` | Eager | `<= 636 B` | `run`, context-window inline-symbol `diagnose`, atomic `patch_verify(edits + cmd)` (incl. `cmd="dry_run"` and 9 positive command families), disjoint `slice` (`stdout#<n> \|`), `grep`, `list` |
| `memory` | Eager | `<= 658 B` | Self-validating Repo World Snapshot (`brief`, `scope="repo"`), symbol-anchored invariants, multi-agent tree memory (`put`/`get`/`search`), non-spilling `PCSC` `pack_handoff` (`<= 8,400 B`) & `brief(HO2-...)` (`<= 9,200 B`, `0` spills) |
| `vm` | Eager | `<= 382 B` | Pre-warmed Job-Object + PEP 578 sandboxed Python VM (`mode="query"\|"patch"`, pre-injected `collections`/stdlib, `S.read_raw()`, `G.guards()`, `G.overrides()`) |
| **Total Eager** | **6 tools** | **`<= 3,316 B`** | Zero Turn-0 schema growth over `v0.1.0` (`0` new eager tools/fields) |
| `media` | Lazy | `0 B` eager | High-density `video_sheet`, `folder_sheet`, and `crop` visual inspection |
| `branch` | Lazy | `0 B` eager | Isolated `git worktree` / incremental CoW branch lifecycle (`create`, `status`, `diff`, `verify`, `merge`, `revert`) with composite `verify_cmd` & `auto_merge` |

### Hard `MAX_MCP_UTF8_BYTES = 9,600` Transport Cap & Adaptive `<= 9,200 B` Budgeting

Antigravity enforces a `10,240 B` ceiling on individual MCP tool outputs, silently middle-truncating anything larger. AntiLimity enforces two layered invariants:

1. **Strict Global Ceiling (`MAX_MCP_UTF8_BYTES = 9,600`):** Enforced across **every** MCP tool return path (including `memory`, `vm`, and the outer exception handler). Measured worst-case stress payload across all tools is `9,500 B <= 9,600 B` (`0` silent host truncations).
2. **Adaptive `<= 9,200 B` Inline Batch Budgeting (`0` `@h:xx` Spill Spirals):** Naive compound responses frequently spill `11–23 KB` into `@h:xx` handles, triggering 6–9 sequential paging turns. `read(items)`, `grep(queries)`, and `graph(bundle)` dynamically partition their `min(max_bytes, 9,200)` UTF-8 budget across small and large items (granting small items full fidelity and proportionally capping oversized items with explicit continuation ranges). Exploration batches therefore return **`0` `@h:xx` spills**, while `@h:xx` handles stored in `ace_state.db` remain available for lossless paging of genuinely huge build logs or stdout captures.

---

## 4. Semantic Engine Subsystems

### 4.1 Guard-Enriched Contracts 2.0, 15-Language Parity & Unified FTS5 (`ace_contracts.py`, `ace_fts.py`)

- **Guard-Enriched 15-Language Contract Cards (`read(mode="contract")`):** Extracts full typed signatures, visibility/storage modifiers, annotations, `<clinit>` hazards, `[MIXIN:REGISTERED/UNREGISTERED]` status, **deterministic control-flow guard / early-exit summaries** (`[guards: L56:!config.has("vertex")->ret; ...]`, `<= 3` guards/method, `<= 180 B`/file at `level=0` ONLY, dropped at `level=1/2` to preserve multi-file packing), and **pure literal / `sysprop` / `env` constant values** (`const_val <= 44 chars`) across Java, Python (`ast.parse`), C/C++ (prototypes, templates, paired `.h`/`.cpp`), TS/JS/TSX (exports, barrels, CJS), Rust (`pub`, `#[derive]`, `impl Trait for Type`), Go (grouped receivers, interfaces), C#, Kotlin, Lua, and GLSL. Backed by TLS-WAL `ContractCache` (`contract_cache_v2`) with an `os.stat`-verified 2,048-card LRU (`<= 1.5 ms` warm in-process).
- **Unambiguous `explicit_mode` & `@lines` DSL:** When `mode` is omitted (`explicit_mode=False`), bare `rel` -> `contract`, `rel:10-80` -> `lines`, `rel::Sym` -> `symbol`. When `mode="contract"` or `"outline"` is explicitly passed (`explicit_mode=True`), `rel:start-end` renders a **line-scoped AST contract** (header + overlapping types/methods with guards & constants), while `rel:start-end@lines` ALWAYS selects raw source lines.
- **Compact Non-Redundant Headers, AST Overflow Downgrade & Warm Caller Footer:** Enclosing-symbol headers factor shared directory prefixes across batch items, raise the enclosing method cap to `12` with nested-class disambiguation (`Outer.Inner.method inside class Inner`), and omit redundant `class_fields` at `L1`. Severely budget-capped code slices (`< 15` lines or `< 450 B`) automatically downgrade to their guard-enriched contract card. On `mode="symbol"` reads, `query_callers_if_warm()` appends a compact 1-line `[callers(N): ...]` footer with zero cold graph build.
- **Unified Single FTS5 Engine (`ace_fts.py`):** Eliminates duplicate `batch_fts_*.db` files (~50% less cache disk usage), repairs regex anchor extraction via `_extract_regex_anchor()`, reads candidate text directly from `files_fts.content`, passes hot `ContractCache` + `AceFtsEngine` from `ace_mcp.py` so `[Class.method(Ls-Le)]` and `[comment]` tags appear live on every hit, and reserves ~180 B on truncation for an inline omitted-files rollup.
- **Portable Tree-sitter Loader (`vendor_py312` + `MANIFEST.sha256`):** `ace_common.load_portable_treesitter()` resolves 14 bundled offline grammars on Python 3.12 and degrades cleanly on Python 3.10–3.14 to first-class stdlib AST/lexical parsers (`>= 85%` recall and `>= 80%` precision even with comment/string decoys).

### 4.2 Zero-Blindspot Semantic Call-Graph, Repo Fingerprinting & Handle-Safe Hot Caches (`ace_graph.py`, `ace_common.py`, `ace_ext_oracle.py`)

- **Canonical Source-Aware Directory Filter (`ace_common.should_skip_dir`):** Adopted across all 7 repository walkers — skips build output directories (`target`, `build`, `dist`, `out`, `bin`, `obj`, `run`, `logs`) **only when no ancestor is in `SOURCE_ANCESTOR_NAMES` (`src`, `sources`, `app`, `pkg`, `crates`, `lib`)**, restoring `100%` recall for packages like `src/.../target/*`.
- **Zero-Blindspot Call-Graph & Cross-Language Module DAG:**
  - Resolves FQN static calls (`ast_fqn_exact`), Java `::` and callback `method_ref` edges, and method-level `OVERRIDES` edges (`query_overrides()`, `query_callers_if_warm()`, polymorphic expansion in `dossier`/`impact`).
  - Resolves TS/JS 2-hop `REEXPORTS` barrels + `tsconfig.json` `paths` + CJS `require`, Rust `mod`/`use`/`impl Trait for Struct`, Go same-dir packages + receivers + structural interfaces, and C/C++ transitive `#include` DAGs.
  - Pure-Python stdlib fallback (`ast.parse()` for Python + comment-and-string-stripped lexical extraction for brace languages) maintains `>= 85%` recall and `>= 80%` precision without binary wheels.
- **File-Level `os.scandir` Repo Fingerprint & Handle-Safe `HotRepoCacheRegistry`:** Replaces directory-only mtime caching with `compute_repo_fingerprint()` collecting `(rel_posix, st_mtime_ns, st_size)` straight from `os.scandir` with reparse/cycle guards, guaranteeing instant invalidation on external NTFS/POSIX in-place file edits. `HotRepoCacheRegistry` (`max_repos=8`, `180 s` idle TTL reaper, `check_same_thread=False` SQLite handles) never pins ephemeral temp/branch paths and closes every handle cleanly (`0 WinError 32` on `shutil.rmtree`).
- **Polyglot Monorepo Manifest (`graph(action="manifest")`):** Reuses shared `ContractCache` + file-level `repo_fp`, discovers polyglot test suites and nested manifests (`go.mod`, `*.csproj`/`*.sln`, `pom.xml`, `build.gradle.kts`, `tsconfig.json`, `Makefile`), and emits compact `DevFlags` + `Mixin Target -> Mixin` reverse indexes.

### 4.3 Pure-Python Stdlib `JVMS §4` External-Type Oracle (`ace_ext_oracle.py`)

External library classes (JDK standard library, Vulkan/LWJGL bindings, JOML math types, Fastutil collections, Minecraft/Forge APIs) live outside repository source trees. `ace_ext_oracle.py` parses binary `JVMS §4` `.class` files directly inside `.jar` and `.jmod` archives using only Python's standard library (`struct` + `zipfile`) and opens archives strictly **ephemerally** (`with zipfile.ZipFile(...)`) on cache miss — never holding persistent Windows file handles across calls (`0 WinError 32`) while caching decoded signatures in per-repo SQLite (`ext_oracle_<repo_id>.db`).

### 4.4 Polyglot Zero-FP Report Verifier 2.0 (`ace_verify.py`)

`ace_verify.py` validates technical audit reports strictly **on demand** via `mcp_ace_graph(action="verify", path=repo_root, target=report_path)` across **all 15 languages** in `EXT_TO_LANG` (cached by file-level `repo_fp`, instant invalidation on in-place edits, mandatory live `os.path.isfile()` checks):

- Masks CommonMark backtick/tilde/4-space code blocks and tracks bilingual EN/RU section headings and qualifiers (`0%` FP across clean EN/RU docs).
- Adds 4 deterministic checks on top of the 7 core `HARD_ERROR_CODES`: `INNER_CLASS_SPAN_FOR_METHOD` (Hard Error), `SYMBOL_RANGE_BLEEDS_SIBLING` (Hard Error), `WRONG_FILE_LINE_COUNT` (Hard Error), and `COMMENT_ONLY_CITE` + `AMBIGUOUS_BASENAME_CITE` (Advisory Warnings + `OOB_LINE` hard error when out of range across all candidates).

### 4.5 Polyglot `patch_verify`, `dry_run`, Context-Window `diagnose` & Incremental CoW (`ace_mcp.py`, `ace_vm.py`, `ace_branch.py`)

- **`exec(action="patch_verify")`:** Applies multi-file hunks atomically with BOM/CRLF/LF preservation and guaranteed SHA-256 rollback, adds **Tier-1 offline `auto_check`** (`.py`/`.json`/`.toml` + Tree-sitter AST across all languages), **`cmd="dry_run"`** zero-write diff preview, and strict positive allowlists across 9 families (adding `cargo clippy`, `go vet`, system-PATH `tsc --noEmit`, `dotnet test/build --no-restore`).
- **`exec(action="diagnose")`:** Context-window `_extract_error_sites` attaches multi-line diagnostics for Rust (`error[E####]`/`help:`/`note:`), Java (`symbol:`/`location:`), `pytest` (repo-local frames first), MSVC/clang/gcc, Go, and TypeScript, enriched with hot `ContractCache` enclosing symbol + guards within `<= 9,200 B`.
- **Incremental CoW & Composite Branch Verify+Merge (`ace_branch.py`):** Persists `.ace_shadow_manifest.json` (`<= 20 ms` repeat CoW shadow overlay prep), runs CoW `patch_verify` inside the incremental shadow overlay, and exposes `verify_and_maybe_merge()` / `merge_branch(..., verify_cmd=...)` wired to the lazy `branch` tool (`verify_cmd`, `auto_merge`, `0 B` eager schema).

### 4.6 Pre-Warmed Sandboxed Python VM (`ace_vm.py`)

- Runs guest code inside a Win32 Job-Object (`ActiveProcessLimit=1`, `256 MiB`, `KILL_ON_JOB_CLOSE`) + PEP 578 `sys.addaudithook` worker with background daemon pre-warming (`180 s` idle TTL reaper) for `<= 1 ms` warm acquire.
- Pre-injects sealed `collections` (`Counter`, `defaultdict`, `OrderedDict`, `deque`), `re`, `json`, `math`, `itertools`, and `functools`; adds `S.read_raw()` / `ReadResult.raw`, `G.guards()`, `G.overrides()`, and a 1-line deterministic API hint on `SecurityError`/`NameError` alongside the full `G/S/P/C/H` API Card.

### 4.7 Self-Validating Repo World Model, Non-Spilling PCSC & `BufferedAceStatePool` (`ace_common.py`, `ace_pcsc.py`, `ace_mcp.py`)

- **Auto-Seeded Repo World Model:** `graph(map|manifest)` atomically populates `repo_world_snapshots` in `ace_state.db`. `memory(action="brief", scope="repo")` validates `(git_head, repo_fp)` using pure-Python `read_git_head_fast()` (`< 0.1 ms`, zero `git.exe` subprocess) + `compute_repo_fingerprint()` and returns the snapshot plus symbol-anchored invariants in a single call. `BufferedAceStatePool.get_repo_invariants_snapshot()` (`PRAGMA data_version`-guarded) passively appends matching `[ACE invariant: ...]` notes during `read`.
- **Non-Spilling `PCSC` (`ace_pcsc.py`, `ace_mcp.py`):** `pack_handoff` reuses hot `ContractCache`, factors shared path prefixes (`@base:`), embeds `[guards: ...]` and constant flags, enforces `MAX_PCSC_INLINE_BYTES = 8,400`, and writes the full capsule atomically to disk. `memory(action="brief", scope="HO2-...")` omits duplicate `seen_lines` and enforces `<= 9,200 B` with `allow_spill=False` (**`0` `@h:xx` spills**).
- **`BufferedAceStatePool` (`ace_common.py`):** Single persistent WAL writer with `busy_timeout`-first retries, `ROLLBACK`-safe batch retention, per-TLS `PRAGMA data_version` read caching, and full `ACE_CACHE_DIR` environment override support.

---

## 5. QuotaGuard Native C++20 Telemetry & Two-Tier Async Diagnostics

`quota_guard_fast.exe` (`payload/scripts/src/quota_guard_fast.cpp`) eliminates Python startup overhead across hot Antigravity hooks (measured under active Windows Defender: `11.2–22.3 ms` p50 `pre_tool` across 12 native tools, `12.4 ms` steady `pre_invocation`, `24.8 ms` `post_tool .py`, `19.8 ms` `post_tool .json` with `0` Python spawns — see `docs/BENCHMARKS.md`) while delegating complex or ambiguous cases fail-closed to `quota_guard.py`.

### 5.1 Hot-Path Expansion, 16-Way Contention Immunity & Adaptive Predictive Telemetry (`user_version = 9`)

1. **Expanded Native Routing:** Routes `edit_file`, all 6 ACE tools, full paginated `read_file` (`46k` effective-end + `0.85` overlap tracking), AND 5 newly-native high-frequency tools (`write_file`, `run_command`, `search_web`, `manage_task`, `send_message`) through `quota_guard_fast.exe` with lazy `ResolvePythonExeW()`, single-open conditional-write RO `PreInvocation`, progressive tail scan (`64 KiB -> 256 KiB -> 1 MiB`), and lazy `PostToolUse` DDL.
2. **16-Way Contention Immunity & Corrupt-DB Triplet Self-Heal:** Enforces `busy_timeout=3000ms` + bounded jittered `BEGIN IMMEDIATE` retries (`max 12` attempts), atomic `tool_history` check-and-insert, idempotent concurrent `user_version 8 -> 9` migration, and atomic `state.db` + `-wal` + `-shm` triplet quarantine & rebuild on `SQLITE_CORRUPT`/`SQLITE_NOTADB`.
3. **Adaptive Predictive Quota Intelligence (`PreInvocation`):** Persists calibrated `bpt_ema` (`[2.4, 4.2]`), `prev_pending_bytes`, `exploratory_streak`, and complete-line-0 `jail_line0_checked`. Emits velocity-gated early L1 (`>= 145k` when projected `>= 195k` and velocity `>= 18k`), **direct single-shot L2 jump at `>= 188k`** (eliminating L1+L2 double-fire), zero-IO tool-bloat attribution, and a non-blocking exploratory streak advisory at `>= 12` pure read/search turns (`>= 120k` on subagents; `512k` stays unlocked).

### 5.2 Two-Tier Multi-Language Async Post-Edit Diagnostics (`edit_file|write_file`)

Enabled for both `edit_file` and `write_file` (excluding `> 1 MiB`, binary, scratch, and `Append=true`):

1. **Zero-Spawn In-Process `.json` Validation:** `.json` files (`<= 512 KiB`) are validated in-process by C++20 `StrictJsonParser` (`< 1 ms`, **`0` Python spawns**).
2. **14-Language Offline AST & Stdlib Tier:** `.py`/`.toml`/`.xml`/`.ps1`/`.js` use fast stdlib/runtime checks; `.ts`/`.tsx`/`.jsx`/`.c`/`.cc`/`.cpp`/`.h`/`.hpp`/`.rs`/`.go`/`.java`/`.cs`/`.kt`/`.lua`/`.glsl`/`.vert`/`.frag`/`.comp` run offline `vendor_py312` Tree-sitter `ERROR`/`MISSING` inspection (`20–35 ms`) with a preprocessor-macro FP shield.
3. **Double `mutated_at_ns` CAS Guard:** Checks `mutated_at_ns` before spawning any subprocess AND enforces `WHERE cid = ? AND norm_path = ? AND mutated_at_ns = ?` on final `UPDATE`, auto-GCing orphaned `'pending'` rows `> 30 s`. Clean edits inject **`0` tokens**; broken edits surface on the next `PreInvocation.injectSteps`.
