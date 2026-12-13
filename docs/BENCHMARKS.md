# Benchmarks & Methodology (`AntiLimity v0.1.1`)

Every number in this document comes from raw local SQLite telemetry logs, isolated deterministic MCP and native C++20 benchmarks, and independent blind ground-truth quality audits executed on the **full unmodified model** (zero model downgrading, zero thinking caps, zero synthetic adjustments).

---

## 1. Measurement Methodology & Transparency

### 1.1 Cost Proxy Formulas (`W1` and `W2`)

Because IDE/provider quota billing internals are proprietary and not directly exposed, we report **all raw token counters** (`calls`, `max_pt`, `>200k` cliff calls, `in`, `cr`, `out`, `think`, wall-clock seconds) alongside two explicit weighted cost models:

- **`W1` (Conservative API Pricing Proxy)**:
  - Calls with prompt size `<= 200,000` tokens: `1.0 * in + 0.10 * cr + 5.0 * out`
  - Calls crossing the `> 200,000` context cliff (`2.0x` tier multiplier): `2.0 * in + 0.20 * cr + 10.0 * out`
- **`W2` (Heavy KV-Cache / Output Compute Proxy)**:
  - Calls with prompt size `<= 200,000` tokens: `1.0 * in + 0.25 * cr + 6.0 * out`
  - Calls crossing the `> 200,000` context cliff (`2.0x` tier multiplier): `2.0 * in + 0.50 * cr + 12.0 * out`

> **Note:** Both formulas match `payload/scripts/agy_quota_audit.py` (`weighted_cost`) and `docs/ARCHITECTURE.md` verbatim (`out` includes model reasoning/thinking tokens `think`). The `2.0x` multiplier above `200,000` prompt tokens reflects long-context tier pricing and KV-cache attention overhead.

### 1.2 Experimental Controls

1. **Same Real-World Codebase:** Deterministic engine benchmarks, controlled head-to-head A/B runs, and full live Tasks A, B, and D ran read-only against the same **614-file Java / Forge Mixin / Vulkan / GLSL** rendering repository (~70k LOC, 76 shader program JSONs, 65 `fog.glsl` shader includers, cross-module JVM + native bindings).
2. **Matched-Prefix & Same-Day Controlled A/B:** Alongside stock Default Antigravity (`self` subagent) and a historical **Matched-Prefix Baseline** (same ~10k Turn-0 envelope as `v0.1.0`), `v0.1.1` was additionally benchmarked directly against `v0.1.0` on the same day through an identical CLI bridge with exact `Turn-1 = 19,639 PT` symmetry (`0` token delta), cold isolated caches, and `0` built-in MCP/`read_file` contamination.
3. **Zero Task Coaching:** All live full-model runs used zero task-specific hints or coaching — only standard tool schemas and operational playbooks.
4. **Independent Blind Quality Auditing:** Separate adversarial critic agents graded anonymized deliverables directly against source files line-by-line without knowing which configuration produced which report, verifying explicit `file:L...` citations and counting hallucinations and factual slips.

---

## 2. `AntiLimity v0.1.1` vs. `v0.1.0` — Layer 1 Deterministic Engine & Hook Proof

All Layer 1 measurements ran persistent stdio JSON-RPC MCP servers (`v0.1.0` staged into an isolated temporary copy because `v0.1.0` lacks `ACE_CACHE_DIR` override support; `v0.1.1` extracted directly from the built `AntiLimity-v0.1.1-win64.zip` package with isolated `ACE_CACHE_DIR` and `TEMP`) and interleaved AB/BA native binary runs on an identical Windows x64 host.

### 2.1 Headline Verified Improvements (`v0.1.1` vs. `v0.1.0`)

| Dimension | `v0.1.0` Measured | `v0.1.1` Measured | Verified Delta |
| :--- | :---: | :---: | :--- |
| **MCP Eager Wire Schema (6 tools)** | `3,319 B` | **`3,316 B`** | `-3 B` (`<= 3,316 B` cap) |
| **Range-Scoped `read(mode="contract")` (`ShaderProgramCheck.java:1-250`)** | `9,189 B` (`1` cut, silent raw fallback) | **`962 B`** (`0` cuts, guards L56/L61 preserved) | **`-89.5%` bytes** |
| **Warm Batch `grep` Latency (3 queries)** | `405.55 ms` | **`25.49 ms`** (+enclosing symbol tags) | **`15.9x` faster** |
| **Warm Truncated `grep` + Omitted-Files Rollup (`Pipeline.`)** | `485.43 ms` (`5,940 B`, no rollup) | **`31.45 ms`** (`4,534 B`, with rollup) | **`15.4x` faster**, `-23.7%` bytes |
| **Warm Single-Term `grep` (`linear_fog_fade`)** | `361.37 ms` | **`22.27 ms`** (`9/9` fragment callers) | **`16.2x` faster** |
| **Warm `graph(manifest)` Latency** | `459.52 ms` (cold `2,085.7 ms`) | **`22.33 ms`** (cold `815.7 ms`) | **`20.6x` faster warm** (`2.6x` cold) |
| **Static FQN Caller `graph(impact)` Recall (`ast_fqn_exact`)** | `0 / 3` callers | **`3 / 3` callers** | **`100%` caller recall** |
| **Report Citation Verifier (`graph(verify)` slip probe)** | `0 / 4` slips caught | **`4 / 4` slips caught (`0%` FP on EN/RU)** | **Full slip detection** |
| **Unified FTS5 `ace_cache/` Disk Footprint** | `34.54 MB` (`1` dup `batch_fts` DB) | **`23.04 MB`** (`0` `batch_fts` DBs) | **`-33.3%` total (`-49.1%` FTS5)** |
| **CoW One-Shot `verify_and_maybe_merge` Refactor** | `4` calls / `951.0 ms` (no `dry_run`) | **`3` calls / `301.1 ms`** (+`dry_run` preview) | **`-25%` calls, `3.16x` faster**, exact restore |
| **Heavy 14-File PCSC Handoff `brief`** | `9,219 B` (`1` `@h:01` spill, `12.51 ms`) | **`9,102 B`** (`0` spills, `3.25 ms`) | **Zero spills, `3.9x` faster** + `repo_world_snapshots` |
| **5 Newly-Native C++20 Hooks + Paginated `read_file` (`p50`)** | `144.87–159.57 ms` | **`11.23–22.32 ms`** | **`6.6x–13.25x` faster** |
| **16-Way Parallel Process SQLite Contention (320 calls)** | `364.39 ms` p50 / `521.70 ms` p95 (`0` drops) | **`46.91 ms` p50 / `119.51 ms` p95 (`0` drops)** | **`7.8x` faster p50, `4.4x` faster p95** |
| **Multi-Language Async Post-Edit Diags (`edit_file` & `write_file`)** | Python-only (`edit_file` only) | **`16/16` clean (`0` FP) & `16/16` broken** | **`0` Python spawns on `.json`** + double CAS |
| **7-Language Stdlib Fallback (`tree_sitter=None`, w/ decoys)** | `0 / 8` (`0.0%` recall / `0.0%` prec, `0/7` guards) | **`8 / 8`** (`100.0%` recall / `100.0%` prec, `0` FP) | **`0% -> 100%` recall/prec, `7/7` lang guards** |

### 2.2 Persistent Stdio MCP Replay Breakdown (25 Calls, 0 Errors Both)

- **Totals:** Response payload `95,250 B -> 88,230 B` (`-7.4%`), `[budget-capped]` cuts `7 -> 4` (`-42.9%`), `@h:xx` spills `1 -> 0`, repeating headers `3,076 B -> 2,267 B` (`-26.3%`).
- **Guard-Enriched Contracts & Compact Headers:**
  - `ShaderProgramCheck.java:1-250` (`mode="contract"`): `9,189 B` (`1` cut, silent fallback to raw lines) -> **`962 B`** (`0` cuts, **`-89.5%`**, early-return guards at L56/L61 preserved).
  - `fog.glsl`: early-return guards `False -> True` (`687 B`, `fogStart` guard surfaced).
  - `Vulkan.java`: literal constant `ENABLE_VALIDATION_LAYERS = false` surfaced (`False -> True`).
  - `VRenderSystem.java`: `legacyFogShape` flag and guards surfaced (`False -> True`).
  - `PipelineManager.java:1-83`: enclosing header shows `createPipeline(L45-L51)` with zero truncated methods (`(+8 more)` eliminated; header `544 B -> 439 B`).
  - 6-file contract batch: `[budget-capped]` cuts `2 -> 0`.
- **Search, Manifest & Call-Graph Recall:**
  - `graph(dossier, Pipeline.onResourceFreed)`: surfaced missing `VulkanImage` caller (`False -> True`).
  - `graph(impact, Pipeline.onResourceFreed)`: `0/3 -> 3/3` direct callers (`MemoryManager:L245,L252` and `VulkanImage:L410`) via `ast_fqn_exact`.
  - `graph(verify)` slip probe: `0/4 -> 4/4` slips caught (`WRONG_FILE_LINE_COUNT`, `INNER_CLASS_SPAN_FOR_METHOD`, `SYMBOL_RANGE_BLEEDS_SIBLING`, `COMMENT_ONLY_CITE`), with `0` false positives on clean EN/RU docs (`26.2 ms`).
  - *Honest trade-off:* warm `dossier`/`impact` latency increased from `15–28 ms` to `39–57 ms` due to live file-level `os.scandir` staleness fingerprint validation.
- **Unified `ace_cache/` Disk Footprint:** `34,541,568 B` (`fts` `12.99 MB` + duplicate `batch_fts` `12.58 MB`) -> **`23,036,328 B`** (`fts` `13.01 MB`, `batch_fts` `0 B / 0 files`, **`-33.3%`** total / **`-49.1%`** FTS5).

### 2.3 CoW Branch Refactor, PCSC Zero-Spill & Repo World Snapshots

- **CoW Refactor (18-File Mini-Repo, `PRE=1 -> MERGE=0 -> REV=1`, `0` `.pyc` Drift, Exact SHA-256 Restore):**
  - `v0.1.0`: `4` calls create-to-merge (`951.0 ms`), `5` full lifecycle (`965.6 ms`, `1,739 B`), no `dry_run`, no auto-merge.
  - **`v0.1.1`:** **`3` calls create-to-merge** via `verify_and_maybe_merge(auto_merge=True)` (`-25%` calls, **`301.1 ms`**, **`3.16x` faster**; create-to-revert `1,836 B`) plus zero-mutation `patch_verify(cmd="dry_run")` unified diff preview (`1,108 B`, `disk_unchanged=True`).
- **PCSC 14-File Handoff & `repo_world_snapshots`:**
  - Heavy 14-file `HO2-` capsule: `v0.1.0` `pack=9,313 B`, `brief=9,219 B` (`1` `@h:01` spill, warm `12.51 ms`) -> **`v0.1.1` `pack=8,657 B`, `brief=9,102 B` (`0` spills, `14/14` anchors, warm `3.25 ms`, `3.9x` faster)**.
  - `repo_world_snapshots`: absent in `v0.1.0`; in `v0.1.1`, auto-populated by `graph(manifest)`, surfaced as `[FRESH]` (`576 B`, `7.88 ms`), detected external file edit as `[WORLD_DRIFT]` (`636 B`, `4.19 ms`), and returned to `[FRESH]` after manifest refresh (`12.17 ms`).

### 2.4 Interleaved Native C++20 Hooks, 16-Way Contention & Async Diagnostics

Interleaved AB/BA comparison between installed `v0.1.0` (`300,544 B`) and packaged `v0.1.1` (`388,096 B`) on isolated temp SQLite WAL databases and configs under active Windows Defender (`MsMpEng`):

| Hook / Workload | `v0.1.0` `p50` (`p95`) | `v0.1.1` `p50` (`p95`) | Speedup / Result |
| :--- | :---: | :---: | :--- |
| **`pre_tool(write_file)`** *(newly native)* | `148.86 ms` (`163.0 ms`) | **`11.23 ms`** (`13.98 ms`) | **`13.25x` faster** |
| **`pre_tool(send_message)`** *(newly native)* | `155.83 ms` (`174.7 ms`) | **`12.85 ms`** (`15.88 ms`) | **`12.13x` faster** |
| **`pre_tool(manage_task)`** *(newly native)* | `144.87 ms` (`161.8 ms`) | **`12.33 ms`** (`16.14 ms`) | **`11.75x` faster** |
| **`pre_tool(read_file` page 2)** *(newly native)* | `159.57 ms` (`176.3 ms`) | **`20.44 ms`** (`27.73 ms`) | **`7.81x` faster** |
| **`pre_tool(search_web)`** *(newly native)* | `154.05 ms` (`162.1 ms`) | **`20.95 ms`** (`30.17 ms`) | **`7.35x` faster** |
| **`pre_tool(run_command)`** *(newly native)* | `147.76 ms` (`157.3 ms`) | **`22.32 ms`** (`25.39 ms`) | **`6.62x` faster** |
| **`pre_invocation` steady (1.4 MB transcript)** | `15.51 ms` (`16.91 ms`) | **`12.43 ms`** (`13.32 ms`) | **`1.25x` faster** |
| **`pre_tool(edit_file)`** *(already native)* | `11.81 ms` | **`11.62 ms`** | `1.02x` |
| **16-Way Parallel Process SQLite (320 mixed calls)** | `364.39 ms` (`521.70 ms`) | **`46.91 ms` (`119.51 ms`)** | **`7.8x` p50, `4.4x` p95, `0/320` drops** |
| **16-Fixture Multi-Lang Async Post-Edit Diags** | Python `.py` only | **`16/16` clean (`0` FP) & `16/16` broken** | **`0` Python spawns on `.json`**, double CAS |

> **Honest Native-Hook Boundary:** Already-native calls executed from `%TEMP%`-extracted `v0.1.1` vs. pre-installed `v0.1.0` showed a `+6–8 ms` Defender (`MsMpEng`) scan offset (`mcp_ace_read` `14.12 -> 22.35 ms`, `read_file` p1 `14.27 -> 21.10 ms`, pre-touched active `pre_invocation` `20.31 -> 27.77 ms`, `post_tool(.py)` `23.88 -> 24.75 ms`, `post_tool(.json)` `14.33 -> 19.82 ms` with `0` async Python spawns verified via spy executable). Even with that offset active, newly-native tools improved `6.6x–13.25x` and 16-way SQLite contention improved `7.8x` p50 / `4.4x` p95.

### 2.5 7-Language Polyglot & Stdlib Fallback (`tree_sitter=None`)

Tested across Java, Python, C++, TypeScript, Rust, Go, and GLSL with comment and string decoys plus `src/.../target/` source packages vs. root `target/` build junk:

- **Full Tree-sitter (`vendor_py312`):** `v0.1.0` `8/8` (`100%/100%`, `0/7` lang guards) -> **`v0.1.1` `8/8` (`100%/100%`, `5/7` lang guards)**.
- **Stdlib Fallback (`tree_sitter=None`):** `v0.1.0` **`0/8` (`0.0%` recall, `0.0%` precision, `0/7` guards)** -> **`v0.1.1` `8/8` (`100.0%` recall, `100.0%` precision, `0` decoy FP, `7/7` lang guards)**.

---

## 3. Same-Day Controlled Matched-Bridge Head-to-Head A/B (`v0.1.0` vs. `v0.1.1`)

Both arms executed concurrently on the same day on the **full unmodified model** through the identical isolated CLI bridge on Task A, with identical cold isolated caches, identical 6-eager-tool schemas, exact **`Turn-1 = 19,639 PT`** symmetry (`0` token delta), `0` built-in MCP/`read_file` contamination, and zero post-write verify loop.

| Metric | Control `v0.1.0` | Candidate `v0.1.1` | Exact Delta |
| :--- | :---: | :---: | :--- |
| **LLM Turns** | `9` | **`7`** | **`-2` (`-22.2%`)** |
| **Weighted Cost `W1`** | `391,579.0` | **`375,114.8`** | **`-4.2%`** (`-16,464.2`) |
| **Weighted Cost `W2`** | `518,790.0` | **`481,076.0`** | **`-7.3%`** (`-37,714.0`) |
| **T2->Final `W1` / `W2` (T1 Prefix-Neutral)** | `359,200.0` / `483,863.0` | **`356,015.3` / `456,307.8`** | **`-0.9%` W1 / `-5.7%` W2** |
| **KV-Cache Reads (`cr`)** | `554,060` | **`417,508`** | **`-24.7%`** (`-136,552`) |
| **Thinking Tokens (`think`)** | `24,350` (`out: 44,102`) | **`21,248`** (`out: 43,335`) | **`-12.7%` thinking** |
| **Peak Prompt (`>200k` cliffs)** | `115,650` (`0`) | `134,185` (`0`) | `+16.0%` (`0` cliffs both) |
| **Wall-Clock Time** | `332.0 s` | **`307.0 s`** | **`-25.0 s` (`-7.5%`, `1.08x`)** |
| **Average `grep` Latency** | `509.7 ms/call` (`10` calls) | **`240.1 ms/call`** (`16` calls) | **`2.12x` faster per call** |
| **`[budget-capped]` Cuts** | `22` | **`17`** | **`-22.7%`** (`-5` cuts) |
| **Cold `ace_cache/` Disk Footprint** | `30.70 MB` (`1` dup `batch_fts` DB) | **`21.87 MB`** (`0` dup DBs) | **`-28.8%` disk** |
| **Double-Blind Paired Judge (max `30.0`)** | `29.15 / 30.0` (`0` hall., `1` substantive slip) | **`29.45 / 30.0`** (`0` hall., `0` substantive slips) | **`+0.30` pts — `v0.1.1` Winner** |

- **Double-Blind Quality Breakdown:** Candidate `v0.1.1` (Report Alpha) scored **`29.45 / 30.0`** (`Q1=9.70`, `Q2=9.85`, `Q3=9.90`; `79/79 = 100%` explicit citations valid, `229/231 = 99.1%` all line tokens exact) vs. Control `v0.1.0` (Report Beta) **`29.15 / 30.0`** (`Q1=9.95`, `Q2=9.50`, `Q3=9.70`). `v0.1.1` eliminated `v0.1.0`'s `SPIRVUtils.ShaderReleaser` inner-class span slip (`L173–L185` vs. `L175–L184`), caught all `5/5` test-suite `SPIRV.free()` sites (avoiding `v0.1.0`'s false exclusivity claim), and quantified the full 65-file `fog.glsl` include blast radius.
- **T1 Prefix-Cache Sensitivity Note:** Both arms had identical `Turn-1 PT = 19,639`, and Candidate T1 hit `17,505` shared system-prefix cache tokens from concurrent Control T1 (`cr=0` vs. `cr=17,505`). Excluding Turn 1 isolates pure `T2 -> Final` exploration and synthesis, where `v0.1.1` still wins cleanly (`6` vs. `8` turns, `-0.9% W1`, `-5.7% W2`).

---

## 4. Full Live Multi-File Benchmarks — `v0.1.0` Native Baseline & `v0.1.1` Uncoached Runs

### 4.1 Executive Summary — Combined Multi-File Audit (Task A + Task B)

All runs executed uncoached on the full unmodified model against the 614-file Java/Mixin/Vulkan/GLSL codebase:

| Configuration | Calls | `>200k` Cliff Calls | Total KV Cache Read (`cr`) | Total `W1` | Total `W2` | Total Wall-Clock | Combined Blind Quality (max `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `40` | `15` | `6,775,826` | `2,620,096` | `4,436,223` | `883s` (`14m 43s`) | `84.00 / 90.0` (`1` severe hallucination) |
| Matched-Prefix Baseline | `40` | `12` | `5,758,377` | `2,212,797` | `3,701,044` | `840s` (`14m 00s`) | `84.85 / 90.0` (`0` hall., `8` slips) |
| **AntiLimity `v0.1.0` (Live Native, no verify)** | **`18`** | **`0`** | **`1,213,437`** | **`876,618`** | **`1,151,317`** | **`682s` (`11m 22s`)** | **`84.30 / 90.0`** (`0` hall., `7` slips) |
| **AntiLimity `v0.1.1` (L2-CLI + live `verify` loop)** | `30` | `4` *(0 pre-verify)* | `3,364,770` | `1,535,420` | `2,306,551` | `950s` (`15m 50s`) | **`84.40 / 90.0`** (`+0.40` vs. Default; `221/221` Task A + `434/435` Task B line cites) |

#### Verified Net Reductions vs. Baselines

| Comparison | `W1` Savings | `W2` Savings | KV-Cache Read (`cr`) Reduction | `>200k` Cliff Calls | Wall-Clock Delta |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`v0.1.0` Live Native vs. Default Antigravity** | **`-66.5%` (`2.99x` cheaper)** | **`-74.0%` (`3.85x` cheaper)** | **`-82.1%` (`5.58x` smaller)** | **`15 -> 0` (`-100%`)** | **`-22.8%` (`-201s` faster)** |
| **`v0.1.0` Live Native vs. Matched-Prefix** | **`-60.4%` (`2.52x` cheaper)** | **`-68.9%` (`3.21x` cheaper)** | **`-78.9%` (`4.75x` smaller)** | **`12 -> 0` (`-100%`)** | **`-18.8%` (`-158s` faster)** |
| **`v0.1.1` L2-CLI (+verify) vs. Default** | **`-41.4%` (`1.71x` cheaper)** | **`-48.0%` (`1.92x` cheaper)** | **`-50.3%` (`2.01x` smaller)** | **`15 -> 4` (`-11` cliffs)** | `+7.6%` (`+67s`, incl. CLI startup + verify) |
| **`v0.1.1` L2-CLI (+verify) vs. Matched-Prefix** | **`-30.6%` (`1.44x` cheaper)** | **`-37.7%` (`1.60x` cheaper)** | **`-41.6%` (`1.71x` smaller)** | **`12 -> 4` (`-8` cliffs)** | `+13.1%` (`+110s`, incl. CLI startup + verify) |

### 4.2 Forensic Decomposition: Layer 2B `v0.1.1` L2-CLI vs. Historical `v0.1.0` Live Native

Because Layer 2B ran `v0.1.1` through an isolated CLI bridge with voluntary post-write `graph(verify)` loops while `v0.1.0` was still installed natively on the host, three explicit measured factors account for the raw token difference between Layer 2B `v0.1.1` and historical `v0.1.0` Live Native (whereas Section 3's same-day matched-bridge A/B isolated pure engine gains):

1. **Voluntary Post-Write Verifier 2.0 Loops:** Both `v0.1.1` Layer 2B runs voluntarily invoked `graph(verify)` + `edit_file` passes after drafting — catching and fixing **3 real pre-final hard errors** (`2` nonexistent-symbol errors in Task A and `1` unregistered-mixin hard error + `2` warnings in Task B) — whereas historical `v0.1.0` Live Native runs performed zero post-write verification. Pre-write + write totals were `8` turns / `134,176` PT / `0 >200k` / `450.3k W1` (Task A) and `12` turns / `199,797` PT / **`0 >200k`** / `666.5k W1` (Task B). Post-write verify accounted for `23.0%` (`134.7k W1`, `6` turns) of Task A `W1` and `29.9%` (`283.9k W1`, all `4` `>200k` calls) of Task B `W1`.
2. **Host Turn-1 Base Prompt Growth:** Between the earlier `v0.1.0` baseline capture and the `v0.1.1` evaluation day, host Turn-1 base prompt grew by `+9.5k` tokens (`10.0k–10.2k` -> `19.6k–19.7k` PT). Task B's actual exploration delta (`180,088` tokens) matched historical `v0.1.0` (`179,808` tokens) within `+0.16%`.
3. **CLI-Bridge Handicap:** Invoking `v0.1.1` via `run_command` incurred cold Python startup (`27.3s` / `36.5s` tool wall), live host `v0.1.0` non-native `run_command` hook latency (`~148 ms/call`), and shell-wrapper output token overhead — all eliminated once `v0.1.1` is installed natively. Both Layer 2B runs had zero contamination (`0` built-in MCP calls, `0` `read_file` calls, `0` `@h:xx` spills, `0` duplicate `batch_fts` files; cold caches `22.83 MB` and `23.10 MB`).

---

### 4.3 Task A — 3-Part Cross-Layer Lifecycle & Shader Impact Trace

**Scope:** Trace stale Vulkan pipeline-state lifecycles across Java callers and mixins, compute blast radius of a SPIR-V handle leak, and map exact downstream shader impact of modifying `linear_fog_fade` in `fog.glsl`.

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `13` | `190,393` | `0` | `192,431` | `1,348,222` | `34,361` (`19,348`) | `499,058` | `735,652` | `316s` | `28.50 / 30` (`0` hall.) |
| Matched-Prefix Baseline | `11` | `142,391` | `0` | `142,381` | `764,694` | `39,055` (`22,197`) | `414,125` | `567,884` | `325s` | `29.35 / 30` (`0` hall., `3` slips) |
| **AntiLimity `v0.1.0` (Live Native)** | **`7`** | **`101,836`** | **`0`** | **`101,845`** | **`287,044`** | **`31,957` (`19,686`)** | **`290,334`** | **`365,348`** | **`238s`** | **`29.55 / 30`** (`0` hall., `1` slip, `86/86` explicit exact) |
| **AntiLimity `v0.1.1` (L2-CLI + verify)** | `14` | `155,644` | `0` | `164,614` | `1,397,194` | `56,152` (`31,262`) | `585,093` | `850,825` | `411s` | **`29.50 / 30`** (`0` hall., **`0` line slips**, **`221/221`** cites) |

**Key Takeaways (Task A):**
- `v0.1.0` Live Native achieved **-41.8% `W1` (`1.72x`) / -50.3% `W2` (`2.01x`)** and **-24.7% wall-clock** vs. Default (`-29.9% W1` / `-35.7% W2` vs. Matched-Prefix).
- In `v0.1.1` L2-CLI (+verify), live `graph(verify)` caught `2` hard errors before final output, yielding **`0` hallucinations, `0` line-number slips, and `221/221` (`100.0%`) verified citations across 27 files** (`Q1=10.0`, `Q2=9.75`, `Q3=9.75`). In the same-day matched-bridge A/B (Section 3, no verify loop), `v0.1.1` beat `v0.1.0` across turns (`-22.2%`), CR (`-24.7%`), `W2` (`-7.3%`), wall-clock (`-7.5%`), and blind quality (`29.45` vs. `29.15`).

---

### 4.4 Task B — Heavy 5-Deliverable Multi-Subsystem Deep Audit

**Scope:** Produce five cross-module architectural deliverables covering renderer frame/command lifecycles, descriptor/memory reclamation, mixin injection contracts, full shader uniform/include matrix across 65 shaders, and build/test verification gaps.

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `60.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `27` | `366,040` | `15` | `372,164` | `5,427,604` | `66,034` (`22,511`) | `2,121,038` | `3,700,571` | `567s` | `55.50 / 60` (`1` severe hall.) |
| Matched-Prefix Baseline | `29` | `335,381` | `12` | `337,403` | `4,993,683` | `58,365` (`21,601`) | `1,798,672` | `3,133,160` | `515s` | `55.50 / 60` (`0` hall., `5` slips) |
| **AntiLimity `v0.1.0` (Live Native)** | **`11`** | **`189,998`** | **`0`** | **`190,015`** | **`926,393`** | **`60,726` (`27,941`)** | **`586,284`** | **`785,969`** | **`444s`** | **`54.75 / 60`** (`0` hall., `6` slips, `113/113` valid) |
| AntiLimity `v0.1.0` (VerifyLoop) | `19` | `217,556` | `4` | — | — | — | `923,541` | `1,440,208` | `535s` | `50.50 / 60` (`2` hall.) |
| **AntiLimity `v0.1.1` (L2-CLI + verify)** | `16` | `234,175` | `4` *(0 pre-verify)* | `240,343` | `1,967,576` | `74,259` (`30,875`) | `950,326` | `1,455,727` | `539s` | **`54.90 / 60`** (**`D1=12/12`, `D2=12/12`**, **`434/435` line cites**) |

**Key Takeaways (Task B):**
- `v0.1.0` Live Native eliminated all `>200k` context cliffs (`15 -> 0` Default, `12 -> 0` Matched-Prefix), cutting `W1` by **-72.4% (`3.62x`)** and `W2` by **-78.8% (`4.71x`)** vs. Default (`-67.4% W1` / `-74.9% W2` vs. Matched-Prefix) while running **-21.7% faster**.
- `v0.1.1` L2-CLI (+verify) cut `W1` by **-55.2%** and `W2` by **-60.7%** vs. Default (`-47.2% W1` / `-53.5% W2` vs. Matched-Prefix), remained at **`0 >200k` cliffs through write completion (`199,797` PT)**, caught `1` unregistered-mixin hard error + `2` warnings via live `graph(verify)`, and scored **`54.90 / 60`** (`D1=12/12`, `D2=12/12`, `434/435 = 99.8%` line citations exact; `1` extrapolated fixture filename, `0` fabricated Java classes/methods/Mixins/Gradle tasks) — **`+4.40` pts higher** than `v0.1.0` VerifyLoop (`50.50/60`) in fewer turns (`16` vs. `19`).

---

### 4.5 Task C — Copy-on-Write Branch Isolation & Atomic `patch_verify` Lifecycle

**Scope:** Isolate a multi-file bug fix in a CoW shadow branch, apply edits + verify tests atomically via `mcp_ace_exec(action="patch_verify")`, merge cleanly into workspace, and test full rollback (`revert`) with zero `__pycache__/*.pyc` drift.

| Configuration | Calls | Max Prompt | `>200k` | `W1` | `W2` | Wall-Clock | Isolation & Verification Result |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default (direct edit, no isolation) | `6` | `29,960` | `0` | `65,745` | `87,838` | `51s` | `4/4` tests; edits directly mutate main workspace (no rollback safety) |
| **AntiLimity `v0.1.0` (Full CoW Lifecycle + Atomic `patch_verify`)** | `9` | `29,692` | `0` | `94,464` | `126,852` | `145s` | `4/4` tests via atomic `patch_verify` (`26ms + 152ms`), `PRE=1 -> MERGE=0 -> REV=1`, **`0` `.pyc` drift** |

> **v0.1.1 Engine Upgrade (Section 2.3):** `v0.1.1` cuts create-to-merge CoW workflow calls by `-25%` (`4 -> 3` calls via composite `verify_and_maybe_merge(auto_merge=True)`), accelerates execution **`3.16x`** (`951.0 ms -> 301.1 ms`), and adds zero-mutation `patch_verify(cmd="dry_run")` diff preview. On tiny 1–2 file fixes, transactional CoW still carries small overhead vs. direct unisolated edits; CoW pays off on risky refactors and parallel worker edits where rollback integrity prevents broken workspaces.

---

### 4.6 Task D — Long Multi-Stage Session (PCSC Predictive Handoff vs. Continuous Control)

**Scope:** Execute a multi-phase deep repository security/correctness audit that exceeds `400k` prompt tokens in a continuous thread, comparing against predictive Proof-Carrying State Capsule (`pack_handoff`) split-handoff (`Stage 1 -> pack_handoff -> fresh Stage 2`).

| Configuration | Calls | Max Prompt | `>200k` Cliff Calls | Total `cr` | Total `W1` | Total `W2` | Blind Head-to-Head Score (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Continuous Single-Thread Control | `23` | `431,892` | `12` | `4,446,361` | `2,351,544` | `3,735,578` | `23.35 / 30` (Study A; `1` concrete bug caught in Phase 3) |
| **AntiLimity `v0.1.0` PCSC Handoff (`Stage 1 + Stage 2`)** | `28` (`17 + 11`) | `197,463` / `191,764` | **`0`** | `2,739,557` (`-38.4%`) | **`1,464,437` (`-37.7%` / `1.61x`)** | **`2,034,397` (`-45.5%` / `1.84x`)** | `22.50 / 30` (Study B; **Phase 3 `+1.90` pts, `13` concrete bugs caught vs. `1`**) |

**Key Takeaways (Task D):**
- **Zero `>200k` cliff calls** across the entire two-stage audit (`197.5k` and `191.8k` peaks vs. `431.9k` and `12` cliff calls in Control), cutting `W1` by **`-37.7%` (`1.61x`)** and `W2` by **`-45.5%` (`1.84x`)** including every handoff token.
- **Note on Wall-Clock:** Stage 1 (`540s`) and Stage 2 (`636s`) ran sequentially (`1,176s` combined vs. `735s` single-thread control), trading wall-clock latency for `-37.7%` to `-45.5%` quota savings and deeper Phase 3 bug detection (`13` vs. `1`).
- **v0.1.1 Engine Upgrade (Section 2.3):** Heavy 14-file `PCSC` `brief` dropped from `9,219 B` (`1` `@h:01` spill, `12.51 ms`) to **`9,102 B` (`0` spills, `3.25 ms`, `3.9x` faster)** alongside self-validating `repo_world_snapshots`.

---

## 5. Micro-Benchmarks & Overhead Boundaries

| Subsystem | Measured Metric (`v0.1.1`) | Notes |
| :--- | :--- | :--- |
| **Eager MCP Schema Payload** | **`3,316 B`** (`6` eager tools + `2` lazy) | `-3 B` vs. `v0.1.0`; hard `9,600 B` output cap prevents IDE middle-truncation |
| **Native C++20 Hook Hot Path** | **`11.2–22.3 ms` p50** across 12 native tools (`12.4 ms` steady `pre_invocation`) | Static-CRT `/MT`, `/DEBUG:NONE`, strictly 3 OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`); `6.6x–13.25x` faster on 5 newly-native tools + paginated `read_file` |
| **16-Way Parallel SQLite Contention** | **`46.91 ms` p50 / `119.51 ms` p95** (`0/320` drops) | `7.8x` faster p50 / `4.4x` faster p95 vs. `v0.1.0`; atomic corrupt-DB triplet self-heal |
| **Warm Unified FTS5 `grep` & `manifest`** | **`22.3–31.5 ms` warm `grep` · `22.3 ms` warm `manifest`** | `15.4x–20.6x` faster vs. `v0.1.0`; `-33.3%` total (`-49.1%` FTS5) cache disk footprint |
| **JVM Bytecode Introspection (`ext_type`)** | **`~0.33 ms` warm in-process** (`3.4–6.6 ms` stdio JSON-RPC) | Direct `.jar`/`.jmod` `JVMS §4` parser (`javap`-free) with ephemeral `ZipFile` reads (`0 WinError 32`) |
| **Automated Verification Suites** | **`100%` pass (`0` failures)** | Unskipped hygiene auditor, core/security (`7/7`), isolated E2E installer/upgrade (`7/7`), and Tier A stress & gates (`G1–G9`) |

---

## 6. Known Limitations & Measurement Boundaries

1. **Zero Fabrication / Zero Synthetic Adjustment:** Every token count, weighted cost, wall-clock duration, latency, disk size, and blind-judge score is an exact raw measurement from Antigravity conversation protobuf DBs (via `agy_quota_audit.py`, calibrated bit-for-bit against historical baselines) and isolated benchmark harnesses.
2. **Server-Side Billing Opacity:** `W1` and `W2` are transparent mathematical proxies over exact local SQLite telemetry (`in`, `cr`, `out`, `think`, `>200k`). Actual provider quota deductions may weigh cache hits, output tokens, or context tiers differently.
3. **Native Hook Measurement Boundary:** Interleaved hook benchmarks ran installed `v0.1.0` against ZIP-extracted `v0.1.1` in `%TEMP%` under active Windows Defender (`MsMpEng`), producing a `+6–8 ms` offset on already-native calls (`mcp_ace_read`, `read_file` p1, `post_tool(.json)`) while newly-native tools still improved `6.6x–13.25x` and 16-way SQLite contention improved `7.8x` p50 / `4.4x` p95.
4. **Task-Type Variance & Output-Token Floor:** Savings are largest on large multi-file repositories, deep architectural audits, cross-module refactors, and long sessions that would otherwise cross `200k` tokens. Once KV-cache reads drop by `4.75x–5.58x`, `51.3%–57.5%` of remaining `W1` cost comes from model output and reasoning tokens (`5x out`), which AntiLimity intentionally never compresses or throttles.
5. **Platform Scope:** The native `quota_guard_fast.exe` hook binary targets **Windows x64** (MSVC C++20 `/MT` + `winsqlite3.dll` + `bcrypt.dll`). The Python ACE MCP semantic engine (`ace_mcp.py` and modules) is standard cross-platform Python 3.10+ (`3.12` recommended for bundled offline `vendor_py312` grammars; first-class stdlib fallback delivers `100%` recall/precision across 7 tested languages when Tree-sitter wheels are absent).
