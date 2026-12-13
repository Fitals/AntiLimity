# Benchmarks & Methodology (`AntiLimity v0.1.2`)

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

1. **Same Real-World Codebase:** Deterministic engine benchmarks, controlled head-to-head A/B runs, and full live Tasks A, B, and D ran read-only against the same **614-file Java / Forge Mixin / Vulkan / GLSL** rendering repository (~70k LOC, 76 shader program JSONs, 65 `fog.glsl` shader includers, cross-module JVM + native bindings), complemented in `v0.1.2` by a **5,000-file synthetic polyglot monorepo** (Java/Python/TS/Rust/Go/C++/GLSL), 16-way/32-way SQLite WAL contention bursts, non-git CoW merge repos, and polyglot external-archive harnesses.
2. **Matched-Bridge Same-Day Controlled A/B:** Alongside stock Default Antigravity and the historical Matched-Prefix Baseline, `v0.1.2` was benchmarked head-to-head against `v0.1.1` on the same day on heavy **Task B** through an identical isolated CLI bridge with cold caches, exact `T1 cr=0` symmetry (`Turn-1 PT = 19,785` vs. `19,776`, `-9` tok from `-22 B` eager schema reduction), `0` built-in MCP/`read_file` contamination, and bit-for-bit DB-vs-transcript cross-checks (`db_vs_transcript_exact_match=True`).
3. **Zero Task Coaching:** All live full-model runs used zero task-specific hints or coaching — only standard tool schemas and operational playbooks.
4. **Independent Blind Quality Auditing:** Separate adversarial critic agents graded anonymized deliverables directly against source files line-by-line without knowing which configuration produced which report, verifying explicit `file:L...` citations and counting hallucinations and factual slips.

---

## 2. `AntiLimity v0.1.2` vs. `v0.1.1` — Layer 1 Deterministic Engine, Monorepo & Native Hook Proof

Both `AntiLimity-v0.1.1-win64.zip` and `AntiLimity-v0.1.2-win64.zip` were extracted cleanly into isolated temporary staging directories (`PYTHONDONTWRITEBYTECODE=1`, isolated `ACE_CACHE_DIR` / `QUOTA_GUARD_STATE_DB` / `TEMP`) and benchmarked side-by-side on an identical Windows x64 host.

### 2.1 Headline Verified Improvements (`v0.1.2` vs. `v0.1.1`)

| Dimension | `v0.1.1` Measured | `v0.1.2` Measured | Verified Delta |
| :--- | :---: | :---: | :--- |
| **MCP Eager Wire Schema (6 tools)** | `3,316 B` | **`3,294 B`** | **`-22 B`** (`<= 3,316 B` cap) |
| **Warm `graph(manifest)` (614-file repo, 7-run p50)** | `40.961 ms` | **`0.485 ms`** | **`84.46x` faster** (+per-mixin `S/O/I/R`, `tools/`, workspaces) |
| **Warm `graph(dossier)` / `graph(impact)` (7-run p50)** | `79.949 ms` / `74.586 ms` | **`4.758 ms` / `6.826 ms`** | **`16.80x` / `10.93x` faster** (+`path`, `READS_FIELD`, `depth=2`) |
| **Warm `grep` Regex `a\|b\|c` Alternation (7-run p50)** | `227.029 ms` | **`16.046 ms`** | **`14.15x` faster** (3-query batch `60.739 -> 16.147 ms`, `3.76x`) |
| **Report Citation Verifier 2.5 (6 Blind Defect Classes)** | `1 / 6` caught (`44.355 ms` clean) | **`6 / 6` caught (`8.934 ms` clean, `0` FP EN/RU)** | **Full `6/6` detection, `4.96x` faster** |
| **AST-Snapped `read(lines, max_bytes=2000)`** | Raw mid-method cut (`L133`, `16.096 ms`) | **Clean AST snap (`L131`) + `[remaining]` (`8.291 ms`)** | **Zero mid-method cuts, `1.94x` faster** |
| **5,000-File Monorepo Warm Fingerprint (5-run p50)** | `31.118 ms` (`os.scandir` walk) | **`0.029 ms`** (`Win32RepoWatcher` active) | **`1,073.0x` faster** (`0 WinError 32` on `rmtree`) |
| **5,000-File Monorepo Warm `manifest` / `dossier` / `grep`** | `80.925` / `95.758` / `93.767 ms` | **`0.476` / `4.675` / `5.868 ms`** | **`170.0x` / `20.48x` / `15.98x` faster** (cold `grep` `49.6s -> 3.4s`) |
| **5,000-File Monorepo 1-File NTFS Edit Delta Sync** | `dossier` `389.197 ms` / `grep` `165.378 ms` | **`dossier` `113.326 ms` / `grep` `22.088 ms`** | **`3.43x` / `7.49x` faster** (`watch_delta_ok`, 100% visible) |
| **Native C++20 Tier-0 Validators (`.toml`/`.xml`/`.svg`/`.yaml`)** | `18` spawns `.toml`/`.xml`; `.svg`/`.yaml` unchecked | **`0` Python spawns across all 4; catches all 4 errors** | **Zero-spawn 4-format Tier-0 coverage** |
| **Native C++20 `PreInvocation` on 2 MB Transcript (Steady / 2 KB Delta)** | `293.136 ms` / `307.891 ms` | **`14.842 ms` / `32.562 ms`** (`O(delta)` EOF exact) | **`19.75x` / `9.46x` faster** |
| **4 Newly-Native C++20 Hook Paths (`memory`, `subagent`, `&&`, `PostInv`)** | `283.072–293.740 ms` (`3/3` Py spawns) | **`11.765–25.642 ms` (`0/3` Py spawns)** | **`11.38x–24.06x` faster** |
| **16-Way & 32-Way Concurrent SQLite WAL Bursts (`0` Drops Both)** | 16w p95 `867.078 ms` / 32w p95 `1,479.885 ms` | **16w p95 `115.618 ms` / 32w p95 `168.036 ms`** | **`7.50x` / `8.81x` faster p95** (`2.70x–2.88x` wall) |
| **Pure-Python 3-Way CoW Merge + Gate 1.5 + `conflict_mode`** | Fails without `git.exe`; mutates broken syntax; no markers | **Zero-subprocess 3-way merge; Gate 1.5 block; markers + revert** | **Git-free 3-way merge + pre-mutation AST gate** |
| **External-Type Oracle 2.0 (`.jar`/`.pyi`/`.whl`/`.d.ts` + Zip-Bomb)** | `1 / 6` (`Record` only; zip-bomb throws `ValueError`) | **`6 / 6` (`Record` + annots + `.pyi`/`.whl`/`.d.ts` + safe reject)** | **Polyglot oracle + zip-bomb immunity** |
| **Same-Day Controlled Live Full-Model Task B A/B** | `16` turns · `5` `>200k` · `1.15M` W1 · `1.73M` W2 · `595s` · `41` raw cuts · `55.75/60` | **`14` turns · `1` `>200k` · `842.1k` W1 · `1.18M` W2 · `517s` · `2` raw cuts (`47` AST snaps) · `55.00/60`** | **`-26.66%` W1 (`1.36x`), `-31.66%` W2 (`1.46x`), `-80.0%` cliffs, `-13.11%` wall, `-95.12%` raw cuts, `99.5%` explicit cites** |

### 2.2 Persistent Stdio JSON-RPC MCP on 614-File Graphics Repo (`v0.1.1` vs. `v0.1.2`)

- **Wire Schema:** Eager 6-tool schema dropped **`3,316 B -> 3,294 B`** (`-22 B`; total 8-tool schema `4,347 B -> 4,414 B`).
- **Warm 7-Run Medians (same persistent stdio server, 2 warmups):**
  - `graph(dossier, "Pipeline.onResourceFreed")`: `79.949 ms` (`p95 98.714`) -> **`4.758 ms`** (`p95 5.574`, **`16.80x`**)
  - `graph(impact, "Pipeline.onResourceFreed")`: `74.586 ms` (`p95 78.149`) -> **`6.826 ms`** (`p95 7.878`, **`10.93x`**)
  - `graph(manifest)`: `40.961 ms` (`p95 52.517`) -> **`0.485 ms`** (`p95 1.887`, **`84.46x`**)
  - `graph(verify)` clean EN/RU: `44.355 ms` (`p95 63.986`) -> **`8.934 ms`** (`p95 21.398`, **`4.96x`**)
  - `grep` 3-query batch (`onResourceFreed`, `RenderTargetMixin`, `fogShapeIndex`): `60.739 ms` (`p95 70.628`) -> **`16.147 ms`** (`p95 21.183`, **`3.76x`**)
  - `grep` regex `a|b|c` alternation: `227.029 ms` (`p95 246.176`) -> **`16.046 ms`** (`p95 21.242`, **`14.15x`**)
  - `read(mode="lines", max_bytes=2000)` on `Renderer.java:100-400`: `16.096 ms` -> **`8.291 ms`** (**`1.94x`**). `v0.1.1` truncated raw mid-method at `L133` (`[budget-capped]`); `v0.1.2` snapped cleanly before `allocateCommandBuffers` at `L131` with `[snapped at L131/977L; remaining: allocateCommandBuffers(L132-170), createSyncObjects(L172-214), +7 more | next: ...]`.
- **New Semantic Capabilities Head-to-Head (`v0.1.1` -> `v0.1.2`):**
  - `graph(action="path", target="Renderer.cleanUpResources -> Pipeline.onResourceFreed")`: `v0.1.1` error (`120 B`) -> **`v0.1.2` `6.651 ms`** (`666 B`, `found=true`, `shortest_hops=3` via `Drawer.cleanUpResources` -> `MemoryManager.freeBuffer`).
  - `query_field_access` (`bundle op="field_access"`, `GlTexture.vulkanImage`): `v0.1.1` unsupported (`92 B`) -> **`v0.1.2` `9.453 ms`** (`1,898 B`), surfacing both `READS_FIELD` and `WRITES_FIELD`.
  - `dossier(depth=2)` on `Pipeline.onResourceFreed`: `v0.1.1` ignored `depth=2` (`72.769 ms`, `2,017 B` vs. `2,019 B` at `depth=1`) -> **`v0.1.2` `8.673 ms`**, expanding `2,172 B -> 3,341 B` with 2nd-hop callers/callees.
  - `grep` structural filters: `v0.1.1` returned `0` hits across all 5 prefixes -> **`v0.1.2`** matched `def:PipelineManager` (`21.200 ms`), `def:linear_fog_fade` (`16.408 ms`), `call:onResourceFreed` (`6.744 ms`, `MemoryManager` + `VulkanImage`), and `comment:moj_import` (`7.610 ms`, `rendertype_clouds.fsh`). *(Honest modifier note: `def:onResourceFreed` on Java `public static void onResourceFreed()` returned `0` hits in `4.352 ms` because `ace_fts._DECL_KEYWORD_RE` captures `void` after `static` when contract windows are absent.)*
  - **Manifest 2.5:** `v0.1.1` (`4,415 B`, no per-mixin hook counts, no `tools/`, no `Workspaces`) -> **`v0.1.2` (`4,486 B`)** surfaces generic `IMixinConfigPlugin` rules, per-mixin `S/O/I/R` hook counts (`Mixin Hooks (top 8/109)`), `Tools/Validators (14)`, and `Workspaces (1)`.
  - **Verifier 2.5:** On the 6-defect blind audit probe, `v0.1.1` caught `1/6` (`SHADOW_COUNT_CONTRADICTION` only, `44.925 ms`) while **`v0.1.2` caught `6/6`** (`MISSING_GLOB_EXPANSION`, `INVALID_SHORTHAND_PATH`, `SHADOW_COUNT_CONTRADICTION`, `MIXIN_HOOK_COUNT_CONTRADICTION`, `MIXIN_METHOD_ANNOTATION_MISMATCH`, `PROSE_SYMBOL_COMMENT_ONLY`) in **`14.163 ms`**, with **`0` hard errors and `0` warnings** (`0%` FP) on the clean bilingual EN/RU probe (`8.934 ms` warm p50).
  - **Repo World Model 2.0:** `memory(brief, scope="repo:...", query="...")` dropped from `55.851 ms` / `52.039 ms` (`3,100 B`) in `v0.1.1` to **`21.345 ms` / `24.251 ms`** (`1,387 B` / `1,355 B`, both `<= 2,500 B`) in `v0.1.2`, with `0` spills, `0` false `[WORLD_DRIFT]`, `[FRESH]`, and relevance-ranked invariants inline.
  - **PCSC v2.2 (14-file capsule):** Upgraded `body_sha1` (`v0.1.1`: `pack 349.898 ms / 8,681 B`, `brief 19.921 ms / 8,948 B`, `verify 12.707 ms`) -> **`body_sha256` + `v2.2`** (`v0.1.2`: `pack 386.847 ms / 8,687 B`, `brief 14.680 ms / 9,167 B <= 9,200 B`, `0` spills, `verify 12.897 ms`, `PASS (ALL FRESH)`).

### 2.3 5,000-File Synthetic Polyglot Monorepo Scaling (Java/Py/TS/Rust/Go/C++/GLSL)

Staged outside `%TEMP%` (since `v0.1.2` intentionally excludes ephemeral `%TEMP%` directories from `Win32RepoWatcher` pinning) and deleted via `shutil.rmtree` after benchmarking:

| Operation (5,000 Files, 7 Languages) | `v0.1.1` (`p50`) | `v0.1.2` (`p50`) | Verified Speedup |
| :--- | :---: | :---: | :--- |
| **Warm Repo Fingerprint (5-run)** | `31.118 ms` (`os.scandir`) | **`0.029 ms`** (`Win32RepoWatcher`) | **`1,073.0x` faster** (`0 WinError 32` on `rmtree`, `1,775.02 ms`) |
| **Warm `graph(manifest)` (5-run)** | `80.925 ms` (cold `9,632.903 ms`) | **`0.476 ms`** (cold `2,351.768 ms`) | **`170.0x` warm** (`4.10x` cold) |
| **Warm `grep` (5-run)** | `93.767 ms` (cold `49,563.058 ms`) | **`5.868 ms`** (cold `3,389.987 ms`) | **`15.98x` warm** (`14.62x` cold) |
| **Warm `graph(dossier)` (5-run)** | `95.758 ms` (cold `6,818.016 ms`) | **`4.675 ms`** (cold `6,140.065 ms`) | **`20.48x` warm** |
| **1-File External NTFS Edit -> `dossier` (3 trials)** | `389.197 ms` (`incremental_ok`) | **`113.326 ms`** (`watch_delta_ok`) | **`3.43x` faster**, 100% immediate visibility |
| **1-File External NTFS Edit -> `grep` (3 trials)** | `165.378 ms` | **`22.088 ms`** | **`7.49x` faster**, 100% immediate visibility |

### 2.4 Interleaved Native C++20 Hooks & WAL v10 Concurrency (`v0.1.1` `388,096 B` vs. `v0.1.2` `483,840 B`)

| Hook / Workload | `v0.1.1` `p50` (`p95`) | `v0.1.2` `p50` (`p95`) | Speedup / Result |
| :--- | :---: | :---: | :--- |
| **`post_tool` Tier-0 `.toml` (15 runs + spy)** | `33.080 ms` (`18` Py spawns) | **`28.596 ms` (`0` spawns)** | **`1.16x`**, catches `TOMLSyntaxError` (`0` spawns) |
| **`post_tool` Tier-0 `.xml` (15 runs + spy)** | `33.049 ms` (`18` Py spawns) | **`25.900 ms` (`0` spawns)** | **`1.28x`**, catches `XMLSyntaxError` (`0` spawns) |
| **`post_tool` Tier-0 `.svg` (15 runs + spy)** | `28.013 ms` (unvalidated) | **`24.975 ms` (`0` spawns)** | **`1.12x`**, catches `XMLSyntaxError` (`0` spawns) |
| **`post_tool` Tier-0 `.yaml` (15 runs + spy)** | `29.275 ms` (unvalidated) | **`30.992 ms` (`0` spawns)** | **`0.94x`**, catches `YAMLSyntaxError` (`0` spawns) |
| **`pre_invocation` 2 MB Transcript (Steady)** | `293.136 ms` (`300.289 ms`) | **`14.842 ms` (`19.912 ms`)** | **`19.75x` faster** (Tier-0 `0 B` cursor match) |
| **`pre_invocation` 2 MB Transcript (2 KB Delta)** | `307.891 ms` (`325.990 ms`) | **`32.562 ms` (`37.198 ms`)** | **`9.46x` faster** (`SetFilePointerEx` EOF `2,085,257 B`, `step=524`) |
| **`pre_tool(mcp_ace_memory)`** *(newly native)* | `293.740 ms` (`3/3` spawns) | **`25.375 ms` (`0/3` spawns)** | **`11.58x` faster** |
| **`pre_tool(define_subagent)`** *(newly native)* | `286.065 ms` (`3/3` spawns) | **`24.932 ms` (`0/3` spawns)** | **`11.47x` faster** |
| **`pre_tool(run_command` PS5.1 `&&`)** *(newly native)* | `291.876 ms` (`3/3` spawns) | **`25.642 ms` (`0/3` spawns)** | **`11.38x` faster** (identical rewrite JSON) |
| **`post_invocation` Prose Mention** *(newly native)* | `283.072 ms` (`3/3` spawns) | **`11.765 ms` (`0/3` spawns)** | **`24.06x` faster** |
| **16-Way Concurrent SQLite WAL (256 calls)** | `85.788 ms` (`867.078 ms`) · `5.030s` | **`61.928 ms` (`115.618 ms`) · `1.860s`** | **`7.50x` p95, `2.70x` wall, `0/256` drops** |
| **32-Way Concurrent SQLite WAL (384 calls)** | `186.791 ms` (`1,479.885 ms`) · `7.492s` | **`85.365 ms` (`168.036 ms`) · `2.599s`** | **`8.81x` p95, `2.88x` wall, `0/384` drops** |

### 2.5 Pure-Python 3-Way CoW Merge, 4-Worker Bounded VM Pool & External Oracle 2.0

- **Pure-Python 3-Way CoW Merge + Gate 1.5 + `conflict_mode`:**
  - Without `git.exe` on `PATH`, `v0.1.1` crashed with `FileNotFoundError [WinError 2]` spawning `git merge-file`, whereas **`v0.1.2` auto-merged non-overlapping edits cleanly in pure Python (`both_edits_present=True`)**. (With `git.exe` on `PATH`, both auto-merged cleanly.)
  - **Gate 1.5 AST syntax check:** `v0.1.1` wrote syntax-broken Python directly onto primary disk (`primary_disk_unmodified=False`); **`v0.1.2` aborted at `gate=1.5` (`primary_disk_unmodified=True`)**.
  - **`conflict_mode="markers"` + `revert_branch`:** unsupported in `v0.1.1`; **`v0.1.2`** aborted cleanly in `fail` mode, wrote standard `<<<<<<<`/`=======`/`>>>>>>>` conflict markers in `markers` mode, and restored exact original SHA-256 on `revert_branch`.
- **4x Parallel `mcp_ace_vm` Pool:** Both `v0.1.1` (`single=525.972 ms`, `4x p50=600.325 ms`, `3.50x`, unbounded `max_idle=4`) and **`v0.1.2`** (`single=539.287 ms`, `4x p50=595.792 ms`, `3.62x`) ran 4 concurrent CPU-bound calls in parallel; **`v0.1.2` enforces a hard `BoundedSemaphore(4)` (`max_active=4`) cap, `192 MiB` RSS worker recycle, and verified `G.field_access`, `G.mixin_map`, and `S.diff` APIs**.
- **External Oracle 2.0:** Against a freshly compiled Java 17 `@BenchTag`/`@Deprecated` `record` `.jar`, Python `.pyi`/`.whl`, TypeScript `.d.ts`, and a 12 MiB zero-filled zip-bomb `.jar`: `v0.1.1` passed `1/6` (`jar_record=True`, `annotations`/`pyi`/`whl`/`dts`=`False`, zip-bomb threw `ValueError`), while **`v0.1.2` passed `6/6`** (including zero-crash safe zip-bomb rejection).

---

## 3. Same-Day Controlled Full-Model Head-to-Head A/B on Heavy Task B (`v0.1.0` vs. `v0.1.1` vs. `v0.1.2`)

All three shipping-ZIP arms (`v0.1.0`, `v0.1.1`, `v0.1.2`) executed on the same day on the **full unmodified model** through the identical isolated CLI bridge against the 614-file graphics codebase (5-deliverable deep architectural audit), with cold isolated caches, zero coaching, **`T1 cr=0` on all three arms** (`Turn-1 PT = 19,783` / `19,785` / `19,776`), `0` built-in MCP/`read_file` contamination, and bit-for-bit DB-vs-transcript cross-check.

| Metric | Control `v0.1.0` | Control `v0.1.1` | Candidate `v0.1.2` | Exact Raw Delta (`v0.1.2` vs. `v0.1.0` / `v0.1.1`) |
| :--- | :---: | :---: | :---: | :--- |
| **LLM Turns** | `13` | `16` | **`14`** | `+1` (`+7.7%`) vs `0.1.0` / **`-2` (`-12.50%`)** vs `0.1.1` |
| **Weighted Cost `W1`** | `1,130,032.0` | `1,148,171.4` | **`842,059.0`** | **`-25.48%` (`1.34x`) vs `0.1.0` · `-26.66%` (`1.36x`) vs `0.1.1`** |
| **Weighted Cost `W2`** | `1,605,692.0` | `1,728,364.0` | **`1,181,129.0`** | **`-26.44%` (`1.36x`) vs `0.1.0` · `-31.66%` (`1.46x`) vs `0.1.1`** |
| **T2->Final `W1` / `W2` (T1 Prefix-Neutral)** | `1,093,694.0` / `1,566,043.0` | `1,112,961.4` / `1,690,069.0` | **`809,238.0` / `1,145,699.0`** | **`-26.01%` / `-27.29%` W1 · `-26.84%` / `-32.21%` W2** |
| **Uncached Input (`in`) / KV-Cache Reads (`cr`)** | `249,877` / `1,549,538` (`86.11%`) | `232,271` / `2,063,568` (`89.88%`) | **`201,247` / `1,431,032` (`87.67%`)** | **`-19.46%` / `-13.36%` `in` · `-7.65%` / `-30.65%` `cr`** |
| **Output (`out` = `think` + `vis`)** | `74,655` (`31,691` + `42,964`) | `74,580` (`29,664` + `44,916`) | **`67,139` (`22,694` + `44,445`)** | **`-10.07%` / `-9.98%` `out` (`-28.39%` / `-23.50%` `think`)** |
| **Peak Prompt (`max_pt`) / `>200k` Cliffs** | `249,856` (`4` turns) | `230,197` (`5` turns) | **`201,224` (`1` turn)** | **`-19.46%` / `-12.59%` peak · `-75%` / `-80%` cliffs** |
| **End-to-End Wall Clock** | `607.0 s` | `595.0 s` | **`517.0 s`** | **`-90.0 s` (`-14.83%`) vs `0.1.0` · `-78.0 s` (`-13.11%`) vs `0.1.1`** |
| **Traced Bridge Calls / Tool Inflow** | `68` (`0` err) / `516.6 KB` | `62` (`+1` rc=2) / `463.9 KB` (`454,964 B` resp) | **`53` (`0` err) / `396.7 KB` (`388,990 B` resp)** | **`-22.06%` / `-14.52%` calls · `-23.21%` / `-14.50%` inflow** |
| **Bridge Tool Wall Clock** | — | `29,791.49 ms` (`0` `vm`) | `47,084.69 ms` (`13` cold `vm` = `20.10 s`) | `+58.05%` (`read+grep+graph` flat: `26.85 s` vs. `26.98 s`) |
| **Raw `[budget-capped]` vs. AST-Snapped Cuts** | `20` raw / `0` AST-snapped | `41` raw / `0` AST-snapped | **`2` raw / `47` AST-snapped** | **`-95.12%` raw mid-method cuts** vs `0.1.1` |
| **`@h:xx` Spills (by origin)** | — | `1` (`1` grep, `0` read) | `8` (`2` grep, `6` vm, `0` read) | `+7` (exhaustive `vm` table dumps) |
| **Cold `ace_cache/` Disk Footprint** | — | `22.76 MB` (`22,756,152 B`) | `30.64 MB` (`30,641,896 B`) | `+34.65%` (richer `contracts.db-wal` + `READS_FIELD`) |
| **Double-Blind Paired Judge (max `60.0`)** | *(same-day telemetry control)* | **`55.75 / 60.0`** (`0` hall., `6` slips) | **`55.00 / 60.0`** (`0` hall., `7` slips) | **`-0.75` pts (`-1.25%` band) — Elite Parity** |
| **Judge Explicit `file:L` / All Line Tokens** | — | `101/103` (`98.1%`) / `420/424` (`99.1%`) | **`181/182` (`99.5%`)** / `423/428` (`98.8%`) | **`+1.4%` explicit precision on `1.8x` more cites** |

- **Double-Blind Rubric Breakdown (`v0.1.1` vs. `v0.1.2`):** `D1` `11.75` vs. `11.25`, `D2` `11.75` vs. `11.75` (tie, `0` slips both), `D3` `10.00` vs. `9.25`, **`D4` `10.75` vs. `11.50` (`v0.1.2` wins `+0.75`, `0` slips, `65/65` exact `#include` census)**, `D5` `11.50` vs. `11.25`. Neither arm voluntarily invoked `graph(verify)` (`0` both).
- **Multi-Release Task B Progression:** Compared against historical Default Antigravity (`27` turns, `15` `>200k` cliffs, `2,121,038 W1`, `3,700,571 W2`, `567s`, `55.50/60` with `1` severe hallucination), same-day controlled `v0.1.2` cut `W1` by **`-60.3%` (`2.52x`)**, `W2` by **`-68.1%` (`3.13x`)**, and `>200k` cliffs from `15 -> 1` even under the `+9.6k` larger host Turn-1 prompt and cold CLI-bridge handicap.

---

## 4. `AntiLimity v0.1.1` vs. `v0.1.0` — Historical Deterministic & Same-Day Task A Proof

### 4.1 Layer 1 Deterministic Improvements (`v0.1.1` vs. `v0.1.0`)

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

### 4.2 Same-Day Controlled Task A Head-to-Head A/B (`v0.1.0` vs. `v0.1.1`)

Both arms ran concurrently on the same day on the full unmodified model through the identical isolated CLI bridge with exact **`Turn-1 = 19,639 PT`** symmetry (`0` token delta) and zero post-write verify loop:

| Metric | Control `v0.1.0` | Candidate `v0.1.1` | Exact Delta |
| :--- | :---: | :---: | :--- |
| **LLM Turns** | `9` | **`7`** | **`-2` (`-22.2%`)** |
| **Weighted Cost `W1`** | `391,579.0` | **`375,114.8`** | **`-4.2%`** (`-16,464.2`) |
| **Weighted Cost `W2`** | `518,790.0` | **`481,076.0`** | **`-7.3%`** (`-37,714.0`) |
| **T2->Final `W1` / `W2` (T1 Prefix-Neutral)** | `359,200.0` / `483,863.0` | **`356,015.3` / `456,307.8`** | **`-0.9%` W1 / `-5.7%` W2** |
| **KV-Cache Reads (`cr`)** | `554,060` | **`417,508`** | **`-24.7%`** (`-136,552`) |
| **Thinking Tokens (`think`)** | `24,350` (`out: 44,102`) | **`21,248`** (`out: 43,335`) | **`-12.7%` thinking** |
| **Wall-Clock Time** | `332.0 s` | **`307.0 s`** | **`-25.0 s` (`-7.5%`, `1.08x`)** |
| **`[budget-capped]` Cuts / Cold Cache** | `22` / `30.70 MB` | **`17` / `21.87 MB`** | **`-22.7%` cuts / `-28.8%` disk** |
| **Double-Blind Paired Judge (max `30.0`)** | `29.15 / 30.0` (`0` hall., `1` substantive slip) | **`29.45 / 30.0`** (`0` hall., `0` substantive slips) | **`+0.30` pts — `v0.1.1` Winner** |

---

## 5. Historical Live Native Baselines vs. Default Antigravity (`v0.1.0` & `v0.1.1`)

### 5.1 Executive Summary — Combined Multi-File Audit (Task A + Task B)

All runs executed uncoached on the full unmodified model against the 614-file Java/Mixin/Vulkan/GLSL codebase:

| Configuration | Calls | `>200k` Cliff Calls | Total KV Cache Read (`cr`) | Total `W1` | Total `W2` | Total Wall-Clock | Combined Blind Quality (max `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `40` | `15` | `6,775,826` | `2,620,096` | `4,436,223` | `883s` (`14m 43s`) | `84.00 / 90.0` (`1` severe hallucination) |
| Matched-Prefix Baseline | `40` | `12` | `5,758,377` | `2,212,797` | `3,701,044` | `840s` (`14m 00s`) | `84.85 / 90.0` (`0` hall., `8` slips) |
| **AntiLimity `v0.1.0` (Live Native, no verify)** | **`18`** | **`0`** | **`1,213,437`** | **`876,618`** | **`1,151,317`** | **`682s` (`11m 22s`)** | **`84.30 / 90.0`** (`0` hall., `7` slips) |
| **AntiLimity `v0.1.1` (L2-CLI + live `verify`)** | `30` | `4` *(0 pre-verify)* | `3,364,770` | `1,535,420` | `2,306,551` | `950s` (`15m 50s`) | **`84.40 / 90.0`** (`+0.40` vs. Default; `221/221` Task A + `434/435` Task B line cites) |

| Comparison | `W1` Savings | `W2` Savings | KV-Cache Read (`cr`) Reduction | `>200k` Cliff Calls | Wall-Clock Delta |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`v0.1.0` Live Native vs. Default Antigravity** | **`-66.5%` (`2.99x` cheaper)** | **`-74.0%` (`3.85x` cheaper)** | **`-82.1%` (`5.58x` smaller)** | **`15 -> 0` (`-100%`)** | **`-22.8%` (`-201s` faster)** |
| **`v0.1.0` Live Native vs. Matched-Prefix** | **`-60.4%` (`2.52x` cheaper)** | **`-68.9%` (`3.21x` cheaper)** | **`-78.9%` (`4.75x` smaller)** | **`12 -> 0` (`-100%`)** | **`-18.8%` (`-158s` faster)** |
| **`v0.1.1` L2-CLI (+verify) vs. Default** | **`-41.4%` (`1.71x` cheaper)** | **`-48.0%` (`1.92x` cheaper)** | **`-50.3%` (`2.01x` smaller)** | **`15 -> 4` (`-11` cliffs)** | `+7.6%` (`+67s`, incl. CLI startup + verify) |
| **`v0.1.1` L2-CLI (+verify) vs. Matched-Prefix** | **`-30.6%` (`1.44x` cheaper)** | **`-37.7%` (`1.60x` cheaper)** | **`-41.6%` (`1.71x` smaller)** | **`12 -> 4` (`-8` cliffs)** | `+13.1%` (`+110s`, incl. CLI startup + verify) |

### 5.2 Task A — 3-Part Cross-Layer Lifecycle & Shader Impact Trace

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `13` | `190,393` | `0` | `192,431` | `1,348,222` | `34,361` (`19,348`) | `499,058` | `735,652` | `316s` | `28.50 / 30` (`0` hall.) |
| Matched-Prefix Baseline | `11` | `142,391` | `0` | `142,381` | `764,694` | `39,055` (`22,197`) | `414,125` | `567,884` | `325s` | `29.35 / 30` (`0` hall., `3` slips) |
| **AntiLimity `v0.1.0` (Live Native)** | **`7`** | **`101,836`** | **`0`** | **`101,845`** | **`287,044`** | **`31,957` (`19,686`)** | **`290,334`** | **`365,348`** | **`238s`** | **`29.55 / 30`** (`0` hall., `1` slip, `86/86` exact) |
| **AntiLimity `v0.1.1` (L2-CLI + verify)** | `14` | `155,644` | `0` | `164,614` | `1,397,194` | `56,152` (`31,262`) | `585,093` | `850,825` | `411s` | **`29.50 / 30`** (`0` hall., **`0` line slips**, **`221/221`** cites) |

### 5.3 Task B — Heavy 5-Deliverable Multi-Subsystem Deep Audit (Multi-Release Table)

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `60.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity (historical) | `27` | `366,040` | `15` | `372,164` | `5,427,604` | `66,034` (`22,511`) | `2,121,038` | `3,700,571` | `567s` | `55.50 / 60` (`1` severe hall.) |
| Matched-Prefix Baseline (historical) | `29` | `335,381` | `12` | `337,403` | `4,993,683` | `58,365` (`21,601`) | `1,798,672` | `3,133,160` | `515s` | `55.50 / 60` (`0` hall., `5` slips) |
| **AntiLimity `v0.1.0` (Live Native, 10k T1)** | **`11`** | **`189,998`** | **`0`** | **`190,015`** | **`926,393`** | **`60,726` (`27,941`)** | **`586,284`** | **`785,969`** | **`444s`** | **`54.75 / 60`** (`0` hall., `6` slips, `113/113` valid) |
| AntiLimity `v0.1.1` (L2-CLI + verify, 19.7k T1) | `16` | `234,175` | `4` *(0 pre-ver)* | `240,343` | `1,967,576` | `74,259` (`30,875`) | `950,326` | `1,455,727` | `539s` | `54.90 / 60` (`D1=12`, `D2=12`, `434/435` cites) |
| AntiLimity `v0.1.1` (Same-Day Controlled Bridge, 19.8k T1) | `16` | `230,197` | `5` | `232,271` | `2,063,568` | `74,580` (`29,664`) | `1,148,171.4` | `1,728,364.0` | `595s` | **`55.75 / 60`** (`0` hall., `6` slips, `98.1%` explicit) |
| **AntiLimity `v0.1.2` (Same-Day Controlled Bridge, 19.8k T1)** | **`14`** | **`201,224`** | **`1`** | **`201,247`** | **`1,431,032`** | **`67,139` (`22,694`)** | **`842,059.0`** | **`1,181,129.0`** | **`517s`** | **`55.00 / 60`** (`0` hall., `7` slips, **`99.5%` explicit**, `D4=11.50`) |

> **Comparability Note:** Direct apples-to-apples comparison is strictly between same-day controlled `v0.1.1` vs. `v0.1.2` (Section 3), because host Turn-1 base prompt grew by `+9.6k` tokens between the earlier `v0.1.0` capture (`~10.1k` PT) and later evaluation days (`~19.8k` PT), and CLI-bridge invocation adds per-call cold Python startup overhead that disappears once installed natively.

### 5.4 Task C — CoW Isolation & Task D — Long Multi-Stage PCSC Handoff

- **Task C (CoW Branch Isolation & Atomic `patch_verify`):** `v0.1.0` executed the full `PRE=1 -> MERGE=0 -> REV=1` lifecycle (`0` `.pyc` drift, `9` turns, `94,464 W1` vs. unisolated direct edit `65,745 W1` without rollback safety). `v0.1.1` cut create-to-merge calls by `-25%` (`3.16x` faster, `951.0 -> 301.1 ms`) and added `cmd="dry_run"`. `v0.1.2` eliminates the `git.exe` subprocess dependency with pure-Python 3-way line merge, adds Gate 1.5 pre-merge AST syntax blocking before touching primary disk, and supports `conflict_mode="markers"` with exact SHA-256 revert.
- **Task D (Long Multi-Stage Session — PCSC Handoff vs. Continuous Single-Thread Control):**

| Configuration | Calls | Max Prompt | `>200k` Cliff Calls | Total `cr` | Total `W1` | Total `W2` | Blind Head-to-Head Score (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Continuous Single-Thread Control | `23` | `431,892` | `12` | `4,446,361` | `2,351,544` | `3,735,578` | `23.35 / 30` (`1` concrete bug in Phase 3) |
| **AntiLimity PCSC Handoff (`Stage 1 + Stage 2`)** | `28` (`17 + 11`) | `197,463` / `191,764` | **`0`** | `2,739,557` (`-38.4%`) | **`1,464,437` (`-37.7%` / `1.61x`)** | **`2,034,397` (`-45.5%` / `1.84x`)** | `22.50 / 30` (**Phase 3 `+1.90` pts, `13` bugs vs. `1`**) |

> **v0.1.2 PCSC & World Model Upgrade (Section 2.2):** PCSC v2.2 upgrades heavy 14-file capsules to per-symbol `body_sha256` (`brief 9,167 B <= 9,200 B`, `0` spills, `14.680 ms`, `verify 12.897 ms`), and Repo World Model 2.0 trims task-scoped `brief` responses from `3,100 B -> 1,355–1,387 B` (`21.3–24.3 ms`) with `0` false `[WORLD_DRIFT]`.

---

## 6. Micro-Benchmarks & Overhead Boundaries (`v0.1.2`)

| Subsystem | Measured Metric (`v0.1.2`) | Notes |
| :--- | :--- | :--- |
| **Eager MCP Schema Payload** | **`3,294 B`** (`6` eager tools + `2` lazy) | `-22 B` vs. `v0.1.1`; hard `9,600 B` output cap prevents IDE middle-truncation |
| **Win32 Watcher Warm Monorepo SLA (5,000 Files)** | **`0.029 ms` fp · `0.476 ms` manifest · `4.675 ms` dossier · `5.868 ms` grep** | `1,073.0x` fp / `170.0x` manifest / `20.48x` dossier / `15.98x` grep; `0 WinError 32` on `rmtree` |
| **Native C++20 Hook Hot Path** | **`11.8–25.6 ms` p50** across 14 native matchers (`14.8 ms` steady / `32.6 ms` 2 KB delta on 2 MB transcript) | Static-CRT `/MT`, `/DEBUG:NONE`, strictly 3 OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`); `0` spawns on `.json`/`.toml`/`.xml`/`.svg`/`.yaml` |
| **16-Way & 32-Way Parallel SQLite WAL v10** | **16w `61.9 ms` p50 / `115.6 ms` p95 · 32w `85.4 ms` p50 / `168.0 ms` p95** | `7.50x` / `8.81x` faster p95 vs. `v0.1.1`; `0` drops across `256` and `384` burst calls |
| **Polyglot External-Type Oracle 2.0 (`ext_type`)** | **`6/6` pass** (Java 17 `Record` + annots, `.pyi`/`.whl`, `.d.ts`, safe zip-bomb reject) | Pure stdlib `JVMS §4` + `ast.parse()` (`0` imports) + `.d.ts` parser with ephemeral `ZipFile` reads |
| **Automated Verification Suites** | **`100%` pass (`0` failures across all 5 suites)** | Unskipped hygiene, core/security (`7/7`, `85` attacks), installer E2E (`8/8`), Tier A gates (`9/9` + `7/7` strict), endurance `E1–E10` (`10/10` strict, `105` `SEC-1..10` vectors) |

---

## 7. Known Limitations, Honest Trade-Offs & Measurement Boundaries

1. **Zero Fabrication / Zero Synthetic Adjustment:** Every token count, `W1`/`W2` weighted cost, cliff count, wall-clock duration, latency median, disk size, and blind-judge score is an exact raw measurement from Antigravity conversation protobuf DBs (via `agy_quota_audit.py`, `db_vs_transcript_exact_match=True`) and isolated benchmark harnesses.
2. **Task B Quality vs. Cost Trade-Off:** On same-day controlled Task B, `v0.1.2` scored `-0.75 pts` below `v0.1.1` (`55.00/60.0` vs. `55.75/60.0`, `1.25%` band, `0` hallucinations both, higher explicit `file:L` precision `99.5%` on `181/182` cites vs. `98.1%` on `101/103`, winning `D4` `11.50` vs. `10.75` with `65/65` `#include` exactness) while delivering `-26.66% W1` (`1.36x`), `-31.66% W2` (`1.46x`), `-80.0% >200k` cliffs (`5 -> 1`), and `-13.11%` wall-clock (`595s -> 517s`).
3. **Cold `ace_cache/` Disk Footprint Trade-Off (`+34.65%`):** On Task B, cold `ace_cache/` grew from `22.76 MB` (`22,756,152 B`) in `v0.1.1` to `30.64 MB` (`30,641,896 B`, `+34.65%`) in `v0.1.2`, driven by richer AST contracts + uncheckpointed `contracts.db-wal` (`4.17 MB`) and selective `READS_FIELD` edges in `graph.db` (`7.52 MB -> 8.97 MB`). Use `agy_quota_audit.py --gc-cache` to checkpoint and prune stale caches.
4. **Cold CLI-Bridge `vm` Wall-Clock Note:** In the controlled Task B run, `v0.1.2` voluntarily executed `13` one-shot cold CLI-bridge `vm` calls (`20.10 s` cumulative startup), lifting tool-call sum from `29.79 s` (`v0.1.1`, `0` `vm` calls) to `47.08 s` (`+58.05%`); non-VM `read+grep+graph` wall stayed flat (`26.85 s` vs. `26.98 s`), and total end-to-end task wall-clock still dropped `-78.0 s` (`-13.11%`). Under native persistent stdio MCP, the 4-worker warm VM pool eliminates cold per-call startup.
5. **Known `grep` `def:` Modifier Edge Case:** Structural `def:` matched class and GLSL declarations (`def:PipelineManager`, `def:linear_fog_fade`) cleanly in `v0.1.2` (vs. `0` hits in `v0.1.1`), while `def:onResourceFreed` on Java `public static void onResourceFreed()` returned `0` hits because `ace_fts._DECL_KEYWORD_RE` captures `void` after `static` when contract windows are absent.
6. **4x Parallel VM Pool Note:** Both `v0.1.1` (unbounded `max_idle=4`) and `v0.1.2` (`BoundedSemaphore(4)` `max_active=4`) execute 4 concurrent CPU-bound calls in parallel (`3.50x` vs. `3.62x`); `v0.1.2` adds the hard active-concurrency bound, `192 MiB` working-set worker recycle, and new `G.field_access`/`G.mixin_map`/`S.diff` APIs.
7. **Defender-Active `%TEMP%` Hook & Watcher Boundaries:** Interleaved native C++20 hooks ran unmodified shipping binaries extracted into `%TEMP%` under active Windows Defender (`MsMpEng`), using pre-settled strict byte-prefix-extended 2 MB transcripts for Tier-1 `O(delta)` timing so Defender on-close scans did not distort `SetFilePointerEx` cursor latency. The 5,000-file monorepo ran outside `%TEMP%` because `Win32RepoWatcher` intentionally excludes ephemeral `%TEMP%` paths.
8. **Server-Side Billing Opacity & Platform Scope:** `W1` and `W2` are transparent proxies over exact local SQLite telemetry (`in`, `cr`, `out`, `think`, `>200k`); actual provider billing weights may differ. Native `quota_guard_fast.exe` targets **Windows x64** (MSVC C++20 `/MT` + `winsqlite3.dll` + `bcrypt.dll`), while the Python ACE MCP engine runs on standard Python `3.10+` (`3.12` recommended for bundled offline `vendor_py312` grammars, with `100%`-recall stdlib fallback when Tree-sitter wheels are absent).
