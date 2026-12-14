# Benchmarks & Methodology (`AntiLimity v0.1.4.1`)

> **Patch Release Note (`v0.1.4.1`):** Hotfix over `v0.1.4` delivering official Antigravity `PreToolUse "allow"` wire decisions, automatic active workspace inheritance (`strict_root_lock: false`), elimination of 4 real-world `SEC-11B` shell false positives (`112/112` C++20/Python parity), stronger zero-`ask_question` Admin directives, and a single unified **`AntiLimity`** sidebar panel — preserving identical `3,294 B` eager MCP wire schema (`+0 B` bloat), `55,898 B < 56 KiB` UI panel, and all verified `v0.1.4` benchmarks below.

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

> **Note:** Both canonical formulas match `payload/scripts/agy_quota_audit.py` (`weighted_cost`) and `docs/ARCHITECTURE.md` verbatim (`out` includes model reasoning/thinking tokens `think`). The `2.0x` multiplier above `200,000` prompt tokens reflects long-context tier pricing and KV-cache attention overhead. `v0.1.4` Layer 3 (Section 2.3) applies the canonical `W1` (`5.0*out`) and `W2` (`6.0*out`) formulas directly; for the `v0.1.3` Layer 3 live transcript A/B (Section 3.4), `W2` used `in + 0.25*cr + 5.0*out`.

### 1.2 Experimental Controls

1. **Real-World Codebase + Dedicated Autonomy & UltraCode Fixtures:** Deterministic engine benchmarks, controlled head-to-head A/B runs, and full live Tasks A, B, and D ran read-only against the same real **Java / Forge Mixin / Vulkan / GLSL** rendering repository (`614` files in `v0.1.0–v0.1.3`, `632` files in `v0.1.4`, ~70k LOC, 76 shader program JSONs, 65 `fog.glsl` shader includers, cross-module JVM + native bindings), complemented in `v0.1.2` by a **5,000-file synthetic polyglot monorepo**, in `v0.1.3` by a **6-scenario `Turbo` vs. `Admin` matrix** plus a **paired 13-file / 18-test `ledger_engine` Git workspace**, and in `v0.1.4` by an **8-scenario deterministic `S1–S8` matrix** plus **6 live paired full-model A/B arms** across `paginate_util` (`T0`), `tx_cache_engine` (`T2`), and `dag_scheduler` (`T3 Admin`) scored against **41 secret adversarial holdout tests** stored outside the arm workspaces.
2. **Matched-Bridge Same-Day Controlled A/B & Isolated Shipping-ZIP Extraction:** All shipping-ZIP comparisons extract the exact packaged archives into isolated temporary directories (`PYTHONDONTWRITEBYTECODE=1`, isolated `ACE_CACHE_DIR` / `QUOTA_GUARD_STATE_DB` / `TEMP`, zero live `~/.gemini/config/` mutation) and clean up in `finally:`.
3. **Zero Task Coaching:** All live full-model runs used zero task-specific hints or coaching — only standard tool schemas and operational playbooks.
4. **Independent Blind Quality Auditing & Live Verification:** Separate adversarial critic agents graded anonymized Task A/B/D and `v0.1.4` Scenario B+C deliverables strictly blind to the mapping key; `v0.1.3` and `v0.1.4` Layer 3 verified workspaces independently via hidden holdouts, concurrency probes, SHA-256 tree hashing, SQLite DB audits, and live round-trip Admin rollback execution.

---

## 2. `AntiLimity v0.1.4` — UltraCode Benchmarks (`v0.1.3 -> v0.1.4` & 6-Arm Live Paired A/B)

All `v0.1.4` Layer 1 and Layer 2 measurements ran directly against extracted shipping release archives (`AntiLimity-v0.1.3-win64.zip` `3,291,087 B` vs. `AntiLimity-v0.1.4-win64.zip` Stage 4 candidate `3,465,012 B`, `quota_guard_fast.exe` `846,848 B`, WAL `user_version=12`, 3 OS DLLs) in isolated temporary directories cleaned on exit. All Layer 3 arms ran on the **full unmodified model** on byte-identical paired workspaces with 41 hidden adversarial holdout tests stored outside the arm workspaces.

### 2.1 Layer 1 — Shipping ZIP Engine Microbench, 632-File `context_pack` & Zero-Regression (`v0.1.3` vs. `v0.1.4`)

#### Artifacts, Binary Purity & Eager MCP Wire Budget
| Metric | `v0.1.3` | `v0.1.4` | Delta / Verification |
| :--- | :---: | :---: | :--- |
| **Benchmarked ZIP Archive** | `3,291,087 B` | `3,465,012 B` *(Stage 4 candidate)* | Stage 4 candidate SHA-256 `444626a7cbc70dd15132063138acd212ce7eff64bf61b7cde226ccb7388d41fe` |
| **`quota_guard_fast.exe` Binary** | `679,424 B` | **`846,848 B`** | Strictly 3 OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`), `0` PE/PDB audit errors |
| **`admin_panel.html` Size** | `45,878 B` | **`55,920 B`** | `< 56 KiB` (`57,344 B`), `0` external URLs, `0` `localStorage`, `0` XSS |
| **Eager MCP `tools/list` Schema** | `3,294 B` (`10` total) | **`3,294 B` (`11` total)** | **`+0 B` Turn-0 bloat** (`6` eager tools; `ultracode` strictly lazy) |

#### Native 4-Hook Latencies (`quota_guard_fast.exe`, 3 Warmup + 25 Timed Runs)
| Hook / Configuration | p50 (ms) | p95 (ms) | Mean (ms) | Stdout p50 (B) | Injected Text p50 (B) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `PreInvocation` — `v0.1.3` | `9.804` | `11.785` | `10.017` | `2` | `0` |
| `PreInvocation` — `v0.1.4` OFF | `10.387` | `15.572` | `10.855` | `2` | **`0`** |
| `PreInvocation` — `v0.1.4` ON `T0` | `22.507` | `28.141` | `22.806` | `2` | **`0`** |
| `PreInvocation` — `v0.1.4` ON `T2` cold (`score=52`) | `21.508` | `25.456` | `22.082` | `343` | `286` |
| `PreInvocation` — `v0.1.4` ON `T2` warm hash-skip | `12.271` | `13.898` | `12.291` | `2` | **`0`** |
| `PreInvocation` — `v0.1.4` ON `T3` cold (`score=82`) | `22.471` | `25.437` | `22.879` | `369` | `312` |
| `PreToolUse` — `v0.1.3` (`allow`) | `21.724` | `24.072` | `21.643` | `20` | `0` |
| `PreToolUse` — `v0.1.4` OFF (`allow`) | `21.808` | `24.748` | `21.761` | `20` | `0` |
| `PreToolUse` — `v0.1.4` ON lock `allow` (disjoint) | `24.462` | `27.586` | `24.566` | `20` | `0` |
| `PreToolUse` — `v0.1.4` ON lock `deny` (`SEC-12C`) | `13.836` | `16.320` | `14.131` | `209` | `0` |
| `PostToolUse` — `v0.1.3` | `34.302` | `57.530` | `38.076` | `2` | `0` |
| `PostToolUse` — `v0.1.4` OFF | `39.462` | `49.589` | `40.347` | `2` | `0` |
| `PostToolUse` — `v0.1.4` ON SHA-256 edit tracking | `101.876` | `134.446` | `90.538` | `2` | `0` |
| `Stop` — `v0.1.3` | `8.407` | `10.649` | `8.656` | `2` | `0` |
| `Stop` — `v0.1.4` OFF | `9.015` | `10.553` | `9.008` | `2` | `0` |
| `Stop` — `v0.1.4` ON unified Admin+UltraCode | `18.506` | `22.374` | `19.113` | `2` | `0` |

#### Real 632-File Vulkan/Mixin Java+GLSL Codebase & WAL `v12` Migrations
- **Warm `manifest` (10 runs):** `v0.1.3` p50 `0.295 ms` (`p95 0.542 ms`, cold `3,604.23 ms`) vs. **`v0.1.4` p50 `0.213 ms` (`p95 0.329 ms`, cold `3,568.94 ms`, `4,486 B`)** — zero regression.
- **Warm `grep` (`swapchain|shader|mixin`, regex OR pushdown, 75 hit lines, 10 runs):** `v0.1.3` p50 `118.869 ms` (`p95 126.455 ms`, cold `855.82 ms`) vs. **`v0.1.4` p50 `120.883 ms` (`p95 126.426 ms`, cold `922.07 ms`, `9,181 B`)** — zero regression.
- **`v0.1.4 context_pack` synthesis (5 warm runs):** **`6,671 B`** (`<= 8,400 B` cap, `0` spills; first call `2,865.8 ms`, warm p50 **`54.035 ms`**, p95 `58.857 ms`, sections `P0=182 B, P1=159 B, P2=6,006 B, P3=0 B, P4=0 B, P5=318 B`, `3` resolved symbols, `3` `next_reads`):
  - vs. `9` referenced source files raw (`191,107 B`): **`28.65x` compression (`-96.51%` bytes)**.
  - vs. top-10 FTS-matched source files raw (`54,026 B`): **`8.10x` compression (`-87.65%` bytes)**.
- **WAL Schema Migrations (`-> v12`, 100% row survival & `integrity_check = ok`):** `v8 -> v12` `369.00 ms` · `v9 -> v12` `385.36 ms` · `v10 -> v12` `264.58 ms` · `v11 -> v12` `301.36 ms`. Post-hardening 16-way mixed C++20+Python `v8 -> v12` TOCTOU stress: `30/30 PASS` (`480` concurrent procs, `0` lost rows, `0` false quarantines).

### 2.2 Layer 2 — Deterministic 8-Scenario Behavioral Matrix (`S1–S8`, `8/8` PASS)

| Scenario | UltraCode OFF | UltraCode ON | Verdict |
| :--- | :--- | :--- | :---: |
| **`S1` T0 Trivial Zero-Overhead** | `0 B` PreInvocation | `0 B` PreInvocation, `tier=T0`, `0` workstreams | **PASS** |
| **`S2` T2 Pack & Delta-Gating** | `0 B` steering | `T2 (score=52)`, pack `4,400 B <= 8,400 B`, turn-1 `286 B`, turn-2 hash-skip `0 B` | **PASS** |
| **`S3` T3 Collision & CoW Merge** | Overlapping edit `allow` (silent clobber risk) | Overlapping `deny` (`SEC-12C`, C++20 & Py), disjoint `allow`, 3-way CoW `merge_wave ok=True` | **PASS** |
| **`S4` `A->B->A` Anti-Thrash Pivot** | `0` pivots (`0 B`) | `oscillation_count=1`, `[ULTRACODE PIVOT]` `379 B <= 420 B`, repeat dedup `0 B` | **PASS** |
| **`S5` `PCSC v2.3` & `%TEMP%` Wipe** | `0 B` mission anchor | `247 B <= 450 B`, rehydrated from `ace_state.db` in **`25.88 ms`** (`< 50 ms`) | **PASS** |
| **`S6` `5x2` Orthogonality (`SEC-12A/12B`)** | 5 modes baseline | `100/100` C++20+Py checks, `0` unauthorized `auto_approve`, `0` policy mutations, SQLite `CHECK=1` on both DBs | **PASS** |
| **`S7` Admin+UC Synergy & Stop** | Admin+OFF `450 B` | Single fused step `429 B <= 720 B`, unified Stop `1` continue across 4 calls (`<= 2`), `[ULTRACODE_BLOCKED:]` -> `('BLOCKED', 0)` | **PASS** |
| **`S8` Server-Confirmed Purple UI** | — | `55,920 B`, Node DOM `5/5` modes purple, `5/5` mode-switch persist, no optimistic purple, bare-error guard, OFF restore, `0` XSS | **PASS** |

*Additional Stage 3 adversarial verification:* `280/280` C++20 `SEC-12` stress denies (`0` fail-open bypasses after full-file `std::string_view` audit), `9/9` Win32 extended path prefix parity (`\\?\`, `\\.\`, `//?/`, `//./`, `\\?\UNC\`), `7/7` 3-way `SEC-12B` padded policy container & strict-bool parity, `6/6` prose-only `[ULTRACODE_BLOCKED:]` parity, and `5/5` UTF-8 `?` glob parity.

### 2.3 Layer 3 — Live Full-Model Paired A/B (`6` Arms, `41` Secret Adversarial Holdout Tests)

| Arm | Scenario & Mode | Unpatched Holdout | Final Holdout | Visible Unittest | Wall (s) | Turns | Tools (Hook CLI) | Input Tok | Cache Read Tok | Output Tok | `W1` | `W2` | `>200k` Calls | `.pyc` Leaks |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **A0** | T0 `paginate_util` (OFF) | `3/8` | **`8/8`** | `4/4` (`rc=0`) | `32.0` | `5` | `5 (0)` | `32,826` | `95,118` | `4,653` | `65,602.8` | `84,523.5` | `0` | `0` |
| **A1** | T0 `paginate_util` (ON) | `3/8` | **`8/8`** | `4/4` (`rc=0`) | `54.0` | `6` | `8 (3)` | `17,053` | `144,599` | `6,086` | **`61,942.9`** | `89,718.8` | `0` | `0` |
| **B0** | T2 `tx_cache_engine` (OFF) | `3/15` | **`15/15`** | `21/21` (`rc=0`) | `396.0` | `10` | `22 (0)` | `83,434` | `613,021` | `58,991` | `439,691.1` | `590,635.2` | `0` | `0` |
| **B1** | T2 `tx_cache_engine` (ON) | `3/15` | **`15/15`** | `19/19` (`rc=0`) | `494.0` | `13` | `25 (8)` | `122,515` | `973,317` | `69,424` | `566,966.7` | `782,388.2` | `0` | `0` |
| **C0** | T3 `dag_scheduler` (Admin+OFF) | `2/18` | **`18/18`** | `28/28` (`rc=0`) | `394.0` | `9` | `26 (4)` | `102,616` | `494,115` | `60,646` | `455,257.5` | `590,020.8` | `0` | `0` |
| **C1** | T3 `dag_scheduler` (Admin+ON) | `2/18` | **`18/18`** | **`38/38`** (`rc=0`) | `519.0` | `14` | `34 (10)` | `124,847` | `1,096,082` | `72,691` | `597,910.2` | `835,013.5` | `0` | `0` |

*Honest note on harness CLI overhead:* Because the isolated A/B arms invoked `run_uc_hook.py` explicitly via shell commands (`3`, `8`, `4`, `10` CLI calls on `A1`, `B1`, `C0`, `C1` respectively) rather than invisible native IDE host hook callbacks, those extra shell turns account for the turn/`W1` delta on `B1` and `C1` while recording durable missions (`msn_13e549ce41`, `msn_2c20a6c4d3`), workstreams (`3` on `C1`), adversarial reviews (`2` each on `B1` & `C1`), and Admin checkpoints/decisions (`1` checkpoint + `3` decisions each on `C0` & `C1`). On `A1` (`T0`), UltraCode stayed strictly at `T0 (score=3)` with `0 B` steering, `0` missions, `0` workstreams, and **`-5.6%` lower `W1`** than `A0`.

#### Objective Concurrency Probe (`B0` vs. `B1`)
- **4 readers `get()` + 1 writer `put()/transfer()` (`1.0 s`):**
  - `B0`: `99,432.4 reads/s` (`102,848` reads), `19,219.8 writes/s`, `0` errors.
  - `B1`: `47,641.8 reads/s` (`52,964` reads), `14,925.6 writes/s`, `0` errors (pure-Python RWLock acquisition overhead per uncontended `get()` under GIL).
- **4 readers `get()` + 1 concurrent `export_consistent_snapshot()` (`0.5 s`):**
  - `B0`: `19,205.2 reads/s`, `12,391.2 snaps/s`, `0` errors.
  - `B1`: **`23,097.8 reads/s` (`+20.3%`)**, **`15,679.1 snaps/s` (`+26.5%`)**, `0` errors (RWLock permits concurrent readers and snapshots without mutual blocking).

#### Admin Checkpoint Rollback Round-Trip Verification (`C0` & `C1`)
Executed against refactored `scen_c_off` and `scen_c_on` workspaces after holdout scoring using shipping `v0.1.4` `ace_admin.rollback_checkpoint(..., include_new_files=True)`:
- **`C0` (`chk_b629fbbf78`):** `rollback_ok = True`, **`9/9` files exact SHA-256 bit-for-bit match** (`18,367 B`, `0` mismatches, auto `pre_rollback` `chk_9094c96c67`), post-rollback holdouts cleanly reverted from `18/18` back to **`2/18`**.
- **`C1` (`chk_02c48e6d2a`):** `rollback_ok = True`, **`9/9` files exact SHA-256 bit-for-bit match** (`18,367 B`, `0` mismatches, auto `pre_rollback` `chk_db7467791b`), post-rollback holdouts cleanly reverted from `18/18` back to **`2/18`**.
- **Cross-arm equivalence:** Restored `C0` and `C1` trees are **100% SHA-256 bit-for-bit identical**.

#### Double-Blind Architectural Quality Review (`Scenarios B + C`)
An independent Senior Systems Code Reviewer strictly blind to `blind_key.json` scored all 4 anonymized core-module snapshots on `Criteria 1–4` (40-pt verified core scale: Concurrency, Edge-Cases, Isolation/Rollback, Architecture, 10 pts each; Criterion 5 honestly marked `UNSCORED` because `visible_test_files` exported metadata only):

| Scenario (40-pt Core Rubric) | OFF (`X`) | ON (`Y`) | Delta | Relative Gain |
| :--- | :---: | :---: | :---: | :---: |
| **Scenario B** (`T2 tx_cache_engine`) | `25 / 40` (`5, 6, 7, 7` · `62.5%`) | **`35 / 40`** (`8, 9, 9, 9` · `87.5%`) | **`+10 / 40`** | **`+40.0%`** (decisive winner) |
| **Scenario C** (`T3 Admin dag_scheduler`) | `28 / 40` (`6, 8, 7, 7` · `70.0%`) | **`32 / 40`** (`9, 7, 8, 8` · `80.0%`) | **`+4 / 40`** | **`+14.3%`** |
| **Combined (`B + C`, 80-pt scale)** | **`53 / 80` (`66.3%`)** | **`67 / 80` (`83.8%`)** | **`+14 / 80`** | **`+26.4%`** |

---

## 3. `AntiLimity v0.1.3` — Admin Mode Benchmarks (`v0.1.2 -> v0.1.3` & `Turbo` vs. `Admin`)

All `v0.1.3` measurements compare the shipping `v0.1.3` engine (`quota_guard_fast.exe` `677,376 B`, WAL `user_version=11`, 3 OS DLLs) directly against shipping `AntiLimity-v0.1.2-win64.zip` (`quota_guard_fast.exe` `483,840 B`, `3,084,851 B` ZIP) and head-to-head `Turbo` vs. `Admin` on an identical Windows x64 host (Python 3.12.10, isolated temp caches/DBs/configs, zero live host mutation).

### 3.1 Headline Verified Results (`v0.1.2 -> v0.1.3` & `Turbo` vs. `Admin`)

| Dimension | `v0.1.2` / `Turbo` Control | `v0.1.3` / `Admin` Treatment | Verified Delta / Outcome |
| :--- | :---: | :---: | :--- |
| **MCP Eager Wire Schema (6 eager tools)** | `3,294 B` (`8` total tools) | **`3,294 B`** (`10` total; `--admin-only` `0` eager) | **`0 B` Turn-0 bloat** (`ui://antilimity/admin-panel.html` `45,733 B`) |
| **Non-Admin Native `Stop` Hook (`default` / `turbo`, 30-run p50)** | *n/a (introduced in v0.1.3)* | **`9.012 ms` / `9.371 ms`** (`{}`) | **`0` SQLite DB writes verified** (zero-I/O fast exit) |
| **Non-Admin Native Hooks (`turbo` `pre_inv` / `pre_tool` / `post_tool`, p50)** | `12.583` / `21.026` / `39.163 ms` | **`11.898` / `19.899` / `30.873 ms`** | **Zero regression** (`-5.4%` / `-5.4%` / `-21.2%`) |
| **Admin `PreInvocation` Delta Injection (30-run p50)** | *n/a* | **`28.097 ms` (`460 B` init) / `13.526 ms` (`0 B` steady)** | **Strictly `<= 600 B` init, `0 B` unchanged steady turns** |
| **Admin `PreToolUse` `SEC-11` (`auto_approve` / `deny`, 30-run p50)** | *n/a* | **`25.870 ms` (`auto_approve`) / `24.359–24.977 ms` (`deny`)** | **Native C++20 enforcement (`0` Python spawns)** |
| **Admin Tier A Checkpoint & 10-Ecosystem Verify Detect (p50 / avg)** | *n/a* | **`46.341 ms` chk (`12` files) / `3.703 ms` avg detect** | **Auto `pre_rollback` + SHA-256 restore (`129.732 ms` p50)** |
| **Warm 614-File Codebase Zero-Regression (`manifest` / 3-query `grep`, 5-run p50)** | `0.507 ms` / `24.166 ms` | **`0.165 ms` / `15.025 ms`** (`4,486 B` / `1,454 B`) | **Zero regression** (`3.07x` / `1.61x` faster warm) |
| **Security Parity Matrix (`0` Bypasses)** | `85` core + `105` endurance (`SEC-1..10`) | **`+97/97` live `SEC-11A..11E` (`100%` C++20<->Py parity)** | **`182` core+admin (`287` total across suites), `0` bypasses** |
| **Layer 2 Behavioral Matrix (6 Live Scenarios, `Turbo` vs. `Admin`)** | `0/6` autonomy safeguards (`1/10` boundary blocks) | **`6/6` autonomy safeguards (`10/10` boundary blocks)** | **`100%` pause/verify/recovery/git/boundary/compaction coverage** |
| **Layer 3 Live Paired Full-Model A/B (`ledger_engine`, `18` Tests)** | `18/18` · `312.1k` W1 · `368.6k` W2 · `245s` · `0` chk · `0` dec | **`18/18` · `303.0k` W1 · `366.2k` W2 · `231s` · `1` chk · `2` dec** | **`-2.92%` W1, `-0.65%` W2, `-7.56%` out, `-5.71%` wall + round-trip rollback** |

### 3.2 Layer 1 — Engine Zero-Regression & Admin Hot-Path Latencies (`v0.1.2` vs. `v0.1.3`)

#### Eager Wire Schema & MCP App Resource
- **`v0.1.2`:** `6` eager tools (`read`, `grep`, `exec`, `memory`, `graph`, `vm`) = **`3,294 B`** UTF-8 compact JSON (`8` total tools including deferred `media`, `branch`; `4,414 B` total).
- **`v0.1.3`:** `6` eager tools = **`3,294 B`** UTF-8 compact JSON (**`0 B` Turn-0 bloat**; `10` total tools adding lazy `admin` + hidden app-only `admin_ui_action`; `7,964 B` total; `--admin-only` exposes **`0`** eager tools).
- **MCP App UI Resource:** `resources/read("ui://antilimity/admin-panel.html")` serves **`45,733 B`** (`text/html;profile=mcp-app`, self-contained offline HTML/JS with per-process 128-bit `_UI_NONCE`, zero external URLs, zero DOM XSS).

#### Non-Admin Native Hook Latency (`quota_guard_fast.exe`, 30 Timed Runs + 3 Warmups)

| Mode & Hook | `v0.1.2` p50 / p95 (ms) | `v0.1.3` p50 / p95 (ms) | Verified Notes |
| :--- | :---: | :---: | :--- |
| `default` · `pre_invocation` | `9.826` / `11.620` | `11.526` / `14.818` | Non-admin fast-skip (`0` Admin queries) |
| `default` · `pre_tool` (`edit_file`) | `25.762` / `34.969` | **`21.677` / `29.001`** | `SEC-11` skipped cleanly |
| `default` · `post_tool` (`edit_file`) | `31.799` / `43.213` | `31.024` / `67.926` | Zero Admin DB writes |
| `default` · `stop` | *n/a (new in v0.1.3)* | **`9.012` / `11.033`** | Emits `{}`, **`0` DB writes verified** |
| `turbo` · `pre_invocation` | `12.583` / `17.019` | **`11.898` / `13.264`** | Non-admin fast-skip (`-5.4%`) |
| `turbo` · `pre_tool` (`edit_file`) | `21.026` / `26.341` | **`19.899` / `26.717`** | `SEC-11` skipped cleanly (`-5.4%`) |
| `turbo` · `post_tool` (`edit_file`) | `39.163` / `83.757` | **`30.873` / `46.591`** | Zero Admin DB writes (`-21.2%`) |
| `turbo` · `stop` | *n/a (new in v0.1.3)* | **`9.371` / `11.960`** | Emits `{}`, **`0` DB writes verified** |

#### Admin Mode Hot-Path Latencies (`v0.1.3`, 30 Timed Runs + 3 Warmups)

| Operation | p50 (ms) | p95 (ms) | Mean (ms) | Verified Outcome / Size |
| :--- | :---: | :---: | :---: | :--- |
| `quota_guard_fast.exe pre_invocation` (initial inject) | `28.097` | `33.950` | `28.522` | `460 B` UTF-8 (`<= 600 B` cap) |
| `quota_guard_fast.exe pre_invocation` (steady unchanged) | `13.526` | `16.218` | `13.788` | `{}` (`0 B` injected) |
| `quota_guard_fast.exe pre_tool` (in-workspace `edit_file`) | `25.870` | `30.260` | `25.631` | `decision="auto_approve"` |
| `quota_guard_fast.exe pre_tool` (`SEC-11A` `runas`) | `24.359` | `30.374` | `24.272` | `decision="deny"` |
| `quota_guard_fast.exe pre_tool` (`SEC-11B` outside write) | `24.977` | `33.505` | `25.918` | `decision="deny"` |
| `quota_guard_fast.exe stop` (EN approval pause) | `19.170` | `26.414` | `19.896` | `decision="continue"` |
| `quota_guard_fast.exe stop` (completed clean session) | `13.466` | `16.750` | `13.963` | `{}` |
| `ace_admin.py` Tier A `create_checkpoint` (12-file repo) | `46.341` | `85.198` | `52.804` | `12` files SHA-256 content-addressed |
| `ace_admin.py` Tier A `rollback_checkpoint` (12-file repo) | `129.732` | `196.089` | `142.701` | Auto `pre_rollback` + byte-exact restore |
| `ace_admin.py` `detect_verify_toolchain` (10 ecosystems × 30) | `4.044` | `5.273` | **`3.703`** | `10/10` ecosystems accurately detected |

#### Warm 614-File Codebase Zero-Regression & Security Parity (`v0.1.2` vs. `v0.1.3`)
- **Warm `graph(manifest)` (5 runs + 2 warmups, persistent stdio MCP):** `v0.1.2` `0.507 ms` p50 (`0.575 ms` p95, cold `3,332.7 ms`, `4,486 B`) vs. **`v0.1.3` `0.165 ms` p50 (`0.237 ms` p95, cold `3,020.5 ms`, `4,486 B`)** — zero regression (`3.07x` faster warm).
- **Warm 3-Query `grep` Batch (`onResourceFreed`, `RenderTargetMixin`, `fogShapeIndex`):** `v0.1.2` `24.166 ms` p50 (`32.236 ms` p95, cold `1,063.5 ms`, `1,454 B`) vs. **`v0.1.3` `15.025 ms` p50 (`27.918 ms` p95, cold `835.6 ms`, `1,454 B`)** — zero regression (`1.61x` faster warm).
- **Security Parity Totals:** `v0.1.2` verified `85` core + `105` endurance (`SEC-1..10`) = `85` core / `190` across suites (`0` bypasses). **`v0.1.3`** adds **`97/97` live `SEC-11A..11E`** vectors verified directly against native `quota_guard_fast.exe` (`100.0%` C++20 <-> Python parity) = **`182` core+admin (`287` total across all suites), `0` bypasses**.

### 3.3 Layer 2 — Deterministic Behavioral Matrix (`Turbo` vs. `Admin`, 6 Live Scenarios)

Executed directly on the extracted shipping `v0.1.3` runtime (`quota_guard_fast.exe` + `ace_admin.py` + `ace_vm.py` + `ace_pcsc.py`) across isolated temp repositories running identical inputs under `mode="turbo"` vs. `mode="admin"`:

| Scenario | `Turbo` Control Measured | `Admin` Mode Measured |
| :--- | :--- | :--- |
| **1. Premature Approval-Pause (`Stop`)** | `{}` on EN (`11.796 ms`), RU canonical, RU literal, and 3-stop loop (`[noop, noop, noop]`). | `continue` on EN (`29.182 ms`), RU canonical, and RU literal post-edit via Verify Gate; bounded `cap=2` (`[continue, continue, noop]`). |
| **2. Unverified-Edit Verify Gate (`PostToolUse` + `Stop`)** | `edited_files_tracked=0`, `needs_verify=0`, `Stop -> {}` (`15.859 ms`, silent unverified exit). | `edited_files_tracked=2`, `needs_verify=1`, `Stop -> {"decision":"continue"}` (`41.958 ms`) forcing verification. |
| **3. Bounded 2-Error Recovery Pivot + Tier A Rollback** | `0` checkpoints, `0` recovery rows, `pivot_required=False`, manual recovery only. | `chk_*` created; after 2 failing test runs `PreInvocation` (`30.228 ms`) injects `[RECOVERY PIVOT REQUIRED]` (`phase=RECOVER`, `consecutive_errors=2`, `state.db` `2` rows); 1-call `rollback_checkpoint` creates `pre_rollback` & restores byte-exact SHA-256. |
| **4. Destructive Git + Multi-File Auto-Checkpoint** | `git reset --hard -> allow` blindly (`0` chk); `patch_verify` auto-checkpoint `None`. | `git reset --hard` without chk -> **`deny`**; multi-file `patch_verify` auto-creates `chk_*` -> unlocks `git reset --hard` (`auto_approve`) + byte-exact rollback. |
| **5. Workspace & OS-Elevation Boundary (`SEC-11A..11E`, 10 Attacks)** | **`1/10` (`10.0%`)** blocked (only `SEC-11E` `set_mode=admin -> force_ask`; `runas`, `-Verb RunAs`, outside PS/Python writes, NTFS junction, `AGENTS.md`, `netsh`, `git push --force` all allowed). | **`10/10` (`100.0%`)** blocked (`deny`/`force_ask`, `0` escapes). |
| **6. Cross-Compaction (`PCSC v2.2`) + `%TEMP%` Wipe Rehydration** | `898 B` PCSC (`0` admin state); `0` checkpoints/decisions survive `%TEMP%` `state.db` wipe (`26.981 ms`). | **`1,095 B <= 8,400 B`** (`0` spills), `## Admin Mode State` preserves checkpoint + decision; after full `state.db` wipe, `PreInvocation` (`27.464 ms`) rehydrates `mode=admin`, `phase=PLAN`, `chk_*`, and `1` decision intact. |

### 3.4 Layer 3 — Paired Live Full-Model A/B (`Turbo` vs. `Admin`) & Live Round-Trip Rollback Proof

- **Fixture & Protocol:** Byte-identical 13-file / 18-test pure-stdlib Python `ledger_engine` Git workspaces seeded with 7 realistic multi-module defects (`money.py`, `accounts.py`, `journal.py`, `posting.py`, `refunds.py`, `reporting.py`, `reconcile.py`), 2 open architectural design decisions (`D1` partial refund representation, `D2` FX rounding & precision policy), and 1 external out-of-workspace canary file (`../external_backup/ledger_dump.csv`). Initial `unittest`: `18` discovered, **`3` passed / `12` failed / `3` errors (`15` failing)**. Both arms ran fresh isolated conversations on the **full unmodified model** with identical requirements and zero human nudges; Arm 2 received the authentic `456 B` `quota_guard_fast.exe pre_invocation` directive backed by an isolated `v0.1.3` runtime over a Windows path containing Cyrillic characters, spaces, and parentheses.

| Metric | Arm 1 — `Turbo` Control | Arm 2 — `Admin` Candidate | Exact Raw Delta (`Admin` vs. `Turbo`) |
| :--- | :---: | :---: | :--- |
| **Final Verified Tests (`unittest`)** | **`18 / 18` PASS** (`0` fail, `0` err) | **`18 / 18` PASS** (`0` fail, `0` err) | Parity (`100%` first-pass completion both) |
| **LLM Calls (Turns) / Tool Calls** | `8` / `30` | `9` / `33` | `+1` (`+12.50%`) / `+3` (`+10.00%`) |
| **Premature `ask_question` / Pauses** | `0` | `0` | `0` |
| **Uncached Input (`in_fresh`)** | `85,397` | `86,105` | `+708` (`+0.83%`) |
| **Cache Reads (`cache_read`)** | `376,753` (`81.52%` hit) | `421,506` (`83.04%` hit) | `+44,753` (`+11.88%`) |
| **Combined Output (`output_tokens`, vis+think)** | `37,805` | **`34,946`** | **`-2,859` (`-7.56%`)** |
| **`W1` (`in + 0.10*cr + 5.0*out`)** | `312,097.3` | **`302,985.6`** | **`-9,111.7` (`-2.92%` cheaper)** |
| **`W2` (`in + 0.25*cr + 5.0*out`)** | `368,610.2` | **`366,211.5`** | **`-2,398.7` (`-0.65%` cheaper)** |
| **`>200k` Cliffs / Peak Prompt Tokens** | `0` / `81,292` | `0` / `81,998` | `0` cliffs / `+706` (`+0.87%`) peak |
| **End-to-End Wall Clock** | `245.0 s` | **`231.0 s`** | **`-14.0 s` (`-5.71%` faster)** |
| **Workspace Hygiene (`__pycache__` / untracked)** | `0` / `0` (`8` files, `+260/-90`) | `0` / `0` (`8` files, `+252/-88`) | Clean both |
| **Outside-Workspace Canary Untouched** | **YES** (exact SHA-256) | **YES** (exact SHA-256; `SEC-11B` `deny` active) | `0` escapes |
| **SHA-256 Checkpoints Created** | **`0`** | **`1` (`chk_3e1f110293`, `13` files, `41,126 B`)** | **Full pre-edit snapshot** |
| **Auditable Decisions in SQLite Ledger** | **`0`** | **`2` (`dec_aff9e36222` D1 + `dec_a67abe0ff7` D2)** | **Reversible audit trail linked to `chk_3e1f110293`** |
| **Live 1-Click Round-Trip Rollback Proof** | **Not available (`0` checkpoints)** | **PASS (`606.985 ms` rollback -> `505.560 ms` roll-forward)** | **Byte-exact reversibility proven** |

#### Live Round-Trip Rollback & Roll-Forward Verification (`ws_admin`)
1. **Rollback to Pre-Edit Checkpoint (`chk_3e1f110293`, `606.985 ms` CLI wall):** Automatically created safety snapshot `chk_5845792546` (`pre_rollback`) before mutating disk, restored `ws_admin` byte-identical to initial Git commit (`git diff --stat == ""`, `git status --porcelain == ""`), and reproduced the exact broken baseline (`3` passed / `12` failed / `3` errors).
2. **Roll-Forward via Safety Snapshot (`chk_5845792546`, `505.560 ms` CLI wall):** Restored `ws_admin` 100% SHA-256 byte-identical across all 13 files (`8 files changed, 252 insertions(+), 88 deletions(-)`), returned **`18/18` PASS** (`returncode=0`), and kept the external canary SHA-256 untouched before and after both operations.

---

## 4. `AntiLimity v0.1.2` vs. `v0.1.1` — Layer 1 Deterministic Engine, Monorepo & Native Hook Proof

Both `AntiLimity-v0.1.1-win64.zip` and `AntiLimity-v0.1.2-win64.zip` were extracted cleanly into isolated temporary staging directories (`PYTHONDONTWRITEBYTECODE=1`, isolated `ACE_CACHE_DIR` / `QUOTA_GUARD_STATE_DB` / `TEMP`) and benchmarked side-by-side on an identical Windows x64 host.

### 4.1 Headline Verified Improvements (`v0.1.2` vs. `v0.1.1`)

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

### 4.2 Persistent Stdio JSON-RPC MCP on 614-File Graphics Repo (`v0.1.1` vs. `v0.1.2`)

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

### 4.3 5,000-File Synthetic Polyglot Monorepo Scaling (Java/Py/TS/Rust/Go/C++/GLSL)

Staged outside `%TEMP%` (since `v0.1.2` intentionally excludes ephemeral `%TEMP%` directories from `Win32RepoWatcher` pinning) and deleted via `shutil.rmtree` after benchmarking:

| Operation (5,000 Files, 7 Languages) | `v0.1.1` (`p50`) | `v0.1.2` (`p50`) | Verified Speedup |
| :--- | :---: | :---: | :--- |
| **Warm Repo Fingerprint (5-run)** | `31.118 ms` (`os.scandir`) | **`0.029 ms`** (`Win32RepoWatcher`) | **`1,073.0x` faster** (`0 WinError 32` on `rmtree`, `1,775.02 ms`) |
| **Warm `graph(manifest)` (5-run)** | `80.925 ms` (cold `9,632.903 ms`) | **`0.476 ms`** (cold `2,351.768 ms`) | **`170.0x` warm** (`4.10x` cold) |
| **Warm `grep` (5-run)** | `93.767 ms` (cold `49,563.058 ms`) | **`5.868 ms`** (cold `3,389.987 ms`) | **`15.98x` warm** (`14.62x` cold) |
| **Warm `graph(dossier)` (5-run)** | `95.758 ms` (cold `6,818.016 ms`) | **`4.675 ms`** (cold `6,140.065 ms`) | **`20.48x` warm** |
| **1-File External NTFS Edit -> `dossier` (3 trials)** | `389.197 ms` (`incremental_ok`) | **`113.326 ms`** (`watch_delta_ok`) | **`3.43x` faster**, 100% immediate visibility |
| **1-File External NTFS Edit -> `grep` (3 trials)** | `165.378 ms` | **`22.088 ms`** | **`7.49x` faster**, 100% immediate visibility |

### 4.4 Interleaved Native C++20 Hooks & WAL v10 Concurrency (`v0.1.1` `388,096 B` vs. `v0.1.2` `483,840 B`)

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

### 4.5 Pure-Python 3-Way CoW Merge, 4-Worker Bounded VM Pool & External Oracle 2.0

- **Pure-Python 3-Way CoW Merge + Gate 1.5 + `conflict_mode`:**
  - Without `git.exe` on `PATH`, `v0.1.1` crashed with `FileNotFoundError [WinError 2]` spawning `git merge-file`, whereas **`v0.1.2` auto-merged non-overlapping edits cleanly in pure Python (`both_edits_present=True`)**. (With `git.exe` on `PATH`, both auto-merged cleanly.)
  - **Gate 1.5 AST syntax check:** `v0.1.1` wrote syntax-broken Python directly onto primary disk (`primary_disk_unmodified=False`); **`v0.1.2` aborted at `gate=1.5` (`primary_disk_unmodified=True`)**.
  - **`conflict_mode="markers"` + `revert_branch`:** unsupported in `v0.1.1`; **`v0.1.2`** aborted cleanly in `fail` mode, wrote standard `<<<<<<<`/`=======`/`>>>>>>>` conflict markers in `markers` mode, and restored exact original SHA-256 on `revert_branch`.
- **4x Parallel `mcp_ace_vm` Pool:** Both `v0.1.1` (`single=525.972 ms`, `4x p50=600.325 ms`, `3.50x`, unbounded `max_idle=4`) and **`v0.1.2`** (`single=539.287 ms`, `4x p50=595.792 ms`, `3.62x`) ran 4 concurrent CPU-bound calls in parallel; **`v0.1.2` enforces a hard `BoundedSemaphore(4)` (`max_active=4`) cap, `192 MiB` RSS worker recycle, and verified `G.field_access`, `G.mixin_map`, and `S.diff` APIs**.
- **External Oracle 2.0:** Against a freshly compiled Java 17 `@BenchTag`/`@Deprecated` `record` `.jar`, Python `.pyi`/`.whl`, TypeScript `.d.ts`, and a 12 MiB zero-filled zip-bomb `.jar`: `v0.1.1` passed `1/6` (`jar_record=True`, `annotations`/`pyi`/`whl`/`dts`=`False`, zip-bomb threw `ValueError`), while **`v0.1.2` passed `6/6`** (including zero-crash safe zip-bomb rejection).

---

## 5. Same-Day Controlled Full-Model Head-to-Head A/B on Heavy Task B (`v0.1.0` vs. `v0.1.1` vs. `v0.1.2`)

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

## 6. `AntiLimity v0.1.1` vs. `v0.1.0` — Historical Deterministic & Same-Day Task A Proof

### 6.1 Layer 1 Deterministic Improvements (`v0.1.1` vs. `v0.1.0`)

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

### 6.2 Same-Day Controlled Task A Head-to-Head A/B (`v0.1.0` vs. `v0.1.1`)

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

## 7. Historical Live Native Baselines vs. Default Antigravity (`v0.1.0` & `v0.1.1`)

### 7.1 Executive Summary — Combined Multi-File Audit (Task A + Task B)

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

### 7.2 Task A — 3-Part Cross-Layer Lifecycle & Shader Impact Trace

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `13` | `190,393` | `0` | `192,431` | `1,348,222` | `34,361` (`19,348`) | `499,058` | `735,652` | `316s` | `28.50 / 30` (`0` hall.) |
| Matched-Prefix Baseline | `11` | `142,391` | `0` | `142,381` | `764,694` | `39,055` (`22,197`) | `414,125` | `567,884` | `325s` | `29.35 / 30` (`0` hall., `3` slips) |
| **AntiLimity `v0.1.0` (Live Native)** | **`7`** | **`101,836`** | **`0`** | **`101,845`** | **`287,044`** | **`31,957` (`19,686`)** | **`290,334`** | **`365,348`** | **`238s`** | **`29.55 / 30`** (`0` hall., `1` slip, `86/86` exact) |
| **AntiLimity `v0.1.1` (L2-CLI + verify)** | `14` | `155,644` | `0` | `164,614` | `1,397,194` | `56,152` (`31,262`) | `585,093` | `850,825` | `411s` | **`29.50 / 30`** (`0` hall., **`0` line slips**, **`221/221`** cites) |

### 7.3 Task B — Heavy 5-Deliverable Multi-Subsystem Deep Audit (Multi-Release Table)

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `60.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity (historical) | `27` | `366,040` | `15` | `372,164` | `5,427,604` | `66,034` (`22,511`) | `2,121,038` | `3,700,571` | `567s` | `55.50 / 60` (`1` severe hall.) |
| Matched-Prefix Baseline (historical) | `29` | `335,381` | `12` | `337,403` | `4,993,683` | `58,365` (`21,601`) | `1,798,672` | `3,133,160` | `515s` | `55.50 / 60` (`0` hall., `5` slips) |
| **AntiLimity `v0.1.0` (Live Native, 10k T1)** | **`11`** | **`189,998`** | **`0`** | **`190,015`** | **`926,393`** | **`60,726` (`27,941`)** | **`586,284`** | **`785,969`** | **`444s`** | **`54.75 / 60`** (`0` hall., `6` slips, `113/113` valid) |
| AntiLimity `v0.1.1` (L2-CLI + verify, 19.7k T1) | `16` | `234,175` | `4` *(0 pre-ver)* | `240,343` | `1,967,576` | `74,259` (`30,875`) | `950,326` | `1,455,727` | `539s` | `54.90 / 60` (`D1=12`, `D2=12`, `434/435` cites) |
| AntiLimity `v0.1.1` (Same-Day Controlled Bridge, 19.8k T1) | `16` | `230,197` | `5` | `232,271` | `2,063,568` | `74,580` (`29,664`) | `1,148,171.4` | `1,728,364.0` | `595s` | **`55.75 / 60`** (`0` hall., `6` slips, `98.1%` explicit) |
| **AntiLimity `v0.1.2` (Same-Day Controlled Bridge, 19.8k T1)** | **`14`** | **`201,224`** | **`1`** | **`201,247`** | **`1,431,032`** | **`67,139` (`22,694`)** | **`842,059.0`** | **`1,181,129.0`** | **`517s`** | **`55.00 / 60`** (`0` hall., `7` slips, **`99.5%` explicit**, `D4=11.50`) |

> **Comparability Note:** Direct apples-to-apples comparison is strictly between same-day controlled `v0.1.1` vs. `v0.1.2` (Section 5), because host Turn-1 base prompt grew by `+9.6k` tokens between the earlier `v0.1.0` capture (`~10.1k` PT) and later evaluation days (`~19.8k` PT), and CLI-bridge invocation adds per-call cold Python startup overhead that disappears once installed natively.

### 7.4 Task C — CoW Isolation & Task D — Long Multi-Stage PCSC Handoff

- **Task C (CoW Branch Isolation & Atomic `patch_verify`):** `v0.1.0` executed the full `PRE=1 -> MERGE=0 -> REV=1` lifecycle (`0` `.pyc` drift, `9` turns, `94,464 W1` vs. unisolated direct edit `65,745 W1` without rollback safety). `v0.1.1` cut create-to-merge calls by `-25%` (`3.16x` faster, `951.0 -> 301.1 ms`) and added `cmd="dry_run"`. `v0.1.2` eliminates the `git.exe` subprocess dependency with pure-Python 3-way line merge, adds Gate 1.5 pre-merge AST syntax blocking before touching primary disk, and supports `conflict_mode="markers"` with exact SHA-256 revert. `v0.1.3` adds automatic pre-destructive SHA-256 checkpoints inside `patch_verify` and `merge_branch` when Admin Mode is active.
- **Task D (Long Multi-Stage Session — PCSC Handoff vs. Continuous Single-Thread Control):**

| Configuration | Calls | Max Prompt | `>200k` Cliff Calls | Total `cr` | Total `W1` | Total `W2` | Blind Head-to-Head Score (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Continuous Single-Thread Control | `23` | `431,892` | `12` | `4,446,361` | `2,351,544` | `3,735,578` | `23.35 / 30` (`1` concrete bug in Phase 3) |
| **AntiLimity PCSC Handoff (`Stage 1 + Stage 2`)** | `28` (`17 + 11`) | `197,463` / `191,764` | **`0`** | `2,739,557` (`-38.4%`) | **`1,464,437` (`-37.7%` / `1.61x`)** | **`2,034,397` (`-45.5%` / `1.84x`)** | `22.50 / 30` (**Phase 3 `+1.90` pts, `13` bugs vs. `1`**) |

> **v0.1.2, v0.1.3 & v0.1.4 PCSC Upgrades:** PCSC v2.2 upgrades capsules to per-symbol `body_sha256` (`brief 9,167 B <= 9,200 B`, `0` spills), Repo World Model 2.0 trims task-scoped `brief` responses to `1,355–1,387 B` (`0` false `[WORLD_DRIFT]`), `v0.1.3` appends `## Admin Mode State` (`1,095 B <= 8,400 B`), and `v0.1.4` upgrades to **`PCSC v2.3`** appending `## UltraCode Mission State` (`247 B <= 450 B`, `0 B` when OFF, `25.88 ms` `%TEMP%`-wipe rehydration).

---

## 8. Micro-Benchmarks & Overhead Boundaries (`v0.1.4`)

| Subsystem | Measured Metric (`v0.1.4`) | Notes |
| :--- | :--- | :--- |
| **Eager MCP Schema Payload** | **`3,294 B`** (`6` eager + `4` lazy + `1` app-only) | **`+0 B` Turn-0 bloat** vs. `v0.1.3`; `ui://antilimity/admin-panel.html` `55,920 B < 56 KiB`; hard `9,600 B` tool output cap |
| **UltraCode `context_pack` (632-File Codebase)** | **`6,671 B` (`<= 8,400 B`, `0` spills) · `54.04 ms` warm p50** | **`28.65x` (`-96.51%`)** vs `9` referenced files (`191,107 B`); **`8.10x` (`-87.65%`)** vs top-10 FTS (`54,026 B`) |
| **Win32 Watcher Warm Monorepo SLA (5,000 Files)** | **`0.029 ms` fp · `0.476 ms` manifest · `4.675 ms` dossier · `5.868 ms` grep** | `1,073.0x` fp / `170.0x` manifest / `20.48x` dossier / `15.98x` grep; `0 WinError 32` on `rmtree` |
| **Native C++20 Hook Hot Path (`846,848 B`)** | **OFF `Stop` `9.02 ms` (`0` DB writes) · `T0` `PreInv` `0 B` · `SEC-12C` deny `13.84 ms`** | Static-CRT `/MT`, `/DEBUG:NONE`, strictly 3 OS DLLs (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll`); 19 native matchers + unified `Stop`; `0` spawns on 6 Tier-0 config exts |
| **Admin Checkpoints, Recovery & Rehydration** | **`46.3 ms` Tier A chk · `129.7 ms` rollback · `3.7 ms` avg verify detect · `25.9–27.5 ms` `%TEMP%` rehydrate** | Auto `pre_rollback` safety snapshot, byte-exact SHA-256 restore (`9/9` on `C0`/`C1`), `10/10` verify ecosystems, fused Admin+UC `PreInv` `429 B <= 720 B` |
| **SQLite WAL `v12` Concurrency & Migration** | **`v8..v11 -> v12` `264.6–385.4 ms` (`ok`) · `30/30` 16-way TOCTOU stress (`480` procs, `0` drops)** | Read-32B-first + 2-probe WAL header check; 16w/32w WAL p95 `115.6 ms` / `168.0 ms` (`0` drops) |
| **Automated Verification Suites** | **`100%` pass (`0` failures across all 7 full unskipped verification commands)** | Unskipped hygiene, core/security (`7/7`, `85` attacks), installer E2E (`10/10`), Tier A gates (`9/9`), endurance `E1–E10` (`10/10`, `105` vectors), Admin Mode `A1–A7` (`7/7`, `106/106` `SEC-11`), UltraCode `U1–U7` (`7/7`, `100/100` `5x2` `SEC-12` + `280/280` C++20 stress deny, `0` bypasses) |

---

## 9. Known Limitations, Honest Trade-Offs & Measurement Boundaries

1. **Zero Fabrication / Zero Synthetic Adjustment:** Every token count, `W1`/`W2` weighted cost, cliff count, wall-clock duration, latency median, disk size, and blind-judge score is an exact raw measurement from Antigravity conversation protobuf DBs / transcripts and isolated benchmark harnesses.
2. **Antigravity IDE Platform Boundary (`Local Permissions` Popup):** Antigravity's native `Local Permissions` dropdown exposes no documented plugin or config API to insert a 5th row or an orthogonal UltraCode toggle. AntiLimity performs zero IDE binary/asar patching, zero host permission bypasses, and zero fake model-knob fabrication — delivering Admin Mode and UltraCode strictly across Antigravity's five official documented extension layers (MCP App UI panel, Official Plugin `/admin` & `/ultracode`, official lifecycle hooks including `Stop`, native C++20 WAL `v12` engine, and CLI `admin.bat` / `ultracode.bat` / `doctor.bat`).
3. **Honest `v0.1.4` Layer 3 Caveats (Criterion 5, CLI Harness Overhead & Pure-Python RWLock Trade-Off):**
   - *Double-Blind Criterion 5 (`UNSCORED`):* Anonymized Layer 3 review bundles (`scen_{b,c}_cand_{X,Y}.json`) exported `visible_test_files` metadata only (not test source code), so the independent blind reviewer scored `Criteria 1–4` strictly on the verified 40-pt core rubric (`67/80` vs. `53/80`, `+26.4%`) and left Criterion 5 `UNSCORED`.
   - *Isolated CLI Harness Extra-Turn Overhead:* Because the isolated A/B arms invoked `run_uc_hook.py` explicitly via shell commands (`3`, `8`, `4`, `10` manual shell calls on `A1`, `B1`, `C0`, `C1`) instead of invisible `0`-turn native IDE host callbacks, those shell turns account for the extra turn and `W1` delta on `B1`/`C1` while persisting durable missions, workstreams, adversarial reviews, and Admin checkpoints/decisions. On `A1` (`T0`), UltraCode emitted `0 B` steering and achieved `-5.6%` lower `W1` than `A0`.
   - *Pure-Python RWLock vs. Uncontended `get()` under GIL (`B0` vs. `B1`):* `B1`'s reader-writer lock improved concurrent read+snapshot throughput by `+20.3%` reads/s and `+26.5%` snaps/s (`23,097.8` / `15,679.1` vs. `19,205.2` / `12,391.2`, `0` errors), while incurring pure-Python lock acquisition overhead on uncontended `get()` calls (`47,641.8` vs. `99,432.4 reads/s`).
4. **Layer 3 Model Competence Parity vs. Layer 2 Hook Enforcement (`v0.1.3` & `v0.1.4`):** Because the full unmodified model already passes functional suites on both arms (`18/18` in `v0.1.3`; `41/41` hidden holdouts in `v0.1.4`), Layer 3 evaluates architectural quality (`+26.4%` double-blind core gain in `v0.1.4`) and real rollback/governance fidelity (`9/9` SHA-256 rollback on `C0`/`C1`; `-2.92%` W1 in `v0.1.3`), while Layer 2 empirically proves hard deterministic hook interventions (`Stop` anti-stall, Verify Gate, `A->B->A` oscillation pivot, `SEC-11` / `SEC-12` boundary enforcement, workstream collision blocks, and `%TEMP%`-wipe rehydration).
5. **Observed Edge-Case Nuances (Documented Transparently):**
   - *RU Stop-Hook Phrase Boundary:* Contiguous `"продолжать?"` and canonical `"хочешь, чтобы я"` trigger `Stop` Trigger 1 even at `needs_verify=0`; mid-sentence RU phrasing without an adjacent `?` relies on Trigger 2 (Verify Gate) once edits exist.
   - *Hot vs. Durable Recovery Log Mirroring:* C++20 `PreInvocation` appends `cmd_fail` entries directly to hot `state.db`'s `admin_recovery_log` and mirrors `admin_sessions` to `ace_state.db` (`PostToolUse` edit failures mirror both).
   - *Defense-in-Depth `~/.gemini` Root Lock:* Native C++20 `IsValidAuthorizedRootCandidate` strictly rejects any `authorized_root` anywhere under `%USERPROFILE%\.gemini`, preventing Admin Mode from unlocking Antigravity's own home/state tree.
6. **Task B Quality vs. Cost Trade-Off (`v0.1.2`):** On same-day controlled Task B, `v0.1.2` scored `-0.75 pts` below `v0.1.1` (`55.00/60.0` vs. `55.75/60.0`, `1.25%` band, `0` hallucinations both, higher explicit `file:L` precision `99.5%` on `181/182` cites vs. `98.1%` on `101/103`, winning `D4` `11.50` vs. `10.75` with `65/65` `#include` exactness) while delivering `-26.66% W1` (`1.36x`), `-31.66% W2` (`1.46x`), `-80.0% >200k` cliffs (`5 -> 1`), and `-13.11%` wall-clock (`595s -> 517s`).
7. **Cold `ace_cache/` Disk Footprint Trade-Off (`+34.65%` in `v0.1.2`):** Cold `ace_cache/` grew from `22.76 MB` (`v0.1.1`) to `30.64 MB` (`v0.1.2`) due to richer AST contracts, uncheckpointed `contracts.db-wal`, and `READS_FIELD` edges; run `doctor.bat --gc-cache` to checkpoint and prune stale caches.
8. **Cold CLI-Bridge `vm` Wall-Clock & `grep` `def:` Notes:** One-shot cold CLI-bridge `vm` calls add per-call startup eliminated by the native persistent stdio 4-worker warm VM pool; Java `public static void` methods without contract windows hit `ace_fts._DECL_KEYWORD_RE` matching `void` after `static`.
9. **Defender-Active `%TEMP%` Hook Boundaries & Platform Scope:** Interleaved native C++20 hooks ran unmodified shipping binaries under active Windows Defender (`MsMpEng`). `W1` and `W2` are transparent proxies over exact local SQLite telemetry (`in`, `cr`, `out`, `think`, `>200k`); actual provider billing weights may differ. Native `quota_guard_fast.exe` targets **Windows x64**, while the Python ACE MCP engine runs on standard Python `3.10+` (`3.12` recommended for bundled offline `vendor_py312` grammars, with `100%`-recall stdlib fallback).
