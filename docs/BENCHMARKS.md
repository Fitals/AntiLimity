# Benchmarks & Methodology (`AntiLimity v0.1.0`)

Every number in this document comes from raw local SQLite telemetry logs and independent blind ground-truth quality audits executed on the **full unmodified model** (never switching to a smaller model for reasoning, analysis, coding, or review).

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

1. **Same Real-World Codebase:** Tasks A, B, and D ran read-only against the same open-source **614-file Java / Forge Mixin / Vulkan / GLSL** rendering repository (~70k LOC, 76 shader program JSONs, 65 `fog.glsl` shader includers, cross-module JVM + native bindings).
2. **Matched-Prefix Control:** In addition to comparing against stock Default Antigravity (`self` subagent), we also measured a **Matched-Prefix Baseline** running inside the exact same minimal ~10k Turn-0 subagent prompt envelope as ACE v7.0 and AntiLimity `v0.1.0`, isolating engine savings from system-prompt differences.
3. **Zero Task Coaching:** All authoritative **Live Native** runs used zero task-specific hints or coaching — only the standard installed tool schemas and operational playbook.
4. **Independent Blind Quality Auditing:** Separate adversarial critic agents graded anonymized deliverables directly against source files line-by-line without knowing which configuration produced which report, verifying every explicit `file:L...` citation and counting hallucinations and factual slips.

---

## 2. Executive Summary — Combined Live Native Benchmark (Task A + Task B)

All runs below executed **100% live via native MCP** on the full model with zero task coaching:

| Configuration | Calls | `>200k` Cliff Calls | Total KV Cache Read (`cr`) | Total `W1` | Total `W2` | Total Wall-Clock | Combined Blind Quality (max `90.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `40` | `15` | `6,775,826` | `2,620,096` | `4,436,223` | `883s` (`14m 43s`) | `84.00 / 90.0` (`1` severe hallucination) |
| Matched-Prefix Baseline | `40` | `12` | `5,758,377` | `2,212,797` | `3,701,044` | `840s` (`14m 00s`) | `84.85 / 90.0` (`0` hall., `8` slips) |
| Live Native ACE v7.0 | `37` | `8` | `4,259,844` | `1,954,286` | `3,028,624` | `841s` (`14m 01s`) | `87.20 / 90.0` (`0` hall., `11` slips) |
| **Live Native AntiLimity `v0.1.0` (ACE v8.0)** | **`18`** | **`0`** | **`1,213,437`** | **`876,618`** | **`1,151,317`** | **`682s` (`11m 22s`)** | **`84.30 / 90.0` (`0` hall., `7` slips)** |

### Verified Net Reductions (`AntiLimity v0.1.0` Live Native)

| Comparison Baseline | `W1` Savings | `W2` Savings | KV-Cache Read (`cr`) Reduction | `>200k` Cliff Calls | Wall-Clock Speedup |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **vs. Default Antigravity** | **`-66.5%` (`2.99x` cheaper)** | **`-74.0%` (`3.85x` cheaper)** | **`-82.1%` (`5.58x` smaller)** | **`15 -> 0` (`-100%`)** | **`-22.8%` (`-201s` faster)** |
| **vs. Matched-Prefix Baseline** | **`-60.4%` (`2.52x` cheaper)** | **`-68.9%` (`3.21x` cheaper)** | **`-78.9%` (`4.75x` smaller)** | **`12 -> 0` (`-100%`)** | **`-18.8%` (`-158s` faster)** |
| **vs. Live Native ACE v7.0** | **`-55.1%` (`2.23x` cheaper)** | **`-62.0%` (`2.63x` cheaper)** | **`-71.5%` (`3.51x` smaller)** | **`8 -> 0` (`-100%`)** | **`-18.9%` (`-159s` faster)** |

---

## 3. Task-by-Task Breakdown

### 3.1 Task A — 3-Part Cross-Layer Lifecycle & Shader Impact Trace

**Scope:** Trace stale Vulkan pipeline-state lifecycles across Java callers and mixins, compute blast radius of a SPIR-V handle leak, and map exact downstream shader impact of modifying `linear_fog_fade` in `fog.glsl`.

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `13` | `190,393` | `0` | `192,431` | `1,348,222` | `34,361` (`19,348`) | `499,058` | `735,652` | `316s` | `28.50 / 30` (`0` hall.) |
| Matched-Prefix Baseline | `11` | `142,391` | `0` | `142,381` | `764,694` | `39,055` (`22,197`) | `414,125` | `567,884` | `325s` | `29.35 / 30` (`0` hall., `3` slips) |
| Live Native ACE v7.0 | `15` | `159,967` | `0` | `161,025` | `1,186,838` | `39,167` (`21,414`) | `475,544` | `692,736` | `326s` | `29.70 / 30` (`0` hall., `2` slips) |
| Pre-Restart Bridge v8.0 (Stage 4A) | `9` | `121,946` | `0` | `121,938` | `531,637` | `42,776` (`26,563`) | `388,982` | `511,503` | `309s` | `29.60 / 30` (`0` hall., `2` slips) |
| **Live Native AntiLimity `v0.1.0`** | **`7`** | **`101,836`** | **`0`** | **`101,845`** | **`287,044`** | **`31,957` (`19,686`)** | **`290,334`** | **`365,348`** | **`238s`** | **`29.55 / 30`** (`0` hall., `1` minor slip, `86/86` explicit exact) |

**Key Takeaways (Task A):**
- **-41.8% `W1` (`1.72x`) / -50.3% `W2` (`2.01x`)** vs. Default, and **-38.9% `W1` (`1.64x`) / -47.3% `W2` (`1.90x`)** vs. Live Native v7.0.
- **-27.0% faster wall-clock** (`238s` vs. `326s` Live v7.0, `-88s`).
- **Higher blind quality than Default and Matched-Prefix** (`29.55/30` vs. `28.50/30` and `29.35/30`), with `86/86` (`100%`) explicit `file:L...` citations exact and only `1` minor inner-class-vs-method line-span slip (`227/228` = `99.56%` all line assertions exact).

---

### 3.2 Task B — Heavy 5-Deliverable Multi-Subsystem Deep Audit

**Scope:** Produce five cross-module architectural deliverables covering renderer frame/command lifecycles, descriptor/memory reclamation, mixin injection contracts, full shader uniform/include matrix across 65 shaders, and build/test verification gaps.

| Configuration | Calls | Max Prompt | `>200k` | `in` | `cr` | `out` (`think`) | `W1` | `W2` | Wall-Clock | Blind Judge (max `60.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default Antigravity | `27` | `366,040` | `15` | `372,164` | `5,427,604` | `66,034` (`22,511`) | `2,121,038` | `3,700,571` | `567s` | `55.50 / 60` (`1` severe hall.) |
| Matched-Prefix Baseline | `29` | `335,381` | `12` | `337,403` | `4,993,683` | `58,365` (`21,601`) | `1,798,672` | `3,133,160` | `515s` | `55.50 / 60` (`0` hall., `5` slips) |
| Live Native ACE v7.0 | `22` | `307,938` | `8` | `307,917` | `3,073,006` | `66,603` (`32,208`) | `1,478,742` | `2,335,888` | `515s` | `57.50 / 60` (`0` hall., `9` slips) |
| Pre-Restart Bridge v8.0 (Stage 4A) | `11` | `183,106` | `0` | `183,096` | `892,394` | `65,998` (`29,531`) | `602,325` | `802,182` | `473s` | `54.50 / 60` (`0` hall., `13` slips) |
| **Live Native AntiLimity `v0.1.0`** | **`11`** | **`189,998`** | **`0`** | **`190,015`** | **`926,393`** | **`60,726` (`27,941`)** | **`586,284`** | **`785,969`** | **`444s`** | **`54.75 / 60`** (`0` hall., `6` slips, `113/113` valid) |

**Key Takeaways (Task B):**
- **Complete elimination of the `200k` context cliff:** `15` cliff calls (Default) and `8` cliff calls (Live v7.0) dropped to **`0`** (`max_pt = 189,998`).
- **-72.4% `W1` (`3.62x`) / -78.8% `W2` (`4.71x`)** vs. Default; **-60.4% `W1` (`2.52x`) / -66.4% `W2` (`2.97x`)** vs. Live Native v7.0.
- **5.86x smaller KV-cache read volume** (`926k` vs. `5.43M` Default) and **-21.7% faster wall-clock** (`444s` vs. `567s` Default, `-123s`).
- **Zero hallucinations** (vs. `1` severe hallucination in Default) with `113/113` (`100%`) valid in-bounds explicit citations (`95.6%` strict exact; `312/318` = `98.1%` across all explicit + contextual assertions).
- **Honest Quality Trade-off:** Live Native v7.0 scored `+2.75` points higher on Task B (`57.50` vs. `54.75`) by spending `22` turns (`2.52x` higher `W1` and `8` `>200k` cliff calls) to inspect secondary helper files. Live Native v8.0 reduced factual slips from `13` (pre-restart v8.0) and `9` (Live v7.0) down to `6`, while keeping `0` hallucinations at `3.62x` lower `W1`.

---

### 3.3 Task C — Copy-on-Write Branch Isolation & Atomic `patch_verify` Lifecycle

**Scope:** Isolate a multi-file bug fix in a CoW shadow branch, apply edits + verify tests atomically via `mcp_ace_exec(action="patch_verify")`, merge cleanly into workspace, and test full rollback (`revert`) with zero `__pycache__/*.pyc` drift.

| Configuration | Calls | Max Prompt | `>200k` | `W1` | `W2` | Wall-Clock | Isolation & Verification Result |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Default (no isolation, direct edit) | `6` | `29,960` | `0` | `65,745` | `87,838` | `51s` | `4/4` tests; edits directly mutate main workspace (no rollback safety) |
| ACE v7.0 CoW (fix-only branch) | `5` | `21,438` | `0` | `62,118` | `76,967` | `57s` | `4/4` tests (`PRE=1 -> MERGE=0 -> REV=1`) |
| **ACE v8.0 Full CoW Lifecycle + Atomic `patch_verify`** | `9` | `29,692` | `0` | `94,464` | `126,852` | `145s` | `4/4` tests via atomic `patch_verify` (`26ms + 152ms`), `PRE=1 -> MERGE=0 -> REV=1`, **`0` `.pyc` drift** |

> **Honest Scope Note:** On tiny 1–2 file fixes, full transactional CoW create/diff/merge/revert adds overhead compared to unisolated direct edits; CoW branches pay off on risky refactors, multi-hypothesis debugging, and parallel worker edits where rollback integrity prevents broken workspaces.

---

### 3.4 Task D — Long Multi-Stage Session (PCSC v2 Predictive Handoff vs. Continuous Control)

**Scope:** Execute a multi-phase deep repository security/correctness audit that exceeds `400k` prompt tokens in a continuous thread, comparing against predictive PCSC v2 split-handoff (`Stage 1 -> pack_handoff -> fresh Stage 2`).

| Configuration | Calls | Max Prompt | `>200k` Cliff Calls | Total `cr` | Total `W1` | Total `W2` | Blind Head-to-Head Score (max `30.0`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Continuous Single-Thread Control | `23` | `431,892` | `12` | `4,446,361` | `2,351,544` | `3,735,578` | `23.35 / 30` (Study A; `1` concrete bug caught in Phase 3) |
| **ACE v8.0 PCSC v2 (`Stage 1 + Stage 2` combined)** | `28` (`17 + 11`) | `197,463` / `191,764` | **`0`** | `2,739,557` (`-38.4%`) | **`1,464,437` (`-37.7%` / `1.61x`)** | **`2,034,397` (`-45.5%` / `1.84x`)** | `22.50 / 30` (Study B; **Phase 3 `+1.90` pts, `13` concrete bugs caught vs. `1`**) |

**Key Takeaways (Task D):**
- **Zero `>200k` cliff calls** across the entire two-stage audit (`197.5k` and `191.8k` peaks vs. `431.9k` and `12` cliff calls in Control).
- **-37.7% `W1` (`1.61x`) / -45.5% `W2` (`1.84x`)** including every token of both stages plus handoff serialization and verification.
- **Note on Wall-Clock:** Task D ran Stage 1 (`540s`) and Stage 2 (`636s`) sequentially via the pre-restart bridge (`1,176s` combined vs. `735s` single-thread control) — trading wall-clock latency for `-37.7%` to `-45.5%` quota savings and deeper Phase 3 bug detection (`13` vs. `1`).

---

## 4. Micro-Benchmarks & Overhead Boundaries

| Subsystem | Measured Metric | Notes |
| :--- | :--- | :--- |
| **Eager MCP Schema Payload** | **`3,319 B`** (`6` eager tools + `2` lazy) | **`-167 B`** smaller than ACE v7.0 (`3,486 B`); eliminates per-turn schema bloat |
| **Native C++20 Hook Hot Path** | **`~14–30 ms` end-to-end** (`p50 ~14–17 ms` on isolated WAL DBs) | Static-CRT `/MT` PE (`winsqlite3.dll`, `bcrypt.dll`, `KERNEL32.dll` only); `>5x` faster than Python startup (`~158 ms`) |
| **Manifest Extraction (`graph(manifest)`)** | **`~252–388 ms` warm** (`cache_hit=True`) on 614-file Java/GLSL repo | Extracts Mixin configs, shader programs, and GLSL include DAGs in `4,202 B` |
| **JVM Bytecode Introspection (`ext_type`)** | **`~0.33 ms` warm in-process** (`3.4–6.6 ms` stdio JSON-RPC) | Direct `.jar`/`.jmod` `JVMS §4` classfile binary parser (`javap`-free) with SQLite cache |
| **Automated Test Suites** | `100%` pass (`0` failures) | Core, security sandbox, hygiene scanner, and isolated E2E installer/uninstaller tests |

---

## 5. Known Limitations & Measurement Boundaries

1. **Server-Side Billing Opacity:** `W1` and `W2` are transparent mathematical proxies over exact local SQLite telemetry (`in`, `cr`, `out`, `think`, `>200k`). Actual provider quota deductions may weigh cache hits, output tokens, or context tiers differently.
2. **Task-Type Variance:** Savings are largest on large multi-file repositories, deep architectural investigations, cross-module refactors, and long sessions that would otherwise cross `200k` tokens. Single-file trivial edits see smaller relative gains because the baseline is already cheap.
3. **Output-Token Floor:** After KV-cache reads drop by `3.5x–5.8x`, **`51.3%–57.5%`** of remaining `W1` cost across the published v8.0 runs comes from model output and reasoning tokens (`5x out`: Task A `55.0%`, Task B `51.8%`, Combined A+B `52.9%`, Task D `51.3%–57.5%`). AntiLimity intentionally refuses to compress or throttle model reasoning depth.
4. **Platform Scope:** The native `quota_guard_fast.exe` hook binary targets **Windows x64** (MSVC C++20 `/MT` + `winsqlite3.dll` + `bcrypt.dll`). The Python ACE MCP semantic engine (`ace_mcp.py` and modules) is standard cross-platform Python 3.10+ (`3.12` recommended for bundled offline `vendor_py312` grammars).
